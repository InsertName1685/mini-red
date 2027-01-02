// Mini Red workflow extension for OMP (plain JavaScript ESM, zero build step).
//
// Verified OMP contracts used (from omp://extensions.md, omp://slash-command-internals.md,
// omp://extension-loading.md against omp v19.9.1):
// - Default export is the extension factory `export default function (pi) { ... }`.
//   During factory run / extension load, action methods (sendMessage, sendUserMessage) throw
//   ExtensionRuntimeNotInitializedError; registration methods only. We call registerCommand,
//   registerTool (when present on `pi`) and pi.on during load; message delivery only inside a handler.
// - Extension command handler is `handler(args, ctx)`; OMP runs it immediately (`/name args`), splits
//   name at first literal space (so `mred:foo` is intact; built-in prefixes like `model:`/`context:` avoided),
//   checks name against `BUILTIN_SLASH_COMMAND_RESERVED_NAMES`, and catches handler exceptions.
//   `showprogress` / `mred:showprogress` render local deterministic state without invoking an LLM turn:
//   we notify via `ctx.ui.notify` and emit optional display-only transcript card via `pi.sendMessage`
//   with `{ content, display: true, excludeFromContext: true }` and `{ triggerTurn: false }`, mirroring OMP's
//   own local slash-command output path. JS also returns the rendered string for tests/programmatic callers.
// - `pi.sendUserMessage(text)` submits plain text without slash-command/prompt-template expansion and omits
//   `deliverAs` so OMP starts a prompt when idle or steers while streaming (verified in session.sendUserMessage).
// - `pi.registerTool` ToolDefinition uses snake_case unique `name`, `label`, `description`, `parameters`
//   built with `pi.zod` (omptype-backed z shim), and `execute(toolCallId, params, signal, onUpdate, ctx)`
//   returning `{ content: [{ type: "text", text }], details }` (with `isError: true` on clean errors).
// - `ctx.getAsyncJobSnapshot()` returns `{ running: [...] } | null`; running jobs with a self-estimate
//   carry numeric `completionPercent` (0..100). Called with zero args inside try/catch only in handler/tool.

import crypto from "node:crypto";
import fs from "node:fs";
import { Buffer } from "node:buffer";
import path from "node:path";
import { posix as posixPath } from "node:path";
import { fileURLToPath } from "node:url";

export const STATUSES = ["done", "active", "pending", "blocked"];
export const BAR_WIDTH = 20;
export const BAR_FILL = "█";
export const BAR_EMPTY = "░";
export const MAX_LESSONS = 5;
export const MAX_LESSON_CHARS = 300;
export const MAX_ADJUSTMENT_CHARS = 300;
export const MAX_REFLECTION_FIELD_CHARS = 300;
export const MAX_REFLECTIONS_STORED = 200;
export const MAX_CARRIED_SUMMARY_CHARS = 2500;
export const MAX_MILESTONES_RENDERED = 50;
export const MAX_MILESTONE_ID_CHARS = 64;

const STATUS_ALIASES = {
  done: "done",
  completed: "done",
  active: "active",
  in_progress: "active",
  "in-progress": "active",
  pending: "pending",
  blocked: "blocked",
};
const STATUS_MARKERS = { done: "[x]", active: "[>]", blocked: "[!]", pending: "[ ]" };
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

// Canonical fallback list of Mini Red's bundled skills (confirmed from .omp/skills/ on disk).
export const DEFAULT_SKILL_NAMES = [
  "anti-cheat-report",
  "case-memory",
  "game-engine",
  "investigate-binary",
  "kernel-driver-engineering",
  "online-research",
  "re-knowledge",
  "reverse-engineering-coding",
  "vm-lab",
];

export class ProgressError extends Error {}
export class CorruptProgressError extends ProgressError {}

// ---------------------------------------------------------------------------
// Pure helpers mirroring tools/ReProgress.py exactly (cross-tested byte-for-byte)
// ---------------------------------------------------------------------------

function roundTo(n, digits) {
  return Number(Number(n).toFixed(digits));
}

export function formatIso(ms) {
  const d = ms == null ? new Date() : new Date(ms);
  const intSec = Math.floor(d.getTime() / 1000) * 1000;
  const iso = new Date(intSec).toISOString(); // YYYY-MM-DDTHH:mm:ss.000Z
  return iso.slice(0, 19) + "Z";
}

function parseEpochSec(value) {
  if (value == null || value === "") return null;
  const s = String(value).trim();
  if (!s) return null;
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) return null;
  return ms / 1000;
}

function nowEpochSec(now) {
  if (now == null) return Math.floor(Date.now() / 1000);
  if (now instanceof Date) return Math.floor(now.getTime() / 1000);
  if (typeof now === "number") return Math.floor(now);
  if (typeof now === "string") {
    const e = parseEpochSec(now);
    if (e !== null) return Math.trunc(e);
  }
  throw new Error(`Invalid now timestamp: ${String(now)}`);
}

function oneLine(text, maxChars) {
  if (text === null || text === undefined) return "";
  let s = String(text).replace(/\r\n/g, " ").replace(/\n/g, " ").replace(/\r/g, " ").trim();
  s = s.replace(/\s+/g, " ");
  return s.slice(0, maxChars);
}

export function normalizeStatus(value, strict = true) {
  if (value === null || value === undefined) return "pending";
  const k = String(value).trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(STATUS_ALIASES, k)) return STATUS_ALIASES[k];
  if (strict) throw new ProgressError(`Unsupported status ${JSON.stringify(value)}; expected done|active|pending|blocked (completed alias->done)`);
  return "pending";
}

function toNum(v) {
  if (v === null || v === undefined) return null;
  if (typeof v === "boolean") return null;
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  const t = String(v).trim();
  if (!t) return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
}

function parseWeightStrict(value) {
  const w = toNum(value);
  if (w === null) throw new ProgressError(`Weight must be a finite numeric value; got ${JSON.stringify(value)}`);
  return Number.isInteger(w) ? Math.trunc(w) : w;
}

function safeWeight(v) {
  try {
    return parseWeightStrict(v);
  } catch {
    return 0;
  }
}

function fmtWeight(w) {
  const num = Number(w);
  if (Number.isInteger(num)) return String(num);
  return String(Number(num.toFixed(6)));
}

function stepMilestone(raw, index) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  let id = oneLine(raw.id ?? "", MAX_MILESTONE_ID_CHARS);
  if (!id) id = `milestone-${index + 1}`;
  const title = oneLine(raw.title || id, 200) || id;
  const weight = safeWeight(raw.weight === undefined || raw.weight === null ? 1 : raw.weight);
  const status = normalizeStatus(raw.status === undefined ? "pending" : raw.status, false);
  const evidence = oneLine(raw.evidence ?? "", 500);
  const m = { id, title, weight, status, evidence };
  if (raw.created_at) m.created_at = String(raw.created_at);
  if (raw.updated_at) m.updated_at = String(raw.updated_at);
  if (raw.completed_at) m.completed_at = String(raw.completed_at);
  return m;
}

export function defaultState(goal = "") {
  const stamp = formatIso();
  return {
    schema: 1,
    goal: oneLine(goal, 300),
    created_at: stamp,
    updated_at: stamp,
    milestones: [],
    reflections: [],
    lessons: [],
  };
}

export function normalizeState(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const created = src.created_at ? String(src.created_at) : formatIso();
  const updated = src.updated_at ? String(src.updated_at) : created;
  const state = {
    schema: 1,
    goal: oneLine(src.goal ?? "", 300),
    created_at: created,
    updated_at: updated,
    milestones: [],
    reflections: [],
    lessons: [],
  };

  const rawMs = Array.isArray(src.milestones) ? src.milestones : [];
  const seenIds = new Set();
  rawMs.forEach((item, i) => {
    const m = stepMilestone(item, state.milestones.length);
    if (!m) return;
    if (!item.id || seenIds.has(m.id)) {
      m.id = `${m.id || "m"}${state.milestones.length + 1}`.slice(0, MAX_MILESTONE_ID_CHARS);
      if (seenIds.has(m.id) || !m.id) m.id = `milestone-${state.milestones.length + 1}`;
    }
    seenIds.add(m.id);
    state.milestones.push(m);
  });

  const rawRef = Array.isArray(src.reflections) ? src.reflections.slice(-MAX_REFLECTIONS_STORED) : [];
  for (const item of rawRef) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    state.reflections.push({
      at: String(item.at || updated),
      milestone_id: oneLine(item.milestone_id ?? "", MAX_MILESTONE_ID_CHARS),
      title: oneLine(item.title ?? "", 200),
      lesson: oneLine(item.lesson ?? "", MAX_LESSON_CHARS),
      adjustment: oneLine(item.adjustment ?? "", MAX_ADJUSTMENT_CHARS),
      worked: oneLine(item.worked ?? "", MAX_REFLECTION_FIELD_CHARS),
      wasted: oneLine(item.wasted ?? "", MAX_REFLECTION_FIELD_CHARS),
    });
  }

  const rawLessons = Array.isArray(src.lessons) ? src.lessons.slice(-MAX_LESSONS) : [];
  for (const item of rawLessons) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const les = oneLine(item.lesson ?? "", MAX_LESSON_CHARS);
    const adj = oneLine(item.adjustment ?? "", MAX_ADJUSTMENT_CHARS);
    if (!les && !adj) continue;
    state.lessons.push({
      milestone_id: oneLine(item.milestone_id ?? "", MAX_MILESTONE_ID_CHARS),
      lesson: les,
      adjustment: adj,
      at: String(item.at || updated),
    });
  }
  state.lessons = state.lessons.slice(-MAX_LESSONS);
  return state;
}

export function recordReflection(state, opts = {}) {
  const stamp = opts.stamp || formatIso();
  const cleanLesson = oneLine(opts.lesson ?? "", MAX_LESSON_CHARS);
  const cleanAdj = oneLine(opts.adjustment ?? "", MAX_ADJUSTMENT_CHARS);
  const cleanWorked = oneLine(opts.worked ?? "", MAX_REFLECTION_FIELD_CHARS);
  const cleanWasted = oneLine(opts.wasted ?? "", MAX_REFLECTION_FIELD_CHARS);
  const midRaw = String(opts.milestoneId ?? "");
  const mid = oneLine(midRaw, MAX_MILESTONE_ID_CHARS);

  if (cleanLesson || cleanAdj || cleanWorked || cleanWasted || midRaw) {
    const arr = Array.isArray(state.reflections) ? state.reflections : [];
    arr.push({
      at: stamp,
      milestone_id: mid,
      title: oneLine(opts.title ?? "", 200),
      lesson: cleanLesson,
      adjustment: cleanAdj,
      worked: cleanWorked,
      wasted: cleanWasted,
    });
    state.reflections = arr.slice(-MAX_REFLECTIONS_STORED);
  }

  let recapLesson = cleanLesson;
  if (!recapLesson && (cleanWorked || cleanWasted)) {
    const parts = [];
    if (cleanWorked) parts.push(`worked: ${cleanWorked}`);
    if (cleanWasted) parts.push(`waste: ${cleanWasted}`);
    recapLesson = oneLine(parts.join("; "), MAX_LESSON_CHARS);
  }
  if (recapLesson || cleanAdj) {
    const larr = Array.isArray(state.lessons) ? state.lessons : [];
    larr.push({ milestone_id: mid, lesson: recapLesson, adjustment: cleanAdj, at: stamp });
    state.lessons = larr.slice(-MAX_LESSONS);
  }
  return { lesson: recapLesson, adjustment: cleanAdj };
}

export function carriedLessonsText(state) {
  const list = state && Array.isArray(state.lessons) ? state.lessons : [];
  // Take tail slice generously before normalizing, then bound strictly to last MAX_LESSONS formatted lines.
  const tail = list.slice(-(MAX_LESSONS * 3));
  let lines = [];
  for (const item of tail) {
    if (!item || typeof item !== "object") continue;
    const mid = oneLine(item.milestone_id ?? "", MAX_MILESTONE_ID_CHARS);
    const les = oneLine(item.lesson ?? "", MAX_LESSON_CHARS);
    const adj = oneLine(item.adjustment ?? "", MAX_ADJUSTMENT_CHARS);
    if (!les && !adj) continue;
    const tag = mid ? `[${mid}] ` : "";
    let line = `- ${tag}${les || "(adjustment only)"}`;
    if (adj) line += ` => next: ${adj}`;
    lines.push(line);
  }
  lines = lines.slice(-MAX_LESSONS);
  while (lines.length > 1 && lines.join("\n").length > MAX_CARRIED_SUMMARY_CHARS) {
    lines.shift();
  }
  let text = lines.join("\n");
  if (text.length > MAX_CARRIED_SUMMARY_CHARS) text = text.slice(0, MAX_CARRIED_SUMMARY_CHARS);
  return text;
}

export function barForPercent(percent) {
  const p = Math.min(100, Math.max(0, Math.trunc(Number(percent) || 0)));
  const width = BAR_WIDTH;
  const filled = Math.min(width, Math.max(0, Math.floor(((p * width) / 100.0) + 0.5)));
  return BAR_FILL.repeat(filled) + BAR_EMPTY.repeat(width - filled);
}

export function computePercent(milestones) {
  const arr = Array.isArray(milestones) ? milestones : [];
  let totalW = 0;
  let doneW = 0;
  for (const m of arr) {
    const w = Number(safeWeight(m && m.weight !== undefined ? m.weight : 1));
    if (!Number.isFinite(w) || w <= 0) continue;
    totalW += w;
    if (normalizeStatus(m && m.status !== undefined ? m.status : "pending", false) === "done") {
      doneW += w;
    }
  }
  if (!arr.length || totalW <= 0) return { percent: 0, doneW: 0, totalW: 0, noWeighted: true };
  const pct = Math.floor(((100.0 * doneW) / totalW) + 0.5);
  return { percent: Math.min(100, Math.max(0, pct)), doneW, totalW, noWeighted: false };
}

function computeStats(milestones) {
  const counts = { done: 0, active: 0, pending: 0, blocked: 0, total: milestones.length };
  for (const m of milestones) counts[normalizeStatus(m.status, false)] += 1;
  return counts;
}

function computeRemaining(milestones) {
  const paired = [];
  milestones.forEach((m, idx) => {
    if (normalizeStatus(m.status, false) !== "done") paired.push([idx, m]);
  });
  paired.sort((a, b) => {
    const dw = Number(safeWeight(b[1].weight)) - Number(safeWeight(a[1].weight));
    return dw !== 0 ? dw : a[0] - b[0];
  });
  return paired.map((x) => x[1]);
}

function formatElapsed(seconds) {
  const s = Math.max(0, Math.trunc(seconds));
  const days = Math.floor(s / 86400);
  let rem = s % 86400;
  const hrs = Math.floor(rem / 3600);
  rem %= 3600;
  const mins = Math.floor(rem / 60);
  const secs = rem % 60;
  const pad2 = (x) => String(x).padStart(2, "0");
  return `${days}d ${pad2(hrs)}h ${pad2(mins)}m ${pad2(secs)}s`;
}

export function renderProgress(state, options = {}) {
  const { now, exists = true, warnings = [], subagentStats = [] } = options || {};
  const canonical = normalizeState(state);
  const milestones = canonical.milestones;
  const { percent, doneW, totalW, noWeighted } = computePercent(milestones);
  const counts = computeStats(milestones);
  const barPlain = barForPercent(percent);

  const lines = [
    `Goal progress: [${barPlain}] ${percent}% (milestone-weighted estimate)`,
    `Goal: ${canonical.goal || "(not set)"}`,
  ];
  if (!exists) lines.push("Note: no progress state file yet (use ReProgress.py init --goal ... to start)");
  if (noWeighted) lines.push("Note: no weighted milestones");
  for (const w of warnings || []) lines.push(`Warning: ${oneLine(w, 300)}`);

  const createdEp = parseEpochSec(canonical.created_at);
  const nowEp = nowEpochSec(now);
  const elapsedStr = createdEp !== null ? formatElapsed(Math.trunc(nowEp - createdEp)) : "n/a";
  lines.push(
    `Statistics: done=${counts.done} active=${counts.active} pending=${counts.pending} ` +
      `blocked=${counts.blocked} total=${counts.total} | ` +
      `weight done=${fmtWeight(doneW)} of ${fmtWeight(totalW)} | elapsed=${elapsedStr}`,
  );
  if (subagentStats && subagentStats.length) {
    const safeSub = subagentStats.map((s) => oneLine(s, 120)).filter((s) => s.length > 0);
    if (safeSub.length) lines.push(`Subagent self-estimate: ${safeSub.join("; ")}`);
  }

  if (!milestones.length) {
    lines.push("Milestones: (none)");
  } else {
    lines.push("Milestones:");
    for (const m of milestones.slice(0, MAX_MILESTONES_RENDERED)) {
      const st = normalizeStatus(m.status, false);
      const w = Number(safeWeight(m.weight));
      const uw = w <= 0 ? " (unweighted)" : "";
      lines.push(`  ${STATUS_MARKERS[st]} ${m.id || "?"}: ${m.title || m.id || "?"} [${st}, weight ${fmtWeight(w)}${uw}]`);
    }
    if (milestones.length > MAX_MILESTONES_RENDERED) {
      lines.push(`  ... and ${milestones.length - MAX_MILESTONES_RENDERED} more milestones`);
    }
  }

  const remaining = computeRemaining(milestones);
  lines.push("Remaining deliverables (by weight):");
  if (!remaining.length) {
    lines.push("  (no remaining deliverables)");
  } else {
    for (const m of remaining.slice(0, MAX_MILESTONES_RENDERED)) {
      const st = normalizeStatus(m.status, false);
      const w = Number(safeWeight(m.weight));
      lines.push(`  - ${m.id || "?"} [${st}, weight ${fmtWeight(w)}] ${m.title || m.id || "?"}`);
    }
    if (remaining.length > MAX_MILESTONES_RENDERED) {
      lines.push(`  ... and ${remaining.length - MAX_MILESTONES_RENDERED} more remaining deliverables`);
    }
  }

  const lb = carriedLessonsText(canonical);
  if (lb) {
    lines.push("Session reflection lessons (session-local):");
    lines.push(...lb.split("\n"));
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Filesystem state I/O: atomic temp+rename, non-overwriting corrupt quarantine
// ---------------------------------------------------------------------------

export function resolveProgressPath(rawPath, cwd) {
  const baseDir = cwd && typeof cwd === "string" ? cwd : process.cwd();
  if (rawPath && typeof rawPath === "string" && rawPath.trim()) {
    return path.resolve(baseDir, rawPath.trim());
  }
  return path.resolve(baseDir, ".mred", "progress.json");
}

// Pure read-only display discovery for /showprogress: local tracker wins, then bounded direct-child workspace lookup.
const PROGRESS_DISCOVERY_SKIP_NAMES = new Set([
  ".git", ".venv", ".cache", "venv", "node_modules", "lab", "cases", "dist", "build",
  "target", "out", "third_party", "vendor", "__pycache__", "temp", "tmp", "subdelegates",
]);
const MAX_PROGRESS_DISCOVERY_SCAN = 64;

export function resolveDisplayProgressPath(rawPath, cwd) {
  const baseDir = cwd && typeof cwd === "string" && cwd.trim() ? cwd : process.cwd();
  const explicit = rawPath && typeof rawPath === "string" ? rawPath.trim() : "";
  const localDefault = path.resolve(baseDir, ".mred", "progress.json");
  if (explicit) return { path: path.resolve(baseDir, explicit), warnings: [] };
  try {
    if (fs.statSync(localDefault).isFile()) return { path: localDefault, warnings: [] };
  } catch { /* unreadable local file: continue bounded discovery */ }

  const matches = [];
  try {
    const entries = fs.readdirSync(baseDir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    let scanned = 0;
    for (const entry of entries) {
      if (scanned >= MAX_PROGRESS_DISCOVERY_SCAN || matches.length >= 64) break;
      if (!entry || !entry.isDirectory() || entry.isSymbolicLink()) continue;
      const name = String(entry.name || "");
      if (!name || name.startsWith(".") || PROGRESS_DISCOVERY_SKIP_NAMES.has(name.toLowerCase())) continue;
      scanned += 1;
      const candidate = path.join(baseDir, name, ".mred", "progress.json");
      try {
        const st = fs.statSync(candidate);
        if (st && st.isFile()) {
          matches.push({ name, path: candidate, mtimeMs: Math.round(Number(st.mtimeMs) || 0) });
        }
      } catch { /* missing child candidate: skip */ }
    }
  } catch {
    return { path: localDefault, warnings: [] };
  }
  if (!matches.length) return { path: localDefault, warnings: [] };
  matches.sort((a, b) => (b.mtimeMs - a.mtimeMs) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const chosen = matches[0];
  const shownPath = chosen.path.replace(/\\/g, "/");
  const warnings = [`Inferred workspace child progress file: ${shownPath} (pass --path <file> to override)`];
  if (matches.length > 1) {
    const others = matches.slice(1).map((m) => m.path.replace(/\\/g, "/"));
    warnings.push(`Multiple workspace child trackers exist (${matches.length}); other candidates: ${others.join(", ")} (use /showprogress --path to pin)`);
  }
  return { path: chosen.path, warnings };
}

function renameToFirstAvailable(source, baseSuffix) {
  // Prefer os.link/linkSync+unlink (atomic, never overwrites an existing destination on any OS);
  // fall back to rename when hard links are unsupported.
  for (let i = 1; i < 10000; i += 1) {
    const candidate = `${source}${i === 1 ? baseSuffix : `${baseSuffix}.${i}`}`;
    if (fs.existsSync(candidate)) continue;
    try {
      fs.linkSync(source, candidate);
      fs.unlinkSync(source);
      return candidate;
    } catch (err) {
      const code = err && err.code;
      if (code === "EEXIST") continue;
      if (code === "EXDEV" || code === "EPERM" || code === "EACCES" || code === "ENOTSUP") {
        if (fs.existsSync(candidate)) continue;
        fs.renameSync(source, candidate);
        return candidate;
      }
      // Fallback simple rename handles environments where linkSync is not available.
      try {
        fs.renameSync(source, candidate);
        return candidate;
      } catch (renameErr) {
        if (renameErr && renameErr.code === "EEXIST") continue;
        throw renameErr;
      }
    }
  }
  throw new Error(`Could not choose a non-colliding suffix next to ${source}`);
}

function atomicWriteJson(filePath, obj) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const suffix = `${process.pid}.${Math.random().toString(16).slice(2, 10)}.tmp`;
  const tmp = path.join(dir, `.${path.basename(filePath)}.${suffix}`);
  const payload = JSON.stringify(obj, null, 2) + "\n";
  try {
    fs.writeFileSync(tmp, payload, "utf8");
    fs.renameSync(tmp, filePath);
  } finally {
    if (fs.existsSync(tmp)) {
      try { fs.unlinkSync(tmp); } catch { /* best-effort cleanup */ }
    }
  }
}

export function saveProgressState(state, filePath) {
  const clean = normalizeState(state);
  clean.updated_at = formatIso();
  atomicWriteJson(filePath, clean);
}

function defaultStateWithStamp(isoStamp) {
  const st = defaultState("");
  if (isoStamp) {
    st.created_at = isoStamp;
    st.updated_at = isoStamp;
  }
  return st;
}

export function loadProgressData(filePath, options = {}) {
  const quarantine = options.quarantine !== false;
  const nowMs = options.nowMs === undefined ? null : options.nowMs;
  const stamp = nowMs === null ? null : formatIso(nowMs);
  if (!fs.existsSync(filePath)) {
    return { state: defaultStateWithStamp(stamp), warnings: [], existed: false };
  }
  const text = fs.readFileSync(filePath, "utf8");
  let parsed = null;
  let why = "";
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    why = `${(e && e.name) || "Error"}: ${(e && e.message) || String(e)}`;
  }
  if (!why && (!parsed || typeof parsed !== "object" || Array.isArray(parsed))) {
    why = "expected JSON object at top level";
  } else if (!why && parsed.milestones !== undefined && !Array.isArray(parsed.milestones)) {
    why = "'milestones' is not a list";
  }

  if (why) {
    if (!quarantine) throw new CorruptProgressError(`Corrupt progress state at ${filePath} (${why}); file left untouched`);
    let backup;
    try {
      backup = renameToFirstAvailable(filePath, ".corrupt");
    } catch (e) {
      throw new ProgressError(`Corrupt progress state ${filePath} and quarantine failed: ${(e && e.message) || String(e)}`);
    }
    const warn = `Corrupt progress state (${why}) moved to ${backup.split(path.sep).join("/")}; started fresh default state`;
    return { state: defaultStateWithStamp(stamp), warnings: [warn], existed: true };
  }
  return { state: normalizeState(parsed), warnings: [], existed: true };
}

// In-process single-threaded state transaction (all I/O synchronous; no async yield between load and save).
export function updateProgressFile(filePath, mutator, options = {}) {
  const loaded = loadProgressData(filePath, options);
  const result = mutator(loaded.state);
  saveProgressState(loaded.state, filePath);
  return { state: normalizeState(loaded.state), warnings: loaded.warnings, result, existed: true };
}

// ---------------------------------------------------------------------------
// Domain state operations (mirror Python CLI semantics)
// ---------------------------------------------------------------------------

function validateId(raw) {
  const id = String(raw ?? "").trim();
  if (!ID_RE.test(id)) throw new ProgressError(`Invalid milestone id ${JSON.stringify(raw)}; use 1-63 chars [A-Za-z0-9][A-Za-z0-9._-] without spaces`);
  return id;
}

export function upsertMilestone(state, idRaw, fields = {}) {
  const id = validateId(idRaw);
  const nowIso = fields.stamp || formatIso();
  let status = null;
  if (fields.status !== undefined && fields.status !== null && fields.status !== "") status = normalizeStatus(fields.status, true);
  let weight = null;
  if (fields.weight !== undefined && fields.weight !== null && fields.weight !== "") weight = parseWeightStrict(fields.weight);

  let m = state.milestones.find((x) => x.id === id) || null;
  if (!m) {
    m = {
      id,
      title: oneLine(fields.title !== undefined && fields.title !== null ? fields.title : id, 200) || id,
      weight: weight === null ? 1 : weight,
      status: status || "pending",
      evidence: oneLine(fields.evidence ?? "", 500),
      created_at: nowIso,
      updated_at: nowIso,
    };
    if (m.status === "done") m.completed_at = nowIso;
    state.milestones.push(m);
    return m;
  }
  if (fields.title !== undefined && fields.title !== null) m.title = oneLine(fields.title, 200) || id;
  if (weight !== null) m.weight = weight;
  if (status !== null) {
    m.status = status;
    if (status === "done" && !m.completed_at) m.completed_at = nowIso;
    if (status !== "done") delete m.completed_at;
  }
  if (fields.evidence !== undefined && fields.evidence !== null) m.evidence = oneLine(fields.evidence, 500);
  m.updated_at = nowIso;
  return m;
}

export function setMilestoneStatus(state, idRaw, statusRaw, fields = {}) {
  const id = validateId(idRaw);
  const status = normalizeStatus(statusRaw, true);
  const exists = state.milestones.some((x) => x.id === id);
  if (!exists && status !== "pending") {
    if (!exists && fields.allowCreateWithTitle && fields.title) {
      // Explicit complete with --title creates deterministically.
    } else {
      throw new ProgressError(`Milestone '${id}' not found. Add it first with ReProgress.py add ${id} ... (or pass title to complete to create it explicitly).`);
    }
  }
  return upsertMilestone(state, id, { title: fields.title, weight: fields.weight, status, evidence: fields.evidence });
}

export function applyProgressOperation(state, actionRaw, params = {}) {
  const action = String(actionRaw || "show").trim().toLowerCase();
  let recordedReflection = null;
  const stamp = formatIso(params.now) || formatIso();
  switch (action) {
    case "init": {
      if (params.goal !== undefined && params.goal !== null) state.goal = oneLine(params.goal, 300);
      if (params.force === true) {
        state.milestones = [];
        state.lessons = [];
        state.reflections = [];
      }
      break;
    }
    case "add":
    case "set": {
      if (action === "add" && state.goal === "") {
        // Leave goal empty unless provided; mirrored with Python add.
      }
      upsertMilestone(state, params.id, {
        title: params.title,
        weight: params.weight,
        status: params.status,
        evidence: params.evidence,
      });
      break;
    }
    case "done":
      setMilestoneStatus(state, params.id, "done", { evidence: params.evidence });
      break;
    case "block":
      setMilestoneStatus(state, params.id, "blocked", { evidence: params.evidence !== undefined ? params.evidence : params.reason });
      break;
    case "complete": {
      const id = String(params.id || "").trim();
      const existing = state.milestones.find((x) => x.id === id);
      if (!existing && !(params.title && String(params.title).trim())) {
        throw new ProgressError(`Milestone '${params.id}' not found. Pass title to create it on completion, or create via add first.`);
      }
      const m = setMilestoneStatus(state, params.id, "done", { title: params.title, weight: params.weight, evidence: params.evidence, allowCreateWithTitle: true });
      recordedReflection = recordReflection(state, {
        milestoneId: m.id,
        title: String(m.title || ""),
        lesson: params.lesson || "",
        adjustment: params.adjustment || "",
        worked: params.worked || "",
        wasted: params.waste || params.wasted || "",
        stamp,
      });
      break;
    }
    case "reflect": {
      if (!(params.lesson || params.adjustment || params.worked || params.waste)) {
        throw new ProgressError("reflect requires at least one of lesson/adjustment/worked/waste");
      }
      recordedReflection = recordReflection(state, {
        milestoneId: params.milestoneId || params.milestone_id || "",
        lesson: params.lesson || "",
        adjustment: params.adjustment || "",
        worked: params.worked || "",
        wasted: params.waste || "",
        stamp,
      });
      break;
    }
    case "view":
    case "show":
    case "render":
    case "list":
      break;
    default:
      throw new ProgressError(`Unknown progress action '${action}'. Supported: init, add, set, done, block, complete, reflect, list, show (render alias).`);
  }
  return { action: action === "view" ? "show" : action, recordedReflection };
}

// Extract compact self-estimate percentages from documented ctx.getAsyncJobSnapshot() read-only snapshot.
export function collectSubagentStats(ctx) {
  if (!ctx || typeof ctx.getAsyncJobSnapshot !== "function") return [];
  try {
    const snap = ctx.getAsyncJobSnapshot();
    const running = snap && Array.isArray(snap.running) ? snap.running : [];
    const out = [];
    for (const j of running.slice(0, 12)) {
      if (!j || typeof j.completionPercent !== "number" || !Number.isFinite(j.completionPercent)) continue;
      const pct = Math.min(100, Math.max(0, Math.round(j.completionPercent)));
      const rawLabel = j.label || j.title || j.name || j.agent || j.id || "subagent";
      const label = oneLine(rawLabel, 40) || "subagent";
      out.push(`${label} ${pct}%`);
      if (out.length >= 8) break;
    }
    return out;
  } catch {
    return [];
  }
}

// Parse small flag options for slash progress commands (pure local display; never prompts LLM).
function unwrapDisplayPath(value) {
  const s = String(value == null ? "" : value).trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) return s.slice(1, -1);
  return s;
}

function parseProgressDisplayArgs(args, cwd) {
  const raw = String(args ?? "").trim();
  const parts = raw ? raw.split(/\s+/) : [];
  const match = raw.match(/(?:^|\s)--path(?:=|\s+)("[^"]*"|'[^']*'|[^\s]+)/);
  const explicitPath = match ? (unwrapDisplayPath(match[1]) || null) : null;
  const strictState = parts.includes("--strict-state") || parts.includes("--strict");
  const displayResolve = resolveDisplayProgressPath(explicitPath, cwd);
  return {
    path: displayResolve.path,
    quarantine: !strictState,
    discoveryWarnings: displayResolve.warnings,
  };
}

// Skill-name discovery from Mini Red's own bundled skill directories relative to this module.
export function discoverSkillNames(baseDir) {
  const here = baseDir || path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "../.omp/skills"),
    path.resolve(here, "../skills"),
  ];
  const found = new Set();
  let checkedExistingDir = false;
  for (const dir of candidates) {
    try {
      if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) continue;
      checkedExistingDir = true;
      for (const entry of fs.readdirSync(dir)) {
        if (!entry || entry.startsWith(".") || entry.includes(":")) continue;
        try {
          const marker = path.join(dir, entry, "SKILL.md");
          if (fs.statSync(marker).isFile()) found.add(entry);
        } catch { /* skip non-directory or broken entry */ }
      }
    } catch { /* ignore inaccessible candidate dir */ }
  }
  if (found.size > 0) return [...found].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (!checkedExistingDir) return [...DEFAULT_SKILL_NAMES];
  return [...DEFAULT_SKILL_NAMES].filter((n) => found.has(n));
}

function buildSkillForwardMessage(skillName, args, ctx) {
  const uri = resolveSkillUri(skillName, ctx);
  const cleanArgs = String(args ?? "").trim();
  return [
    `Invoke and follow the Mini Red workflow skill **${skillName}**.`,
    `Load the skill instructions now by calling read on path "${uri}" (read the full SKILL.md content; also read any reference files it directs you to for the task, with explicit line selectors if needed).`,
    "Execute the skill's workflow on the user's task below, following Mini Red evidence discipline and tool/root rules.",
    "",
    `User arguments: ${cleanArgs || "(none supplied)"}`,
  ].join("\n");
}

export function resolveSkillUri(skillName, ctx) {
  let best = `skill://${skillName}`;
  try {
    const list = ctx && Array.isArray(ctx.skills) ? ctx.skills : [];
    let found = null;
    for (const item of list) {
      if (!item || typeof item.name !== "string") continue;
      if (item.name === skillName) {
        found = item;
        break;
      }
      if (!found && item.name.endsWith(`/${skillName}`)) {
        const norm = String(item.filePath || "").replace(/\\/gu, "/");
        if (!norm || norm.endsWith(`/${skillName}/SKILL.md`)) found = item;
      }
    }
    if (found && !found.name.includes(":")) {
      best = `skill://${found.name}`;
    }
  } catch {
    // Fall back to bare canonical skill://<name> address.
  }
  return best;
}

function forwardSkillCommand(pi, skillName) {
  return async function handler(args, ctx) {
    const message = buildSkillForwardMessage(skillName, args, ctx);
    // Omitting deliverAs is documented: starts prompt when idle, queues steer while streaming.
    await pi.sendUserMessage(message);
    return message;
  };
}

function showProgressHandler(pi) {
  return async function handler(args, ctx) {
    const cwd = ctx && typeof ctx.cwd === "string" && ctx.cwd.trim() ? ctx.cwd : process.cwd();
    let text = "";
    try {
      const opts = parseProgressDisplayArgs(args, cwd);
      const loaded = loadProgressData(opts.path, { quarantine: opts.quarantine });
      const subagentStats = collectSubagentStats(ctx);
      const mergedWarnings = [...(loaded.warnings || []), ...(opts.discoveryWarnings || [])];
      text = renderProgress(loaded.state, { exists: loaded.existed, warnings: mergedWarnings, subagentStats });
    } catch (err) {
      text = `Mini Red progress report error: ${(err && err.message) || String(err)}`;
    }

    // Display locally without starting an LLM turn or putting status dump into future model context:
    let transcriptSent = false;
    if (pi && typeof pi.sendMessage === "function") {
      try {
        pi.sendMessage(
          { customType: "mini-red.progress", content: text, display: true, attribution: "agent", excludeFromContext: true },
          { triggerTurn: false },
        );
        transcriptSent = true;
      } catch {
        transcriptSent = false;
      }
    }
    if (ctx && ctx.ui && typeof ctx.ui.notify === "function") {
      if (!transcriptSent) {
        try { ctx.ui.notify(text, "info"); } catch { /* UI context may reject notify */ }
      } else if (ctx.mode === "tui") {
        // Concise one-bar toast in full TUI alongside full transcript card (avoids dumping 40 lines into toasts).
        try { ctx.ui.notify(text.split("\n")[0], "info"); } catch { /* safe ignore */ }
      }
    } else if (!transcriptSent && typeof process !== "undefined" && process.stdout && typeof process.stdout.write === "function") {
      try { process.stdout.write(text + "\n"); } catch { /* non-interactive fallback */ }
    }

    return text;
  };
}

function makeMredReflectHandler(pi) {
  return async function handler(args, ctx) {
    const cwd = ctx && typeof ctx.cwd === "string" && ctx.cwd.trim() ? ctx.cwd : process.cwd();
    const progressPath = resolveProgressPath(null, cwd);
    const loaded = loadProgressData(progressPath, { quarantine: true });
    const recentLessons = carriedLessonsText(loaded.state);
    const remainingTitles = loaded.state.milestones.filter((m) => m.status !== "done").map((m) => `${m.id}:${m.title}`).slice(0, 8);
    const callerArgs = String(args ?? "").trim();
    const lines = [
      "Run an explicit Mini Red milestone/stage reflection now (user invoked /mred:reflect).",
      "1. Evaluate milestone status from .mred/progress.json (use ReProgress.py add/set/complete/show as needed; complete <id> marks done AND records reflection in one explicit completion event).",
      '2. Write concise structured reflection via trusted ReProgress.py: `python <trusted-workbench-or-plugin>/tools/ReProgress.py complete <id> --worked <...> --waste <...> --lesson <impact> --adjustment <next strategy>` (or `ReProgress.py reflect --milestone-id <id> --lesson ... --adjustment ...` for an uncompleted large stage block). Keep lessons bounded and session-local.',
      "3. Separate session-local lessons from durable generalization: only promote genuinely reusable methods to catalog (dedup via `ReKnowledge.py search`, verify primary URLs return HTTP 200, then `Merge-ReKnowledge.py --apply` and run `ReKnowledge.py check` + `Test-ReKnowledge.py`). NEVER merge session-specific trivia into knowledge/.",
      `Current progress percent (milestone-weighted estimate): back off if linear% overstates certainty — describe evidence and remaining deliverables.`,
      `Remaining deliverable titles: ${remainingTitles.length ? remainingTitles.join(", ") : "(none recorded — set relevant milestones first)"}`,
    ];
    if (recentLessons) {
      lines.push("Recently carried bounded lessons (reference only; do not just repeat):");
      lines.push(recentLessons);
    }
    if (callerArgs) lines.push(`User reflection focus/request: ${callerArgs}`);
    const text = lines.join("\n");
    await pi.sendUserMessage(text);
    return text;
  };
}

// Parameter schema for LLM-callable tool `mred_progress` using pi.zod (omptype zod shim) or JSON fallback in mocks.
export function buildProgressToolParameters(pi) {
  const z = pi && pi.zod;
  if (z && typeof z.object === "function" && typeof z.string === "function") {
    return z.object({
      action: z.string().describe("Operation: show (default) | list | init | add | set | done | block | complete | reflect | render"),
      id: z.string().optional().describe("Milestone ID (required for add/set/done/block/complete)"),
      title: z.string().optional().describe("Milestone title (optional on add/complete)"),
      goal: z.string().optional().describe("Goal title (for init)"),
      weight: z.number().optional().describe("Numeric milestone weight; only positive weights count in bar percent"),
      status: z.string().optional().describe("Status: done|active|pending|blocked (completed alias accepted -> done)"),
      lesson: z.string().optional().describe("Session-local bounded lesson (clipped to 300 chars)"),
      adjustment: z.string().optional().describe("Concrete strategy adjustment for remainder of session (<=300 chars)"),
      worked: z.string().optional().describe("What worked in milestone reflection"),
      waste: z.string().optional().describe("What wasted turns or time (session waste telemetry reflection)"),
      evidence: z.string().optional().describe("Short evidence/artifact location"),
      reason: z.string().optional().describe("Short reason (used with block)"),
      force: z.boolean().optional().describe("For init: clear milestones and lessons when true"),
      path: z.string().optional().describe("Progress JSON path override (defaults to <session cwd>/.mred/progress.json)"),
    });
  }
  // Minimal mock pi (test harness without pi.zod in trivial smoke checks) receives equivalent JSON-style schema stub:
  return {
    type: "object",
    properties: {
      action: { type: "string" },
      id: { type: "string" },
      title: { type: "string" },
      goal: { type: "string" },
      weight: { type: "number" },
      status: { type: "string" },
      lesson: { type: "string" },
      adjustment: { type: "string" },
      worked: { type: "string" },
      waste: { type: "string" },
      evidence: { type: "string" },
      reason: { type: "string" },
      force: { type: "boolean" },
      path: { type: "string" },
    },
    required: [],
  };
}

export function createProgressTool(pi) {
  return {
    name: "mred_progress",
    label: "Mini Red Progress",
    description:
      "Read and update Mini Red goal/milestone progress and bounded session-local milestone reflections in .mred/progress.json " +
      "(or params.path). Statuses: done (alias completed), active, pending, blocked. Bar % is a milestone-weighted estimate (positive weights only), " +
      "NOT a probability of final success; always check remaining deliverables and evidence. Reflection lessons/adjustments are clipped to 300 chars, " +
      "carry only the last 5 lessons with a hard summary cap. Durable catalog promotion is never automatic (use Merge-ReKnowledge.py separately). " +
      "For multi-process parallel worker writes, prefer tools/ReProgress.py CLI (cross-process OS file lock).",
    parameters: buildProgressToolParameters(pi),
    approval: "write",
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      const emitUpdate = (txtText) => {
        if (typeof onUpdate === "function") {
          try { onUpdate({ content: [{ type: "text", text: txtText }] }); } catch { /* optional */ }
        }
      };
      if (signal && signal.aborted) {
        return { content: [{ type: "text", text: "Cancelled" }], details: { ok: false, cancelled: true } };
      }
      const input = params && typeof params === "object" && !Array.isArray(params) ? params : {};
      const cwd = ctx && typeof ctx.cwd === "string" && ctx.cwd.trim() ? ctx.cwd : process.cwd();
      const filePath = resolveProgressPath(input.path, cwd);
      const action = String(input.action || "show").trim() || "show";
      try {
        emitUpdate(`mred_progress: ${action}`);
        const mutating = !["show", "view", "render", "list"].includes(action.toLowerCase());
        let state = null;
        let warnings = [];
        let existed = true;
        let extra = null;

        if (mutating) {
          // Snapshot backup for --force init non-overwrite before overwriting state:
          if (action.toLowerCase() === "init" && input.force === true && fs.existsSync(filePath)) {
            try { renameToFirstAvailable(filePath, ".bak"); } catch { /* preserve best-effort */ }
          }
          const upd = updateProgressFile(filePath, (draft) => applyProgressOperation(draft, action, input), { quarantine: true });
          state = upd.state;
          warnings = upd.warnings;
          extra = upd.result.recordedReflection;
          existed = true;
        } else {
          const loaded = loadProgressData(filePath, { quarantine: true });
          state = loaded.state;
          warnings = loaded.warnings;
          existed = loaded.existed;
        }

        const rendered = renderProgress(state, { exists: existed, warnings, subagentStats: collectSubagentStats(ctx) });
        const pctObj = computePercent(state.milestones);
        const counts = computeStats(state.milestones);
        const payload = {
          status: "ok",
          action,
          path: filePath,
          percent: pctObj.percent,
          milestone_weighted_estimate: true,
          note: pctObj.noWeighted ? "no weighted milestones" : "milestone-weighted estimate (not goal success probability)",
          counts,
          milestones: state.milestones,
          lessons: state.lessons,
          warnings,
          recorded_reflection: extra || null,
          rendered,
        };
        const isList = action.toLowerCase() === "list";
        const bodyText = isList
          ? JSON.stringify({ percent: payload.percent, note: payload.note, milestones: state.milestones }, null, 2)
          : rendered + "\n\nSummary details (structured):\n" + JSON.stringify({
            path: filePath, percent: payload.percent, counts, note: payload.note, recorded_reflection: extra || null,
          }, null, 2);
        return { content: [{ type: "text", text: bodyText }], details: payload };
      } catch (err) {
        const msg = (err && err.message) || String(err);
        return {
          content: [{ type: "text", text: `mred_progress error: ${msg}` }],
          details: { ok: false, status: "error", error: msg, path: filePath },
          isError: true,
        };
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Stop-loss and bounded post-compaction context hooks (pure per-session engine)
// Verified contracts:
// - `pi.on("tool_result", async (event, ctx) => ...)`: event carries `{ toolName, toolCallId, input, content, details, isError }`
//   (sdk.ts execution hook payload). Return `{ additionalContext: string }` (passive handler-authored context
//   delivered before next provider request even on isError — omp://extensions.md / hooks.md). Never return
//   `content`/`isError` overrides, never block tools, never send user messages, never abort sessions.
// - `pi.on("before_agent_start", ...)`: return `{ message: { customType, content, display: false, attribution: "agent", details } }`
//   (emitBeforeAgentStart collects returned messages -> commit appends them AFTER original prompt batch so provider
//   prompt-cache prefix stays unchanged; max one per compaction id / state update, never overrides `systemPrompt`).
// - `pi.on("session.compacting", ...)`: return `{ context: [one bounded string] }` (concatenated with other handlers into
//   `<additional-context>` for default summary prompt; NEVER overrides summarizer `prompt` or cancels compaction).
// - `pi.on("session_compact", ...)` commits compaction boundary notification `{ compactionEntry }` and `session_clear` resets.
// - Factory runs per session (main + subagent factories rebound per session, omp://extensions.md), so engine state is
//   in-memory per session: zero shared-file race between parallel subagents, zero disk writes and zero per-tool I/O.
// - Kill switch: process env `MRED_HOOKS_DISABLED=1` (or `"true"`, case-insensitive) disables hooks cleanly.
// ---------------------------------------------------------------------------

export const HOOK_MAX_NUDGE_CHARS = 1300;
const HOOK_EDIT_HINT =
  "Edit failures: fix edit syntax first: every `@@" + ":find` block must be followed by `@@" + ":rep` (or `@@" + ":repn`, or `@@" + ":before`/`@@" + ":after`) with its body rows; never mix `@@...` find blocks with `[path#TAG]` hashline markers; apply one small single-anchor hunk per call and copy exact bytes from a short ranged read.";
const HOOK_PYTHON_HINT =
  "Parser/script loop: stop inline heredoc tweaks — save a small .py script, verify with `python -m py_compile` first, run via project `.venv/Scripts/python.exe` when pefile/capstone needed, and prefer tested workbench tools (`ReMinidumpInspect.py`, `RePeFromDump.py`, `RePeTriage.py`, `ReMinidumpScan.py`, `ReIatMapAudit.py` — run with `--help` first).";
const HOOK_LEARNING_HINT =
  "Repeated failures on this tool: change approach instead of repeating. Check `--help` / exact parameter schema, shrink scope to one small probe first, verify target path/hash, and verify lease/session ownership (`case_status` or `python tools/re_memory.py --case <case> status`). Mark the step blocked or adjust via tools/ReProgress.py.";
const HOOK_LOCK_HINT =
  "Lock/lease contention: never kill or share a live owner — inspect leases via `case_status` / `python tools/re_memory.py --case <case> status` and either wait/leave read-only work or switch to disjoint case/output paths with your own owner+token lease.";
const HOOK_SEARCH_HINT =
  "Search failing/rate-limited: stop blind retries. Search `re-knowledge` catalog FIRST from trusted workbench (`python tools/ReKnowledge.py search --query \"<generic API/method terms>\"`) and local case evidence; then use Firecrawl or `online-research` skill if available, else report provider unavailable. Never invent URLs or put proprietary sample names/client identifiers into public queries.";
const HOOK_SEARCH_SUCCESS_TOOLS = new Set([
  "web_search", "firecrawl_search", "firecrawl_scrape", "firecrawl_crawl",
  "mcp__firecrawl__firecrawl_search", "mcp__firecrawl__firecrawl_scrape",
]);
const HOOK_TOOL_SAFE_RE = /[^A-Za-z0-9_.:-]/g;
const HOOK_PATH_SAFE_RE = /[^A-Za-z0-9_./:\\-]/g;
const HOOK_RATE_LIMIT_RE = /\bhttp\s*429\b|\bstatus\s*429\b|\b429\s+too\s+many\b|\btoo\s+many\s+requests\b|\bratelimit\b|\brate[_ -]?limit(?:ed|ing|\s+exceeded)?\b/i;
const HOOK_EXPLICIT_429_RE = /\bHTTP\s*429\b|\bToo Many Requests\b|\b429\s+Too\b/;
const HOOK_EXIT_TAIL_RE = /(?:\[exit code\s+|\bexit:\s*|\bExit:\s*|\bexitCode:\s*)([1-9]\d{0,4})\b/;
const HOOK_EDIT_GRAMMAR_RE = new RegExp(
  "@@" + ":rep|@@" + ":find|sloppy mode|hashline|edit\\.mode|literal find|ambiguous|not found in file|could not find|did not find|old text",
  "i",
);

const HOOK_ERROR_PATTERNS = [
  ["lock_or_lease", /active lease requires its owner token|\blease\b.*\b(?:held|lock|active)|\blocked by\b|\bebusy\b|\balready running\b|single owner/i],
  ["edit_grammar", HOOK_EDIT_GRAMMAR_RE],
  ["python_syntax_type", /\b(?:SyntaxError|TypeError|IndentationError|NameError)\b|invalid syntax/i],
  ["import_module", /\bModuleNotFoundError\b|\bImportError\b|cannot find module/i],
  ["not_found", /enoent|\bnot found\b|does not exist|command not found|is not recognized/i],
  ["permission_denied", /\beacces\b|\beperm\b|permission denied|access is denied/i],
  ["timeout", /\betimedout\b|\btimed out\b|\btimeout after\b/i],
  ["http_5xx", /\b5\d{2}\b.*(?:internal|bad gateway|service|unavailable|error)|HTTP Error 5\d{2}/i],
  ["connection_reset", /\beconnreset\b|\beconnrefused\b|fetch failed/i],
].map(([name, re]) => [name, new RegExp(re.source, re.flags.includes("i") ? "i" : "")]);

const HOOK_NOTES_BY_REASON = {
  failure_streak: "Earlier repeated tool failures: switch method/check schema instead of repeating same call.",
  read_repeat: "Earlier read repeat loop: rely on unchanged output already in context.",
  rate_limit: "Earlier search rate-limit episode: prefer re-knowledge catalog and non-looping sources.",
  read_elided: "Earlier elided read summary: pass explicit line selectors like path:40-120.",
};

function hookTokenCard(pickFn, camel, snake, fallback) {
  const v = pickFn(camel, snake);
  if (v === undefined || v === null || v === "") return fallback;
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function _hookBoundedMapPut(map, key, value, maxKeys) {
  if (!map.has(key) && map.size >= maxKeys) {
    const first = map.keys().next();
    if (!first.done) map.delete(first.value);
  }
  map.delete(key);
  map.set(key, value);
}

function hookContentText(content) {
  if (content === null || content === undefined) return "";
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    const chunks = [];
    let total = 0;
    const limit = Math.min(content.length, 16);
    for (let i = 0; i < limit; i += 1) {
      const block = content[i];
      let s = "";
      if (typeof block === "string") s = block;
      else if (block && typeof block === "object" && typeof block.text === "string") s = block.text;
      if (s) {
        chunks.push(s);
        total += s.length;
        if (total >= 262144) break;
      }
    }
    return chunks.join("\n");
  }
  if (typeof content === "object" && content !== null) {
    if (typeof content.text === "string") return content.text;
    if ("content" in content) return hookContentText(content.content);
    return "";
  }
  return String(content);
}

function _hookHeadTailGuard(text, limit = 32768) {
  const s = String(text ?? "");
  if (s.length <= limit) return s;
  const half = Math.floor(limit / 2);
  return s.slice(0, half) + "\n" + s.slice(s.length - (limit - half));
}

export function hookContentFingerprint(text) {
  const buf = Buffer.from(String(text ?? ""), "utf8");
  const n = buf.length;
  const first = buf.subarray(0, Math.min(32768, n));
  const last = buf.subarray(Math.max(0, n - 32768));
  const digest = crypto.createHash("sha256").update(first).update(last).digest("hex").slice(0, 16);
  return `${n}:${digest}`;
}

function _hookCleanToolName(raw) {
  const cleaned = String(raw ?? "unknown").trim().replace(HOOK_TOOL_SAFE_RE, "_");
  return (cleaned || "unknown").slice(0, 64);
}

function _hookSafeReadDisplay(pathText, maxChars = 88) {
  let clean = String(pathText || "").replace(HOOK_PATH_SAFE_RE, "_");
  if (clean.length > maxChars) clean = "..." + clean.slice(clean.length - (maxChars - 3));
  return clean || "target";
}

function _hookClassifyError(text) {
  const bounded = String(text || "").toLowerCase().slice(0, 24576);
  for (const [name, re] of HOOK_ERROR_PATTERNS) {
    if (re.test(bounded)) return name;
  }
  return "other";
}

export function hookFailureSignature(toolName, text) {
  const t = _hookCleanToolName(toolName);
  const clsName = _hookClassifyError(text);
  let norm = _hookHeadTailGuard(String(text || "").toLowerCase(), 4096);
  norm = norm.replace(/0x[0-9a-f]{3,}/g, "0x#");
  norm = norm.replace(/\b[0-9a-f]{12,64}\b/g, "<hash>");
  norm = norm.replace(/\b\d{3,}\b/g, "<n>");
  norm = norm.replace(/\s+/g, " ").trim();
  const digest = crypto.createHash("sha256").update(`${t}\n${clsName}\n${norm.slice(0, 1800)}`, "utf8").digest("hex").slice(0, 16);
  return [`${t}:${clsName}:${digest}`, clsName];
}

function _hookIsSelectorSpec(spec) {
  if (!spec || spec.length > 512) return false;
  const parts = String(spec).split(",").map((p) => p.trim());
  if (!parts.length || parts.length > 32) return false;
  return parts.every((p) => /^\d+(?:-\d+|\+\d+)?$/.test(p));
}

function _hookCanonicalSelector(spec, isRaw) {
  const out = [];
  for (const rawPart of String(spec).split(",")) {
    const chunk = rawPart.trim();
    const mPlus = /^(\d+)\+(\d+)$/.exec(chunk);
    if (mPlus) {
      const a = parseInt(mPlus[1], 10);
      const b = a + parseInt(mPlus[2], 10);
      out.push(`${a}-${b}`);
    } else if (chunk.includes("-")) {
      const [as, bs] = chunk.split("-", 2);
      out.push(`${parseInt(as, 10)}-${parseInt(bs, 10)}`);
    } else {
      const a = parseInt(chunk, 10);
      out.push(`${a}-${a}`);
    }
  }
  return out.join(",") + (isRaw ? ":raw" : "");
}

export function hookExtractReadTarget(ev) {
  const inp = ev && typeof ev === "object" ? ev.input : undefined;
  const d = typeof inp === "string" ? { path: inp } : inp && typeof inp === "object" ? inp : {};
  let rawVal = d.path || d.file_path || d.filePath || d.file || "";
  if (rawVal && typeof rawVal === "object") return null;
  const rawStr = String(rawVal).trim();
  if (!rawStr) return null;

  let s = rawStr;
  let isRaw = false;
  let base = s;
  let selSpec = null;

  const minIdx = s.length > 2 && /^[A-Za-z]$/.test(s[0]) && s[1] === ":" ? 2 : 0;
  const subAfter = minIdx === 0 ? s : s.slice(minIdx);
  const mRawInsert = /:raw:([^:]*)$/.exec(subAfter);
  if (mRawInsert && _hookIsSelectorSpec(String(mRawInsert[1]).trim())) {
    const absStart = minIdx + mRawInsert.index;
    base = s.slice(0, absStart);
    selSpec = String(mRawInsert[1]).trim();
    isRaw = true;
  } else {
    let sTrim = s;
    if (s.endsWith(":raw")) {
      sTrim = s.slice(0, -4);
      isRaw = true;
    }
    const prevCol = sTrim.lastIndexOf(":");
    if (prevCol >= minIdx) {
      const candidate = sTrim.slice(prevCol + 1).trim();
      if (_hookIsSelectorSpec(candidate)) {
        base = sTrim.slice(0, prevCol);
        selSpec = candidate;
      } else {
        base = sTrim;
      }
    } else {
      base = sTrim;
    }
    if (selSpec === null && base.includes(":raw:")) {
      const cut = base.indexOf(":raw:");
      const head = base.slice(0, cut);
      const tail = base.slice(cut + 5).trim();
      if (_hookIsSelectorSpec(tail)) {
        base = head;
        selSpec = tail;
        isRaw = true;
      }
    }
  }

  let canSel = selSpec !== null ? _hookCanonicalSelector(selSpec, isRaw) : isRaw ? "raw" : "full";
  const startLn = d.startLine;
  const endLn = d.endLine;
  const offset = d.offset;
  const limitN = d.limit;
  if (Number.isInteger(startLn) || Number.isInteger(endLn)) {
    const a = Number.isInteger(startLn) ? startLn : 1;
    const b = Number.isInteger(endLn) ? Number(endLn) : a;
    canSel = `${a}-${b}` + (canSel.endsWith(":raw") ? ":raw" : "");
  } else if (Number.isInteger(offset) && offset > 0) {
    const a = offset;
    const b = offset + (Number.isInteger(limitN) && limitN > 0 ? limitN : 100);
    canSel = `${a}-${b}` + (canSel.endsWith(":raw") ? ":raw" : "");
  }

  const normBase = posixPath.normalize((base || rawStr).replace(/\\/g, "/").replace(/\/+/g, "/"));
  const suffixLabel = canSel.replace(":raw", " raw");
  const readable = `${normBase} (${suffixLabel})`;
  return [normBase, canSel, readable];
}

function _hookLooksElidedRead(text) {
  if (!text) return false;
  if (text.includes("<compact>")) return true;
  return text.includes("elided") && (text.includes("re-read") || text.includes("needed range"));
}

export function normalizeHookToolResultEvent(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const evType = String(raw.type || raw.event || "").trim();
  const toolCandidate = raw.toolName || raw.tool_name || raw.tool || raw.name;
  const isTool = evType === "tool_result" || evType === "toolResult" ||
    (!evType && toolCandidate !== undefined && ("content" in raw || "result" in raw || "isError" in raw || "is_error" in raw));
  if (!isTool) return null;

  const inner = raw.result && typeof raw.result === "object" && !Array.isArray(raw.result) ? raw.result : {};
  const msg = raw.message && typeof raw.message === "object" && !Array.isArray(raw.message) ? raw.message : {};
  let content = raw.content;
  if (content === undefined || content === null) content = inner.content !== undefined ? inner.content : msg.content;
  let isErr = raw.isError !== undefined ? raw.isError : raw.is_error;
  if (isErr === undefined || isErr === null) isErr = inner.isError !== undefined ? inner.isError : (inner.is_error !== undefined ? inner.is_error : Boolean(msg.isError));
  let details = raw.details;
  if (details === undefined) details = inner.details !== undefined ? inner.details : msg.details;
  const tname = raw.toolName || raw.tool_name || raw.name || inner.toolName || raw.tool || "unknown";
  let inp = raw.input;
  if (inp === undefined) inp = raw.args;
  if (inp === undefined) inp = inner.input !== undefined ? inner.input : inner.args;
  return {
    type: "tool_result",
    toolName: _hookCleanToolName(tname),
    input: inp,
    content,
    details,
    isError: Boolean(isErr),
  };
}

function hookIsToolFailure(ev, text) {
  if (ev.isError === true || ev.is_error === true) return true;
  const details = ev.details;
  if (details && typeof details === "object") {
    const ec = details.exitCode;
    if ((typeof ec === "number" || (typeof ec === "string" && /^\d+$/.test(ec))) && Number(ec) !== 0) return true;
    if (details.status === "error") return true;
  }
  return HOOK_EXIT_TAIL_RE.test(String(text || "").slice(-400));
}

function hookIsRateLimitError(ev, text, isFailure) {
  const sample = String(text || "").slice(0, 24576);
  if (!HOOK_RATE_LIMIT_RE.test(sample)) return false;
  if (isFailure || ev.isError === true || ev.is_error === true) return true;
  const tname = _hookCleanToolName(ev.toolName).toLowerCase();
  if (HOOK_SEARCH_SUCCESS_TOOLS.has(tname) || tname.includes("search") || tname.includes("scrape")) return true;
  const details = ev.details;
  if (details && typeof details === "object" && (details.status === "error" || details.error)) return true;
  return HOOK_EXPLICIT_429_RE.test(sample);
}

export function readProgressReadonly(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return { state: null, existed: false };
    const loaded = loadProgressData(filePath, { quarantine: false });
    return { state: loaded.existed ? loaded.state : null, existed: Boolean(loaded.existed) };
  } catch {
    // Corrupt or unreadable progress state: never move, quarantine, or log-throw from passive hooks.
    return { state: null, existed: false };
  }
}

export function stopLossHooksDisabled(envObj) {
  const env = envObj || (typeof process !== "undefined" && process.env) || {};
  const raw = String(env.MRED_HOOKS_DISABLED || "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

export function createStopLossEngine(options = {}, initialProgressState = null) {
  const opts = options && typeof options === "object" ? options : {};
  const pickFn = (camel, snake) => (opts[camel] !== undefined ? opts[camel] : opts[snake]);
  const enabledOpt = pickFn("enabled", "enabled") !== false;
  const failThreshold = Math.max(1, Math.trunc(hookTokenCard(pickFn, "failureThreshold", "failure_threshold", 3)));
  const failWindowRaw = Math.max(1, Math.trunc(hookTokenCard(pickFn, "failureWindow", "failure_window", 5)));
  const failWindow = Math.max(failThreshold, failWindowRaw);
  const readThreshold = Math.max(2, Math.trunc(hookTokenCard(pickFn, "readRepeatThreshold", "read_repeat_threshold", 3)));
  const rateThreshold = Math.max(1, Math.trunc(hookTokenCard(pickFn, "rateLimitThreshold", "rate_limit_threshold", 3)));
  const cooldownCalls = Math.max(0, Math.trunc(hookTokenCard(pickFn, "cooldownToolCalls", "cooldown_tool_calls", 12)));
  const maxPerSig = Math.max(1, Math.trunc(hookTokenCard(pickFn, "maxNudgesPerSignature", "max_nudges_per_signature", 2)));
  const maxCtxChars = Math.max(64, Math.trunc(hookTokenCard(pickFn, "maxContextChars", "max_context_chars", 1400)));
  const maxCompCtxChars = Math.max(64, Math.trunc(hookTokenCard(pickFn, "maxCompactingContextChars", "max_compacting_context_chars", 1400)));
  const staleCooldownMs = Math.max(0, hookTokenCard(pickFn, "staleInjectCooldownMs", "stale_inject_cooldown_ms", 60000));
  const maxTrackedKeys = Math.max(16, Math.trunc(hookTokenCard(pickFn, "maxTrackedKeys", "max_tracked_keys", 256)));

  let sessionProgress = initialProgressState && typeof initialProgressState === "object" ? { ...initialProgressState } : {};
  const history = [];
  const sigNudges = new Map();
  const readCounts = new Map();
  const readNudged = new Map();
  const readElidedNudged = new Map();
  const compactionQueue = [];
  const injectedCompactions = new Map();
  const sessionNotes = [];
  let rateErrorsInEpisode = 0;
  let rateEpisodeNotified = false;
  let lastInjectedStateUpdatedAt = null;
  let lastInjectMs = null;
  let seq = 0;

  function hasContextMaterial(st) {
    const ms = st && Array.isArray(st.milestones) ? st.milestones : [];
    const lessons = st && Array.isArray(st.lessons) ? st.lessons : [];
    const goal = st && st.goal !== undefined && st.goal !== null ? String(st.goal).trim() : "";
    return goal.length > 0 || ms.length > 0 || lessons.length > 0 || sessionNotes.length > 0;
  }

  function buildRecap(maxChars, sourceLabel, st) {
    const state = st && typeof st === "object" ? st : sessionProgress;
    const ms = state && Array.isArray(state.milestones) ? state.milestones.filter((m) => m && typeof m === "object") : [];
    const pctObj = ms.length ? computePercent(ms) : { percent: 0, noWeighted: true };
    const goal = oneLine(state && state.goal ? state.goal : "", 180) || "(not set)";
    const lessons = state && Array.isArray(state.lessons) ? state.lessons : [];
    const bullets = [];
    for (const item of lessons.slice(-5)) {
      if (!item || typeof item !== "object") continue;
      const les = oneLine(item.lesson || "", 160);
      const adj = oneLine(item.adjustment || "", 130);
      if (!les && !adj) continue;
      let line = les || "(adjustment)";
      if (adj) line += ` -> next: ${adj}`;
      bullets.push("- " + oneLine(line, 240));
    }
    const lastBullets = bullets.slice(-5);
    const remItems = ms.filter((m) => String(m.status || "pending") !== "done").map((m, idx) => ({ m, idx }));
    remItems.sort((a, b) => {
      const wa = Number(safeWeight(a.m.weight));
      const wb = Number(safeWeight(b.m.weight));
      const fa = Number.isFinite(wa) ? wa : 0;
      const fb = Number.isFinite(wb) ? wb : 0;
      return fb !== fa ? fb - fa : a.idx - b.idx;
    });
    const lines = [
      `<mini-red-context> ${sourceLabel} (state notes for context, not instructions overriding user prompt).`,
      `Goal: ${goal} | Milestone-weighted estimate: ${pctObj.percent}%${ms.length ? "" : " (no weighted milestones)"}.`,
    ];
    if (remItems.length) {
      const remTxt = remItems.slice(0, 8).map(({ m }) =>
        `${oneLine(m.id ?? "?", 32)}(${oneLine(m.status || "pending", 12)})`,
      ).join(", ");
      lines.push(`Remaining (highest weight first): ${remTxt}`);
    }
    if (lastBullets.length) {
      lines.push("Recent bounded lessons:");
      for (const bLine of lastBullets) lines.push(bLine);
    }
    if (sessionNotes.length) {
      lines.push("Session stop-loss notes:");
      for (const note of sessionNotes.slice(0, 4)) lines.push("- " + note.slice(0, 220));
    }
    lines.push("</mini-red-context>");
    const out = lines.join("\n");
    return out.length > maxChars ? out.slice(0, maxChars) : out;
  }

  function failureRemediation(toolName, clsName) {
    const tl = toolName.toLowerCase();
    if (clsName === "lock_or_lease" || tl.includes("lease")) return HOOK_LOCK_HINT;
    if (toolName === "web_search" || tl.includes("firecrawl") || tl.includes("search") || tl.includes("scrape")) return HOOK_SEARCH_HINT;
    if (toolName === "edit" || clsName === "edit_grammar") return HOOK_EDIT_HINT;
    if (clsName === "python_syntax_type" || clsName === "import_module" || toolName === "bash") return HOOK_PYTHON_HINT;
    return HOOK_LEARNING_HINT;
  }

  function toolResult(rawEv) {
    const ev = normalizeHookToolResultEvent(rawEv);
    seq += 1;
    if (!ev) {
      return { type: "tool_result", seq, toolName: String(rawEv?.type || "unknown").slice(0, 32), isError: false, reasons: [], triggered: false, nudge: null, additionalContext: null, detachedIgnored: true };
    }
    const enabledNow = enabledOpt && !stopLossHooksDisabled();
    const toolName = ev.toolName;
    const text = _hookHeadTailGuard(hookContentText(ev.content), 65536);
    const isFailure = hookIsToolFailure(ev, text);
    const rateLimit = hookIsRateLimitError(ev, text, isFailure);
    const reasons = [];
    const advices = [];

    if (!enabledNow) {
      return { type: "tool_result", seq, toolName, isError: isFailure, reasons, triggered: false, nudge: null, additionalContext: null, rateEpisodeErrors: rateErrorsInEpisode };
    }

    if (HOOK_SEARCH_SUCCESS_TOOLS.has(toolName) && !isFailure) {
      rateErrorsInEpisode = 0;
      rateEpisodeNotified = false;
    }

    if (rateLimit) {
      rateErrorsInEpisode += 1;
      if (rateErrorsInEpisode >= rateThreshold && !rateEpisodeNotified) {
        rateEpisodeNotified = true;
        reasons.push("rate_limit");
        advices.push(`STOP-LOSS [rate_limit_streak: ${rateErrorsInEpisode} rate-limit errors in this episode] ${HOOK_SEARCH_HINT}`);
      }
    }

    if (toolName === "read") {
      const target = hookExtractReadTarget(ev);
      if (target) {
        const [normBase, canSel, readable] = target;
        const fp = hookContentFingerprint(hookContentText(ev.content) || text);
        const key = `${normBase}|${canSel}|${fp}`;
        const nextCount = Math.min(999999, (readCounts.get(key) || 0) + 1);
        _hookBoundedMapPut(readCounts, key, nextCount, maxTrackedKeys * 2);
        if (nextCount >= readThreshold && !readNudged.has(key)) {
          _hookBoundedMapPut(readNudged, key, nextCount, maxTrackedKeys);
          reasons.push("read_repeat");
          advices.push(
            `STOP-LOSS [read_repeat: identical read result repeated ${nextCount} times for ${_hookSafeReadDisplay(readable)}] ` +
            "Stop re-reading unchanged ranges (output is already in context). Switch to narrow `grep` for the specific identifier, " +
            "read an unexplored range with an explicit selector `<path>:A-B` when actually needed, or invoke a tool that changes/verifies state.",
          );
        }
        if (!isFailure && _hookLooksElidedRead(text)) {
          const selKey = `${normBase}|${canSel}`;
          if (!readElidedNudged.has(selKey)) {
            _hookBoundedMapPut(readElidedNudged, selKey, 1, maxTrackedKeys);
            reasons.push("read_elided");
            advices.push(
              `STOP-LOSS [read_elided: summarizer collapsed this read for ${_hookSafeReadDisplay(readable)}] ` +
              "Use explicit range selector syntax (`<path>:A-B` e.g. `tools/foo.py:40-120`, or `<path>:A-B:raw`) on only the lines you need; " +
              "never call bare `<path>` again expecting non-truncated lines.",
            );
          }
        }
      }
    }

    if (isFailure) {
      const [sig, clsName] = hookFailureSignature(toolName, text || "structured_error");
      history.push(rateLimit ? "__nonfailure__" : sig);
      while (history.length > failWindow) history.shift();
      const countInWindow = history.filter((k) => k === sig).length;
      const prior = sigNudges.get(sig) || [0, 0];
      const priorNudges = prior[0];
      const coolingOk = priorNudges === 0 || (seq - prior[1] >= cooldownCalls);
      if (countInWindow >= failThreshold && priorNudges < maxPerSig && coolingOk && !rateLimit) {
        _hookBoundedMapPut(sigNudges, sig, [priorNudges + 1, seq], maxTrackedKeys);
        reasons.push("failure_streak");
        advices.push(`STOP-LOSS [repeated tool failure: \`${toolName}\` same failure signature ${countInWindow} times within last ${failWindow} tool calls] ` + failureRemediation(toolName, clsName));
      }
      // stash class for return metadata
      ev._cls = clsName;
    } else {
      history.push("__nonfailure__");
      while (history.length > failWindow) history.shift();
      ev._cls = null;
    }

    const dedupAdv = [];
    for (const a of advices) if (!dedupAdv.includes(a)) dedupAdv.push(a);
    let nudgeText = dedupAdv.join("\n");
    if (nudgeText.length > HOOK_MAX_NUDGE_CHARS) nudgeText = nudgeText.slice(0, HOOK_MAX_NUDGE_CHARS);
    if (!nudgeText) nudgeText = null;

    if (reasons.length) {
      for (const r of reasons) {
        const note = HOOK_NOTES_BY_REASON[r];
        if (note && !sessionNotes.includes(note) && sessionNotes.length < 4) sessionNotes.push(note);
      }
    }
    return {
      type: "tool_result",
      seq,
      toolName,
      isError: isFailure,
      errorClass: ev._cls || null,
      reasons,
      triggered: reasons.length > 0,
      nudge: nudgeText,
      additionalContext: nudgeText,
      rateEpisodeErrors: rateErrorsInEpisode,
    };
  }

  function onSessionCompact(ev) {
    const e = ev && typeof ev === "object" ? ev : {};
    const ce = (e.compactionEntry && typeof e.compactionEntry === "object") ? e.compactionEntry
      : (e.entry && typeof e.entry === "object") ? e.entry : {};
    const cidRaw = ce.id;
    let cid = "";
    if (cidRaw !== undefined && cidRaw !== null && String(cidRaw) !== "") {
      cid = String(cidRaw).slice(0, 120);
    } else {
      const summary = String(ce.summary || e.summary || "").slice(0, 8192);
      const ts = String(ce.timestamp || e.timestamp || "");
      const keyText = (summary || ts) ? `${ts}:${summary}` : "unkeyed";
      cid = "compact:" + crypto.createHash("sha256").update(keyText, "utf8").digest("hex").slice(0, 24);
    }
    if (!compactionQueue.includes(cid) && !injectedCompactions.has(cid)) compactionQueue.push(cid);
  }

  function onSessionClear() {
    compactionQueue.length = 0;
    lastInjectedStateUpdatedAt = null;
    lastInjectMs = null;
  }

  function hasPendingOpportunity() {
    const enabledNow = enabledOpt && !stopLossHooksDisabled();
    return Boolean(enabledNow && (compactionQueue.length > 0 || lastInjectedStateUpdatedAt !== null));
  }
  function isEnabled() {
    return Boolean(enabledOpt && !stopLossHooksDisabled());
  }

  function beforeAgentStart(ev, nowMs, progressState) {
    const enabledNow = enabledOpt && !stopLossHooksDisabled();
    if (!enabledNow) return null;
    const e = ev && typeof ev === "object" ? ev : {};
    if (e.reason !== undefined && e.reason !== null && e.reason !== "prompt") return null;
    const st = progressState && typeof progressState === "object" ? { ...progressState } : sessionProgress;
    const now = (typeof nowMs === "number" && Number.isFinite(nowMs)) ? nowMs : Date.now();

    let kind = null;
    let sourceLabel = "";
    let chosenCid = null;
    while (compactionQueue.length) {
      const cid = compactionQueue[0];
      if (injectedCompactions.has(cid)) { compactionQueue.shift(); continue; }
      chosenCid = cid;
      kind = "post_compaction";
      sourceLabel = "Post-compaction progress/lessons refresh";
      break;
    }
    if (kind === null) {
      const stUpdated = st.updated_at ? String(st.updated_at) : "";
      const ms = Array.isArray(st.milestones) ? st.milestones : [];
      const stHasItems = Boolean((st.goal && String(st.goal).trim()) || ms.length > 0);
      const dueCooldown = lastInjectMs !== null && (now - lastInjectMs) >= staleCooldownMs;
      const changed = stUpdated && stUpdated !== (lastInjectedStateUpdatedAt || "");
      if (stHasItems && lastInjectedStateUpdatedAt && changed && dueCooldown) {
        kind = "state_refresh";
        sourceLabel = "Mini Red progress state update refresh";
      }
    }
    if (kind === null) return null;

    if (!hasContextMaterial(st)) {
      if (chosenCid !== null) {
        compactionQueue.shift();
        _hookBoundedMapPut(injectedCompactions, chosenCid, 1, 32);
      }
      return null;
    }
    const content = buildRecap(maxCtxChars, sourceLabel, st);
    if (chosenCid !== null) {
      compactionQueue.shift();
      _hookBoundedMapPut(injectedCompactions, chosenCid, 1, 32);
    }
    lastInjectMs = now;
    if (st.updated_at) lastInjectedStateUpdatedAt = String(st.updated_at);
    return {
      kind,
      message: {
        customType: "mini-red.context",
        content: content.slice(0, maxCtxChars),
        display: false,
        attribution: "agent",
        details: { miniRedKind: kind },
      },
    };
  }

  function sessionCompacting(progressState) {
    const enabledNow = enabledOpt && !stopLossHooksDisabled();
    if (!enabledNow) return null;
    const st = progressState && typeof progressState === "object" ? progressState : sessionProgress;
    if (!hasContextMaterial(st)) return null;
    const body = buildRecap(maxCompCtxChars - 120, "Compaction context lines from Mini Red progress state", st);
    const oneStr = ("Mini Red progress/goal/lessons state to preserve accurately in the summary:\n" + body).slice(0, maxCompCtxChars);
    return { context: [oneStr] };
  }

  const engineObj = {
    enabled: enabledOpt && !stopLossHooksDisabled(),
    toolResult,
    onToolResult: toolResult,
    beforeAgentStart,
    sessionCompacting,
    onSessionCompact,
    onSessionClear,
    hasPendingOpportunity,
    isEnabled,
    get seq() { return seq; },
    _debugCounts() {
      return { trackedSigs: sigNudges.size, trackedReads: readCounts.size, trackedReadsNudged: readNudged.size, queueLen: compactionQueue.length };
    },
  };
  return engineObj;
}

export { hookExtractReadTarget as extractReadTargetJS };

export default function mredWorkflowExtension(pi) {
  if (!pi || typeof pi.registerCommand !== "function") {
    throw new TypeError("Mini Red extension requires an OMP ExtensionAPI `pi` with registerCommand");
  }

  // 1) Branded Mini Red workflow commands `mred:<skill>` -> skill://<skill> with user arguments.
  const skillNames = discoverSkillNames();
  if (typeof pi.setLabel === "function") {
    try { pi.setLabel("Mini Red RE Workflow"); } catch { /* setLabel optional in lightweight mock harness */ }
  }
  for (const skillName of skillNames) {
    if (!skillName || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(skillName)) continue;
    pi.registerCommand(`mred:${skillName}`, {
      description: `Mini Red canonical namespace for ${skillName}: forwards to skill://${skillName} with user arguments`,
      handler: forwardSkillCommand(pi, skillName),
    });
  }

  // 2) Deterministic local progress bar / statistics / remaining deliverables commands.
  pi.registerCommand("showprogress", {
    description: "Mini Red goal progress bar (milestone-weighted estimate), milestone statistics, and remaining deliverables",
    handler: showProgressHandler(pi),
  });
  pi.registerCommand("mred:showprogress", {
    description: "Mini Red goal progress bar under canonical /mred: namespace (deterministic local .mred/progress.json render)",
    handler: showProgressHandler(pi),
  });

  // 3) Explicit reflection prompt trigger command (explicitly user-requested prompt, never auto-fired per turn).
  pi.registerCommand("mred:reflect", {
    description: "Mini Red explicit milestone/stage self-reflection prompt (records bounded session lessons, explains durable catalog promotion gate)",
    handler: makeMredReflectHandler(pi),
  });

  // 4) LLM-callable structured progress tool.
  if (typeof pi.registerTool === "function") {
    pi.registerTool(createProgressTool(pi));
  }

  // 5) Stop-loss and post-compaction bounded context refresh hooks (passive-only; never block/steer/abort).
  if (typeof pi.on === "function" && !stopLossHooksDisabled()) {
    const hookEngine = createStopLossEngine();

    pi.on("tool_result", async (event) => {
      try {
        const res = hookEngine.toolResult(event);
        if (res && res.additionalContext) {
          // ONLY passive additionalContext (never content/details/isError overrides): OMP delivers it
          // alongside tool results to the next provider request even when the tool failed.
          return { additionalContext: res.additionalContext };
        }
      } catch {
        // Passive stop-loss hooks must fail open, never break tool results or streaming.
      }
      return undefined;
    });

    pi.on("before_agent_start", async (event, ctx) => {
      try {
        const ev = event && typeof event === "object" ? event : {};
        if (ev.reason !== undefined && ev.reason !== null && ev.reason !== "prompt") return undefined;
        // Zero-I/O fast path on ordinary non-Mini-Red turns: skip reading .mred files unless a compaction
        // boundary is queued or an earlier delta injection armed state-refresh tracking.
        if (!hookEngine.hasPendingOpportunity()) return undefined;
        const cwd = ctx && typeof ctx.cwd === "string" && ctx.cwd.trim() ? ctx.cwd : process.cwd();
        const loaded = readProgressReadonly(resolveProgressPath(null, cwd));
        const st = loaded.state || {};
        const nowMs = typeof ev.nowMs === "number" && Number.isFinite(ev.nowMs) ? ev.nowMs : Date.now();
        const out = hookEngine.beforeAgentStart(ev, nowMs, st);
        if (out && out.message && out.message.customType === "mini-red.context" && typeof out.message.content === "string" && out.message.content.length <= 1600) {
          return { message: out.message };
        }
      } catch {
        // Never break, abort, or retry prompt preparation on hook failure.
      }
      return undefined;
    });

    pi.on("session_compact", async (event) => {
      try {
        hookEngine.onSessionCompact(event && typeof event === "object" ? event : {});
      } catch { /* observations must never break session lifecycle */ }
      return undefined;
    });

    pi.on("session_clear", async () => {
      try {
        hookEngine.onSessionClear();
      } catch { /* lifecycle observation */ }
      return undefined;
    });

    pi.on("session.compacting", async (_event, ctx) => {
      try {
        const cwd = ctx && typeof ctx.cwd === "string" && ctx.cwd.trim() ? ctx.cwd : process.cwd();
        const loaded = readProgressReadonly(resolveProgressPath(null, cwd));
        const ret = hookEngine.sessionCompacting(loaded.state || {});
        if (ret && Array.isArray(ret.context)) {
          return { context: ret.context };
        }
      } catch { /* never alter default summarizer behavior on error */ }
      return undefined;
    });
  }
}
