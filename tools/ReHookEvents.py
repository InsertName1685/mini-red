#!/usr/bin/env python3
"""Pure deterministic stop-loss and bounded context-refresh engine for Mini Red hooks.

Mirrors the JS hook engine embedded in `extensions/mred.js` (export `createStopLossEngine`)
and powers `ReProgress.py --hook-events-json <file>`. Pure stdlib, offline, never calls model
prompts, never blocks tools, never aborts sessions, never writes files.

Event shapes accepted by `evaluate_events(events, progress_state=..., options=...)`:

- tool_result: `{type: "tool_result", toolName, input|args, content, details?, isError|is_error?}`.
    Also accepts recorded `result` envelopes. Failure when `isError`/`is_error` is true,
    `details.exitCode != 0`, `details.status == "error"`, or trailing `[exit code N]`/`Exit: N` != 0.
    * failure_streak: >=failure_threshold (3) results with the same normalized (tool, error class,
      stabilized error digest) within the last failure_window (5) tool results, and the current
      result fails with that signature. At most max_nudges_per_signature (2) nudges per signature
      per engine/session and cooldown_tool_calls (12) tool results between re-nudges.
    * read_repeat: identical `read` (normalized path, canonical selector, content hash of length +
      SHA-256(first 32 KiB + last 32 KiB)) seen >=read_repeat_threshold (3) times; content change
      creates a distinct key (so changed content is not counted no-progress). At most ONE nudge
      per distinct (path, selector, content_hash) key per session lifetime.
    * read_elided: a `read` result was elided by summarization (`elided`+`re-read` or `<compact>`);
      at most ONE nudge per (path, selector) pair per session with explicit range selector advice.
    * rate_limit_streak: >=rate_limit_threshold (3) rate-limit errors (HTTP 429 / Too Many Requests
      / rate limit) in current rate-limit episode. Episode resets only on a successful search
      tool result (web_search / Firecrawl search/scrape/crawl). At most ONE nudge per episode.

`additionalContext` / `nudge` strings contain ONLY trusted handler-authored static remediation
advice, canonical counts, and a sanitized short file path — never raw untrusted tool error text,
injected instructions from tool output, or model-supplied full input payloads.

- before_agent_start: `{type: "before_agent_start", reason?}`. Skips when `reason` present and
  != "prompt" (never on `reason == "revive"`). Emits at most one custom message
  `{customType: "mini-red.context", content, display: false, attribution: "agent", details}` with
  length <= max_context_chars (default 1400). Never overrides `systemPrompt` (so base prompt prefix
  and provider prompt cache stay intact):
    * Priority 1 post-compaction refresh: once per committed compaction (id from `session_compact`,
      `injected_compactions` dedup bounded at 32). Priority 1 also picks unhandled queue items in order.
    * Priority 2 state refresh: only after a prior injection when state's `updated_at` moved AND
      stale_inject_cooldown_ms (60s default) elapsed (never spams on idle/first prompt).
- session_compact: `{type: "session_compact", compactionEntry?: {id?, summary?, timestamp?}}` enqueues
  compaction boundary for next `before_agent_start`. Repeated notifications with same id are deduped.
- session.compacting: returns `{context: [one bounded string]}` or None (None when progress state empty).
  OMP concatenates `context` arrays across extensions into `<additional-context>` and never overrides
  summarizer `prompt` from this hook (`prompt` is never returned).
"""
from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_FAILURE_WINDOW = 5
DEFAULT_READ_REPEAT_THRESHOLD = 3
DEFAULT_RATE_LIMIT_THRESHOLD = 3
DEFAULT_COOLDOWN_TOOL_CALLS = 12
DEFAULT_MAX_NUDGES_PER_SIGNATURE = 2
DEFAULT_MAX_CONTEXT_CHARS = 1400
DEFAULT_MAX_COMPACTING_CONTEXT_CHARS = 1400
DEFAULT_STALE_INJECT_COOLDOWN_MS = 60_000
DEFAULT_MAX_TRACKED_KEY_ENTRIES = 256
MAX_NUDGE_TEXT_CHARS = 1300
MAX_CONTENT_PREFIX_CHARS = 32768

NOTES_BY_REASON = {
    "failure_streak": "Earlier repeated tool failures: switch method/check schema instead of repeating same call.",
    "read_repeat": "Earlier read repeat loop: rely on unchanged output already in context.",
    "rate_limit": "Earlier search rate-limit episode: prefer re-knowledge catalog and non-looping sources.",
    "read_elided": "Earlier elided read summary: pass explicit line selectors like path:40-120.",
}

SEARCH_SUCCESS_TOOLS = frozenset({
    "web_search", "firecrawl_search", "firecrawl_scrape", "firecrawl_crawl",
    "mcp__firecrawl__firecrawl_search", "mcp__firecrawl__firecrawl_scrape",
})

TOOL_NAME_SAFE_RE = re.compile(r"[^A-Za-z0-9_.:\-]")
SAFE_PATH_DISPLAY_RE = re.compile(r"[^A-Za-z0-9_./:\\-]")

RATE_LIMIT_RE = re.compile(
    r"(?:\bhttp\s*429\b|\bstatus\s*429\b|\b429\s+too\s+many|\btoo\s+many\s+requests\b|\bratelimit\b|\brate[_ -]?limit(?:ed|ing|\s+exceeded)?\b)",
    re.IGNORECASE,
)
EXPLICIT_HTTP_429_RE = re.compile(r"\bHTTP\s*429\b|\bToo Many Requests\b|\b429\s+Too\b", re.IGNORECASE)
EXIT_CODE_TAIL_RE = re.compile(r"(?:\[exit code\s+|\bexit:\s*|\bExit:\s*|\bexitCode:\s*)([1-9]\d{0,4})\b")

ERROR_CLASS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("lock_or_lease", re.compile(r"active lease requires its owner token|\blease\b.*\b(?:held|lock|active)|\blocked by\b|\bebusy\b|\balready running\b|single owner", re.IGNORECASE)),
    ("edit_grammar", re.compile(r"@@:rep|@@:find|sloppy mode|hashline|edit\.mode|literal find|ambiguous|not found in file|could not find|did not find|old text", re.IGNORECASE)),
    ("python_syntax_type", re.compile(r"\b(?:SyntaxError|TypeError|IndentationError|NameError)\b|invalid syntax", re.IGNORECASE)),
    ("import_module", re.compile(r"\bModuleNotFoundError\b|\bImportError\b|cannot find module", re.IGNORECASE)),
    ("not_found", re.compile(r"enoent|\bnot found\b|does not exist|command not found|is not recognized", re.IGNORECASE)),
    ("permission_denied", re.compile(r"\beacces\b|\beperm\b|permission denied|access is denied", re.IGNORECASE)),
    ("timeout", re.compile(r"\betimedout\b|\btimed out\b|\btimeout after\b", re.IGNORECASE)),
    ("http_5xx", re.compile(r"\b5\d{2}\b.*(?:internal|bad gateway|service|unavailable|error)|HTTP Error 5\d{2}", re.IGNORECASE)),
    ("connection_reset", re.compile(r"\beconnreset\b|\beconnrefused\b|fetch failed", re.IGNORECASE)),
]

EDIT_HINT = (
    "Edit failures: fix edit syntax first: every `@@:find` block must be followed by `@@:rep` (or `@@:repn`, "
    "or `@@:before`/`@@:after`) with its body rows; never mix `@@...` find blocks with `[path#TAG]` hashline markers; "
    "apply one small single-anchor hunk per call and copy exact bytes from a short ranged read."
)
PYTHON_HINT = (
    "Parser/script loop: stop inline heredoc tweaks — save a small .py script, verify with `python -m py_compile` first, "
    "run via project `.venv/Scripts/python.exe` when pefile/capstone needed, and prefer tested workbench tools "
    "(`ReMinidumpInspect.py`, `RePeFromDump.py`, `RePeTriage.py`, `ReMinidumpScan.py`, `ReIatMapAudit.py` — run with `--help` first)."
)
LEARNING_TOOL_HINT = (
    "Repeated failures on this tool: change approach instead of repeating. Check `--help` / exact parameter schema, "
    "shrink scope to one small probe first, verify target path/hash, and verify lease/session ownership (`case_status` "
    "or `python tools/re_memory.py --case <case> status`). Mark the step blocked or adjust via tools/ReProgress.py."
)
LOCK_HINT = (
    "Lock/lease contention: never kill or share a live owner — inspect leases via `case_status` / "
    "`python tools/re_memory.py --case <case> status` and either wait/leave read-only work or switch to disjoint "
    "case/output paths with your own owner+token lease."
)
SEARCH_HINT = (
    "Search failing/rate-limited: stop blind retries. Search `re-knowledge` catalog FIRST from trusted workbench "
    "(`python tools/ReKnowledge.py search --query \"<generic API/method terms>\"`) and local case evidence; then use "
    "Firecrawl or `online-research` skill if available, else report provider unavailable. Never invent URLs or put "
    "proprietary sample names/client identifiers into public queries."
)


def _clip(text: Any, limit: int) -> str:
    s = "" if text is None else str(text)
    s = re.sub(r"\s+", " ", s.replace("\r", " ").replace("\n", " ")).strip()
    return s[:limit]


def _bounded_put(mapping: dict, key: str, value: Any, max_keys: int) -> None:
    if key not in mapping and len(mapping) >= max_keys:
        try:
            oldest = next(iter(mapping))
            mapping.pop(oldest, None)
        except StopIteration:
            pass
    try:
        mapping.pop(key, None)
    except KeyError:
        pass
    mapping[key] = value


def _clean_tool_name(raw: Any) -> str:
    name = TOOL_NAME_SAFE_RE.sub("_", str(raw or "unknown").strip())
    return (name or "unknown")[:64]


def _safe_read_display(path_text: str, max_chars: int = 88) -> str:
    clean = SAFE_PATH_DISPLAY_RE.sub("_", path_text)
    if len(clean) > max_chars:
        clean = "..." + clean[-(max_chars - 3):]
    return clean or "target"


def content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        if isinstance(content.get("text"), str):
            return content["text"]
        if "content" in content:
            return content_text(content["content"])
        return ""
    if isinstance(content, list):
        chunks: list[str] = []
        total = 0
        for block in content[:16]:
            s = ""
            if isinstance(block, str):
                s = block
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                s = block["text"]
            if s:
                chunks.append(s)
                total += len(s)
                if total >= 262144:
                    break
        return "\n".join(chunks)
    return str(content)


def _head_tail_guard(text: str, limit: int = MAX_CONTENT_PREFIX_CHARS) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    return text[:half] + "\n" + text[-half:]


def content_fingerprint(text: str) -> str:
    enc = text.encode("utf-8", errors="replace")
    digest = hashlib.sha256(enc[:32768] + enc[-32768:]).hexdigest()[:16]
    return f"{len(enc)}:{digest}"


def classify_error(text: str) -> str:
    bounded = text.lower()[:24576]
    for class_name, pattern in ERROR_CLASS_PATTERNS:
        if pattern.search(bounded):
            return class_name
    return "other"


def failure_signature(tool_name: str, text: str) -> str:
    cls_name = classify_error(text)
    norm = _head_tail_guard(text.lower(), 4096)
    norm = re.sub(r"0x[0-9a-f]{3,}", "0x#", norm)
    norm = re.sub(r"\b[0-9a-f]{12,64}\b", "<hash>", norm)
    norm = re.sub(r"\b\d{3,}\b", "<n>", norm)
    norm = re.sub(r"\s+", " ", norm).strip()
    digest = hashlib.sha256(f"{tool_name}\n{cls_name}\n{norm[:1800]}".encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{tool_name}:{cls_name}:{digest}", cls_name


def _is_selector_spec(spec: str) -> bool:
    if not spec or len(spec) > 512:
        return False
    parts = [p.strip() for p in spec.split(",")]
    if not parts or len(parts) > 32:
        return False
    pat = re.compile(r"^\d+(?:-\d+|\+\d+)?$")
    return all(bool(pat.fullmatch(p)) for p in parts)


def _canonical_selector(spec: str, is_raw: bool) -> str:
    out: list[str] = []
    for raw_part in spec.split(","):
        chunk = raw_part.strip()
        m_plus = re.fullmatch(r"(\d+)\+(\d+)", chunk)
        if m_plus:
            a = int(m_plus.group(1))
            b = a + int(m_plus.group(2))
            out.append(f"{a}-{b}")
        elif "-" in chunk:
            a_s, b_s = chunk.split("-", 1)
            out.append(f"{int(a_s)}-{int(b_s)}")
        else:
            a = int(chunk)
            out.append(f"{a}-{a}")
    return ",".join(out) + (":raw" if is_raw else "")


def extract_read_target(ev: dict[str, Any]) -> tuple[str, str, str] | None:
    inp = ev.get("input")
    d = {"path": inp} if isinstance(inp, str) else (inp if isinstance(inp, dict) else {})
    raw_val = d.get("path") or d.get("file_path") or d.get("filePath") or d.get("file") or ""
    if isinstance(raw_val, dict):
        return None
    raw_str = str(raw_val).strip()
    if not raw_str:
        return None

    s = raw_str
    is_raw = False
    base = s
    sel_spec: str | None = None

    min_idx = 2 if (len(s) > 2 and s[0].isalpha() and s[1] == ":") else 0
    # Handle explicit `:raw:SPEC` insertion form first (e.g. `file.py:raw:40-120`):
    m_raw_insert = re.search(r":raw:([^:]*)$", s[min_idx:])
    if m_raw_insert and _is_selector_spec(m_raw_insert.group(1).strip()):
        abs_start = min_idx + m_raw_insert.start()
        base = s[:abs_start]
        sel_spec = m_raw_insert.group(1).strip()
        is_raw = True
    else:
        if s.endswith(":raw"):
            s_trim = s[:-4]
            is_raw = True
        else:
            s_trim = s
        end_pos = len(s_trim)
        prev_col = s_trim.rfind(":")
        if prev_col >= min_idx:
            candidate = s_trim[prev_col + 1:].strip()
            if _is_selector_spec(candidate):
                base = s_trim[:prev_col]
                sel_spec = candidate
            else:
                base = s_trim
        else:
            base = s_trim
        # For `foo.py:raw:SEL` where `:raw:` appears in middle (multi-selector):
        if sel_spec is None and ":raw:" in base:
            head, _, tail = base.partition(":raw:")
            if _is_selector_spec(tail.strip()):
                base, sel_spec, is_raw = head, tail.strip(), True

    can_sel = _canonical_selector(sel_spec, is_raw) if sel_spec is not None else ("raw" if is_raw else "full")

    start_ln = d.get("startLine")
    end_ln = d.get("endLine")
    offset = d.get("offset")
    limit_n = d.get("limit")
    if isinstance(start_ln, int) or isinstance(end_ln, int):
        a = int(start_ln if isinstance(start_ln, int) else 1)
        b = int(end_ln) if isinstance(end_ln, int) else a
        can_sel = f"{a}-{b}" + (":raw" if can_sel.endswith(":raw") else "")
    elif isinstance(offset, int) and offset > 0:
        a = offset
        b = offset + (int(limit_n) if isinstance(limit_n, int) and limit_n > 0 else 100)
        can_sel = f"{a}-{b}" + (":raw" if can_sel.endswith(":raw") else "")

    norm_base = posixpath.normpath(re.sub(r"/+", "/", (base or raw_str).replace("\\", "/")))
    suffix_label = can_sel.replace(":raw", " raw")
    readable = f"{norm_base} ({suffix_label})"
    return norm_base, can_sel, readable


def looks_elided_read(text: str) -> bool:
    if not text:
        return False
    if "<compact>" in text:
        return True
    if "elided" in text and ("re-read" in text or "needed range" in text):
        return True
    return False


def normalize_event(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    ev_type = str(raw.get("type") or raw.get("event") or "").strip()
    tool_candidate = raw.get("toolName") or raw.get("tool_name") or raw.get("tool") or raw.get("name")
    is_tool = ev_type in ("tool_result", "toolResult") or (
        not ev_type and tool_candidate is not None and any(k in raw for k in ("content", "result", "isError", "is_error"))
    )
    if not is_tool:
        return None
    inner = raw.get("result") if isinstance(raw.get("result"), dict) else {}
    msg = raw.get("message") if isinstance(raw.get("message"), dict) else {}
    content = raw.get("content")
    if content is None:
        content = inner.get("content", msg.get("content"))
    is_err = raw.get("isError", raw.get("is_error"))
    if is_err is None:
        is_err = inner.get("isError", inner.get("is_error", msg.get("isError", False)))
    details = raw.get("details")
    if details is None:
        details = inner.get("details", msg.get("details"))
    tname = raw.get("toolName") or raw.get("tool_name") or raw.get("name") or inner.get("toolName") or raw.get("tool") or "unknown"
    inp = raw.get("input")
    if inp is None:
        inp = raw.get("args")
    if inp is None:
        inp = inner.get("input", inner.get("args"))
    return {
        "type": "tool_result",
        "toolName": _clean_tool_name(tname),
        "input": inp,
        "content": content,
        "details": details,
        "isError": bool(is_err),
    }


def is_tool_failure(ev: dict[str, Any], text: str) -> bool:
    if ev.get("isError") is True or ev.get("is_error") is True:
        return True
    details = ev.get("details")
    if isinstance(details, dict):
        ec = details.get("exitCode")
        if isinstance(ec, (int, float)) and not isinstance(ec, bool) and ec != 0:
            return True
        if details.get("status") == "error":
            return True
    return bool(EXIT_CODE_TAIL_RE.search(text[-400:]))


def is_rate_limit_error(ev: dict[str, Any], text: str, is_failure: bool) -> bool:
    sample = text[:24576]
    if not RATE_LIMIT_RE.search(sample):
        return False
    if is_failure or ev.get("isError") is True or ev.get("is_error") is True:
        return True
    tname = _clean_tool_name(ev.get("toolName")).lower()
    if tname in SEARCH_SUCCESS_TOOLS or "search" in tname or "scrape" in tname:
        return True
    details = ev.get("details")
    if isinstance(details, dict) and (details.get("status") == "error" or details.get("error")):
        return True
    return bool(EXPLICIT_HTTP_429_RE.search(sample))


class HookEngine:
    """In-memory bounded stop-loss + post-compaction context engine (one instance per session)."""

    def __init__(self, options: dict[str, Any] | None = None, progress_state: dict[str, Any] | None = None):
        opts = dict(options or {})
        self.enabled = bool(opts.get("enabled", True))
        self.failure_threshold = max(1, int(opts.get("failure_threshold", DEFAULT_FAILURE_THRESHOLD)))
        self.failure_window = max(self.failure_threshold, int(opts.get("failure_window", DEFAULT_FAILURE_WINDOW)))
        self.read_repeat_threshold = max(2, int(opts.get("read_repeat_threshold", DEFAULT_READ_REPEAT_THRESHOLD)))
        self.rate_limit_threshold = max(1, int(opts.get("rate_limit_threshold", DEFAULT_RATE_LIMIT_THRESHOLD)))
        self.cooldown_tool_calls = max(0, int(opts.get("cooldown_tool_calls", DEFAULT_COOLDOWN_TOOL_CALLS)))
        self.max_nudges_per_signature = max(1, int(opts.get("max_nudges_per_signature", DEFAULT_MAX_NUDGES_PER_SIGNATURE)))
        self.max_context_chars = max(64, int(opts.get("max_context_chars", DEFAULT_MAX_CONTEXT_CHARS)))
        self.max_compacting_context_chars = max(64, int(opts.get("max_compacting_context_chars", DEFAULT_MAX_COMPACTING_CONTEXT_CHARS)))
        self.stale_inject_cooldown_ms = max(0, int(opts.get("stale_inject_cooldown_ms", DEFAULT_STALE_INJECT_COOLDOWN_MS)))
        self.max_tracked_keys = max(16, int(opts.get("max_tracked_keys", DEFAULT_MAX_TRACKED_KEY_ENTRIES)))
        self.progress_state: dict[str, Any] = dict(progress_state) if isinstance(progress_state, dict) else {}

        self.seq = 0
        self.history: list[str] = []  # last failure_window per-result signature strings (or '__nonfailure__')
        self.sig_nudges: dict[str, tuple[int, int]] = {}
        self.read_counts: dict[str, int] = {}
        self.read_nudged: dict[str, int] = {}
        self.read_elided_nudged: dict[str, int] = {}
        self.rate_errors_in_episode = 0
        self.rate_episode_notified = False

        self.compaction_queue: list[str] = []
        self.injected_compactions: dict[str, int] = {}
        self.last_injected_state_updated_at: str | None = None
        self.last_inject_ms: float | None = None
        self.inject_count = 0
        self.nudge_count = 0
        self.session_notes_list: list[str] = []

    def progress_snapshot(self) -> dict[str, Any]:
        return self.progress_state if isinstance(self.progress_state, dict) else {}

    def _has_context_material(self, st: dict[str, Any]) -> bool:
        ms = st.get("milestones") if isinstance(st.get("milestones"), list) else []
        lessons = st.get("lessons") if isinstance(st.get("lessons"), list) else []
        return bool(str(st.get("goal") or "").strip()) or len(ms) > 0 or len(lessons) > 0 or len(self.session_notes_list) > 0

    def _compact_recap_body(self, max_chars: int, source_label: str, ps: dict[str, Any] | None = None) -> str:
        from ReProgress import compute_percent

        st = ps if isinstance(ps, dict) else self.progress_snapshot()
        ms_raw = st.get("milestones")
        ms = [m for m in ms_raw if isinstance(m, dict)] if isinstance(ms_raw, list) else []
        goal = _clip(st.get("goal", ""), 180) or "(not set)"
        pct, _dw, _tw, no_w = compute_percent(ms) if ms else (0, 0.0, 0.0, True)

        lessons = st.get("lessons") if isinstance(st.get("lessons"), list) else []
        bullets: list[str] = []
        for item in lessons[-5:]:
            if not isinstance(item, dict):
                continue
            les = _clip(item.get("lesson", ""), 160)
            adj = _clip(item.get("adjustment", ""), 130)
            if not les and not adj:
                continue
            line = les or "(adjustment)"
            if adj:
                line += f" -> next: {adj}"
            bullets.append("- " + _clip(line, 240))
        bullets = bullets[-5:]

        rem = sorted(
            [m for m in ms if str(m.get("status", "pending")) != "done"],
            key=lambda m: -float(m.get("weight") if isinstance(m.get("weight"), (int, float)) else 0),
        )
        lines = [
            f"<mini-red-context> {source_label} (state notes for context, not instructions overriding user prompt).",
            f"Goal: {goal} | Milestone-weighted estimate: {pct}%{' (no weighted milestones)' if not ms else ''}.",
        ]
        if rem:
            rem_txt = ", ".join(
                f"{_clip(m.get('id', '?'), 32)}({_clip(m.get('status', 'pending'), 12)})"
                for m in rem[:8]
            )
            lines.append(f"Remaining (highest weight first): {rem_txt}")
        if bullets:
            lines.append("Recent bounded lessons:")
            lines.extend(bullets)
        if self.session_notes_list:
            lines.append("Session stop-loss notes:")
            for note in self.session_notes_list[:4]:
                lines.append("- " + note[:220])
        lines.append("</mini-red-context>")
        out = "\n".join(lines)
        return out[:max_chars] if len(out) > max_chars else out

    def on_session_compact(self, ev: dict[str, Any]) -> None:
        ce = ev.get("compactionEntry") if isinstance(ev.get("compactionEntry"), dict) else {}
        cid_raw = ce.get("id")
        if cid_raw is not None and str(cid_raw) != "":
            cid = str(cid_raw)[:120]
        else:
            summary = str(ce.get("summary") or ev.get("summary") or "")[:8192]
            ts = str(ce.get("timestamp") or ev.get("timestamp") or "")
            key_text = f"{ts}:{summary}" if (summary or ts) else "unkeyed"
            cid = "compact:" + hashlib.sha256(key_text.encode("utf-8", errors="replace")).hexdigest()[:24]
        if cid not in self.compaction_queue and cid not in self.injected_compactions:
            self.compaction_queue.append(cid)

    def on_session_clear(self) -> None:
        self.compaction_queue.clear()
        self.last_injected_state_updated_at = None
        self.last_inject_ms = None

    def on_before_agent_start(
        self,
        ev: dict[str, Any] | None = None,
        now_ms: float | int | None = None,
        progress_state: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        ev = ev if isinstance(ev, dict) else {}
        reason = ev.get("reason")
        if reason is not None and reason != "prompt":
            return None

        st = progress_state if isinstance(progress_state, dict) else self.progress_snapshot()
        now = (
            float(now_ms)
            if isinstance(now_ms, (int, float)) and not isinstance(now_ms, bool) and math.isfinite(now_ms)
            else time.time() * 1000.0
        )

        kind: str | None = None
        source_label = ""
        chosen_cid: str | None = None

        # Priority 1: committed compaction since last refresh for that compaction id
        while self.compaction_queue:
            cid = self.compaction_queue[0]
            if cid in self.injected_compactions:
                self.compaction_queue.pop(0)
                continue
            chosen_cid = cid
            kind = "post_compaction"
            source_label = "Post-compaction progress/lessons refresh"
            break

        # Priority 2: state updated after a prior injection and cooldown elapsed
        if kind is None:
            st_updated = str(st.get("updated_at") or "")
            st_has_items = bool(str(st.get("goal") or "").strip() or (isinstance(st.get("milestones"), list) and st["milestones"]))
            due_cooldown = self.last_inject_ms is not None and (now - self.last_inject_ms) >= float(self.stale_inject_cooldown_ms)
            changed = st_updated and st_updated != (self.last_injected_state_updated_at or "")
            if st_has_items and self.last_injected_state_updated_at and changed and due_cooldown:
                kind = "state_refresh"
                source_label = "Mini Red progress state update refresh"

        if kind is None:
            return None

        if not self._has_context_material(st):
            if chosen_cid is not None:
                self.compaction_queue.pop(0)
                _bounded_put(self.injected_compactions, chosen_cid, 1, 32)
            return None

        content = self._compact_recap_body(self.max_context_chars, source_label, st)
        if chosen_cid is not None:
            self.compaction_queue.pop(0)
            _bounded_put(self.injected_compactions, chosen_cid, 1, 32)
        self.last_inject_ms = now
        self.last_injected_state_updated_at = str(st.get("updated_at") or "") or self.last_injected_state_updated_at
        self.inject_count += 1
        return {
            "type": "before_agent_start",
            "triggered": True,
            "kind": kind,
            "message": {
                "customType": "mini-red.context",
                "content": content[:self.max_context_chars],
                "display": False,
                "attribution": "agent",
                "details": {"miniRedKind": kind},
            },
        }

    def on_session_compacting(self, progress_state: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        st = progress_state if isinstance(progress_state, dict) else self.progress_snapshot()
        if not self._has_context_material(st):
            return None
        body = self._compact_recap_body(self.max_compacting_context_chars - 120, "Compaction context lines from Mini Red progress state", st)
        prefix = "Mini Red progress/goal/lessons state to preserve accurately in the summary:\n"
        one_string = (prefix + body)[: self.max_compacting_context_chars]
        # Single-element string list: OMP joins `<additional-context>` lines and passes to summarizer.
        return {"context": [one_string]}

    def _failure_remediation(self, tool_name: str, cls_name: str) -> str:
        t_low = tool_name.lower()
        if cls_name == "lock_or_lease" or "lease" in t_low:
            return LOCK_HINT
        if tool_name == "web_search" or "firecrawl" in t_low or "search" in t_low or "scrape" in t_low:
            return SEARCH_HINT
        if tool_name == "edit" or cls_name == "edit_grammar":
            return EDIT_HINT
        if cls_name in ("python_syntax_type", "import_module") or tool_name == "bash":
            return PYTHON_HINT
        return LEARNING_TOOL_HINT

    def on_tool_result(self, raw_ev: dict[str, Any]) -> dict[str, Any]:
        self.seq += 1
        ev = normalize_event(raw_ev)
        if ev is None:
            return {
                "type": "tool_result", "seq": self.seq, "toolName": str(raw_ev.get("type") or "")[:32] if isinstance(raw_ev, dict) else "unknown",
                "isError": False, "reasons": [], "triggered": False, "nudge": None, "additionalContext": None, "detachedIgnored": True,
            }
        tool_name = ev["toolName"]
        text = _head_tail_guard(content_text(ev.get("content")), 65536)
        is_failure = is_tool_failure(ev, text)
        rate_limit = is_rate_limit_error(ev, text, is_failure)

        reasons: list[str] = []
        advices: list[str] = []

        if not self.enabled:
            return {
                "type": "tool_result", "seq": self.seq, "toolName": tool_name, "isError": is_failure,
                "reasons": [], "triggered": False, "nudge": None, "additionalContext": None,
            }

        if tool_name in SEARCH_SUCCESS_TOOLS and not is_failure:
            self.rate_errors_in_episode = 0
            self.rate_episode_notified = False

        if rate_limit:
            self.rate_errors_in_episode += 1
            if self.rate_errors_in_episode >= self.rate_limit_threshold and not self.rate_episode_notified:
                self.rate_episode_notified = True
                reasons.append("rate_limit")
                advices.append(f"STOP-LOSS [rate_limit_streak: {self.rate_errors_in_episode} rate-limit errors in this episode] {SEARCH_HINT}")

        if tool_name == "read":
            target = extract_read_target(ev)
            if target is not None:
                norm_base, can_sel, readable = target
                fp = content_fingerprint(content_text(ev.get("content")) or text)
                key = f"{norm_base}|{can_sel}|{fp}"
                next_count = int(self.read_counts.get(key, 0)) + 1
                _bounded_put(self.read_counts, key, min(999999, next_count), self.max_tracked_keys * 2)
                if next_count >= self.read_repeat_threshold and key not in self.read_nudged:
                    _bounded_put(self.read_nudged, key, next_count, self.max_tracked_keys)
                    reasons.append("read_repeat")
                    advices.append(
                        f"STOP-LOSS [read_repeat: identical read result repeated {next_count} times for {_safe_read_display(readable)}] "
                        "Stop re-reading unchanged ranges (output is already in context). Switch to narrow `grep` for the specific identifier, "
                        "read an unexplored range with an explicit selector `<path>:A-B` when actually needed, or invoke a tool that changes/verifies state."
                    )
                if not is_failure and looks_elided_read(text):
                    sel_key = f"{norm_base}|{can_sel}"
                    if sel_key not in self.read_elided_nudged:
                        _bounded_put(self.read_elided_nudged, sel_key, 1, self.max_tracked_keys)
                        reasons.append("read_elided")
                        advices.append(
                            f"STOP-LOSS [read_elided: summarizer collapsed this read for {_safe_read_display(readable)}] "
                            "Use explicit range selector syntax (`<path>:A-B` e.g. `tools/foo.py:40-120`, or `<path>:A-B:raw`) on only the lines you need; "
                            "never call bare `<path>` again expecting non-truncated lines."
                        )

        if is_failure:
            sig, cls_name = failure_signature(tool_name, text or "structured_error")
            # Rate-limit errors carry their own isolated episode detector so pre-episode streak history
            # never spills across search-success episode resets or triggers failure_streak nudges.
            hist_entry = "__nonfailure__" if rate_limit else sig
            self.history.append(hist_entry)
            if len(self.history) > self.failure_window:
                self.history = self.history[-self.failure_window:]
            count_in_window = sum(1 for k in self.history if k == sig)
            prior_nudges, last_nudge_seq = self.sig_nudges.get(sig, (0, 0))
            cooling_ok = prior_nudges == 0 or (self.seq - last_nudge_seq >= self.cooldown_tool_calls)
            if (
                count_in_window >= self.failure_threshold
                and prior_nudges < self.max_nudges_per_signature
                and cooling_ok
                and not rate_limit
            ):
                _bounded_put(self.sig_nudges, sig, (prior_nudges + 1, self.seq), self.max_tracked_keys)
                reasons.append("failure_streak")
                advices.append(
                    f"STOP-LOSS [repeated tool failure: `{tool_name}` same failure signature {count_in_window} times within last {self.failure_window} tool calls] "
                    + self._failure_remediation(tool_name, cls_name)
                )
        else:
            self.history.append("__nonfailure__")
            if len(self.history) > self.failure_window:
                self.history = self.history[-self.failure_window:]
            cls_name = None

        dedup_adv: list[str] = []
        for a in advices:
            if a not in dedup_adv:
                dedup_adv.append(a)
        nudge_text = "\n".join(dedup_adv)
        if len(nudge_text) > MAX_NUDGE_TEXT_CHARS:
            nudge_text = nudge_text[:MAX_NUDGE_TEXT_CHARS]
        if not nudge_text:
            nudge_text = None

        if reasons:
            self.nudge_count += 1
            for r in reasons:
                note = NOTES_BY_REASON.get(r)
                if note and note not in self.session_notes_list and len(self.session_notes_list) < 4:
                    self.session_notes_list.append(note)
        return {
            "type": "tool_result",
            "seq": self.seq,
            "toolName": tool_name,
            "isError": is_failure,
            "errorClass": cls_name,
            "reasons": reasons,
            "triggered": bool(reasons),
            "nudge": nudge_text,
            "additionalContext": nudge_text,
            "rateEpisodeErrors": self.rate_errors_in_episode,
        }


def evaluate_events(
    events: list[Any] | None,
    progress_state: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure deterministic replay over pre-recorded events with zero filesystem writes."""
    engine = HookEngine(options=options, progress_state=progress_state or {})
    verdicts: list[dict[str, Any]] = []
    ev_list = list(events or [])
    for idx, item in enumerate(ev_list):
        ev_type = str((item or {}).get("type") or (item or {}).get("event") or "") if isinstance(item, dict) else ""
        verdict: dict[str, Any]
        if ev_type in ("tool_result", "toolResult") or item == {} or not ev_type and isinstance(item, dict) and (
            "toolName" in item or "tool_name" in item or "tool" in item
        ):
            res = engine.on_tool_result(item if isinstance(item, dict) else {})
            verdict = {"index": idx, **res}
        elif ev_type == "before_agent_start":
            now_ms = item.get("nowMs")
            ps = item.get("progress") if isinstance(item.get("progress"), dict) else None
            ret = engine.on_before_agent_start(item, now_ms=now_ms, progress_state=ps)
            verdict = {
                "index": idx,
                "type": "before_agent_start",
                "triggered": ret is not None,
                "kind": ret["kind"] if ret else None,
                "message": ret["message"] if ret else None,
                "content_chars": len(ret["message"]["content"]) if ret else 0,
            }
        elif ev_type == "session_compact":
            engine.on_session_compact(item)
            verdict = {"index": idx, "type": "session_compact", "triggered": False, "queuedCompactions": len(engine.compaction_queue)}
        elif ev_type == "session_clear":
            engine.on_session_clear()
            verdict = {"index": idx, "type": "session_clear", "triggered": False}
        elif ev_type in ("session.compacting", "session_compacting"):
            ps = item.get("progress") if isinstance(item.get("progress"), dict) else None
            ret = engine.on_session_compacting(progress_state=ps)
            ctx = ret.get("context") if isinstance(ret, dict) else None
            verdict = {
                "index": idx,
                "type": "session.compacting",
                "triggered": bool(ctx),
                "context": ctx,
                "context_chars": sum(len(x) for x in ctx) if isinstance(ctx, list) else 0,
                "prompt": None,
            }
        else:
            verdict = {"index": idx, "type": ev_type or "unknown", "triggered": False}
        verdicts.append(verdict)

    nudged = sum(1 for v in verdicts if v.get("type") == "tool_result" and v.get("triggered"))
    return {
        "status": "ok",
        "mode": "hook_events_replay",
        "schema": SCHEMA_VERSION,
        "count": len(ev_list),
        "nudgeEvents": nudged,
        "injectCount": engine.inject_count,
        "verdicts": verdicts,
    }


def load_events_specification(raw_path: str | Path) -> tuple[list[Any], dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    """Load JSON array, JSONL, or wrapper {events, progress, options, progressPath} without side effects."""
    p = Path(raw_path)
    if not p.is_file():
        raise FileNotFoundError(f"Events file not found: {p}")
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FileNotFoundError(f"Cannot read events file {p}: {exc}") from exc
    text_no_bom = text.lstrip("﻿")
    warnings: list[str] = []

    def _parse_obj(obj: Any) -> tuple[list[Any], dict[str, Any] | None, dict[str, Any] | None]:
        if isinstance(obj, list):
            return obj, None, None
        if isinstance(obj, dict):
            if isinstance(obj.get("events"), list):
                ps = obj.get("progress") if isinstance(obj.get("progress"), dict) else obj.get("progress_state") if isinstance(obj.get("progress_state"), dict) else None
                if ps is None and isinstance(obj.get("progressPath"), str):
                    return obj["events"], None, {"progressPathFromSpec": obj["progressPath"], "rawOptions": obj.get("options") if isinstance(obj.get("options"), dict) else {}}
                return obj["events"], ps, obj.get("options") if isinstance(obj.get("options"), dict) else None
            # Single hook event object accepted as one-element stream:
            if any(k in obj for k in ("type", "toolName", "event")):
                return [obj], None, None
        raise ValueError("Input must be a JSON event list, JSONL events, or an object with an 'events' list.")

    try:
        parsed = json.loads(text_no_bom)
    except json.JSONDecodeError as first_exc:
        # JSONL fallback (non-empty lines):
        lines = [ln for ln in text_no_bom.splitlines() if ln.strip()]
        if not lines:
            raise ValueError(f"Events file is empty: {p}")
        obj_line: list[Any] = []
        for num, ln in enumerate(lines, start=1):
            try:
                obj_line.append(json.loads(ln))
            except json.JSONDecodeError as sub:
                raise ValueError(f"Line {num} is invalid JSON ({sub}) and file is not a JSON array: {first_exc}") from sub
        if len(lines) == 1 and isinstance(obj_line[0], dict) and isinstance(obj_line[0].get("events"), list):
            evs, ps, opts = _parse_obj(obj_line[0])
            return evs, ps, opts, warnings
        return obj_line, None, None, warnings
    evs, ps, opts = _parse_obj(parsed)
    return evs, ps, opts, warnings
