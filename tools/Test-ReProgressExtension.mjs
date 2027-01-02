// Offline tests for Mini Red extension extensions/mred.js (runs on Node.js or Bun with .mjs).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import canonicalDefault, * as ext from "../extensions/mred.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..");
const BRIDGE_PATH = path.join(REPO_ROOT, ".omp", "extensions", "mred.js");
const PY_BIN = process.env.RE_TEST_PYTHON || "python";

function mockZod() {
  const wrap = (kind) => {
    const s = { __kind: kind, __props: null, __opt: false };
    s.optional = () => { s.__opt = true; return s; };
    s.describe = () => s;
    return s;
  };
  return {
    object(props) { const s = wrap("object"); s.__props = props; return s; },
    string() { return wrap("string"); },
    number() { return wrap("number"); },
    boolean() { return wrap("boolean"); },
  };
}

function makePi(opts = {}) {
  const commands = new Map();
  const tools = new Map();
  const sentUser = [];
  const sentMsg = [];
  const events = [];
  const handlers = new Map();
  const pi = {
    registerCommand(name, def) {
      assert.equal(typeof name, "string");
      assert.ok(name.length > 0);
      assert.ok(def && typeof def.handler === "function" && typeof def.description === "string" && def.description.length > 3);
      assert.ok(!name.startsWith("model:") && !name.startsWith("context:"));
      commands.set(name, def);
    },
    sendUserMessage(content, options) { sentUser.push({ content, options }); return Promise.resolve(); },
    sendMessage(message, options) { sentMsg.push({ message, options }); },
    on(ev, cb) {
      assert.equal(typeof cb, "function");
      events.push(ev);
      if (!handlers.has(ev)) handlers.set(ev, []);
      handlers.get(ev).push(cb);
    },
    setLabel() {},
  };
  if (!opts.minimalPi) {
    pi.registerTool = (def) => {
      for (const k of ["name", "label", "description", "parameters", "execute"]) {
        assert.ok(def[k] !== undefined && def[k] !== null, `tool missing ${k}`);
      }
      assert.ok(/^[a-z][a-z0-9_]*$/.test(def.name));
      assert.equal(typeof def.execute, "function");
      assert.equal(typeof def.description, "string");
      assert.ok(def.parameters && typeof def.parameters === "object");
      tools.set(def.name, def);
    };
  } else {
    delete pi.sendMessage;
    delete pi.on;
  }
  if (!opts.noZod) pi.zod = mockZod();
  return { pi, commands, tools, sentUser, sentMsg, events, handlers };
}

function makeCtx(cwd, extra = {}) {
  const notes = [];
  return {
    cwd,
    mode: "tui",
    hasUI: true,
    ui: { notify(text, level) { notes.push({ text, level }); } },
    notes,
    ...extra,
  };
}

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function shippedSkills() {
  const root = path.join(REPO_ROOT, ".omp", "skills");
  return fs.readdirSync(root).filter((d) => fs.existsSync(path.join(root, d, "SKILL.md"))).sort();
}

async function testRegistrationAndManifest(skills) {
  assert.ok(skills.length >= 8, `shipped skills count ${skills.length}`);
  const pjson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "packaging", "package.json"), "utf8"));
  assert.equal(pjson.name, "mini-red");
  assert.deepEqual(pjson.omp.extensions, ["./extensions/mred.js"]);

  const { pi, commands, tools, sentUser, sentMsg, events } = makePi();
  await canonicalDefault(pi);
  // NEVER call session-delivery APIs during factory/load phase:
  assert.equal(sentUser.length, 0);
  assert.equal(sentMsg.length, 0);
  // Documented boundary hooks only. NEVER `tool_call` (no pre-execution blocking or per-call tax on success).
  assert.deepEqual(
    [...events].sort(),
    ["before_agent_start", "session.compacting", "session_clear", "session_compact", "tool_result"].sort(),
  );
  assert.ok(!events.includes("tool_call") && !events.includes("session_stop"), "must not block tools or hook session_stop continuations");

  for (const s of skills) {
    const spec = commands.get(`mred:${s}`);
    assert.ok(spec, `missing mred:${s}`);
    assert.ok(spec.description.includes(s));
    assert.equal(typeof spec.handler, "function");
  }
  assert.ok(commands.has("showprogress") && commands.has("mred:showprogress") && commands.has("mred:reflect"));
  for (const k of commands.keys()) {
    if (k.startsWith("mred:")) {
      const tail = k.slice("mred:".length);
      assert.ok(skills.includes(tail) || tail === "showprogress" || tail === "reflect", `unexpected mred command ${k}`);
    }
  }
  assert.equal(commands.size, skills.length + 3);

  assert.equal(tools.size, 1);
  const tool = tools.get("mred_progress");
  assert.equal(tool.name, "mred_progress");
  assert.equal(tool.label, "Mini Red Progress");
  assert.equal(tool.parameters.__kind, "object");
  for (const f of ["action", "id", "title", "weight", "status", "lesson", "adjustment", "path"]) {
    assert.ok(tool.parameters.__props[f], `expected schema parameter ${f}`);
  }

  // Minimal host surface without registerTool/zod/on/sendMessage still registers commands cleanly:
  const bareRegs = new Map();
  await canonicalDefault({ registerCommand(n, d) { bareRegs.set(n, d); }, sendUserMessage() {} });
  assert.equal(bareRegs.size, skills.length + 3);
}

async function testProjectBridgeAndForwarders(skills) {
  const bridge = await import(pathToFileURL(BRIDGE_PATH).href);
  assert.equal(bridge.default, canonicalDefault);
  const a = makePi();
  await bridge.default(a.pi);
  const b = makePi();
  await canonicalDefault(b.pi);
  assert.deepEqual([...a.commands.keys()], [...b.commands.keys()]);

  const tmp = tmpDir("mred-fwd-");
  try {
    for (const s of skills) {
      const uBefore = a.sentUser.length;
      const mBefore = a.sentMsg.length;
      const ctx = makeCtx(tmp, { skills: [{ name: s, filePath: path.join(REPO_ROOT, ".omp", "skills", s, "SKILL.md") }] });
      const ret = await a.commands.get(`mred:${s}`).handler(`  args for ${s}  `, ctx);
      assert.equal(a.sentUser.length, uBefore + 1);
      assert.equal(a.sentMsg.length, mBefore);
      assert.equal(a.sentUser[uBefore].options, undefined);
      assert.ok(a.sentUser[uBefore].content.includes(`skill://${s}`));
      assert.ok(a.sentUser[uBefore].content.includes(`args for ${s}`));
      assert.equal(typeof ret, "string");
    }
    // Edge handler ctx without skills/ui (does not throw):
    await a.commands.get("mred:online-research").handler("", { cwd: tmp });
    // Namespaced own skill on live ctx.skills resolves its namespace:
    const ur = ext.resolveSkillUri("vm-lab", {
      skills: [{ name: "mini-red/vm-lab", filePath: path.join(REPO_ROOT, ".omp", "skills", "vm-lab", "SKILL.md") }],
    });
    assert.equal(ur, "skill://mini-red/vm-lab");

    // /mred:reflect explicit command sends a bounded reflection instruction via sendUserMessage inside handler:
    const beforeR = a.sentUser.length;
    const rRet = await a.commands.get("mred:reflect").handler("focus A", { cwd: tmp });
    assert.equal(a.sentUser.length, beforeR + 1);
    assert.ok(rRet.includes("ReProgress.py") && rRet.includes("focus A"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function testShowProgressHandlers() {
  const { pi, commands, sentUser, sentMsg } = makePi();
  await canonicalDefault(pi);
  const tmp = tmpDir("mred-show-");
  try {
    for (const name of ["showprogress", "mred:showprogress"]) {
      const h = commands.get(name).handler;
      fs.rmSync(path.join(tmp, ".mred"), { recursive: true, force: true }); // fresh missing-state dir per handler
      // A) missing state:
      let out = await h("", { cwd: tmp, mode: "print", ui: undefined });
      assert.ok(out.includes(`[${"░".repeat(20)}] 0% (milestone-weighted estimate)`));
      assert.ok(out.includes("no weighted milestones"));
      assert.equal(sentUser.length, 0, "showprogress must never call sendUserMessage");
      assert.ok(sentMsg.length > 0 && sentMsg[sentMsg.length - 1].message.excludeFromContext === true);
      assert.ok(!fs.existsSync(path.join(tmp, ".mred")), "missing-state render must not create .mred");

      // B) fully undefined ctx and null ctx also never throw:
      assert.equal(typeof await h("", undefined), "string");
      assert.equal(typeof await h("", null), "string");

      // C) populated deterministic state:
      const progDir = path.join(tmp, ".mred");
      fs.mkdirSync(progDir, { recursive: true });
      const fixture = {
        schema: 1, goal: "Verify handoff", created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
        milestones: [
          { id: "m1", title: "SmallDone", weight: 1, status: "done", evidence: "e1.txt" },
          { id: "m2", title: "BigPending", weight: 2, status: "pending", evidence: "" },
          { id: "m3", title: "MidBlocked", weight: 1, status: "blocked", evidence: "" },
          { id: "m4", title: "WorkActive", weight: 2, status: "active", evidence: "" },
        ],
        lessons: [{ milestone_id: "m1", lesson: "Audit masks before live open", adjustment: "Use access mask", at: "2027-01-01T00:00:01Z" }],
        reflections: [],
      };
      // Done weight=1 out of 1+2+1+2=6 -> 16.666 -> 17%; bar width 20: round(3.4)=3 -> 3 filled, 17 empty.
      fs.writeFileSync(path.join(progDir, "progress.json"), JSON.stringify(fixture), "utf8");
      const snappedCtx = makeCtx(tmp, {
        mode: "tui",
        getAsyncJobSnapshot: () => ({ running: [{ id: "j1", label: "subAlpha", completionPercent: 64 }, { id: "j2" }] }),
      });
      out = await h("", snappedCtx);
      assert.equal(out.split("\n")[0], `Goal progress: [${"█".repeat(3)}${"░".repeat(17)}] 17% (milestone-weighted estimate)`);
      assert.ok(out.includes("Goal: Verify handoff"));
      assert.ok(out.includes("done=1 active=1 pending=1 blocked=1 total=4"));
      for (const title of ["SmallDone", "BigPending", "MidBlocked", "WorkActive"]) assert.ok(out.includes(title));
      assert.ok(out.includes("subAlpha 64%"));
      assert.ok(snappedCtx.notes.length >= 1);

      // Snapshot getter throwing is caught safely:
      const badSnapCtx = makeCtx(tmp, { getAsyncJobSnapshot() { throw new Error("snap failed"); } });
      assert.ok((await h("", badSnapCtx)).includes("milestone-weighted estimate"));
    }

    // HEADLESS mode lacking pi.sendMessage uses ctx.ui.notify with full message without throwing:
    const bare = makePi({ minimalPi: true });
    await canonicalDefault(bare.pi);
    const hCtx = makeCtx(tmp, { mode: "json", hasUI: false });
    const bOut = await bare.commands.get("showprogress").handler("", hCtx);
    assert.equal(hCtx.notes.length, 1);
    assert.equal(hCtx.notes[0].text, bOut);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function testCorruptAndToolExecuteCrossLanguage() {
  const { pi, commands, tools } = makePi({ withZod: true });
  await canonicalDefault(pi);
  const tmp = tmpDir("mred-corrupt-tool-");
  try {
    // JS corrupt policy mirrors Python: non-overwriting .corrupt / .corrupt.2 backups:
    const pFile = path.join(tmp, ".mred", "progress.json");
    fs.mkdirSync(path.dirname(pFile), { recursive: true });
    const bad1 = '{"broken": ';
    fs.writeFileSync(pFile, bad1, "utf8");
    assert.throws(() => ext.loadProgressData(pFile, { quarantine: false }));
    assert.equal(fs.readFileSync(pFile, "utf8"), bad1);

    const cOut1 = await commands.get("showprogress").handler("", makeCtx(tmp, { mode: "print", hasUI: false }));
    assert.ok(cOut1.includes("Warning: Corrupt progress state"));
    assert.ok(fs.existsSync(`${pFile}.corrupt`) && !fs.existsSync(pFile));
    assert.equal(fs.readFileSync(`${pFile}.corrupt`, "utf8"), bad1);

    const bad2 = "not-json at all";
    fs.writeFileSync(pFile, bad2, "utf8");
    const cOut2 = await commands.get("mred:showprogress").handler("", makeCtx(tmp, { mode: "print" }));
    assert.ok(cOut2.includes("Warning: Corrupt progress state"));
    assert.ok(fs.existsSync(`${pFile}.corrupt.2`));
    assert.equal(fs.readFileSync(`${pFile}.corrupt`, "utf8"), bad1, "existing backup was not overwritten");
    assert.equal(fs.readFileSync(`${pFile}.corrupt.2`, "utf8"), bad2);

    // mred_progress tool execute(toolCallId, params, signal, onUpdate, ctx) full 5-arg documented signature:
    const tool = tools.get("mred_progress");
    const absentResult = await tool.execute("t0", { action: "show" }, undefined, undefined, { cwd: tmp });
    assert.ok(Array.isArray(absentResult.content) && absentResult.content[0].type === "text");
    assert.equal(absentResult.details.percent, 0);
    assert.equal(absentResult.details.milestone_weighted_estimate, true);

    const dd = await tool.execute("t1", { action: "add", id: "m1", title: "Slot Map Audit", weight: 3 }, undefined, undefined, { cwd: tmp });
    assert.equal(dd.isError, undefined);
    const d2 = await tool.execute("t2", { action: "add", id: "m2", title: "Clean Room EAT", weight: 1 }, undefined, undefined, { cwd: tmp });
    assert.equal(d2.details.percent, 0);
    const dc = await tool.execute("t3", {
      action: "complete", id: "m1", lesson: "Compared EAT offline first", adjustment: "Only test ambiguous slots live",
      worked: "EAT cross-check", waste: "blind VM sweeps",
    }, undefined, undefined, { cwd: tmp });
    assert.equal(dc.details.percent, 75);
    assert.ok(dc.details.lessons.some((x) => x.lesson === "Compared EAT offline first"));
    assert.ok(dc.content[0].text.includes("milestone-weighted estimate"));

    // Cross-backend consistency with Python CLI on a second directory running equivalent ops:
    const projPy = path.join(tmp, "projPy");
    const projJs = path.join(tmp, "projJs");
    fs.mkdirSync(projPy, { recursive: true });
    fs.mkdirSync(projJs, { recursive: true });
    for (const sub of [["add", "m1", "--title", "Slot Map Audit", "--weight", "3"], ["add", "m2", "--title", "Clean Room EAT", "--weight", "1"], ["complete", "m1", "--lesson", "Compared EAT offline first", "--adjustment", "Only test ambiguous slots live", "--worked", "EAT cross-check", "--waste", "blind VM sweeps"]]) {
      const r = spawnSync(PY_BIN, [path.join(THIS_DIR, "ReProgress.py"), ...sub], { cwd: projPy, encoding: "utf-8" });
      assert.equal(r.status, 0, r.stderr);
    }
    const canOf = (st) => ({
      goal: st.goal,
      lessons: st.lessons.map((x) => ({ m: x.milestone_id, l: x.lesson, a: x.adjustment })),
      ms: st.milestones.map((m) => ({ id: m.id, t: m.title, w: m.weight, s: m.status })),
      ref: st.reflections.map((r) => ({ m: r.milestone_id, l: r.lesson, a: r.adjustment, w: r.worked, x: r.wasted })),
    });
    const pyState = JSON.parse(fs.readFileSync(path.join(projPy, ".mred", "progress.json"), "utf8"));
    const jsState = JSON.parse(fs.readFileSync(path.join(tmp, ".mred", "progress.json"), "utf8"));
    assert.deepEqual(canOf(pyState), canOf(jsState), "Python CLI and JS tool persisted domain state must agree");

    // Invalid tool action id leaves state file unchanged on disk and returns isError cleanly (never throws):
    const beforeBad = fs.readFileSync(path.join(tmp, ".mred", "progress.json"), "utf8");
    const badRes = await tool.execute("tb", { action: "done", id: "does-not-exist" }, undefined, undefined, { cwd: tmp });
    assert.equal(badRes.isError, true);
    assert.equal(fs.readFileSync(path.join(tmp, ".mred", "progress.json"), "utf8"), beforeBad);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function testJsPythonExactRenderParityAndBoundedCaps() {
  assert.equal(ext.computePercent([{ weight: 1, status: "completed" }]).percent, 100);
  const samples = [
    { goal: "", milestones: [] },
    { goal: "Exact 40", milestones: [{ id: "a", title: "A", weight: 2, status: "done" }, { id: "b", title: "B", weight: 1, status: "active" }, { id: "c", title: "C", weight: 2, status: "blocked" }] },
    { goal: "Unweighted mix", milestones: [{ id: "u0", title: "Z", weight: 0, status: "done" }, { id: "n1", title: "N", weight: -3, status: "done" }] },
    {
      goal: "Tie 13%", created_at: "2026-12-31T23:00:00Z", updated_at: "2027-01-01T00:00:00Z",
      milestones: Array.from({ length: 8 }, (_, i) => ({ id: `t${i}`, title: `T${i}`, weight: 1, status: i === 0 ? "done" : "pending" })),
      lessons: [{ milestone_id: "t0", lesson: "keep last five only", adjustment: "bounded recap", at: "2027-01-01T00:00:00Z" }],
    },
  ];

  const pyCode = [
    "import sys, json",
    `sys.path.insert(0, ${JSON.stringify(THIS_DIR)})`,
    "import ReProgress as rp",
    "norm = rp.normalize_state(json.loads(sys.argv[1]))",
    "sys.stdout.reconfigure(encoding='utf-8')",
    `sys.stdout.write(rp.render_progress(norm, now=${JSON.stringify(PIN_NOW_JS)}, exists=sys.argv[2].lower() == 'true'))`,
  ].join("\n");

  for (const raw of samples) {
    if (!raw.created_at) raw.created_at = "2027-01-01T00:00:00Z";
    raw.updated_at = raw.updated_at || raw.created_at;
    raw.lessons = raw.lessons || [];
    raw.reflections = raw.reflections || [];
    for (const existsFlag of [true, false]) {
      const pyOut = spawnSync(PY_BIN, ["-c", pyCode, JSON.stringify(raw), String(existsFlag)], {
        encoding: "utf-8", env: { ...process.env, PYTHONIOENCODING: "utf-8" },
      });
      assert.equal(pyOut.status, 0, pyOut.stderr);
      const jsOut = ext.renderProgress(raw, { now: PIN_NOW_JS, exists: existsFlag });
      assert.equal(jsOut, pyOut.stdout.replace(/\r\n/g, "\n"), "JS and Python renderProgress must match byte-for-byte");
    }
  }

  // Hard bounds under oversized hand-edited lessons:
  const messy = ext.carriedLessonsText({
    lessons: Array.from({ length: 100 }, (_, i) => ({ milestone_id: "x".repeat(200), lesson: `M${i}-` + "a".repeat(5000), adjustment: "b".repeat(5000) })),
  });
  assert.ok(messy.length <= ext.MAX_CARRIED_SUMMARY_CHARS, messy.length);
  assert.ok(messy.split("\n").length <= ext.MAX_LESSONS);
  assert.ok(messy.includes("M99-"), "newest lesson preserved, older oversized entries dropped");
}
const PIN_NOW_JS = "2027-01-01T02:03:04Z";

function blockText(s) {
  return [{ type: "text", text: s }];
}

function hookEventTool(toolName, text, isErr = false, input = { path: "x.bin" }) {
  return { type: "tool_result", toolName, input, content: blockText(text), isError: isErr, toolCallId: Math.random().toString(36).slice(2) };
}

async function emitHook(hookInstance, eventName, payloadEvent, ctx) {
  const fns = hookInstance.handlers.get(eventName) || [];
  assert.equal(fns.length, 1, `expected exactly one handler for ${eventName}`);
  return await fns[0](payloadEvent, ctx);
}

function assertPureAdditionalContextReturn(ret, labelText) {
  assert.ok(ret && typeof ret === "object" && !Array.isArray(ret), `${labelText}: return must be object`);
  assert.deepEqual(Object.keys(ret), ["additionalContext"], `${labelText}: tool_result hook must ONLY return additionalContext (never content/isError/details/block)`);
  assert.equal(typeof ret.additionalContext, "string");
  assert.ok(ret.additionalContext.length > 0 && ret.additionalContext.length <= ext.HOOK_MAX_NUDGE_CHARS);
}

async function testStopLossAndSessionHooks() {
  const { pi, handlers, sentUser, sentMsg, events } = makePi();
  await canonicalDefault(pi);
  // Activation must send zero messages/side effects:
  assert.equal(sentUser.length, 0);
  assert.equal(sentMsg.length, 0);
  const hook = { pi, handlers };

  const tmp = tmpDir("mred-hooks-");
  try {
    const baseCtx = makeCtx(tmp, { mode: "print", hasUI: false });

    // 1) Normal successful non-read traffic: zero passive context:
    for (let i = 0; i < 5; i += 1) {
      const out = await emitHook(hook, "tool_result", hookEventTool("bash", "compiled cleanly"), baseCtx);
      assert.equal(out, undefined);
    }

    // 2) Consecutive repeated failure >=3 -> one additionalContext, subsequent repeats suppressed by cooldown/max-cap:
    const canary = "MUST_NEVER_LEAK_IN_HOOK_OUTPUT_9912";
    const seqFail = [];
    for (let i = 0; i < 12; i += 1) {
      const text = `Traceback... ValueError: bad parse ${canary} [0x100${i}]`;
      seqFail.push(await emitHook(hook, "tool_result", hookEventTool("bash", text, true, { command: "python inline.py" }), baseCtx));
    }
    const triggeredFails = seqFail.filter(Boolean);
    assert.equal(triggeredFails.length, 1, `expected exactly 1 nudge across initial 12 failures, got ${triggeredFails.length}`);
    assertPureAdditionalContextReturn(triggeredFails[0], "failure_streak");
    assert.ok(!triggeredFails[0].additionalContext.includes(canary), "raw tool text / untrusted secrets must never be interpolated");
    assert.ok(!triggeredFails[0].additionalContext.toLowerCase().includes("abort"));

    // 3) Cross-session isolation: a second `canonicalDefault` instance has its OWN counter (`factories` rebound per session):
    const hB = makePi();
    await canonicalDefault(hB.pi);
    for (let i = 0; i < 2; i += 1) {
      const res = await emitHook(hB, "tool_result", hookEventTool("edit", "find text collision", true), baseCtx);
      assert.equal(res, undefined, "new session must not inherit another session's failure counter");
    }
    // Original session A (different edit error -> unrelated to earlier bash streak) on its 3rd identical edit fail:
    await emitHook(hook, "tool_result", hookEventTool("edit", "find text collision", true), baseCtx);
    await emitHook(hook, "tool_result", hookEventTool("edit", "find text collision", true), baseCtx);
    const aThirdEdit = await emitHook(hook, "tool_result", hookEventTool("edit", "find text collision", true), baseCtx);
    assertPureAdditionalContextReturn(aThirdEdit, "original session third edit failure");
    assert.ok(aThirdEdit.additionalContext.includes(":rep"));

    // 4) Repeated identical read range (3x) -> read_repeat nudge once, then suppressed; changed content never triggers:
    const readNames = [];
    for (const fixedLine of [1, 2, 3, 4, 5, 6, 7]) {
      const evR = { type: "tool_result", toolCallId: `r${fixedLine}`, toolName: "read", input: { path: "analysis/notes.md:40-80" }, content: blockText("stable fixed range lines"), isError: false };
      const res = await emitHook(hook, "tool_result", evR, baseCtx);
      if (res) { assertPureAdditionalContextReturn(res, `read repeat step ${fixedLine}`); readNames.push(fixedLine); }
    }
    assert.deepEqual(readNames, [3], "read_repeat must fire on exactly 3rd identical read and stay silent after");
    await emitHook(hook, "tool_result", { type: "tool_result", toolName: "read", input: { path: "analysis/notes.md:40-80" }, content: blockText("new modified content after edit") }, baseCtx);

    // 5) Elided long read -> once per (path,selector) nudge with explicit range recommendation; different file/range can fire once:
    const elidedBody = "[tool summary] […3200ln elided; re-read needed ranges]\n" + "…".repeat(120);
    const el1 = await emitHook(hook, "tool_result", { type: "tool_result", toolName: "read", input: { path: "tools/ReProgress.py:1-300" }, content: blockText(elidedBody), isError: false }, baseCtx);
    assert.ok(el1 && el1.additionalContext.includes("explicit range selector") || (el1 && el1.additionalContext.includes(":A-B")));
    assertPureAdditionalContextReturn(el1, "elided read");

    // 6) Rate-limit streak 3 -> one rate_limit advisory with catalog fallback; rest in episode silent:
    const rateCounts = [];
    for (let i = 0; i < 15; i += 1) {
      const r = await emitHook(hook, "tool_result", hookEventTool("web_search", "Error: HTTP 429 Too Many Requests (rate limit exceeded)", true, { query: "generic API" }), baseCtx);
      if (r) { assertPureAdditionalContextReturn(r, "rate limit"); rateCounts.push(r.additionalContext); }
    }
    assert.equal(rateCounts.length, 1);
    assert.ok(rateCounts[0].includes("re-knowledge") && rateCounts[0].includes("Firecrawl"));

    // 7) Lock/lease error signature nudge mentions leases, never advices to force-kill holder:
    const lockOut = [];
    for (let i = 0; i < 3; i += 1) {
      const r = await emitHook(hook, "tool_result", hookEventTool("mcp__case_memory__case_acquire", "active lease requires its owner token", true, { resource: "demo" }), baseCtx);
      if (r) lockOut.push(r);
    }
    assert.equal(lockOut.length, 1);
    assert.ok(lockOut[0].additionalContext.includes("lease") && lockOut[0].additionalContext.includes("token"));
    assert.ok(!lockOut[0].additionalContext.includes("kill the holder"));

    // 8) before_agent_start on non-Mini-Red missing-state cold project: zero injections and NO files created:
    const coldProj = path.join(tmp, "cold");
    fs.mkdirSync(coldProj, { recursive: true });
    const coldOut = await emitHook(hook, "before_agent_start", { type: "before_agent_start", reason: "prompt", prompt: "hi", systemPrompt: ["base"] }, { cwd: coldProj });
    assert.equal(coldOut, undefined);
    assert.ok(!fs.existsSync(path.join(coldProj, ".mred")));
    // reason "revive" returns undefined with pending compact and never consumes compaction queue:
    const mdir = path.join(tmp, ".mred");
    fs.mkdirSync(mdir, { recursive: true });
    const pFile = path.join(mdir, "progress.json");
    const stateObj = {
      goal: "Stop-loss compaction verification goal — 40% mapped",
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T01:00:00Z",
      milestones: [
        { id: "s1", title: "Map slot table and EAT exports", weight: 4, status: "done" },
        { id: "s2", title: "Residual mutex check in live harness", weight: 2, status: "active" },
        { id: "s3", title: "Record durable lesson for general multiprocess loader", weight: 2, status: "pending" },
      ],
      lessons: [{ milestone_id: "s1", lesson: "EAT export reduce false IAT guesses dramaticallyRan cleanly", adjustment: "Always run ReIatMapAudit offline first in future", at: "2027-01-01T00:10:00Z" }],
      reflections: [],
    };
    fs.writeFileSync(pFile, JSON.stringify(stateObj, null, 2) + "\n", "utf8");
    const stBytesBefore = fs.readFileSync(pFile);
    const listedBefore = fs.readdirSync(mdir).sort();

    // session_compact and session.compacting verified:
    for (const _ of [0, 1]) {
      const compactRet = await emitHook(hook, "session_compact", { type: "session_compact", compactionEntry: { id: "comp-A", summary: "Summary of prior turns" }, fromExtension: false }, baseCtx);
      assert.equal(compactRet, undefined, "session_compact is notification-only");
    }
    const reviveOut = await emitHook(hook, "before_agent_start", { type: "before_agent_start", reason: "revive", prompt: "" }, baseCtx);
    assert.equal(reviveOut, undefined);
    const promptRet = await emitHook(hook, "before_agent_start", { type: "before_agent_start", reason: "prompt", prompt: "continue", systemPrompt: ["keep-base"] }, baseCtx);
    assert.ok(promptRet && promptRet.message, "committed compaction must yield a before_agent_start message refresh");
    assert.deepEqual(["customType", "content", "display", "attribution"].sort(), Object.keys(promptRet.message).filter((k) => ["customType", "content", "display", "attribution"].includes(k)).sort());
    assert.equal(promptRet.message.customType, "mini-red.context");
    assert.equal(promptRet.message.display, false);
    assert.equal(promptRet.message.attribution, "agent");
    assert.ok(promptRet.message.content.length <= 1400);
    assert.ok(promptRet.message.content.includes("40% mapped") && promptRet.message.content.includes("s2"));
    assert.ok(!("systemPrompt" in promptRet), "must never override systemPrompt (preserves prompt cache and avoids re-entry loops)");
    // Readonly invariant on progress file:
    assert.ok(fs.readFileSync(pFile).equals(stBytesBefore), "before_agent_start must never rewrite progress file");
    assert.deepEqual(fs.readdirSync(mdir).sort(), listedBefore, "before_agent_start must never create lock/backup/tmp files");

    // Coming back with reason omitted (undefined) prompt -> undefined (compaction already served once per id):
    const againNoReason = await emitHook(hook, "before_agent_start", { type: "before_agent_start", prompt: "again" }, baseCtx);
    assert.equal(againNoReason?.message?.details?.miniRedKind === "post_compaction" ? true : false, false, "same compaction id must not be injected twice");

    // session.compacting returns {context: [one string]}, never `prompt` override:
    const scOut = await emitHook(hook, "session.compacting", { type: "session.compacting", sessionId: "s", messages: [] }, baseCtx);
    assert.ok(scOut && Array.isArray(scOut.context) && scOut.context.length === 1);
    assert.ok(scOut.context[0].includes("Stop-loss compaction verification goal"));
    assert.ok(scOut.context[0].length <= 1400);
    assert.ok(!("prompt" in scOut), "session.compacting must never override summarizer prompt");

    // session_clear drops pending compaction queue (cold before_agent_start injected before on this session;
    // clear resets lastInjectedStateUpdatedAt too so hasPendingOpportunity() is false — no prompt injection):
    await emitHook(hook, "session_compact", { type: "session_compact", compactionEntry: { id: "comp-will-be-cleared" } }, baseCtx);
    await emitHook(hook, "session_clear", { type: "session_clear" }, baseCtx);
    const afterClearPrompt = await emitHook(hook, "before_agent_start", { type: "before_agent_start", reason: "prompt", nowMs: 999999999 }, baseCtx);
    assert.equal(afterClearPrompt, undefined, "session_clear must drop stale pre-clear compaction queue");

    // Corrupt progress state never moved/quarantined by hooks:
    const badFile = path.join(tmp, "corrupt-case", ".mred", "progress.json");
    fs.mkdirSync(path.dirname(badFile), { recursive: true });
    const badRaw = "{ not valid json :[";
    fs.writeFileSync(badFile, badRaw, "utf8");
    const hookCorrupt = makePi();
    await canonicalDefault(hookCorrupt.pi);
    const hc = hookCorrupt;
    await emitHook(hc, "session_compact", { type: "session_compact", compactionEntry: { id: "c-bad" } }, { cwd: path.dirname(path.dirname(badFile)) });
    const badPrompt = await emitHook(hc, "before_agent_start", { type: "before_agent_start", reason: "prompt" }, { cwd: path.dirname(path.dirname(badFile)) });
    assert.equal(badPrompt, undefined, "corrupt progress file -> fail open without injection or exception");
    assert.equal(fs.readFileSync(badFile, "utf8"), badRaw);
    assert.deepEqual(fs.readdirSync(path.dirname(badFile)), ["progress.json"], "corrupt .mred dir must contain ONLY original progress.json (no .corrupt/.lock/.tmp files)");

    // Env kill switch: MRED_HOOKS_DISABLED=1 before extension factory -> no hooks registered at all:
    const prevEnv = process.env.MRED_HOOKS_DISABLED;
    try {
      process.env.MRED_HOOKS_DISABLED = "1";
      const offPi = makePi();
      await canonicalDefault(offPi.pi);
      assert.equal(offPi.events.length, 0, "MRED_HOOKS_DISABLED=1 must register zero hooks");
      assert.equal(ext.stopLossHooksDisabled({ MRED_HOOKS_DISABLED: "true" }), true);
      process.env.MRED_HOOKS_DISABLED = "0";
      const onPi = makePi();
      await canonicalDefault(onPi.pi);
      assert.equal(onPi.events.length, 5, "Enabling after clear restores registration");
    } finally {
      if (prevEnv === undefined) delete process.env.MRED_HOOKS_DISABLED;
      else process.env.MRED_HOOKS_DISABLED = prevEnv;
    }

    // Pure JS engine bounded map memory & exact error distinct categories (>3000 distinct errors under cap):
    const jsEng = ext.createStopLossEngine();
    assert.equal(typeof jsEng.onToolResult, "function");
    assert.equal(jsEng.seq, 0);
    for (let i = 0; i < 4000; i += 1) {
      jsEng.toolResult({ type: "tool_result", toolName: "bash", content: blockText(`unique message number_${i} case_${i}`), isError: true });
    }
    const dbg = jsEng._debugCounts();
    assert.ok(dbg.trackedSigs <= 300 && dbg.trackedReads <= 1024 && dbg.queueLen <= 64, JSON.stringify(dbg));

    // Selector canonicalization exact expected cases (Windows drive letter never parsed as range):
    assert.deepEqual(ext.extractReadTargetJS({ input: { path: "C:/src/a.py:40-100" } }), ["C:/src/a.py", "40-100", "C:/src/a.py (40-100)"]);
    assert.deepEqual(ext.extractReadTargetJS({ input: { path: "foo.py:40-120:raw" } }), ["foo.py", "40-120:raw", "foo.py (40-120 raw)"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function testHookStreamsExactPythonJsParity() {
  const tmp = tmpDir("mred-hook-par-");
  try {
    const progress = {
      goal: "Parity slot mapping milestone recovery",
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T01:00:00Z",
      milestones: [
        { id: "p1", title: "Static EAT cross-check", weight: 3, status: "done", evidence: "" },
        { id: "p2", title: "Live handle mask verify", weight: 2, status: "active", evidence: "" },
        { id: "p3", title: "Memory scrub of scratch dumps", weight: 1, status: "pending", evidence: "" },
      ],
      lessons: [{ milestone_id: "p1", lesson: "Always audit EAT offline first", adjustment: "Run ReIatMapAudit on map", at: "2027-01-01T00:10:00Z" }],
      reflections: [],
    };
    const opts = { max_context_chars: 950, max_compacting_context_chars: 800 };
    const ed = "edit";
    const events = [
      ...Array.from({ length: 3 }, () => ({ type: "tool_result", toolName: ed, input: { path: "a.py" }, content: [{ type: "text", text: "old string not found in file target" }], isError: true, details: {} })),
      ...Array.from({ length: 4 }, () => ({ type: "tool_result", toolName: "read", input: { path: "mod/unit.py:10-50" }, content: [{ type: "text", text: "exact same body 1\nline 2" }], isError: false, details: {} })),
      { type: "tool_result", toolName: "read", input: { path: "big/relapor.cpp" }, content: [{ type: "text", text: "header\n[…8402ln elided; re-read needed ranges, e.g. x.cpp:12-18]" }], isError: false, details: {} },
      ...Array.from({ length: 4 }, (_, q) => ({ type: "tool_result", toolName: "web_search", input: { query: "m" + q }, content: [{ type: "text", text: "HTTP 429 Too Many Requests" }], isError: true, details: {} })),
      { type: "tool_result", toolName: "web_search", input: { query: "ok" }, content: [{ type: "text", text: "ok results" }], isError: false, details: {} },
      { type: "tool_result", toolName: "web_search", input: { query: "m again1" }, content: [{ type: "text", text: "HTTP 429 Too Many Requests" }], isError: true, details: {} },
      { type: "tool_result", toolName: "web_search", input: { query: "m again2" }, content: [{ type: "text", text: "HTTP 429 Too Many Requests" }], isError: true, details: {} },
      { type: "tool_result", toolName: "web_search", input: { query: "m again3" }, content: [{ type: "text", text: "HTTP 429 Too Many Requests" }], isError: true, details: {} },
      { type: "session_compact", compactionEntry: { id: "par-c1", summary: "..." } },
      { type: "before_agent_start", reason: "prompt", nowMs: 100000 },
      { type: "before_agent_start", reason: "prompt", nowMs: 100001 },
      { type: "session.compacting" },
    ];
    const specFile = path.join(tmp, "spec.json");
    fs.writeFileSync(specFile, JSON.stringify({ progress, options: opts, events }), "utf8");
    const pyRun = spawnSync(PY_BIN, ["-B", path.join(thisToolsDir(), "ReProgress.py"), "--hook-events-json", specFile], {
      encoding: "utf-8",
      env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONDONTWRITEBYTECODE: "1" },
      timeout: 30000,
    });
    assert.equal(pyRun.status, 0, pyRun.stderr);
    const pyReport = JSON.parse(pyRun.stdout);

    // Equivalent JS in-memory run through createStopLossEngine with exact same inputs and method order:
    const jsEng = ext.createStopLossEngine(opts, progress);
    const jsVerdicts = [];
    for (let idx = 0; idx < events.length; idx += 1) {
      const ev = events[idx];
      const et = ev.type || "";
      if (et === "tool_result") {
        const r = jsEng.toolResult(ev);
        jsVerdicts.push({ index: idx, type: "tool_result", triggered: r.triggered, reasons: r.reasons, additionalContext: r.additionalContext });
      } else if (et === "before_agent_start") {
        const ret = jsEng.beforeAgentStart(ev, ev.nowMs, progress);
        jsVerdicts.push({
          index: idx,
          type: "before_agent_start",
          triggered: ret !== null,
          kind: ret ? ret.kind : null,
          message: ret ? ret.message.content : null,
          content_chars: ret ? ret.message.content.length : 0,
        });
      } else if (et === "session_compact") {
        jsEng.onSessionCompact(ev);
        jsVerdicts.push({ index: idx, type: "session_compact", triggered: false });
      } else if (et === "session.compacting") {
        const ret = jsEng.sessionCompacting(progress);
        jsVerdicts.push({ index: idx, type: "session.compacting", triggered: Boolean(ret && ret.context), context: ret ? ret.context : null, prompt: null });
      }
    }

    const pyProj = pyReport.verdicts.map((v, i) => {
      const et = events[i].type;
      if (et === "tool_result") return { index: i, type: "tool_result", triggered: v.triggered, reasons: v.reasons || [], additionalContext: v.additionalContext || null };
      if (et === "before_agent_start") return { index: i, type: "before_agent_start", triggered: v.triggered, kind: v.kind, message: v.message ? v.message.content : null, content_chars: v.content_chars || 0 };
      if (et === "session_compact") return { index: i, type: "session_compact", triggered: false };
      if (et === "session.compacting") return { index: i, type: "session.compacting", triggered: v.triggered, context: v.context || null, prompt: null };
      return null;
    });

    assert.deepEqual(pyProj, jsVerdicts, "Python ReHookEvents replay and JS engine hook verdicts must match byte-for-byte on verdicts/reasons/nudges/injections");
    // Nudge variety sanity (all three big categories exercised in parity stream):
    const allReasonFlat = pyProj.filter((x) => x.reasons).flatMap((x) => x.reasons);
    assert.ok(allReasonFlat.includes("failure_streak") && allReasonFlat.includes("read_repeat") && allReasonFlat.includes("rate_limit"), allReasonFlat.join(","));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function testWorkspaceChildProgressDiscovery() {
  const { pi, commands, sentUser } = makePi();
  await canonicalDefault(pi);
  const tmp = tmpDir("mred-disc-");
  try {
    const aDir = path.join(tmp, "case_alpha");
    const bDir = path.join(tmp, "case_beta");
    const aProgress = path.join(aDir, ".mred", "progress.json");
    const bProgress = path.join(bDir, ".mred", "progress.json");
    const mkState = (goal, pctLabel, weightDone, weightTotal) => {
      const ms = [];
      for (let i = 0; i < 10; i += 1) {
        ms.push({ id: `m${i}`, title: `${pctLabel} item ${i}`, weight: weightTotal / 10, status: i < weightDone * 10 / weightTotal ? "done" : "pending", evidence: "" });
      }
      return { schema: 1, goal, created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z", milestones: ms, lessons: [], reflections: [] };
    };
    fs.mkdirSync(path.dirname(aProgress), { recursive: true });
    fs.mkdirSync(path.dirname(bProgress), { recursive: true });
    fs.writeFileSync(aProgress, JSON.stringify(mkState("AlphaGoal", "Alpha", 4, 10)), "utf8");
    fs.writeFileSync(bProgress, JSON.stringify(mkState("BetaGoal", "Beta", 7, 10)), "utf8");
    const tOld = new Date(Date.UTC(2027, 0, 1, 0, 0, 10));
    const tNew = new Date(Date.UTC(2027, 0, 1, 0, 0, 50));
    fs.utimesSync(aProgress, tOld, tOld);
    fs.utimesSync(bProgress, tNew, tNew);

    const h = commands.get("showprogress").handler;
    const hMred = commands.get("mred:showprogress").handler;
    const bBefore = fs.readFileSync(bProgress);

    const outChild = await h("", { cwd: tmp, mode: "print", sentUserTest: sentUser });
    assert.ok(outChild.includes("Goal: BetaGoal"), outChild.trim().split("\n").slice(0, 6).join(" | "));
    assert.ok(outChild.includes("Warning: Inferred workspace child progress file:"));
    assert.ok(outChild.includes("case_beta"));
    assert.ok(!fs.existsSync(path.join(tmp, ".mred")), "/showprogress detection from workspace must never create local .mred");
    assert.ok(fs.readFileSync(bProgress).equals(bBefore), "progress read must not modify child file");

    // mred:showprogress canonical alias uses identical discovery resolution:
    const outAlias = await hMred("", { cwd: tmp, mode: "print" });
    assert.ok(outAlias.includes("Goal: BetaGoal"));

    // Explicit --path overrides child mtime selection (and resolveDisplayProgressPath handles spaces cleanly):
    assert.ok(outChild.includes("Multiple workspace child trackers exist (2)"), "ambiguous multi-child workspace must warn about other candidate paths");
    const outExplicit = await h("--path=" + aProgress, { cwd: tmp, mode: "print" });
    assert.ok(outExplicit.includes("Goal: AlphaGoal"), "explicit --path must override child discovery selection");
    const spaceFolder = path.join(tmp, "child with spaces");
    fs.mkdirSync(spaceFolder, { recursive: true });
    const spaceProg = path.join(spaceFolder, "custom progress.json");
    fs.writeFileSync(spaceProg, JSON.stringify({ schema: 1, goal: "SpaceCustomGoal", created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z", milestones: [], lessons: [], reflections: [] }), "utf8");
    const outSpacePath = await h(`--path "${spaceProg}"`, { cwd: tmp, mode: "print" });
    assert.ok(outSpacePath.includes("Goal: SpaceCustomGoal"), "quoted --path with spaces must resolve and render explicit file goal");
    const spacedDir = path.join(tmp, "project with spaces");
    const spacedFile = path.join(spacedDir, "state.json");
    const dispExplicit = ext.resolveDisplayProgressPath(spacedFile, tmp);
    assert.equal(dispExplicit.path, spacedFile, "resolveDisplayProgressPath must preserve spaces in explicit path");
    const loadA = ext.loadProgressData(aProgress, { quarantine: false });
    assert.equal(loadA.state.goal, "AlphaGoal");
    assert.ok(outExplicit.includes("Goal:")); // handler renders local fallback without crashing on odd --path token

    // Local root tracker always wins over child tracker once present:
    const localProg = path.join(tmp, ".mred", "progress.json");
    fs.mkdirSync(path.dirname(localProg), { recursive: true });
    fs.writeFileSync(localProg, JSON.stringify(mkState("LocalRootGoal", "Root", 1, 10)), "utf8");
    const outLocal = await h("", { cwd: tmp, mode: "print" });
    assert.ok(outLocal.includes("Goal: LocalRootGoal"), outLocal);
    assert.ok(!outLocal.includes("Inferred workspace child"));

    // Local root removed -> discovery returns to child; Node and Python CLI must agree on selected path and goal:
    fs.rmSync(localProg, { force: true });
    const py = spawnSync(PY_BIN, [path.join(THIS_DIR, "ReProgress.py"), "show", "--json"], { cwd: tmp, encoding: "utf8", env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
    assert.equal(py.status, 0, py.stderr);
    const pyParsed = JSON.parse(py.stdout);
    assert.ok(pyParsed.warnings.some((w) => w.includes("Inferred workspace child progress file") && w.includes("case_beta")), JSON.stringify(pyParsed.warnings).slice(0, 300));

    // Dangerous/hidden child directories must never be traversed:
    const unsafeTmp = tmpDir("mred-disc-unsafe-");
    try {
      for (const sub of ["lab", "cases", "node_modules", ".mred_hidden"]) {
        const pp = path.join(unsafeTmp, sub, ".mred", "progress.json");
        fs.mkdirSync(path.dirname(pp), { recursive: true });
        const baitName = sub === ".mred_hidden" ? "HiddenGoal" : `BaitGoal_${sub}`;
        fs.writeFileSync(pp, JSON.stringify({ schema: 1, goal: baitName, created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z", milestones: [], lessons: [], reflections: [] }), "utf8");
        fs.utimesSync(pp, tNew, new Date(tNew.getTime() + 60000));
      }
      const outUnsafe = await h("", { cwd: unsafeTmp, mode: "print" });
      assert.ok(!outUnsafe.includes("BaitGoal") && !outUnsafe.includes("HiddenGoal") && !outUnsafe.includes("Inferred workspace child"), outUnsafe.slice(0, 500));
    } finally {
      fs.rmSync(unsafeTmp, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function thisToolsDir() {
  return THIS_DIR;
}

async function main() {
  const tests = [
    ["registration_contract_and_manifest", () => testRegistrationAndManifest(shippedSkills())],
    ["project_bridge_and_skill_forwarders", () => testProjectBridgeAndForwarders(shippedSkills())],
    ["showprogress_handlers_and_edge_contexts", testShowProgressHandlers],
    ["corrupt_state_and_tool_cross_python_state", testCorruptAndToolExecuteCrossLanguage],
    ["js_python_renderer_exact_parity_and_caps", testJsPythonExactRenderParityAndBoundedCaps],
    ["stop_loss_and_post_compaction_hooks", testStopLossAndSessionHooks],
    ["hook_streams_js_python_exact_parity", testHookStreamsExactPythonJsParity],
    ["workspace_child_progress_display_discovery", testWorkspaceChildProgressDiscovery],
  ];
  for (const [, fn] of tests) await fn();
  const isBun = typeof globalThis.Bun !== "undefined";
  process.stdout.write(JSON.stringify({
    status: "pass",
    count: tests.length,
    runtime: typeof process !== "undefined" ? process.version : "unknown",
    runtime_kind: isBun ? "bun" : "node",
    bun_version: isBun ? globalThis.Bun.version : null,
    tests: tests.map((t) => t[0]),
  }) + "\n");
}

try {
  await main();
} catch (err) {
  process.stderr.write(String((err && err.stack) || err) + "\n");
  process.exitCode = 1;
}
