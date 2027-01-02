#!/usr/bin/env python3
"""Deterministic stdlib tests for ReProgress.py (no VM, no network, no external DLLs)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import ReProgress as rp  # noqa: E402

CLI = TOOLS_DIR / "ReProgress.py"


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=30,
    )


def mk_m(**kw):
    base = {"id": "x", "title": "X", "weight": 1, "status": "pending", "evidence": ""}
    base.update(kw)
    return base


def test_percent_math_and_bounds() -> None:
    # 40% exact bar and label
    st = rp.default_state("goal-40", now="2027-01-01T00:00:00Z")
    st["milestones"] = [mk_m(id="a", weight=2, status="done"), mk_m(id="b", weight=3, status="active")]
    rep = rp.build_report(st, now="2027-01-01T00:01:00Z", exists=True)
    assert rep["percent"] == 40, rep["percent"]
    assert rep["bar"] == "[████████░░░░░░░░░░░░]", rep["bar"]
    assert rep["rendered"].splitlines()[0] == "Goal progress: [████████░░░░░░░░░░░░] 40% (milestone-weighted estimate)"
    assert rep["counts"] == {"done": 1, "active": 1, "pending": 0, "blocked": 0, "total": 2}
    assert rep["elapsed"] == "0d 00h 01m 00s", rep["elapsed"]

    # Remaining deliverables sorted highest-weight first and clearly present
    st2 = rp.default_state("goal")
    st2["milestones"] = [
        mk_m(id="m1", title="Tiny", weight=1, status="pending"),
        mk_m(id="m2", title="HugeDeliv", weight=5, status="blocked"),
        mk_m(id="m3", title="Mid", weight=3, status="active"),
        mk_m(id="m4", title="DoneOne", weight=4, status="done"),
    ]
    r2 = rp.build_report(st2)
    rem_titles = [m["title"] for m in r2["remaining"]]
    assert rem_titles == ["HugeDeliv", "Mid", "Tiny"], rem_titles
    for t in ("HugeDeliv", "Mid", "Tiny"):
        assert t in r2["rendered"]
    # 4/13 = 30.769 -> 31%
    assert r2["percent"] == 31, r2["percent"]

    # Half-up deterministic rounding on .5 tie (Python round() banker's rounding would give 12)
    st_half = [mk_m(id="h", weight=1, status="done")] + [mk_m(id=f"w{i}", weight=1, status="pending") for i in range(7)]
    assert rp.compute_percent(st_half)[0] == 13

    # Exact half-up rounding on fractional weights (7.0/8.0 = 87.5 -> 88)
    st3 = [mk_m(id="done1", weight=7, status="done"), mk_m(id="rest", weight=1, status="pending")]
    assert rp.compute_percent(st3)[0] == 88


def test_percent_edge_weights_and_clamp() -> None:
    # Zero milestones and all non-positive weights -> percent 0 with exact note
    for ms in ([], [mk_m(id="z", weight=0, status="pending")], [mk_m(id="n", weight=-4, status="done")]):
        pct, dw, tw, none_flag = rp.compute_percent(ms)
        assert pct == 0 and none_flag, (ms, pct)
        rep = rp.build_report(rp.normalize_state({"goal": "g", "milestones": ms}))
        assert rep["percent"] == 0 and rep["note"] == "no weighted milestones"
        assert "no weighted milestones" in rep["rendered"]
        assert "(milestone-weighted estimate)" in rep["rendered"]

    # Mixed positive and non-positive weights ignore non-positive deterministically
    ms = [
        mk_m(id="a", weight=5, status="done"),
        mk_m(id="b", weight=5, status="pending"),
        mk_m(id="c", weight=0, status="done"),
        mk_m(id="d", weight=-100, status="done"),
    ]
    norm = rp.normalize_state({"milestones": ms})["milestones"]
    pct, dw, tw, nf = rp.compute_percent(norm)
    assert (pct, nf) == (50, False)
    assert dw == 5 and tw == 10

    # 100% exact bar
    full = rp.build_report(rp.normalize_state({"goal": "g", "milestones": [mk_m(id="done", weight=1, status="completed")]}))
    assert full["percent"] == 100
    assert full["rendered"].splitlines()[0] == f"Goal progress: [{rp.BAR_FILL * 20}] 100% (milestone-weighted estimate)"
    assert "(no remaining deliverables)" in full["rendered"]
    for bad in (-5, 0, 1, 50, 100, 500):
        assert 0 <= int(rp.bar_for_percent(bad).count(rp.BAR_FILL) * 5) <= 100


def test_status_transitions_and_done_vs_complete() -> None:
    assert rp.normalize_status("completed") == "done"
    assert rp.normalize_status("IN_PROGRESS") == "active"
    try:
        rp.normalize_status("bogus-status")
        raise AssertionError("expected ValueError on invalid status")
    except ValueError:
        pass

    state = rp.default_state("transitions")
    rp.upsert_milestone(state, "m1", title="First", weight=2)
    assert state["milestones"][0]["status"] == "pending"
    rp.set_milestone_status(state, "m1", "active")
    assert state["milestones"][0]["status"] == "active"
    rp.set_milestone_status(state, "m1", "completed")
    assert state["milestones"][0]["status"] == "done"
    # Bare done records no lessons:
    assert state["lessons"] == []

    try:
        rp.set_milestone_status(state, "unknown", "done")
        raise AssertionError("set status on unknown should fail")
    except rp.ProgressError:
        pass

    m2 = rp.upsert_milestone(state, "m2", title="Second", weight=6)
    try:
        rp.set_milestone_status(state, "unknown_m", "blocked")
        raise AssertionError("block on unknown should fail")
    except rp.ProgressError:
        pass
    rp.set_milestone_status(state, m2["id"], "blocked")
    assert state["milestones"][1]["status"] == "blocked"
    rec = rp.record_reflection(state, milestone_id="m2", lesson="Need rollback snapshot first", adjustment="Verify checkpoint before guest exec")
    assert rec["lesson"] and rec["adjustment"] and len(state["lessons"]) == 1



def test_state_roundtrip_and_storage() -> None:
    with tempfile.TemporaryDirectory(prefix="reprogress-state-") as td:
        p = Path(td) / "nested" / "progress.json"
        state = rp.default_state("Round trip goal", now="2027-03-01T12:00:00Z")
        rp.upsert_milestone(state, "m1", title="A", weight=2.5)
        rp.save_state(state, p, now="2027-03-01T12:05:00Z")
        loaded, warns, existed = rp.load_state(p)
        assert existed and warns == []
        assert loaded["goal"] == "Round trip goal"
        assert loaded["milestones"][0]["weight"] == 2.5
        assert loaded["created_at"] == "2027-03-01T12:00:00Z"
        leftover_tmp = list(p.parent.glob("*.tmp"))
        assert not leftover_tmp, leftover_tmp
        # Missing file does not get created by load
        missing_p = Path(td) / "missing.json"
        st_miss, w_miss, ex_miss = rp.load_state(missing_p)
        assert not ex_miss and not missing_p.exists()
        assert rp.build_report(st_miss, exists=ex_miss, warnings=w_miss)["exists"] is False
        assert "no weighted milestones" in rp.build_report(st_miss, exists=ex_miss)["rendered"]


def test_corrupt_json_recovery_and_backups() -> None:
    with tempfile.TemporaryDirectory(prefix="reprogress-corrupt-") as td:
        p = Path(td) / ".mred" / "progress.json"
        p.parent.mkdir(parents=True)
        bad1 = b"{this is : not valid json!!"
        p.write_bytes(bad1)
        with rp.locked_update(p) as (state, warnings):
            assert state["milestones"] == [] and warnings
        assert not p.exists() or json.loads(p.read_text(encoding="utf-8"))
        backups = sorted(p.parent.glob("progress.json.corrupt*"))
        assert len(backups) == 1, backups
        assert backups[0].read_bytes() == bad1, "original corrupt bytes must be preserved"
        st_save, w_save, _ = rp.load_state(p)
        assert w_save == []

        # Refuse-on-corrupt policy leaves original bytes completely untouched
        bad2 = '["not", "an", "object"]'
        p.write_text(bad2, encoding="utf-8")
        try:
            rp.load_state(p, quarantine=False)
            raise AssertionError("quarantine=False should raise CorruptProgressError")
        except rp.CorruptProgressError:
            pass
        cli_strict = run_cli("show", "--path", str(p), "--strict-state")
        assert cli_strict.returncode == 2, cli_strict
        assert "Corrupt progress state" in cli_strict.stderr
        assert p.read_text(encoding="utf-8") == bad2, "strict failure must not modify or remove file"
        # Without --strict-state, corrupt quarantines into .corrupt.2 rather than overwriting .corrupt
        cli_show = run_cli("show", "--path", str(p), "--json")
        assert cli_show.returncode == 0, cli_show.stderr
        rep = json.loads(cli_show.stdout)
        assert rep["warnings"] and ".corrupt.2" in "\n".join(rep["warnings"])
        b2_path = Path(str(p) + ".corrupt.2")
        assert json.loads(b2_path.read_text(encoding="utf-8")) == ["not", "an", "object"]
        assert Path(str(p) + ".corrupt").read_bytes() == bad1  # never overwritten


def test_bounded_reflection_cap() -> None:
    state = rp.default_state("long")
    for i in range(60):
        rp.record_reflection(
            state,
            milestone_id=f"m{i}",
            lesson="Lenn " + ("lesson文字\n" * 80) + str(i),
            adjustment="Adjust\r\n" * 120,
        )
    assert len(state["lessons"]) == rp.MAX_LESSONS
    for item in state["lessons"]:
        assert len(item["lesson"]) <= 300 and "\n" not in item["lesson"]
        assert len(item["adjustment"]) <= 300 and "\r" not in item["adjustment"]
    assert isinstance(state.get("reflections"), list) and len(state["reflections"]) <= rp.MAX_REFLECTIONS_STORED
    text = rp.carried_lessons_text(state)
    assert len(text) <= rp.MAX_CARRIED_SUMMARY_CHARS, len(text)
    assert 1 <= len(text.split("\n")) <= rp.MAX_LESSONS
    # Normal-sized lessons keep all 5 carried bullets inside total cap:
    moderate = {"lessons": [{"milestone_id": f"m{i}", "lesson": f"Lesson {i} summary", "adjustment": f"Do {i}"} for i in range(10)]}
    mod_text = rp.carried_lessons_text(moderate)
    assert len(mod_text) <= rp.MAX_CARRIED_SUMMARY_CHARS
    assert len(mod_text.split("\n")) == rp.MAX_LESSONS
    assert "Lesson 9 summary" in mod_text and "Lesson 0 summary" not in mod_text

    # Even on untrusted caller input with 100 huge items and 10k-char lines, cap still holds:
    evil_items = [{"milestone_id": "i" * 500, "lesson": "A" * 20000, "adjustment": "B" * 20000} for _ in range(99)]
    evil_items.append({"milestone_id": "detail-z", "lesson": "LAST_MARKER " + "Z" * 20000, "adjustment": "B" * 20000})
    evil_txt = rp.carried_lessons_text({"lessons": evil_items})
    assert len(evil_txt) <= rp.MAX_CARRIED_SUMMARY_CHARS
    assert len(evil_txt.split("\n")) <= rp.MAX_LESSONS
    assert "LAST_MARKER" in evil_txt  # newest lessons are kept, older oversized ones trimmed first


def test_subprocess_cli_and_default_and_override() -> None:
    with tempfile.TemporaryDirectory(prefix="reprogress-cli-") as td:
        project = Path(td) / "case-project"
        project.mkdir()
        # Default path under cwd2 .mred/progress.json via subprocess cwd
        r_init = run_cli("init", "--goal", "Analyze packer IAT", cwd=project)
        assert r_init.returncode == 0, r_init.stderr
        default_file = project / ".mred" / "progress.json"
        assert default_file.is_file()
        assert project.resolve() != Path.cwd().resolve()  # cwd-based default is isolated under tmp, never hardcoded


        for cmd_args in [
            ("add", "m1", "--title", "Slot mapping", "--weight", "3"),
            ("add", "m2", "--title", "EAT check", "--weight", "1"),
            ("add", "m3", "--title", "Context audit", "--weight", "1"),
            ("set", "m2", "--status", "active"),
        ]:
            res = run_cli(*cmd_args, cwd=project)
            assert res.returncode == 0, (cmd_args, res.stderr)

        res_comp = run_cli("complete", "m1", "--lesson", "Group adjacency beats raw pointer probes", "--adjustment", "Audit slots by group before patching", "--json", cwd=project)
        assert res_comp.returncode == 0, res_comp.stderr
        jres = json.loads(res_comp.stdout)
        assert jres["percent"] == 60, jres["percent"]  # weight done=3 of 5 -> 60%
        assert "(milestone-weighted estimate)" in jres["rendered"]
        assert "Group adjacency beats raw pointer probes" in json.dumps(jres["lessons"], ensure_ascii=False)

        res_block = run_cli("block", "m3", "--reason", "missing runtime trace", cwd=project)
        assert res_block.returncode == 0
        res_done = run_cli("done", "m2", cwd=project)
        assert res_done.returncode == 0
        show_s = run_cli("show", cwd=project)
        assert show_s.returncode == 0 and "80%" in show_s.stdout  # done weights 3+1 = 4 of 5 -> 80%
        list_j = run_cli("list", "--json", cwd=project)
        assert json.loads(list_j.stdout)["counts"]["done"] == 2
        rend_j = run_cli("render", "--json", cwd=project)
        assert json.loads(rend_j.stdout)["percent"] == 80

        # Done vs complete separation: `done` added no new lesson entry
        st_after = rp.load_state(default_file)[0]
        assert len(st_after["lessons"]) == 1

        # Unknown complete/done/block fail cleanly with exit code 2 (no silent milestone creation)
        for bad_cmd in [("complete", "nope"), ("done", "nope"), ("block", "nope"), ("add", "bad id", "--weight", "0xZZ")]:
            rbad = run_cli(*bad_cmd, cwd=project)
            assert rbad.returncode == 2, (bad_cmd, rbad.stdout, rbad.stderr)

        # --path override works before OR after subcommand and never touches cwd default
        custom = Path(td) / "elsewhere" / "custom-progress.json"
        for cmd_after in [
            ("--path", str(custom), "--json", "add", "x1", "--weight", "2"),
            ("add", "x2", "--weight", "2", "--path", str(custom), "--json"),
        ]:
            r_over = run_cli(*cmd_after)
            assert r_over.returncode == 0, r_over.stderr
        r_sh = run_cli("--path", str(custom), "--json", "show")
        assert r_sh.returncode == 0 and json.loads(r_sh.stdout)["percent"] == 0
        r_done = run_cli("done", "x1", "--path", str(custom), "--json")
        assert json.loads(r_done.stdout)["percent"] == 50

        # Status alias completed via CLI `add --status completed`
        r_alias = run_cli("add", "x3", "--status", "completed", "--weight", "1", "--path", str(custom), "--json")
        assert any(m["status"] == "done" for m in json.loads(r_alias.stdout)["milestones"] if m["id"] == "x3")


def test_concurrent_writers_do_not_clobber() -> None:
    with tempfile.TemporaryDirectory(prefix="reprogress-locks-") as td:
        p = Path(td) / ".mred" / "progress.json"

        # Cross-process concurrent upserts on distinct ids under OS file lock
        procs = [
            subprocess.Popen(
                [sys.executable, str(CLI), "add", f"p{i}", "--title", f"Task {i}", "--weight", "1", "--path", str(p)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(8)
        ]
        for proc in procs:
            out, err = proc.communicate(timeout=45)
            assert proc.returncode == 0, (proc.returncode, out, err)
        st = rp.load_state(p)[0]
        ids = {m["id"] for m in st["milestones"]}
        assert ids == {f"p{i}" for i in range(8)}, ids

        # Thread-level concurrent reflection appends inside locked_update do not drop records
        def worker(idx: int) -> None:
            with rp.locked_update(p) as (state, _warns):
                rp.record_reflection(state, milestone_id="p0", lesson=f"thread lesson {idx}", adjustment=f"step {idx}")

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(16)))
        st2 = rp.load_state(p)[0]
        assert len(st2["reflections"]) >= 16


def test_complete_title_upsert_isolated_cli() -> None:
    # Independent isolated state: never perturb caller/existing test milestone indices or weights.
    state = rp.default_state("isolated title upsert")
    try:
        rp.set_milestone_status(state, "bare_done_missing", "done", title=None)
        raise AssertionError("bare done with title=None must reject missing milestone")
    except rp.ProgressError:
        pass
    try:
        rp.set_milestone_status(state, "ws_title_only", "done", title="   ")
        raise AssertionError("whitespace-only title must also reject missing milestone")
    except rp.ProgressError:
        pass
    m_new = rp.set_milestone_status(state, "lib_title_create", "done", title="Built from explicit title", weight=3, evidence="unit-ev")
    assert m_new["status"] == "done" and m_new["title"] == "Built from explicit title" and m_new["weight"] == 3

    with tempfile.TemporaryDirectory(prefix="reprogress-title-complete-") as td:
        p = Path(td) / "isolated" / "progress.json"
        r_c = run_cli("complete", "cli_created_by_title", "--title", "CLI created by title", "--weight", "5", "--evidence", "cli-ev", "--json", "--path", str(p), cwd=Path(td))
        assert r_c.returncode == 0, r_c.stderr
        jr = json.loads(r_c.stdout)
        got = [m for m in jr["milestones"] if m["id"] == "cli_created_by_title"]
        assert len(got) == 1 and got[0]["status"] == "done" and jr["percent"] == 100, jr
        before_bytes = p.read_bytes()
        r_bare = run_cli("done", "cli_bare_missing", "--path", str(p), cwd=Path(td))
        assert r_bare.returncode == 2, (r_bare.returncode, r_bare.stdout, r_bare.stderr)
        assert p.read_bytes() == before_bytes, "failed bare done must not rewrite decode state bytes"
        # `complete` on missing WITHOUT --title still fails cleanly as contract requires:
        r_nc = run_cli("complete", "missing_no_title", "--path", str(p), cwd=Path(td))
        assert r_nc.returncode == 2 and p.read_bytes() == before_bytes


def test_workspace_child_display_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="reprogress-disc-") as td:
        base = Path(td) / "workspace"
        a_dir = base / "alpha_case"
        b_dir = base / "beta_case"
        base.mkdir(parents=True, exist_ok=True)
        a_dir.mkdir(parents=True, exist_ok=True)
        b_dir.mkdir(parents=True, exist_ok=True)
        a_file = a_dir / ".mred" / "progress.json"
        b_file = b_dir / ".mred" / "progress.json"
        run_cli("--path", str(a_file), "init", "--goal", "AlphaGoal", cwd=base)
        run_cli("--path", str(b_file), "init", "--goal", "BetaGoal", cwd=base)
        run_cli("--path", str(a_file), "add", "m1", "--title", "AlphaMilestone", "--weight", "1", "--status", "done", cwd=base)
        run_cli("--path", str(b_file), "add", "m1", "--title", "BetaMilestone", "--weight", "1", "--status", "done", cwd=base)
        a_iso = a_file.stat().st_mtime_ns
        os.utime(str(a_file), ns=(a_iso - 50_000_000_000, a_iso - 50_000_000_000))
        b_iso = b_file.stat().st_mtime_ns
        os.utime(str(b_file), ns=(b_iso + 50_000_000_000, b_iso + 50_000_000_000))

        # Child progress files exist, no local .mred under base yet.
        b_sh_before = b_file.read_bytes()
        s1 = run_cli("show", cwd=base)
        assert s1.returncode == 0 and "Goal: BetaGoal" in s1.stdout, (s1.returncode, s1.stdout)
        assert "Inferred workspace child progress file:" in s1.stdout and "beta_case" in s1.stdout
        s_json = json.loads(run_cli("show", "--json", cwd=base).stdout)
        assert s_json["percent"] == 100 and any("Inferred workspace child" in w for w in s_json.get("warnings", [])), s_json
        assert b_file.read_bytes() == b_sh_before
        assert not (base / ".mred").exists(), "read-only show discovery must never create cwd .mred dir"

        # Writes without --path still target local cwd default, never child inferred file!
        w1 = run_cli("add", "rootlocal", "--title", "WriteToLocalRoot", "--weight", "3", cwd=base)
        assert w1.returncode == 0
        assert b_file.read_bytes() == b_sh_before, "write command accidentally mutated child progress tracker"
        assert (base / ".mred" / "progress.json").is_file()

        # Once local tracker exists it wins over child discovery; explicit --path always wins over everything.
        s2 = run_cli("show", cwd=base)
        assert "Goal:" in s2.stdout and "BetaGoal" not in s2.stdout and "Inferred workspace child" not in s2.stdout, s2.stdout
        s3 = run_cli("--path", str(a_file), "show", cwd=base)
        assert "Goal: AlphaGoal" in s3.stdout and "m1: AlphaMilestone" in s3.stdout, s3.stdout
        assert "Inferred workspace child" not in s3.stdout
        spaced_p = Path(td) / "folder with spaces" / ".mred" / "custom.json"
        spaced_p.parent.mkdir(parents=True, exist_ok=True)
        run_cli("--path", str(spaced_p), "init", "--goal", "SpacedPathGoal", cwd=base)
        s_sp = run_cli("show", "--path", str(spaced_p), cwd=base)
        assert s_sp.returncode == 0 and "SpacedPathGoal" in s_sp.stdout

        # Skip dangerous/hidden child directory names like lab, node_modules, cases, dist, dot directories.
        fresh = Path(td) / "fresh_no_root"
        fresh.mkdir()
        for bad_sub in ("lab", "node_modules", "cases", "dist", ".hidden_case"):
            bait_dir = fresh / bad_sub
            bait_dir.mkdir(parents=True, exist_ok=True)
            bf = bait_dir / ".mred" / "progress.json"
            run_cli("--path", str(bf), "init", "--goal", f"BaitGoal_{bad_sub}", cwd=fresh)
            assert bf.is_file()
        ret_fresh = run_cli("show", cwd=fresh)
        assert ret_fresh.returncode == 0 and "0% (milestone-weighted estimate)" in ret_fresh.stdout and "BaitGoal" not in ret_fresh.stdout, ret_fresh.stdout
        assert "Inferred workspace child" not in ret_fresh.stdout

def main() -> int:
    tests = [
        ("percent_math_and_bounds", test_percent_math_and_bounds),
        ("percent_edge_weights_and_clamp", test_percent_edge_weights_and_clamp),
        ("status_transitions_and_done_vs_complete", test_status_transitions_and_done_vs_complete),
        ("complete_title_upsert_isolated_cli", test_complete_title_upsert_isolated_cli),
        ("state_roundtrip_and_storage", test_state_roundtrip_and_storage),
        ("corrupt_json_recovery_and_backups", test_corrupt_json_recovery_and_backups),
        ("bounded_reflection_cap", test_bounded_reflection_cap),
        ("workspace_child_display_discovery", test_workspace_child_display_discovery),
        ("subprocess_cli_and_default_and_override", test_subprocess_cli_and_default_and_override),
        ("concurrent_writers_do_not_clobber", test_concurrent_writers_do_not_clobber),
    ]
    for name, fn in tests:
        fn()
    print(json.dumps({"status": "pass", "count": len(tests), "tests": [n for n, _ in tests]}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
