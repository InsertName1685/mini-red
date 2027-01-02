#!/usr/bin/env python3
"""Deterministic offline stdlib tests for Mini Red supervision protocol and ReAgentRollup.py.

Run standalone (no pytest or network or Hyper-V or VM or target execution required):
    python -B tools/Test-ReSupervisionProtocol.py [--self-test]

Zero third-party dependencies. Exit code 0 only when every suite passes; every non-zero
failure prints clear assertion context and a single machine-readable summary line.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any
from unittest import mock

TOO_DIR = Path(__file__).resolve().parent
ROOT = TOO_DIR.parent
sys.path.insert(0, str(TOO_DIR))
import ReAgentRollup as R  # noqa: E402

SCRIPT_PATH = TOO_DIR / "ReAgentRollup.py"
# All small synthetic fixtures stay strictly inside workbench scratch (allowed write root,
# gitignored, and never bundled into releases).
SCRATCH_TESTS = ROOT / "cases" / ".scratch" / "supervision_protocol_fix" / "self_test_tmp"

# Pre-edit `tools:` raw lines captured BEFORE any agent edit in turn 1 (byte-exact strings).
EXPECTED_PRE_EDIT_TOOLS_RAW: dict[str, str] = {
    "evidence-reviewer.md": "tools: read, grep, glob, web_search",
    "kernel-driver-engineer.md": "tools: read, grep, glob, edit, write, bash, web_search",
    "knowledge-curator.md": "tools: [read, write, grep, glob, bash, web_search]",
    "research-scout.md": "tools: read, grep, glob, web_search",
    "static-scout.md": "tools: read, grep, glob, web_search",
    "structure-analyst.md": "tools: read, grep, glob, web_search",
    "trace-analyst.md": "tools: read, grep, glob, bash, web_search",
    "unpacker-engineer.md": "tools: read, grep, glob, edit, write, bash, web_search",
    "vm-operator.md": "tools: read, grep, glob, bash, web_search",
}
EXPECTED_PRE_EDIT_MODEL_RAW: dict[str, str] = {
    "evidence-reviewer.md": 'model: "@slow"',
    "kernel-driver-engineer.md": 'model: "@slow"',
    "knowledge-curator.md": 'model: "@slow"',
    "research-scout.md": 'model: "@smol"',
    "static-scout.md": 'model: "@smol"',
    "structure-analyst.md": 'model: "@slow"',
    "trace-analyst.md": 'model: "@slow"',
    "unpacker-engineer.md": 'model: "@slow"',
    "vm-operator.md": 'model: "@slow"',
}


class TestRunContext:
    def __init__(self) -> None:
        SCRATCH_TESTS.mkdir(parents=True, exist_ok=True)
        self.root = SCRATCH_TESTS / f"run_{os.getpid()}"
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)

    def subdir(self, name: str) -> Path:
        d = self.root / name
        if d.exists():
            shutil.rmtree(d)
        return d

    def cleanup(self) -> None:
        if self.root.exists():
            shutil.rmtree(self.root)
        # Remove parent test scratch dir if empty so scratch stays clean.
        try:
            if SCRATCH_TESTS.exists() and not any(SCRATCH_TESTS.iterdir()):
                SCRATCH_TESTS.rmdir()
        except OSError:
            pass


def run_cli(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT_PATH), *[str(a) for a in args]],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=20,
    )


def parse_agent_frontmatter(path: Path) -> tuple[str, str, list[str], dict[str, str], str]:
    raw = path.read_bytes().decode("utf-8")
    lines = raw.splitlines()
    assert lines[0].strip() == "---", f"{path} missing initial ---"
    end_idx = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    fm_text = "\n".join(lines[: end_idx + 1])
    fm_map: dict[str, str] = {}
    tools_lines = [ln for ln in lines[1:end_idx] if ln.startswith("tools:")]
    model_lines = [ln for ln in lines[1:end_idx] if ln.startswith("model:")]
    for ln in lines[1:end_idx]:
        if ":" in ln and not ln.startswith(" "):
            fm_map[ln.split(":", 1)[0].strip()] = ln
    tools_raw = tools_lines[0]
    assert raw_tools_only_one(tools_lines), f"{path} expected single tools: line"
    body = "\n".join(lines[end_idx + 1 :]) + ("\n" if raw.endswith("\n") else "")
    return tools_raw, model_lines[0], tools_raw, fm_map, body


def raw_tools_only_one(lines: list[str]) -> bool:
    return len(lines) == 1


def parse_tools_names(tools_raw: str) -> list[str]:
    value = tools_raw.split(":", 1)[1].strip().strip("[]")
    return [x.strip().strip("'\" ") for x in value.split(",") if x.strip()]


# ---------------------------------------------------------------------------
# Suites
# ---------------------------------------------------------------------------


def suite_init_and_reinit(ctx: TestRunContext) -> None:
    d = ctx.subdir("turn1_init")
    data = R.init_rollup(d, "unpacker-engineer", "tag -12 and -10 analysis")
    assert data["role"] == "unpacker-engineer"
    assert data["scope"] == "tag -12 and -10 analysis"
    assert (d / "ROLLUP.md").is_file() and (d / "partials.json").is_file()
    assert R.validate_rollup(d)["total"] == 0

    R.upsert_rollup(
        d,
        record_id="checkpoint-1",
        claim="Early OEP pattern found before first emulator run",
        confidence="observed",
        coverage_done=1,
        coverage_total=3,
        denominator_source="3 candidate entry thunks",
        fingerprint="oep_jump",
        evidence=["trace_slice_1.json"],
    )
    before_preserve = R.validate_rollup(d)
    assert before_preserve["observed"] == 1 and before_preserve["total"] == 1

    # Idempotent re-init updates header/role/scope and never wipes recorded rows.
    time.sleep(0.02)
    data2 = R.init_rollup(d, "unpacker-engineer-v2", "tag -12 and -10 scope widened")
    assert data2["role"] == "unpacker-engineer-v2"
    assert data2["scope"] == "tag -12 and -10 scope widened"
    assert data2["updated_at"] >= data2["created_at"]
    assert len(data2["records"]) == 1 and data2["records"][0]["id"] == "checkpoint-1"
    assert data2["records"][0]["claim"] == "Early OEP pattern found before first emulator run"
    assert R.validate_rollup(d)["observed"] == 1

    # Upserting the same ID replaces only that record and preserves neighbors.
    R.upsert_rollup(
        d,
        record_id="checkpoint-1",
        claim="OEP pattern cross-confirmed by static bytes and 2 seeds",
        confidence="proven",
        coverage_done=3,
        coverage_total=3,
        denominator_source="3 candidate entry thunks",
        evidence=["trace_slice_1.json", "trace_slice_2.json"],
        next_probe="Promote after Blood audit",
    )
    R.upsert_rollup(
        d, record_id="checkpoint-2", claim="Partial helper thunks remain untested", confidence="untested"
    )
    summ = R.validate_rollup(d)
    assert summ["proven"] == 1 and summ["untested"] == 1 and summ["total"] == 2
    assert not (d / ".rollup.lock").exists()


def suite_confidence_validation_and_cli(ctx: TestRunContext) -> None:
    d = ctx.subdir("enum_validation")
    cli = run_cli("init", d, "--role", "trace-analyst", "--scope", "trace slice")
    assert cli.returncode == 0, cli.stderr

    for i, cls in enumerate(R.CONFIDENCE_CLASSES):
        r = run_cli(
            "upsert",
            d,
            "--id",
            f"rec-{cls}",
            "--claim",
            f"Coverage record for {cls}",
            "--confidence",
            cls,
            "--coverage-done",
            str(i),
            "--coverage-total",
            str(max(i + 2, 10)),
            "--denominator-source",
            "5 explicit confidence classes",
            "--fingerprint",
            f"fp_{cls}",
            "--stop-reason",
            "step_slice_boundary",
            "--evidence",
            f"e{cls}_a.json",
            f"e{cls}_b.json",
            "--can-consume",
            "1" if cls in ("proven", "observed") else "0",
            "--next-probe",
            "anchor next check",
        )
        assert r.returncode == 0, f"valid upsert {cls} failed: {r.stderr} {r.stdout}"
        payload = json.loads(r.stdout)
        assert payload["ok"] is True

    pj = d / "partials.json"
    original_bytes = pj.read_bytes()
    doc = json.loads(original_bytes.decode("utf-8"))
    for rec in doc["records"]:
        assert set(rec["coverage"].keys()) == {"done", "total", "denominator_source"}
        assert isinstance(rec["coverage"]["denominator_source"], str)
        assert rec["coverage"]["total"] >= 0
        if rec["confidence"] != "proven":
            assert rec["can_be_promoted_as_ground_truth"] is False
        assert isinstance(rec["can_consume"], bool)
    prov = next(r for r in doc["records"] if r["confidence"] == "proven")
    assert prov["can_be_promoted_as_ground_truth"] is True


    tmp_leaks_before = list(d.glob("*.tmp.*"))
    assert not tmp_leaks_before

    for bad_conf in ("partial", "PROVEN", "Probable", "", True, None, 123, "ground_truth"):
        try:
            R.upsert_rollup(
                d,
                record_id="would-be-invalid",
                claim="Should never be written",
                confidence=bad_conf,  # type: ignore[arg-type]
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"upsert_rollup accepted invalid confidence {bad_conf!r}")
        assert pj.read_bytes() == original_bytes, f"file mutated on invalid confidence {bad_conf!r}"
        assert not list(d.glob("*.tmp.*")), "leftover tmp files after invalid confidence"
        assert not (d / ".rollup.lock").exists()

    # Real CLI rejection for invalid confidence (non-zero rc) and negative coverage.
    base_cli_bad = ["upsert", str(d), "--id", "cli-reject", "--claim", "cli invalid should never persist", "--confidence", "proven"]
    for extra_bad in (("--confidence", "partial"), ("--coverage-done", "-5")):
        before = pj.read_bytes()
        cmd_args = base_cli_bad + list(extra_bad)
        res = subprocess.run([sys.executable, "-B", str(SCRIPT_PATH), *cmd_args], capture_output=True, text=True)
        assert res.returncode != 0, f"CLI unexpectedly succeeded for {cmd_args}: {res.stdout}"
        assert pj.read_bytes() == before
        assert not list(d.glob("*.tmp.*"))

    # Non-integer string coverage_done in Python API must fail with ValueError and no file touch.
    try:
        R.upsert_rollup(
            d,
            record_id="wrong-type",
            claim="wrong coverage type",
            confidence="observed",
            coverage_done="5",  # type: ignore[arg-type]
        )
    except ValueError:
        pass
    else:
        raise AssertionError("string coverage_done accepted")
    assert pj.read_bytes() == original_bytes

    v = run_cli("validate", d)
    assert v.returncode == 0, v.stderr
    vj = json.loads(v.stdout)
    for name in R.CONFIDENCE_CLASSES:
        assert vj[name] == 1, vj
    assert vj["total"] == 5 and vj["ok"] is True

    # Direct integer zero accepted, null coverage fields emitted cleanly as null.
    R.upsert_rollup(
        d,
        record_id="null-coverage",
        claim="Coverage denominator not applicable to unknown external window",
        confidence="unproven_partial",
        coverage_done=0,
        coverage_total=None,
        denominator_source="unknown from partial window",
    )
    zero_rec = next(r for r in json.loads(pj.read_text(encoding="utf-8"))["records"] if r["id"] == "null-coverage")
    assert zero_rec["coverage"]["done"] == 0 and zero_rec["coverage"]["total"] is None


def suite_atomic_failure_injection(ctx: TestRunContext) -> None:
    d = ctx.subdir("atomic_write_crash")
    R.init_rollup(d, "trace-analyst", "atomic testing")
    R.upsert_rollup(d, record_id="pre", claim="Existing good baseline record", confidence="observed")

    jp = d / "partials.json"
    before = jp.read_bytes()
    orig_replace = R._replace_file

    def failing_replace(src: Path, dst: Path) -> None:
        raise OSError("simulated ENOSPC / power loss at atomic rename")

    # Patch internal replace callback (module-specific, safe even under parallel execution).
    with mock.patch.object(R, "_replace_file", side_effect=failing_replace):
        try:
            R.upsert_rollup(
                d,
                record_id="during-crash",
                claim="This update must never overwrite baseline on rename crash",
                confidence="proven",
            )
        except OSError:
            pass
        else:
            raise AssertionError("expected simulated OSError from _replace_file")
    # Fresh lookup ensures patch restored cleanly.
    assert R._replace_file is orig_replace
    assert jp.read_bytes() == before, "partial or corrupted write replaced baseline file"
    summary = R.validate_rollup(d)
    assert summary["total"] == 1 and summary["observed"] == 1
    assert not list(d.glob("*.tmp.*")), f"temp files left after crash: {list(d.glob('*.tmp.*'))}"
    assert not (d / ".rollup.lock").exists(), ".rollup.lock leaked after crash"

    # Also exercise directly via mocks where os.replace itself fails (to prove internal chain calls os.replace).
    with mock.patch.object(R.os, "replace", side_effect=PermissionError("simulated Win32 lock deny on rename")):
        try:
            R.upsert_rollup(d, record_id="win-lock-crash", claim="win replace fail", confidence="observed")
        except PermissionError:
            pass
        else:
            raise AssertionError("expected PermissionError from os.replace patch point")
    assert jp.read_bytes() == before
    assert R.validate_rollup(d)["total"] == 1
    assert not list(d.glob("*.tmp.*"))

    # Invalid schema in memory before serialization must never create a temp file.
    bad = json.loads(before.decode("utf-8"))
    bad["records"][0]["confidence"] = "unproven_typo"
    try:
        R._atomic_write_json(jp, bad)
    except R.RollupValidationError:
        pass
    else:
        raise AssertionError("_atomic_write_json accepted confidence typo before os.replace")
    assert jp.read_bytes() == before
    assert not list(d.glob("*.tmp.*"))


def suite_concurrent_40_upserts_and_limited_concurrency(ctx: TestRunContext) -> None:
    d = ctx.subdir("concurrent_40_records")
    R.init_rollup(d, "concurrent-workers", "40 disjoint record stress")

    def write_item(i: int) -> int:
        cls = R.CONFIDENCE_CLASSES[i % len(R.CONFIDENCE_CLASSES)]
        R.upsert_rollup(
            d,
            record_id=f"thread-task-{i:02d}",
            claim=f"Disjoint discovery #{i} under 4-thread contention",
            confidence=cls,
            coverage_done=i,
            coverage_total=40,
            denominator_source="fixed 40 tasks",
            fingerprint=f"task-fp-{i}",
            evidence=[f"ev/task_{i:02d}.json"],
            next_probe=f"probe-{i}",
        )
        # Touch known small interleaving to force re-ordering under lock.
        if i % 5 == 0:
            time.sleep(0.002)
        return i

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        ids_done = sorted(pool.map(write_item, range(40)))
    assert ids_done == list(range(40))

    raw_text = (d / "partials.json").read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    rec_ids = {r["id"] for r in parsed["records"]}
    expected_ids = {f"thread-task-{i:02d}" for i in range(40)}
    assert len(parsed["records"]) == 40
    assert rec_ids == expected_ids, f"lost record updates: missing {len(expected_ids - rec_ids)} IDs"
    assert R.validate_rollup(d)["total"] == 40
    assert parsed["counts"] == R.compute_counts(parsed["records"])
    assert not (d / ".rollup.lock").exists(), ".rollup.lock was not cleaned up"
    assert not list(d.glob("*.rollup*tmp*")) and not list(d.glob("*.tmp.*"))

    # Cross-process check (2 subprocess workers doing 5 disjoint upserts each concurrently -> all 10 present).
    procs = []
    for worker_index in (0, 1):
        script_code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import ReAgentRollup as R\n"
            "d = sys.argv[2]; w = int(sys.argv[3])\n"
            "for k in range(5):\n"
            "    i = w*5 + k\n"
            "    R.upsert_rollup(d, record_id=f'proc-{i:02d}', claim=f'proc {i}', confidence='observed')\n"
        )
        p = subprocess.Popen(
            [sys.executable, "-B", "-c", script_code, str(TOO_DIR), str(d), str(worker_index)],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append(p)
    for p in procs:
        _, err = p.communicate(timeout=30)
        assert p.returncode == 0, f"subprocess writer failed: {err}"
    after_doc = json.loads((d / "partials.json").read_text(encoding="utf-8"))
    assert len(after_doc["records"]) == 40 + 10 == 50
    assert R.validate_rollup(d)["total"] == 50
    assert not (d / ".rollup.lock").exists()


def suite_narrative_preservation(ctx: TestRunContext) -> None:
    d = ctx.subdir("narrative_preserve")
    R.init_rollup(d, "unpacker-engineer", "narrative test")
    R.upsert_rollup(
        d,
        record_id="an-1",
        claim="Hashes match across two traces byte-exact, containing pipe `a|b`",
        confidence="model_failure",
        coverage_done=0,
        coverage_total=14,
        denominator_source="14 tags in group",
        fingerprint="UC_ERR_INSN_INVALID",
        stop_reason="AVX2 vinsertf128 at 31,414 steps | bad mnemonic",
        evidence=["evidence/avx_trace_1.json", "evidence/microdis_dump.txt"],
        next_probe="Run tag on real guest CPU or decode single insn",
    )

    md_file = d / "ROLLUP.md"
    original_md = md_file.read_text(encoding="utf-8")
    prefix_insert = "## Worker Freeform Analysis Tail\n\nCUSTOM_NARRATIVE_SENTINEL_AWAKE_Q9_123456 unchanged content:\n- line 1 with | pipes\n- line 2\n"
    # Put custom narrative AFTER marker end (never overwritten), and custom preface BEFORE begin marker (preserved too).
    custom_preface_marker = "# WORKER CUSTOM HEADER PREFIX_IDWIO9\n\n"
    merged_input = original_md.replace("# ROLLUP", custom_preface_marker + "# ROLLUP", 1) + "\n\n" + prefix_insert
    md_file.write_text(merged_input, encoding="utf-8")

    R.upsert_rollup(
        d,
        record_id="an-2",
        claim="Second independent observation added while custom prose preserved",
        confidence="unproven_partial",
        coverage_done=2,
        coverage_total=14,
        denominator_source="14 tags",
        evidence=["evidence/p2.json"],
    )
    md_after = md_file.read_text(encoding="utf-8")
    assert custom_preface_marker in md_after, f"custom prefix was wiped:\n{md_after[:300]}"
    assert prefix_insert in md_after, f"custom post-script narrative was wiped or mutated: {md_after[-400:]}"

    # Check exact counts summary header inside marker block.
    block_start = md_after.index(R.MARKER_BEGIN)
    block_end = md_after.index(R.MARKER_END)
    above = md_after[:block_start]
    below = md_after[block_end + len(R.MARKER_END) :]
    assert above.startswith(custom_preface_marker)
    assert prefix_insert.strip() in below
    block = md_after[block_start : block_end + len(R.MARKER_END)]
    assert "2 records (0 proven, 0 observed, 1 unproven_partial, 1 model_failure, 0 untested)" in block, block[:600]
    assert "Updated: " in block
    assert "evidence/avx_trace_1.json" in block and "evidence/microdis_dump.txt" in block
    assert "UC_ERR_INSN_INVALID" in block and "AVX2 vinsertf128" in block.replace("\\|", "|")

    # Re-init also preserves custom narrative sections and existing 2 records.
    R.init_rollup(d, "unpacker-engineer", "narrative test updated")
    md2 = md_file.read_text(encoding="utf-8")
    assert prefix_insert in md2 and custom_preface_marker in md2
    assert R.validate_rollup(d)["total"] == 2


def suite_validate_rejects_bad_states(ctx: TestRunContext) -> None:
    d = ctx.subdir("validate_corrupt_states")
    R.init_rollup(d, "tracer", "validate tests")
    R.upsert_rollup(d, record_id="good1", claim="Baseline valid record", confidence="proven")
    pj = d / "partials.json"
    good_bytes = pj.read_bytes()

    ways_to_corrupt = []
    # 1. Truncated JSON bytes
    truncated = good_bytes[: len(good_bytes) // 2]
    ways_to_corrupt.append(lambda p: p.write_bytes(truncated))

    # 2. Missing required root field
    miss_root = json.loads(good_bytes.decode("utf-8"))
    del miss_root["role"]
    ways_to_corrupt.append(lambda p, m=miss_root: p.write_text(json.dumps(m), encoding="utf-8"))

    # 3. Invalid record confidence string
    bad_conf = json.loads(good_bytes.decode("utf-8"))
    bad_conf["records"][0]["confidence"] = "definitely_proven"
    ways_to_corrupt.append(lambda p, b=bad_conf: p.write_text(json.dumps(b), encoding="utf-8"))

    # 4. Missing required record field (coverage)
    bad_rec = json.loads(good_bytes.decode("utf-8"))
    del bad_rec["records"][0]["coverage"]
    ways_to_corrupt.append(lambda p, b=bad_rec: p.write_text(json.dumps(b), encoding="utf-8"))

    # 5. Wrong coverage numeric type (string "3" instead of int 3)
    bad_cov_type = json.loads(good_bytes.decode("utf-8"))
    bad_cov_type["records"][0]["coverage"]["done"] = "3"
    ways_to_corrupt.append(lambda p, b=bad_cov_type: p.write_text(json.dumps(b), encoding="utf-8"))

    # 6. Root not an object (top-level array)
    ways_to_corrupt.append(lambda p: p.write_text(json.dumps([1, 2, 3]), encoding="utf-8"))

    for idx, apply_corrupt in enumerate(ways_to_corrupt):
        apply_corrupt(pj)
        try:
            R.validate_rollup(d)
        except (ValueError, FileNotFoundError):
            pass
        else:
            raise AssertionError(f"validate_rollup accepted corruption #{idx}")
        cli = run_cli("validate", d)
        assert cli.returncode != 0, f"CLI validate accepted corrupt state #{idx}: {cli.stdout}"
        pj.write_bytes(good_bytes)
        assert R.validate_rollup(d)["ok"] is True

    # Missing ROLLUP.md must make validate fail even though partials.json valid.
    md_file = d / "ROLLUP.md"
    md_bytes = md_file.read_bytes()
    md_file.unlink()
    fails_missing_md = False
    try:
        R.validate_rollup(d)
    except ValueError:
        fails_missing_md = True
    assert fails_missing_md
    assert run_cli("validate", d).returncode != 0
    md_file.write_bytes(md_bytes)
    assert run_cli("validate", d).returncode == 0


def suite_classify_simulator_stop_matrix(_ctx: TestRunContext) -> None:
    # A. partial_minidump_unmapped_data -> partial_dump_unmapped_pointer
    c = R.classify_simulator_stop(
        {
            "error_name": "UC_ERR_READ_UNMAPPED",
            "fault_address": "0x7ffe12341000",
            "in_memory64_ranges": False,
            "synthetic_pages_filled": False,
            "in_initial_context_pointer_domain": False,
            "steps_executed": 195,
            "instruction_step_limit": 120000,
            "repeated_state_hashes": 0,
            "rdtsc_observed": False,
            "python_model_exception": None,
        }
    )
    assert c["category"] == "partial_dump_unmapped_pointer", c
    assert "partial_minidump_unmapped_data" in (c["stop_pattern"], "partial_minidump_unmapped_data")
    assert c["confidence_class"] == "unproven_partial"
    assert c["should_promote_bare"] is False and c["can_be_promoted_as_ground_truth"] is False
    assert "cross-seed" in c["route_action"].lower() or "cross seed" in c["route_action"].lower()
    assert "hardware" in c["route_action"].lower()
    assert "never" in c["route_action"].lower() and "synthetic" in c["route_action"].lower()

    # Exact VA boundary: 0xFFFF (<0x10000) follows missing-context class, 0x10000+0x1 and 0x10000 canonical user VA go partial-dump.
    b_low = R.classify_simulator_stop(
        {"error_name": "UC_ERR_READ_UNMAPPED", "fault_address": "0xFFFF", "in_memory64_ranges": False, "in_initial_context_pointer_domain": None}
    )
    assert b_low["category"] == "insufficient_initial_context_for_embedding", b_low
    b_boundary = R.classify_simulator_stop(
        {"fault_address": "0x10000", "in_memory64_ranges": False, "error_name": "UC_ERR_READ_UNMAPPED"}
    )
    assert b_boundary["category"] == "partial_dump_unmapped_pointer", b_boundary
    b_high = R.classify_simulator_stop({"fault_address": 0x10001, "in_memory64_ranges": False})
    assert b_high["category"] == "partial_dump_unmapped_pointer"

    # B. synthetic_assumption_only even on clean return (tag -10 M1 vs -12 M2 rule handle in invariance).
    syn_clean = R.classify_simulator_stop(
        {"synthetic_pages_filled": True, "returned_cleanly": True, "status": "clean_return", "steps_executed": 447, "in_memory64_ranges": True}
    )
    assert syn_clean["category"] == "synthetic_assumption_only", syn_clean
    assert syn_clean["confidence_class"] == "unproven_partial"
    assert syn_clean["should_promote_bare"] is False and syn_clean["can_promote"] is False
    syn_partial = R.classify_simulator_stop({"synthetic_pages_filled": True, "steps_executed": 1000, "instruction_step_limit": 1000})
    assert syn_partial["category"] == "synthetic_assumption_only"
    assert syn_partial["should_promote_bare"] is False and syn_partial["can_promote"] is False

    # C. unemulated_isa_extension -> model_failure
    avx = R.classify_simulator_stop(
        {
            "error_name": "UcError: Invalid instruction (UC_ERR_INSN_INVALID)",
            "last_instruction_mnemonic": "vinsertf128",
            "last_instruction_bytes_hex": "c4e37819c101",
            "steps_executed": 31414,
            "instruction_step_limit": 120000,
            "fault_address": None,
        }
    )
    assert avx["category"] == "unemulated_isa_extension" and avx["confidence_class"] == "model_failure", avx
    assert avx["should_promote_bare"] is False
    ra_avx = avx["route_action"].lower()
    assert "decoded_not_executed" in ra_avx and "hardware" in ra_avx and "never" in ra_avx
    # Kernel-style AVX-512 / XCR0 variants and explicit SIMD KeyError go model_failure too (not generic python bug first).
    xmm_zero_bytes = R.classify_simulator_stop({"error_name": "UC_ERR_INSN_INVALID", "last_instruction_mnemonic": "vshufi32x4"})
    assert xmm_zero_bytes["category"] == "unemulated_isa_extension" and xmm_zero_bytes["confidence_class"] == "model_failure"
    assert R.classify_simulator_stop({"last_instruction_mnemonic": "xgetbv"})["confidence_class"] == "model_failure"
    assert R.classify_simulator_stop({"last_instruction_mnemonic": "vmovdqu64"})["confidence_class"] == "model_failure"
    simd_keyerror = R.classify_simulator_stop(
        {"python_model_exception": "KeyError: XCR0 not supported for AVX512", "last_instruction_mnemonic": "xgetbv"}
    )
    assert simd_keyerror["category"] == "unemulated_isa_extension" and simd_keyerror["confidence_class"] == "model_failure"

    # D. timing_poisoned_predicate -> rdtsc_dependent_opaque_branch fingerprint
    rdtsc_bt = R.classify_simulator_stop(
        {
            "rdtsc_observed": True,
            "last_instruction_mnemonic": "bt",
            "last_instruction_bytes_hex": "0fa3da",
            "instructions_tail": "shl rdx, 0x20; or rax, rdx; imul rsi, rax, 3; add r11, rsi; bt r11d, edx",
            "steps_executed": 4120,
        }
    )
    assert rdtsc_bt["category"] == "timing_poisoned_predicate", rdtsc_bt
    assert rdtsc_bt["failure_fingerprint"] == "rdtsc_dependent_opaque_branch"
    assert rdtsc_bt["confidence_class"] in ("model_failure", "unproven_partial")
    r_txt = rdtsc_bt["route_action"].lower()
    assert "tune" in r_txt and "tsc" in r_txt and "forb" in r_txt  # strict prohibition against TSC tuning present

    # E. tight_cycle_non_monotonic_loop vs real monotonic progress boundary at 120k steps
    tag7 = R.classify_simulator_stop(
        {
            "steps_executed": 120000,
            "instruction_step_limit": 120000,
            "repeated_state_hashes": 7,
            "bytes_written_delta": 0,
            "cursor_delta": 0,
            "total_bytes_written_so_far": 48,
            "last_instruction_mnemonic": "ror",
            "error_name": "STEP_LIMIT_BUDGET_EXHAUSTED",
        }
    )
    assert tag7["category"] == "tight_cycle_non_monotonic_loop" or tag7["stop_pattern"] == "tight_cycle_non_monotonic_loop"
    assert tag7["confidence_class"] == "unproven_partial"
    assert "stop" in tag7["route_action"].lower() and ("loop" in tag7["route_action"].lower())
    # Boundary: repeated_state_hashes == 2 (minimum) and zero delta -> tight cycle; repeated_state_hashes == 1
    # with ONLY monotonic bytes progress still handled by monotonic branch at budget limit.
    rep2 = R.classify_simulator_stop({"repeated_state_hashes": 2, "bytes_written_delta": 0, "cursor_delta": 0})
    assert rep2["category"] == "tight_cycle_non_monotonic_loop"
    rep1_nofinger = R.classify_simulator_stop({"repeated_state_hashes": 1, "bytes_written_delta": 0, "cursor_delta": 0})
    assert rep1_nofinger["category"] != "tight_cycle_non_monotonic_loop"

    mono = R.classify_simulator_stop(
        {
            "steps_executed": 120000,
            "instruction_step_limit": 120000,
            "bytes_written_delta": 128,
            "cursor_delta": 64,
            "repeated_state_hashes": 0,
            "error_name": "STEP_LIMIT_BUDGET_EXHAUSTED",
        }
    )
    assert mono["category"] == "monotonic_progress_budget_exhausted", mono
    assert mono["confidence_class"] == "unproven_partial"
    assert mono["one_bounded_extension_allowed"] is True and mono["suggested_additional_steps"] > 0
    mono_rep = R.classify_simulator_stop(
        {"repeated_state_hashes": 5, "bytes_written_delta": 32, "cursor_delta": 0, "instruction_step_limit": 1000}
    )
    assert mono_rep["category"] == "monotonic_progress_budget_exhausted"

    # F. missing_context_or_null_ptr (0x30 low field offset on tags -8/-11) -> insufficient_initial_context_for_embedding
    ctxbug = R.classify_simulator_stop(
        {
            "error_name": "UC_ERR_READ_UNMAPPED",
            "fault_address": "0x30",
            "in_initial_context_pointer_domain": False,
            "in_memory64_ranges": False,
            "steps_executed": 220,
        }
    )
    assert ctxbug["category"] == "insufficient_initial_context_for_embedding", ctxbug
    assert ctxbug["confidence_class"] == "unproven_partial"
    assert ctxbug["should_promote_bare"] is False and "0x30" in ctxbug["route_action"]

    # G. harness_script_exception -> harness_local_tool_bug_not_target_semantics + untested
    pybug = R.classify_simulator_stop(
        {
            "python_model_exception": "unsupported operand type(s) for &: 'NoneType' and 'int'",
            "traceback_summary": "line 182: val & 0xFF",
            "steps_executed": 903,
        }
    )
    assert pybug["category"] == "harness_local_tool_bug_not_target_semantics", pybug
    assert pybug["confidence_class"] == "untested" and pybug["can_consume_for_hypothesis_only"] is False
    assert "never" in pybug["route_action"].lower()

    # Fallback for unknown stop patterns: conservative metadata as required.
    unk = R.classify_simulator_stop({"error_name": "UC_ERR_UNKNOWN_MAGIC", "steps_executed": 88, "stop_reason": "unknown exit flag"})
    assert unk["category"] == "unclassified_partial_stop"
    assert unk["confidence_class"] == "unproven_partial"
    assert unk["can_consume_for_hypothesis_only"] is True
    assert unk["should_promote_bare"] is False and unk["can_be_promoted_as_ground_truth"] is False

    # Every output across all branches shares invariant non-promotion flags for bare promotion.
    for rec in (c, b_low, b_boundary, b_high, syn_clean, syn_partial, avx, rdtsc_bt, tag7, mono, mono_rep, ctxbug, pybug, unk):
        assert rec["should_promote_bare"] is False
        assert rec["can_be_promoted_as_ground_truth"] is False
        assert rec["confidence_class"] in R.CONFIDENCE_SET


def _run_record(seed_id: str, steps: int, *, rax: str | None = "0x0", independent: bool = True, writes: dict[str, str] | None = None) -> dict[str, Any]:
    if writes is None:
        writes = {f"0x{8 * i:x}": hex(i + 1) for i in range(9)}
    return {
        "seed_id": seed_id,
        "address_space_independent": independent,
        "address_layout_id": f"layout-{seed_id}",
        "status": "clean_return",
        "completed_to_real_continuation": True,
        "return_rip_rva": hex(0xB098F0),
        "return_rax": rax,
        "written_outputs": writes,
        "steps_executed": steps,
    }


def suite_invariance_tag12_vs_tag10(ctx: TestRunContext) -> None:
    m1 = _run_record("M1-synthetic", 447)
    m2 = _run_record("M2-real-args", 574)
    # M2 values preserved hex numerals but distinct string form "0x01" -> normalized must match all!
    m2_mixed = dict(m2)
    m2_mixed["return_rax"] = 0
    m2_mixed["return_rip_rva"] = 0xB098F0
    m2_mixed["written_outputs"] = {str(int(k, 16)): str(int(v, 16)) for k, v in m2["written_outputs"].items()}
    good = R.assert_ground_truth_invariant([m1, m2_mixed])
    assert good["ok"] is True, good
    assert good["invariant_writes_count"] == 9, good
    assert good["mismatches"] == [], good
    assert good["shared_rax"] == "0x0"
    assert set(("ok", "reason", "shared_rax", "shared_return_rip", "invariant_writes_count", "mismatches")).issubset(good.keys())

    # Tag -10 shape: M1 clean return, M2 faulting on unmapped heap access at 195 instructions.
    m2_fault = {
        "seed_id": "M2-real-args",
        "address_space_independent": True,
        "address_layout_id": "layout-M2-real-args",
        "status": "error",
        "error_name": "unmapped_data_access",
        "completed_to_real_continuation": False,
        "steps_executed": 195,
        "return_rax": "0x0",  # stale value from prior register — must NOT rescue invariance
    }
    fail_tag10 = R.assert_ground_truth_invariant([m1, m2_fault])
    assert fail_tag10["ok"] is False and isinstance(fail_tag10["reason"], str) and fail_tag10["reason"]
    assert "195" in fail_tag10["reason"] or "uncompleted" in fail_tag10["reason"].lower()

    # Overlapping writes intersection rule: extra trivial keys on one side alone do not break agreement
    # unless they overlap across ALL runs and differ.
    extra_nonoverlap = dict(m2)
    extra_nonoverlap["written_outputs"] = {**m2["written_outputs"], "0x900": "0x9999"}
    assert R.assert_ground_truth_invariant([m1, extra_nonoverlap])["ok"] is True

    bad_single_cases: list[tuple[str, Any]] = []
    bad_single_cases.append(("single completed run", [m1]))
    bad_single_cases.append(("reused seed_id", [m1, dict(m2, seed_id=m1["seed_id"])]))
    bad_single_cases.append(("all fixed address space", [dict(m1, address_space_independent=False), dict(m2, address_space_independent=False)]))
    bad_single_cases.append(("only one address_space_independent", [m1, dict(m2, address_space_independent=False)]))
    bad_single_cases.append(("fixed explicit layout for all", [
        dict(m1, address_layout_id="same-layout-0"),
        dict(m2, address_layout_id="same-layout-0"),
    ]))
    bad_single_cases.append(("M1 clean + M2 unmapped_data_access step 195", [m1, m2_fault]))
    bad_single_cases.append(("differing return_rax", [m1, dict(m2, return_rax="0x1")]))
    bad_single_cases.append(("mixed null RAX vs non-null RAX", [dict(m1, return_rax=None), dict(m2, return_rax="0x0")]))
    bad_single_cases.append(("differing return_rip_rva", [m1, dict(m2, return_rip_rva="0xb098f4")]))
    bad_w = dict(m2["written_outputs"])
    bad_w["0x20"] = "0xdeadbeef"
    bad_single_cases.append(("differing written qword in intersection", [m1, dict(m2, written_outputs=bad_w)]))
    bad_single_cases.append(("not completed_to_real_continuation=True", [m1, dict(m2, completed_to_real_continuation=False)]))
    bad_single_cases.append(("missing seed_id", [m1, dict(m2, seed_id=None)]))
    bad_single_cases.append(("malformed non-list", "not a list"))
    bad_single_cases.append(("malformed non-dict items", [1, 2]))

    for label, runs in bad_single_cases:
        res = R.assert_ground_truth_invariant(runs)  # type: ignore[arg-type]
        assert isinstance(res, dict) and res.get("ok") is False, f"case should fail ({label}): {res}"
        for key in ("ok", "reason", "shared_rax", "shared_return_rip", "invariant_writes_count", "mismatches"):
            assert key in res, f"missing response key {key} in {label}"

    # Intentional void return as explicit None on all runs is consistent.
    assert R.assert_ground_truth_invariant([dict(m1, return_rax=None), dict(m2, return_rax=None)])["ok"] is True

    # CLI `--check-invariance` exit codes 0 and clean 1 with dict result JSON.
    pass_f = ctx.root / "inv_pass.json"
    fail_f = ctx.root / "inv_fail.json"
    pass_f.write_text(json.dumps([m1, m2]), encoding="utf-8")
    fail_f.write_text(json.dumps([m1, m2_fault]), encoding="utf-8")
    cli_ok = run_cli("--check-invariance", pass_f)
    assert cli_ok.returncode == 0, cli_ok.stderr + cli_ok.stdout
    assert json.loads(cli_ok.stdout)["ok"] is True
    cli_bad = run_cli("--check-invariance", fail_f)
    assert cli_bad.returncode == 1, f"expected exact exit 1 on invariance fail, got {cli_bad.returncode}: {cli_bad}"
    assert json.loads(cli_bad.stdout)["ok"] is False

    # CLI classifier flag smoke test (pure deterministic output).
    fp_f = ctx.root / "stop_fp.json"
    fp_f.write_text(json.dumps({"error_name": "UC_ERR_INSN_INVALID", "last_instruction_mnemonic": "vinsertf128"}), encoding="utf-8")
    res_fp = run_cli("--classify-stop", fp_f)
    assert res_fp.returncode == 0 and json.loads(res_fp.stdout)["confidence_class"] == "model_failure"


def _snap(ts: float, *, cov: int = 10, prov: int = 2, fp: str = "rec_sha_A", ash: str = "art_sha_A",
          err: str | None = None, req: int | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {
        "observed_at_unix": float(ts),
        "partials_records_fingerprint": fp,
        "coverage_done_sum": cov,
        "proven_count": prov,
        "artifacts_freeform_sha": ash,
        "last_error_signature": err,
    }
    if req is not None:
        d["request_count"] = req
    return d


def suite_zero_progress_and_cancel_allowlist(ctx: TestRunContext) -> None:
    # Positive: pure content-identical zero progress over >=3 snapshots spanning >=180s.
    assert R.detect_verified_zero_progress([_snap(1000), _snap(1100), _snap(1200)])["verified_zero_progress"] is True
    # Boundary exact 180.0s span inclusive; 179.9s excluded.
    assert R.detect_verified_zero_progress([_snap(1000), _snap(1090), _snap(1180)])["verified_zero_progress"] is True
    assert R.detect_verified_zero_progress([_snap(1000), _snap(1080), _snap(1179.9)])["verified_zero_progress"] is False
    # Only 2 snapshots cannot satisfy >=3 checks even over a wide span.
    assert R.detect_verified_zero_progress([_snap(1000), _snap(1300)])["verified_zero_progress"] is False

    # Progress in proven_count or coverage mid-window must NOT be zero progress.
    assert not R.detect_verified_zero_progress([_snap(0, prov=0), _snap(120, prov=1), _snap(220, prov=1)])["verified_zero_progress"]
    assert not R.detect_verified_zero_progress([_snap(0, cov=10), _snap(120, cov=15), _snap(220, cov=15)])["verified_zero_progress"]

    # Content fingerprint or artifact hash changing on middle snapshot must NOT be zero progress.
    assert not R.detect_verified_zero_progress([_snap(0), _snap(120, fp="new_hash_B"), _snap(220, fp="new_hash_B")])["verified_zero_progress"]
    assert not R.detect_verified_zero_progress([_snap(0), _snap(120, ash="new_art_H1"), _snap(220, ash="new_art_H1")])["verified_zero_progress"]
    assert not R.detect_verified_zero_progress([_snap(0), _snap(120, ash="changed_art"), _snap(220)])["verified_zero_progress"]

    # Dedicated high-request-count tests explicitly ignoring request_count:
    # 1) snapshots where ONLY request counters rose 201 -> 260 without any content/coverage advance:
    #    each independent positive property reads True (request counter itself ignored, does not block loop detection).
    flat_high_req = [
        _snap(1000, req=201),
        _snap(1100, req=230),
        _snap(1200, req=260),
    ]
    assert R.detect_verified_zero_progress(flat_high_req)["verified_zero_progress"] is True
    # 2) rising request_count from 201 to 260 while content hashes/coverage ADVANCED:
    #    verified_zero_progress MUST return False (never mistake request count or content growth for failure).
    advancing_with_high_req = [
        _snap(1000, cov=10, prov=1, fp="sha1", ash="art1", req=201),
        _snap(1100, cov=14, prov=2, fp="sha2", ash="art2", req=235),
        _snap(1200, cov=20, prov=4, fp="sha3", ash="art3", req=260),
    ]
    assert R.detect_verified_zero_progress(advancing_with_high_req)["verified_zero_progress"] is False

    # Unchanged stale error traceback repeated across checks = stuck loop True; changing bugs being solved = False.
    same_stale = [
        _snap(0, err="UC_ERR_READ_UNMAPPED rip=0x12345"),
        _snap(100, err="UC_ERR_READ_UNMAPPED rip=0x12345"),
        _snap(200, err="UC_ERR_READ_UNMAPPED rip=0x12345"),
    ]
    assert R.detect_verified_zero_progress(same_stale)["verified_zero_progress"] is True
    changing_blocks = [
        _snap(0, err="UC_ERR_READ_UNMAPPED rip=0x111"),
        _snap(100, err="UC_ERR_INSN_INVALID rip=0x222"),
        _snap(200, err="UC_ERR_READ_UNMAPPED rip=0x333"),
    ]
    assert R.detect_verified_zero_progress(changing_blocks)["verified_zero_progress"] is False

    # Real on-disk rollup snapshots via take_rollup_snapshot: untouched rollup timestamps don't fool it;
    # writing new proven_artifacts.txt content changes artifacts_freeform_sha -> flips to False immediately.
    d = ctx.subdir("snapshot_disk_helper")
    R.init_rollup(d, "assistant", "zero progress live checker")
    R.upsert_rollup(d, record_id="u1", claim="thumb", confidence="unproven_partial", coverage_done=1, coverage_total=10)
    snap1 = R.take_rollup_snapshot(d, observed_at_unix=1000.0, request_count=200)
    snap2 = R.take_rollup_snapshot(d, observed_at_unix=1100.0, request_count=205)
    snap3_pre = R.take_rollup_snapshot(d, observed_at_unix=1200.0, request_count=215)
    assert R.detect_verified_zero_progress([snap1, snap2, snap3_pre])["verified_zero_progress"] is True
    (d / "proven_artifacts.txt").write_text("new_proof_dump.bin sha256=deadbeef001122\n", encoding="utf-8")
    snap4_after = R.take_rollup_snapshot(d, observed_at_unix=1320.0, request_count=250)
    assert R.detect_verified_zero_progress([snap2, snap3_pre, snap4_after])["verified_zero_progress"] is False

    # Cancellation allowlist pure contract (exact function names).
    allowed_codes = {
        "safety_boundary_violation",
        "shared_resource_conflict",
        "memory_cpu_runaway",
        "verified_zero_progress_loop",
        "hard_budget_envelope_synthesis_rescue_only",
    }
    for code in allowed_codes:
        assert R.permitted_parent_cancellation_class(code) is True, code
    forbidden_codes = [
        "soft_request_budget_exceeded",
        "ignored_parent_tool_count_countdown",
        "slow_flex_latency",
        "still_researching_new_traces_past_200_requests",
        "soft_budget",
        "just_because_200_1",
        "",
        None,
    ]
    for code in forbidden_codes:
        assert R.permitted_parent_cancellation_class(code) is False, code  # type: ignore[arg-type]

    # Parent decision helper enforcing evidence for loop and rescue codes.
    assert R.parent_cancellation_decision("soft_request_budget_exceeded")["allowed"] is False
    assert R.parent_cancellation_decision("ignored_parent_tool_count_countdown")["allowed"] is False
    assert R.parent_cancellation_decision("safety_boundary_violation")["allowed"] is True
    assert R.parent_cancellation_decision("shared_resource_conflict", {"bad_sample_action": "touch replica.blood replica"})["allowed"] is True
    assert R.parent_cancellation_decision("verified_zero_progress_loop")["allowed"] is False
    true_zp = R.detect_verified_zero_progress([_snap(0), _snap(100), _snap(200)])
    assert R.parent_cancellation_decision("verified_zero_progress_loop", evidence=true_zp)["allowed"] is True
    assert R.parent_cancellation_decision("hard_budget_envelope_synthesis_rescue_only", evidence={
        "last_rescue_steer_sent_without_persist": True, "hard_cutoff_remaining_requests": 12
    })["allowed"] is True
    assert R.parent_cancellation_decision("hard_budget_envelope_synthesis_rescue_only", evidence={
        "last_rescue_steer_sent_without_persist": True, "hard_cutoff_remaining_requests": 60
    })["allowed"] is False
    assert R.parent_cancellation_decision("soft_budget")["allowed"] is False


def _assert_links_resolve(md_file: Path, haystack_text: str | None = None) -> list[str]:
    text = haystack_text if haystack_text is not None else md_file.read_text(encoding="utf-8")
    hrefs = re.findall(r"\[[^\]]*\]\(([^)]+)\)", text)
    checked: list[str] = []
    for raw_href in hrefs:
        target = raw_href.strip().split()[0].strip("<>").strip()
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "skill://", "rule://")) or "://" in target:
            continue
        clean_target = target.split("#", 1)[0].split("?", 1)[0]
        resolved = (md_file.parent / clean_target).resolve()
        assert resolved.is_file(), f"Broken relative Markdown link in {md_file}: {target} -> {resolved}"
        checked.append(str(resolved))
    return checked


def suite_prose_agents_frontmatter_skills_links(_ctx: TestRunContext) -> None:
    begin_md = "<!-- MRED_SUPERVISION_PROTOCOL_V1 -->"
    end_md = "<!-- /MRED_SUPERVISION_PROTOCOL_V1 -->"

    for rel_readme in ("AGENTS.md", ".omp/RULES.md"):
        fp = ROOT / rel_readme
        text = fp.read_text(encoding="utf-8")
        assert begin_md in text and end_md in text, f"{rel_readme} missing supervision markers"
        assert len(text.encode("utf-8")) < 16000, f"{rel_readme} exceeds prompt rule <16000 byte budget"
        low = text.lower()
        assert ("soft request budget" in low or "soft_request_budget_exceeded" in low), f"{rel_readme} lacks soft budget prohibition words"
        assert "prohibit" in low or "never" in low
        checks_together = ("parent tool-count countdown" in low) or ("ignored_parent_tool_count_countdown" in low)
        assert checks_together, f"{rel_readme} lacks parent tool-count countdown prohibition tokens"
        link_checks_count = len(_assert_links_resolve(fp, text[text.index(begin_md):text.index(end_md)]))
        if rel_readme == "AGENTS.md":
            assert link_checks_count >= 1, "AGENTS protocol block must contain one resolving Markdown spec link"
        # Explicitly check key protocol operator terms present in both shared files:
        assert "permitted_parent_cancellation_class" in text, f"{rel_readme} must reference cancel allowlist helper"

    agents_dirs = [ROOT / ".omp" / "agents"] if (ROOT / ".omp" / "agents").is_dir() else [ROOT / "agents"]
    agent_files = sorted(agents_dirs[0].glob("*.md"))
    assert len(agent_files) == 9, f"expected exactly 9 agents in {agents_dirs[0]}, got {len(agent_files)}"
    assert {p.name for p in agent_files} == set(EXPECTED_PRE_EDIT_TOOLS_RAW.keys())

    ro_agents_found = 0
    write_agents_count = 0
    for p in agent_files:
        tools_raw, model_raw, _tlist, fm_map, body = parse_agent_frontmatter(p)
        # Byte-for-byte tools: string equality against pre-edit baseline table.
        assert tools_raw.encode("utf-8") == EXPECTED_PRE_EDIT_TOOLS_RAW[p.name].encode("utf-8"), (
            f"tools: frontmatter modified in {p.name}! expected {EXPECTED_PRE_EDIT_TOOLS_RAW[p.name]!r}, got {tools_raw!r}"
        )
        assert model_raw == EXPECTED_PRE_EDIT_MODEL_RAW[p.name], f"model frontmatter changed in {p.name}: {model_raw}"
        assert "anthropic/" not in tools_raw.lower() and "anthropic/" not in model_raw.lower()
        assert "openai/" not in tools_raw.lower() and "openai/" not in model_raw.lower()

        ag_begin = "<!-- MRED_ROLLUP_AGENT_BLOCK_V1 -->"
        ag_end = "<!-- /MRED_ROLLUP_AGENT_BLOCK_V1 -->"
        assert ag_begin in body and ag_end in body, f"{p.name} missing agent rollup block below frontmatter"
        btxt = body[body.index(ag_begin) : body.index(ag_end)]
        for cls in R.CONFIDENCE_CLASSES:
            assert cls in btxt, f"{p.name} agent rollup block missing confidence class {cls}"
        assert "`tools`" in btxt or "tools" in btxt
        tools_list = parse_tools_names(tools_raw)
        has_write_or_bash = ("write" in tools_list) or ("bash" in tools_list)
        if has_write_or_bash:
            write_agents_count += 1
            assert "ReAgentRollup.py" in btxt and "upsert" in btxt and "init" in btxt, f"{p.name} missing ReAgentRollup instructions"
            assert "<out_dir>" in btxt or "out_dir" in btxt
            assert "ROLLUP.md" in btxt and "partials.json" in btxt
        else:
            ro_agents_found += 1
            assert "read-only" in btxt.lower(), f"{p.name} read-only block must state read-only nature"
            assert "ReAgentRollup.py" in btxt and "ROLLUP.md" in btxt and "partials.json" in btxt
            assert "final" in btxt.lower(), f"{p.name} read-only block must emit partial rollup in final result"
            assert ("bash" in btxt.lower() and "write" in btxt.lower()), f"{p.name} block must warn against write/bash"
            assert "bash" not in tools_list and "write" not in tools_list and "edit" not in tools_list, f"{p.name} read-only tools expanded!"
    assert write_agents_count == 5 and ro_agents_found == 4, (write_agents_count, ro_agents_found)

    # Load baseline triplicate check when scratch baseline snapshot present (tests canonical repo context).
    snap_file = ROOT / "cases/.scratch/supervision_protocol_fix/pre_edit_baselines.json"
    if snap_file.is_file():
        snap_obj = json.loads(snap_file.read_text(encoding="utf-8"))
        for fname, expected_raw in EXPECTED_PRE_EDIT_TOOLS_RAW.items():
            rec = snap_obj["agents"][f".omp/agents/{fname}"]
            assert rec["tools_raw"] == [expected_raw], f"baseline snapshot mismatch for {fname}"

    for sk in ("investigate-binary", "anti-cheat-report", "case-memory"):
        sp = ROOT / ".omp" / "skills" / sk / "SKILL.md"
        if not sp.is_file():
            sp = ROOT / "skills" / sk / "SKILL.md"
        st = sp.read_text(encoding="utf-8")
        assert "MRED_SKILL_SUPERVISION_NOTE_V1" in st, f"{sk} missing localized MRED_SKILL_SUPERVISION_NOTE_V1 note"
        sblock = st[st.index("<!-- MRED_SKILL_SUPERVISION_NOTE_V1 -->") : st.index("<!-- /MRED_SKILL_SUPERVISION_NOTE_V1 -->")]
        assert "ReAgentRollup.py" in sblock and "SUBAGENT_SUPERVISION_PROTOCOL.md" in sblock
        for cls in R.CONFIDENCE_CLASSES:
            assert cls in sblock, f"{sk} localized note missing confidence class {cls}"
        s_lines = len(sblock.splitlines())
        assert 8 <= s_lines <= 36, f"{sk} skill block length {s_lines} outside compact 8-36 range"

    # Protocol reference doc: exact length window and <42-line JSON example, plus complete relative links resolving.
    docp = ROOT / "docs" / "SUBAGENT_SUPERVISION_PROTOCOL.md"
    assert docp.is_file()
    lines = docp.read_text(encoding="utf-8").splitlines()
    assert 180 <= len(lines) <= 260, f"protocol doc length {len(lines)} outside expected ~180-260 lines"
    dt = docp.read_text(encoding="utf-8")
    table_categories_in_doc = ("partial_dump_unmapped_pointer", "unemulated_isa_extension", "monotonic_progress_budget_exhausted",
                               "insufficient_initial_context_for_embedding")
    for cat in table_categories_in_doc:
        assert cat in dt, f"protocol routing table missing category {cat}"
    for key in ("task.softRequestBudget", "task.agentSoftRequestBudget", "task.softRequestBudgetNotice"):
        assert key in dt, f"doc missing config knob {key}"
    for tag_token in ("-12", "-10", "-9", "-7"):
        assert tag_token in dt, f"doc missing lesson token {tag_token}"

    in_j = False
    j_lines: list[list[str]] = []
    cur: list[str] = []
    for ln in lines:
        sline = ln.strip()
        if not in_j and sline == "```json":
            in_j = True
            cur = []
        elif in_j and sline.startswith("```"):
            j_lines.append(cur)
            in_j = False
        elif in_j:
            cur.append(ln)
    assert j_lines, "Expected a json fenced block in protocol doc"
    for jb in j_lines:
        assert len(jb) < 42, f"schema JSON example has {len(jb)} lines, must be <42"
        json.loads("\n".join(jb))  # schema example must be REAL valid parseable JSON!

    checked_links = _assert_links_resolve(docp)
    chp = ROOT / "docs" / "CHANGELOG.md"
    assert chp.is_file() and "2.12.14" in chp.read_text(encoding="utf-8") and "## 2.12.15" in chp.read_text(encoding="utf-8")
    ch_links = _assert_links_resolve(chp)
    assert len(checked_links) >= 2 and len(ch_links) >= 2

    # README index mentions explicit new doc and tool.
    rt = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "SUBAGENT_SUPERVISION_PROTOCOL.md" in rt and "ReAgentRollup.py" in rt and "Test-ReSupervisionProtocol.py" in rt

    # Builder includes explicit required entries and pycache protections.
    bp = ROOT / "tools" / "Build-ReWorkbenchBundle.ps1"
    if bp.is_file():
        bt = bp.read_text(encoding="utf-8")
        for req in ("ReAgentRollup.py", "Test-ReSupervisionProtocol.py", "SUBAGENT_SUPERVISION_PROTOCOL.md"):
            assert req in bt, f"Build-ReWorkbenchBundle.ps1 missing guard for {req}"
        assert "__pycache__" in bt and ".pyc" in bt
        # Offline PowerShell parser syntax validation (never executes builder code or VM cmdlets).
        if shutil.which("powershell.exe"):
            parse_cmd = (
                "$errs = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile("
                + json.dumps(str(bp))
                + ", [ref]$null, [ref]$errs); if ($errs.Count -gt 0) { $errs | ForEach-Object { $_.Message }; exit 1 }"
            )
            pr = subprocess.run(["powershell.exe", "-NoProfile", "-Command", parse_cmd], capture_output=True, text=True, timeout=20)
            assert pr.returncode == 0, f"PowerShell AST parse failed on Build-ReWorkbenchBundle.ps1:\n{pr.stdout}\n{pr.stderr}"

    # Versions consistent and manifest invariants preserved; never pin static patch number so future releases do not break stale tests.
    version_str = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    manifest = json.loads((ROOT / "packaging" / "package.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "mini-red"
    assert manifest["version"] == version_str, f"VERSION {version_str} != packaging version {manifest['version']}"
    v_parts = version_str.split(".")
    assert len(v_parts) == 3 and all(p.isdigit() and str(int(p)) == p for p in v_parts) and int(v_parts[0]) >= 2, f"invalid semver VERSION {version_str!r}"
    chg_full = chp.read_text(encoding="utf-8")
    assert f"## {version_str} " in chg_full or f"## {version_str}\n" in chg_full, f"CHANGELOG missing release section for current VERSION {version_str}"
    assert manifest["omp"]["extensions"] == ["./extensions/mred.js"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline unit/regression suite for Mini Red supervision protocol")
    parser.add_argument("--self-test", action="store_true", help="Accepted flag for direct self-test execution")
    args = parser.parse_args(argv)
    t_start = time.monotonic()
    suites: list[tuple[str, Any]] = [
        ("turn1_init_and_idempotent_reinit", suite_init_and_reinit),
        ("confidence_enum_validation_and_cli", suite_confidence_validation_and_cli),
        ("atomic_write_failure_injection_and_tmp_cleanup", suite_atomic_failure_injection),
        ("concurrent_40_upserts_and_cross_process_locking", suite_concurrent_40_upserts_and_limited_concurrency),
        ("narrative_preservation_and_markdown_counts", suite_narrative_preservation),
        ("validate_detects_corrupted_json_and_schema", suite_validate_rejects_bad_states),
        ("classify_simulator_stop_all_fingerprints_and_boundaries", suite_classify_simulator_stop_matrix),
        ("assert_ground_truth_invariant_tag12_positive_and_tag10_fail", suite_invariance_tag12_vs_tag10),
        ("detect_verified_zero_progress_and_cancellation_allowlist", suite_zero_progress_and_cancel_allowlist),
        ("prose_agent_frontmatter_skills_doc_links_and_versions", suite_prose_agents_frontmatter_skills_links),
    ]
    ctx = TestRunContext()
    passed: list[str] = []
    failures: list[dict[str, str]] = []
    try:
        for name, fn in suites:
            st = time.monotonic()
            try:
                fn(ctx)
                dt = time.monotonic() - st
                passed.append(name)
                print(f"PASS  {name} ({dt:.2f}s)", flush=True)
            except Exception as exc:  # noqa: BLE001
                dt = time.monotonic() - st
                failures.append({"suite": name, "error": f"{type(exc).__name__}: {exc}", "traceback": traceback.format_exc(limit=12)})
                print(f"FAIL  {name} ({dt:.2f}s): {type(exc).__name__}: {exc}", flush=True)
    finally:
        ctx.cleanup()

    # Suite cleanup verification itself.
    cleanup_ok = not ctx.root.exists()
    summary = {
        "status": "pass" if (not failures and cleanup_ok) else "fail",
        "suites_total": len(suites),
        "suites_passed": len(passed),
        "suites_failed": len(failures),
        "failures": failures,
        "cleanup_removed_temp_dirs": cleanup_ok,
        "elapsed_seconds": round(time.monotonic() - t_start, 3),
        "offline_only_no_vm_no_network": True,
    }
    print(json.dumps(summary, separators=(",", ":")), flush=True)
    return 0 if summary["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
