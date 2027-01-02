#!/usr/bin/env python3
"""Regression tests: ReIatMapAudit.py --additions-map merge enforces full post-merge audit & uniform `summary`.

Pure offline test; uses temporary files only and spawns `ReIatMapAudit.py` CLI with `-B` and
PYTHONDONTWRITEBYTECODE=1. Never imports ctypes subprocess inside audited tool; touches no VMs/git.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
TOOL = TOOLS_DIR / "ReIatMapAudit.py"
PY = sys.executable


def run_cli(args: list[str], stdin_text: str | None = None, timeout_s: int = 60) -> tuple[int, dict, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    cp = subprocess.run(
        [PY, "-B", str(TOOL), *args, "--json"],
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
    )
    try:
        obj = json.loads(cp.stdout.strip())
    except Exception as exc:
        raise AssertionError(f"non-JSON CLI output rc={cp.returncode} stdout={cp.stdout[-600:]!r} stderr={cp.stderr[-600:]!r}: {exc}") from exc
    if "Traceback" in (cp.stderr or ""):
        raise AssertionError(f"unexpected Traceback in stderr for {args}: {cp.stderr[-500:]}")
    return cp.returncode, obj, cp.stdout


TOOLS_DIR_STR = str(TOOLS_DIR)
if TOOLS_DIR_STR not in sys.path:
    sys.path.insert(0, TOOLS_DIR_STR)
import ReIatMapAudit as iat  # noqa: E402


RECEIPT_KEYS_EXPECTED = {
    "schema", "operation", "ok", "status", "error_count", "warning_count",
    "added_count", "skipped_count", "input_count", "processed_slot_count",
    "errors_present", "generation_or_src_out_sha256",
}


def assert_uniform_receipt(obj: dict, *, expected_operation: str, allow_status_error: bool = True) -> None:
    assert isinstance(obj, dict), type(obj)
    assert obj.get("schema_version") == 1 and "receipt" in obj, sorted(obj.keys())
    assert isinstance(obj.get("ok"), bool), obj.get("ok")
    assert isinstance(obj.get("status"), str), obj.get("status")
    assert obj["ok"] == (obj["status"] == "pass"), (obj["ok"], obj["status"])
    rc = obj["receipt"]
    assert isinstance(rc, dict), type(rc)
    assert set(rc.keys()) == RECEIPT_KEYS_EXPECTED, (set(rc.keys()), RECEIPT_KEYS_EXPECTED)
    assert rc["schema"] == "mini-red-iat-receipt/1", rc["schema"]
    assert rc["operation"] == expected_operation, (rc["operation"], expected_operation)
    assert isinstance(rc["ok"], bool) and rc["ok"] == (rc["status"] == "pass"), rc
    assert rc["ok"] == obj["ok"] and rc["status"] == obj["status"], (rc, obj["status"], obj["ok"])
    if rc["status"] == "error":
        assert allow_status_error is True and obj["ok"] is False and obj["status"] == "error"
    for k in ("error_count", "warning_count", "added_count", "skipped_count", "input_count", "processed_slot_count"):
        assert isinstance(rc[k], int) and not isinstance(rc[k], bool) and rc[k] >= 0, (k, rc[k])
    assert isinstance(rc["errors_present"], bool) and rc["errors_present"] == (rc["error_count"] > 0), rc
    if rc["status"] == "pass":
        assert rc["error_count"] == 0 and rc["errors_present"] is False and rc["ok"] is True, rc
    elif rc["status"] == "fail":
        assert rc["error_count"] >= 1 and rc["errors_present"] is True and rc["ok"] is False, rc
    sha = rc["generation_or_src_out_sha256"]
    assert sha is None or (isinstance(sha, str) and len(sha) == 64 and all(ch in "0123456789abcdef" for ch in sha)), sha

def write(tmp: Path, name: str, text: str) -> Path:
    p = tmp / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p


def t_uniform_summary_and_success_merge(td: Path) -> None:
    eat = write(td, "eat1.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle", "lstrlenW"]}))
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    base_p = write(td, "base1.txt", base_txt)
    add_p = write(td, "add1.txt", "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll CloseHandle\n0x3000 kernel32.dll lstrlenW\n")
    out_p = td / "merged_out1.txt"
    rc, obj, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(out_p)])
    assert rc == 0 and obj["status"] == "pass" and obj["ok"] is True, obj.get("issues")
    assert isinstance(obj.get("summary"), dict) and obj["summary"]["errors"] == 0, obj["summary"]
    assert obj["summary"]["map_rows"] == 3 and obj["summary"]["eat_ok"] == 3 and obj["summary"]["eat_missing"] == 0, obj["summary"]
    assert obj["preexisting_slots_byte_identical"] is True
    assert obj["merged_text_prefix_contains_base_text_identically"] is True
    assert obj["added_new_slot_count"] == 2 and obj["deduplicated_identical_new_in_batch_count"] == 1
    assert obj.get("official_audit_requested") is True and obj.get("official_audit_executed") is True
    rc_s, st_obj, _ = run_cli([str(out_p), "--eat-json", str(eat)])
    assert st_obj["status"] == "pass" and set(st_obj["summary"].keys()) == set(obj["summary"].keys()), (set(st_obj["summary"].keys()), set(obj["summary"].keys()))
    assert st_obj["summary"] == obj["summary"], "summary on merged output file must match summary inside merge receipt!"
    merged_file_text = out_p.read_text(encoding="utf-8")
    assert merged_file_text.startswith(base_txt) and "0x2000 kernel32.dll CloseHandle" in merged_file_text


def t_unmapped_addition_rejected_without_eat_json_via_system32(td: Path) -> None:
    if not (Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32" / "kernel32.dll").is_file():
        return  # only skip on non-Windows hosts
    base_p = write(td, "base_sys.txt", "0x1000 kernel32.dll CreateFileW\n")
    add_p = write(td, "add_sys_bad.txt", "0x2000 kernel32.dll DefinitelyNoSuchExportProc12345\n")
    out_p = td / "merged_sys_should_not_exist.txt"
    rc, obj, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--system32", "--strict-groups", "--merge-output", str(out_p)])
    assert rc == 1 and obj["status"] == "fail" and obj["ok"] is False, (rc, obj["status"], obj["summary"])
    assert not out_p.exists(), "--merge-output must NEVER be written on post-merge audit failure"
    assert obj["merged_text"] == (base_p.read_text(encoding="utf-8")), "merged_text must fall back to unchanged safe base"
    assert obj["summary"]["eat_checked"] == 2 and obj["summary"]["eat_missing"] >= 1 and obj["summary"]["eat_ok"] == 1, obj["summary"]
    assert obj["official_audit_requested"] is True and obj["reiat_map_audit_result"]["status"] == "fail"
    # Positive control on correct native System32 export:
    add_ok_p = write(td, "add_sys_ok.txt", "0x2000 kernel32.dll CloseHandle\n")
    out_ok = td / "merged_sys_pass.txt"
    rc2, obj2, _ = run_cli([str(base_p), "--additions-map", str(add_ok_p), "--system32", "--merge-output", str(out_ok)])
    assert rc2 == 0 and obj2["ok"] and obj2["summary"]["eat_ok"] == 2 and obj2["summary"]["errors"] == 0, obj2["summary"]
    assert out_ok.is_file() and out_ok.read_text(encoding="utf-8").endswith("CloseHandle\n")


def t_strict_groups_in_merge(td: Path) -> None:
    eat = write(td, "eat_g.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle"], "user32.dll": ["MessageBoxW"]}))
    base_p = write(td, "base_g.txt", "0x1000 kernel32.dll CreateFileW\n")
    add_p = write(td, "add_g_user.txt", "0x1010 user32.dll MessageBoxW\n")
    groups_p = write(td, "groups.txt", "0x1000 0x1100 kernel32.dll\n")
    out_p = td / "merged_g_should_not_exist.txt"
    rc, obj, _ = run_cli([
        str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat),
        "--groups", str(groups_p), "--strict-groups", "--merge-output", str(out_p),
    ])
    assert rc == 1 and obj["status"] == "fail" and not out_p.exists(), (rc, obj["status"])
    codes = obj["reiat_map_audit_result"]["summary_codes"]
    assert "group_cross_dll" in codes, (codes, obj["reiat_map_audit_result"]["summary"])
    assert obj["reiat_map_audit_result"]["summary"]["errors"] >= 1
    assert obj["summary"]["map_rows"] == 2 and obj["summary"]["errors"] == obj["reiat_map_audit_result"]["summary"]["errors"]


def t_callsites_and_corrupt_callsites_enforced_in_merge(td: Path) -> None:
    eat = write(td, "eat_cs.json", json.dumps({"kernel32.dll": ["OpenSemaphoreW", "OpenMutexW", "CloseHandle"]}))
    base_p = write(td, "base_cs.txt", "0x1000 kernel32.dll OpenSemaphoreW\n")
    add_p = write(td, "add_cs.txt", "0x2000 kernel32.dll CloseHandle\n")
    # Corrupt callsites JSON must raise clean exit 2 structured error, never be ignored:
    rc_e, obj_e, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--callsites", "{broken-json::"])
    assert rc_e == 2 and obj_e.get("status") == "error", (rc_e, obj_e)
    # Real callsite access-mask mismatch on base slot 0x1000 OpenSemaphoreW (0x1F0001 is MUTEX_ALL_ACCESS, not Semaphore):
    out_p = td / "merged_cs_should_not_exist.txt"
    rc_f, obj_f, _ = run_cli([
        str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat),
        "--callsites", json.dumps([{"slot": "0x1000", "immediates": ["0x1F0001"]}]), "--merge-output", str(out_p),
    ])
    assert rc_f == 1 and obj_f["status"] == "fail" and not out_p.exists(), (rc_f, obj_f.get("status"), obj_f.get("reiat_map_audit_result"))


def t_structural_conflict_and_missing_base_and_stdin(td: Path) -> None:
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    base_p = write(td, "base_s.txt", base_txt)
    # Slot collision in additions:
    add_col = write(td, "add_col.txt", "0x1000 kernel32.dll CloseHandle\n")
    out_p = td / "no_out.txt"
    rc, obj, _ = run_cli([str(base_p), "--additions-map", str(add_col), "--merge-output", str(out_p)])
    assert rc == 1 and obj["status"] == "fail" and obj["merged_text"] == base_txt and not out_p.exists()
    assert obj["issues"] and "summary" in obj and isinstance(obj["summary"]["errors"], int) and "map_rows" in obj["summary"]

    # Nonexistent base file passed explicitly must refuse cleanly exit 2, never silently merge empty base:
    add_valid = write(td, "add_valid.txt", "0x2000 kernel32.dll CloseHandle\n")
    missing_base = td / "DOES_NOT_EXIST_base.txt"
    rc2, obj2, _ = run_cli([str(missing_base), "--additions-map", str(add_valid)])
    assert rc2 == 2 and obj2["status"] == "error" and "FileNotFoundError" in obj2["error"], (rc2, obj2)

    # `--additions-map -` reading additions from stdin works cleanly with uniform summary and no leftover dash file:
    rc3, obj3, _ = run_cli(["--map-text", base_txt, "--additions-map", "-"], stdin_text="0x3000 kernel32.dll lstrlenW\n")
    assert rc3 == 0 and obj3["status"] == "pass" and obj3["summary"]["map_rows"] == 2 and obj3["summary"]["eat_checked"] == 0, obj3["summary"]
    assert obj3["eat_verified_all_rows"] is False


def t_eat_json_invalid_shape_clean_exit2(td: Path) -> None:
    bad_eat = write(td, "eat_list.json", json.dumps(["not", "a", "dict"]))
    add_p = write(td, "add_e.txt", "0x2000 kernel32.dll CloseHandle\n")
    rc, obj, _ = run_cli(["--map-text", "0x1000 kernel32.dll CreateFileW\n", "--additions-map", str(add_p), "--eat-json", str(bad_eat)])
    assert rc == 2 and obj.get("status") == "error", (rc, obj)


def t_receipt_contract_audit_vs_merge_pass_schema_identical(td: Path) -> None:
    import hashlib
    eat = write(td, "eat_u1.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle", "lstrlenW"]}))
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    base_p = write(td, "base_u1.txt", base_txt)
    add_p = write(td, "add_u1.txt", "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll CloseHandle\n0x3000 kernel32.dll lstrlenW\n")
    out_p = td / "merged_u1.txt"

    rc_a, obj_a, raw_a = run_cli([str(base_p), "--eat-json", str(eat)])
    assert rc_a == 0 and len(raw_a.splitlines()) == 1 and raw_a.endswith("\n"), raw_a[:120]
    assert_uniform_receipt(obj_a, expected_operation="audit")
    assert obj_a["receipt"]["added_count"] == 0 and obj_a["receipt"]["skipped_count"] == 0, obj_a["receipt"]
    assert obj_a["receipt"]["generation_or_src_out_sha256"] == hashlib.sha256(base_txt.encode("utf-8")).hexdigest()
    assert all(k in obj_a for k in ("summary", "config", "findings")), sorted(obj_a.keys())

    rc_m, obj_m, raw_m = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(out_p)])
    assert rc_m == 0 and len(raw_m.splitlines()) == 1 and raw_m.endswith("\n"), (rc_m, len(raw_m.splitlines()))
    assert_uniform_receipt(obj_m, expected_operation="merge")
    assert obj_m["receipt"]["added_count"] == 2 and obj_m["added_new_slot_count"] == 2, obj_m["receipt"]
    assert obj_m["receipt"]["skipped_count"] == 1 and obj_m["deduplicated_identical_new_in_batch_count"] == 1
    assert obj_m["preexisting_slots_byte_identical"] is True and obj_m["merged_text_prefix_contains_base_text_identically"] is True
    assert out_p.read_bytes() == obj_m["merged_text"].encode("utf-8"), "atomic merged file bytes must match receipt merged_text"
    assert obj_m["receipt"]["generation_or_src_out_sha256"] == hashlib.sha256(out_p.read_bytes()).hexdigest()
    rc_s, st_obj, _ = run_cli([str(out_p), "--eat-json", str(eat)])
    assert rc_s == 0 and st_obj["summary"] == obj_m["summary"], "existing summary equality contract must hold"


def t_receipt_contract_merge_conflict_same_slot_rejected_uniform(td: Path) -> None:
    eat = write(td, "eat_u2.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle"]}))
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    base_p = write(td, "base_u2.txt", base_txt)
    add_col = write(td, "add_u2_col.txt", "0x1000 kernel32.dll CloseHandle\n")
    out_p = td / "no_u2_out.txt"
    rc, obj, raw = run_cli([str(base_p), "--additions-map", str(add_col), "--eat-json", str(eat), "--merge-output", str(out_p)])
    assert rc == 1 and obj["status"] == "fail" and obj["ok"] is False, (rc, obj.get("status"))
    assert_uniform_receipt(obj, expected_operation="merge")
    assert obj["receipt"]["added_count"] == 0 and obj["receipt"]["skipped_count"] == 1
    assert obj["merged_text"] == base_txt and not out_p.exists()

    rc_a, aobj, _ = run_cli(["--map-text", "0x1000 kernel32.dll NotInMockExports\n", "--eat-json", str(eat)])
    assert rc_a == 1 and aobj["status"] == "fail" and aobj["ok"] is False
    assert_uniform_receipt(aobj, expected_operation="audit")
    assert set(aobj["receipt"].keys()) == set(obj["receipt"].keys())


def t_receipt_contract_internal_duplicate_versus_dedup(td: Path) -> None:
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    rc_d, dedup_obj, _ = run_cli([
        "--map-text", base_txt, "--additions-map", str(write(td, "add_dup_ok.txt", "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll CloseHandle\n")), "--json",
    ])
    assert rc_d == 0 and dedup_obj["added_new_slot_count"] == 1
    assert_uniform_receipt(dedup_obj, expected_operation="merge")
    assert dedup_obj["receipt"]["added_count"] == 1 and dedup_obj["receipt"]["skipped_count"] == 1

    add_conf = write(td, "add_internal_conf.txt", "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll lstrlenW\n")
    rc_c, cobj, _ = run_cli(["--map-text", base_txt, "--additions-map", str(add_conf)])
    assert rc_c == 1 and cobj["status"] == "fail" and cobj["ok"] is False
    assert_uniform_receipt(cobj, expected_operation="merge")
    assert cobj["receipt"]["added_count"] == 0 and cobj["receipt"]["skipped_count"] == 2
    assert cobj["receipt"]["input_count"] == 3, cobj["receipt"]


def t_receipt_contract_invalid_proc_binding_rejected_auditable(td: Path) -> None:
    eat = write(td, "eat_u4.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle"]}))
    base_p = write(td, "base_u4.txt", "0x1000 kernel32.dll CreateFileW\n")
    add_p = write(td, "add_u4_bad.txt", "0x2000 kernel32.dll TotallyBogusExportName999\n")
    out_p = td / "never_u4_out.txt"
    rc, obj, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(out_p)])
    assert rc == 1 and obj["status"] == "fail" and obj["ok"] is False and not out_p.exists()
    assert_uniform_receipt(obj, expected_operation="merge")
    assert obj["official_audit_executed"] is True and obj["reiat_map_audit_result"]["status"] == "fail"
    assert obj["receipt"]["error_count"] >= 1 and obj["receipt"]["added_count"] == 0 and obj["receipt"]["skipped_count"] == 1
    assert obj["summary"]["eat_missing"] >= 1 or obj["summary"]["codes"].get("eat_missing_proc", 0) >= 1

    unm_p = write(td, "add_u4_unm.txt", "0x2008 kernel32.dll -\n")
    rc2, obj2, _ = run_cli([str(base_p), "--additions-map", str(unm_p), "--eat-json", str(eat)])
    assert rc2 == 1 and obj2["status"] == "fail"
    assert_uniform_receipt(obj2, expected_operation="merge")


def t_receipt_contract_bad_missing_args_and_files_exit2_structured(td: Path) -> None:
    missing_base = td / "NO_SUCH_BASE.md"
    add_ok = write(td, "add_u5_ok.txt", "0x2000 kernel32.dll CloseHandle\n")
    rc1, obj1, raw1 = run_cli([str(missing_base), "--additions-map", str(add_ok)])
    assert rc1 == 2 and obj1["status"] == "error" and obj1["ok"] is False, (rc1, obj1)
    assert len(raw1.splitlines()) == 1
    assert_uniform_receipt(obj1, expected_operation="merge", allow_status_error=True)
    assert "Traceback" not in raw1

    miss_add = td / "NO_SUCH_ADD.txt"
    rc2, obj2, _ = run_cli(["--map-text", "0x1000 kernel32.dll CreateFileW\n", "--additions-map", str(miss_add)])
    assert rc2 == 2 and obj2["status"] == "error"
    assert_uniform_receipt(obj2, expected_operation="merge", allow_status_error=True)

    # Baseline audit missing map file exit 2 shares exact same receipt key set:
    rc3, obj3, _ = run_cli([str(td / "MISSING_AUDIT_MAP.txt")])
    assert rc3 == 2 and obj3["status"] == "error" and obj3["ok"] is False
    assert_uniform_receipt(obj3, expected_operation="audit", allow_status_error=True)
    assert set(obj3["receipt"].keys()) == RECEIPT_KEYS_EXPECTED

    cp_arg = subprocess.run([PY, "-B", str(TOOL), "--no-such-option-flag"], text=True, capture_output=True, timeout=30)
    assert cp_arg.returncode == 2 and "Traceback" not in cp_arg.stderr, (cp_arg.returncode, cp_arg.stderr)
    parg = json.loads(cp_arg.stdout.strip())
    assert parg["status"] == "error" and parg["ok"] is False and "receipt" in parg, parg


def t_receipt_contract_invalid_hex_map_and_addition_uniform(td: Path) -> None:
    eat = write(td, "eat_u6.json", json.dumps({"kernel32.dll": ["CreateFileW"]}))
    rc_a, oa, _ = run_cli(["--map-text", "0xZZZZ kernel32.dll CreateFileW\n0x1000 kernel32.dll CreateFileW\n", "--eat-json", str(eat)])
    assert rc_a == 1 and oa["status"] == "fail" and oa["ok"] is False, (rc_a, oa["status"])
    assert_uniform_receipt(oa, expected_operation="audit")
    assert oa["error_count"] == oa["summary"]["errors"] >= 1 and oa["added_count"] == 0 and oa["skipped_count"] == 0

    bad_add = write(td, "add_bad_hex.txt", "0xZZZZ kernel32.dll CreateFileW\n")
    rc_m, om, _ = run_cli(["--map-text", "0x1000 kernel32.dll CreateFileW\n", "--additions-map", str(bad_add)])
    assert rc_m == 1 and om["status"] == "fail"
    assert_uniform_receipt(om, expected_operation="merge")
    assert om["receipt"]["skipped_count"] == 1 and any("parse_error" in str(it.get("code", "")) for it in om["issues"])


def t_receipt_contract_merge_output_atomic_and_input_safety(td: Path) -> None:
    eat = write(td, "eat_u7.json", json.dumps({"kernel32.dll": ["CreateFileW", "CloseHandle"]}))
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    base_p = write(td, "base_u7.txt", base_txt)
    add_p = write(td, "add_u7.txt", "0x2000 kernel32.dll CloseHandle\n")
    add_before = add_p.read_bytes()

    # Missing destination parent dir -> exit 2 structured error, parent dir NOT auto-created, zero leftover temp files:
    missing_parent = td / "nonexistent_parent_u7"
    bad_dest = missing_parent / "merged.txt"
    rc1, obj1, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(bad_dest)])
    assert rc1 == 2 and obj1["status"] == "error", (rc1, obj1)
    assert_uniform_receipt(obj1, expected_operation="merge", allow_status_error=True)
    assert not missing_parent.exists() and not bad_dest.exists()

    # Refusing merge-output over input base or additions path, inputs byte-untouched:
    rc2, obj2, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(base_p)])
    assert rc2 == 2 and obj2["status"] == "error" and base_p.read_text(encoding="utf-8") == base_txt
    rc3, obj3, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(add_p)])
    assert rc3 == 2 and obj3["status"] == "error" and add_p.read_bytes() == add_before

    # Destination is an existing directory -> clean exit 2:
    existing_dir = td / "dest_dir_u7"
    existing_dir.mkdir()
    rc4, obj4, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(existing_dir)])
    assert rc4 == 2 and obj4["status"] == "error" and existing_dir.is_dir()

    # Pre-existing destination sentinel stays untouched on merge failure and atomically replaced on success; no .tmp litter:
    dest_pre = write(td, "pre_u7.txt", "PREEXISTING_SENTINEL_CONTENT\n")
    bad_add = write(td, "add_u7_bad.txt", "0x1000 kernel32.dll CloseHandle\n")
    rcf, objf, _ = run_cli([str(base_p), "--additions-map", str(bad_add), "--eat-json", str(eat), "--merge-output", str(dest_pre)])
    assert rcf == 1 and objf["status"] == "fail"
    assert_uniform_receipt(objf, expected_operation="merge")
    assert dest_pre.read_text(encoding="utf-8") == "PREEXISTING_SENTINEL_CONTENT\n", "failed merge must never modify pre-existing destination"
    rcs, objs, _ = run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(eat), "--merge-output", str(dest_pre)])
    assert rcs == 0 and objs["ok"] is True
    assert_uniform_receipt(objs, expected_operation="merge")
    assert dest_pre.read_bytes() == objs["merged_text"].encode("utf-8")
    assert not list(td.glob("*.tmp")) and not list(td.glob(".*.tmp")), "no temporary files may survive atomic write"


def t_python_build_functions_receipt_uniform(td: Path) -> None:
    eats = {"kernel32.dll": ["CreateFileW", "CloseHandle"]}
    base_txt = "0x1000 kernel32.dll CreateFileW\n"
    ar = iat.audit_private_iat(map_text=base_txt, eat_map=eats)
    assert_uniform_receipt(ar, expected_operation="audit")
    assert ar["status"] == "pass" and ar["summary"]["map_rows"] == 1 and "config" in ar and "findings" in ar

    mr_ok = iat.merge_map_additions_preserving_existing(base_txt, "0x2000 kernel32.dll CloseHandle\n", eat_map=eats)
    assert_uniform_receipt(mr_ok, expected_operation="merge")
    assert mr_ok["status"] == "pass" and mr_ok["receipt"]["added_count"] == 1 and mr_ok["receipt"]["processed_slot_count"] == 2

    mr_conf = iat.merge_map_additions_preserving_existing(base_txt, "0x1000 kernel32.dll CloseHandle\n", eat_map=eats)
    assert_uniform_receipt(mr_conf, expected_operation="merge")
    assert mr_conf["status"] == "fail" and mr_conf["merged_text"] == base_txt and mr_conf["preexisting_slots_byte_identical"] is True

    mr_eat_fail = iat.merge_map_additions_preserving_existing(base_txt, "0x2000 kernel32.dll NotExportedProc\n", eat_map=eats)
    assert_uniform_receipt(mr_eat_fail, expected_operation="merge")
    assert mr_eat_fail["status"] == "fail" and mr_eat_fail["ok"] is False


def main() -> int:
    tests = [
        ("uniform_summary_and_success_merge", t_uniform_summary_and_success_merge),
        ("unmapped_addition_rejected_without_eat_json_via_system32", t_unmapped_addition_rejected_without_eat_json_via_system32),
        ("strict_groups_in_merge", t_strict_groups_in_merge),
        ("callsites_and_corrupt_callsites_enforced_in_merge", t_callsites_and_corrupt_callsites_enforced_in_merge),
        ("structural_conflict_and_missing_base_and_stdin", t_structural_conflict_and_missing_base_and_stdin),
        ("eat_json_invalid_shape_clean_exit2", t_eat_json_invalid_shape_clean_exit2),
        ("receipt_contract_audit_vs_merge_pass_schema_identical", t_receipt_contract_audit_vs_merge_pass_schema_identical),
        ("receipt_contract_merge_conflict_same_slot_rejected_uniform", t_receipt_contract_merge_conflict_same_slot_rejected_uniform),
        ("receipt_contract_internal_duplicate_versus_dedup", t_receipt_contract_internal_duplicate_versus_dedup),
        ("receipt_contract_invalid_proc_binding_rejected_auditable", t_receipt_contract_invalid_proc_binding_rejected_auditable),
        ("receipt_contract_bad_missing_args_and_files_exit2_structured", t_receipt_contract_bad_missing_args_and_files_exit2_structured),
        ("receipt_contract_invalid_hex_map_and_addition_uniform", t_receipt_contract_invalid_hex_map_and_addition_uniform),
        ("receipt_contract_merge_output_atomic_and_input_safety", t_receipt_contract_merge_output_atomic_and_input_safety),
        ("python_build_functions_receipt_uniform", t_python_build_functions_receipt_uniform),
    ]
    failures = []
    for name, fn in tests:
        try:
            with tempfile.TemporaryDirectory(prefix="reiat_merge_t_") as tmp:
                fn(Path(tmp))
        except Exception as exc:
            failures.append({"test": name, "error": f"{type(exc).__name__}: {exc}"})
    out = {
        "status": "pass" if not failures else "fail",
        "count": len(tests),
        "passed": len(tests) - len(failures),
        "failures": failures,
        "tests": [n for n, _ in tests],
    }
    print(json.dumps(out))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
