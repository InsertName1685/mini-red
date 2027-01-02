#!/usr/bin/env python3
"""Portable standalone unittest tests for uniform `ReIatMapAudit` receipt schema (`mini-red-iat-receipt/1`).

Exercises BOTH Python build functions (`audit_private_iat`, `merge_map_additions_preserving_existing`) and
CLI subprocess round-trips on synthetic map fixtures (CRLF vs LF map line endings, duplicate rows/same-proc labels,
trailing `#`/`;`/`//` comments, invalid hex addresses and uint64 overflow, missing/unlabelled DLL groups) with zero
personal paths or external target artifacts.

Prints ONE final pure JSON line `{status, count, passed, failed, failures, tests}` to stdout and returns exit 0 iff
all tests pass (exit 1 otherwise).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import ReIatMapAudit as iat  # noqa: E402

CLI = TOOLS_DIR / "ReIatMapAudit.py"
RECEIPT_KEYS = {
    "schema", "operation", "ok", "status", "error_count", "warning_count",
    "added_count", "skipped_count", "input_count", "processed_slot_count",
    "errors_present", "generation_or_src_out_sha256",
}
CONTRACT_RECEIPT_KEYS = [
    "schema", "ok", "status", "error_count", "warning_count", "added_count",
    "skipped_count", "input_count", "processed_slot_count", "errors_present",
    "generation_or_src_out_sha256",
]
AUDIT_ORIGINAL_TOP_KEYS = {"status", "summary", "config", "findings"}
AUDIT_ORIGINAL_SUMMARY_KEYS = {
    "errors", "warnings", "info", "map_rows", "unique_map_slots", "eat_checked",
    "eat_ok", "eat_missing", "case_mismatches", "callsite_events", "codes",
}
MERGE_ORIGINAL_KEYS = {
    "status", "ok", "merged_text", "safe_merged_text_is_base_unchanged", "candidate_merged_text",
    "preexisting_slots_byte_identical", "merged_text_prefix_contains_base_text_identically",
    "added_new_slot_count", "deduplicated_identical_new_in_batch_count", "applied_lines",
    "issues", "reiat_map_audit_result", "official_audit_requested",
}
MOCK_EAT = {
    "kernel32.dll": ["CreateFileW", "CloseHandle", "lstrlenW"],
    "user32.dll": ["MessageBoxW"],
}


class TestIatReceiptSchema(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="reiat_rcp_")
        self.td = Path(self._td.name)
        self.eat_path = self.td / "eat.json"
        self.eat_path.write_text(json.dumps(MOCK_EAT), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def write_bytes(self, name: str, data: bytes) -> Path:
        p = self.td / name
        p.write_bytes(data)
        return p

    def write_txt(self, name: str, text: str) -> Path:
        p = self.td / name
        p.write_bytes(text.encode("utf-8"))
        return p

    def run_cli(self, args: list[str], *, expect_rc: int | None = None, expect_single_line: bool = True) -> tuple[int, dict]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        cp = subprocess.run([sys.executable, "-B", str(CLI), *args, "--json"], cwd=str(self.td), env=env, text=True, capture_output=True, timeout=30)
        self.assertNotIn("Traceback", cp.stderr, msg=cp.stderr[-500:])
        self.assertNotIn("Traceback", cp.stdout, msg=cp.stdout[-500:])
        lines = cp.stdout.splitlines()
        if expect_single_line:
            self.assertEqual(len(lines), 1, msg=f"expected single-line JSON stdout, got {len(lines)} lines: {cp.stdout[:200]!r}")
        obj = json.loads(cp.stdout.strip())
        self.assertIsInstance(obj, dict)
        if expect_rc is not None:
            self.assertEqual(cp.returncode, expect_rc, msg=f"args={args} clashed rc={cp.returncode} expected={expect_rc} obj_keys={sorted(obj.keys())}")
        return cp.returncode, obj

    def assert_receipt_contract(self, obj: dict, *, operation: str, expected_success_status: str = "pass") -> None:
        self.assertIn("ok", obj)
        self.assertIn("status", obj)
        self.assertIsInstance(obj["ok"], bool)
        self.assertIsInstance(obj["status"], str)
        self.assertEqual(obj["ok"], obj["status"] == expected_success_status, msg=f"ok={obj['ok']} status={obj['status']} mismatch vs {expected_success_status!r}")
        self.assertEqual(obj.get("schema_version"), 1)
        self.assertIn("receipt", obj)
        rc = obj["receipt"]
        self.assertIsInstance(rc, dict)
        self.assertEqual(set(rc.keys()), RECEIPT_KEYS)
        for k in CONTRACT_RECEIPT_KEYS:
            self.assertIn(k, rc)
        if operation == "audit":
            self.assertEqual(rc["operation"], "audit")
            self.assertEqual((rc["added_count"], rc["skipped_count"]), (0, 0))
        else:
            self.assertEqual(rc["operation"], "merge")
        self.assertEqual(rc["ok"], obj["ok"])
        self.assertEqual(rc["status"], obj["status"])
        self.assertEqual(rc["ok"], rc["status"] == expected_success_status)
        for k in ("error_count", "warning_count", "added_count", "skipped_count", "input_count"):
            self.assertIs(type(rc[k]), int)
            self.assertGreaterEqual(rc[k], 0)
        self.assertIs(type(rc["errors_present"]), bool)
        self.assertEqual(rc["errors_present"], rc["error_count"] > 0)
        shaft = rc["generation_or_src_out_sha256"]
        self.assertTrue(shaft is None or (isinstance(shaft, str) and len(shaft) == 64), shaft)
        if rc["status"] == "pass":
            self.assertTrue(rc["ok"] and not rc["errors_present"] and rc["error_count"] == 0 and obj["ok"])
        else:
            self.assertFalse(rc["ok"])
            self.assertTrue(rc["errors_present"] and rc["error_count"] >= 1 and not obj["ok"])
            self.assertEqual(obj["error_count"], rc["error_count"])
            if operation == "audit" and rc["status"] == "fail":
                self.assertEqual(rc["error_count"], obj["summary"]["errors"])

    def test_python_audit_receipt_clean_and_warning_shapes(self) -> None:
        base = "0x1000 kernel32.dll CreateFileW\n0x1008 kernel32.dll CloseHandle\n"
        clean = iat.audit_private_iat(map_text=base, eat_map=MOCK_EAT)
        self.assert_receipt_contract(clean, operation="audit")
        self.assertTrue(AUDIT_ORIGINAL_TOP_KEYS.issubset(clean.keys()))
        self.assertEqual(AUDIT_ORIGINAL_SUMMARY_KEYS, set(clean["summary"].keys()))
        self.assertEqual(clean["summary"]["eat_ok"], 2)
        self.assertEqual(clean["receipt"]["generation_or_src_out_sha256"], hashlib.sha256(base.encode("utf-8")).hexdigest())

        warn_only = iat.audit_private_iat(map_text=base)
        self.assert_receipt_contract(warn_only, operation="audit")
        self.assertEqual(warn_only["status"], "pass")
        self.assertTrue(warn_only["ok"])
        self.assertGreater(warn_only["warning_count"], 0)
        self.assertEqual(warn_only["summary"]["codes"].get("eat_unavailable"), 1)

    def test_python_audit_receipt_eat_missing_fail_shape(self) -> None:
        bad = iat.audit_private_iat(map_text="0x1000 kernel32.dll MissingExportZZZ\n", eat_map=MOCK_EAT)
        self.assert_receipt_contract(bad, operation="audit")
        self.assertEqual(bad["status"], "fail")
        self.assertFalse(bad["ok"])
        self.assertGreaterEqual(bad["error_count"], 1)
        self.assertIn("eat_missing_proc", bad["summary"]["codes"])

    def test_crlf_vs_lf_line_endings_audit_and_merge(self) -> None:
        lf_text = "0x1000 kernel32.dll CreateFileW\n0x1008 kernel32.dll CloseHandle\n"
        crlf_text = lf_text.replace("\n", "\r\n")
        lf_p = self.write_bytes("map_lf.txt", lf_text.encode("utf-8"))
        crlf_p = self.write_bytes("map_crlf.txt", crlf_text.encode("utf-8"))
        _, r_lf = self.run_cli([str(lf_p), "--eat-json", str(self.eat_path)], expect_rc=0)
        _, r_crlf = self.run_cli([str(crlf_p), "--eat-json", str(self.eat_path)], expect_rc=0)
        for obj, op in ((r_lf, "audit"), (r_crlf, "audit")):
            self.assert_receipt_contract(obj, operation=op)
        self.assertEqual(r_lf["summary"], r_crlf["summary"], "CRLF vs LF must produce identical parsed summary")
        self.assertEqual([f["code"] for f in r_lf["findings"]], [f["code"] for f in r_crlf["findings"]])

        add_txt = "0x1010 kernel32.dll lstrlenW\n"
        add_crlf_p = self.write_bytes("add_crlf.txt", add_txt.encode("utf-8"))
        out_p = self.td / "merged_crlf_base.txt"
        _, rm = self.run_cli([str(crlf_p), "--additions-map", str(add_crlf_p), "--eat-json", str(self.eat_path), "--merge-output", str(out_p)], expect_rc=0)
        self.assert_receipt_contract(rm, operation="merge")
        self.assertTrue(rm["preexisting_slots_byte_identical"] and rm["merged_text_prefix_contains_base_text_identically"])
        self.assertEqual(out_p.read_bytes(), rm["merged_text"].encode("utf-8"))
        self.assertTrue(out_p.read_bytes().startswith(crlf_text.encode("utf-8")), "merged output bytes must preserve exact original CRLF base prefix and LF appended tail")
        self.assertEqual(rm["receipt"]["generation_or_src_out_sha256"], hashlib.sha256(out_p.read_bytes()).hexdigest())

    def test_duplicate_labels_and_identical_duplicate_rows(self) -> None:
        # Duplicate trailing comments (labels) and identical duplicate slot text lines -> warning only; same-proc on 2 slots -> multi_slot warning.
        dup_map = "\n".join([
            "# LABEL_ALPHA duplicate label comment",
            "0x1000 kernel32.dll CreateFileW # LABEL_ALPHA",
            "# LABEL_ALPHA second label comment",
            "0x1000 kernel32.dll CreateFileW",
            "0x1008 kernel32.dll CreateFileW",
            "",
        ])
        r = iat.audit_private_iat(map_text=dup_map, eat_map=MOCK_EAT)
        self.assert_receipt_contract(r, operation="audit")
        self.assertEqual(r["status"], "pass")  # duplicate identical line + multi_slot_same_proc are warnings, never dropped
        codes = r["summary"]["codes"]
        self.assertEqual(codes.get("duplicate_map_line"), 1)
        self.assertGreaterEqual(codes.get("multi_slot_same_proc", 0), 1)
        self.assertEqual(r["summary"]["map_rows"], 3)
        self.assertEqual(r["receipt"]["input_count"], 3)
        self.assertEqual(r["receipt"]["processed_slot_count"], 3)

        conflict_dup = iat.audit_private_iat(map_text="0x1000 kernel32.dll CreateFileW\n0x1000 kernel32.dll CloseHandle\n", eat_map=MOCK_EAT)
        self.assert_receipt_contract(conflict_dup, operation="audit")
        self.assertEqual(conflict_dup["status"], "fail")
        self.assertEqual(conflict_dup["summary"]["codes"].get("duplicate_slot_conflict"), 1)

    def test_trailing_comments_hash_semicolon_slash(self) -> None:
        map_c = (
            "  # header comment with 0xdeadbeef label-like token\n"
            "0x1000 kernel32.dll CreateFileW # trailing hash note\n"
            "0x1008 kernel32.dll CloseHandle ; trailing semicolon note\n"
            "0x1010 user32.dll MessageBoxW // trailing slash comment\n"
        )
        r = iat.audit_private_iat(map_text=map_c, eat_map=MOCK_EAT)
        self.assert_receipt_contract(r, operation="audit")
        self.assertEqual(r["status"], "pass")
        self.assertEqual(r["summary"]["map_rows"], 3)
        self.assertEqual(r["summary"]["eat_ok"], 3)

        add_c = "0x1018 kernel32.dll lstrlenW # addition comment ; //\n"
        m = iat.merge_map_additions_preserving_existing(map_c, add_c, eat_map=MOCK_EAT)
        self.assert_receipt_contract(m, operation="merge")
        self.assertEqual(m["status"], "pass")
        self.assertTrue(m["merged_text"].startswith(map_c))  # every original byte of base text preserved verbatim
        self.assertEqual(m["applied_lines"], ["0x1018 kernel32.dll lstrlenW"])

    def test_invalid_hex_addresses_and_overflow_slots(self) -> None:
        bad_txt = "0xZZZZ kernel32.dll CreateFileW\n12G kernel32.dll CloseHandle\n0x10000000000000000 kernel32.dll CreateFileW\n0x1000 kernel32.dll CreateFileW\n"
        r = iat.audit_private_iat(map_text=bad_txt, eat_map=MOCK_EAT)
        self.assert_receipt_contract(r, operation="audit")
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["summary"]["codes"].get("parse_error"), 3, r["summary"]["codes"])
        self.assertEqual(r["summary"]["map_rows"], 1)

        _, cli_obj = self.run_cli(["--map-text", bad_txt, "--eat-json", str(self.eat_path)], expect_rc=1)
        self.assert_receipt_contract(cli_obj, operation="audit")
        self.assertEqual(cli_obj["summary"], r["summary"])

        _, merge_obj = self.run_cli(["--map-text", "0x1000 kernel32.dll CreateFileW\n", "--additions-map", str(self.write_txt("bad_add_hex.txt", "0xZZZZ kernel32.dll CloseHandle\n"))], expect_rc=1)
        self.assert_receipt_contract(merge_obj, operation="merge")
        self.assertEqual(merge_obj["receipt"]["added_count"], 0)
        self.assertEqual(merge_obj["receipt"]["skipped_count"], 1)

    def test_missing_dll_group_unlabelled_and_strict_group_policy(self) -> None:
        # Group line without explicit DLL label (2 columns) plus unmapped slot within; EAT lookup limited to kernel32 -> warning-only pass or cross-dll per policy.
        groups_no_dll = self.write_txt("groups_unlabelled.txt", "0x1000 0x1100\n")
        base = "0x1000 kernel32.dll CreateFileW\n0x1008\n"
        r_warn = iat.audit_private_iat(map_text=base, eat_map=MOCK_EAT, groups=iat.load_groups(groups_no_dll))
        self.assert_receipt_contract(r_warn, operation="audit")
        self.assertEqual(r_warn["status"], "pass")
        self.assertEqual(r_warn["summary"]["codes"].get("unmapped_map_slot"), 1)

        # Group explicitly labelled kernel32.dll, conflict member user32.dll inside: warning by default, hard error with strict_groups=True.
        groups_lbl = self.write_txt("groups_lbl.txt", "0x1000 0x1010 kernel32.dll\n0x1020 0x1030 kernel32.dll\n")
        map_cross = "0x1000 kernel32.dll CreateFileW\n0x1008 user32.dll MessageBoxW\n0x1024 kernel32.dll lstrlenW\n"
        groups_list = iat.load_groups(groups_lbl)
        r_w = iat.audit_private_iat(map_text=map_cross, eat_map=MOCK_EAT, groups=groups_list, strict_groups=False)
        self.assert_receipt_contract(r_w, operation="audit")
        self.assertEqual(r_w["status"], "pass")
        self.assertEqual(r_w["summary"]["codes"].get("group_cross_dll"), 1)
        self.assertGreaterEqual(r_w["warning_count"], 1)

        r_s = iat.audit_private_iat(map_text=map_cross, eat_map=MOCK_EAT, groups=groups_list, strict_groups=True)
        self.assert_receipt_contract(r_s, operation="audit")
        self.assertEqual(r_s["status"], "fail")

        _, cli_warn = self.run_cli(["--map-text", map_cross, "--eat-json", str(self.eat_path), "--groups", str(groups_lbl)], expect_rc=0)
        self.assert_receipt_contract(cli_warn, operation="audit")
        _, cli_strict = self.run_cli(["--map-text", map_cross, "--eat-json", str(self.eat_path), "--groups", str(groups_lbl), "--strict-groups"], expect_rc=1)
        self.assert_receipt_contract(cli_strict, operation="audit")

    def test_merge_python_and_cli_receipt_parity(self) -> None:
        base_txt = "# base tag 1\n0x1000 kernel32.dll CreateFileW\n"
        add_txt = "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll CloseHandle\n0x2008 kernel32.dll lstrlenW\n"
        py_m = iat.merge_map_additions_preserving_existing(base_txt, add_txt, eat_map=MOCK_EAT)
        self.assert_receipt_contract(py_m, operation="merge")
        add_p = self.write_txt("parity_add.txt", add_txt)
        _, cli_m = self.run_cli(["--map-text", base_txt, "--additions-map", str(add_p), "--eat-json", str(self.eat_path)], expect_rc=0)
        self.assert_receipt_contract(cli_m, operation="merge")
        self.assertEqual(py_m["merged_text"], cli_m["merged_text"])
        for field in ("added_count", "skipped_count", "input_count", "error_count", "warning_count", "processed_slot_count", "generation_or_src_out_sha256"):
            self.assertEqual(py_m["receipt"][field], cli_m["receipt"][field], msg=f"Python vs CLI receipt mismatch on {field}")
        self.assertEqual(py_m["receipt"]["processed_slot_count"], 3)
        self.assertEqual(py_m["receipt"]["input_count"], 4)

    def test_cli_single_line_json_and_exit_codes_0_1_2(self) -> None:
        ok_map = self.write_txt("cli_ok.txt", "0x1000 kernel32.dll CreateFileW\n")
        fail_map = self.write_txt("cli_fail.txt", "0x1000 kernel32.dll NotAnExportProcX\n")
        old_cfg = self.write_txt("bad_groups.txt", "0x2000 0x1000 kernel32.dll\n")

        _, o1 = self.run_cli([str(ok_map), "--eat-json", str(self.eat_path)], expect_rc=0)
        self.assert_receipt_contract(o1, operation="audit")
        _, o2 = self.run_cli([str(fail_map), "--eat-json", str(self.eat_path)], expect_rc=1)
        self.assert_receipt_contract(o2, operation="audit")
        _, o3 = self.run_cli([str(self.td / "missing_map_abc.txt")], expect_rc=2)
        self.assert_receipt_contract(o3, operation="audit")

        add_ok = self.write_txt("cli_add_ok.txt", "0x2000 kernel32.dll CloseHandle\n")
        add_col = self.write_txt("cli_add_col.txt", "0x1000 kernel32.dll CloseHandle\n")
        _, m1 = self.run_cli([str(ok_map), "--additions-map", str(add_ok), "--eat-json", str(self.eat_path)], expect_rc=0)
        self.assert_receipt_contract(m1, operation="merge")
        _, m2 = self.run_cli([str(ok_map), "--additions-map", str(add_col), "--eat-json", str(self.eat_path)], expect_rc=1)
        self.assert_receipt_contract(m2, operation="merge")
        _, m3 = self.run_cli([str(ok_map), "--additions-map", str(self.td / "missing_add_abc.txt")], expect_rc=2)
        self.assert_receipt_contract(m3, operation="merge")
        _, o_badg = self.run_cli(["--map-text", "0x1000 kernel32.dll CreateFileW\n", "--groups", str(old_cfg)], expect_rc=2)
        self.assert_receipt_contract(o_badg, operation="audit")

        # Bad argparse flag (no --json flag present at all): still emit single-line structured JSON exit 2 no Traceback.
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        cp = subprocess.run([sys.executable, "-B", str(CLI), "--bogus-unknown-arg"], cwd=str(self.td), env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(cp.returncode, 2)
        self.assertNotIn("Traceback", cp.stderr)
        parg = json.loads(cp.stdout.strip())
        self.assertEqual(parg["status"], "error")
        self.assertEqual(parg["ok"], parg["status"] == "pass")
        self.assertIn("receipt", parg)
        self.assertEqual(parg["receipt"]["status"], "error")

    def test_in_place_merge_output_refused_and_missing_parent_exit2(self) -> None:
        base_p = self.write_txt("inplace_base.txt", "0x1000 kernel32.dll CreateFileW\n")
        add_p = self.write_txt("inplace_add.txt", "0x2000 kernel32.dll CloseHandle\n")
        before = base_p.read_bytes()
        rc_ip, obj_ip = self.run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(self.eat_path), "--merge-output", str(base_p)], expect_rc=2)
        self.assert_receipt_contract(obj_ip, operation="merge")
        self.assertEqual(obj_ip["status"], "error")
        self.assertEqual(base_p.read_bytes(), before)
        self.assertEqual(rc_ip, 2)

        bad_dest = self.td / "absent_parent_xyz" / "out.txt"
        rc_np, obj_np = self.run_cli([str(base_p), "--additions-map", str(add_p), "--eat-json", str(self.eat_path), "--merge-output", str(bad_dest)], expect_rc=2)
        self.assert_receipt_contract(obj_np, operation="merge")
        self.assertEqual(obj_np["status"], "error")
        self.assertFalse(bad_dest.parent.exists())

    def test_all_receipt_fields_deterministic_across_repeated_runs(self) -> None:
        map_t = "0x1000 kernel32.dll CreateFileW\n0x1008 kernel32.dll CloseHandle\n"
        add_t = "0x1010 kernel32.dll lstrlenW\n"
        add_p = self.write_txt("det_add.txt", add_t)
        pyr1 = iat.audit_private_iat(map_text=map_t, eat_map=MOCK_EAT)
        pyr2 = iat.audit_private_iat(map_text=map_t, eat_map=MOCK_EAT)
        self.assertEqual(pyr1["receipt"], pyr2["receipt"])
        pm1 = iat.merge_map_additions_preserving_existing(map_t, add_t, eat_map=MOCK_EAT)
        pm2 = iat.merge_map_additions_preserving_existing(map_t, add_t, eat_map=MOCK_EAT)
        self.assertEqual(pm1["receipt"], pm2["receipt"])

        ca1 = self.run_cli(["--map-text", map_t, "--eat-json", str(self.eat_path)], expect_rc=0)[1]
        ca2 = self.run_cli(["--map-text", map_t, "--eat-json", str(self.eat_path)], expect_rc=0)[1]
        self.assertEqual(ca1["receipt"], ca2["receipt"])
        cm1 = self.run_cli(["--map-text", map_t, "--additions-map", str(add_p), "--eat-json", str(self.eat_path)], expect_rc=0)[1]
        cm2 = self.run_cli(["--map-text", map_t, "--additions-map", str(add_p), "--eat-json", str(self.eat_path)], expect_rc=0)[1]
        self.assertEqual(cm1["receipt"], cm2["receipt"])

    def test_original_audit_and_merge_keys_preserved_exactness(self) -> None:
        base_txt = "0x1000 kernel32.dll CreateFileW\n"
        a = iat.audit_private_iat(map_text=base_txt, eat_map=MOCK_EAT)
        self.assert_receipt_contract(a, operation="audit")
        self.assertTrue(AUDIT_ORIGINAL_TOP_KEYS.issubset(set(a.keys())))
        self.assertEqual(set(a["summary"].keys()), AUDIT_ORIGINAL_SUMMARY_KEYS)

        m = iat.merge_map_additions_preserving_existing(base_txt, "0x2000 kernel32.dll CloseHandle\n", eat_map=MOCK_EAT)
        self.assert_receipt_contract(m, operation="merge")
        self.assertTrue(MERGE_ORIGINAL_KEYS.issubset(set(m.keys())), MERGE_ORIGINAL_KEYS - set(m.keys()))
        self.assertTrue(m["preexisting_slots_byte_identical"] and m["merged_text_prefix_contains_base_text_identically"])
        self.assertEqual(m["added_new_slot_count"], 1)
        self.assertEqual(m["issues"], [])


class _RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records: list[tuple[str, bool, str]] = []
        self.tests: list[unittest.TestCase] = []

    def startTest(self, test):
        self.tests.append(test)
        super().startTest(test)

    def stopTest(self, test):
        ok = True
        err = ""
        for failed_test, tb in self.failures + self.errors:
            if failed_test is test:
                ok = False
                err = tb[-700:]
        self.records.append((test._testMethodName, ok, err))
        super().stopTest(test)


def main() -> int:
    import io

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestIatReceiptSchema)
    runner = unittest.TextTestRunner(stream=io.StringIO(), resultclass=_RecordingResult, verbosity=0)
    res = runner.run(suite)
    records = res.records
    count = len(records)
    passed = sum(1 for _, ok, _ in records if ok)
    failures = [{"test": name, "error": err.strip()} for name, ok, err in records if not ok]
    tests = [name for name, _, _ in records]
    out = {
        "status": "pass" if (count >= 8 and failures == [] and count > 0) else "fail",
        "count": count,
        "passed": passed,
        "failed": len(failures),
        "failures": failures,
        "tests": tests,
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0 if (out["status"] == "pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
