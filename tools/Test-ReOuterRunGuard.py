#!/usr/bin/env python3
"""Offline unittest suite for ReOuterRunGuard.py and its PowerShell script generator.

Never runs a VM, guest script, generated PowerShell logic (no -File execution and no
Invoke-Expression), or target executable. PowerShell is spawned ONLY for static syntax
tokenization via [System.Management.Automation.Language.Parser]::ParseFile(...) on saved
.ps1 files using -NoProfile -NonInteractive -EncodedCommand.

Final stdout is ONE pure JSON line with keys
{status, count, passed, failed, skipped, failures, tests, metrics}. Exit 0 iff every
test passes and count == passed >= 20 (on Windows static PS parser is always executed).
"""

from __future__ import annotations

import ast
import atexit
import base64
import ctypes
from decimal import Decimal, ROUND_CEILING
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

TOOLS_DIR = Path(__file__).resolve().parent
TOOL_ENV_NAME = "MRED_OUTER_RUN_GUARD_TOOL"
TOOL_PATH = Path(os.environ.get(TOOL_ENV_NAME) or str(TOOLS_DIR / "ReOuterRunGuard.py")).resolve()
TOOLS_FILES_BEFORE = set(os.listdir(str(TOOLS_DIR))) if TOOLS_DIR.is_dir() else set()
TOOLS_PYC_BEFORE = set(TOOLS_DIR.rglob("*.pyc")) if TOOLS_DIR.is_dir() else set()
TOOLS_CACHE_DIRS_BEFORE = {p for p in TOOLS_DIR.rglob("*") if p.is_dir() and p.name == "__pycache__"} if TOOLS_DIR.is_dir() else set()

_BOOT_ENV_TMP = os.environ.get("MRED_OUTER_GUARD_TEST_TMP")
if _BOOT_ENV_TMP:
    Path(_BOOT_ENV_TMP).mkdir(parents=True, exist_ok=True)
_LOCAL_SCRATCH_TMP = tempfile.mkdtemp(prefix="mred_org_suite_", dir=_BOOT_ENV_TMP or None)
atexit.register(shutil.rmtree, _LOCAL_SCRATCH_TMP, ignore_errors=True)


def _make_test_tmp_dir() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="t_", dir=_LOCAL_SCRATCH_TMP)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _powershell_parser_exe() -> str | None:
    located = shutil.which("powershell.exe")
    if located:
        return located
    if os.name == "nt":
        sysroot = os.environ.get("SystemRoot") or str(Path("C:/Windows"))
        cand = Path(sysroot) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if cand.is_file():
            return str(cand)
    return None


PS_METRICS: dict[str, object] = {
    "ps_parser_available": _powershell_parser_exe() is not None,
    "skip_ps_static_parser": False,
    "ps_static_parse_calls": 0,
    "ps_files_parsed": 0,
    "ps_unique_files_parsed_zero_errors": 0,
    "ps_parse_errors": 0,
    "ps_min_token_count": 0,
}
_PS_PARSE_SEEN: set[str] = set()
_PS_TOKEN_COUNTS: list[int] = []


def _clean_child_env(work_tmp: str | None = None) -> dict[str, str]:
    env_map = dict(os.environ)
    env_map["PYTHONDONTWRITEBYTECODE"] = "1"
    env_map["PYTHONIOENCODING"] = "utf-8"
    env_map["PYTHONUNBUFFERED"] = "1"
    chosen_tmp = work_tmp or _LOCAL_SCRATCH_TMP
    env_map["TEMP"] = chosen_tmp
    env_map["TMP"] = chosen_tmp
    env_map["MRED_OUTER_GUARD_TEST_TMP"] = _LOCAL_SCRATCH_TMP
    return env_map


def run_ps_static_parser(ps_paths: list[Path]) -> dict[str, object]:
    """Parse saved .ps1 files statically using Parser.ParseFile; never executes them."""
    ps_exe = _powershell_parser_exe()
    if ps_exe is None:
        if os.name == "nt":
            raise AssertionError("powershell.exe is required on Windows for Parser.ParseFile verification")
        PS_METRICS["skip_ps_static_parser"] = True
        return {"skipped": True, "parse_error_count": 0, "files": []}

    b64_items: list[str] = []
    for fp in ps_paths:
        if not fp.is_file():
            raise AssertionError(f"missing .ps1 file for static parser: {fp}")
        b64_items.append(base64.b64encode(str(fp.resolve()).encode("utf-8")).decode("ascii"))
    b64_ps_literal = ", ".join("'" + b_item + "'" for b_item in b64_items)

    ps_body_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$inputB64List = @({b64_ps_literal})",
        "$outArrList = New-Object System.Collections.ArrayList",
        "foreach ($oneB64 in $inputB64List) {",
        "    $resolvedText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($oneB64))",
        "    $toks = $null",
        "    $errs = $null",
        "    [void][System.Management.Automation.Language.Parser]::ParseFile($resolvedText, [ref]$toks, [ref]$errs)",
        "    $errMsgs = @()",
        "    if ($null -ne $errs) { foreach ($eItem in $errs) { $errMsgs += ([string]$eItem.Message) } }",
        "    [int]$tc = 0",
        "    if ($null -ne $toks) { $tc = @($toks).Count }",
        "    $rObj = [PSCustomObject]@{ path_b64 = $oneB64; parse_error_count = $errMsgs.Count; token_count = $tc; err_msgs = $errMsgs }",
        "    [void]$outArrList.Add($rObj)",
        "}",
        "ConvertTo-Json -InputObject @{ files = @($outArrList.ToArray()) } -Compress -Depth 5",
    ]
    ps_cmd_text = "\n".join(ps_body_lines)
    encoded_arg = base64.b64encode(ps_cmd_text.encode("utf-16-le")).decode("ascii")
    proc = subprocess.run(
        [ps_exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded_arg],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=60,
        env=_clean_child_env(),
    )
    stdout_s = proc.stdout.decode("utf-8", errors="replace").strip()
    stderr_s = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise AssertionError(f"PS static parser exited {proc.returncode}: {stderr_s[-400:]} out={stdout_s[-300:]}")

    parsed_doc = json.loads(stdout_s)
    raw_entries = parsed_doc.get("files") or []
    entry_list = raw_entries if isinstance(raw_entries, list) else [raw_entries]
    by_path: dict[str, dict[str, object]] = {}
    for item in entry_list:
        dec_path = base64.b64decode(str(item["path_b64"]).encode("ascii")).decode("utf-8")
        by_path[dec_path] = item

    per_file_summary: list[dict[str, object]] = []
    total_parse_errs = 0
    for fp in ps_paths:
        row = by_path.get(str(fp.resolve()))
        if row is None:
            raise AssertionError(f"Parser.ParseFile result missing for {fp}")
        ec = int(row["parse_error_count"])
        tc = int(row["token_count"])
        total_parse_errs += ec
        _PS_TOKEN_COUNTS.append(tc)
        digest_id = f"{fp.name}:{_sha256_bytes(fp.read_bytes())}"
        if digest_id not in _PS_PARSE_SEEN and ec == 0:
            _PS_PARSE_SEEN.add(digest_id)
            PS_METRICS["ps_unique_files_parsed_zero_errors"] = int(PS_METRICS["ps_unique_files_parsed_zero_errors"]) + 1
        per_file_summary.append({"file_name": fp.name, "parse_error_count": ec, "token_count": tc})

    PS_METRICS["ps_static_parse_calls"] = int(PS_METRICS["ps_static_parse_calls"]) + 1
    PS_METRICS["ps_files_parsed"] = int(PS_METRICS["ps_files_parsed"]) + len(ps_paths)
    PS_METRICS["ps_parse_errors"] = int(PS_METRICS["ps_parse_errors"]) + total_parse_errs
    PS_METRICS["ps_min_token_count"] = min(_PS_TOKEN_COUNTS) if _PS_TOKEN_COUNTS else 0
    return {"skipped": False, "parse_error_count": total_parse_errs, "files": per_file_summary}


def load_guard_module() -> object:
    if not TOOL_PATH.is_file():
        raise AssertionError(f"module under test missing: {TOOL_PATH}")
    spec = importlib.util.spec_from_file_location("re_outer_run_guard_ut", str(TOOL_PATH))
    assert spec is not None and spec.loader is not None, "failed to build import spec"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = load_guard_module()


def run_cli(cli_args: list[str], cwd_dir: str | None = None, timeout_s: float = 30.0) -> dict[str, object]:
    with _make_test_tmp_dir() as auto_tmp:
        cwd_use = cwd_dir if cwd_dir is not None else auto_tmp
        before_set = set(os.listdir(cwd_use))
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH)] + list(cli_args),
            cwd=cwd_use,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            env=_clean_child_env(cwd_use),
        )
        after_set = set(os.listdir(cwd_use))
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout.decode("utf-8", errors="replace"),
        "stderr": proc.stderr.decode("utf-8", errors="replace"),
        "cwd_unchanged": (before_set == after_set),
    }


def assert_cli_error_json(tc: unittest.TestCase, comp: dict[str, object], want_rc: int = 2) -> dict[str, object]:
    raw_stdout = str(comp["stdout"])
    raw_stderr = str(comp["stderr"])
    tc.assertEqual(comp["returncode"], want_rc, f"rc mismatch: {comp['returncode']} out={raw_stdout[:200]}")
    tc.assertTrue(raw_stdout.endswith("\n"), f"stdout must end in newline: {raw_stdout!r}")
    body_lines = [ln for ln in raw_stdout.splitlines() if ln.strip()]
    tc.assertEqual(len(body_lines), 1, f"expected 1 JSON line: {raw_stdout[:300]!r}")
    tc.assertEqual(raw_stdout, body_lines[0] + "\n")
    obj = json.loads(body_lines[0])
    tc.assertIsInstance(obj, dict)
    tc.assertEqual(obj.get("status"), "error")
    tc.assertIs(obj.get("ok"), False)
    for key_name in ("error_code", "error_type", "message"):
        tc.assertIn(key_name, obj)
    tc.assertNotIn("Traceback", raw_stderr)
    tc.assertEqual(raw_stderr, "", f"stderr must remain empty on clean refusal: {raw_stderr!r}")
    tc.assertTrue(comp["cwd_unchanged"])
    return obj


def independent_expected_budget(
    guest_run_budget_s: object = 120,
    *,
    guest_stop_grace_s: object = 20,
    pre_run_upload_s: object = 60,
    pre_run_restore_s: object = 45,
    post_run_dump_s: object = 60,
    post_stop_poll_s: object = 10,
    host_rollback_restore_s: object = 90,
    host_overhead_s: object = 5,
    outer_margin_min_s: object = 45,
    outer_safety_factor: object = 1.25,
) -> dict[str, int]:
    def r_int(v: object) -> int:
        return int(Decimal(str(v)).to_integral_value(rounding=ROUND_CEILING))

    ru = r_int(pre_run_restore_s) + r_int(pre_run_upload_s)
    gr = r_int(guest_stop_grace_s)
    run = r_int(guest_run_budget_s)
    post_allow = r_int(post_run_dump_s) + r_int(post_stop_poll_s) + r_int(host_rollback_restore_s) + r_int(host_overhead_s)
    quiesce = ru + run + gr
    base_sum = quiesce + post_allow
    margin_extra = int((Decimal(base_sum) * (Decimal(str(outer_safety_factor)) - Decimal("1"))).to_integral_value(rounding=ROUND_CEILING))
    mm = r_int(outer_margin_min_s)
    margin = max(mm, margin_extra)
    return {
        "restore_plus_upload_s": ru,
        "guest_run_budget_s": run,
        "guest_quiesce_confirm_s": quiesce,
        "post_run_allowance_s": post_allow,
        "base_work_sum_s": base_sum,
        "margin_extra_s": margin_extra,
        "margin_s": margin,
        "outer_hard_deadline_s": base_sum + margin,
    }


def _peak_working_set_mb() -> float:
    if os.name != "nt":
        return 0.0
    try:
        class _Pmc(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32),
                ("PageFaultCount", ctypes.c_uint32),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = _Pmc()
        pmc.cb = ctypes.sizeof(_Pmc)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        fn = getattr(kernel32, "K32GetProcessMemoryInfo", None)
        if fn is None:
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            fn = psapi.GetProcessMemoryInfo
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        fn.restype = ctypes.c_int
        ok_val = fn(kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
        if not ok_val:
            return 0.0
        return round(float(pmc.PeakWorkingSetSize) / (1024.0 * 1024.0), 3)
    except Exception:
        return 0.0


class TestBudgetArithmeticContract(unittest.TestCase):
    def test_01_default_budget_exact_integer_values_and_metadata(self) -> None:
        b = G.build_deadline_budget(120)
        expected = {
            "restore_plus_upload_s": 105,
            "guest_run_budget_s": 120,
            "guest_quiesce_confirm_s": 245,
            "post_run_allowance_s": 165,
            "base_work_sum_s": 410,
            "margin_s": 103,
            "margin_extra_s": 103,
            "outer_hard_deadline_s": 513,
        }
        for field_key, expected_val in expected.items():
            self.assertIn(field_key, b)
            self.assertIs(type(b[field_key]), int, f"{field_key} must be plain int")
            self.assertEqual(b[field_key], expected_val, f"{field_key} arithmetic mismatch")
        self.assertEqual(b["status"], "pass")
        self.assertIs(b["ok"], True)
        self.assertEqual(b["maturity"], "offline_planner_and_static_ps_syntax_only_no_live_vm_execution")
        sf_map = b["summary_formulas"]
        self.assertIsInstance(sf_map, dict)
        self.assertGreaterEqual(len(sf_map), 6)
        for txt_v in sf_map.values():
            self.assertIsInstance(txt_v, str)
            self.assertTrue(txt_v.strip())

    def test_02_fixed_custom_budget_independently_verified(self) -> None:
        b = G.build_deadline_budget(
            120,
            guest_stop_grace_s=20,
            pre_run_restore_s=30,
            pre_run_upload_s=45,
            post_run_dump_s=60,
            post_stop_poll_s=10,
            host_rollback_restore_s=90,
            host_overhead_s=5,
            outer_margin_min_s=45,
            outer_safety_factor=1.25,
        )
        self.assertEqual(
            [
                b["restore_plus_upload_s"],
                b["guest_quiesce_confirm_s"],
                b["post_run_allowance_s"],
                b["base_work_sum_s"],
                b["margin_s"],
                b["outer_hard_deadline_s"],
            ],
            [75, 215, 165, 380, 95, 475],
        )
        ind = independent_expected_budget(
            120,
            guest_stop_grace_s=20,
            pre_run_restore_s=30,
            pre_run_upload_s=45,
            post_run_dump_s=60,
            post_stop_poll_s=10,
            host_rollback_restore_s=90,
            host_overhead_s=5,
            outer_margin_min_s=45,
            outer_safety_factor=1.25,
        )
        for sub_key, sub_val in ind.items():
            self.assertEqual(b[sub_key], sub_val)

    def test_03_decimal_exact_margin_beats_naive_float_ceil(self) -> None:
        offset_no_post = (30 + 45) + 10 + 20  # 105 for run=10, grace=20, restore=30, upload=45
        seen = 0
        naive_diff_count = 0
        for sf_text in ("1.1", "1.2", "1.3"):
            for target_base in range(200, 6000):
                exact_extra = int((Decimal(target_base) * (Decimal(sf_text) - Decimal("1"))).to_integral_value(rounding=ROUND_CEILING))
                naive_extra = math.ceil(target_base * (float(sf_text) - 1.0))
                extra_dump = target_base - offset_no_post
                if extra_dump < 20 or extra_dump > G.MAX_BUDGET_S:
                    continue
                got = G.build_deadline_budget(
                    10,
                    pre_run_restore_s=30,
                    pre_run_upload_s=45,
                    post_run_dump_s=extra_dump,
                    post_stop_poll_s=0,
                    host_rollback_restore_s=0,
                    host_overhead_s=0,
                    outer_safety_factor=float(sf_text),
                    outer_margin_min_s=15,
                )
                self.assertEqual(got["base_work_sum_s"], target_base)
                self.assertIs(type(got["margin_s"]), int)
                self.assertEqual(got["margin_s"], max(15, exact_extra))
                seen += 1
                if naive_extra != exact_extra:
                    naive_diff_count += 1
                    self.assertNotEqual(max(15, naive_extra), max(15, exact_extra))
                    self.assertEqual(got["margin_s"], max(15, exact_extra))
                if seen >= 70 and naive_diff_count >= 5:
                    break
            if naive_diff_count >= 5:
                break
        self.assertGreaterEqual(seen, 70)
        self.assertGreaterEqual(naive_diff_count, 5)

    def test_04_invariants_over_large_grid_of_valid_combinations(self) -> None:
        case_count = 0
        for run in (1, 9, 60, 120):
            for grace in (10, 20, 41):
                for ru_pair in ((0, 0), (25, 35)):
                    for margin_floor in (15, 40):
                        for sf_val in (1.0, 1.15, 2.5):
                            b = G.build_deadline_budget(
                                run,
                                guest_stop_grace_s=grace,
                                pre_run_restore_s=ru_pair[0],
                                pre_run_upload_s=ru_pair[1],
                                outer_margin_min_s=margin_floor,
                                outer_safety_factor=sf_val,
                            )
                            self.assertEqual(b["guest_quiesce_confirm_s"] - b["guest_stop_grace_s"], b["restore_plus_upload_s"] + b["guest_run_budget_s"])
                            self.assertEqual(b["guest_quiesce_confirm_s"] - grace, ru_pair[0] + ru_pair[1] + run)
                            self.assertGreaterEqual(
                                b["outer_hard_deadline_s"],
                                b["guest_quiesce_confirm_s"] + b["post_run_allowance_s"] + b["outer_margin_min_s"],
                            )
                            lead_over_stop = b["outer_hard_deadline_s"] - (b["restore_plus_upload_s"] + b["guest_run_budget_s"])
                            self.assertEqual(lead_over_stop, grace + b["post_run_allowance_s"] + b["margin_s"])
                            self.assertEqual(b["base_work_sum_s"], b["guest_quiesce_confirm_s"] + b["post_run_allowance_s"])
                            self.assertEqual(b["post_run_allowance_s"], b["post_run_dump_s"] + b["post_stop_poll_s"] + b["host_rollback_restore_s"] + b["host_overhead_s"])
                            budget_only_keys = [
                                "restore_plus_upload_s", "guest_run_budget_s", "guest_stop_grace_s",
                                "guest_quiesce_confirm_s", "pre_run_restore_s", "pre_run_upload_s",
                                "post_run_dump_s", "post_stop_poll_s", "host_rollback_restore_s",
                                "host_overhead_s", "post_run_allowance_s", "base_work_sum_s",
                                "outer_margin_min_s", "margin_extra_s", "margin_s", "outer_hard_deadline_s",
                            ]
                            for b_key in budget_only_keys:
                                self.assertIs(type(b[b_key]), int, f"{b_key} must be exact int")
                            case_count += 1
        self.assertGreaterEqual(case_count, 60)

    def test_05_float_ceil_rounding_and_safety_factor_bounds_accepted(self) -> None:
        body_small = G.build_deadline_budget(0.25, pre_run_upload_s=2.02, post_run_dump_s=0.1, outer_safety_factor=4.0)
        self.assertEqual(body_small["guest_run_budget_s"], 1)
        self.assertEqual(body_small["pre_run_upload_s"], 3)
        self.assertEqual(body_small["post_run_dump_s"], 1)
        self.assertEqual(body_small["outer_safety_factor_exact_text"], "4")
        b_max_first = G.build_deadline_budget(604800, guest_stop_grace_s=604800, pre_run_restore_s=604800, pre_run_upload_s=604800, outer_safety_factor=1.0)
        self.assertEqual(b_max_first["guest_run_budget_s"], 604800)
        self.assertEqual(b_max_first["margin_extra_s"], 0)
        self.assertEqual(b_max_first["margin_s"], b_max_first["outer_margin_min_s"])

    def test_06_extreme_week_max_inputs_exact_big_integer_outputs(self) -> None:
        w = G.MAX_BUDGET_S
        b = G.build_deadline_budget(604800, guest_stop_grace_s=w, pre_run_restore_s=w, pre_run_upload_s=w, post_run_dump_s=w, post_stop_poll_s=w, host_rollback_restore_s=w, host_overhead_s=w, outer_safety_factor=4.0)
        quiesce_exp = 4 * w
        post_exp = 4 * w
        base_exp = quiesce_exp + post_exp
        margin_exp = 3 * base_exp
        self.assertEqual(b["guest_quiesce_confirm_s"], quiesce_exp)
        self.assertEqual(b["post_run_allowance_s"], post_exp)
        self.assertEqual(b["base_work_sum_s"], base_exp)
        self.assertEqual(b["margin_s"], margin_exp)
        self.assertEqual(b["outer_hard_deadline_s"], base_exp + margin_exp)
        self.assertIs(type(b["outer_hard_deadline_s"]), int)

    def test_07_rejects_boolean_values_everywhere(self) -> None:
        numeric_keys = [
            "guest_run_budget_s",
            "guest_stop_grace_s",
            "pre_run_upload_s",
            "pre_run_restore_s",
            "post_run_dump_s",
            "post_stop_poll_s",
            "host_rollback_restore_s",
            "host_overhead_s",
            "outer_margin_min_s",
            "outer_safety_factor",
        ]
        for fname in numeric_keys:
            for bad_b in (True, False):
                with self.assertRaises(G.BudgetInputError, msg=f"{fname}={bad_b} accepted as budget"):
                    if fname == "guest_run_budget_s":
                        G.build_deadline_budget(bad_b)
                    else:
                        G.build_deadline_budget(80, **{fname: bad_b})
        with self.assertRaises(G.BudgetInputError):
            G.build_outer_bash_guard_command("job.py", True)
        with self.assertRaises(G.BudgetInputError):
            G.compute_outer_budget_plan(10, 20, False, 5, 5, 5)

    def test_08_rejects_nan_inf_negative_and_wrong_types(self) -> None:
        for bad_run in (float("nan"), float("inf"), float("-inf"), 0, -1, -0.5, "120", None, [5], {}):
            with self.assertRaises(G.BudgetInputError, msg=f"bad run accepted: {bad_run!r}"):
                G.build_deadline_budget(bad_run)
        for field_name in ("pre_run_upload_s", "pre_run_restore_s", "post_run_dump_s", "post_stop_poll_s", "host_rollback_restore_s", "host_overhead_s"):
            for val_bad in (-1, -0.1, float("nan"), float("inf"), [], "0"):
                with self.assertRaises(G.BudgetInputError):
                    G.build_deadline_budget(50, **{field_name: val_bad})

    def test_09_rejects_grace_floor_margin_safety_factor_bounds(self) -> None:
        for bad_grace in (-1, 0, -0.1, 5, 9):
            with self.assertRaises(G.BudgetInputError):
                G.build_deadline_budget(30, guest_stop_grace_s=bad_grace)
        self.assertEqual(G.build_deadline_budget(30, guest_stop_grace_s=9.2)["guest_stop_grace_s"], 10)
        for bad_mm in (-1, 0, 14):
            with self.assertRaises(G.BudgetInputError):
                G.build_deadline_budget(30, outer_margin_min_s=bad_mm)
        for bad_sf in (0.5, 0.9999, -1.0, 4.005, float("nan"), float("inf")):
            with self.assertRaises(G.BudgetInputError):
                G.build_deadline_budget(30, outer_safety_factor=bad_sf)
        for ok_sf in (1.0, 1.3, 3.999, 4.0):
            got_ok = G.build_deadline_budget(30, outer_safety_factor=ok_sf)
            self.assertGreaterEqual(got_ok["margin_s"], 15)

    def test_10_enforces_one_week_604800_input_cap(self) -> None:
        max_fields = [
            "guest_run_budget_s",
            "guest_stop_grace_s",
            "pre_run_upload_s",
            "pre_run_restore_s",
            "post_run_dump_s",
            "post_stop_poll_s",
            "host_rollback_restore_s",
            "host_overhead_s",
            "outer_margin_min_s",
        ]
        for fname in max_fields:
            with self.assertRaises(G.BudgetInputError, msg=f"{fname} ignored week cap"):
                if fname == "guest_run_budget_s":
                    G.build_deadline_budget(G.MAX_BUDGET_S + 1)
                else:
                    G.build_deadline_budget(60, **{fname: G.MAX_BUDGET_S + 1})
            with self.assertRaises(G.BudgetInputError):
                if fname == "guest_run_budget_s":
                    G.build_deadline_budget(G.MAX_BUDGET_S + 0.5)
                else:
                    G.build_deadline_budget(60, **{fname: G.MAX_BUDGET_S + 0.5})

    def test_11_positional_phase_and_script_adapters_consistent(self) -> None:
        p = G.compute_outer_budget_plan(30, 45, 120, 10, 60, 90)
        self.assertEqual(p["guest_quiesce_target_s"], p["restore_plus_upload_s"] + p["guest_watchdog_stop_budget_s"] + p["guest_stop_grace_s"])
        self.assertEqual(p["recommended_outer_deadline_s"], p["guest_quiesce_target_s"] + p["post_run_allowance_s"] + p["outer_margin_s"])
        sc = G.render_guest_watchdog_ps("exp_9", "C:\\lab\\exp9run")
        self.assertEqual(sc["watchdog_script_text"], sc["runner_script_text"])
        self.assertEqual(sc["guest_stop_wrapper_script_text"], sc["emergency_stop_script_text"])
        self.assertTrue(all(isinstance(sid, str) and sid for sid in sc["stage_ids"]))
        with self.assertRaises(G.BudgetInputError):
            G.render_guest_watchdog_ps("$(id)", "C:\\lab\\exp9run")

class TestBashWrapperContract(unittest.TestCase):
    def test_12_bash_wrap_default_and_custom_exact_command_text(self) -> None:
        w = G.build_outer_bash_guard_command("F:/tools/run_e_live.py", 120)
        self.assertEqual(w["outer_hard_deadline_s"], 513)
        self.assertEqual(
            w["bash_command_text"],
            "timeout --signal=TERM --kill-after=15 513s python -B F:/tools/run_e_live.py",
        )
        self.assertIsInstance(w["warning"], str)
        self.assertIn("SIGKILL", w["warning"])
        self.assertIn("guest-internal timer watchdog", w["warning"])
        self.assertEqual(w["warnings"], [w["warning"]])
        self.assertEqual(w["status"], "pass")
        w2 = G.build_outer_bash_guard_command(
            r"scripts\controller.py",
            120,
            ["--mode=live", "--offset=0x1000", "sub/case.json"],
            guest_stop_grace_s=20,
            pre_run_restore_s=30,
            pre_run_upload_s=45,
            kill_after_s=15,
        )
        expected_suffix = "python -B scripts\\controller.py --mode=live --offset=0x1000 sub/case.json"
        self.assertTrue(w2["bash_command_text"].endswith(expected_suffix))
        self.assertTrue(w2["bash_command_text"].startswith("timeout --signal=TERM --kill-after=15 475s "))
        self.assertNotIn("\n", w2["bash_command_text"])
        self.assertNotIn("`", w2["bash_command_text"])

    def test_13_bash_wrap_refuses_script_path_injection_api_and_cli(self) -> None:
        bad_scripts = [
            "x; rm -rf /",
            "$(id)",
            "pre`id`suffix.py",
            "a\nrun.py",
            "a\rrun.py",
            "two words.py",
            'evil".py',
            "evil'.py",
            "a|b.py",
            "a&&b.py",
            "-rf.py",
            "x" * 513,
            "",
        ]
        for bad in bad_scripts:
            with self.assertRaises(G.BudgetInputError, msg=f"script_path accepted: {bad!r}"):
                G.build_outer_bash_guard_command(bad, 60)
        cli_bad_samples = bad_scripts[:6] + ["-rf.py", "two words.py"]
        for cli_bad in cli_bad_samples:
            comp = run_cli(["wrap-bash", "--script-path", cli_bad, "--guest-run-budget-s", "60"])
            assert_cli_error_json(self, comp, want_rc=2)

    def test_14_bash_wrap_refuses_inner_arg_metacharacters(self) -> None:
        bad_args_list = [
            ["--mode=run;id"],
            ["two words"],
            ["a'b"],
            ['a"b'],
            ["`uname`"],
            ["$( touch x )"],
            ["$()"],
            ["a\nb"],
            ["x&y"],
            ["x|y"],
            ["x"*257],
            ["<redirect"],
            [">redir"],
        ]
        for inner_list in bad_args_list:
            with self.assertRaises(G.BudgetInputError):
                G.build_outer_bash_guard_command("tool.py", 60, inner_args=inner_list)
        with self.assertRaises(G.BudgetInputError):
            G.build_outer_bash_guard_command("tool.py", 60, inner_args="--not-a-list")
        safe_comp = run_cli(
            [
                "wrap-bash",
                "--script-path",
                "tools/run_controller.py",
                "--guest-run-budget-s",
                "60",
                "--inner-arg",
                "--mode=x",
                "--inner-arg",
                "in/a.json",
                "--inner-arg",
                "k=v,w%2B",
            ]
        )
        self.assertEqual(safe_comp["returncode"], 0, safe_comp["stdout"] + safe_comp["stderr"])
        self.assertTrue(safe_comp["cwd_unchanged"])
        j = json.loads(str(safe_comp["stdout"]).strip())
        self.assertEqual(j["status"], "pass")
        self.assertEqual(j["inner_args"], ["--mode=x", "in/a.json", "k=v,w%2B"])
        self.assertIn("outer_hard_deadline_s", j)
        for bad_inner in ("--a=1;x", "x;y"):
            bad_comp = run_cli(["wrap-bash", "--script-path", "tools/run.py", "--guest-run-budget-s", "60", "--inner-arg", bad_inner])
            assert_cli_error_json(self, bad_comp)
        bad_cost = run_cli(["wrap-bash", "--script-path", "tools/run.py", "--guest-run-budget-s", "60", "--kill-after-s", "0"])
        assert_cli_error_json(self, bad_cost)

    def test_15_outer_budget_composed_guarantees_enforced_end_to_end(self) -> None:
        for run_budget in (30, 60, 120, 600):
            b = G.build_deadline_budget(run_budget)
            w = G.build_outer_bash_guard_command("run.py", run_budget)
            self.assertEqual(w["outer_hard_deadline_s"], b["outer_hard_deadline_s"])
            expected_tok = f"timeout --signal=TERM --kill-after=15 {b['outer_hard_deadline_s']}s python -B run.py"
            self.assertEqual(w["bash_command_text"], expected_tok)
            self.assertEqual(
                b["outer_hard_deadline_s"] - (b["restore_plus_upload_s"] + b["guest_run_budget_s"]),
                b["guest_stop_grace_s"] + b["post_run_allowance_s"] + b["margin_s"],
            )
            self.assertGreaterEqual(
                b["outer_hard_deadline_s"] - b["guest_quiesce_confirm_s"],
                b["post_run_allowance_s"] + b["outer_margin_min_s"],
            )

class TestPowerShellGeneratorContract(unittest.TestCase):
    def test_16_refuses_guest_work_dir_injection_and_traversal(self) -> None:
        bad_work_dirs = [
            "C:\\lab\\bad'run",
            "C:\\lab\\$USER",
            "C:\\lab\\line\nbreak",
            "C:\\lab\\two words",
            "C:\\lab\\..",
            "C:\\lab\\a\\..\\b",
            "C:\\lab\\back`tick",
            'C:\\lab\\quoted"name',
            "C:\\lab\\(paren)",
            "C:\\lab\\&amp",
            "C:\\lab\\semi;colon",
            "C:/lab/forward",
            "\\\\server\\share\\lab",
            "C:run",
            "é:\\lab\\unicode",
            "C:\\lab\\run\\",
        ]
        for wd in bad_work_dirs:
            with self.assertRaises(G.BudgetInputError, msg=f"guest_work_dir accepted: {wd!r}"):
                G.build_guest_watchdog_scripts(guest_work_dir=wd)
        for cli_wd in ("C:\\lab\\bad'run", "C:\\lab\\..", "C:\\lab\\two words", "C:\\lab\\$(x)"):
            out_probe = str(Path(_LOCAL_SCRATCH_TMP) / "cli_refuse_out")
            comp = run_cli(["render-guest-scripts", "--guest-work-dir", cli_wd, "--out", out_probe])
            assert_cli_error_json(self, comp)
            self.assertFalse(Path(out_probe).exists(), "refused guest_work_dir still created --out directory")

    def test_17_refuses_program_name_marker_token_args_expid_attacks(self) -> None:
        for bad_prog in ("..\\evil.exe", ".hide.exe", "evil.com", "dir/evil.exe", "double space.exe", "-evil.exe", "../up.exe", "'x.exe'"):
            with self.assertRaises(G.BudgetInputError, msg=f"bad prog accepted: {bad_prog!r}"):
                G.build_guest_watchdog_scripts(program_name_or_relative_exe=bad_prog)
        G.build_guest_watchdog_scripts(program_name_or_relative_exe="bin\\sample.exe")

        for bad_marker in ("../x.flag", "x y.flag", "'x.flag'", "guard_running.flag", "guard_released.flag", "x.flag.tmp", ".flag"):
            with self.assertRaises(G.BudgetInputError, msg=f"bad marker accepted: {bad_marker!r}"):
                G.build_guest_watchdog_scripts(done_marker_name=bad_marker)

        for bad_token in ("d'one", "D$(whoami)", "T`ok", "a b token", "tok;en", "é-token", ""):
            with self.assertRaises(G.BudgetInputError, msg=f"bad token accepted: {bad_token!r}"):
                G.build_guest_watchdog_scripts(done_token=bad_token)

        for bad_args in (
            ["-a", "value with spaces"],
            ["--x='quote'"],
            ["--pay=$(id)"],
            ["bad`arg"],
            ["line\nitem"],
            ["x&y"],
            ["y|y"],
            ["((("],
            ["s" * 161],
        ):
            with self.assertRaises(G.BudgetInputError, msg=f"bad args accepted: {bad_args!r}"):
                G.build_guest_watchdog_scripts(guest_script_args=bad_args)
        with self.assertRaises(G.BudgetInputError):
            G.build_guest_watchdog_scripts(guest_script_args=["--k=v"] * 17)
        G.build_guest_watchdog_scripts(guest_script_args=["--mode=fast", "file=1.txt"])

        for bad_exp in ("$(whoami)", "evil\"x", "a\nb", "e`x", "\u202eabc", "-abc", "..", "", "x" * 81):
            with self.assertRaises(G.BudgetInputError, msg=f"bad exp_id accepted: {bad_exp!r}"):
                G.build_guest_watchdog_scripts(exp_id=bad_exp)

    def test_18_ps_ascii_only_deterministic_and_matching_hashes(self) -> None:
        build_kw = {
            "exp_id": "Edit_Exp1",
            "guest_work_dir": "C:\\lab\\suite",
            "program_name_or_relative_exe": "sub\\demo.exe",
            "done_marker_name": "done_01.json",
            "done_token": "TOKEN_42-xy",
            "guest_script_args": ["--alpha=1", "beta=2_3", "g-7"],
            "guest_run_budget_s": 99,
            "guest_stop_grace_s": 25,
            "heartbeat_interval_s": 3,
            "target_pids": [5010, 5020],
            "pre_run_upload_s": 40,
            "pre_run_restore_s": 35,
            "post_run_dump_s": 50,
            "post_stop_poll_s": 8,
            "host_rollback_restore_s": 25,
            "host_overhead_s": 5,
            "outer_margin_min_s": 20,
            "outer_safety_factor": 1.25,
        }
        first_b = G.build_guest_watchdog_scripts(**build_kw)
        second_b = G.build_guest_watchdog_scripts(**build_kw)
        for top_key, file_label in (("runner_script_text", "guard_orchestrator.ps1"), ("emergency_stop_script_text", "guard_emergency_stop.ps1")):
            t_a = first_b[top_key]
            t_b = second_b[top_key]
            self.assertEqual(t_a, t_b)
            self.assertIs(type(t_a), str)
            ascii_b = t_a.encode("ascii")
            utf8_b = t_a.encode("utf-8")
            self.assertEqual(ascii_b, utf8_b)
            sha_hex = _sha256_bytes(utf8_b)
            self.assertEqual(sha_hex, first_b["generator_metadata"]["script_hashes_utf8"][file_label])
        md = first_b["generator_metadata"]
        self.assertEqual(md["guest_script_args"], ["--alpha=1", "beta=2_3", "g-7"])
        self.assertEqual(md["program_name_or_relative_exe"], "sub\\demo.exe")
        self.assertEqual(md["done_marker_name"], "done_01.json")
        self.assertEqual(md["done_token"], "TOKEN_42-xy")
        self.assertEqual(md["target_pids"], [5010, 5020])
        self.assertIn("'--alpha=1', 'beta=2_3', 'g-7'", first_b["runner_script_text"])
        self.assertIn("[int]$RunBudgetSec = 99", first_b["runner_script_text"])
        self.assertIn("[int]$StopGraceSec = 25", first_b["runner_script_text"])
        self.assertIn("[int]$HeartbeatEverySec = 3", first_b["runner_script_text"])

    def test_19_runner_ps_required_bfs_atomic_done_exit124_and_finally_patterns(self) -> None:
        sc = G.build_guest_watchdog_scripts()
        rt = sc["runner_script_text"]
        for piece in (
            "ParentProcessId",
            "Win32_Process",
            "Get-ChildPidTree",
            "Stop-Process -Id",
            "Start-Process -FilePath $exeFull",
            "guard_running.flag",
            "guard_released.flag",
            "guard_heartbeat.log",
            "AppendAllText",
            "Start-Sleep -Milliseconds 250",
            "Set-Content -LiteralPath",
            "Move-Item -LiteralPath $doneTmpPath -Destination $donePath -Force",
            ".tmp",
            "STATUS=started",
            "elapsed_s",
            "token=",
            "$proc.Dispose()",
            "$exitCode = 124",
            "exit $exitCode",
            "124",
        ):
            self.assertIn(piece, rt, f"missing runner piece: {piece}")
        self.assertIn(r"if (-not $exeFull.StartsWith($workFull + '\')) { exit 3 }", rt)
        self.assertIn("[int[]]$TargetPids", rt)
        self.assertIn("ParentProcessId", rt)
        self.assertLess(rt.index("Set-Content -LiteralPath $runFlagPath"), rt.index("Start-Process -FilePath $exeFull"))
        self.assertLess(rt.index("try {"), rt.index("} finally {"))
        self.assertLess(rt.index("} finally {"), rt.rindex("exit $exitCode"))

    def test_20_both_ps_scripts_never_contain_mass_kill_or_forbidden_actions(self) -> None:
        sc = G.build_guest_watchdog_scripts(
            guest_script_args=["--run", "x=2"],
            target_pids=[8101, 8202],
        )
        forbidden_lower = (
            "stop-process -name",
            "get-process -name",
            "taskkill",
            "bcdedit",
            "reboot",
            "restart-computer",
            "stop-computer",
            "invoke-expression",
            "invoke-webrequest",
        )
        for script_key in ("runner_script_text", "emergency_stop_script_text"):
            txt = sc[script_key]
            low = txt.lower()
            for bad_phrase in forbidden_lower:
                self.assertNotIn(bad_phrase, low, f"{script_key} contains {bad_phrase}")
            self.assertEqual(re.findall(r"Get-Process(?!\s+-Id)", txt), [])
            self.assertIn("Stop-Process -Id", txt)
            self.assertIn("ParentProcessId", txt)
            self.assertIn("$PID", txt)
            for pid_mention in ("0", "4"):
                self.assertIn(pid_mention, txt)
            self.assertEqual(txt.encode("ascii").decode("ascii"), txt)

    def test_21_escalate_helper_tokens_and_target_pid_bounds(self) -> None:
        art = G.build_guest_poll_stop_script_tokens("C:\\lab\\esc_run", "ESC111", "done.flag", [1234, 5678])
        self.assertIsInstance(art, str)
        self.assertEqual(art.filename, "guest_emergency_stop_guarded_targets_ps.ps1")
        self.assertEqual(art["file_name"], "guest_emergency_stop_guarded_targets_ps.ps1")
        text_s = str(art)
        self.assertEqual(art["script_text"], text_s)
        self.assertEqual(art.get("script_text"), text_s)
        self.assertEqual(art.metadata["embedded_explicit_pids"], [1234, 5678])
        self.assertIn("1234, 5678", text_s)
        self.assertIn("ParentProcessId", text_s)
        self.assertIn("Get-Process -Id", text_s)
        self.assertIn("$_.Id -ne 0 -and $_.Id -ne 4", text_s)
        self.assertIn(".tmp", text_s)
        self.assertIn("Move-Item", text_s)
        self.assertNotIn("Stop-Process -Name", text_s)
        self.assertNotIn("taskkill", text_s.lower())
        text_s.encode("ascii")

        default_art = G.build_guest_poll_stop_script_tokens("C:\\lab\\esc_run", "ESC111", "done.flag")
        self.assertIn("exit 2", default_art)
        self.assertIn("no_explicit_target_pids", default_art)

        for bad_pids in ([0], [4], [-3], [2147483648], [True], [False], [101, 102] * 9, ["1234"], ["x"]):
            with self.assertRaises(G.BudgetInputError):
                G.build_guest_poll_stop_script_tokens("C:\\lab\\esc_run", "ESC111", "done.flag", target_pids=bad_pids)

        for cli_bad_pid in ("4", "0", "-2", "True", "2147483648"):
            comp = run_cli(["render-guest-scripts", "--target-pid", cli_bad_pid, "--out", _LOCAL_SCRATCH_TMP])
            # --out equals _LOCAL_SCRATCH_TMP (existing writable dir), but pid refusal happens first.
            assert_cli_error_json(self, comp)

    def test_22_ps_static_parser_parsefile_zero_errors_on_variants(self) -> None:
        ps_exe = _powershell_parser_exe()
        if ps_exe is None and os.name != "nt":
            PS_METRICS["skip_ps_static_parser"] = True
            self.skipTest("powershell.exe unavailable on non-Windows host")
        if ps_exe is None:
            self.skipTest("powershell.exe unavailable")

        custom_default = G.build_guest_watchdog_scripts()
        custom_many = G.build_guest_watchdog_scripts(
            exp_id="custom_v2",
            guest_work_dir="C:\\lab\\pscheck",
            program_name_or_relative_exe="sub\\sample.exe",
            done_marker_name="custom_done.json",
            done_token="TOKEN_2",
            guest_script_args=["--flag=yes", "count=12", "beta-3"],
            guest_run_budget_s=240,
            guest_stop_grace_s=15,
            heartbeat_interval_s=5,
            target_pids=[4100, 4200, 4300],
        )
        default_esc = G.build_guest_poll_stop_script_tokens("C:\\lab\\esc", "DONE", "guard_done.flag", [701, 702])
        special_esc = G.build_guest_poll_stop_script_tokens("C:\\lab\\esc", "DONE", "guard_done.flag")

        with _make_test_tmp_dir() as td:
            tdir = Path(td)
            files_and_contents = [
                ("runner_default.ps1", custom_default["runner_script_text"]),
                ("emergency_default.ps1", custom_default["emergency_stop_script_text"]),
                ("runner_custom.ps1", custom_many["runner_script_text"]),
                ("emergency_custom.ps1", custom_many["emergency_stop_script_text"]),
                ("poll_default.ps1", str(default_esc)),
                ("poll_empty.ps1", str(special_esc)),
            ]
            paths = []
            sha_before: dict[str, str] = {}
            for name, txt in files_and_contents:
                fp = tdir / name
                raw = txt.encode("ascii")
                fp.write_bytes(raw)
                paths.append(fp)
                sha_before[str(fp)] = hashlib.sha256(raw).hexdigest()

            res = run_ps_static_parser(paths)
            self.assertFalse(res["skipped"])
            self.assertEqual(res["parse_error_count"], 0, f"PS parse errors: {res}")
            self.assertEqual(len(res["files"]), len(paths))
            for item in res["files"]:
                self.assertEqual(item["parse_error_count"], 0)
                self.assertGreater(item["token_count"], 20)
            for fp in paths:
                self.assertEqual(_sha256_bytes(fp.read_bytes()), sha_before[str(fp)], "static parse mutated .ps1 file")
            self.assertFalse((tdir / "__pycache__").exists())

class TestCliAndHygieneContract(unittest.TestCase):
    def test_23_cli_self_test_help_and_missing_command_contracts(self) -> None:
        st = run_cli(["--self-test"])
        self.assertEqual(st["returncode"], 0, st["stdout"] + st["stderr"])
        self.assertEqual(st["stderr"], "")
        self.assertTrue(st["cwd_unchanged"])
        st_lines = [ln for ln in str(st["stdout"]).splitlines() if ln.strip()]
        self.assertEqual(len(st_lines), 1)
        st_obj = json.loads(st_lines[0])
        self.assertEqual(st_obj.get("status"), "pass")
        self.assertIs(st_obj.get("ok"), True)
        self.assertEqual(st_obj.get("failed"), 0)
        self.assertEqual(st_obj.get("passed"), st_obj.get("count"))
        self.assertGreaterEqual(int(st_obj.get("count") or 0), 12)

        hp = run_cli(["--help"])
        self.assertEqual(hp["returncode"], 0)
        for key_tok in ("plan-budget", "wrap-bash", "render-guest-scripts"):
            self.assertIn(key_tok, str(hp["stdout"]))
        self.assertNotIn("Traceback", str(hp["stderr"]))

        assert_cli_error_json(self, run_cli([]))
        assert_cli_error_json(self, run_cli(["--totally-unknown-xyz"]))
        assert_cli_error_json(self, run_cli(["plan-budget"]))

    def test_24_cli_plan_budget_exact_outputs_and_bounded_refusals(self) -> None:
        valid = run_cli(["plan-budget", "--guest-run-budget-s", "120", "--pre-run-restore-s", "30", "--pre-run-upload-s", "45"])
        self.assertEqual(valid["returncode"], 0, valid["stdout"] + valid["stderr"])
        self.assertEqual(valid["stderr"], "")
        self.assertEqual(str(valid["stdout"]).count("\n"), 1)
        v_obj = json.loads(str(valid["stdout"]).strip())
        self.assertEqual(v_obj["status"], "pass")
        self.assertEqual(
            [v_obj[k] for k in ("restore_plus_upload_s", "guest_quiesce_confirm_s", "post_run_allowance_s", "margin_s", "outer_hard_deadline_s")],
            [75, 215, 165, 95, 475],
        )
        self.assertNotIn("Traceback", str(valid["stdout"]))

        bad_flag_sets = [
            ["plan-budget", "--guest-run-budget-s", "True"],
            ["plan-budget", "--guest-run-budget-s", "False"],
            ["plan-budget", "--guest-run-budget-s", "nan"],
            ["plan-budget", "--guest-run-budget-s", "inf"],
            ["plan-budget", "--guest-run-budget-s", "-inf"],
            ["plan-budget", "--guest-run-budget-s", "0"],
            ["plan-budget", "--guest-run-budget-s", "-3"],
            ["plan-budget", "--guest-run-budget-s", "604801"],
            ["plan-budget", "--guest-run-budget-s", "120", "--guest-stop-grace-s", "0"],
            ["plan-budget", "--guest-run-budget-s", "120", "--guest-stop-grace-s", "8"],
            ["plan-budget", "--guest-run-budget-s", "120", "--outer-safety-factor", "0.8"],
            ["plan-budget", "--guest-run-budget-s", "120", "--outer-margin-min-s", "10"],
            ["plan-budget", "--guest-run-budget-s", "abc"],
        ]
        for argv_case in bad_flag_sets:
            comp = run_cli(argv_case)
            err_obj = assert_cli_error_json(self, comp)
            self.assertEqual(err_obj["status"], "error")

    def test_25_cli_wrap_bash_schema_and_injection_refusals(self) -> None:
        good = run_cli(
            [
                "wrap-bash",
                "--script-path",
                "F:/tools/run_controller.py",
                "--guest-run-budget-s",
                "60",
                "--inner-arg",
                "--mode=run",
            ]
        )
        self.assertEqual(good["returncode"], 0)
        self.assertEqual(good["stderr"], "")
        j = json.loads(str(good["stdout"]).strip())
        self.assertEqual(j["status"], "pass")
        self.assertIs(type(j["outer_hard_deadline_s"]), int)
        self.assertRegex(j["bash_command_text"], r"^timeout --signal=TERM --kill-after=\d+ \d+s python -B F:/tools/run_controller\.py --mode=run$")
        self.assertIsInstance(j["warnings"], list)
        self.assertIsInstance(j["warning"], str)
        self.assertTrue(good["cwd_unchanged"])

        for bad_sp in ("x; rm -rf /", "$(id)", "x`id`", "a\nb.py", "q\".py", "with space.py"):
            comp = run_cli(["wrap-bash", "--script-path", bad_sp, "--guest-run-budget-s", "60"])
            assert_cli_error_json(self, comp)

    def test_26_cli_render_guest_scripts_atomic_writes_hashes_and_out_guards(self) -> None:
        with _make_test_tmp_dir() as td:
            root_dir = Path(td)
            out_sub = root_dir / "rendered_scripts"
            comp = run_cli(
                [
                    "render-guest-scripts",
                    "--guest-work-dir",
                    "C:\\lab\\cli_latest",
                    "--done-token",
                    "RUN99",
                    "--program-name",
                    "sample.exe",
                    "--guest-script-arg",
                    "--mode=fast",
                    "--target-pid",
                    "2501",
                    "--out",
                    str(out_sub),
                ]
            )
            self.assertEqual(comp["returncode"], 0, comp["stdout"] + comp["stderr"])
            self.assertEqual(comp["stderr"], "")
            self.assertTrue(comp["cwd_unchanged"])
            j = json.loads(str(comp["stdout"]).strip())
            self.assertEqual(j["status"], "pass")
            self.assertIs(j["written_to_disk"], True)
            self.assertEqual(sorted(os.listdir(str(out_sub))), ["guard_emergency_stop.ps1", "guard_orchestrator.ps1"])
            ps_files = [out_sub / "guard_orchestrator.ps1", out_sub / "guard_emergency_stop.ps1"]
            for fp in ps_files:
                raw = fp.read_bytes()
                sz = len(raw)
                h_sh = _sha256_bytes(raw)
                if fp.name == "guard_orchestrator.ps1":
                    self.assertEqual(sz, j["runner_size_bytes"])
                    self.assertEqual(h_sh, j["runner_sha256"])
                    self.assertEqual(h_sh, j["sha256_of_scripts"]["guard_orchestrator.ps1"])
                else:
                    self.assertEqual(sz, j["emergency_size_bytes"])
                    self.assertEqual(h_sh, j["emergency_sha256"])
                    self.assertEqual(h_sh, j["sha256_of_scripts"]["guard_emergency_stop.ps1"])
            p_res = run_ps_static_parser(ps_files)
            self.assertEqual(p_res["parse_error_count"], 0)
            self.assertFalse(p_res["skipped"])

            drive_root = Path(root_dir.anchor)
            for bad_out in ("", str(drive_root)):
                bad_c = run_cli(["render-guest-scripts", "--out", bad_out])
                assert_cli_error_json(self, bad_c)
            plain_file_out = root_dir / "not_a_dir.txt"
            plain_file_out.write_bytes(b"do not overwrite")
            before_b = plain_file_out.read_bytes()
            bad_file_c = run_cli(["render-guest-scripts", "--out", str(plain_file_out)])
            assert_cli_error_json(self, bad_file_c)
            self.assertEqual(plain_file_out.read_bytes(), before_b)

    def test_27_non_package_cwd_creates_no_files_and_no_new_pycache(self) -> None:
        for sub_cli in (
            ["plan-budget", "--guest-run-budget-s", "75"],
            ["wrap-bash", "--script-path", "a/b.py", "--guest-run-budget-s", "75"],
            ["render-guest-scripts"],
            ["--self-test"],
        ):
            with _make_test_tmp_dir() as cwd_tmp:
                listing_before = os.listdir(cwd_tmp)
                c_res = run_cli(sub_cli, cwd_dir=cwd_tmp)
                listing_after = os.listdir(cwd_tmp)
            self.assertEqual(listing_before, [], f"cwd not empty before: {listing_before}")
            self.assertEqual(listing_after, [], f"non-out CLI wrote files into cwd: {c_res}")
            self.assertEqual(c_res["returncode"], 0, c_res["stdout"])

        self.assertEqual(set(os.listdir(str(TOOLS_DIR))), TOOLS_FILES_BEFORE)
        self.assertEqual(set(TOOLS_DIR.rglob("*.pyc")), TOOLS_PYC_BEFORE, "unexpected .pyc appeared in tools dir")
        caches_now = {p for p in TOOLS_DIR.rglob("*") if p.is_dir() and p.name == "__pycache__"}
        self.assertEqual(caches_now, TOOLS_CACHE_DIRS_BEFORE, "__pycache__ dir added in tools dir")

    def test_28_ast_purity_no_bare_pass_and_private_token_hygiene(self) -> None:
        self.assertTrue(TOOL_PATH.is_file())
        assert_tool_hygiene_for_python_source(self, TOOL_PATH.resolve(), forbid_exec_import=True)
        assert_tool_hygiene_for_python_source(self, Path(__file__).resolve(), forbid_exec_import=False)
        for_gen = G.build_guest_watchdog_scripts(guest_work_dir="C:\\lab\\privcheck", done_token="T0KEN")
        for script_text in (for_gen["runner_script_text"], for_gen["emergency_stop_script_text"]):
            script_low = script_text.lower()
            for frag in _private_forbidden_fragments():
                self.assertNotIn(frag.lower(), script_low)


def _private_forbidden_fragments() -> list[str]:
    return [
        "F:/" + "Projects",
        "C:/Users/" + "User",
        "C:\\Users\\" + "User",
        "workflow-fork" + "-scratch",
        "subagents_" + "outer_run_guard",
        "rob" + "lo" + "x",
        "rbx" + "infra",
        "hyper" + "ion",
    ]


def assert_tool_hygiene_for_python_source(tc: unittest.TestCase, py_path: Path, forbid_exec_import: bool) -> None:
    src_text = py_path.read_text(encoding="utf-8")
    tree = ast.parse(src_text, filename=str(py_path))
    compile(src_text, str(py_path), "exec")

    mod_funcs = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
    tc.assertEqual(len(mod_funcs), len(set(mod_funcs)), f"duplicate module functions in {py_path.name}: {mod_funcs}")
    mod_classes = [n.name for n in tree.body if isinstance(n, ast.ClassDef)]
    tc.assertEqual(len(mod_classes), len(set(mod_classes)), f"duplicate module classes in {py_path.name}: {mod_classes}")

    banned_str_pieces = ["place" + "holder", "du" + "mmy", "FIX" + "ME", "if " + "False"]
    import_names: list[str] = []
    pass_count = 0
    const_if_count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Pass):
            pass_count += 1
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and node.test.value in (True, False):
            const_if_count += 1
        if isinstance(node, ast.Import):
            import_names.extend(a.name for a in node.names)
        if isinstance(node, ast.ImportFrom) and node.module:
            import_names.append(node.module)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for bad_sub in banned_str_pieces:
                if bad_sub in node.value:
                    tc.fail(f"forbidden draft token {bad_sub!r} inside string constant in {py_path.name}")
        if forbid_exec_import and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            self_attr = node.func.attr
            if self_attr in ("system", "popen") and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                tc.fail(f"forbidden exec API os.{self_attr} in planner")
    tc.assertEqual(pass_count, 0, f"{py_path.name} contains bare pass statements (count={pass_count})")
    tc.assertEqual(const_if_count, 0, f"{py_path.name} contains constant-boolean if statements (count={const_if_count})")
    if forbid_exec_import:
        for imp_name in import_names:
            tc.assertNotIn("subprocess", imp_name.lower())
            tc.assertNotIn("multiprocessing", imp_name.lower())
        tc.assertNotIn("sub" + "process", src_text)
    src_lower = src_text.lower()
    for frag in _private_forbidden_fragments():
        tc.assertNotIn(frag.lower(), src_lower, f"{py_path.name} leaks private fragment {frag!r}")


class _CountingResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.test_names: list[str] = []
        self.success_count = 0

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self.test_names.append(test.id())

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.success_count += 1


def run_full_suite() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = _CountingResult()
    result.buffer = True
    suite.run(result)

    failures_out: list[dict[str, str]] = []
    for failed_test, tb_text in list(result.failures) + list(result.errors):
        primary_lines = [
            ln.strip()
            for ln in tb_text.splitlines()
            if re.match(r"^([A-Za-z_][A-Za-z0-9_.]*Error|AssertionError)\b", ln.strip())
        ]
        if primary_lines:
            summary_err = primary_lines[0][:900]
        else:
            non_empty_all = [ln.strip() for ln in tb_text.splitlines() if ln.strip()]
            tail_join = " | ".join(non_empty_all[-3:]) if non_empty_all else "unknown"
            summary_err = tail_join[:900]
        failures_out.append({"name": failed_test.id(), "error": summary_err})

    total_n = len(result.test_names)
    passed_n = result.success_count
    failed_n = len(failures_out)
    skipped_n = len(result.skipped)

    shutil.rmtree(_LOCAL_SCRATCH_TMP, ignore_errors=True)
    scratch_cleaned = not os.path.isdir(_LOCAL_SCRATCH_TMP)
    if not scratch_cleaned:
        failures_out.append({"name": "cleanup_scratch_dir", "error": f"temporary test directory still present: {_LOCAL_SCRATCH_TMP}"})

    rss_mb = _peak_working_set_mb()
    status_word = "pass" if (not failures_out and failed_n == 0 and passed_n == total_n and total_n >= 20) else "fail"
    ps_summary = dict(PS_METRICS)
    final_doc = {
        "status": status_word,
        "count": total_n,
        "passed": passed_n,
        "failed": failed_n,
        "skipped": skipped_n,
        "failures": failures_out,
        "tests": list(result.test_names),
        "json_dump_exact_single_line": True,
        "metrics": {
            **ps_summary,
            "module_under_test_path": str(TOOL_PATH),
            "module_sha256": _sha256_bytes(TOOL_PATH.read_bytes()) if TOOL_PATH.is_file() else None,
            "process_peak_rss_mb": rss_mb,
            "scratch_temp_cleaned": scratch_cleaned,
            "ps_parse_details_min_tokens": ps_summary.get("ps_min_token_count"),
        },
        "ps_files_parsed": ps_summary["ps_files_parsed"],
        "ps_parse_errors": ps_summary["ps_parse_errors"],
        "skip_ps_static_parser": ps_summary["skip_ps_static_parser"],
        "process_peak_rss_mb": rss_mb,
    }
    flags_ok = (os.name != "nt" or ps_summary["ps_parser_available"] is True) and (int(ps_summary["ps_parse_errors"]) == 0 or bool(ps_summary["skip_ps_static_parser"]))
    if not flags_ok:
        final_doc["status"] = "fail"
    out_bytes = (json.dumps(final_doc, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
    bin_out = getattr(sys.stdout, "buffer", None)
    if bin_out is not None:
        bin_out.write(out_bytes)
        bin_out.flush()
    else:
        sys.stdout.write(out_bytes.decode("utf-8"))
    return 0 if final_doc["status"] == "pass" else 1


def main_test_entry(argv: list[str]) -> int:
    global TOOL_PATH, G

    args_list = list(argv)
    if args_list in (["--help"], ["-h"]) and "--tool" not in argv:
        help_text = __doc__ + "\nUsage: python -B Test-ReOuterRunGuard.py [--tool <ReOuterRunGuard.py path>]\n"
        out_raw = (json.dumps({"status": "ok", "ok": True, "help": help_text, "flags": ["--tool <path>", "--self-test"]}, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        stream_b = getattr(sys.stdout, "buffer", None)
        if stream_b is not None:
            stream_b.write(out_raw)
            stream_b.flush()
        else:
            sys.stdout.write(out_raw.decode("utf-8"))
        return 0

    uri_tool: str | None = None
    if "--tool" in args_list:
        idx = args_list.index("--tool")
        if idx + 1 >= len(args_list):
            sys.stdout.write(json.dumps({"status": "error", "error_code": "argparse", "message": "--tool requires a path value"}, separators=(",", ":")) + "\n")
            return 2
        uri_tool = args_list[idx + 1]
        del args_list[idx : idx + 2]

    allowed_modes = ([], ["--self-test"])
    if args_list not in allowed_modes:
        sys.stdout.write(json.dumps({"status": "error", "error_code": "unknown_flags", "message": f"unexpected runner args: {args_list}"}, separators=(",", ":")) + "\n")
        return 2

    if uri_tool is not None:
        cand = Path(uri_tool).resolve()
        if not cand.is_file():
            sys.stdout.write(json.dumps({"status": "error", "error_code": "missing_tool", "message": str(cand)}, separators=(",", ":")) + "\n")
            return 2
        TOOL_PATH = cand
        G = load_guard_module()
    return run_full_suite()


if __name__ == "__main__":
    raise SystemExit(main_test_entry(sys.argv[1:]))
