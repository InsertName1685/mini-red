#!/usr/bin/env python3
"""Offline deterministic verification suite for extended ReSyscallTrace modes.

Modes tested: procmon, ttd, hyperdbg-syscall (plus legacy mode parity and unchanged Test-ReVmCapabilities.py).
NEVER touches Hyper-V VMs, live guests, leases, Invoke-ReGuest execution, or network endpoints.
`subprocess` used ONLY inside this test runner for (a) invoking the pure planner/verifier CLI modules on
synthetic temp-file fixtures and (b) STATIC PowerShell .NET Parser.ParseFile syntax check via -EncodedCommand
(never invokes `powershell -File` and never executes any guest script content).

How module-under-test is chosen:
1. Env `MRED_TEST_SYSCALL_MODULE` (absolute path) when explicitly provided.
2. Sibling `ReSyscallTrace_ext.py` next to this file (rehearsal output in scratch delegate folder).
3. Sibling `ReSyscallTrace.py` (post-handoff placement directly inside workbench `tools/`).

Runs and prints ONE final line of pure JSON:
{"status":"pass"|"fail","count":int,"passed":int,"tests":[names...],"failures":[{"name":...,"error":...}]}
Exit code 0 iff status == 'pass' (and count >= 32), else exit code 1.
"""
from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from typing import Any, Iterator

sys.dont_write_bytecode = True

import ast
import inspect
import shutil

HERE_DIR = Path(__file__).resolve().parent


def choose_module_under_test_path(base_dir: Path, env_override_value: str | None) -> Path:
    """Pure priority resolution: explicit env override -> sibling ReSyscallTrace.py -> sibling ReSyscallTrace_ext.py."""
    base_abs = Path(base_dir).resolve()
    if env_override_value is not None and str(env_override_value).strip() != "":
        env_module_path = Path(str(env_override_value)).resolve()
        if not env_module_path.is_file():
            raise RuntimeError(f"Explicit MRED_TEST_SYSCALL_MODULE does not point to a file: {env_module_path}")
        return env_module_path
    sibling_named = base_abs / "ReSyscallTrace.py"
    sibling_ext_alt = base_abs / "ReSyscallTrace_ext.py"
    if sibling_named.is_file():
        return sibling_named.resolve()
    if sibling_ext_alt.is_file():
        return sibling_ext_alt.resolve()
    raise RuntimeError(f"Module-under-test not found beside test script in {base_abs} (expected ReSyscallTrace.py or ReSyscallTrace_ext.py)")


_env_module_arg = os.environ.get("MRED_TEST_SYSCALL_MODULE")
module_under_test = choose_module_under_test_path(HERE_DIR, _env_module_arg)
SRT_PATH = module_under_test.resolve()
TOOLS_WORKBENCH_ROOT = Path(SRT_PATH).resolve().parent
WORKBENCH_ROOT = Path(os.environ.get("MRED_WORKBENCH_ROOT") or str(TOOLS_WORKBENCH_ROOT.parent)).resolve()

if (_env_module_arg or "").strip():
    MODULE_SELECTION_MODE_REASON = "explicit_env_MRED_TEST_SYSCALL_MODULE"
elif SRT_PATH == (HERE_DIR / "ReSyscallTrace.py").resolve():
    MODULE_SELECTION_MODE_REASON = "sibling_priority_ReSyscallTrace.py"
else:
    MODULE_SELECTION_MODE_REASON = "sibling_fallback_ReSyscallTrace_ext.py"

EXPECTED_LEGACY_MODE_ALIASES = {
    "etw-wpr": "etw-wpr",
    "wpr": "etw-wpr",
    "etw-logman": "etw-logman",
    "logman": "etw-logman",
    "kd-breakpoints": "kd-breakpoints",
    "kd": "kd-breakpoints",
}
REHEARSAL_FACTS: dict[str, Any] = {}
USED_TEMP_DIRECTORIES: list[str] = []


def _sha256_of_bytes_file(fp_in: Path) -> str:
    return hashlib.sha256(fp_in.read_bytes()).hexdigest()


def _files_inventory_in_folder(folder_p: Path) -> dict[str, str]:
    if not folder_p.is_dir():
        return {}
    return {
        child_f.name: _sha256_of_bytes_file(child_f)
        for child_f in sorted(folder_p.iterdir(), key=lambda it_s: it_s.name.lower())
        if child_f.is_file()
    }


TOOLS_FILE_INVENTORY_AT_IMPORT = _files_inventory_in_folder(TOOLS_WORKBENCH_ROOT)
TOOLS_SUBDIRS_AT_IMPORT = sorted(child_d.name for child_d in TOOLS_WORKBENCH_ROOT.iterdir() if child_d.is_dir()) if TOOLS_WORKBENCH_ROOT.is_dir() else []
INITIAL_PROCESS_TEMP_ENV = os.environ.get("TEMP")
INITIAL_PROCESS_TMP_ENV = os.environ.get("TMP")


def load_module_by_path(mod_name: str, path_obj: Path) -> Any:
    prev_dw = bool(sys.dont_write_bytecode)
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(mod_name, str(path_obj))
        assert spec is not None and spec.loader is not None, f"Module spec failed for {path_obj}"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_dw


SRT = load_module_by_path("ReSyscallTrace_target_under_test", SRT_PATH)


@contextlib.contextmanager
def scratch_temp_dir(prefix: str) -> Iterator[Path]:
    clean_pfx_in = "".join(ch_c if (ch_c.isalnum() or ch_c in "_.-") else "_" for ch_c in str(prefix))[:28]
    full_prefix = "mred_srt_pkg_" + clean_pfx_in
    temp_root_override = os.environ.get("MRED_SYSCALL_TEST_TMP_ROOT")
    dir_parent_arg: str | None = str(temp_root_override) if temp_root_override else None
    if dir_parent_arg:
        Path(dir_parent_arg).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=full_prefix, dir=dir_parent_arg) as td_ctx:
        resolved_tmp_p = Path(td_ctx).resolve()
        USED_TEMP_DIRECTORIES.append(str(resolved_tmp_p))
        yield Path(td_ctx)


def clean_cli_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_python_script(script_path: Path, args: list[str], cwd_dir: Path | None = None, timeout_s: int = 120) -> subprocess.CompletedProcess[str]:
    cmdline = [sys.executable, "-B", str(script_path)] + [str(a) for a in args]
    return subprocess.run(
        cmdline,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        env=clean_cli_env(),
        cwd=str(cwd_dir) if cwd_dir else None,
    )


def run_srt_cli(args: list[str], timeout_s: int = 90) -> tuple[int, dict[str, Any], str]:
    with scratch_temp_dir("cli_cwd_") as cwd_tmp:
        cp = run_python_script(SRT_PATH, args, cwd_dir=cwd_tmp, timeout_s=timeout_s)
    parsed_payload: dict[str, Any] = {}
    try:
        parsed_val = json.loads(cp.stdout)
        if isinstance(parsed_val, dict):
            parsed_payload = parsed_val
    except Exception as parse_fail_e:
        raise AssertionError(f"CLI stdout was not valid JSON for args {args}: exit={cp.returncode} stdout={cp.stdout[:800]!r} stderr={cp.stderr[:400]!r}") from parse_fail_e
    return cp.returncode, parsed_payload, cp.stderr


def sha256_hex_of_file(path_obj: Path) -> str:
    return SRT.sha256_file_stream(path_obj)[0]


def file_manifest(paths_list: list[Path], optional_names: set[str] | None = None, extra_top: dict[str, Any] | None = None) -> dict[str, Any]:
    opt_set = optional_names or set()
    rows = []
    for p_single in paths_list:
        rows.append({
            "path": p_single.name,
            "sha256": sha256_hex_of_file(p_single),
            "size_bytes": int(p_single.stat().st_size),
            "required": (p_single.name not in opt_set),
        })
    obj: dict[str, Any] = {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "experiment_id": "offline-fixture",
        "files": rows,
        "missing_required_files": [],
    }
    if extra_top:
        obj.update(extra_top)
    return obj


# REHEARSAL_FACTS and EXPECTED_LEGACY_MODE_ALIASES are defined once at module top.


def guest_ps_static_parse_check(named_scripts: list[tuple[str, str]]) -> dict[str, Any]:
    """Static only PowerShell parse: .NET Parser.ParseFile over file paths in MRED_PS_PARSE_JSON."""
    ps_source = (
        "$ProgressPreference = 'SilentlyContinue'\n"
        "$jraw = $env:MRED_PS_PARSE_JSON\n"
        "$arr = ConvertFrom-Json $jraw\n"
        "if ($null -eq $arr) { $arr = @() } elseif ($arr -isnot [array]) { $arr = @($arr) }\n"
        "$bad = 0\n$errcnt = 0\n$okchecked = 0\n"
        "$reports = @()\n"
        "foreach ($fileP in $arr) {\n"
        "    $errs = $null\n$toks = $null\n"
        "    [void][System.Management.Automation.Language.Parser]::ParseFile([string]$fileP, [ref]$toks, [ref]$errs)\n"
        "    $cnt = 0\nif ($null -ne $errs) { $cnt = [int]$errs.Count }\n"
        "    $okchecked = $okchecked + 1\n"
        "    $errcnt = $errcnt + $cnt\n"
        "    if ($cnt -gt 0) {\n"
        "        $bad = $bad + 1\n"
        "        foreach ($er in $errs) { $reports += ([string]$fileP + ' :: line ' + [string]$er.Extent.StartLineNumber + ' :: ' + $er.Message) }\n"
        "    }\n"
        "}\n"
        "Write-Output ('PS_PARSE_COUNTS checked=' + $okchecked.ToString() + ' badfiles=' + $bad.ToString() + ' errtotal=' + $errcnt.ToString())\n"
        "foreach ($rep in $reports) { Write-Output $rep }\n"
        "exit $bad\n"
    )
    with scratch_temp_dir("ps_static_files_") as pd:
        p_files: list[Path] = []
        label_lookup: dict[str, str] = {}
        for idx_n, (lbl_n, body_txt) in enumerate(named_scripts):
            safe_lbl = "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in lbl_n)[:60]
            dest_f = pd / f"{idx_n:04d}_{safe_lbl}.ps1"
            dest_f.write_text(body_txt, encoding="utf-8")
            p_files.append(dest_f)
            label_lookup[str(dest_f.resolve())] = lbl_n

        enc_b64 = base64.b64encode(ps_source.encode("utf-16le")).decode("ascii")
        env_ps = clean_cli_env()
        env_ps["MRED_PS_PARSE_JSON"] = json.dumps([str(fp.resolve()) for fp in p_files], ensure_ascii=False)
        cp = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-EncodedCommand", enc_b64],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            cwd=str(pd),
            env=env_ps,
        )
    out_lines = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
    summary_lines = [ln for ln in out_lines if ln.startswith("PS_PARSE_COUNTS ")]
    summary_s = summary_lines[0] if summary_lines else ""
    counts_nums = {}
    for piece in summary_s.split():
        if "=" in piece:
            k0, v0 = piece.split("=", 1)
            if v0.isdecimal():
                counts_nums[k0] = int(v0, 10)
    detail_err_lines = [ln for ln in out_lines if not ln.startswith("PS_PARSE_COUNTS ")]
    for l_idx, err_line_txt in enumerate(list(detail_err_lines)):
        fix_line = err_line_txt
        for abs_p_s, lbl_s_orig in label_lookup.items():
            if abs_p_s in err_line_txt:
                fix_line = err_line_txt.replace(abs_p_s, f"<script:{lbl_s_orig}>")
                break
        detail_err_lines[l_idx] = fix_line
    return {
        "ok": (cp.returncode == 0 and counts_nums.get("checked") == len(p_files) and counts_nums.get("badfiles") == 0 and counts_nums.get("errtotal") == 0),
        "returncode": cp.returncode,
        "checked": counts_nums.get("checked", -1),
        "expected_checked": len(p_files),
        "error_details": detail_err_lines,
        "stderr_tail": cp.stderr[-500:],
    }


def make_good_procmon_csv(dir_obj: Path, row_count: int = 6, filename: str = "trace_export_demo.csv") -> Path:
    p_out = dir_obj / filename
    rows_ls = [
        ["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"],
        ["10:01:00.0001", "BraveBrowser.exe", "101", "CreateFile", r"C:\temp\config.json", "SUCCESS", "Desired Access: Generic Read, OpenResult: Opened"],
        ["10:01:00.0003", "BraveBrowser.exe", "101", "ReadFile", r"C:\Windows\System32\ntdll.dll", "SUCCESS", "Length: 128 bytes, Offset: 0"],
        ["10:01:00.0007", "svchost.exe", "202", "QueryValueKey", r"HKLM\SOFTWARE\Microsoft\Policies", "NAME NOT FOUND", 'Text with "quoted quotes" and, comma'],
        ["10:01:00.0011", "notepad.exe", "303", "WriteFile", r"C:\Temp\draft.txt", "ACCESS DENIED", "Write denied, buffer size 4096"],
            ["10:01:00.0019", "svchost.exe", "202", "CreateFile", r"C:\Temp\svc.dat", "SUCCESS", "Create disposition OPEN_EXISTING, Options 0"],
        ["10:01:00.0025", "PowerShell.exe", "404", "Process Create", r"cmd.exe", "SUCCESS", "Command line: cmd.exe /c ver"],
    ]
    chosen_rows = [rows_ls[0]] + [rows_ls[1 + (i % (len(rows_ls) - 1))] for i in range(row_count)]
    with open(p_out, "w", encoding="utf-8", newline="") as f_out_stream:
        w_comma = csv.writer(f_out_stream, lineterminator="\r\n")
        for r_row in chosen_rows:
            w_comma.writerow(r_row)
    return p_out


class BackwardCompatibilityTests(unittest.TestCase):
    def test_BC01_mode_aliases_and_constants_preserved(self) -> None:
        self.assertEqual(SRT.SCHEMA_VERSION, 1)
        self.assertTrue(issubclass(SRT.SafetyGateError, ValueError))
        for k_n, v_n in (("procmon", "procmon"), ("ttd", "ttd"), ("hyperdbg-syscall", "hyperdbg-syscall"), ("hyperdbg", "hyperdbg-syscall")):
            self.assertEqual(SRT.MODE_ALIASES[k_n], v_n)
        for orig_k in ("etw-wpr", "wpr", "etw-logman", "logman", "kd-breakpoints", "kd"):
            self.assertEqual(SRT.MODE_ALIASES[orig_k], EXPECTED_LEGACY_MODE_ALIASES[orig_k])

    def test_BC02_old_plans_exact_dict_equality_when_base_still_original(self) -> None:
        cases_old = [
            ({"mode": "etw-wpr", "experiment_id": "par-w1", "target_description": "baseline wpr"}, "etw-wpr", r"C:\lab\traces\par-w1", "vm:RE-Win11-Lab"),
            ({"mode": "etw-wpr", "experiment_id": "par-w2", "target_description": "baseline w2", "wpr_profiles": ["CPU", "FileIO"], "duration_s": 45, "export_format": "xml"}, "etw-wpr", r"C:\lab\traces\par-w2", "vm:RE-Win11-Lab"),
            ({"mode": "etw-logman", "experiment_id": "par-l1", "target_description": "lm", "providers": ["Microsoft-Windows-Kernel-Process"], "etw_groups": ["file"]}, "etw-logman", r"C:\lab\traces\par-l1", "vm:RE-Win11-Lab"),
            ({"mode": "kd-breakpoints", "experiment_id": "par-k1", "target_description": "kd b", "symbols": ["nt!NtCreateFile", "nt!NtOpenProcess"], "process_name": "Target.exe"}, "kd-breakpoints", r"C:\lab\traces\par-k1", "vm:RE-Win11-Lab"),
            ({"mode": "kd-breakpoints", "experiment_id": "par-k2", "target_description": "kd sym", "symbols": "nt!ZwQueryValueKey", "duration_s": 20, "vm_name": "LabVM-X", "lease_owner": "owner-x", "case_name": "case-x"}, "kd-breakpoints", r"C:\lab\traces\par-k2", "vm:LabVM-X"),
        ]
        for kw_d, want_mode, want_gdir, want_lease in cases_old:
            p_first = SRT.build_syscall_trace_plan(**kw_d)
            p_repeat = SRT.build_syscall_trace_plan(**kw_d)
            p_empty_opt = SRT.build_syscall_trace_plan(extra_options={}, **kw_d)
            self.assertEqual(json.dumps(p_first, sort_keys=True), json.dumps(p_repeat, sort_keys=True), f"Non-deterministic legacy plan {kw_d['mode']}")
            self.assertEqual(p_first, p_empty_opt)
            self.assertEqual(p_first["mode"], want_mode)
            self.assertEqual(p_first["guest_output_dir"], want_gdir)
            self.assertEqual(p_first["lease_resource"], want_lease)
            self.assertEqual(p_first["lease"]["ttl_s"], max(900, p_first["duration_s"] + 1800))
            self.assertEqual(p_first["lease_resource"], p_first["single_operator_lease_resource"])
            self.assertTrue(p_first["artifact_sha256_manifest_template"]["files"])
            self.assertIn("rdtsc", " ".join(p_first["warnings"]).lower())

    def test_BC03_old_extra_options_empty_dict_keeps_old_plan_identical_and_list_rejected_exit_2(self) -> None:
        args_dict = {"mode": "etw-wpr", "experiment_id": "eod1", "target_description": "extra_empty"}
        p_none = SRT.build_syscall_trace_plan(**args_dict)
        p_empty_d = SRT.build_syscall_trace_plan(extra_options={}, **args_dict)
        self.assertEqual(p_none, p_empty_d)
        rc, j_body, stderr_bad = run_srt_args_mock_list_extra_mode(mode="procmon")
        self.assertEqual(rc, 2)
        self.assertEqual(j_body["status"], "error")
        self.assertNotIn("Traceback", stderr_bad)

    def test_BC04_verify_trace_artifacts_purity_and_extended_wrapper_identity_default(self) -> None:
        with scratch_temp_dir("bc_ver_") as td:
            kp = td / "kd_clean_session.log"
            kp.write_text(
                "MRED_KD_BEGIN_SESSION\nMRED_HIT symbol=nt!NtCreateFile tid=0x4 pid=0x8 rip=0x77 time=100\n"
                "MRED_KD_BREAKPOINTS_CLEARED\nMRED_KD_TRACE_COMPLETE\n",
                encoding="utf-8",
            )
            mf_dir_clean = file_manifest([kp])
            mfile = td / "manifest_ref.json"
            mfile.write_text(json.dumps(mf_dir_clean), encoding="utf-8")
            ref_dir_1 = SRT.verify_trace_artifacts(td, manifest=mfile, expected_symbols=["nt!NtCreateFile"])
            ref_dir_2 = SRT.verify_trace_artifacts(td, manifest=mfile, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(ref_dir_1, ref_dir_2)
            self.assertEqual(ref_dir_2["status"], "verified_complete_manifest")
            self.assertEqual(ref_dir_2["matched_symbols"]["nt!NtCreateFile"], 1)
            sig_inner = list(inspect.signature(SRT.verify_trace_artifacts).parameters.keys())
            self.assertEqual(sig_inner, ["artifact_dir", "manifest", "expected_symbols", "expected_providers", "strict_non_monotonic"])
            inner_src_txt = inspect.getsource(SRT.verify_trace_artifacts)
            self.assertNotIn("EXTENDED_TRACE_MODES", inner_src_txt)
            self.assertNotIn("verify_extended_trace_artifacts", inner_src_txt)
            for wrap_mode in ("auto", "etw-wpr", "etw-logman", "kd-breakpoints"):
                wrapped = SRT.verify_extended_trace_artifacts(td, manifest=mfile, expected_symbols=["nt!NtCreateFile"], mode=wrap_mode)
                self.assertEqual(wrapped, ref_dir_2, f"mode={wrap_mode} not identical to inner")

    def test_BC05_write_text_scripts_legacy_modes_byte_identical_and_extra_skips_misleading_kd(self) -> None:
        old_plan = SRT.build_syscall_trace_plan(mode="kd-breakpoints", experiment_id="wtst1", target_description="kd", symbols=["nt!NtCreateFile"])
        with scratch_temp_dir("wtst_old_a_") as a_dir:
            written_paths_a = SRT._write_text_scripts(str(a_dir), old_plan)
            expected_legacy_names = {
                "guest_start.ps1", "guest_verify.ps1", "guest_stop_and_collect.ps1",
                "artifact_sha256_manifest_template.json",
                "kd_start_breakpoints.txt", "kd_stop_clear_and_detach.txt",
            }
            self.assertEqual(len(written_paths_a), len(expected_legacy_names))
            self.assertEqual({Path(p_p).name for p_p in written_paths_a}, expected_legacy_names)
            actual_written_disk_names = {p_obj.name for p_obj in a_dir.iterdir() if p_obj.is_file()}
            self.assertEqual(actual_written_disk_names, expected_legacy_names)
            tpl_disk = json.loads((a_dir / "artifact_sha256_manifest_template.json").read_text(encoding="utf-8"))
            self.assertEqual(tpl_disk, old_plan["artifact_sha256_manifest_template"])
            for expected_txt_file in ("kd_start_breakpoints.txt", "kd_stop_clear_and_detach.txt"):
                self.assertEqual((a_dir / expected_txt_file).read_text(encoding="utf-8"), old_plan["kd_breakpoint_script_text"] if "start" in expected_txt_file else old_plan["kd_stop_script_text"])
        for m_name, t_kid in (("procmon", "exp1"), ("ttd", "exp2"), ("hyperdbg-syscall", "exp3")):
            kw_ext = {"process_name": "app.exe"} if m_name == "ttd" else {}
            if m_name == "hyperdbg-syscall":
                kw_ext["extra_options"] = {"hyperdbg_syscall_number": "0x55"}
            ext_plan = SRT.build_syscall_trace_plan(mode=m_name, experiment_id=f"wt-{t_kid}", target_description="t", **kw_ext)
            with scratch_temp_dir("wtst_ext_dir_") as w_dir:
                written = SRT._write_text_scripts(str(w_dir), ext_plan)
                names_w = sorted(Path(path_n).name for path_n in written)
                self.assertNotIn("kd_start_breakpoints.txt", names_w)
                self.assertTrue(all((w_dir / nm_f).is_file() and (w_dir / nm_f).stat().st_size > 0 for nm_f in names_w))

    def test_BC06_self_test_cli_passes_all_and_gives_at_least_43_checks(self) -> None:
        with scratch_temp_dir("selftest_cwd_") as cwd_t:
            cp_self = run_python_script(SRT_PATH, ["--self-test"], cwd_dir=cwd_t)
        self.assertEqual(cp_self.returncode, 0, cp_self.stdout[:1200] + cp_self.stderr[:500])
        self.assertWithoutTraceback(cp_self.stderr)
        s_data = json.loads(cp_self.stdout)
        self.assertEqual(s_data["status"], "pass")
        self.assertEqual(s_data["failed"], 0)
        self.assertGreaterEqual(int(s_data["count"]), 43)
        REHEARSAL_FACTS["extended_self_test_count"] = int(s_data["count"])
        REHEARSAL_FACTS["extended_self_test_status"] = str(s_data["status"])
        self.assertGreaterEqual(int(s_data["count"]), 31 + 12)

    def test_BC07_unknown_and_injected_cli_args_exit_2_no_traceback(self) -> None:
        bad_cases = [
            ["plan", "--mode", "procmon", "--experiment-id", "bad id", "--target", "t"],
            ["plan", "--mode", "ttd", "--experiment-id", "e1", "--target", "t", "--process-name", "app.exe", "--nonexistent-flag-xyz", "yes"],
            ["plan", "--mode", "unknown_mode_xyz", "--experiment-id", "e1", "--target", "t"],
            ["verify", "--artifact-dir", "Z:\\nonexisting_dir_y", "--unknown-verify-flag", "1"],
            ["verify", "--artifact-dir", "Z:\\nonexisting_dir_y", "--max-buckets", "0"],
            ["verify", "--artifact-dir", "Z:\\nonexisting_dir_y", "--max-buckets", "9999"],
        ]
        for arg_vec in bad_cases:
            rc_b, jb_b, serr_b = run_srt_cli(arg_vec)
            self.assertEqual(rc_b, 2, f"args {arg_vec} gave {rc_b}: {jb_b}")
            self.assertEqual(jb_b.get("status"), "error")
            self.assertNotIn("Traceback", serr_b)

    def assertWithoutTraceback(self, stderr_txt: str) -> None:
        self.assertNotIn("Traceback (most recent call last)", stderr_txt)


def run_srt_args_mock_list_extra_mode(mode: str) -> tuple[int, dict[str, Any], str]:
    """Call builder directly with a non-dict extra_options list to verify SafetyGateError exit-style details."""
    try:
        SRT.build_syscall_trace_plan(mode=mode, experiment_id="elist1", target_description="t", extra_options=["not-a-dict"])
    except SRT.SafetyGateError as exc_l:
        j_d = exc_l.to_dict()
        return 2, j_d, ""
    return 0, {"ok": True, "status": "pass"}, ""


class ProcmonPlanTests(unittest.TestCase):
    def test_P01_default_plan_switch_whitelist_and_pull_consistency(self) -> None:
        p_def = SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmplan1", target_description="test procmon", duration_s=33)
        self.assertEqual(p_def["mode"], "procmon")
        self.assertEqual(p_def["lease_resource"], "vm:RE-Win11-Lab")
        self.assertIn(p_def["timing_perturbation_risk"], ("low", "medium", "high"))
        self.assertEqual(p_def["timing_perturbation_risk"], p_def["timing_perturbation_risk_classification"])
        self.assertIn('/AcceptEula', p_def["guest_start_script_text"])
        self.assertIn("'/BackingFile', $PmlPath", p_def["guest_start_script_text"])
        all_g_ps = p_def["guest_start_script_text"] + p_def["guest_verify_script_text"] + p_def["guest_stop_and_collect_script_text"] + p_def["guest_bounded_run_script_text"]
        self.assertNotIn("noconnect", all_g_ps.lower())
        self.assertNotIn("/runtime", all_g_ps.lower())
        self.assertIn("/OpenLog", p_def["guest_stop_and_collect_script_text"])
        self.assertIn("/Terminate", p_def["guest_stop_and_collect_script_text"])
        self.assertIn("'/SaveAs'", p_def["guest_stop_and_collect_script_text"])
        self.assertIn("'/SaveAs1'", p_def["guest_stop_and_collect_script_text"])
        pull_l = p_def["host_pull_artifact_list"]
        self.assertEqual(pull_l[-1]["local_name"], "manifest_sha256.json")
        req_map_p = {it["local_name"]: it["required"] for it in pull_l}
        pml_rows = [it for it in pull_l if it["local_name"].lower().endswith(".pml")]
        self.assertEqual(len(pml_rows), 1)
        self.assertFalse(pml_rows[0]["required"])
        csv_rows = [it for it in pull_l if it["local_name"].lower().endswith(".csv")]
        self.assertEqual(len(csv_rows), 1)
        self.assertTrue(csv_rows[0]["required"])
        stop_rc_rows = [it for it in pull_l if it["local_name"] == "procmon_stop_collect_receipt.json"]
        self.assertTrue(stop_rc_rows[0]["required"])
        stop_txt = p_def["guest_stop_and_collect_script_text"]
        self.assertIn("guest_pml_sha256", stop_txt)
        self.assertIn("missing_required_files", stop_txt)
        self.assertIn("leftover_procmon_process_count", stop_txt)
        tail_after_manifest_assign = stop_txt[stop_txt.index("$ManifestPath = "):]
        self.assertIn("Set-Content -LiteralPath $ManifestPath", tail_after_manifest_assign)
        self.assertEqual(tail_after_manifest_assign.count("Set-Content"), 1)
        self.assertFalse(req_map_p["procmon_verify_receipt.json"])
        self.assertIn("missing_required_files", stop_txt)
        template_files = p_def["artifact_sha256_manifest_template"]["files"]
        self.assertEqual({f_row["path"] for f_row in template_files}, {it["local_name"] for it in pull_l if it["local_name"] != "manifest_sha256.json"})

    def test_P02_stop_script_bounded_ordering_finally_manifest_last_clean_file_eis(self) -> None:
        p_c = SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmorder2", target_description="t", duration_s=5, extra_options={"procmon_terminate_poll_s": 5, "procmon_command_timeout_s": 60, "procmon_load_config": r"D:\lab\filters\work.pmc"})
        st_ps = p_c["guest_stop_and_collect_script_text"]
        self.assertIn("try {", st_ps)
        self.assertIn("} catch {", st_ps)
        self.assertIn("} finally {", st_ps)
        self.assertIn(".WaitForExit(", st_ps)
        self.assertNotIn("Wait-Process", st_ps)
        self.assertIn("'/LoadConfig'", p_c["guest_start_script_text"])
        self.assertIn("work.pmc", p_c["guest_start_script_text"])
        manifest_write_pos = st_ps.index("Set-Content -LiteralPath $ManifestPath")
        receipt_write_pos = st_ps.index("Set-Content -LiteralPath (Join-Path -Path $OutDir -ChildPath 'procmon_stop_collect_receipt.json')")
        self.assertGreater(manifest_write_pos, receipt_write_pos)
        self.assertGreater(manifest_write_pos, st_ps.index("'/SaveAs'"))
        self.assertEqual(st_ps[st_ps.index("$ManifestPath = "):].count("Set-Content"), 1)
        self.assertIn("verify", p_c["guest_verify_script_text"].lower())
        self.assertIn("Win32_SystemDriver", p_c["guest_verify_script_text"])
        self.assertIn("MRED_PROCMON_VERIFY", p_c["guest_verify_script_text"])
        self.assertLess(st_ps.rindex("/SaveAs"), manifest_write_pos)

    def test_P03_procmon_refusals_and_extra_timeouts_bounds(self) -> None:
        bad_exe_cases = [
            r"C:\lab\Procmon64.exe & calc", r"C:\Windows\Procmon64.exe", r"C:\lab\Procmon.exe",
            r"C:\lab\Procmon32.exe", r"C:\lab\t\OtherTool.exe", r"C:\lab\t\'x'.exe", "Procmon64.exe",
        ]
        for bad_p in bad_exe_cases:
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pme", target_description="t", extra_options={"procmon_exe": bad_p})
        p_alt_leaf = SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmalt", target_description="t", extra_options={"procmon_exe": r"D:\lab\bin\Procmon.exe"})
        self.assertEqual(p_alt_leaf["filter_parameters"]["procmon_exe"], r"D:\lab\bin\Procmon.exe")
        for bad_to in (-1, 0, 5, 10.5, True, "120"):
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmto", target_description="t", extra_options={"procmon_command_timeout_s": bad_to})
        p_hi = SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmto2", target_description="t", extra_options={"procmon_command_timeout_s": 900, "procmon_terminate_poll_s": 300})
        self.assertEqual(p_hi["filter_parameters"]["procmon_terminate_poll_s"], 300)
        with self.assertRaises(SRT.SafetyGateError):
            SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmpoll", target_description="t", extra_options={"procmon_terminate_poll_s": 4})
        clrc, jrc, serr_c = run_srt_cli(["plan", "--mode", "procmon", "--experiment-id", "cli_bad_pm", "--target", "t", "--procmon-exe", r"C:\lab\Procmon64.exe & calc"])
        self.assertEqual(clrc, 2)
        self.assertEqual(jrc.get("reason"), "unsafe_guest_executable_path")
        self.assertEqual(jrc.get("status"), "error")
        self.assertIn("rejected", jrc)
        self.assertTrue(jrc["rejected"])
        self.assertNotIn("Traceback", serr_c)

    def test_P04_procmon_cleanup_separate_destructive_and_cli_flags(self) -> None:
        p_with_x = SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pmc3", target_description="t")
        self.assertIn("Remove-Item", p_with_x["guest_cleanup_after_pull_script_text"])
        self.assertNotIn("Remove-Item", p_with_x["guest_stop_and_collect_script_text"])
        rc_x, jo_x, se_x = run_srt_cli(["plan", "--mode", "procmon", "--experiment-id", "cli_pm_no_xml", "--target", "xproc", "--procmon-no-xml-stacks", "--procmon-command-timeout-s", "45", "--procmon-terminate-poll-s", "8"])
        self.assertEqual(rc_x, 0, jdump_err(jo_x))
        self.assertNotIn("Traceback", se_x)
        self.assertIn("guest_bounded_run_script_text", jo_x)
        self.assertFalse(jo_x["filter_parameters"]["procmon_xml_stacks"])
        self.assertEqual(jo_x["filter_parameters"]["procmon_command_timeout_s"], 45)
        self.assertEqual(jo_x["filter_parameters"]["procmon_terminate_poll_s"], 8)
        self.assertNotIn("/SaveAs1", jo_x["guest_stop_and_collect_script_text"])


def jdump_err(obj_d: dict[str, Any]) -> str:
    return json.dumps(obj_d)[:1500]


class ProcmonVerifyTests(unittest.TestCase):
    def test_V01_real_csv_quoted_commas_auto_detect_and_exact_filters_and_counter_keys(self) -> None:
        with scratch_temp_dir("pm_v1_") as td:
            c_p = make_good_procmon_csv(td, row_count=6)
            m_obj = file_manifest([c_p])
            mf_path = td / "manifest_sha256.json"
            mf_path.write_text(json.dumps(m_obj), encoding="utf-8")
            r_auto = SRT.verify_extended_trace_artifacts(td)
            self.assertEqual(r_auto["trace_mode"], "procmon")
            self.assertEqual(r_auto["status"], "verified_complete_manifest", jdump_err(r_auto))
            self.assertTrue(r_auto["ok"])
            s_m = r_auto["mode_specific_summary"]
            self.assertEqual(s_m["csv_data_rows"], 6)
            self.assertEqual(s_m["csv_malformed_field_row_counts"], 0)
            self.assertEqual(sum(s_m["process_counts"].values()), 6)
            self.assertEqual(sum(s_m["operation_counts"].values()), 6)
            self.assertEqual(sum(s_m["result_counts"].values()), 6)
            self.assertEqual(s_m["process_counts"].get("BraveBrowser.exe"), 2)
            self.assertEqual(s_m["process_counts"].get("svchost.exe"), 2)
            self.assertEqual(s_m["non_success_result_rows"], 2)
            self.assertFalse(s_m["observed_zero_filtered_rows_negative_sample"])

            r_fil = SRT.verify_extended_trace_artifacts(td, process_filter="bravebrowser.exe", path_filter="system32")
            sf = r_fil["mode_specific_summary"]
            self.assertTrue(sf["filter_applied"]["filter_active"])
            self.assertEqual(sf["filtered_rows"], 1)
            self.assertEqual(sf["filtered_process_counts"], {"BraveBrowser.exe": 1})
            self.assertEqual(sf["all_capture"]["csv_data_rows"], 6)
            self.assertEqual(sum(sf["process_counts"].values()), 6)

            # Confirm raw Path strings not dumped in summary objects (privacy-hygiene note check):
            s_dump_str = json.dumps(s_m)
            self.assertNotIn("C:\\temp\\config.json", s_dump_str)

    def test_V02_cli_verify_auto_and_explicit_exit_codes_and_mismatch_corruption(self) -> None:
        with scratch_temp_dir("pm_v2_") as td:
            c_f = make_good_procmon_csv(td, row_count=4, filename="capture_good.csv")
            mf_p = td / "manifest_sha256.json"
            mf_p.write_text(json.dumps(file_manifest([c_f])), encoding="utf-8")
            rc_ok, jo_ok, se_ok = run_srt_cli(["verify", "--artifact-dir", str(td)])
            self.assertEqual(rc_ok, 0, jdump_err(jo_ok))
            self.assertEqual(jo_ok["status"], "verified_complete_manifest")
            self.assertEqual(jo_ok["mode_specific_summary"]["csv_data_rows"], 4)
            self.assertNotIn("Traceback", se_ok)

            # Corrupt on-disk CSV by appending a valid looking differing row after manifest written:
            c_f.write_text(c_f.read_text(encoding="utf-8") + "10:05,EvilProc.exe,9,WriteFile,C:\\evil,SUCCESS,\"tampered after manifest\"\r\n", encoding="utf-8")
            rc_bad, jo_bad, se_b = run_srt_cli(["verify", "--artifact-dir", str(td), "--mode", "procmon"])
            self.assertEqual(rc_bad, 1)
            self.assertEqual(jo_bad["status"], "verification_failed")
            self.assertFalse(jo_bad["ok"])
            self.assertTrue(any("mismatch" in h_msg.lower() for h_msg in jo_bad["hard_failures"]))
            self.assertTrue(jo_bad["mode_specific_summary"]["counts_derived_from_hash_failed_files_not_verified_content"])
            self.assertNotIn("Traceback", se_b)

    def test_V03_header_only_clean_complete_vs_missing_zero_byte_required_and_zero_filter_match(self) -> None:
        hdr_only_text = "Time of Day,Process Name,PID,Operation,Path,Result,Detail\r\n"
        with scratch_temp_dir("pm_v3a_") as tda:
            fp_a = tda / "hdr_only.csv"
            fp_a.write_text(hdr_only_text, encoding="utf-8", newline="")
            m_a = file_manifest([fp_a])
            r_a = SRT.verify_extended_trace_artifacts(tda, manifest=m_a)
            self.assertEqual(r_a["status"], "verified_complete_manifest")
            self.assertTrue(r_a["ok"])
            self.assertEqual(r_a["mode_specific_summary"]["csv_data_rows"], 0)
            self.assertTrue(r_a["mode_specific_summary"]["observed_zero_filtered_rows_negative_sample"])
            self.assertIn("NEVER prove", r_a["mode_specific_summary"]["negative_coverage_note"])
            rc_a, j_a, se_a = run_srt_cli(["verify", "--artifact-dir", str(tda), "--manifest", json.dumps(m_a), "--mode", "procmon"])
            self.assertEqual(rc_a, 0)

        # Active filter with zero matched rows on multi-row clean CSV leaves rows exact and negative boolean:
            c_m = make_good_procmon_csv(tda, row_count=4, filename="nonempty.csv")
            m_f0 = file_manifest([c_m])
            r_f0 = SRT.verify_extended_trace_artifacts(tda, manifest=m_f0, process_filter="NoSuchProcessFilterTokenXYZ")
            self.assertEqual(r_f0["mode_specific_summary"]["csv_data_rows"], 4)
            self.assertEqual(r_f0["mode_specific_summary"]["filtered_rows"], 0)
            self.assertTrue(r_f0["mode_specific_summary"]["observed_zero_filtered_rows_negative_sample"])

        with scratch_temp_dir("pm_v3b_") as tdb:
            zf = tdb / "zero.csv"
            zf.write_bytes(b"")
            m_z = file_manifest([zf])
            r_z = SRT.verify_extended_trace_artifacts(tdb, manifest=m_z, mode="procmon")
            self.assertEqual(r_z["status"], "verification_failed")
            self.assertFalse(r_z["mode_specific_summary"]["observed_zero_filtered_rows_negative_sample"])
            z_m_file = tdb / "zmanifest.json"
            z_m_file.write_text(json.dumps(m_z), encoding="utf-8")
            rc_z, j_z, se_z = run_srt_cli(["verify", "--artifact-dir", str(tdb), "--manifest", str(z_m_file), "--mode", "procmon"])
            self.assertEqual(rc_z, 1)
            self.assertEqual(j_z["status"], "verification_failed")
            self.assertNotIn("Traceback", se_z)

        with scratch_temp_dir("pm_v3c_") as tdc:
            mf_c = {"files": [{"path": "missing_req_metric.csv", "sha256": "1" * 64, "size_bytes": 120, "required": True}]}
            r_c = SRT.verify_extended_trace_artifacts(tdc, manifest=mf_c, mode="procmon")
            self.assertEqual(r_c["status"], "verification_failed")

    def test_V04_unpulled_optional_args_paired_with_negative_missing_required_files_cross_check(self) -> None:
        with scratch_temp_dir("pm_v4_") as td:
            c_f = make_good_procmon_csv(td, row_count=4, filename="trace_main.csv")
            absent_optional_xml = "optional_never_pulled_stacks.xml"
            rows_files = [
                {"path": c_f.name, "sha256": SRT.sha256_file_stream(c_f)[0], "size_bytes": c_f.stat().st_size, "required": True},
                {"path": absent_optional_xml, "sha256": "9" * 64, "size_bytes": 444, "required": False},
            ]
            m_d = {"algorithm": "SHA-256", "files": rows_files, "missing_required_files": []}
            r_op = SRT.verify_extended_trace_artifacts(td, manifest=m_d, mode="procmon")
            self.assertEqual(r_op["status"], "verified_complete_manifest", jdump_err(r_op))
            self.assertIn(absent_optional_xml, r_op["mode_specific_summary"]["optional_unpulled_manifest_rows"])

            # Optional required=False row PRESENT on host is still SHA verified (if corrupted -> fails!):
            opt_present = td / "optional_pulled_file.log"
            opt_present.write_text("first line of real optional log\n", encoding="utf-8")
            m_p = file_manifest([opt_present], optional_names={opt_present.name})
            m_p["files"][0]["sha256"] = "0" * 64
            r_hbad = SRT.verify_extended_trace_artifacts(td, manifest=m_p, mode="procmon")
            self.assertEqual(r_hbad["status"], "verification_failed")

            # Guest missing_required_files non-empty -> hard failure even while files rows look clean:
            m_misskey = file_manifest([c_f], extra_top={"missing_required_files": ["trace_export_required_from_guest.csv"]})
            r_mf = SRT.verify_extended_trace_artifacts(td, manifest=m_misskey, mode="procmon")
            self.assertEqual(r_mf["status"], "verification_failed")
            self.assertTrue(any("missing_required_files" in s_h for s_h in r_mf["hard_failures"]))

    def test_V05_bounded_counter_overflow_and_streaming_memory_bounded_on_big_csv(self) -> None:
        with scratch_temp_dir("pm_v5_") as td:
            big_csv = td / "large_many_unique_processes.csv"
            row_total = 30000
            with open(big_csv, "w", encoding="utf-8", newline="") as fw_big:
                w_h = csv.writer(fw_big, lineterminator="\n")
                w_h.writerow(["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"])
                for i_n in range(row_total):
                    w_h.writerow([f"11:12:13.{i_n % 1000:03d}", f"ProcUnique_{i_n:06d}.exe", str(1000 + i_n), "CreateFile", f"C:\\root\\f_{i_n}\\sub\\blob_{i_n}.dat", "SUCCESS" if i_n % 10 else "DENIED", "Detail text with payload"])
            m_big = file_manifest([big_csv])
            filename_outer = td / "m_big.json"
            filename_outer.write_text(json.dumps(m_big), encoding="utf-8")
            tracemalloc.start()
            peak_val = 0
            try:
                r_big = SRT.verify_extended_trace_artifacts(td, manifest=str(filename_outer), mode="procmon", max_buckets=4)
                _cur_b, peak_b = tracemalloc.get_traced_memory()
                peak_val = peak_b
            finally:
                tracemalloc.stop()
            self.assertEqual(r_big["status"], "verified_complete_manifest")
            sb = r_big["mode_specific_summary"]
            self.assertEqual(sb["csv_data_rows"], row_total)
            self.assertEqual(sum(sb["process_counts"].values()), row_total)
            self.assertEqual(sum(sb["operation_counts"].values()), row_total)
            self.assertEqual(sum(sb["result_counts"].values()), row_total)
            self.assertLessEqual(len(sb["process_counts"]), 5)
            self.assertEqual(sb["process_counts"]["__other_buckets_overflow__"], row_total - 4)
            self.assertLess(peak_val, 32 * 1024 * 1024, f"Peak Python heap {peak_val} bytes unexpectedly high for 30000-row streaming CSV")

    def test_V06_xml_stacks_mixed_case_and_truncated_streaming_sax(self) -> None:
        with scratch_temp_dir("pm_v6_") as td:
            csv_g = make_good_procmon_csv(td, row_count=2, filename="base.csv")
            xml_good = td / "stacks_good.xml"
            xml_good.write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<Procmon><Events>'
                '<Event><ProcessName>BraveBrowser.exe</ProcessName><Operation>CreateFile</Operation><Path>C:\\a</Path><Result>SUCCESS</Result><Stack><Frame>0x1</Frame><Frame>0x2</Frame></Stack></Event>'
                '<event><operation>ReadFile</operation><result>SUCCESS</result><path>C:\\b</path></event>'
                '<Event><processname>one</processname><operation>WriteFile</operation><result>SUCCESS</result><stacktext>user32.dll+0x1234</stacktext></Event>'
                '</Events></Procmon>',
                encoding="utf-8",
            )
            m_good = file_manifest([csv_g, xml_good])
            r_xg = SRT.verify_extended_trace_artifacts(td, manifest=m_good, mode="procmon")
            sxg = r_xg["mode_specific_summary"]
            self.assertEqual(r_xg["status"], "verified_complete_manifest", jdump_err(r_xg))
            self.assertEqual(sxg["xml_event_like_records"], 3)
            self.assertEqual(sxg["events_with_non_empty_stack"], 2)
            self.assertEqual(sxg["xml_frame_element_tags_in_completed_events"], 2)
            self.assertEqual(r_xg["coverage"]["primary_event_units"], sxg["csv_data_rows"],"XML and CSV primary units must not be summed")

            xml_cut = td / "stacks_cut.xml"
            xml_cut.write_bytes(b'<?xml version="1.0"?><procmon><Event><operation>Read</operation><stack>a</stack></Event><event><processname>x')
            m_cut = file_manifest([csv_g], extra_top=None)
            m_cut["files"].append({"path": xml_cut.name, "sha256": sha256_hex_of_file(xml_cut), "size_bytes": xml_cut.stat().st_size, "required": False})
            # Place xml_cut into per_file listed by inner -> yes listed so inner ET.iterparse also streams its <Event> uppercase prefixes + partial
            r_cut = SRT.verify_extended_trace_artifacts(td, manifest=m_cut, mode="procmon")
            self.assertEqual(r_cut["status"], "verified_partial_stream", (jdump_err(r_cut)))
            self.assertTrue(r_cut["ok"])
            self.assertGreaterEqual(len(r_cut["mode_specific_summary"]["xml_parse_errors"]), 1)
            self.assertTrue(r_cut["partial_reasons"])

            xml_only_cut = td / "only_xml_cut.xml"
            xml_only_cut.write_text("<?xml version='1.0'?><procmon><Event><Operation>IO</operation><stack>0x1</stack></Event><Event><operation", encoding="utf-8")
            m_xo = file_manifest([xml_only_cut])
            r_xo = SRT.verify_extended_trace_artifacts(td, manifest=m_xo, mode="procmon")
            self.assertEqual(r_xo["status"], "verified_partial_stream")
            self.assertEqual(r_xo["ok"], True)

    def test_V07_malformed_field_rows_and_bad_cli_validate_input_exit_2(self) -> None:
        with scratch_temp_dir("pm_v7_") as td:
            bad_r = td / "malformed_fields.csv"
            # Row 1 has 7 cols correct, Row 2 missing field count 4, Row 3 has 8 extra cells:
            bad_r.write_text(
                "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
                "10:00,a.exe,4,R,C:\\a,SUCCESS,ok\n"
                "10:01,b.exe,5,R\n"
                "10:02,c.exe,6,R,C:\\c,SUCCESS,d,e\n",
                encoding="utf-8",
            )
            m_mal = file_manifest([bad_r])
            r_m = SRT.verify_extended_trace_artifacts(td, manifest=m_mal, mode="procmon")
            sml = r_m["mode_specific_summary"]
            self.assertEqual(sml["csv_data_rows"], 3)
            self.assertEqual(sml["csv_malformed_field_row_counts"], 2)
            self.assertEqual(sum(sml["process_counts"].values()), 3)

            # Invalid manifest JSON string via CLI -> exit 2 structured JSON no traceback:
            rc_mj, j_mj, se_mj = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--mode", "procmon", "--manifest", "{not-valid-json:",
            ])
            self.assertEqual(rc_mj, 2)
            self.assertEqual(j_mj["status"], "error")
            self.assertTrue(j_mj["rejected"])
            self.assertNotIn("Traceback", se_mj)

            # Bad root-escaping path in manifest -> inner handles cleanly or wrapper handles clean structured fail (never Traceback):
            escape_m = {"files": [{"path": r"Z:\outside_no_dir\escape_proc.csv", "sha256": "e" * 64, "size_bytes": 20, "required": True}]}
            rc_ex, j_ex, se_ex = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--mode", "procmon", "--manifest", json.dumps(escape_m),
            ])
            self.assertEqual(rc_ex, 1, jdump_err(j_ex))
            self.assertEqual(j_ex["status"], "verification_failed")


class TTDPlanTests(unittest.TestCase):
    def test_T01_launch_default_args_options_before_launch_and_extra_bounds(self) -> None:
        p_t = SRT.build_syscall_trace_plan(
            mode="ttd", experiment_id="ttd_plan_1", target_description="TTD launch plan t",
            process_name="TargetApp.exe",
            extra_options={
                "target_arguments": ["--mode", "one:two", "C:\\temp"],
                "ttd_module_filters": ["ntdll.dll", "kernel32.dll"],
                "ttd_ring_buffer": True,
                "ttd_max_file_mb": 512,
                "ttd_break_specs": ["ntdll!NtCreateFile", "0x7ff81000"],
                "ttd_scan_address_hex": "0x7FFFE0001234",
                "ttd_scan_size_bytes": 768,  # 0x300
            },
        )
        self.assertEqual(p_t["mode"], "ttd")
        self.assertEqual(p_t["timing_perturbation_risk"], "high")
        t_args = p_t["filter_parameters"]["ttd_spawn_argument_tokens"]
        li_pos = t_args.index("-launch")
        expected_target_path = r"C:\lab\target\TargetApp.exe"
        self.assertEqual(t_args[li_pos:], ["-launch", expected_target_path, "--mode", "one:two", r"C:\temp"])
        for opt_f in ("-accepteula", "-noUI", "-out", "-maxFile", "-ring", "-module"):
            self.assertIn(opt_f, t_args[:li_pos])
        self.assertIn("-ring", t_args[:li_pos])
        self.assertFalse(any(" " in tok for tok in t_args))
        rep_list = p_t["windbg_ttd_replay_commands"]
        self.assertEqual(p_t["windbg_ttd_replay_commands_text"].rstrip("\n").splitlines(), rep_list)
        self.assertEqual(rep_list[-1], ".echo MRED_TTD_REPLAY_SESSION_END")
        self.assertIn("!index", rep_list)
        self.assertIn("!tt ba- e 0x7fffe0001234 0x300", rep_list)
        self.assertIn("!tt 100", rep_list)
        self.assertIn("bp ntdll!NtCreateFile", rep_list)
        self.assertIn("bp 0x7ff81000", rep_list)
        self.assertNotIn("*", p_t["windbg_ttd_replay_commands_text"])
        self.assertNotIn("#", p_t["windbg_ttd_replay_commands_text"])
        self.assertLess(len(rep_list), 3000)
        self.assertIn("windbg_ttd_replay_commands.txt", p_t["extra_script_files"])
        self.assertIn("win_dbg_ttd_replay_commands.txt", p_t["extra_script_files"])

    def test_T02_launch_explicit_target_executable_and_refuse_missing_and_quote_injections(self) -> None:
        p_l = SRT.build_syscall_trace_plan(
            mode="ttd", experiment_id="ttd_exp_t2", target_description="explicit launch",
            extra_options={"target_executable": r"D:\lab\targets\foo.exe", "target_arguments": "first,SECOND"},
        )
        self.assertEqual(p_l["filter_parameters"]["ttd_spawn_argument_tokens"][-4:], ["-launch", r"D:\lab\targets\foo.exe", "first", "SECOND"])
        bad_args = [
            {"target_arguments": ["arg with space"]},
            {"target_arguments": ["foo;whoami"]},
            {"target_arguments": ["$(calc)"]},
            {"target_arguments": ["a|x"]},
            {"target_arguments": ["a&b"]},
            {"target_arguments": ['"x.org"']},
            {"target_arguments": [f"{i}" for i in range(17)]},
            {"target_executable": r"C:\Windows\foo.exe"},
            {"target_executable": r"C:\lab\sub\foo.com"},
        ]
        for ex_d in bad_args:
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttdarg", target_description="t", extra_options=ex_d)
        with self.assertRaises(SRT.SafetyGateError) as cm_missing:
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttdmiss", target_description="t", extra_options={"ttd_operation": "launch"})
        self.assertEqual(cm_missing.exception.reason, "missing_ttd_target_executable")
        with self.assertRaises(SRT.SafetyGateError):
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttdibad", target_description="t", extra_options={"ttd_operation": "off"})

    def test_T03_attach_decimal_pid_vs_process_name_resolution_runtime_token(self) -> None:
        p_pid = SRT.build_syscall_trace_plan(
            mode="ttd", experiment_id="ttdpi1", target_description="attach pid", process_name="procA",
            extra_options={"ttd_operation": "attach", "target_pid": "21420"},
        )
        t_sp = p_pid["filter_parameters"]["ttd_spawn_argument_tokens"]
        self.assertIn("-attach", t_sp)
        self.assertEqual(t_sp[t_sp.index("-attach") + 1], "21420")
        self.assertFalse(p_pid["filter_parameters"]["resolved_pid_at_runtime"])
        self.assertIn("'21420'", p_pid["guest_stop_and_collect_script_text"])
        self.assertNotIn("-stop', 'all'", p_pid["guest_stop_and_collect_script_text"])

        p_nm = SRT.build_syscall_trace_plan(
            mode="ttd", experiment_id="ttdpn1", target_description="attach pname", process_name="notepad",
            extra_options={"ttd_operation": "attach"},
        )
        t_spn = p_nm["filter_parameters"]["ttd_spawn_argument_tokens"]
        self.assertEqual(t_spn[-2:], ["-attach", "<resolved_pid_at_runtime>"])
        self.assertTrue(p_nm["filter_parameters"]["resolved_pid_at_runtime"])
        self.assertIn("Get-Process -Name 'notepad'", p_nm["guest_start_script_text"])
        self.assertIn("$matchProcExactOne.Count -ne 1", p_nm["guest_start_script_text"])

        for bad_p_pid in (0, -1, True, "0x55", "1;calc", 2147483648):
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttdbadpid", target_description="t", extra_options={"ttd_operation": "attach", "target_pid": bad_p_pid})
        cli_bad_pid = run_srt_cli([
            "plan", "--mode", "ttd", "--experiment-id", "ttdcpid", "--target", "t", "--ttd-operation", "attach", "--target-pid", "0",
        ])
        self.assertEqual(cli_bad_pid[0], 2)
        self.assertEqual(cli_bad_pid[1]["reason"], "unsafe_decimal_pid")
        self.assertNotIn("Traceback", cli_bad_pid[2])
        with self.assertRaises(SRT.SafetyGateError) as c_no_sel:
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttdattno", target_description="t", extra_options={"ttd_operation": "attach"})
        self.assertEqual(c_no_sel.exception.reason, "missing_ttd_attach_selector")

    def test_T04_maxfile_children_and_scan_gates_and_cli_flags(self) -> None:
        with self.assertRaises(SRT.SafetyGateError) as c_ch:
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt1", target_description="t", process_name="x.exe", extra_options={"record_children": True})
        self.assertEqual(c_ch.exception.reason, "unsupported_ttd_children_combinatorics")
        with self.assertRaises(SRT.SafetyGateError) as c_large:
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt2", target_description="t", process_name="x.exe", extra_options={"ttd_max_file_mb": 32768})
        self.assertEqual(c_large.exception.reason, "ttd_max_file_above_default_cap")
        for always_bad in (0, -5, 32769, 99999, "128"):
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt3", target_description="t", process_name="x.exe", extra_options={"ttd_max_file_mb": always_bad})
        p_32k = SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt4", target_description="t", process_name="x.exe", extra_options={"ttd_max_file_mb": 32768, "allow_large_ttd_file": True})
        self.assertEqual(p_32k["filter_parameters"]["ttd_max_file_mb"], 32768)

        p_mod_case_ex = SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt5", target_description="t", process_name="x.exe", extra_options={"ttd_module_filters": "ntdll.DLL,Explorer.EXE"})
        self.assertEqual(p_mod_case_ex["filter_parameters"]["ttd_module_filters"], ["ntdll.DLL", "Explorer.EXE"])
        with self.assertRaises(SRT.SafetyGateError):
            SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt6", target_description="t", process_name="x.exe", extra_options={"ttd_module_filters": "*.dll"})
        p_mod_good_bp = build_tbp_plan()
        self.assertEqual(len(p_mod_good_bp["filter_parameters"]["ttd_break_specs_clean"]), 2)
        bad_bps = ["nt!*", "nt!Foo;calc", "nt!A|B", "a b", "foo", "0XGG"]
        for one_b in bad_bps:
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt8", target_description="t", process_name="x.exe", extra_options={"ttd_break_specs": [one_b]})

        # CLI flag exact mapping test:
        rc_cli, j_cli, se_cli = run_srt_cli([
            "plan", "--mode", "ttd", "--experiment-id", "ttcliplan", "--target", "cli plan label",
            "--process-name", "proc_target.exe", "--ttd-operation", "launch",
            "--target-arguments=--p1,--p2_ok", "--ttd-max-file-mb", "1500", "--allow-large-ttd-file",
        ])
        self.assertEqual(rc_cli, 0, jdump_err(j_cli))
        self.assertNotIn("Traceback", se_cli)
        ta_cli = j_cli["filter_parameters"]["ttd_spawn_argument_tokens"]
        self.assertEqual(ta_cli[ta_cli.index("-launch"):], ["-launch", r"C:\lab\target\proc_target.exe", "--p1", "--p2_ok"])
        self.assertIn("1500", j_cli["filter_parameters"]["ttd_spawn_argument_tokens"])
        rc_c2, j_c2, _se2 = run_srt_cli([
            "plan", "--mode", "ttd", "--experiment-id", "ttcliplan2", "--target", "cli plan label",
            "--ttd-operation", "attach", "--process-name", "proc_target.exe",
        ])
        self.assertEqual(rc_c2, 0)
        self.assertEqual(j_c2["filter_parameters"]["ttd_spawn_argument_tokens"][-2:], ["-attach", "<resolved_pid_at_runtime>"])

    def test_T05_platform_labels_and_duration_and_vmwareboundary_notes(self) -> None:
        p_rl = SRT.build_syscall_trace_plan(mode="ttd", experiment_id="ttlab1", target_description="lab vm", vm_name="RE-Win11-Lab", process_name="a.exe")
        self.assertIn("requires a VMware guest + WinDbg TTD runtime", " ".join(p_rl["warnings"]))
        self.assertIn("requires a VMware guest + WinDbg TTD runtime", p_rl["ttd_integration_requirement_text"])
        self.assertTrue(p_rl["filter_parameters"]["requires_vmware_guest_plus_windbg_ttd_runtime_for_mcp"])
        self.assertEqual(p_rl["filter_parameters"]["windbg_vmware_mcp_reference_tool_names"], ["umd_ttd", "umd_ttd_query"])
        self.assertEqual(p_rl["windbg_vmware_mcp_reference_tool_names"], ["umd_ttd", "umd_ttd_query"])
        ctx_joined = " ".join(p_rl["rollback_steps"] + p_rl["warnings"])
        self.assertIn("5x-20x", ctx_joined)
        self.assertIn("cannot", ctx_joined.lower())
        self.assertEqual(p_rl["maturity_label"], "ttd_planner_offline_verified__windbg_vmware_mcp_runtime_requires_vmware_guest_plus_windbg_ttd_runtime")
        self.assertEqual(p_rl["maturity_and_platform_requirements"]["integration_label"], "requires a VMware guest + WinDbg TTD runtime")


def build_tbp_plan() -> dict[str, Any]:
    return SRT.build_syscall_trace_plan(mode="ttd", experiment_id="tt9", target_description="t", process_name="x.exe", extra_options={"ttd_break_specs": "ntdll!NtCreateFile, 0x123456"})


class TTDVerifyTests(unittest.TestCase):
    def test_TTV01_binary_run_uppercase_partial_conversion_and_hash_mismatch_blocks_upgrade(self) -> None:
        with scratch_temp_dir("ttd_v1_") as td:
            rp = td / "trace_case_1.RUN"
            rp.write_bytes(bytes(((i * 7) % 256) for i in range(65536)))
            m_run = file_manifest([rp])
            r_okpart = SRT.verify_extended_trace_artifacts(td, manifest=m_run, mode="ttd")
            self.assertEqual(r_okpart["status"], "verified_partial_stream")
            self.assertTrue(r_okpart["ok"])
            self.assertEqual(r_okpart["trace_mode"], "ttd")
            mtps = r_okpart["mode_specific_summary"]
            self.assertEqual(mtps["run_binary_files_hashed_nonzero"], 1)
            self.assertEqual(mtps["run_files_on_host_nonzero_hashed"], 1)
            self.assertEqual(mtps["run_binary_files_sha256_verified"], 1)
            self.assertEqual(mtps["run_files_sha256_verified_on_host"], 1)
            self.assertGreaterEqual(len(r_okpart["partial_reasons"]), 1)
            self.assertTrue(any("binary" in pr.lower() for pr in r_okpart["partial_reasons"]))

            rc_bp, j_bp, se_bp = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--mode", "ttd", "--manifest", json.dumps(m_run),
            ])
            self.assertEqual(rc_bp, 0, jdump_err(j_bp))
            self.assertEqual(j_bp["status"], "verified_partial_stream")
            self.assertNotIn("Traceback", se_bp)

            # Mismatched .run hash never converted to partial:
            m_bad_bin = json.loads(json.dumps(m_run))
            m_bad_bin["files"][0]["sha256"] = "0" * 64
            r_bad_run = SRT.verify_extended_trace_artifacts(td, manifest=m_bad_bin, mode="ttd")
            self.assertEqual(r_bad_run["status"], "verification_failed")
            self.assertFalse(r_bad_run["ok"])
            self.assertNotEqual(m_run["files"][0]["sha256"], "0" * 64)

            # 0-byte .run with required=false also fails non-zero trace check:
            zero_run = td / "empty_container.run"
            zero_run.write_bytes(b"")
            m_zrun = file_manifest([zero_run], optional_names={zero_run.name})
            r_zrun = SRT.verify_extended_trace_artifacts(td, manifest=m_zrun, mode="ttd")
            self.assertEqual(r_zrun["status"], "verification_failed")

            # Mode auto with non-Procmon content leaves inner result UNCHANGED exactly:
            inner_orig_ref = SRT.verify_trace_artifacts(td, manifest=m_zrun)
            wrapped_auto = SRT.verify_extended_trace_artifacts(td, manifest=m_zrun, mode="auto")
            self.assertEqual(wrapped_auto, inner_orig_ref)
            del inner_orig_ref

    def test_TTV02_replay_disasm_exact_counts_decoys_and_verified_vs_unverified_label(self) -> None:
        with scratch_temp_dir("ttd_v2_") as td:
            rf_t = td / "trace_main.run"
            rf_t.write_bytes(b"TTD_RUN_BYTES" * 1000)
            lg = td / "ttd_donor_replay_output.log"
            content_rows = [
                "0:kd>x: Thread positions from WinDbg command below",
                "!index",
                "Indexed 1/1 keyframes, Successfully created the index in 25 ms",
                "!tt 0",
                "!positions",
                ">*Thread ID=0x1C74 - Position: F:2",
                " Thread ID=0xA - Position: 1A0:12F",
                "!tt 50",
                "Setting position: 8A:10",
                "Time Travel Position: A0:1",
                "Time Travel Position: 12B:3",
                "00007ff8`64b21234 0f05            syscall",
                "00007ff8`64b21239 48 8b c4         mov rax, rsp",
                "0012ff10 0f 05          syscall",
                "00007ff8`64b21240 0f05 syscall ;     instruction boundary",
                "00007ff8`64b21250 e800000000      call ntdll!KiUserSystemCallReturn",
                "manual note: user code calls syscall wrapper in url https://example/syscall",
                "https://learn.microsoft.com/syscall",
                "silly_filename literal syscall.c in source",
                "ntdll!ZwCreateFile+0x0 (bp ntdll!ZwCreateFile hit) mentions syscall text",
                "00001231 call syscall wrapper from usermode",
                "Breakpoint 3 hit, module offset print",
                "MRED_TTD_REPLAY_SESSION_END",
            ]
            lg.write_text("\r\n".join(content_rows) + "\r\n", encoding="utf-8")
            # Use UTF-16 BOM variant copy too to power _open_text_stream tests:
            lg_utf16 = td / "ttd_utf16_log.log"
            lg_utf16.write_bytes("\r\n".join([
                "!positions",
                ">*Thread ID=0xBEEF - Position: 123:45",
                "Time Travel Position: BE:EF",
                "00000001`40001000 0f05            syscall",
                "MRED_TTD_REPLAY_SESSION_END",
            ] + ["\n"]).encode("utf-16"))

            m_both = file_manifest([rf_t, lg])
            r_b = SRT.verify_extended_trace_artifacts(td, manifest=m_both, mode="ttd")
            self.assertEqual(r_b["status"], "verified_complete_manifest", jdump_err(r_b))
            self.assertEqual(r_b["trace_mode"], "ttd")
            re_ev = r_b["mode_specific_summary"]["replay_evidence"]
            self.assertEqual(re_ev["time_travel_position_lines"], 2)
            self.assertEqual(re_ev["sample_positions"], ["A0:1", "12B:3"])
            self.assertEqual(re_ev["positions_thread_position_entries"], 2)
            self.assertEqual(re_ev["positions_thread_markers"], 2)
            self.assertEqual(re_ev["disassembly_syscall_lines"], 3)
            self.assertEqual(re_ev["disassembly_syscall_instruction_lines"], 3)
            self.assertEqual(re_ev["verified_disassembly_syscall_lines"], 3)
            self.assertEqual(re_ev["clean_replay_end_markers"], 1)
            self.assertEqual(len(re_ev["disassembly_syscall_sample_lines"]), 3)
            self.assertEqual(
                r_b["mode_specific_summary"]["syscall_instruction_observation_label"],
                "observed_syscall_instruction_disassembly_in_hash_verified_replay_log",
            )

            m_utf = file_manifest([rf_t, lg_utf16])
            r_ut = SRT.verify_extended_trace_artifacts(td, manifest=m_utf, mode="ttd")
            re_ut = r_ut["mode_specific_summary"]["replay_evidence"]
            self.assertEqual(r_ut["status"], "verified_complete_manifest", jdump_err(r_ut))
            self.assertEqual(re_ut["time_travel_position_lines"], 1)
            self.assertEqual(re_ut["disassembly_syscall_lines"], 1)
            self.assertEqual(re_ut["positions_thread_markers"], 1)

            # Only raw ASCII control-bad decoys log with verified hashes -> unsubstantiated label unproven even though non-empty lines parsed:
            lg_zero_sys = td / "decoys_only_replay.log"
            lg_zero_sys.write_text("note: syscall wrapper description\nhttps://x.example/syscall\nMRED_TTD_REPLAY_SESSION_END\n", encoding="utf-8")
            m_z = file_manifest([rf_t, lg_zero_sys])
            r_z = SRT.verify_extended_trace_artifacts(td, manifest=m_z, mode="ttd")
            self.assertEqual(r_z["mode_specific_summary"]["syscall_instruction_observation_label"], "unproven_no_syscall_instruction_disassembly_observed_in_pulled_streamed_logs")
            self.assertEqual(r_z["mode_specific_summary"]["disassembly_syscall_lines"], 0)

    def test_TTV03_unverified_sha_replay_lines_flagged_not_promoted_to_verified(self) -> None:
        with scratch_temp_dir("ttd_v3_") as td:
            rrn = td / "trace_u.run"
            rrn.write_bytes(b"\xAA\x55" * 512)
            tlog = td / "unpinned_lines.log"
            tlog.write_text("00007ff8`12345000 0f05 syscall\nMRED_TTD_REPLAY_SESSION_END\n", encoding="utf-8")
            # Provide manifest with path-only / sha null row for log -> inner returns partial provenance, not verified SHA:
            m_unpinned = {
                "files": [
                    {"path": rrn.name, "sha256": sha256_hex_of_file(rrn), "size_bytes": rrn.stat().st_size, "required": True},
                    {"path": tlog.name, "sha256": None, "size_bytes": tlog.stat().st_size, "required": True},
                ]
            }
            r_ups = SRT.verify_extended_trace_artifacts(td, manifest=m_unpinned, mode="ttd")
            self.assertEqual(r_ups["status"], "verified_partial_stream", jdump_err(r_ups))
            self.assertTrue(r_ups["ok"])
            r_ev_l = r_ups["mode_specific_summary"]["replay_evidence"]
            self.assertEqual(r_ev_l["disassembly_syscall_lines"], 1)
            self.assertEqual(r_ev_l["verified_disassembly_syscall_lines"], 0)
            self.assertEqual(r_ups["mode_specific_summary"]["syscall_instruction_observation_label"], "unproven_no_syscall_instruction_disassembly_observed_in_pulled_streamed_logs")

    def test_TTV04_large_replay_stream_no_oom_and_bounded_samples(self) -> None:
        with scratch_temp_dir("ttd_v4_") as td:
            big_lg = td / "large_decoy_replay.log"
            n_lines = 20000
            for_block_1 = "".join([
                "!positions\n>*Thread ID=0x1C74 - Position: 1:2\n",
                "Time Travel Position: 34:ABC\n",
                "MRED_TTD_REPLAY_SESSION_END\n",
            ])
            pattern_small = (
                "prose wrapper mention syscall str https://foo.example/syscall\n"
                "synthetic url or source filename syscall.c\n"
            ) * 5000
            with open(big_lg, "w", encoding="utf-8", newline="\n") as fb_l:
                for _blk_loop in range(10):
                    for _rep_p in range(500):
                        fb_l.write(for_block_1)  # each block has 2 pos + 2 thread + 2 marker
                    fb_l.write(pattern_small)
            tracemalloc.start()
            peak_b_val = 0
            try:
                r_lg = SRT.verify_extended_trace_artifacts(td, manifest=file_manifest([big_lg]), mode="ttd")
                _c_cur, pk_val = tracemalloc.get_traced_memory()
                peak_b_val = pk_val
            finally:
                tracemalloc.stop()
            e_s = r_lg["mode_specific_summary"]["replay_evidence"]
            self.assertEqual(r_lg["status"], "verified_complete_manifest", jdump_err(r_lg))
            self.assertEqual(e_s["disassembly_syscall_lines"], 0)
            self.assertEqual(e_s["time_travel_position_lines"], 5000)
            self.assertEqual(e_s["positions_thread_markers"], 5000)
            self.assertEqual(e_s["clean_replay_end_markers"], 5000)
            self.assertEqual(len(e_s["sample_positions"]), 32)
            self.assertEqual(len(e_s["sample_thread_positions"]), 32)
            self.assertEqual(r_lg["mode_specific_summary"]["syscall_instruction_observation_label"], "unproven_no_syscall_instruction_disassembly_observed_in_pulled_streamed_logs")
            self.assertLess(peak_b_val, 32 * 1024 * 1024)


class HyperDbgPlanTests(unittest.TestCase):
    def test_H01_hex_token_rule_and_setup_forwarding_cmd_exact_form(self) -> None:
        p_h = SRT.build_syscall_trace_plan(
            mode="hyperdbg-syscall", experiment_id="hdhex1", target_description="hex syntax plan",
            extra_options={"hyperdbg_syscall_number": "0x55", "hyperdbg_pid": "490", "hyperdbg_imm": "yes"},
        )
        self.assertEqual(p_h["mode"], "hyperdbg-syscall")
        self.assertEqual(p_h["maturity_label"], "experimental_unvalidated_in_this_lab")
        self.assertEqual(p_h["capability_label"], "experimental_unvalidated_in_this_lab")
        self.assertFalse(p_h["is_patchguard_compatible"])
        setup_h = p_h["hyperdbg_setup_script_text"]
        commands_s_line = setup_h.splitlines()
        exp_channel_name = p_h["filter_parameters"]["hyperdbg_output_source_name"]
        self.assertTrue(commands_s_line[0].startswith("output create MredOut") and commands_s_line[0].endswith(" file " + p_h["filter_parameters"]["hyperdbg_output_log_guest_path"]))
        self.assertEqual(commands_s_line[1], f"output open {exp_channel_name}")
        self.assertTrue(any(ln.startswith("!syscall 55 pid 490 script { print(@rax); } output {MredOut") and ln.endswith("imm yes") for ln in commands_s_line))
        teardown_h = p_h["hyperdbg_teardown_script_text"]
        self.assertEqual(teardown_h, p_h["extra_script_files"]["hyperdbg_teardown_targeted.ds"])
        self.assertEqual(setup_h, p_h["kd_breakpoint_script_text"])
        self.assertNotIn("events c all", teardown_h.lower())
        self.assertNotIn("events c all", setup_h.lower())
        self.assertNotIn("sc on", setup_h.lower())
        self.assertIn(f"output close {exp_channel_name}", teardown_h)
        self.assertEqual(commands_s_line[-2:], ["events", "output"])
        self.assertGreaterEqual(len(p_h["kd_breakpoint_script_text"]), 40)
        raw_hash_big_id = SRT.build_syscall_trace_plan(mode="hyperdbg", experiment_id="1", target_description="t", extra_options={"hyperdbg_syscall_number": "0xa"})
        self.assertTrue(raw_hash_big_id["filter_parameters"]["hyperdbg_output_source_name"])
        self.assertRegex(raw_hash_big_id["hyperdbg_output_file_name"], r"^[A-Za-z][A-Za-z0-9]{0,24}$")

        # String HEX mode vs int Python value explicit conversion semantics:
        p_str_10 = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hdnum10", target_description="t", extra_options={"hyperdbg_syscall_number": "10"})
        self.assertIn("!syscall 10 ", p_str_10["hyperdbg_setup_script_text"])  # string '10' is hex 0x10 -> bare hex token '10'!

        # int Python 10 value -> hex value 0xa token 'a':
        p_int_pid_10 = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hdpint", target_description="t", extra_options={"hyperdbg_syscall_number": 0x55})
        self.assertIn("!syscall 55 ", p_int_pid_10["hyperdbg_setup_script_text"])
        p_int_pid_val = SRT.build_hyperdbg_syscall_plan(**raw_plan_kwargs(int_pid_case())) if hasattr(SRT, "build_hyperdbg_syscall_plan") else None
        self.assertIsNotNone(p_int_pid_val)
        self.assertIn(" pid a script", p_int_pid_val["hyperdbg_setup_script_text"])
        p_py_int_10_num = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hdint10s", target_description="t", extra_options={"hyperdbg_syscall_number": 10})
        self.assertIn("!syscall a ", p_py_int_10_num["hyperdbg_setup_script_text"])

    def test_H02_scope_refusal_all_processes_gates_sysret_and_event_targeting(self) -> None:
        with self.assertRaises(SRT.SafetyGateError) as cm_scope:
            SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hs0", target_description="t")
        self.assertEqual(cm_scope.exception.reason, "broad_trace_requires_allow_broad")

        with self.assertRaises(SRT.SafetyGateError) as cm_all:
            SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hs_all", target_description="t", extra_options={"hyperdbg_target_pid": "all"})
        self.assertEqual(cm_all.exception.reason, "broad_trace_requires_allow_broad")
        p_all_ok = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hs_all2", target_description="t", extra_options={"hyperdbg_target_pid": "ALL"}, allow_broad=True)
        self.assertEqual(p_all_ok["filter_parameters"]["hyperdbg_pid_hex_bare_or_all"], "all")
        self.assertIn("pid all", p_all_ok["hyperdbg_setup_script_text"])
        self.assertEqual(p_all_ok["timing_perturbation_risk"], "high")

        p_sr = SRT.build_syscall_trace_plan(
            mode="hyperdbg-syscall", experiment_id="hs_sr", target_description="sr",
            extra_options={"hyperdbg_syscall_number": "0x1A", "hyperdbg_target_pid": "0x2b3", "include_sysret": True},
        )
        self.assertIn("!sysret pid 2b3 ", p_sr["hyperdbg_setup_script_text"])
        # !sysret line MUST NOT put syscall number after !sysret (official !sysret syntax has no syscall number arg):
        self.assertNotIn("!sysret 1a", p_sr["hyperdbg_setup_script_text"])

        p_cond_tear: dict[str, Any] = SRT.build_syscall_trace_plan(
            mode="hyperdbg-syscall", experiment_id="hs_ev", target_description="ev",
            extra_options={"hyperdbg_syscall_number": "55", "hyperdbg_event_numbers": "0,1,10,a", "allow_hyperdbg_clear_all_events": False},
        )
        t_td = p_cond_tear["hyperdbg_teardown_script_text"]
        for hex_t in ("0", "1", "a"):
            self.assertIn(f"events d {hex_t}", t_td.splitlines())
            self.assertIn(f"events c {hex_t}", t_td.splitlines())
        self.assertIn("events d 10", t_td.splitlines())
        self.assertIn("events c 10", t_td.splitlines())
        self.assertNotIn("events c all", t_td)
        self.assertNotIn("events c all", p_cond_tear["kd_stop_script_text"])

        # Teardown without event indices must never clear unknown operator events:
        p_no_evs = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hse0", target_description="t", extra_options={"hyperdbg_syscall_number": "55"})
        self.assertNotIn("events c all", p_no_evs["hyperdbg_teardown_script_text"])
        self.assertNotIn("events d all", p_no_evs["hyperdbg_teardown_script_text"])

        # Explicit destructive clear-all opt-in ONLY then emits all-clear and warning:
        p_clx = SRT.build_syscall_trace_plan(
            mode="hyperdbg-syscall", experiment_id="hscx", target_description="ex",
            extra_options={"hyperdbg_syscall_number": "55", "allow_hyperdbg_clear_all_events": True},
        )
        self.assertIn("events d all", p_clx["hyperdbg_teardown_script_text"])
        self.assertIn("events c all", p_clx["hyperdbg_teardown_script_text"])
        self.assertTrue(any("DESTRUCTIVE" in w_ln and "ALL" in w_ln for w_ln in p_clx["warnings"]))

    def test_H03_patchguard_security_warnings_hide_pair_and_full_unload_separate_and_refusals(self) -> None:
        p_warn = SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hwrn", target_description="t", extra_options={"hyperdbg_syscall_number": "55", "include_hyperdbg_transparent_mode": True, "hyperdbg_imm": "no"})
        j_w_txt = " ".join(p_warn["warnings"]).lower()
        self.assertIn("patchguard", j_w_txt)
        self.assertTrue("disabling driver signature enforcement" in j_w_txt or "disabling dse" in j_w_txt or "turning off dse" in j_w_txt or "test signing alone does not" in j_w_txt)
        self.assertIn("not 100%", j_w_txt)
        self.assertIn("!hide", p_warn["hyperdbg_setup_script_text"].splitlines())
        self.assertIn("!unhide", p_warn["hyperdbg_teardown_script_text"].splitlines()[0])
        self.assertNotIn("bcdedit", (p_warn["guest_start_script_text"] + p_warn["guest_verify_script_text"] + p_warn["guest_stop_and_collect_script_text"]).lower())
        self.assertNotIn("EfiGuard", p_warn["guest_start_script_text"] + p_warn["guest_stop_and_collect_script_text"])
        self.assertIn("exit", p_warn["hyperdbg_full_unload_session_script_text"])
        self.assertNotIn("exit", [ln.strip().lower() for ln in p_warn["hyperdbg_teardown_script_text"].splitlines()])
        self.assertIn("hyperdbg_full_unload_session.txt", p_warn["extra_script_files"])

        for invalid_extra in (
            {"hyperdbg_syscall_number": "-1"},
            {"hyperdbg_syscall_number": "zz"},
            {"hyperdbg_syscall_number": "10000"},
            {"hyperdbg_syscall_number": True},
            {"hyperdbg_imm": "yesno"},
            {"hyperdbg_imm": "maybe"},
            {"hyperdbg_event_numbers": "1;calc"},
        ):
            with self.assertRaises(SRT.SafetyGateError):
                SRT.build_syscall_trace_plan(mode="hyperdbg-syscall", experiment_id="hdinv", target_description="t", extra_options=invalid_extra)


def int_pid_case() -> dict[str, Any]:
    return {
        "experiment_id": "hdintarg1",
        "target_description": "int pid conversion case",
        "vm_name": "RE-Win11-Lab",
        "duration_s": 15,
        "process_name": None,
        "guest_out_dir": r"C:\lab\traces\hd_int_pid_case",
        "lease_owner": "o1",
        "case_name": "c1",
        "allow_broad": False,
        "extra_options": {"hyperdbg_syscall_number": "55", "hyperdbg_target_pid": 10},
    }


def raw_plan_kwargs(d_in: dict[str, Any]) -> dict[str, Any]:
    return d_in


class HyperDbgVerifyTests(unittest.TestCase):
    def test_HV01_normal_print_at_rax_lines_exact_counts_and_charset_variants(self) -> None:
        with scratch_temp_dir("hdb_v1_") as td:
            f_log = td / "hyperdbg_forward_capture_01.log"
            lines_h = [
                "55",
                "0x7a",
                "0x000000000000025",
                "deadbeef",
                "  50  ",
                "0x0",
                "nothex_g_line",
                "prologue banner line from debugger module",
                "55 0x12 99",
            ]
            f_log.write_text("\n".join(lines_h) + "\n", encoding="utf-8")
            m_h = file_manifest([f_log])
            rc_h_v, j_h_v, se_h_v = run_srt_cli(["verify", "--artifact-dir", str(td), "--manifest", json.dumps(m_h), "--mode", "hyperdbg-syscall"])
            self.assertEqual(rc_h_v, 0, jdump_err(j_h_v))
            self.assertEqual(j_h_v["status"], "verified_complete_manifest")
            self.assertEqual(j_h_v["trace_mode"], "hyperdbg-syscall")
            sh_m = j_h_v["mode_specific_summary"]
            self.assertEqual(sh_m["hyperdbg_forward_numeric_hex_or_decimal_lines"], 6)
            self.assertEqual(sh_m["other_non_blank_hdbg_log_lines"], 3)
            self.assertEqual(sh_m["observed_non_blank_lines_total"], 9)
            self.assertEqual(sh_m["maturity_label"], "experimental_unvalidated_in_this_lab")
            self.assertFalse(sh_m["syscall_names_resolved"])
            self.assertFalse(sh_m["is_patchguard_compatible"])
            self.assertIn("never", " ".join(sh_m["line_framing_and_identity_caveats"]).lower() + " ");

    def test_HV02_hyperdbg_missing_required_sha_mismatch_and_bad_manifest_exit_codes(self) -> None:
        with scratch_temp_dir("hdb_v2_") as td:
            flog_p = td / "hyperdbg_missing_prov.log"
            flog_p.write_text("55\n55\n", encoding="utf-8")
            m_good_h = file_manifest([flog_p])
            mf_file = td / "manifest_hdb_prov.json"
            mf_file.write_text(json.dumps(m_good_h), encoding="utf-8")
            rc_h1, j_h1, se_1 = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--manifest", str(mf_file), "--mode", "hyperdbg-syscall",
            ])
            self.assertEqual(rc_h1, 0)
            self.assertEqual(j_h1["status"], "verified_complete_manifest")
            self.assertNotIn("Traceback", se_1)

            # Corrupt missing required trace log -> remove file and run explicit manifest path -> exit 1 verification_failed:
            flog_p.unlink()
            rc_miss_h, j_miss_h, se_miss = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--manifest", str(mf_file), "--mode", "hyperdbg-syscall",
            ])
            self.assertEqual(rc_miss_h, 1)
            self.assertEqual(j_miss_h["status"], "verification_failed")
            self.assertNotIn("Traceback", se_miss)

            bad_json_file = td / "bad_mf.json"
            bad_json_file.write_text("{this is not json", encoding="utf-8")
            rc_bj, j_bj, se_bj = run_srt_cli([
                "verify", "--artifact-dir", str(td), "--manifest", str(bad_json_file), "--mode", "hyperdbg-syscall",
            ])
            self.assertEqual(rc_bj, 2)
            self.assertEqual(j_bj.get("status"), "error")
            self.assertNotIn("Traceback", se_bj)

    def test_HV03_trace_artifact_schema_top_level_fields_for_all_modes(self) -> None:
        with scratch_temp_dir("hdb_v3_") as td:
            c_g = make_good_procmon_csv(td, row_count=3)
            r_gp = SRT.verify_extended_trace_artifacts(td, manifest=file_manifest([c_g]))
            base_keys = set(SRT.verify_trace_artifacts(td, manifest=file_manifest([c_g])).keys())
            self.assertTrue(base_keys.issubset(set(r_gp.keys())), f"Missing base keys {base_keys - set(r_gp.keys())}")
            self.assertIn("mode_specific_summary", r_gp)
            self.assertEqual(r_gp["trace_mode"], r_gp["mode_specific_summary"]["mode"])

    def test_HV04_runtime_filter_label_injection_and_max_bucketbounds(self) -> None:
        with scratch_temp_dir("hdb_v4_") as td:
            c_p = make_good_procmon_csv(td, row_count=3)
            m_c = file_manifest([c_p])
            r_m_ctrl = SRT.verify_extended_trace_artifacts(td, manifest=m_c, process_filter="APP.exe\nrogue", max_buckets=1)
            # Filter active yet zero filtered -> no syntax/counter injection trajectories:
            self.assertEqual(r_m_ctrl["mode_specific_summary"]["process_counts"], s_old_keys_sum(r_m_ctrl, 1))
            for bad_mb in (True, 1.5, "64", -1, 2049):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.verify_extended_trace_artifacts(td, manifest=m_c, max_buckets=bad_mb)


def s_old_keys_sum(r_in: dict[str, Any], max_b: int) -> dict[str, int]:
    sm_in = r_in["mode_specific_summary"]
    assert len(sm_in["process_counts"]) <= max_b + 1, f"bucket len exceeded {len(sm_in['process_counts'])}"
    assert sum(sm_in["process_counts"].values()) == sm_in["csv_data_rows"]
    return sm_in["process_counts"]


def _module_and_policy_search_roots() -> list[Path]:
    raw_roots_in = [WORKBENCH_ROOT, TOOLS_WORKBENCH_ROOT, WORKBENCH_ROOT.parent]
    unique_abs: list[Path] = []
    seen_paths: set[str] = set()
    for entry_r in raw_roots_in:
        rp_abs = Path(entry_r).resolve()
        key_str = str(rp_abs).lower()
        if key_str not in seen_paths:
            seen_paths.add(key_str)
            unique_abs.append(rp_abs)
    return unique_abs


def _locate_optional_policy_document(rel_choices: tuple[str, ...]) -> Path | None:
    for root_candidate in _module_and_policy_search_roots():
        for rel_item in rel_choices:
            option_fp = root_candidate / rel_item
            if option_fp.is_file():
                return option_fp.resolve()
    return None


def _locate_optional_sibling_python(file_name_stem: str, extra_env_key: str | None = None) -> Path | None:
    env_explicit_p: Path | None = None
    if extra_env_key and os.environ.get(extra_env_key):
        env_explicit_p = Path(os.environ[extra_env_key]).resolve()
        if env_explicit_p.is_file():
            return env_explicit_p
    ordered_candidates = [
        TOOLS_WORKBENCH_ROOT / file_name_stem,
        Path(__file__).resolve().parent / file_name_stem,
        TOOLS_WORKBENCH_ROOT.parent / "tools" / file_name_stem,
        WORKBENCH_ROOT / "tools" / file_name_stem,
        WORKBENCH_ROOT / file_name_stem,
    ]
    for cand_p in ordered_candidates:
        if isinstance(cand_p, Path) and cand_p.is_file():
            return cand_p.resolve()
    return None


class IntegrationHygieneAndScriptParserTests(unittest.TestCase):
    def test_I01_every_distinct_guest_ps1_script_across_all_modes_passes_static_dotnet_parse(self) -> None:
        plans_collected: list[dict[str, Any]] = []
        for m_name in ("procmon", "ttd", "hyperdbg-syscall", "hyperdbg"):
            plan_variants = build_plan_matrix_variants(m_name)
            plans_collected.extend(plan_variants)
        unique_by_sha: dict[str, str] = {}
        for p_idx, plan_obj in enumerate(plans_collected):
            for field_key in (
                "guest_start_script_text", "guest_verify_script_text", "guest_stop_and_collect_script_text",
                "guest_bounded_run_script_text", "guest_cleanup_after_pull_script_text",
            ):
                txt_v = plan_obj.get(field_key)
                if isinstance(txt_v, str) and txt_v.strip():
                    sha_t = hashlib.sha256(txt_v.encode("utf-8")).hexdigest()
                    unique_by_sha.setdefault(sha_t, (f"p{p_idx}_{field_key}_" + plan_obj["mode"], txt_v))
            # Also pull via _write_text_scripts tmp to include any extra files it writes (e.g. procmon cleanup ps1):
            with scratch_temp_dir("whole_bundle_ps_") as b_dir:
                files_out = SRT._write_text_scripts(str(b_dir), plan_obj)
                for fp_written in files_out:
                    np_f = Path(fp_written)
                    if np_f.suffix.lower() == ".ps1" and np_f.is_file() and np_f.stat().st_size > 0:
                        raw_t = np_f.read_text(encoding="utf-8")
                        unique_by_sha.setdefault(hashlib.sha256(raw_t.encode("utf-8")).hexdigest(), (f"bundle_p{p_idx}_{np_f.name}", raw_t))
        ps_check_payload = [(lbl_str_t, body_str_t) for key_sha_h, (lbl_str_t, body_str_t) in unique_by_sha.items()]
        self.assertGreaterEqual(len(ps_check_payload), 70, f"Expected wide unique PS1 corpus >=70 scripts, got {len(ps_check_payload)}")
        parse_result = guest_ps_static_parse_check(ps_check_payload)
        self.assertTrue(parse_result["ok"], json.dumps(parse_result)[:4000])
        self.assertEqual(parse_result["checked"], parse_result["expected_checked"])
        self.assertEqual(parse_result["returncode"], 0)
        REHEARSAL_FACTS["unique_guest_ps_scripts_statically_parsed"] = parse_result["checked"]
        REHEARSAL_FACTS["ps_static_parse_all_ok"] = bool(parse_result["ok"])
        REHEARSAL_FACTS["ps_static_parse_error_count"] = int(len(parse_result["error_details"]))

    def test_I02_plans_all_common_metadata_schema_manifest_and_extra_keys_safe(self) -> None:
        variants_all = (
            build_plan_matrix_variants("procmon")
            + build_plan_matrix_variants("ttd")
            + build_plan_matrix_variants("hyperdbg-syscall")
        )
        self.assertGreaterEqual(len(variants_all), 12)
        for one_plan in variants_all:
            self.assertEqual(one_plan["schema_version"], 1)
            self.assertEqual(one_plan["tool"], "ReSyscallTrace.py")
            self.assertTrue(one_plan["dry_run_only"])
            self.assertEqual(one_plan["status"], "pass")
            self.assertTrue(one_plan["ok"])
            self.assertEqual(one_plan["lease_resource"], f"vm:{one_plan['vm_name']}")
            self.assertEqual(one_plan["lease"]["resource"], one_plan["lease_resource"])
            self.assertIn(one_plan["timing_perturbation_risk"], ("low", "medium", "high"))
            self.assertEqual(one_plan["timing_perturbation_risk"], one_plan["timing_perturbation_risk_classification"])
            self.assertIsInstance(one_plan.get("filter_parameters"), dict)
            self.assertIn("duration_s", one_plan["filter_parameters"])
            self.assertIsInstance(one_plan.get("etw_provider_syscall_limit"), str)
            self.assertTrue(one_plan["etw_provider_syscall_limit"].strip())
            self.assertGreaterEqual(len(one_plan["rollback_steps"]), 7)
            self.assertGreaterEqual(len(one_plan["stop_conditions"]), 4)
            self.assertIsInstance(one_plan["warnings"], list)
            self.assertTrue(one_plan["warnings"])
            for s_req_k in ("guest_start_script_text", "guest_verify_script_text", "guest_stop_and_collect_script_text", "guest_bounded_run_script_text"):
                self.assertIsInstance(one_plan[s_req_k], str)
                self.assertTrue(one_plan[s_req_k].strip())
            mlast = one_plan["host_pull_artifact_list"][-1]
            self.assertEqual(mlast["local_name"], "manifest_sha256.json")
            self.assertTrue(mlast["required"])
            names_seen_l = set()
            for p_item in one_plan["host_pull_artifact_list"]:
                ln_s = p_item["local_name"]
                self.assertNotIn(ln_s, names_seen_l)
                names_seen_l.add(ln_s)
                self.assertNotIn("..", ln_s)
                self.assertNotIn("/", ln_s)
                self.assertNotIn("\\", ln_s)
                self.assertIsInstance(p_item["required"], bool)
                self.assertIsInstance(p_item["guest_path"], str)
                self.assertIsInstance(p_item["kind"], str)
                self.assertGreater(len(p_item["kind"]), 2)
            tmpl_files = one_plan["artifact_sha256_manifest_template"]["files"]
            self.assertEqual({x_f["path"] for x_f in tmpl_files}, names_seen_l - {"manifest_sha256.json"})
            for pe_extra_k in (one_plan.get("extra_script_files") or {}):
                self.assertRegex(pe_extra_k, r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,80}$")
                self.assertNotIn("..", pe_extra_k)

    def test_I03_PatchGuard_no_runtime_subprocess_in_module_ast_and_hyperdbg_hook_dataset(self) -> None:
        import ast

        target_src_text = SRT_PATH.read_text(encoding="utf-8")
        tree_ast_obj = ast.parse(target_src_text, filename=str(SRT_PATH))
        for node_ast_o in ast.walk(tree_ast_obj):
            if isinstance(node_ast_o, ast.Name):
                self.assertNotEqual(node_ast_o.id, "subprocess")
            elif isinstance(node_ast_o, ast.Import):
                self.assertNotIn("subprocess", [al_name.name for al_name in node_ast_o.names])
            elif isinstance(node_ast_o, ast.ImportFrom):
                self.assertNotEqual(node_ast_o.module, "subprocess")

    def _run_fallback_self_contained_capability_equivalence(self) -> None:
        # Non-skipping fallback when optional companion test or policy docs are absent in minimal distribution:
        for target_mode_key in ("etw-wpr", "etw-logman", "kd-breakpoints"):
            extra_kw = {"symbols": ["nt!NtCreateFile"]} if target_mode_key == "kd-breakpoints" else {}
            pk = SRT.build_syscall_trace_plan(mode=target_mode_key, experiment_id="minpkg", target_description="self-contained fallback label", **extra_kw)
            self.assertTrue(pk["ok"] and pk["dry_run_only"] and pk["lease_resource"] == "vm:RE-Win11-Lab")
            self.assertEqual(pk["schema_version"], 1)
        st_res = SRT.run_self_test()
        self.assertEqual(st_res["status"], "pass", json.dumps(st_res)[:600])
        self.assertGreaterEqual(st_res["count"], 43)

    def test_I04_unchanged_baseline_Test_ReVmCapabilities_pass_26_in_private_mirror_with_docs(self) -> None:
        doc_specs_mirror_targets = [
            ((".omp/RULES.md", "RULES.md"), ".omp/RULES.md", "rules_doc"),
            ((".omp/skills/vm-lab/SKILL.md", "skills/vm-lab/SKILL.md"), ".omp/skills/vm-lab/SKILL.md", "skill_doc"),
            ((".omp/agents/vm-operator.md", "agents/vm-operator.md"), ".omp/agents/vm-operator.md", "agent_doc"),
        ]
        chosen_policy_sources: dict[str, Path] = {}
        missing_policy_names: list[str] = []
        for rel_opt_tuple, dst_rel_t, label_name_k in doc_specs_mirror_targets:
            found_doc_p = _locate_optional_policy_document(rel_opt_tuple)
            if found_doc_p is None:
                missing_policy_names.append(label_name_k)
            else:
                chosen_policy_sources[dst_rel_t] = found_doc_p

        companion_script_src = _locate_optional_sibling_python("Test-ReVmCapabilities.py")
        rhl_companion_src = _locate_optional_sibling_python("ReHypervisorLab.py", "MRED_TEST_RHL_SOURCE_FILE")
        local_missing_total = len(missing_policy_names)
        if companion_script_src is None:
            local_missing_total += 1
            missing_policy_names.append("Test-ReVmCapabilities.py")
        if rhl_companion_src is None and companion_script_src is not None:
            local_missing_total += 1
            missing_policy_names.append("ReHypervisorLab.py")

        REHEARSAL_FACTS["local_docs_missing"] = local_missing_total
        REHEARSAL_FACTS["localed_docs_missing"] = local_missing_total
        REHEARSAL_FACTS["localized_docs_missing"] = local_missing_total
        REHEARSAL_FACTS["missing_companion_or_policy_items_list"] = missing_policy_names

        test_cap_script_ready = companion_script_src is not None and rhl_companion_src is not None
        if not test_cap_script_ready or missing_policy_names:
            REHEARSAL_FACTS["Test_ReVmCapabilities_mirror_executed"] = False
            REHEARSAL_FACTS["fallback_capability_checks_executed"] = True
            self._run_fallback_self_contained_capability_equivalence()
            return

        with scratch_temp_dir("mirror_full_cap_") as t_root:
            tools_m_dir = t_root / "tools"
            tools_m_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SRT_PATH, tools_m_dir / "ReSyscallTrace.py")
            assert rhl_companion_src is not None and companion_script_src is not None
            shutil.copyfile(rhl_companion_src, tools_m_dir / "ReHypervisorLab.py")
            shutil.copyfile(companion_script_src, tools_m_dir / "Test-ReVmCapabilities.py")
            for rel_dst_path_s, src_doc_file_p in chosen_policy_sources.items():
                dst_doc_fp = t_root / rel_dst_path_s
                dst_doc_fp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src_doc_file_p, dst_doc_fp)
            mirror_test_script = tools_m_dir / "Test-ReVmCapabilities.py"
            expected_adjacent_peer_p = (TOOLS_WORKBENCH_ROOT / "Test-ReVmCapabilities.py").resolve()
            if expected_adjacent_peer_p.is_file():
                self.assertEqual(Path(companion_script_src).resolve(), expected_adjacent_peer_p)
            cp_m = run_python_script(mirror_test_script, [], cwd_dir=t_root, timeout_s=180)
            self.assertEqual(cp_m.returncode, 0, cp_m.stdout[-1500:] + cp_m.stderr[-1500:])
            self.assertIn("Ran 26 tests", cp_m.stderr)
            self.assertIn("OK", cp_m.stderr)
            self.assertNotIn("FAILED", cp_m.stderr)
            json_last_lines = [ln_s for ln_s in cp_m.stdout.splitlines() if ln_s.strip().startswith("{")]
            self.assertTrue(json_last_lines)
            last_json_obj = json.loads(json_last_lines[-1])
            self.assertEqual(last_json_obj["count"], 26)
            self.assertEqual(last_json_obj["passed"], 26)
            self.assertEqual(last_json_obj["status"], "pass")
            REHEARSAL_FACTS["unchanged_Test_ReVmCapabilities_mirror_passed"] = int(last_json_obj["passed"])
            REHEARSAL_FACTS["unchanged_Test_ReVmCapabilities_mirror_count"] = int(last_json_obj["count"])
            REHEARSAL_FACTS["Test_ReVmCapabilities_mirror_executed"] = True


def build_plan_matrix_variants(mode_arg: str) -> list[dict[str, Any]]:
    out_plans: list[dict[str, Any]] = []
    if mode_arg == "procmon":
        out_plans.append(SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pm_m1", target_description="pm m", duration_s=12))
        out_plans.append(SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pm_m2", target_description="pm m", process_name="target.exe", duration_s=45, extra_options={"procmon_load_config": r"D:\lab\filters\custom.pmc", "procmon_profiling": False}))
        out_plans.append(SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pm_m3", target_description="pm m", guest_output_dir=r"E:\lab\guest_captures\case_pm_3", extra_options={"procmon_xml_stacks": False, "procmon_command_timeout_s": 10, "procmon_terminate_poll_s": 5}))
        out_plans.append(SRT.build_syscall_trace_plan(mode="procmon", experiment_id="pm_m4", target_description="pm m", extra_options={"procmon_exe": r"F:\lab\tools\Procmon.exe"}))
    elif mode_arg == "ttd":
        out_plans.append(SRT.build_syscall_trace_plan(mode="ttd", experiment_id="td_m1", target_description="t launch", process_name="notepad.exe", duration_s=10))
        out_plans.append(SRT.build_syscall_trace_plan(mode="ttd", experiment_id="td_m2", target_description="t launch args", extra_options={"target_executable": r"D:\lab\bench\target_app.exe", "target_arguments": ["-c", "abc", r"C:\lab"], "ttd_ring_buffer": True, "ttd_module_filters": ["kernel32.dll", "Advapi32.dll"], "ttd_max_file_mb": 10}))
        run_build_matrix_ttd_extra_cases(out_plans)
    elif mode_arg in ("hyperdbg-syscall", "hyperdbg"):
        run_build_matrix_hdb_extra_cases(mode_arg, out_plans)
    tag_safe = "".join(ch_u for ch_u in mode_arg.lower() if ("a" <= ch_u <= "z"))[:12]
    for extra_variant_i in range(10, 16):
        exp_ident = ("mx" + tag_safe + str(extra_variant_i))[:60]
        od_extra = "C:\\lab\\traces\\matrix_" + tag_safe + "_" + str(extra_variant_i)
        dur_extra = 30 + extra_variant_i
        if mode_arg == "procmon":
            ex_extra = {"procmon_command_timeout_s": 20 + extra_variant_i, "procmon_terminate_poll_s": 6 + extra_variant_i, "procmon_xml_stacks": (extra_variant_i % 2 == 0)}
        elif mode_arg == "ttd":
            ex_extra = {"target_executable": f"C:\\lab\\target\\app{extra_variant_i}.exe", "ttd_max_file_mb": 20 + extra_variant_i, "ttd_break_specs": [f"ntdll!BootQueryEntryPointRoutine{extra_variant_i}"], "ttd_max_replay_nav_steps": 1 + (extra_variant_i % 4)}
        else:
            ex_extra = {"hyperdbg_syscall_number": f"{extra_variant_i:x}", "hyperdbg_target_pid": f"{0x200 + extra_variant_i:x}", "hyperdbg_imm": ("no" if extra_variant_i % 2 else "yes")}
        out_plans.append(SRT.build_syscall_trace_plan(
            mode=mode_arg, experiment_id=exp_ident, target_description="matrix script breadth label " + tag_safe,
            duration_s=dur_extra, guest_output_dir=od_extra, extra_options=ex_extra,
        ))
    return out_plans


class DeterministicBuilderTests(unittest.TestCase):
    def _external_builder_candidates(self) -> tuple[Path | None, Path | None]:
        b_env = os.environ.get("MRED_TEST_BUILDER_FILE")
        possible_scripts = ([Path(b_env).resolve()] if b_env else []) + [HERE_DIR / "build_extended_rehearsal.py"]
        for b_c in possible_scripts:
            if b_c.is_file() and (b_c.resolve().parent / "extension_payload.py").is_file():
                return b_c.resolve(), (b_c.resolve().parent / "extension_payload.py").resolve()
        return None, None

    def test_DB01_builder_deterministic_hash_twice_and_source_unmodified_and_out_free_of_side_effects(self) -> None:
        mod_src_bytes = SRT_PATH.read_bytes()
        mod_sha_before = hashlib.sha256(mod_src_bytes).hexdigest()
        ast_dump_1 = ast.dump(ast.parse(mod_src_bytes.decode("utf-8")), include_attributes=False)
        ast_dump_2 = ast.dump(ast.parse(mod_src_bytes.decode("utf-8")), include_attributes=False)
        self.assertEqual(ast_dump_1, ast_dump_2)
        compile(mod_src_bytes.decode("utf-8"), str(SRT_PATH), "exec")
        compile(mod_src_bytes.decode("utf-8"), str(SRT_PATH), "exec")

        selftest_a = SRT.run_self_test()
        selftest_b = SRT.run_self_test()
        self.assertEqual(selftest_a["status"], "pass")
        self.assertEqual(selftest_b["status"], "pass")
        self.assertEqual(selftest_a["count"], selftest_b["count"])

        with scratch_temp_dir("module_copy_det1_") as d_one, scratch_temp_dir("module_copy_det2_") as d_two:
            c_module_1 = d_one / "RuntimeCopyOne.py"
            c_module_2 = d_two / "RuntimeCopyTwo.py"
            shutil.copyfile(SRT_PATH, c_module_1)
            shutil.copyfile(SRT_PATH, c_module_2)
            s_run_1 = run_python_script(c_module_1, ["--self-test"], cwd_dir=d_one)
            s_run_2 = run_python_script(c_module_2, ["--self-test"], cwd_dir=d_two)
            self.assertEqual(s_run_1.returncode, 0)
            self.assertEqual(s_run_2.returncode, 0)
            j_s1 = json.loads(s_run_1.stdout)
            j_s2 = json.loads(s_run_2.stdout)
            self.assertEqual(j_s1["count"], j_s2["count"])
            self.assertEqual(j_s1["status"], "pass")
            self.assertEqual(sorted(x_p.name for x_p in d_one.iterdir()), [c_module_1.name])
            self.assertEqual(sorted(x_p.name for x_p in d_two.iterdir()), [c_module_2.name])

        builder_p, _pay_p = self._external_builder_candidates()
        if builder_p is not None:
            # Already-extended module must be refused as source input (never double-appended in place):
            with scratch_temp_dir("builder_refused_in_") as td_rb:
                dest_refused = td_rb / "would_not_exist_double_apply.py"
                cp_db_rule = run_python_script(builder_p, ["--source", str(SRT_PATH), "--out", str(dest_refused), "--json"], cwd_dir=td_rb)
                self.assertEqual(cp_db_rule.returncode, 2)
                j_refuse_d = json.loads(cp_db_rule.stdout)
                self.assertFalse(j_refuse_d["ok"])
                self.assertFalse(dest_refused.exists())
                self.assertNotIn("Traceback", cp_db_rule.stderr)

            orig_src_env = os.environ.get("MRED_TEST_ORIGINAL_SRT_SOURCE")
            if orig_src_env and Path(orig_src_env).is_file():
                orig_read_only_p = Path(orig_src_env).resolve()
                orig_bytes_b = orig_read_only_p.read_bytes()
                orig_sha_b = hashlib.sha256(orig_bytes_b).hexdigest()
                with scratch_temp_dir("orig_builder_pair_det_") as td_build_pair:
                    b_out_1 = td_build_pair / "build_once.py"
                    b_out_2 = td_build_pair / "build_twice.py"
                    rb1 = run_python_script(builder_p, ["--source", str(orig_read_only_p), "--out", str(b_out_1), "--json"], cwd_dir=td_build_pair)
                    rb2 = run_python_script(builder_p, ["--source", str(orig_read_only_p), "--out", str(b_out_2), "--json"], cwd_dir=td_build_pair)
                    self.assertEqual(rb1.returncode, 0, rb1.stdout[:800])
                    self.assertEqual(rb2.returncode, 0, rb2.stdout[:800])
                    self.assertEqual(b_out_1.read_bytes(), b_out_2.read_bytes())
                    self.assertEqual(json.loads(rb1.stdout)["output_sha256"], json.loads(rb2.stdout)["output_sha256"])
                    self.assertEqual(hashlib.sha256(orig_read_only_p.read_bytes()).hexdigest(), orig_sha_b)

        self.assertEqual(hashlib.sha256(SRT_PATH.read_bytes()).hexdigest(), mod_sha_before)
        self.assertEqual(SRT_PATH.read_bytes(), mod_src_bytes)

    def test_DB02_builder_anchor_zero_and_duplicate_anchor_corrupt_sources_fail_closed_no_output_and_double_apply_refused(self) -> None:
        original_mode_alias_block = """MODE_ALIASES = {
    "etw-wpr": "etw-wpr",
    "wpr": "etw-wpr",
    "etw-logman": "etw-logman",
    "logman": "etw-logman",
    "kd-breakpoints": "kd-breakpoints",
    "kd": "kd-breakpoints",
}"""
        synthetic_anchor_zero_src = "# anchor-zero test input with missing exact MODE_ALIASES default block\nMODE_ALIASES_UNEXPECTED = {}\n"
        synthetic_anchor_dup_src = original_mode_alias_block + "\n\n" + original_mode_alias_block + "\n"

        builder_p, _payload_p_check = self._external_builder_candidates()
        with scratch_temp_dir("dbler_anchor_pkg_") as td_a:
            if builder_p is not None:
                for label_s_pair, body_src_pair in (("zero_anchor", synthetic_anchor_zero_src), ("dup_anchor", synthetic_anchor_dup_src)):
                    src_in_f = td_a / f"{label_s_pair}_in.py"
                    out_target_f = td_a / f"{label_s_pair}_never_created_out.py"
                    src_in_f.write_text(body_src_pair, encoding="utf-8", newline="\n")
                    cp_ref = run_python_script(builder_p, ["--source", str(src_in_f), "--out", str(out_target_f), "--json"], cwd_dir=td_a)
                    self.assertEqual(cp_ref.returncode, 2, f"{label_s_pair}: builder must refuse bad anchor count 0 or 2, stdout={cp_ref.stdout[:500]}")
                    self.assertFalse(out_target_f.exists(), f"{label_s_pair}: partial output file must never be produced on refusal")
                    j_r_err = json.loads(cp_ref.stdout)
                    self.assertFalse(j_r_err["ok"])
                    self.assertEqual(j_r_err["status"], "error")

                src_same_f = td_a / "in_place_source_target.py"
                src_same_f.write_text(synthetic_anchor_dup_src, encoding="utf-8", newline="\n")
                same_sha_pre = sha256_hex_of_file(src_same_f)
                cp_same_path = run_python_script(builder_p, ["--source", str(src_same_f), "--out", str(src_same_f), "--json"], cwd_dir=td_a)
                self.assertEqual(cp_same_path.returncode, 2)
                self.assertFalse(json.loads(cp_same_path.stdout)["ok"])
                self.assertEqual(sha256_hex_of_file(src_same_f), same_sha_pre)

            # Independent pure CLI output-side fail-closed guarantee on module-under-test (no tools writes):
            parsed_target_would_exist = td_a / "never_created_plan_receipt.json"
            rc_neg_card, j_neg_card, se_neg_card = run_srt_cli([
                "plan", "--mode", "procmon", "--experiment-id", "bad; id_emit", "--target", "bad injection pair",
                "--out", str(parsed_target_would_exist),
            ])
            self.assertEqual(rc_neg_card, 2)
            self.assertEqual(j_neg_card["status"], "error")
            self.assertTrue(j_neg_card["rejected"])
            self.assertNotIn("Traceback", se_neg_card)
            self.assertFalse(parsed_target_would_exist.exists(), "Planner refusal with bad input must never emit --out file into target path")

    def test_DB03_test_suite_minimum_case_count_self_invariant(self) -> None:
        self.assertGreaterEqual(len(self._get_tests_in_this_module()), 42)

    def _get_tests_in_this_module(self) -> list[str]:
        names_found: list[str] = []
        g_map = globals()
        for k_c, v_c in g_map.items():
            if isinstance(v_c, type) and issubclass(v_c, unittest.TestCase) and v_c is not unittest.TestCase:
                for attr_name in dir(v_c):
                    if attr_name.startswith("test_") and callable(getattr(v_c, attr_name)):
                        names_found.append(f"{v_c.__name__}.{attr_name}")
        return names_found


def cleanup_local_dir_if_exists(target_p: Path) -> None:
    if target_p.is_dir():
        import shutil

        shutil.rmtree(target_p)


def run_build_matrix_ttd_extra_cases(out_collect: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out_collect.append(SRT.build_syscall_trace_plan(mode="ttd", experiment_id="td_m3", target_description="t attach pid", extra_options={"ttd_operation": "attach", "target_pid": 618, "pull_binary_trace": True}))
    out_collect.append(SRT.build_syscall_trace_plan(mode="ttd", experiment_id="td_m4", target_description="t attach pname", process_name="firefox", extra_options={"ttd_operation": "attach", "ttd_break_specs": "ntdll!NtReadFile, 0x7ff80000", "ttd_scan_address_hex": "0x7ffe00010000", "ttd_scan_size_bytes": 256, "ttd_max_replay_nav_steps": 3}))
    return out_collect


def run_build_matrix_hdb_extra_cases(mode_arg: str, out_collect: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out_collect.append(SRT.build_syscall_trace_plan(mode=mode_arg, experiment_id="hd_m1", target_description="hd single", extra_options={"hyperdbg_syscall_number": "0x33"}))
    out_collect.append(SRT.build_syscall_trace_plan(mode=mode_arg, experiment_id="hd_m2", target_description="hd pair", extra_options={"hyperdbg_syscall_number": "55", "hyperdbg_target_pid": "4F0", "hyperdbg_imm": "no", "hyperdbg_event_numbers": "0,7,f"}))
    out_collect.append(SRT.build_syscall_trace_plan(mode=mode_arg, experiment_id="hd_m3", target_description="hd hide", extra_options={"hyperdbg_syscall_number": "77", "include_hyperdbg_transparent_mode": True}))
    out_collect.append(SRT.build_syscall_trace_plan(mode=mode_arg, experiment_id="hd_m4", target_description="hd all scope", allow_broad=True, extra_options={"hyperdbg_target_pid": "all", "allow_hyperdbg_clear_all_events": True}))
    return out_collect


class PortableStageKitTests(unittest.TestCase):
    def test_PRT41_test_runner_source_has_no_hardcoded_workbench_paths_or_scratch_paths(self) -> None:
        runner_file_p = Path(__file__).resolve()
        runner_src_raw = runner_file_p.read_text(encoding="utf-8")
        tree_ast_test = ast.parse(runner_src_raw, filename=str(runner_file_p))
        forbidden_frag_marker_a = ("F:" + "/" + "Projects" + "/" + "ReverseEngineerWork") + "flow"
        forbidden_frag_marker_b = "workflow" + "-fork-scratch" + "/subdelegates"
        self.assertNotIn(forbidden_frag_marker_a, runner_src_raw)
        self.assertNotIn(forbidden_frag_marker_b, runner_src_raw)
        for node_c in ast.walk(tree_ast_test):
            if isinstance(node_c, ast.Constant) and isinstance(node_c.value, str):
                norm_lit = node_c.value.replace("\\", "/")
                self.assertNotIn(forbidden_frag_marker_a, norm_lit)
                self.assertNotIn(forbidden_frag_marker_b, norm_lit)
        self.assertEqual(Path(module_under_test).resolve(), SRT_PATH)
        self.assertEqual(SRT_PATH.parent, TOOLS_WORKBENCH_ROOT)
        # When no explicit env override is used in this process, sibling ReSyscallTrace.py takes precedence whenever present:
        if not (_env_module_arg or "").strip():
            if (HERE_DIR / "ReSyscallTrace.py").is_file():
                self.assertEqual(MODULE_SELECTION_MODE_REASON, "sibling_priority_ReSyscallTrace.py")
                self.assertEqual(SRT_PATH.name, "ReSyscallTrace.py")
            else:
                self.assertEqual(MODULE_SELECTION_MODE_REASON, "sibling_fallback_ReSyscallTrace_ext.py")
                self.assertEqual(SRT_PATH.name, "ReSyscallTrace_ext.py")
        self.assertIn("ReSyscallTrace", SRT_PATH.name)
        REHEARSAL_FACTS["runner_source_no_hardcoded_workbench_paths_verified"] = True

    def test_PRT42_staged_module_directory_prefers_named_ReSyscallTrace_over_ext_and_env(self) -> None:
        with scratch_temp_dir("staged_pkg_select_") as stage_root:
            tools_stage_dir = stage_root / "tools"
            tools_stage_dir.mkdir(parents=True, exist_ok=True)
            named_p = tools_stage_dir / "ReSyscallTrace.py"
            ext_decoy_p = tools_stage_dir / "ReSyscallTrace_ext.py"
            override_custom_p = stage_root / "ExplicitEnvModuleTarget.py"
            shutil.copyfile(SRT_PATH, named_p)
            ext_decoy_p.write_text("MRED_DECOY_EXT_MODULE = True\n", encoding="utf-8")
            override_custom_p.write_text("MRED_SENTINEL_OVERRIDE = 'explicit'\n", encoding="utf-8")

            chosen_default_first = choose_module_under_test_path(tools_stage_dir, None)
            self.assertEqual(chosen_default_first, named_p.resolve())
            self.assertEqual(chosen_default_first.name, "ReSyscallTrace.py")
            self.assertEqual(chosen_default_first.parent.name, "tools")

            chosen_env_win = choose_module_under_test_path(tools_stage_dir, str(override_custom_p))
            self.assertEqual(chosen_env_win, override_custom_p.resolve())

            named_p.unlink()
            chosen_ext_fallback = choose_module_under_test_path(tools_stage_dir, None)
            self.assertEqual(chosen_ext_fallback, ext_decoy_p.resolve())
            self.assertEqual(chosen_ext_fallback.name, "ReSyscallTrace_ext.py")
            REHEARSAL_FACTS["selection_priority_triplet_verified"] = True

    def test_PRT43_module_tools_dir_inventory_unchanged_and_temp_contexts_all_cleaned(self) -> None:
        self.assertTrue(TOOLS_WORKBENCH_ROOT.is_dir())
        now_file_inventory = _files_inventory_in_folder(TOOLS_WORKBENCH_ROOT)
        self.assertEqual(now_file_inventory, TOOLS_FILE_INVENTORY_AT_IMPORT, "tools/ sibling file set or file bytes changed during tests")
        now_subdir_names = sorted(csub.name for csub in TOOLS_WORKBENCH_ROOT.iterdir() if csub.is_dir())
        self.assertEqual(now_subdir_names, TOOLS_SUBDIRS_AT_IMPORT, "Subdirectory list in tools folder changed (e.g. __pycache__ created!)")
        created_pyc_files = [str(p_search) for p_search in TOOLS_WORKBENCH_ROOT.glob("*.pyc")]
        self.assertEqual(created_pyc_files, [])
        leftover_temp_context_paths = [tracked_p for tracked_p in USED_TEMP_DIRECTORIES if Path(tracked_p).exists()]
        self.assertEqual(leftover_temp_context_paths, [])
        REHEARSAL_FACTS["temp_context_directories_created_and_cleaned_count"] = len(USED_TEMP_DIRECTORIES)
        REHEARSAL_FACTS["tools_module_staging_dir_file_inventory_before_after_equal"] = True


class _CountingResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions: bool, verbosity: int) -> None:
        super().__init__(stream, descriptions, verbosity)
        self.seen_method_names: list[str] = []
        self.success_test_ids: list[str] = []

    def startTest(self, test: unittest.TestCase) -> None:
        self.seen_method_names.append(test.id())
        super().startTest(test)

    def addSuccess(self, test: unittest.TestCase) -> None:
        self.success_test_ids.append(test.id())
        super().addSuccess(test)


class _CountingRunner(unittest.TextTestRunner):
    resultclass = _CountingResult


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    captured_stream_buffer = io.StringIO()
    runner_obj = _CountingRunner(stream=captured_stream_buffer, descriptions=False, verbosity=1)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        test_result_obj = runner_obj.run(suite)
    seen_names_ordered = list(getattr(test_result_obj, "seen_method_names", []))
    fail_pairs = test_result_obj.failures + test_result_obj.errors
    fail_dicts = []
    for t_obj, tb_text_s in fail_pairs:
        last_t = str(t_obj)
        tail_lines_t = [ln.strip() for ln in tb_text_s.strip().splitlines() if ln.strip()]
        short_err = " | ".join(tail_lines_t[-4:])[:800] if tail_lines_t else "unknown test failure"
        fail_dicts.append({"name": last_t, "error": short_err})

    total_run_count = int(test_result_obj.testsRun)
    failed_or_error_count = len(fail_dicts)
    skipped_count_from_unittest = len(list(getattr(test_result_obj, "skipped", [])))
    passed_intrinsic_count = total_run_count - failed_or_error_count - skipped_count_from_unittest
    seen_names_consistent = (len(seen_names_ordered) == total_run_count)
    cleanup_verified_all_tempdirs = all(not Path(used_t_p).exists() for used_t_p in USED_TEMP_DIRECTORIES)
    tools_file_inventory_clean_end = (_files_inventory_in_folder(TOOLS_WORKBENCH_ROOT) == TOOLS_FILE_INVENTORY_AT_IMPORT)

    all_ok_status = bool(
        test_result_obj.wasSuccessful()
        and total_run_count >= 42
        and failed_or_error_count == 0
        and skipped_count_from_unittest == 0
        and passed_intrinsic_count == total_run_count
        and seen_names_consistent
    )
    summary_json_obj = {
        "status": "pass" if all_ok_status else "fail",
        "count": total_run_count,
        "passed": passed_intrinsic_count,
        "skipped": skipped_count_from_unittest,
        "tests": seen_names_ordered,
        "failures": fail_dicts,
        "metadata": {
            "module_under_test_path": str(SRT_PATH.resolve()),
            "module_under_test_filename": SRT_PATH.name,
            "module_selection_mode": MODULE_SELECTION_MODE_REASON,
            "module_under_test_suffix_is_prod_py_and_exists": (SRT_PATH.name == "ReSyscallTrace.py"),
            "module_under_test_sha256": _sha256_of_bytes_file(SRT_PATH),
            "tools_workbench_root": str(TOOLS_WORKBENCH_ROOT.resolve()),
            "workbench_root": str(WORKBENCH_ROOT.resolve()),
            "MRED_WORKBENCH_ROOT_env_present": bool(os.environ.get("MRED_WORKBENCH_ROOT")),
            "local_docs_missing": int(REHEARSAL_FACTS.get("local_docs_missing", 0)),
            "localed_docs_missing": int(REHEARSAL_FACTS.get("localed_docs_missing", REHEARSAL_FACTS.get("local_docs_missing", 0))),
            "missing_companion_or_policy_items_list": list(REHEARSAL_FACTS.get("missing_companion_or_policy_items_list", [])),
            "Test_ReVmCapabilities_mirror_executed": bool(REHEARSAL_FACTS.get("Test_ReVmCapabilities_mirror_executed", False)),
            "Test_ReVmCapabilities_mirror_passed": int(REHEARSAL_FACTS.get("unchanged_Test_ReVmCapabilities_mirror_passed", 0)),
            "unchanged_Test_ReVmCapabilities_mirror_count": int(REHEARSAL_FACTS.get("unchanged_Test_ReVmCapabilities_mirror_count", 0)),
            "ps_unique_scripts_statically_parsed": int(REHEARSAL_FACTS.get("unique_guest_ps_scripts_statically_parsed", 0)),
            "ps_static_parse_error_count": int(REHEARSAL_FACTS.get("ps_static_parse_error_count", -1)),
            "extended_self_test_count": int(REHEARSAL_FACTS.get("extended_self_test_count", 0)),
            "temp_directory_contexts_tracked_total": len(USED_TEMP_DIRECTORIES),
            "temp_directory_context_leftovers_on_disk_count": sum(1 for used_p in USED_TEMP_DIRECTORIES if Path(used_p).exists()),
            "all_temp_directory_contexts_cleaned_up": bool(cleanup_verified_all_tempdirs),
            "tools_file_inventory_before_after_identical": bool(tools_file_inventory_clean_end),
            "tools_pycache_dir_present": bool((TOOLS_WORKBENCH_ROOT / "__pycache__").exists()),
            "process_global_TEMP_environment_unmutated": (os.environ.get("TEMP") == INITIAL_PROCESS_TEMP_ENV and os.environ.get("TMP") == INITIAL_PROCESS_TMP_ENV),
            "skipped_tests_count": skipped_count_from_unittest,
            "skipped_test_details": [str(sk_pair[0]) + ":" + str(sk_pair[1]) for sk_pair in test_result_obj.skipped],
            "runner_source_zero_hardcoded_workbench_paths_passed": bool(REHEARSAL_FACTS.get("runner_source_no_hardcoded_workbench_paths_verified", False)),
        },
    }
    # Mathematical self-consistency assertions IMMEDIATELY before json.dumps formatting:
    event_success_notifications = len(getattr(test_result_obj, "success_test_ids", []))
    assert isinstance(skipped_count_from_unittest, int) and summary_json_obj["skipped"] == skipped_count_from_unittest
    assert isinstance(passed_intrinsic_count, int) and summary_json_obj["passed"] == passed_intrinsic_count
    assert failed_or_error_count == len(summary_json_obj["failures"])
    assert event_success_notifications == passed_intrinsic_count, f"Event success notifications {event_success_notifications} != derived {passed_intrinsic_count}"
    assert passed_intrinsic_count + failed_or_error_count + skipped_count_from_unittest == total_run_count, f"Equation broken: passed={passed_intrinsic_count} failed={failed_or_error_count} skipped={skipped_count_from_unittest} total={total_run_count}"
    assert len(summary_json_obj["tests"]) == total_run_count, f"len(tests)={len(summary_json_obj['tests'])} != count={total_run_count}"
    expected_status_from_cases = "pass" if (failed_or_error_count == 0 and skipped_count_from_unittest == 0 and total_run_count >= 40 and seen_names_consistent) else "fail"
    assert summary_json_obj["status"] == expected_status_from_cases, f"Status mismatch: {summary_json_obj['status']} != {expected_status_from_cases}"

    facts_out_env_str = os.environ.get("MRED_SYSCALL_PORTABLE_FACTS_OUT")
    if facts_out_env_str:
        facts_file_p = Path(facts_out_env_str).resolve()
        facts_file_p.write_text(json.dumps(summary_json_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    sys.stdout.write(json.dumps(summary_json_obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    status_is_ok = (summary_json_obj["status"] == "pass")
    exact_accounting_ok = (passed_intrinsic_count + failed_or_error_count + skipped_count_from_unittest == total_run_count)
    return 0 if (status_is_ok and failed_or_error_count == 0 and exact_accounting_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
