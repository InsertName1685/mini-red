#!/usr/bin/env python3
"""Deterministic offline unittest tests for ReSyscallTrace.py and ReHypervisorLab.py.

Strict offline only: never runs VMs, Hyper-V cmdlets, VMware tools, bcdedit, or MCP tools.
All filesystem fixtures live only under tempfile.TemporaryDirectory.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
for _p in (str(TOOLS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ReSyscallTrace as SRT  # noqa: E402
import ReHypervisorLab as RHL  # noqa: E402

SRT_PATH = TOOLS_DIR / "ReSyscallTrace.py"
RHL_PATH = TOOLS_DIR / "ReHypervisorLab.py"
BT = chr(96)


def run_cli(script: Path, *args: object, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    cmd: list[str] = [sys.executable, "-B", str(script)]
    for a in args:
        cmd.append(str(a))
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def current_rss_bytes() -> int:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        pmc = ProcessMemoryCounters()
        pmc.cb = ctypes.sizeof(ProcessMemoryCounters)
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return int(pmc.WorkingSetSize)
    import resource

    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


def make_sha_manifest_for(paths: list[Path]) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for fp in paths:
        raw = fp.read_bytes()
        entries.append({
            "path": fp.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "required": True,
        })
    return {"schema_version": 1, "algorithm": "SHA-256", "files": entries}


class TracePlanTests(unittest.TestCase):
    def test_plan_contract_across_etw_wpr_etw_logman_and_kd(self) -> None:
        modes: list[str] = ["etw-wpr", "etw-logman", "kd-breakpoints"]
        for mode in modes:
            with self.subTest(mode=mode):
                sym_kw: list[str] | None = None
                if mode == "kd-breakpoints":
                    sym_kw = ["nt!NtCreateFile", "nt!NtOpenFile"]
                p = SRT.build_syscall_trace_plan(
                    mode=mode, experiment_id="exp01", target_description="operator label",
                    vm_name="LabVM-Alpha", duration_s=20, symbols=sym_kw,
                )
                self.assertEqual(p["experiment_id"], "exp01")
                self.assertEqual(p["target_description"], "operator label")
                self.assertEqual(p["vm_name"], "LabVM-Alpha")
                self.assertEqual(p["lease_resource"], "vm:LabVM-Alpha")
                self.assertEqual(p["mode"], mode)
                self.assertIsInstance(p["filter_parameters"], dict)
                self.assertIn(p["timing_perturbation_risk"], ("low", "medium", "high"))
                self.assertGreater(len(p["warnings"]), 0)
                w_low = " ".join(p["warnings"]).lower()
                self.assertIn("rdtsc", w_low)
                for field_name in (
                    "guest_start_script_text", "guest_verify_script_text", "guest_stop_and_collect_script_text",
                    "host_pull_artifact_list", "rollback_steps", "stop_conditions", "artifact_sha256_manifest_template",
                ):
                    self.assertIn(field_name, p)
                self.assertTrue(p["guest_start_script_text"])
                self.assertTrue(p["guest_verify_script_text"])
                self.assertTrue(p["guest_stop_and_collect_script_text"])
                self.assertTrue(p["host_pull_artifact_list"])
                self.assertTrue(p["rollback_steps"])
                self.assertTrue(p["stop_conditions"])
                self.assertEqual(p["guest_output_dir"], r"C:\lab\traces\exp01")

    def test_etw_scripts_have_bounded_buffers_status_and_rollback_trace_absence(self) -> None:
        p_lm = SRT.build_syscall_trace_plan(
            mode="etw-logman", experiment_id="lm01", target_description="etw label", duration_s=15, export_format="csv",
        )
        st = p_lm["guest_start_script_text"]
        sp = p_lm["guest_stop_and_collect_script_text"]
        self.assertIn("'-ets'", st)
        self.assertNotIn("& logman start $SessionName -ets", st)
        self.assertIn("-bs", st)
        self.assertIn("-nb", st)
        self.assertIn("-max", st)
        self.assertIn("256", st)
        self.assertIn("logman stop $SessionName -ets", sp)
        self.assertNotIn("& logman delete", sp)
        self.assertIn("tracerpt", sp)
        self.assertIn("-of CSV", sp)
        self.assertIn("exit 3", sp)
        self.assertIn("exit 3", p_lm["guest_bounded_run_script_text"])
        self.assertIn("$EtwTraceOk", sp)
        rb_join = "\n".join(p_lm["rollback_steps"])
        self.assertIn("stop trace recording", rb_join.lower())
        self.assertIn("absent", rb_join.lower())
        self.assertIn("finally", rb_join)
        self.assertIn("re_memory.py", rb_join)
        self.assertIn("while ((Get-Date) -lt $OurDeadline)", p_lm["guest_bounded_run_script_text"])
        self.assertIn("finally", p_lm["guest_bounded_run_script_text"])

        p_wpr = SRT.build_syscall_trace_plan(
            mode="etw-wpr", experiment_id="wpr01", target_description="wpr label",
            duration_s=20, wpr_profiles=["CPU", "FileIO", "Networking"], export_format="xml",
        )
        wst = p_wpr["guest_start_script_text"]
        wsp = p_wpr["guest_stop_and_collect_script_text"]
        self.assertIn("wpr", wst)
        self.assertIn("-start", wst)
        self.assertIn("CPU", wst)
        self.assertIn("FileIO", wst)
        self.assertIn("-filemode", wst)
        self.assertIn("wpr -stop", wsp)
        self.assertIn("wpr -status", wsp)
        self.assertIn("tracerpt", wsp)
        self.assertIn("-of XML", wsp)
        self.assertIn("provider", (" ".join(p_wpr["warnings"]) + SRT.ETW_SYSCALL_LIMITATION_TEXT).lower())

    def test_kd_symbol_regex_and_script_injection_refusals(self) -> None:
        valid_items = ["nt!NtCreateFile", "nt!_ZwQueryValueKey", "win32k!NtUserCallOneParam", "nt!Foo?$Bar@Baz"]
        for s in valid_items:
            p = SRT.build_syscall_trace_plan(
                mode="kd-breakpoints", experiment_id="symok", target_description="t", symbols=[s],
            )
            self.assertIn("bp " + s + " ", p["kd_breakpoint_script_text"])
            self.assertIn("; g", p["kd_breakpoint_script_text"])
            self.assertIn("bc *", p["kd_stop_script_text"])
            self.assertIn(".logclose", p["kd_stop_script_text"])
            self.assertIn("qd", p["kd_stop_script_text"])
            self.assertLess(p["kd_stop_script_text"].index("bc *"), p["kd_stop_script_text"].index("qd"))

        bad_lazy = [
            "nt!NtCreateFile; bc *", "nt!NtCreateFile&&g", "nt!NtCreateFile|whoami",
            "nt!NtCreateFile\"g", BT + "nt!NtCreateFile", "NtCreateFile", "nt!Nt CreateFile", "nt!*.dll",
        ]
        for bad in bad_lazy:
            with self.subTest(bad=bad):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_symbol(bad, allow_broad=True)

        # Broad unselected scopes refused (kd wildcard broad)
        with self.assertRaises(SRT.SafetyGateError):
            SRT.validate_symbol("nt!*", allow_broad=False)
        # Blanket module!* remains refused even when broad flag is passed
        with self.assertRaises(SRT.SafetyGateError):
            SRT.validate_symbol("nt!*", allow_broad=True)

    def test_broad_provider_and_experiment_id_and_guest_output_path_gates(self) -> None:
        for bad_id in ("", "bad id", "semi;id", "dot..dot", "dir/id", "back\\d"):
            with self.subTest(exp_id=bad_id):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_experiment_id(bad_id)
        for bad_dir in (r"C:\Windows\Temp", r"C:\lab\has space", r"C:\lab\foo;evil", r"C:\lab\$(cmd)", r"D:\outside\foo"):
            with self.subTest(guest_dir=bad_dir):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_guest_output_dir(bad_dir)
        with self.assertRaises(SRT.SafetyGateError) as cm_prov:
            SRT.resolve_etw_providers(providers=["*"], etw_groups=None)
        self.assertEqual(cm_prov.exception.reason, "broad_trace_requires_allow_broad")

        # Narrow provider scope still works with strict grammar
        provider_list, _groups = SRT.resolve_etw_providers(
            providers=[SRT.ETW_PROVIDER_GROUPS["file"]["provider"], SRT.ETW_PROVIDER_GROUPS["registry"]["provider"]],
            etw_groups=None,
        )
        self.assertEqual(len(provider_list), 2)

    def test_duration_bounds_and_long_duration_explicit_override(self) -> None:
        p_default = SRT.build_syscall_trace_plan (
            mode="etw-wpr", experiment_id="defs", target_description="t",
        )
        self.assertLessEqual(p_default["duration_s"], 3600)
        self.assertGreaterEqual(p_default["duration_s"], 1)
        for bad_d in (0, -5, 3601, 90000):
            with self.subTest(bad_dur=bad_d):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_duration(bad_d, allow_long_duration=False)
        p_long = SRT.build_syscall_trace_plan (
            mode="etw-wpr", experiment_id="longok", target_description="t",
            duration_s=5400, allow_long_duration=True,
        )
        self.assertEqual(p_long["duration_s"], 5400)
        with self.assertRaises(SRT.SafetyGateError):
            SRT.validate_duration(86401, allow_long_duration=True)

        cli_bad = run_cli(SRT_PATH, "plan", "--mode", "etw-wpr", "--experiment-id", "e1", "--target", "t", "--duration-s", "99999")
        self.assertEqual(cli_bad.returncode, 2)
        j_err = json.loads(cli_bad.stdout)
        self.assertTrue(j_err["rejected"])
        self.assertEqual(j_err["status"], "error")
        self.assertNotIn("Traceback", cli_bad.stderr)

    def test_kd_count_cap_64_and_large_set_flag(self) -> None:
        s65 = []
        for i in range(65):
            s65.append(f"nt!NtFakeTraceING_{i}")
        with self.assertRaises(SRT.SafetyGateError) as cm:
            SRT.build_syscall_trace_plan(
                mode="kd-breakpoints", experiment_id="cap65", target_description="t", symbols=s65,
            )
        self.assertEqual(cm.exception.reason, "kd_symbol_cap_exceeded")
        p65 = SRT.build_syscall_trace_plan(
            mode="kd-breakpoints", experiment_id="cap65", target_description="t", symbols=s65, allow_large_set=True,
        )
        self.assertEqual(len(p65["filter_parameters"]["symbols"]), 65)
        s_big = []
        for j in range(SRT.HARD_KD_SYMBOL_CAP + 1):
            s_big.append(f"nt!NtHugeFake_{j}")
        with self.assertRaises(SRT.SafetyGateError):
            SRT.build_syscall_trace_plan(
                mode="kd-breakpoints", experiment_id="capmax", target_description="t", symbols=s_big, allow_large_set=True,
            )

    def test_planner_parse_cli_error_gives_exit2_json_not_traceback(self) -> None:
        weird = run_cli(SRT_PATH, "plan", "--mode", "kd-breakpoints", "--experiment-id", "x1", "--target", "t", "--symbols", "nt!NtReadFile; calc")
        self.assertEqual(weird.returncode, 2)
        j = json.loads(weird.stdout.strip())
        self.assertEqual(j["status"], "error")
        self.assertTrue(j["rejected"])
        self.assertNotIn("Traceback", weird.stderr)

    def test_ast_purity_and_runtime_no_subprocess_in_planner_modules(self) -> None:
        for target_file in (SRT_PATH, RHL_PATH):
            src_text = target_file.read_text(encoding="utf-8")
            tree = ast.parse(src_text, filename=str(target_file))
            seen_imports: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        seen_imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        seen_imports.append(node.module)
                elif isinstance(node, ast.Name):
                    self.assertNotEqual(node.id, "subprocess")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    self.assertNotIn(node.func.attr, ("system", "popen", "execv", "execvp", "spawnl", "spawnv"))
            self.assertNotIn("subprocess", seen_imports, f"{target_file} imports subprocess!")

        saved_popen = subprocess.Popen
        saved_run = subprocess.run

        def explode_if_called(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Pure planner invoked subprocess!")

        with tempfile.TemporaryDirectory(prefix="purity_") as tdir:
            vmm_bin = Path(tdir) / "vmm.bin"
            vmm_bin.write_bytes(b"pure-vmm-bytes")
            try:
                subprocess.Popen = explode_if_called  # type: ignore[assignment]
                subprocess.run = explode_if_called  # type: ignore[assignment]
                m1 = SRT.build_syscall_trace_plan(
                    mode="kd-breakpoints", experiment_id="pur1", target_description="pure",
                    symbols=["nt!NtCreateFile"], duration_s=10,
                )
                m2 = SRT.build_syscall_trace_plan(
                    mode="etw-logman", experiment_id="pur2", target_description="pure", duration_s=10,
                )
                m3 = RHL.build_hyperv_config_plan(vm_name="VM-Clean", nested_virt=True)
                tool_ok = RHL.build_hvix64_refusal()
                m4 = RHL.build_custom_vmm_manifest(
                    vm_name="VM-Clean", checkpoint_name="CKPure", vmm_artifact=str(vmm_bin),
                    load_command_template="loader {artifact_guest_path}", unload_command_template="loader uninstall",
                    lease_owner="pure-op", stop_condition="bounded stop",
                )
                traces = SRT.verify_trace_artifacts(tdir, expected_symbols=["nt!NtCreateFile"])
                for r in (m1, m2, m3, m4):
                    self.assertTrue(r["ok"])
                self.assertTrue(tool_ok["refused"])
                self.assertIn("status", traces)
            finally:
                subprocess.Popen = saved_popen
                subprocess.run = saved_run


class TraceVerifyTests(unittest.TestCase):
    def test_good_kd_text_log_multiple_symbols_complete_manifest(self) -> None:
        for label, enc in (("ascii-utf8", "utf-8"), ("utf16-bom", "utf-16")):
            with self.subTest(encoding=label), tempfile.TemporaryDirectory(prefix="kdv_") as td:
                folder = Path(td)
                rows_kd = [
                    ".symfix",
                    "MRED_KD_BEGIN_SESSION",
                    "line detail symbol=nt!NtCreateFile tid=4 pid=2 time=100",
                    "MRED_HIT symbol=nt!NtCreateFile tid=4 pid=2 time=110",
                    "MRED_HIT symbol=nt!NtReadFile tid=5 pid=2 time=120",
                    "MRED_HIT symbol=nt!NtReadFile tid=5 pid=2 time=130",
                    "MRED_HIT symbol=nt!NtCreateFile tid=9 pid=2 time=140",
                    SRT.KD_COMPLETE_MARKER,
                ]
                compute_text = "\n".join(rows_kd) + "\n"
                kd_file = folder / "kd_session_capture.log"
                if enc == "utf-16":
                    kd_file.write_bytes(compute_text.encode("utf-16"))
                else:
                    kd_file.write_text(compute_text, encoding="utf-8")
                m_file = folder / "extracted_manifest_json.json"
                manifest_dict = {
                    "files": [
                        {
                            "path": kd_file.name,
                            "sha256": SRT.sha256_file_stream(kd_file)[0],
                            "size_bytes": kd_file.stat().st_size,
                            "required": True,
                        }
                    ]
                }
                m_file.write_text(json.dumps(manifest_dict), encoding="utf-8")
                exp_syms = ["nt!NtCreateFile", "nt!NtReadFile", "nt!NtOpenProcess"]
                res = SRT.verify_trace_artifacts(str(folder), manifest=str(m_file), expected_symbols=exp_syms)
                self.assertEqual(res["status"], "verified_complete_manifest", json.dumps(res["reasons"]))
                self.assertEqual(res["matched_symbols"]["nt!NtCreateFile"], 2)
                self.assertEqual(res["matched_symbols"]["nt!NtReadFile"], 2)
                self.assertEqual(res["matched_symbols"]["nt!NtOpenProcess"], 0)
                self.assertEqual(res["timestamp_diagnostics"]["backward_monotonic_steps"], 0)

    def test_good_csv_etw_export_counts_and_expected_provider_hits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csvv_") as td:
            folder = Path(td)
            csv_p = folder / "trace_export.csv"
            lines_c = [
                "Provider Name,Event Name,Clock-Time,PID,TID,DataPayload",
                'Microsoft-Windows-Kernel-Process,ProcessStart,100,200,10,"PID 200 launched"',
                'Microsoft-Windows-Kernel-File,FileCreate,110,201,11,"Opened handle assemble=nt!NtCreateFile"',
                'Microsoft-Windows-Kernel-File,FileRead,120,202,12,"Read file attempt nt!NtReadFile"',
                'Microsoft-Windows-Kernel-Registry,KeyOpen,130,203,13,"Registry key opened"',
            ]
            csv_p.write_text("\n".join(lines_c) + "\n", encoding="utf-8")
            mf = folder / "manifest_only_csv.json"
            mf.write_text(json.dumps({"files": [make_sha_manifest_for([csv_p])["files"][0]]}), encoding="utf-8")
            sym_want = ["nt!NtCreateFile", "nt!NtReadFile", "nt!NtNarrowNever"] + []
            prov_want = ["Microsoft-Windows-Kernel-File", "Microsoft-Windows-Kernel-Registry", "Microsoft-Windows-Kernel-Network"]
            verify_r = SRT.verify_trace_artifacts(
                artifact_dir=str(folder), manifest=str(mf),
                expected_symbols=sym_want, expected_providers=prov_want,
            )
            self.assertEqual(verify_r["status"], "verified_complete_manifest", verify_r["reasons"])
            self.assertEqual(verify_r["matched_symbols"]["nt!NtCreateFile"], 1)
            self.assertEqual(verify_r["matched_symbols"]["nt!NtReadFile"], 1)
            self.assertEqual(verify_r["matched_symbols"]["nt!NtNarrowNever"], 0)
            self.assertEqual(verify_r["matched_providers"]["Microsoft-Windows-Kernel-File"], 2)
            self.assertEqual(verify_r["matched_providers"]["Microsoft-Windows-Kernel-Registry"], 1)
            self.assertEqual(verify_r["matched_providers"]["Microsoft-Windows-Kernel-Network"], 0)
            self.assertEqual(verify_r["coverage"]["structured_csv_data_rows"], 4)

    def test_missing_file_hash_mismatch_empty_and_header_only_fail_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="failv_") as td:
            base_dir = Path(td)

            # Missing file listed explicitly while unrelated trace exists in same folder: unrelated trace must NEVER be counted.
            other_dir = base_dir / "unrelated"
            other_dir.mkdir()
            unrelated_log = other_dir / "other_good.log"
            unrelated_log.write_text("MRED_HIT symbol=nt!NtCreateFile time=1\n" + SRT.KD_COMPLETE_MARKER + "\n", encoding="utf-8")
            missing_manifest = {
                "files": [{
                    "path": "absent_missing_trace.log",
                    "sha256": hashlib.sha256(b"whatever digest").hexdigest(),
                    "required": True,
                }]
            }
            miss_res = SRT.verify_trace_artifacts(other_dir, manifest=missing_manifest, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(miss_res["status"], "verification_failed")
            self.assertFalse(miss_res["ok"])
            self.assertEqual(miss_res["matched_symbols"]["nt!NtCreateFile"], 0)
            self.assertEqual(miss_res["coverage"]["primary_event_units"], 0)

            # Hash mismatch on one real trace file (manifest pins wrong 64-hex but valid format SHA-256)
            real_log = other_dir / "with_wrong_manifest.log"
            real_log.write_text("MRED_HIT symbol=nt!NtCreateFile time=1\n" + SRT.KD_COMPLETE_MARKER + "\n", encoding="utf-8")
            bad_m = {
                "files": [{
                    "path": real_log.name,
                    "sha256": "0" * 64,
                    "size_bytes": real_log.stat().st_size,
                    "required": True,
                }]
            }
            bad_res = SRT.verify_trace_artifacts(other_dir, manifest=bad_m, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(bad_res["status"], "verification_failed")
            self.assertIn("sha-256 mismatch", (" ".join(bad_res["reasons"])).lower())
            # Verify CLI exit code 1 by passing an explicit wrong-hash manifest file from disk:
            bad_mf_path = other_dir / "bad_hashes.json"
            bad_mf_path.write_text(json.dumps(bad_m), encoding="utf-8")
            cli_bad_explicit = run_cli(SRT_PATH, "verify", "--artifact-dir", str(other_dir), "--manifest", str(bad_mf_path))
            self.assertEqual(cli_bad_explicit.returncode, 1, "Hash mismatch verify CLI exit code must be 1")
            self.assertEqual(json.loads(cli_bad_explicit.stdout)["status"], "verification_failed")

            # Empty 0-byte file manifest input fails
            zero_dir = base_dir / "zero_case"
            zero_dir.mkdir()
            empty_f = zero_dir / "empty_capture.log"
            empty_f.write_bytes(b"")
            zero_m = {
                "files": [{
                    "path": empty_f.name,
                    "sha256": hashlib.sha256(b"").hexdigest(),
                    "size_bytes": 0,
                    "required": True,
                }]
            }
            zr = SRT.verify_trace_artifacts(zero_dir, manifest=zero_m, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(zr["status"], "verification_failed")
            self.assertEqual(zr["matched_symbols"]["nt!NtCreateFile"], 0)

            # Header-only CSV => zero trace event rows => fails cleanly
            hdr_dir = base_dir / "hdr_csv"
            hdr_dir.mkdir()
            hdr_csv = hdr_dir / "only_header.csv"
            hdr_csv.write_text("Provider Name,Clock-Time,Message\n", encoding="utf-8")
            hm = make_sha_manifest_for([hdr_csv])
            hm["files"][0]["path"] = hdr_csv.name
            hm_res = SRT.verify_trace_artifacts(hdr_dir, manifest=hm, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(hm_res["status"], "verification_failed")
            self.assertEqual(hm_res["coverage"]["primary_event_units"], 0)

        # Non-manifest run over good trace yields verified_partial_stream (never claiming complete provenance)
        with tempfile.TemporaryDirectory(prefix="partialm_") as t2:
            f_single = Path(t2) / "stream_trace.txt"
            f_single_path = f_single
            f_single.write_text("nt!NtCreateFile was hit at 100\nnt!NtCreateFile again ts=200\n", encoding="utf-8")
            r_no_m = SRT.verify_trace_artifacts(str(t2), expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(r_no_m["status"], "verified_partial_stream", r_no_m["reasons"])
            self.assertTrue(r_no_m["ok"])
            self.assertTrue(r_no_m["unverified"])

    def test_truncation_clean_stop_marker_and_timestamp_monotonic_diagnostics(self) -> None:
        # 1. Missing kd clean-stop marker -> verified_partial_stream (hash itself verified)
        with tempfile.TemporaryDirectory(prefix="partialk_") as td:
            d = Path(td)
            p_k = d / "kd_partial_session.log"
            p_k.write_text("MRED_HIT symbol=nt!NtCreateFile time=10\nMRED_HIT symbol=nt!NtCreateFile time=20\n", encoding="utf-8")
            m_p = make_sha_manifest_for([p_k])
            r_no_stop = SRT.verify_trace_artifacts(d, manifest=m_p, expected_symbols=["nt!NtCreateFile"])
            self.assertEqual(r_no_stop["status"], "verified_partial_stream")
            self.assertEqual(r_no_stop["matched_symbols"]["nt!NtCreateFile"], 2)
            self.assertTrue(r_no_stop["truncation_and_tail_checks"]["kd_logs_missing_clean_stop_marker"])

        # 2. Truncated unclosed XML <Event>: closed prefix counts only complete <Event>, downgrades to partial stream
        with tempfile.TemporaryDirectory(prefix="xmlpart_") as tx:
            dx = Path(tx)
            xml_ok_part1 = (
                '<?xml version="1.0"?>\n<Events>\n'
                "<Event><System><Provider Name=\"Microsoft-Windows-Kernel-File\"/></System><EventData><Data>nt!NtOpenFile</Data></EventData></Event>\n"
                "<Event><System><Provider Name=\"Microsoft-Windows-Kernel-File\"/>"
            )
            cut_xml = dx / "etw_export_trunc.xml"
            cut_xml.write_text(xml_ok_part1, encoding="utf-8")
            m_x = make_sha_manifest_for([cut_xml])
            rx = SRT.verify_trace_artifacts(dx, manifest=m_x, expected_symbols=["nt!NtOpenFile"])
            self.assertEqual(rx["status"], "verified_partial_stream", rx["reasons"])
            self.assertEqual(rx["coverage"]["structured_xml_event_elements"], 1)
            self.assertEqual(rx["coverage"]["primary_event_units"], 1)
            self.assertEqual(rx["matched_symbols"]["nt!NtOpenFile"], 1)
            self.assertTrue(rx["partial_reasons"])

        # 3. Timestamp backward step detection (equal values are not regressions; strict mode fails)
        with tempfile.TemporaryDirectory(prefix="tsreg_") as tt:
            dt = Path(tt)
            ts_csv = dt / "ts_trace.csv"
            lines_ts = [
                "Provider Name,Clock-Time,Data",
                "P1,100,step",
                "P1,100,equal_not_regression",
                "P1,200,next",
                "P1,150,backward",
            ]
            ts_csv.write_text("\n".join(lines_ts) + "\n", encoding="utf-8")
            m_ts = make_sha_manifest_for([ts_csv])
            r_rel = SRT.verify_trace_artifacts(dt, manifest=m_ts)
            self.assertEqual(r_rel["timestamp_diagnostics"]["backward_monotonic_steps"], 1)
            self.assertGreaterEqual(r_rel["timestamp_diagnostics"]["equal_timestamp_pairs"], 1)
            self.assertEqual(r_rel["status"], "verified_partial_stream")
            r_str = SRT.verify_trace_artifacts(dt, manifest=m_ts, strict_non_monotonic=True)
            self.assertEqual(r_str["status"], "verification_failed")

        # 4. logman query "Buffers Lost: 0" counter row is healthy (zero loss), non-zero count IS a loss marker
        with tempfile.TemporaryDirectory(prefix="blost_") as tb:
            db = Path(tb)
            f_ok = db / "verify_status_query_ok.txt"
            f_ok.write_text("Status:               Running\nBuffers Lost:         0\nBuffers Written:      12\n", encoding="utf-8")
            m_ok = make_sha_manifest_for([f_ok])
            r_ok = SRT.verify_trace_artifacts(db, manifest=m_ok)
            self.assertFalse(r_ok["truncation_and_tail_checks"]["loss_or_truncation_phrases"], r_ok["truncation_and_tail_checks"])
            f_nz = db / "verify_status_query_nz.txt"
            f_nz.write_text("Status:               Running\nBuffers Lost:         3\n", encoding="utf-8")
            m_nz = make_sha_manifest_for([f_nz])
            r_nz = SRT.verify_trace_artifacts(db, manifest=m_nz)
            self.assertTrue(r_nz["truncation_and_tail_checks"]["loss_or_truncation_phrases"], r_nz["truncation_and_tail_checks"])

    def test_large_streamed_log_under_100mb_extra_rss(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bigstr_") as td:
            folder = Path(td)
            big_file = folder / "large_stream_capture.log"
            filler_block = ("synthetic filler event line payload " + ("a" * 180) + "\n").encode("ascii")
            filler_repeat_block = filler_block * 600
            expected_hits = 0
            # Build ~13 MB trace log in deterministic chunked writes (bounded RAM during fixture build).
            with open(big_file, "wb", buffering=1024 * 1024) as out:
                for group_idx in range(120):
                    out.write(filler_repeat_block)
                    for h_t in range(50):
                        t_val = group_idx * 10000 + h_t
                        out.write(f"MRED_HIT symbol=nt!NtCreateFile worker=pool time={t_val}\n".encode("ascii"))
                        expected_hits += 1
                out.write(("" + SRT.KD_COMPLETE_MARKER + "\n").encode("ascii"))

            self.assertGreater(big_file.stat().st_size, 5 * 1024 * 1024)
            manifest_obj = make_sha_manifest_for([big_file])
            manifest_file = folder / "expected_large_manifest.json"
            manifest_file.write_text(json.dumps(manifest_obj), encoding="utf-8")

            import gc

            gc.collect()
            rss_before = current_rss_bytes()
            rep = SRT.verify_trace_artifacts(folder, manifest=manifest_file, expected_symbols=["nt!NtCreateFile"])
            rss_after = current_rss_bytes()
            extra_bytes = max(0, rss_after - rss_before)
            self.assertEqual(rep["status"], "verified_complete_manifest", rep["reasons"])
            self.assertEqual(rep["matched_symbols"]["nt!NtCreateFile"], expected_hits)
            self.assertLess(extra_bytes, 100 * 1024 * 1024, f"Streaming verifier allocated >100MB extra RSS ({extra_bytes})")

    def test_kisyscall_wide_gate_warnings_and_explicit_flag(self) -> None:
        for wide_name in ("nt!KiSystemCall64", "nt!KiSystemCall64Shadow"):
            with self.subTest(symbol=wide_name):
                with self.assertRaises(SRT.SafetyGateError) as cm_gate:
                    SRT.build_syscall_trace_plan(
                        mode="kd-breakpoints", experiment_id="wide01",
                        target_description="local lab", symbols=[wide_name],
                    )
                self.assertEqual(cm_gate.exception.reason, "kisyscall_wide_refused")

        cli_refused = run_cli(
            SRT_PATH, "plan", "--mode", "kd-breakpoints", "--experiment-id", "widecli",
            "--target", "label", "--symbols", "nt!KiSystemCall64",
        )
        self.assertEqual(cli_refused.returncode, 2)
        parsed_ref = json.loads(cli_refused.stdout)
        self.assertTrue(parsed_ref["rejected"])
        self.assertEqual(parsed_ref["reason"], "kisyscall_wide_refused")

        p_ok = SRT.build_syscall_trace_plan(
            mode="kd-breakpoints", experiment_id="wideyes", target_description="label",
            symbols=["nt!KiSystemCall64"], allow_kisyscall_wide=True,
        )
        self.assertEqual(p_ok["timing_perturbation_risk"], "high")
        warning_blob = " ".join(p_ok["warnings"]).lower()
        self.assertIn("kisyscall", warning_blob)
        self.assertTrue("timing" in warning_blob or "rdtsc" in warning_blob)

        cli_allowed = run_cli(
            SRT_PATH, "plan", "--mode", "kd-breakpoints", "--experiment-id", "wideok",
            "--target", "label", "--symbols", "nt!KiSystemCall64Shadow", "--allow-kisyscall-wide",
        )
        self.assertEqual(cli_allowed.returncode, 0, cli_allowed.stderr)
        self.assertEqual(json.loads(cli_allowed.stdout)["timing_perturbation_risk"], "high")

    def test_blanket_trace_all_and_default_symbol_cap_refusals(self) -> None:
        for catchall_s in ("*", "nt!*", "nt!**", "nt!*staR"):
            with self.subTest(pattern=catchall_s):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_symbol(catchall_s, allow_broad=False)
        for catchall_even_flag in ("*", "nt!*", "nt!*"):
            with self.subTest(pattern_flag=catchall_even_flag):
                with self.assertRaises(SRT.SafetyGateError):
                    SRT.validate_symbol(catchall_even_flag, allow_broad=True)

        with self.assertRaises(SRT.SafetyGateError) as cp_prov:
            SRT.resolve_etw_providers(providers=["*"], etw_groups=None)
        self.assertEqual(cp_prov.exception.reason, "broad_trace_requires_allow_broad")

        # 65 explicit symbols default cap refused; permissive flag allows up to 512 only.
        syms65 = [f"nt!NtCustomSynthetic_{i}" for i in range(65)]
        with self.assertRaises(SRT.SafetyGateError) as cm_cap:
            SRT.build_syscall_trace_plan(
                mode="kd-breakpoints", experiment_id="cap01", target_description="label",
                symbols=syms65,
            )
        self.assertEqual(cm_cap.exception.reason, "kd_symbol_cap_exceeded")
        p_large_ok = SRT.build_syscall_trace_plan(
            mode="kd-breakpoints", experiment_id="cap02", target_description="label",
            symbols=syms65, allow_large_set=True,
        )
        self.assertEqual(len(p_large_ok["filter_parameters"]["symbols"]), 65)
        syms_over_hard = [f"nt!NtCustomOverHard_{i}" for i in range(SRT.HARD_KD_SYMBOL_CAP + 1)]
        with self.assertRaises(SRT.SafetyGateError):
            SRT.build_syscall_trace_plan(
                mode="kd-breakpoints", experiment_id="cap03", target_description="label",
                symbols=syms_over_hard, allow_large_set=True,
            )

    def test_plan_write_scripts_offline_text_files_and_cli_verify_manifest_out(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wrsc_") as td:
            root_dir = Path(td)
            scripts_dir = root_dir / "planned_scripts"
            write_plan = run_cli(
                SRT_PATH, "plan", "--mode", "etw-logman", "--experiment-id", "ws01", "--target", "label",
                "--duration-s", "12", "--write-scripts", str(scripts_dir),
            )
            self.assertEqual(write_plan.returncode, 0, write_plan.stderr)
            plan_json = json.loads(write_plan.stdout)
            self.assertTrue((scripts_dir / "guest_start.ps1").is_file())
            self.assertEqual(
                (scripts_dir / "guest_stop_and_collect.ps1").read_text(encoding="utf-8"),
                plan_json["guest_stop_and_collect_script_text"],
            )

            # Separate artifact directory with synthetic kd trace + expected manifest and template placeholder test
            art_dir = root_dir / "pulled_artifacts"
            art_dir.mkdir()
            kd_txt = art_dir / "kd_exp.txt"
            kd_txt.write_text(
                "bp log echo nt!NtAlpcSend non-hit context line\n"
                "MRED_HIT symbol=nt!NtCreateFile tid=1 time=10\n"
                "MRED_HIT symbol=nt!NtWriteFile tid=2 time=20\n"
                + SRT.KD_COMPLETE_MARKER + "\n",
                encoding="utf-8",
            )
            raw_bytes = kd_txt.read_bytes()
            expected_m = {
                "files": [{
                    "path": kd_txt.name,
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "size_bytes": len(raw_bytes),
                    "required": True,
                }]
            }
            exp_m_path = art_dir / "pinned_expected.json"
            exp_m_path.write_text(json.dumps(expected_m), encoding="utf-8")
            rep_out_a = root_dir / "verify_rep_a.json"
            rep_out_b = root_dir / "verify_rep_b.json"
            cli_v1 = run_cli(
                SRT_PATH, "verify", "--artifact-dir", str(art_dir),
                "--manifest", str(exp_m_path), "--expected-symbols", "nt!NtCreateFile,nt!NtWriteFile,nt!NtAccessCheck",
                "--manifest-out", str(rep_out_a),
            )
            cli_v2 = run_cli(
                SRT_PATH, "verify", "--artifact-dir", str(art_dir),
                "--manifest", str(exp_m_path), "--expected-symbols", "nt!NtCreateFile,nt!NtWriteFile,nt!NtAccessCheck",
                "--manifest-out", str(rep_out_b),
            )
            self.assertEqual(cli_v1.returncode, 0, cli_v1.stderr)
            self.assertEqual(cli_v2.returncode, 0)
            self.assertEqual(rep_out_a.read_bytes(), rep_out_b.read_bytes(), "Verification JSON report must be deterministic")
            vr = json.loads(rep_out_a.read_text(encoding="utf-8"))
            self.assertEqual(vr["status"], "verified_complete_manifest")
            self.assertEqual(vr["matched_symbols"]["nt!NtCreateFile"], 1)
            self.assertEqual(vr["matched_symbols"]["nt!NtWriteFile"], 1)
            self.assertEqual(vr["matched_symbols"]["nt!NtAccessCheck"], 0)

            # Guest-style manifest auto-discovery (no --manifest argument supplied)
            auto_dir = root_dir / "auto_discover_manifest"
            auto_dir.mkdir()
            csv_one = auto_dir / "etw_events.csv"
            csv_one.write_text("Provider Name,Clock-Time,Data\nP1,10,item1\nP1,20,item2\n", encoding="utf-8")
            guest_manifest = {
                "algorithm": "SHA-256",
                "files": [
                    {
                        "path": csv_one.name,
                        "sha256": hashlib.sha256(csv_one.read_bytes()).hexdigest(),
                        "size_bytes": csv_one.stat().st_size,
                        "required": True,
                    }
                ],
            }
            (auto_dir / "manifest_sha256.json").write_text(json.dumps(guest_manifest), encoding="utf-8")
            auto_res = SRT.verify_trace_artifacts(artifact_dir=auto_dir)
            self.assertTrue(auto_res["manifest_info"]["provided_or_auto_loaded"])
            self.assertIn("auto:", auto_res["manifest_info"]["source"])
            self.assertEqual(auto_res["status"], "verified_complete_manifest")


# ---------------------------------------------------------------------------
# 3. Hypervisor capability & reversible lab manifest tests
# ---------------------------------------------------------------------------


class HypervisorLabTests(unittest.TestCase):
    def make_art_fixture(self, folder: Path) -> tuple[Path, str, int]:
        art_file = folder / "custom_vmm_test.sys"
        raw_blob = (b"MZ\x90\x00\x03CUSTOM_VTX_PAYLOAD_STREAM_V1\n" * 64) + b"\x00\xFFend"
        art_file.write_bytes(raw_blob)
        return art_file, hashlib.sha256(raw_blob).hexdigest(), len(raw_blob)

    def test_capabilities_matrix_sort_and_flags(self) -> None:
        cj = RHL.describe_capabilities()
        for key in RHL.SUPPORTED_CAPABILITY_KEYS:
            self.assertIn(key, cj["supported_by_mini_red"], key)
        for k2 in RHL.NOT_SUPPORTED_CAPABILITY_KEYS:
            self.assertIn(k2, cj["not_supported_as_turnkey"], k2)
        self.assertNotIn("microsoft_hvix64_source_modification", cj["supported_by_mini_red"])
        self.assertTrue(cj["not_supported_as_turnkey"]["microsoft_hvix64_source_modification"]["refused"])
        self.assertEqual(
            cj["supported_by_mini_red"]["custom_vtx_hypervisor_planning_only_not_turnkey_tested"]["capability_maturity"],
            RHL.CUSTOM_VMM_MATURITY,
        )
        # Both CLI forms (`capabilities` subcommand and `--capabilities` flag) return identical parsed JSON, exit 0
        c_cli1 = run_cli(RHL_PATH, "capabilities")
        c_cli2 = run_cli(RHL_PATH, "--capabilities")
        self.assertEqual(c_cli1.returncode, 0)
        self.assertEqual(c_cli2.returncode, 0)
        self.assertEqual(json.loads(c_cli1.stdout), json.loads(c_cli2.stdout))
        self.assertEqual(json.loads(c_cli1.stdout), cj)

    def test_hvix64_closed_source_addressing_refusal_and_cli_exit2(self) -> None:
        for target_arg in ("microsoft_hvix64_source_modification", "in_guest_hooking_hvix64_directly"):
            with self.subTest(target=target_arg):
                cli_r = run_cli(RHL_PATH, "refuse-hvix64", "--target", target_arg, "--binary", "hvix64")
                self.assertEqual(cli_r.returncode, 2)
                j = json.loads(cli_r.stdout)
                self.assertTrue(j["refused"])
                self.assertFalse(j["ok"])
                self.assertIn("closed-source", j["explanation"])
                self.assertIn("hvix64", j["explanation"])
                self.assertEqual(j["binary_scope_label"], "hvix64")
                all_alts = json.dumps(j["safe_alternatives"]).lower()
                self.assertIn("windbg", all_alts)
                self.assertIn("etw", all_alts)
                self.assertIn("vtx", all_alts)

        # Pure building never returns custom manifest for hvix64 request
        helper_ref = RHL.build_hvix64_refusal("microsoft_hvix64_source_modification", "hvax64")
        self.assertFalse(helper_ref["can_safely_patch_hvix64_in_guest"])
        self.assertTrue(helper_ref["cannot_rebuild_microsoft_hyperv_from_source"])

    def test_plan_hyperv_config_precapture_apply_and_rollback(self) -> None:
        cli_p = run_cli(
            RHL_PATH, "plan-hyperv-config",
            "--vm-name", "Test-HV-ConfigVM", "--vcpus", "6", "--memory-mb", "12288",
            "--nested-virt", "true", "--checkpoint-name", "Pre-HV-Cfg-Chk",
        )
        self.assertEqual(cli_p.returncode, 0, cli_p.stderr)
        j = json.loads(cli_p.stdout)
        self.assertEqual(j["vm_name"], "Test-HV-ConfigVM")
        self.assertEqual(j["lease_resource"], "vm:Test-HV-ConfigVM")
        pre_join = " ".join(j["pre_state_capture_commands"])
        self.assertIn("Get-VM", pre_join)
        self.assertIn("Get-VMProcessor", pre_join)
        self.assertIn("Get-VMSecurity", pre_join)
        self.assertIn("Checkpoint-VM", j["checkpoint_create_command"])
        app_join = " ".join(j["apply_commands"])
        self.assertIn("-Count 6", app_join)
        self.assertIn("-StartupBytes", app_join)
        self.assertIn("Set-VMProcessor", app_join)
        self.assertIn("Restore-VMSnapshot", "\n".join(j["rollback_checkpoint_restore_commands"]))
        rb_inv = " ".join(j["rollback_inverse_parameter_commands"])
        self.assertIn("OldProc", rb_inv)
        self.assertIn("Set-VMProcessor", rb_inv)
        self.assertIn("-ExposeVirtualizationExtensions", rb_inv)
        self.assertIn("mismatch", j["post_rollback_verify_script_text"].lower())
        self.assertIn("pre_state_sha256_manifest.json", j["pre_state_capture_script_text"])

        # Invalid ranges refuse cleanly on CLI via exit 2 JSON
        bad_vcpu = run_cli(RHL_PATH, "plan-hyperv-config", "--vm-name", "Test-HV-ConfigVM", "--vcpus", "0")
        self.assertEqual(bad_vcpu.returncode, 2)
        self.assertEqual(json.loads(bad_vcpu.stdout)["status"], "error")
        bad_mem = run_cli(RHL_PATH, "plan-hyperv-config", "--memory-mb", "-10")
        self.assertEqual(bad_mem.returncode, 2)
        # Nested virt false expressed explicitly
        p_false = RHL.build_hyperv_config_plan(vm_name="VM-Conf2", nested_virt=False)
        self.assertIn("Set-VMProcessor -VMName 'VM-Conf2' -ExposeVirtualizationExtensions $false", p_false["apply_commands"])

    def test_custom_vmm_stage_order_and_real_sha_size_and_leases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cvm_order_") as td:
            art_p, expected_sha, expected_size = self.make_art_fixture(Path(td))
            m_out_path = Path(td) / "vmm_manifest_out.json"
            cli_run = run_cli(
                RHL_PATH, "plan-custom-vmm",
                "--vm-name", "RE-VmmTarget-A", "--checkpoint-name", "VmmPre-CK",
                "--base-snapshot-name", "CleanBaseline",
                "--vmm-artifact", str(art_p),
                "--load-command-template", r"{guest_dir}\vmmctl.exe load {artifact_guest_path}",
                "--unload-command-template", r"{guest_dir}\vmmctl.exe unload",
                "--lease-owner", "owner-uuid-77", "--stop-condition", "Stop after max 30s or guest bugcheck",
                "--observation-timeout-s", "30", "--case", "custom-case-a",
                "--out", str(m_out_path),
            )
            self.assertEqual(cli_run.returncode, 0, cli_run.stderr)
            m = json.loads(cli_run.stdout)
            self.assertTrue(m_out_path.is_file())
            self.assertEqual(json.loads(m_out_path.read_text(encoding="utf-8")), m)
            self.assertEqual(m["capability_maturity"], "planning_only_requires_manual_lab_validation")
            self.assertFalse(m["turnkey_tested"])
            # Real file SHA-256 and byte length recorded
            self.assertEqual(m["vmm_artifact"]["sha256"], expected_sha)
            self.assertEqual(m["vmm_artifact"]["size_bytes"], expected_size)
            self.assertEqual(m["vmm_artifact"]["host_path"], str(art_p.resolve()))
            self.assertTrue(m["lease_resource"] == "vm:RE-VmmTarget-A")
            self.assertEqual(m["lease_owner"], "owner-uuid-77")
            self.assertEqual(m["checkpoint_name"], "VmmPre-CK")
            self.assertEqual(m["stop_condition"], "Stop after max 30s or guest bugcheck")

            # Stage ordering exact contract
            stages = m["stages"]
            self.assertEqual(len(stages), 9)
            self.assertEqual([s["order"] for s in stages], [1, 2, 3, 4, 5, 6, 7, 8, 9])
            kinds = [s["kind"] for s in stages]
            self.assertEqual(kinds[0], "lease")
            self.assertEqual(kinds[1], "checkpoint")
            self.assertLess(kinds.index("lease"), kinds.index("checkpoint"))
            self.assertLess(kinds.index("upload"), kinds.index("load"))
            self.assertLess(kinds.index("observe"), kinds.index("unload"))
            self.assertLess(kinds.index("unload"), kinds.index("checkpoint_restore"))
            self.assertLess(kinds.index("checkpoint_restore"), kinds.index("lease_release"))
            self.assertTrue(stages[-1]["in_finally"])

            # finally_list order check: release last
            f_list = m["finally_list"]
            self.assertIsInstance(f_list, list)
            last_f = f_list[-1].lower()
            self.assertIn("release", last_f)
            self.assertIn("lease", last_f)
            self.assertIn("re_memory.py", f_list[-1])

            # Stage 1 lease & Stage 9 release both use re_memory.py with owner + resource + token semantics
            self.assertIn("acquire", " ".join(stages[0]["acquire_argv"]))
            self.assertIn("release", stages[-1]["release_command_template_with_variable_token"])
            self.assertIn("--token", stages[-1]["release_command_template_with_variable_token"])

            # Guest preflight read-only checks
            stage3_script = stages[2]["guest_preflight_script_text"]
            self.assertNotIn("/set", stage3_script)
            self.assertNotIn("bcdedit /set", stage3_script)
            self.assertIn("SecureBoot", stage3_script)
            self.assertIn("DeviceGuard", stage3_script)
            self.assertIn("testsigning", stage3_script.lower())
            self.assertIn("msinfo32", stage3_script.lower())
            self.assertIn("ExposeVirtualizationExtensions", stages[2]["host_preflight_script_text"])
            self.assertIn("Get-VMProcessor", stages[2]["host_preflight_script_text"])

            # Stage 4 guest SHA-256 verification uses hash & size strings from host hashing
            st4_script = stages[3]["guest_verify_sha256_script_text"]
            self.assertIn(expected_sha, st4_script)
            self.assertIn(str(expected_size), st4_script)
            self.assertIn("Get-FileHash", st4_script)

            # Stage 7 unload then Stage 8 Restore-VMSnapshot -> order text explicitly enforced by stages list indices
            unload_resolved = m["resolved_unload_command"]
            self.assertIn(unload_resolved, stages[6]["resolved_unload_command"])
            self.assertIn("Restore-VMSnapshot", stages[7]["restore_command"])

    def test_custom_vmm_refusals_missing_fields_and_no_partial_manifest_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cvmp_ref_") as td:
            folder = Path(td)
            art_p, _sha, _sz = self.make_art_fixture(folder)
            base_args = [
                "plan-custom-vmm",
                "--vm-name", "VM-Refusal", "--checkpoint-name", "CK-Pre",
                "--vmm-artifact", str(art_p),
                "--load-command-template", r"{guest_dir}\load.exe {artifact_guest_path}",
                "--unload-command-template", "unload_driver.exe --stop",
                "--lease-owner", "valid-operator-1",
                "--stop-condition", "Stop on bounded loop timer or guest hang",
            ]
            attack_variants = [
                (["--unload-command-template", ""], "--unload"),
                (["--stop-condition", "   "], "--stop-condition"),
                (["--lease-owner", ""], "--lease-owner"),
                (["--checkpoint-name", ""], "--checkpoint-name"),
                (["--load-command-template", "{artifact_guest_path} ; whoami"], ""),
            ]
            for tail_args, _label in attack_variants:
                with self.subTest(traffic_variant= _label):
                    out_m = folder / ("rejected_out_" + str(len(list(folder.glob("rejected_*")))) + ".json")
                    # Build argv by replacing first occurrence of the target key in base_args
                    patched = list(base_args)
                    key_nm = tail_args[0]
                    pos = patched.index(key_nm)
                    patched[pos + 1] = str(tail_args[1])
                    argv_run = patched + ["--out", str(out_m)]
                    cp = run_cli(RHL_PATH, *argv_run)
                    self.assertEqual(cp.returncode, 2, cp.stderr + cp.stdout)
                    j_err = json.loads(cp.stdout)
                    self.assertTrue(j_err["refused"])
                    self.assertEqual(j_err["exit_code"], 2)
                    self.assertFalse(out_m.exists(), f"Refused manifest must NOT create file {out_m}")
                    self.assertEqual(list(folder.glob(out_m.name + ".tmp*")), [])

            missing_vmm_file_out = folder / "nonexist.bin"
            cp_miss_art = run_cli(
                RHL_PATH, "plan-custom-vmm", "--vm-name", "VM-A", "--checkpoint-name", "Ck1",
                "--vmm-artifact", str(missing_vmm_file_out), "--load-command-template", "ld.exe {artifact_guest_path}",
                "--unload-command-template", "ld.exe unload", "--lease-owner", "op1", "--stop-condition", "stop 20s",
                "--out", str(folder / "should_not_exist.json"),
            )
            self.assertEqual(cp_miss_art.returncode, 2)
            self.assertFalse((folder / "should_not_exist.json").exists())

    def test_load_and_unload_templates_metachar_and_placeholder_refusals(self) -> None:
        bad_templates = [
            "tool.exe {artifact_guest_path}; whoami",
            "tool.exe {artifact_guest_path} && whoami",
            "tool.exe {artifact_guest_path} | whoami",
            f"tool.exe {BT}whoami{BT} {{artifact_guest_path}}",
            "tool.exe {artifact_guest_path} $(whoami)",
            "tool.exe & other.exe {artifact_guest_path}",
            "tool.exe {artifact_guest_path} > out.txt",
            "tool.exe {artifact_guest_path} < in.txt",
            "tool.exe \"{artifact_guest_path}\"",
            "tool.exe '{artifact_guest_path}'",
            "tool.exe {artifact_guest_path}\nsecond.exe",
            "tool.exe {unapproved_var}",
            "tool.exe {artifact_guest_path:bad_format}",
        ]
        for bad_t in bad_templates:
            for which in ("load", "unload"):
                with self.subTest(bad_template=bad_t, side=which):
                    with self.assertRaises(RHL.LabPlanError):
                        RHL.validate_command_template(bad_t, f"{which}_command_template")

        # Also run one real CLI plan-custom-vmm command with shell `&&` and confirm --out file absent
        with tempfile.TemporaryDirectory(prefix="tmpl_rej_") as tdp:
            tfolder = Path(tdp)
            artf, _, _ = self.make_art_fixture(tfolder)
            out_manifest = tfolder / "must_not_be_written.json"
            cp_bad_t = run_cli(
                RHL_PATH, "plan-custom-vmm", "--vm-name", "VM-T", "--checkpoint-name", "Ck-T",
                "--vmm-artifact", str(artf),
                "--load-command-template", "ld.exe {artifact_guest_path} && calc.exe",
                "--unload-command-template", "ld.exe unload", "--lease-owner", "owner-1", "--stop-condition", "stop",
                "--out", str(out_manifest),
            )
            self.assertEqual(cp_bad_t.returncode, 2)
            self.assertFalse(out_manifest.exists())

    def test_allowed_placeholders_resolve_and_bind_guest_artifact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tmpl_good_") as td:
            artf, _, _ = self.make_art_fixture(Path(td))
            m_ok = RHL.build_custom_vmm_manifest(
                vm_name="VM-Place", checkpoint_name="Cp1", vmm_artifact=str(artf),
                load_command_template=r"{guest_dir}\bin\helper.exe --payload {artifact_guest_path}",
                unload_command_template=r"{guest_dir}\bin\helper.exe {guest_dir} cleanup",
                lease_owner="owner-clear-1", stop_condition="bounded stop in 40s",
                guest_dir=r"C:\lab\custom_vmm_dir",
            )
            self.assertIn(guest_expected := m_ok["guest_artifact_path"], m_ok["resolved_load_command"])
            self.assertIn(m_ok["guest_dir"], m_ok["resolved_load_command"])
            self.assertIn(m_ok["guest_dir"], m_ok["resolved_unload_command"])
            self.assertNotIn("{", m_ok["resolved_load_command"])
            self.assertNotIn("}", m_ok["resolved_load_command"])

    def test_testsigning_change_requires_explicit_ack_and_emits_inverse_bcdedit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ack_g_") as td:
            artf, _, _ = self.make_art_fixture(Path(td))

            common_cli = [
                "plan-custom-vmm", "--vm-name", "VM-TS", "--checkpoint-name", "CK-TS",
                "--vmm-artifact", str(artf),
                "--load-command-template", "ld.exe {artifact_guest_path}",
                "--unload-command-template", "ldctl.exe unload", "--lease-owner", "op-ts",
                "--stop-condition", "bounded 10s",
            ]
            run_no = run_cli(RHL_PATH, *common_cli)
            self.assertEqual(run_no.returncode, 0)
            m_no = json.loads(run_no.stdout)
            self.assertEqual(m_no["testsigning_change"]["apply_commands"], [])
            self.assertEqual(m_no["testsigning_change"]["inverse_rollback_commands"], [])
            self.assertNotIn("bcdedit /set", json.dumps(m_no))

            run_yes = run_cli(RHL_PATH, *common_cli, "--ack-testsigning-change")
            self.assertEqual(run_yes.returncode, 0)
            m_yes = json.loads(run_yes.stdout)
            self.assertTrue(m_yes["testsigning_change"]["apply_commands"])
            inv_list = m_yes["testsigning_change"]["inverse_rollback_commands"]
            self.assertTrue(inv_list)
            self.assertTrue(any("testsigning" in s and "off" in s for s in inv_list))
            # Present in Stage 8 BEFORE Restore-VMSnapshot command
            s8_cmds = m_yes["stages"][7]["commands"]
            off_idx: int | None = None
            for ci, scmd in enumerate(s8_cmds):
                if "testsigning" in scmd and "off" in scmd:
                    off_idx = ci
                    break
            restore_idx = next(i for i, s in enumerate(s8_cmds) if "Restore-VMSnapshot" in s)
            self.assertIsNotNone(off_idx)
            assert off_idx is not None
            self.assertLess(off_idx, restore_idx)
            # Present in finally_list BEFORE last lease release item
            f_list = m_yes["finally_list"]
            off_f_pos: int | None = None
            for fi, f_item in enumerate(f_list):
                if "testsigning off" in f_item:
                    off_f_pos = fi
                    break
            self.assertIsNotNone(off_f_pos)
            assert off_f_pos is not None
            self.assertLess(off_f_pos, len(f_list) - 1)
            # Manifest host orchestration template enters release inside finally only after inverse undo steps
            templ_finally_txt = m_yes["host_orchestration_powershell_finally_template"]
            self.assertIn("} finally {", templ_finally_txt)
            release_pos_last = templ_finally_txt.rindex("release")
            close_finally_brace_pos = templ_finally_txt.rindex("}")
            self.assertLess(release_pos_last, close_finally_brace_pos)


class SelfTestAndDocsIntegrationTests(unittest.TestCase):
    def test_self_test_and_help_modes_on_both_tools(self) -> None:
        for script in (SRT_PATH, RHL_PATH):
            with self.subTest(script=script.name):
                st = run_cli(script, "--self-test")
                self.assertEqual(st.returncode, 0, st.stdout + st.stderr)
                s_json = json.loads(st.stdout.strip())
                self.assertEqual(s_json["status"], "pass")
                self.assertEqual(s_json["failed"], 0)
                h_all = run_cli(script, "--help")
                self.assertEqual(h_all.returncode, 0)
                self.assertIn("usage", h_all.stdout.lower())
        for sub_h in (("plan", "--help"), ("verify", "--help")):
            hp = run_cli(SRT_PATH, *sub_h)
            self.assertEqual(hp.returncode, 0)
        hp_vmm = run_cli(RHL_PATH, "plan-custom-vmm", "--help")
        self.assertEqual(hp_vmm.returncode, 0)
        self.assertIn("--ack-testsigning-change", hp_vmm.stdout)

    def test_compact_rule_skill_and_agent_integration_presence_and_budgets(self) -> None:
        rules_p = ROOT / ".omp" / "RULES.md"
        skill_p = ROOT / ".omp" / "skills" / "vm-lab" / "SKILL.md"
        agent_p = ROOT / ".omp" / "agents" / "vm-operator.md"
        rules_bytes = rules_p.read_bytes()
        self.assertLess(len(rules_bytes), 16000, f".omp/RULES.md exceeds 16000-byte Test-ReWorkflow budget ({len(rules_bytes)})")
        rules_txt = rules_bytes.decode("utf-8")
        self.assertIn("ReSyscallTrace.py", rules_txt)
        self.assertIn("ReHypervisorLab.py", rules_txt)
        self.assertIn("hvix64", rules_txt)

        skill_txt = skill_p.read_text(encoding="utf-8")
        self.assertIn("ReSyscallTrace.py", skill_txt)
        self.assertIn("ReHypervisorLab.py", skill_txt)
        self.assertIn("hvix64", skill_txt)
        self.assertIn("rdtsc", skill_txt)
        self.assertIn("lease", skill_txt.lower())

        agent_txt = agent_p.read_text(encoding="utf-8")
        self.assertIn("ReSyscallTrace.py", agent_txt)
        self.assertIn("ReHypervisorLab.py", agent_txt)
        self.assertIn("tools: read, grep, glob, bash, web_search", agent_txt.splitlines()[:12])
        self.assertTrue(skill_txt.startswith("---"))
        self.assertTrue(agent_txt.startswith("---"))


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    buf = io.StringIO()
    tr = unittest.TextTestRunner(stream=buf, verbosity=1)
    result = tr.run(suite)
    sys.stderr.write(buf.getvalue())
    ok = result.wasSuccessful()
    summary = {
        "status": "pass" if ok else "fail",
        "count": result.testsRun,
        "passed": result.testsRun - len(result.failures) - len(result.errors),
        "failed": len(result.failures) + len(result.errors),
        "failures_detected": len(result.failures),
        "errors_detected": len(result.errors),
    }
    print(json.dumps(summary, separators=(",", ":"), ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
