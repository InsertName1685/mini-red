#!/usr/bin/env python3
"""Offline deterministic tests for RePsDirectGuestRunner.py (zero live Hyper-V or VM calls).

Real host component use is restricted to:
  - PowerShell Parser AST parsing of controller script (never executed against VMs).
  - Executing controller with invalid/protected VM name or missing credential path which
    exits BEFORE Get-VM / Import-Clixml (verifies fail-before-Hyper-V boundary on real PowerShell).
All happy-path guest ops use an injected mock `runner` callable.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TOOL_PATH = HERE / "RePsDirectGuestRunner.py"

SPEC = importlib.util.spec_from_file_location("mred_psdirect_mod", str(TOOL_PATH))
assert SPEC and SPEC.loader
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class MredPsDirectRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._ctx = tempfile.TemporaryDirectory(prefix="mred_psdir_test_")
        self.tmp = Path(self._ctx.name)
        self.addCleanup(self._ctx.cleanup)
        self.cred = self.tmp / "cred.clixml"
        self.cred.write_text("<Objs><PSCredential>dpapi-blob-placeholder-for-unit-test-only-123456</PSCredential></Objs>", encoding="utf-8")
        self.lock_root = self.tmp / "locks"
        self.lock_root.mkdir()

    def cli(self, args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("MRED_PSDIRECT_CRED_CLIXML", None)
        env.pop("MRED_PSDIRECT_CRED_MAP", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run([sys.executable, "-B", str(TOOL_PATH)] + args, cwd=str(self.tmp), capture_output=True, text=True, timeout=30, env=env)

    def make_plan(self, **over: object) -> dict:
        base: dict = {
            "vm": "MredDisp-UnitTest1", "allowed_exact": "", "credential_clixml": str(self.cred),
            "kind": "exec_text", "values": ["Write-Output 'HELLO_MARK'"], "timeout_s": 60, "lock_wait_s": 5,
        }
        base.update(over)
        return base

    def run_ctrl_raw(self, extra_args: list[str]) -> subprocess.CompletedProcess[str]:
        ctrl = self.tmp / "controller_under_test.ps1"
        ctrl.write_text(m.render_controller_ps1(), encoding="ascii")
        return subprocess.run([
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(ctrl),
        ] + extra_args, capture_output=True, text=True, timeout=30, cwd=str(self.tmp))

    # 1..8 CLI, self-test, credential resolution and validation

    def test_01_self_test_pure_and_help_exit_zero(self) -> None:
        r_st = self.cli(["--self-test"])
        self.assertEqual(r_st.returncode, 0, r_st.stderr + r_st.stdout)
        self.assertEqual(r_st.stderr, "")
        d = json.loads(r_st.stdout.strip())
        self.assertEqual(d["status"], "pass")
        self.assertEqual(d["count"], d["passed"])
        self.assertGreaterEqual(d["count"], 7)
        r_h = self.cli(["--help"])
        self.assertEqual(r_h.returncode, 0)
        self.assertIn("Usage:", r_h.stdout)

    def test_02_no_lock_flag_refused_exit_2_before_any_work(self) -> None:
        before = set(self.tmp.iterdir())
        r = self.cli(["--vm", "MredDisp-Abcd1234", "--no-lock", "--exec", "whoami"])
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stderr, "")
        d = json.loads(r.stdout.strip())
        self.assertEqual(d["error_code"], "no_lock_forbidden")
        self.assertEqual(set(self.tmp.iterdir()), before)

    def test_03_invalid_flags_missing_ops_and_two_ops_exit_2_json(self) -> None:
        local_f = self.tmp / "dummy_local.bin"
        local_f.write_bytes(b"abc")
        cases = [
            ["--vm", "MredDisp-Abcd1234", "--unknown-flag", "x"],
            ["--exec", "hi"],
            ["--vm", "MredDisp-Abcd1234"],
            ["--vm", "MredDisp-Abcd1234", "--exec", "hi", "--put", str(local_f), r"C:\g\x.bin"],
            ["--vm", "MredDisp-Abcd1234", "--exec", "hi", "--retry-timeouts"],
        ]
        for args in cases:
            with self.subTest(args=args):
                r = self.cli(args, {"MRED_PSDIRECT_CRED_CLIXML": str(self.cred)})
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                obj = json.loads(r.stdout.strip())
                self.assertEqual(obj["status"], "error")

    def test_04_missing_credential_refused_exit_2_without_controller_tempfile(self) -> None:
        tdir = Path(tempfile.gettempdir())
        before = set(tdir.glob("mred_psdirect_ctrl_*.ps1"))
        r = self.cli(["--vm", "MredDisp-Abcd1234", "--exec", "whoami"])
        self.assertEqual(r.returncode, 2)
        d = json.loads(r.stdout.strip())
        self.assertEqual(d["error_code"], "invalid_input")
        self.assertIn("Credential", d["message"])
        self.assertEqual(set(tdir.glob("mred_psdirect_ctrl_*.ps1")), before)

    def test_05_credential_resolution_precedence_and_map_case_insensitive(self) -> None:
        other_cred = self.tmp / "map_cred.clixml"
        other_cred.write_text("<Objs>" + ("x" * 300) + "</Objs>", encoding="utf-8")
        mp = self.tmp / "map.json"
        mp.write_text(json.dumps({"mreddisp-maptarget": str(other_cred)}), encoding="utf-8")

        ns = m.build_parser().parse_args(["--vm", "MredDisp-MapTarget", "--exec", "hi"])
        p1 = m.build_runner_plan(ns, env={"MRED_PSDIRECT_CRED_MAP": str(mp)})
        self.assertEqual(Path(p1["credential_clixml"]), other_cred.resolve())

        p2 = m.build_runner_plan(ns, env={"MRED_PSDIRECT_CRED_MAP": str(mp), "MRED_PSDIRECT_CRED_CLIXML": str(self.cred)})
        self.assertEqual(Path(p2["credential_clixml"]), other_cred.resolve(), "map lookup should win over generic single path")

        ns_cli = m.build_parser().parse_args(["--vm", "MredDisp-MapTarget", "--exec", "hi", "--credential-clixml", str(self.cred)])
        p3 = m.build_runner_plan(ns_cli, env={"MRED_PSDIRECT_CRED_MAP": str(mp)})
        self.assertEqual(Path(p3["credential_clixml"]), self.cred.resolve(), "explicit CLI flag should win")

        bad_tiny = self.tmp / "tiny.clixml"
        bad_tiny.write_bytes(b"tiny")
        with self.assertRaises(ValueError):
            m.resolve_credential_clixml("MredDisp-MapTarget", str(bad_tiny), {})
        txt = self.tmp / "cred.txt"
        txt.write_text("x" * 200)
        with self.assertRaises(ValueError):
            m.resolve_credential_clixml("MredDisp-MapTarget", str(txt), {})

    def test_06_vm_name_policy_truth_table_python(self) -> None:
        self.assertEqual(m.validate_vm_name_python("MredDisp-Abcd1234"), "MredDisp-Abcd1234")
        self.assertEqual(m.validate_vm_name_python("ReMredDisp-abcd"), "ReMredDisp-abcd")
        self.assertEqual(m.validate_vm_name_python("MredLabOwn01", "MredLabOwn01"), "MredLabOwn01")
        for bad_args in [
            ("RE-Win11-Lab", ""),
            ("RE-Win11-Lab", "RE-Win11-Lab"),
            ("re-win11-lab", "RE-WIN11-LAB"),
            ("MredDisp-ab", ""),
            ("OtherLabVm", ""),
        ]:
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(ValueError):
                    m.validate_vm_name_python(*bad_args)

    def test_07_timeout_and_lock_wait_bounds(self) -> None:
        for bad_t in (4, 1201, 0, -5):
            ns = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec", "hi", "--timeout", str(bad_t), "--credential-clixml", str(self.cred)])
            with self.assertRaises(ValueError):
                m.build_runner_plan(ns)
        ns_hi = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec", "hi", "--timeout", "1200", "--lock-wait-s", "9999", "--credential-clixml", str(self.cred)])
        self.assertEqual(m.build_runner_plan(ns_hi)["lock_wait_s"], 600)
        ns_lo = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec", "hi", "--timeout", "5", "--lock-wait-s", "0", "--credential-clixml", str(self.cred)])
        self.assertEqual(m.build_runner_plan(ns_lo)["lock_wait_s"], 1)

    def test_08_resolve_op_and_plan_value_validation(self) -> None:
        ns_bad = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec-file", str(self.tmp / "nope.ps1")])
        with self.assertRaises(ValueError):
            m.resolve_op_from_ns(ns_bad)
        ps1 = self.tmp / "s.ps1"
        ps1.write_text("Write-Output ok", encoding="utf-8")
        ns_ef = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec-file", str(ps1)])
        self.assertEqual(m.resolve_op_from_ns(ns_ef)[0], "exec_file")
        ns_put_bad = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--put", str(self.tmp / "no_local.bin"), r"C:\g\x"])
        with self.assertRaises(ValueError):
            m.resolve_op_from_ns(ns_put_bad)
        ns_get = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--get", r"C:\g\x", r"C:\host\y"])
        self.assertEqual(m.resolve_op_from_ns(ns_get), ("get", [r"C:\g\x", r"C:\host\y"]))
        with self.assertRaises(ValueError):
            m.build_runner_plan(m.build_parser().parse_args(["--vm", "MredDisp-A\nB", "--exec", "hi", "--credential-clixml", str(self.cred)]))

    # 9..11 Real PowerShell AST + pre-Get-VM refusal checks (never touches Hyper-V)

    def test_09_ps_controller_ast_parse_zero_errors(self) -> None:
        ps1 = self.tmp / "ctrl_ast.ps1"
        ps1.write_text(m.render_controller_ps1(), encoding="ascii")
        code = f"$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('{str(ps1)}',[ref]$t,[ref]$e)|Out-Null;Write-Output ('ERR=' + $e.Count + ';TOK=' + $t.Count)"
        import base64
        b64 = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-EncodedCommand", b64], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ERR=0;", r.stdout, r.stdout + r.stderr)

    def test_10_real_controller_refuses_re_win11_lab_before_cred_and_getvm(self) -> None:
        r = self.run_ctrl_raw(["-Op", "exec", "-VmName", "RE-Win11-Lab", "-CredPath", r"C:\nonexistent_noncred.clixml"])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip().startswith("{")]
        self.assertTrue(lines, r.stdout)
        obj = json.loads(lines[-1])
        self.assertEqual(obj["error_code"], "vm_name_not_allowed")
        self.assertEqual(obj["status"], "fail")

    def test_11_real_controller_refuses_missing_cred_and_non_disp_vm_before_getvm(self) -> None:
        r1 = self.run_ctrl_raw(["-Op", "exec", "-VmName", "MredDisp-UnitTest9", "-CredPath", r"C:\nonexistent_noncred.clixml"])
        self.assertEqual(r1.returncode, 2)
        obj1 = json.loads([ln for ln in r1.stdout.splitlines() if ln.strip().startswith("{")][-1])
        self.assertEqual(obj1["error_code"], "cred_file_missing")

        r2 = self.run_ctrl_raw(["-Op", "exec", "-VmName", "NonDisposableVM9", "-CredPath", str(self.cred)])
        self.assertEqual(r2.returncode, 2)
        obj2 = json.loads([ln for ln in r2.stdout.splitlines() if ln.strip().startswith("{")][-1])
        self.assertEqual(obj2["error_code"], "vm_name_not_allowed")

    # 12..15 Mocked run_psdirect execution behavior and cleanup

    def test_12_mock_exec_unicode_roundtrip_and_temp_file_cleanup(self) -> None:
        uni = 'Write-Output "héllo ☕ unicode"'
        plan = self.make_plan(values=[uni])
        tdir = Path(tempfile.gettempdir())
        before_ctrl = set(tdir.glob("mred_psdirect_ctrl_*.ps1"))
        before_scr = set(tdir.glob("mred_psdirect_script_*.ps1"))

        def mock_runner(ctrl_path: Path, args_dict: dict[str, str], t_s: float) -> dict:
            self.assertTrue(ctrl_path.is_file())
            self.assertEqual(args_dict["Op"], "exec")
            self.assertEqual(args_dict["VmName"], "MredDisp-UnitTest1")
            self.assertEqual(Path(args_dict["ScriptTextPath"]).read_text(encoding="utf-8"), uni)
            obj = {"status": "pass", "exitCode": 0, "hadErrors": False, "output": "héllo ☕ unicode\n__DONE__"}
            return {"returncode": 0, "timed_out": False, "stdout": json.dumps(obj) + "\n", "stderr": "", "elapsed_s": 0.02}

        rc, obj = m.run_psdirect(plan, runner=mock_runner, lock_root=self.lock_root)
        self.assertEqual(rc, 0)
        self.assertEqual(obj["output"], "héllo ☕ unicode\n__DONE__")
        self.assertEqual(list(self.lock_root.iterdir()), [])
        self.assertEqual(set(tdir.glob("mred_psdirect_ctrl_*.ps1")), before_ctrl)
        self.assertEqual(set(tdir.glob("mred_psdirect_script_*.ps1")), before_scr)

    def test_13_mock_guest_exit_91_propagated_with_output_for_bridge(self) -> None:
        def mock_runner(ctrl_path, args_dict, t_s):
            obj = {"status": "fail", "exitCode": 91, "hadErrors": True, "output": "mred_stage=hash_mismatch\n", "error_code": None}
            return {"returncode": 1, "timed_out": False, "stdout": json.dumps(obj) + "\n", "stderr": "", "elapsed_s": 0.02}
        rc, obj = m.run_psdirect(self.make_plan(), runner=mock_runner, lock_root=self.lock_root)
        self.assertEqual(rc, 1)
        self.assertEqual(obj["exitCode"], 91)
        self.assertIn("hash_mismatch", obj["output"])
        self.assertEqual(list(self.lock_root.iterdir()), [])

    def test_14_mock_host_timeout_and_non_json_output_clean_fail_lock_released(self) -> None:
        def tmo_runner(ctrl_path, args_dict, t_s):
            return {"returncode": -98, "timed_out": True, "stdout": "", "stderr": "", "elapsed_s": t_s}
        rc1, o1 = m.run_psdirect(self.make_plan(), runner=tmo_runner, lock_root=self.lock_root)
        self.assertEqual(rc1, 1)
        self.assertEqual(o1["error_code"], "host_controller_timeout")
        self.assertIs(o1["timed_out"], True)
        self.assertEqual(list(self.lock_root.iterdir()), [])

        def garb_runner(ctrl_path, args_dict, t_s):
            return {"returncode": 0, "timed_out": False, "stdout": "not json at all\nstill not", "stderr": "boom", "elapsed_s": 0.01}
        rc2, o2 = m.run_psdirect(self.make_plan(), runner=garb_runner, lock_root=self.lock_root)
        self.assertEqual(rc2, 1)
        self.assertEqual(o2["error_code"], "controller_non_json_output")
        self.assertIn("boom", o2["stderr_tail"])
        self.assertEqual(list(self.lock_root.iterdir()), [])

    def test_15_put_get_argument_orientation_never_swapped(self) -> None:
        seen: list[dict] = []
        def mock_runner(ctrl_path, args_dict, t_s):
            seen.append(dict(args_dict))
            return {"returncode": 0, "timed_out": False, "stdout": json.dumps({"status": "pass", "exitCode": 0, "hadErrors": False}) + "\n", "stderr": "", "elapsed_s": 0.01}
        m.run_psdirect(self.make_plan(kind="put", values=[r"C:\host_dir\a.zip", r"C:\guest_dir\b.zip"]), runner=mock_runner, lock_root=self.lock_root)
        m.run_psdirect(self.make_plan(kind="get", values=[r"C:\guest_dir\c.zip", r"C:\host_dir\d.zip"]), runner=mock_runner, lock_root=self.lock_root)
        self.assertEqual(seen[0]["Op"], "put")
        self.assertEqual(seen[0]["HostPath"], r"C:\host_dir\a.zip")
        self.assertEqual(seen[0]["GuestPath"], r"C:\guest_dir\b.zip")
        self.assertEqual(seen[1]["Op"], "get")
        self.assertEqual(seen[1]["GuestPath"], r"C:\guest_dir\c.zip")
        self.assertEqual(seen[1]["HostPath"], r"C:\host_dir\d.zip")

    # 16..20 Locking & PID liveness

    def test_16_local_lock_blocks_second_owner_and_releases(self) -> None:
        l1 = m.LocalVmRunLock("MredDisp-LockTestA", lock_root=self.lock_root)
        l2 = m.LocalVmRunLock("MredDisp-LockTestA", lock_root=self.lock_root)
        l1.acquire()
        try:
            with self.assertRaises(RuntimeError):
                l2.acquire(timeout_s=0.6)
        finally:
            self.assertTrue(l1.release())
        l2.acquire(timeout_s=2.0)
        self.assertTrue(l2.release())
        self.assertEqual(list(self.lock_root.iterdir()), [])

    def test_17_stale_dead_pid_lock_adopted_with_new_token(self) -> None:
        proc = subprocess.Popen([sys.executable, "-c", ""], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait(timeout=15)
        self.assertFalse(m._pid_alive(proc.pid), "reaped child process PID must not be alive")
        lk = m.LocalVmRunLock("MredDisp-StaleLock", lock_root=self.lock_root)
        lk.path.mkdir()
        (lk.path / m.LOCK_OWNER_FILE).write_text(json.dumps({"token": "deadowner", "pid": proc.pid, "created": time.time() - 10}), encoding="utf-8")
        lk.acquire(timeout_s=3.0)
        meta = json.loads((lk.path / m.LOCK_OWNER_FILE).read_text(encoding="utf-8"))
        self.assertEqual(meta["token"], lk.token)
        self.assertNotEqual(meta["token"], "deadowner")
        self.assertTrue(lk.release())
        self.assertFalse(lk.path.exists())

    def test_18_token_mismatch_release_refuses_deletion(self) -> None:
        lk = m.LocalVmRunLock("MredDisp-TokenTest", lock_root=self.lock_root)
        lk.acquire()
        orig = (lk.path / m.LOCK_OWNER_FILE).read_text(encoding="utf-8")
        (lk.path / m.LOCK_OWNER_FILE).write_text(json.dumps({"token": "other-owner-token", "pid": os.getpid()}), encoding="utf-8")
        self.assertFalse(lk.release())
        self.assertTrue(lk.path.exists(), "lock dir must not be deleted on token mismatch")
        (lk.path / m.LOCK_OWNER_FILE).write_text(orig, encoding="utf-8")
        self.assertTrue(lk.release())
        self.assertFalse(lk.path.exists())

    def test_19_context_manager_releases_on_exception_and_idempotent_nonacquired_release(self) -> None:
        path_ref = None
        try:
            with m.LocalVmRunLock("MredDisp-CtxTest", lock_root=self.lock_root) as lk:
                path_ref = lk.path
                raise RuntimeError("boom inside context")
        except RuntimeError:
            pass
        self.assertIsNotNone(path_ref)
        self.assertFalse(path_ref.exists())
        unacquired = m.LocalVmRunLock("MredDisp-NeverAcq", lock_root=self.lock_root)
        self.assertTrue(unacquired.release())

    def test_20_pid_alive_self_and_zero_negative(self) -> None:
        self.assertTrue(m._pid_alive(os.getpid()))
        self.assertFalse(m._pid_alive(0))
        self.assertFalse(m._pid_alive(-5))

    # 21..26 Remaining guards, static safety and CLI boundary

    def test_21_oversize_exec_and_lock_parent_not_directory(self) -> None:
        ns = m.build_parser().parse_args(["--vm", "MredDisp-Abcd1234", "--exec", "x" * (4 * 1024 * 1024 + 1), "--credential-clixml", str(self.cred)])
        with self.assertRaises(ValueError):
            m.build_runner_plan(ns)
        file_parent = self.tmp / "i_am_a_file"
        file_parent.write_bytes(b"not a directory")
        lk = m.LocalVmRunLock("MredDisp-FileParent", lock_root=file_parent)
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            lk.acquire(timeout_s=5)
        self.assertLess(time.monotonic() - t0, 2.0, "NotADirectoryError must raise immediately, not spin until timeout")

    def test_22_controller_static_non_mutating_hyperv_surface(self) -> None:
        ps = m.render_controller_ps1()
        for forbidden in ("Remove-VM", "Stop-VM", "Restart-VM", "Set-VM ", "New-VM", "Mount-VHD", "Dismount-VHD", "bcdedit", "Import-Certificate", "Cert:\\LocalMachine\\Root"):
            self.assertNotIn(forbidden, ps, f"runner controller must not contain {forbidden}")
        for required in ("RE-Win11-Lab", "Copy-VMFile", "FileSource Host", "SHA256", "ReadToEndAsync", "Import-Clixml"):
            self.assertIn(required, ps)

    def test_23_cli_refuses_protected_vm_with_env_cred_exit_2_before_temp_controller(self) -> None:
        tdir = Path(tempfile.gettempdir())
        before = set(tdir.glob("mred_psdirect_ctrl_*.ps1"))
        r = self.cli(["--vm", "RE-Win11-Lab", "--exec", "whoami"], {"MRED_PSDIRECT_CRED_CLIXML": str(self.cred)})
        self.assertEqual(r.returncode, 2)
        obj = json.loads(r.stdout.strip())
        self.assertEqual(obj["status"], "error")
        self.assertEqual(set(tdir.glob("mred_psdirect_ctrl_*.ps1")), before)

    def test_24_controller_param_block_declares_all_required_options(self) -> None:
        head = m.render_controller_ps1().split("$ErrorActionPreference", 1)[0]
        for p in ("$Op", "$VmName", "$CredPath", "$GuestPath", "$HostPath", "$ScriptTextPath", "$AllowedVmExact", "$TimeoutSec"):
            self.assertIn(p, head)

    def test_25_lock_acquire_sets_acquired_flag_and_double_release_safe(self) -> None:
        lk = m.LocalVmRunLock("MredDisp-DoubleRel", lock_root=self.lock_root)
        self.assertFalse(lk.acquired)
        lk.acquire(timeout_s=1.0)
        self.assertTrue(lk.acquired)
        self.assertTrue(lk.release())
        self.assertFalse(lk.acquired)
        self.assertTrue(lk.release())

    def test_26_mock_put_and_get_rc_and_hash_keys_preserved(self) -> None:
        def mock_runner(ctrl_path, args_dict, t_s):
            obj = {"status": "pass", "exitCode": 0, "hadErrors": False, "sha256": "a" * 64, "getLocalPath": args_dict.get("HostPath")}
            return {"returncode": 0, "timed_out": False, "stdout": json.dumps(obj, indent=2) + "\n", "stderr": "", "elapsed_s": 0.01}
        rc1, o1 = m.run_psdirect(self.make_plan(kind="get", values=[r"C:\g\f.zip", r"C:\h\f.zip"]), runner=mock_runner, lock_root=self.lock_root)
        self.assertEqual(rc1, 0)
        self.assertEqual(o1["sha256"], "a" * 64)
        self.assertEqual(o1["getLocalPath"], r"C:\h\f.zip")

    def test_27_read_exec_script_text_tolerates_powershell_utf8_bom(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mred_bom_test_") as td:
            p_bom = Path(td) / "with_bom.ps1"
            p_plain = Path(td) / "plain.ps1"
            body = "Write-Output 'MRED_OK'\n"
            p_bom.write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8"))
            p_plain.write_bytes(body.encode("utf-8"))
            self.assertEqual(m.read_exec_script_text(p_bom), body)
            self.assertEqual(m.read_exec_script_text(p_plain), body)
            ctrl = m.render_controller_ps1()
            self.assertNotIn("-SessionOption", ctrl)
            self.assertNotIn("New-PSSessionOption", ctrl)
            # Host command metadata proof: Invoke-Command VMName parameter set has no SessionOption parameter.
            ps_meta = (
                "$ps = (Get-Command Invoke-Command).ParameterSets | Where-Object { $_.Name -eq 'VMName' };"
                "($ps.Parameters.Name -contains 'SessionOption') | ConvertTo-Json -Compress"
            )
            import base64, subprocess
            enc = base64.b64encode(ps_meta.encode("utf-16le")).decode("ascii")
            rmeta = subprocess.run(["powershell.exe", "-NoProfile", "-OutputFormat", "Text", "-EncodedCommand", enc], capture_output=True, text=True, timeout=30)
            self.assertEqual(rmeta.returncode, 0, rmeta.stderr)
            self.assertEqual(rmeta.stdout.strip(), "false")


if __name__ == "__main__":
    import io
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredPsDirectRunnerTests)
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    failures = []
    for test_obj, tb in result.failures + result.errors:
        failures.append({"test": str(test_obj), "summary": tb.strip().splitlines()[-1][:400]})
    summary = {
        "status": "pass" if result.wasSuccessful() else "fail", "ok": result.wasSuccessful(),
        "count": result.testsRun, "passed": result.testsRun - len(failures) - len(result.skipped),
        "failed": len(failures), "skipped": len(result.skipped), "failures": failures,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    raise SystemExit(0 if summary["ok"] else 1)
