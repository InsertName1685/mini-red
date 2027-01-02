#!/usr/bin/env python3
"""Offline deterministic tests for ReHostHypervGate.py.

Uses ONLY temporary lock/holder files in TemporaryDirectory (never touches production host gate
files) and injected fake lease/transient checkers (never calls Hyper-V or re_memory). Tests
cross-process OS byte locking and crash-safety with real child Pythons.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TOOL = HERE / "ReHostHypervGate.py"
SPEC = importlib.util.spec_from_file_location("mred_gate_mod", str(TOOL))
assert SPEC and SPEC.loader
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(float(s))
        self.t += max(float(s), 0.001)


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="mred_gate_test_")
        self.root = Path(self.td.name)
        self.lp = self.root / "gate.lock"
        self.hp = self.root / "holder.json"

    def tearDown(self) -> None:
        self.td.cleanup()

    def _free_checkers(self):
        return (lambda: (False, {"ok": True}), lambda: (False, {"state": "Running"}))

    def test_01_default_paths_match_agreed_contract(self) -> None:
        self.assertEqual(m.DEFAULT_LOCK_PATH.name, "mred_host_hyperv_serialize.lock")
        self.assertEqual(m.DEFAULT_HOLDER_JSON.name, "mred_host_hyperv_holder.json")
        self.assertNotIn("Running", m.RE_TRANSIENT_STATES)
        self.assertIn("Restoring", m.RE_TRANSIENT_STATES)

    def test_02_acquire_release_holder_token_and_lock_state(self) -> None:
        lc, tc = self._free_checkers()
        self.assertTrue(m.probe_lock_free(self.lp))
        h = m.acquire_host_hyperv_gate(owner="mini-red-fork", vm_name="MredTest1", lock_path=self.lp, holder_json=self.hp, re_lease_checker=lc, re_transient_checker=tc, poll_s=0.05)
        try:
            self.assertFalse(m.probe_lock_free(self.lp))
            doc = m.read_holder(self.hp)
            self.assertTrue(doc["active"])
            self.assertEqual(doc["token"], h.token)
            self.assertEqual(doc["pid"], __import__("os").getpid())
            self.assertTrue(m.holder_is_active_live(doc))
        finally:
            h.release()
        self.assertTrue(m.probe_lock_free(self.lp))
        self.assertFalse(m.read_holder(self.hp)["active"])

    def test_03_cross_process_lock_blocks_and_wrap_holds_in_wrapper_pid_and_propagates_rc7_and_stdout(self) -> None:
        child_py = (
            "import json,os,sys,subprocess;"
            "from pathlib import Path;"
            "hp=Path(sys.argv[1]); lp=Path(sys.argv[2]);"
            "d=json.loads(hp.read_text(encoding='utf-8'));"
            "probe=('import os,msvcrt,sys\\nfd=os.open(sys.argv[1],os.O_RDWR)\\nos.lseek(fd,0,0)\\n"
            "try:\\n msvcrt.locking(fd,msvcrt.LK_NBLCK,1); print(\\\"FREE\\\")\\n"
            "except OSError:\\n print(\\\"BLOCKED\\\")\\n');"
            "r=subprocess.run([sys.executable,'-B','-c',probe,str(lp)],capture_output=True,text=True,timeout=15);"
            "obs={'holder_pid': d['pid'], 'probe_output': r.stdout.strip(), 'child_pid': os.getpid(), 'holder_is_not_child': d['pid']!=os.getpid()};"
            "print(json.dumps(obs)); sys.exit(7)"
        )
        cmd = [
            sys.executable, "-B", str(TOOL), "wrap", "--owner", "test-wrap", "--lock-path", str(self.lp),
            "--holder-json", str(self.hp), "--no-defer-re-lease", "--", sys.executable, "-B", "-c", child_py, str(self.hp), str(self.lp),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
        self.assertEqual(r.returncode, 7, f"wrap must propagate child rc 7, got {r.returncode}: stderr={r.stderr[-400:]} stdout={r.stdout[-400:]}")
        lines = [ln for ln in r.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, f"wrapper must not pollute child stdout: {r.stdout!r}")
        obs = json.loads(lines[0])
        gate_ev = None
        for ln in r.stderr.splitlines():
            ln = ln.strip()
            if ln.startswith("{") and '"gate_event"' in ln:
                cand = json.loads(ln)
                if cand.get("gate_event") == "acquired":
                    gate_ev = cand
                    break
        self.assertIsNotNone(gate_ev, f"wrapper missing gate_event on stderr: {r.stderr[-400:]}")
        self.assertEqual(obs["holder_pid"], gate_ev["pid"], "holder.json pid must equal wrapper process own pid")
        self.assertNotEqual(obs["holder_pid"], obs["child_pid"])
        self.assertTrue(obs["holder_is_not_child"])
        self.assertEqual(obs["probe_output"], "BLOCKED", "byte lock must be held during child lifetime")
        self.assertTrue(m.probe_lock_free(self.lp), "lock must be released after wrap exits")
        self.assertFalse(m.read_holder(self.hp)["active"])

    def test_04_hard_kill_of_wrapper_os_releases_byte_lock_automatically(self) -> None:
        ready = self.root / "ready.json"
        cmd = [
            sys.executable, "-B", str(TOOL), "hold", "--owner", "crash-holder", "--duration-s", "120",
            "--lock-path", str(self.lp), "--holder-json", str(self.hp), "--no-defer-re-lease",
            "--ready-file", str(ready),
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.time() + 15
            while not ready.is_file() and time.time() < deadline:
                time.sleep(0.1)
            self.assertTrue(ready.is_file(), "holder failed to acquire within 15s")
            self.assertFalse(m.probe_lock_free(self.lp))
            p.kill()  # hard kill: no Python finally runs!
            p.wait(timeout=10)
            # Windows releases byte-range locks on process handle close immediately
            deadline = time.time() + 10
            freed = False
            while time.time() < deadline:
                if m.probe_lock_free(self.lp):
                    freed = True
                    break
                time.sleep(0.1)
            self.assertTrue(freed, "OS did not release byte lock after hard process kill")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)

    def test_05_defers_on_re_lease_without_holding_os_lock_and_fake_clock_no_real_sleep(self) -> None:
        clock = FakeClock()
        calls = {"n": 0, "lock_free_during_sleeps": []}
        real_sleep = clock.sleep

        def lease_chk():
            calls["n"] += 1
            busy = calls["n"] <= 3
            return busy, {"call": calls["n"]}

        def sleep_wrap(s):
            calls["lock_free_during_sleeps"].append(m.probe_lock_free(self.lp))
            real_sleep(s)

        h = m.acquire_host_hyperv_gate(
            owner="mini-red-fork", lock_path=self.lp, holder_json=self.hp,
            re_lease_checker=lease_chk, re_transient_checker=self._free_checkers()[1],
            sleep_fn=sleep_wrap, clock_fn=clock.monotonic, poll_s=2.0, timeout_s=600.0,
        )
        try:
            self.assertTrue(calls["lock_free_during_sleeps"])
            self.assertTrue(all(calls["lock_free_during_sleeps"]))
        finally:
            h.release()

    def test_06_defers_on_transient_re_state_and_releases_os_lock_before_sleeping(self) -> None:
        clock = FakeClock()
        seen = {"trans_calls": 0, "free_on_sleep": []}
        real_sleep = clock.sleep

        def trans_chk():
            seen["trans_calls"] += 1
            if seen["trans_calls"] <= 2:
                return True, {"state": "Restoring"}
            return False, {"state": "Running"}  # idle Running must NOT block!

        def sleep_wrap(s):
            seen["free_on_sleep"].append(m.probe_lock_free(self.lp))
            real_sleep(s)

        h = m.acquire_host_hyperv_gate(
            owner="mini-red-fork", lock_path=self.lp, holder_json=self.hp,
            re_lease_checker=self._free_checkers()[0], re_transient_checker=trans_chk,
            sleep_fn=sleep_wrap, clock_fn=clock.monotonic, poll_s=3.0, timeout_s=600.0,
        )
        try:
            self.assertEqual(seen["trans_calls"], 3)
            self.assertTrue(seen["free_on_sleep"] and all(seen["free_on_sleep"]))
        finally:
            h.release()

    def test_07_stale_holder_json_dead_pid_does_not_block_and_different_owner_live_does(self) -> None:
        m.write_holder_atomic(self.hp, {"active": True, "owner": "crashed-other", "pid": 99999991, "token": "old"})
        lc, tc = self._free_checkers()
        h = m.acquire_host_hyperv_gate(owner="new-owner", lock_path=self.lp, holder_json=self.hp, re_lease_checker=lc, re_transient_checker=tc)
        h.release()

        # Live OTHER owner in holder.json blocks without stealing
        import os
        m.write_holder_atomic(self.hp, {"active": True, "owner": "other-live-holder", "pid": os.getpid(), "token": "other-live"})
        clock = FakeClock()
        # Make lock path actually free (it is free); holder.json active check runs BEFORE OS lock -> loops until timeout
        with self.assertRaises(m.GateTimeoutError):
            m.acquire_host_hyperv_gate(
                owner="new-owner", lock_path=self.lp, holder_json=self.hp,
                re_lease_checker=lc, re_transient_checker=tc, clock_fn=clock.monotonic, sleep_fn=clock.sleep, timeout_s=20.0, poll_s=2.0,
            )
        self.assertTrue(m.probe_lock_free(self.lp))

    def test_08_lease_timeout_fails_closed_leaves_no_lock_or_active_holder(self) -> None:
        clock = FakeClock()
        with self.assertRaises(m.GateTimeoutError):
            m.acquire_host_hyperv_gate(
                owner="mini-red-fork", lock_path=self.lp, holder_json=self.hp,
                re_lease_checker=lambda: (True, {"fail_closed": True}), re_transient_checker=self._free_checkers()[1],
                clock_fn=clock.monotonic, sleep_fn=clock.sleep, timeout_s=60.0, poll_s=5.0,
            )
        self.assertTrue(m.probe_lock_free(self.lp))

    def test_09_context_manager_releases_on_exception_and_self_test_cli_and_status_cli(self) -> None:
        lc, tc = self._free_checkers()
        with self.assertRaises(ValueError):
            with m.host_hyperv_gate(owner="ctx-test", lock_path=self.lp, holder_json=self.hp, re_lease_checker=lc, re_transient_checker=tc):
                self.assertFalse(m.probe_lock_free(self.lp))
                raise ValueError("boom inside gate")
        self.assertTrue(m.probe_lock_free(self.lp))

        r_st = subprocess.run([sys.executable, "-B", str(TOOL), "--self-test"], capture_output=True, text=True, timeout=20)
        self.assertEqual(r_st.returncode, 0, r_st.stdout)
        self.assertTrue(json.loads(r_st.stdout)["ok"])

        r_stat = subprocess.run([sys.executable, "-B", str(TOOL), "status", "--lock-path", str(self.lp), "--holder-json", str(self.hp), "--no-lease-query"], capture_output=True, text=True, timeout=20)
        self.assertEqual(r_stat.returncode, 0)
        sj = json.loads(r_stat.stdout.strip())
        self.assertTrue(sj["lock_free"])

        # Wrap with missing child command must exit 2 and never hold lock
        r_bad = subprocess.run([sys.executable, "-B", str(TOOL), "wrap", "--owner", "x", "--lock-path", str(self.lp), "--holder-json", str(self.hp), "--"], capture_output=True, text=True, timeout=20)
        self.assertEqual(r_bad.returncode, 2)
        self.assertTrue(m.probe_lock_free(self.lp))


if __name__ == "__main__":
    import io
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(GateTests)
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    failures = [{"test": str(t), "summary": tb.strip().splitlines()[-1][:400], "trace": tb[-1500:]} for t, tb in (result.failures + result.errors)]
    summary = {
        "status": "pass" if result.wasSuccessful() else "fail", "ok": result.wasSuccessful(),
        "count": result.testsRun, "passed": result.testsRun - len(failures), "failed": len(failures), "failures": failures,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True) + "\n")
    raise SystemExit(0 if summary["ok"] else 1)
