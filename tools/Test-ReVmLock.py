#!/usr/bin/env python3
"""Tests for VM owner exclusivity, stale-lock reclamation, and process-tree shutdown."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from re_vm_lock import acquire, release  # noqa: E402

import importlib.util
spec = importlib.util.spec_from_file_location("re_mcp", Path(__file__).resolve().parent / "Invoke-ReMcp.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def test_locks() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        first = acquire("TESTVM", "owner-A", root)
        try:
            try:
                acquire("TESTVM", "owner-B", root)
                raise AssertionError("second owner acquired lock while first was alive")
            except RuntimeError as exc:
                assert "single live operator" in str(exc)

            # Non-owner token must not release lock
            assert release({"_path": first["_path"], "token": "forged-token"}) is False
            assert Path(first["_path"]).exists()
        finally:
            assert release(first) is True

        # Dead PID -> stale lock reclaimed
        dead = acquire("TESTVM", "short-lived", root)
        # Point lock record at a PID that does not exist (e.g. very high PID)
        rec = json.loads(Path(dead["_path"]).read_text())
        rec["pid"] = 2147483000
        Path(dead["_path"]).write_text(json.dumps(rec))
        reclaimed = acquire("TESTVM", "owner-C", root)
        assert release(reclaimed) is True
    return {"status": "pass"}


def test_tree_kill() -> dict:
    # Wrapper process (powershell.exe) spawns a child Python process that sleeps; close() must kill both.
    wrapper_py = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "import json\n"
        "print(json.dumps({'childPid': p.pid}), flush=True)\n"
        "time.sleep(120)\n"
    )
    script_path = Path(tempfile.gettempdir()) / f"re_tree_test_{int(time.time())}.py"
    script_path.write_text(wrapper_py, encoding="utf-8")
    client = m.Client([sys.executable, str(script_path)], timeout=10)
    child_pid = None
    try:
        msg = client.messages.get(timeout=15)
        child_pid = int(msg.get("childPid"))
        assert child_pid is not None, "wrapper did not report child PID"
        client.close()
        time.sleep(1)
        # Verify child PID no longer running
        out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", f"(Get-Process -Id {child_pid} -ErrorAction SilentlyContinue) -ne $null"], capture_output=True, text=True, timeout=10)
        alive = out.stdout.strip().lower() == "true"
        assert not alive, f"orphan child PID {child_pid} still running after client.close()"
        return {"status": "pass", "childPidKilled": child_pid}
    finally:
        script_path.unlink(missing_ok=True)


if __name__ == "__main__":
    r = {"locks": test_locks(), "treeKill": test_tree_kill()}
    print(json.dumps(r, indent=2))
