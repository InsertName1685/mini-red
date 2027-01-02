#!/usr/bin/env python3
"""Hermetic offline tests for Invoke-ReGuest.py (no VM, no hyperv-console required)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import re_vm_lock  # noqa: E402


class DummyLock:
    instances = 0

    def __init__(self, vm, owner="test"):
        DummyLock.instances += 1

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def load_helper():
    spec = importlib.util.spec_from_file_location("re_guest_helper", ROOT / "tools" / "Invoke-ReGuest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_with_fake(mod, argv, responder):
    """Run mod.main() with patched Client, TRANSFER_ROOT, and ReVmLock."""
    calls = []

    class FakeClient:
        def __init__(self, cmd, timeout):
            self.cmd = cmd
            self.timeout = timeout

        def initialize(self, *a, **k):
            return {"serverInfo": {"name": "fake"}}

        def request(self, method, params=None, timeout=None):
            # Mirror Client.request tool call semantics: call mod.call_tool_retry -> client.request("tools/call", ...)
            name = params.get("name")
            args = params.get("arguments", {})
            calls.append({"name": name, "arguments": args, "mcpTimeout": timeout})
            result = responder(name, args, calls)
            if isinstance(result, Exception):
                raise result
            return result

        def close(self):
            pass

    orig_client = mod.Client
    orig_transfer = mod.TRANSFER_ROOT
    orig_lock = re_vm_lock.ReVmLock
    orig_argv = sys.argv

    # Patch module.call_tool_retry's RuntimeError handling via real call_tool_retry
    mod.Client = FakeClient
    re_vm_lock.ReVmLock = DummyLock
    sys.argv = ["Invoke-ReGuest.py"] + argv
    buf = io.StringIO()
    err_buf = io.StringIO()
    rc = 0
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
            rc = mod.main()
    except SystemExit as e:
        rc = int(e.code or 0)
    finally:
        mod.Client = orig_client
        mod.TRANSFER_ROOT = orig_transfer
        re_vm_lock.ReVmLock = orig_lock
        sys.argv = orig_argv
    out_text = buf.getvalue().strip()
    parsed = json.loads(out_text) if out_text else {}
    run_with_fake.last_stderr = err_buf.getvalue()
    return rc, parsed, calls


def mcp_ok(payload: dict) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload}


def main() -> int:
    mod = load_helper()
    results = []

    with tempfile.TemporaryDirectory(prefix="re-guest-helper-test-") as td:
        tdp = Path(td)
        mod.TRANSFER_ROOT = (tdp / "transfer_root").resolve()
        mod.TRANSFER_ROOT.mkdir(parents=True, exist_ok=True)
        sys.modules["re_vm_lock"].ReVmLock = DummyLock

        # Patch load_helper's re_vm_lock import target inside main() by patching module in sys.modules
        # 1) --exec passes timeout_seconds, uses timeout+20 MCP budget, exits 0 on exit_code 0
        def ok_resp(tool, args, calls):
            if tool == "guest_exec":
                return mcp_ok({"execution": {"exit_code": 0, "output": "pong", "had_errors": False}})
            return mcp_ok({})

        rc, out, calls = run_with_fake(mod, ["--vm", "RE-Win11-Lab", "--exec", "whoami", "--timeout", "240", "--retry-seconds", "0"], ok_resp)
        assert rc == 0, (rc, out)
        exec_calls = [c for c in calls if c["name"] == "guest_exec"]
        assert len(exec_calls) == 1, exec_calls
        assert exec_calls[0]["arguments"].get("timeout_seconds") == 240, exec_calls[0]
        assert exec_calls[0]["mcpTimeout"] >= 255, exec_calls[0]
        results.append("timeout propagation to guest_exec timeout_seconds and MCP budget")

        # 2) Timeout on guest_exec must NOT retry by default (non-idempotent protection)
        def timeout_resp(tool, args, calls):
            raise RuntimeError("Timed out waiting for MCP response")

        rc, out, calls = run_with_fake(mod, ["--vm", "RE-Win11-Lab", "--exec", "Start-Process foo", "--timeout", "30", "--retry-seconds", "5"], timeout_resp)
        assert rc != 0, (rc, out)
        assert len([c for c in calls if c["name"] == "guest_exec"]) == 1, f"Timed-out guest_exec was retried! calls={len(calls)}"
        results.append("non-idempotent guest_exec timeout never retried by default")

        # 3) Non-zero guest exit code propagates to outer exit code
        rc, out, calls = run_with_fake(mod, ["--exec", "exit 42"], lambda t, a, c: mcp_ok({"execution": {"exit_code": 42, "output": "", "had_errors": False}}))
        assert rc != 0 and out.get("exitCode") == 42 and out.get("status") == "fail", (rc, out)
        results.append("non-zero guest exitCode reflected in outer exit code")

        # 4) Non-terminating PowerShell had_errors with exit_code 0 flagged by default, relaxed by --allow-had-errors
        had_err = lambda t, a, c: mcp_ok({"execution": {"exit_code": 0, "output": "partial", "had_errors": True, "error_records": ["x"]}})
        rc1, out1, _ = run_with_fake(mod, ["--exec", "x"], had_err)
        assert rc1 != 0 and out1.get("hadErrors") is True
        rc2, out2, _ = run_with_fake(mod, ["--exec", "x", "--allow-had-errors"], had_err)
        assert rc2 == 0 and out2.get("status") == "pass"
        results.append("had_errors surfaced in exit status with explicit opt-out")

        # 5) --exec-file passes exact script text with quotes and newlines verbatim
        ps1 = tdp / "probe.ps1"
        ps1_text = "$p = Get-Process -Name 'TargetApp'\nWrite-Output (\"PID=\" + $p.Id)\n"
        ps1.write_text(ps1_text, encoding="utf-8")
        rc, out, calls = run_with_fake(mod, ["--exec-file", str(ps1)], ok_resp)
        assert rc == 0
        sent = [c for c in calls if c["name"] == "guest_exec"][0]["arguments"]["command"]
        assert sent == ps1_text, repr(sent)
        results.append("--exec-file sends exact file contents without shell quote mangling")

        # 6) --put stages a file outside TRANSFER_ROOT into it and cleans up staged temp file
        src_outside = tdp / "payload.zip"
        src_outside.write_bytes(b"PK\x05\x06" + b"\x00" * 100)
        seen_put_paths = []

        def put_resp(tool, args, calls):
            if tool == "guest_put_file":
                lp = Path(args["local_path"])
                assert mod.TRANSFER_ROOT in lp.resolve().parents, f"local_path not under transfer root: {lp}"
                assert lp.is_file(), f"staged file missing before put: {lp}"
                seen_put_paths.append(lp)
                return mcp_ok({"ok": True})
            return mcp_ok({})

        rc, out, calls = run_with_fake(mod, ["--put", str(src_outside), "C:\\lab\\payload.zip"], put_resp)
        assert rc == 0 and out["status"] == "pass", (rc, out)
        assert seen_put_paths and not seen_put_paths[0].exists(), "staged temp file was not cleaned up after put"
        results.append("--put auto-stages external host files into transfer root and cleans up")

        # 7) --get retrieves via staging and places file at destination
        def get_resp(tool, args, calls):
            if tool == "guest_get_file":
                dl = Path(args["local_path"])
                dl.parent.mkdir(parents=True, exist_ok=True)
                dl.write_bytes(b"GUEST-DUMP-CONTENT")
                return mcp_ok({"ok": True})
            return mcp_ok({})

        dest_local = tdp / "exports" / "dump.dmp"
        rc, out, calls = run_with_fake(mod, ["--get", "C:\\lab\\evidence\\dump.dmp", str(dest_local)], get_resp)
        assert rc == 0 and dest_local.read_bytes() == b"GUEST-DUMP-CONTENT", (rc, out)
        results.append("--get retrieves guest file through staging into requested destination")
        # 8) Exception during --get returns rc=2 with valid JSON on stdout AND error summary on stderr, and cleans staged temps
        def get_raise(tool, args, calls):
            if tool == "guest_get_file":
                raise RuntimeError("simulated bridge failure during get")
            return mcp_ok({})

        rc, out, calls = run_with_fake(mod, ["--get", "C:\\lab\\evidence\\missing.dmp", str(tdp / "never_created.dmp"), "--retry-seconds", "0"], get_raise)
        assert rc == 2 and out.get("status") == "error" and "simulated bridge failure" in out.get("error", ""), (rc, out)
        assert "simulated bridge failure" in run_with_fake.last_stderr, repr(run_with_fake.last_stderr)
        assert out.get("get") == ["C:\\lab\\evidence\\missing.dmp", str(tdp / "never_created.dmp")], out
        stg = mod.TRANSFER_ROOT / "_re_guest_staging"
        leftover = list(stg.iterdir()) if stg.is_dir() else []
        assert not leftover, f"staged temp files leaked on get exception: {leftover}"
        results.append("--get exception emits valid JSON on stdout + stderr summary, rc=2, no leaked staged temps")

        # 9) guest_get_file success response without local file -> rc=1 status=fail and getError on stderr
        def get_nofile(tool, args, calls):
            if tool == "guest_get_file":
                return mcp_ok({"ok": True})
            return mcp_ok({})

        rc, out, calls = run_with_fake(mod, ["--get", "C:\\lab\\evidence\\nofile.dmp", str(tdp / "nofile_out.dmp"), "--retry-seconds", "0"], get_nofile)
        assert rc == 1 and out.get("status") == "fail" and out.get("getError"), (rc, out)
        assert "guest_get_file returned without a downloadable local file" in run_with_fake.last_stderr, repr(run_with_fake.last_stderr)
        results.append("--get missing local file reports getError on both JSON stdout and stderr")

    print(json.dumps({"status": "pass", "checks": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
