#!/usr/bin/env python3
"""Regression tests for non-blocking MCP stdin, per-request timeouts, and auto-reconnect."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("re_mcp", ROOT / "tools" / "Invoke-ReMcp.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def write_fake_server() -> Path:
    code = r'''
import json, sys, time, threading, os, pathlib

marker = os.environ.get("RE_FAKE_MARKER")
gen = 1
if marker:
    mp = pathlib.Path(marker)
    gen = int(mp.read_text().strip()) + 1 if mp.exists() else 1
    mp.write_text(str(gen))

calls = {"flaky": 0}
def slow():
    time.sleep(120)

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "test", "version": "1"}}}), flush=True)
    elif method == "tools/call":
        tool = msg.get("params", {}).get("name")
        if tool == "flaky":
            calls["flaky"] += 1
            if calls["flaky"] <= 2:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "bridge_error: identical socket failure"}]}}), flush=True)
            else:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": False, "content": [{"type": "text", "text": "OK"}]}}), flush=True)
        elif tool == "fatal":
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": "not_authorized: deterministic policy failure"}]}}), flush=True)
        elif tool == "wedged":
            if gen == 1:
                # Simulate a server wedged inside a backend call: never reply and NEVER read stdin again.
                time.sleep(120)
            else:
                print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": False, "content": [{"type": "text", "text": "RECOVERED_ON_GEN_" + str(gen)}]}}), flush=True)
        elif tool == "noread":
            # Server process stops reading stdin immediately so our pipe fills.
            time.sleep(120)
'''
    f = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    f.write(code)
    f.close()
    return Path(f.name)


def main() -> int:
    path = write_fake_server()
    marker = path.with_suffix(".marker")
    out = {"checks": {}}
    try:
        # 1) Non-blocking pipe writes when server never reads stdin again
        client = m.Client([sys.executable, str(path)], timeout=60)
        try:
            client.initialize(timeout=5)
            t0 = time.monotonic()
            # Send multiple large payloads (>512KB total) that fill any OS pipe buffer if writer blocks
            for i in range(4):
                try:
                    client.request("tools/call", {"name": "noread", "arguments": {"pad": "A" * 262144, "i": i}}, timeout=1.0)
                    raise AssertionError("expected timeout on noread")
                except RuntimeError as exc:
                    assert "Timed out" in str(exc) or "exited" in str(exc), str(exc)[:80]
            elapsed = time.monotonic() - t0
            assert elapsed < 7.0, f"caller blocked on full stdin pipe for {elapsed:.2f}s"
            out["checks"]["pipeFullDidNotBlockCaller"] = round(elapsed, 2)
        finally:
            client.close()

        # 2) Identical repeated bridge errors retried; non-bridge errors fail fast
        c2 = m.Client([sys.executable, str(path)], timeout=10)
        try:
            c2.initialize(timeout=5)
            r = m.call_tool_retry(c2, "flaky", {}, timeout=2.0, bridge_retry_seconds=10.0)
            assert r.get("structuredContent") is None and r.get("content"), r
            out["checks"]["identicalBridgeErrorsRetried"] = True
            t1 = time.monotonic()
            try:
                m.call_tool_retry(c2, "fatal", {}, timeout=2.0, bridge_retry_seconds=10.0)
                raise AssertionError("fatal error did not raise")
            except m.McpToolError:
                pass
            assert time.monotonic() - t1 < 2.0
            out["checks"]["nonBridgeErrorNotRetried"] = True
        finally:
            c2.close()

        # 3) Wedged server that never replies and stops reading stdin -> auto-restart recovers on gen 2
        if marker.exists():
            marker.unlink()
        env = dict(__import__("os").environ, RE_FAKE_MARKER=str(marker))
        c3 = m.Client([sys.executable, str(path)], timeout=60, env=env)
        try:
            c3.initialize(timeout=5)
            # Pre-fill gen-1 pipe via wedged + large payload requests? Direct call to wedged then call_tool_retry
            # Use call_tool_retry directly on a tool that hangs in gen 1:
            # Our fake hangs only on 'wedged', which sleeps 120s. call_tool_retry should time out twice (3s budget)
            # then restart() -> gen 2 answers immediately.
            t2 = time.monotonic()
            r3 = m.call_tool_retry(c3, "wedged", {}, timeout=1.0, bridge_retry_seconds=30.0, max_restarts=3)
            elapsed3 = time.monotonic() - t2
            text = m.response_text(r3)
            assert "RECOVERED_ON_GEN_2" in text, text[:300]
            assert elapsed3 < 25.0, f"reconnect took too long: {elapsed3:.1f}s"
            out["checks"]["autoReconnectRecoveredGen2"] = round(elapsed3, 2)
        finally:
            c3.close()

        # 4) Regression (E-097/E-093 root of false guest_exec bridge timeouts):
        # bridge_retry_seconds default 90s must NEVER truncate single non-retried timeout.
        class _FakeBudgetClient:
            def __init__(self, raise_timeout: bool) -> None:
                self.raise_timeout = raise_timeout
                self.timeouts: list[float] = []

            def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
                self.timeouts.append(float(timeout or 0.0))
                if self.raise_timeout:
                    raise RuntimeError("Timed out waiting for MCP response; fake")
                return {"isError": False, "content": [{"type": "text", "text": '{"ok": true}'}]}

        c_ok = _FakeBudgetClient(False)
        r4 = m.call_tool_retry(c_ok, "guest_exec", {"timeout_seconds": 420}, timeout=440.0, bridge_retry_seconds=90.0, retry_timeouts=False)
        assert c_ok.timeouts == [440.0], f"bridge_retry_seconds capped non-retried timeout: {c_ok.timeouts}"
        assert m.response_text(r4).strip() == '{"ok": true}'

        c_err = _FakeBudgetClient(True)
        try:
            m.call_tool_retry(c_err, "guest_exec", {"timeout_seconds": 420}, timeout=440.0, bridge_retry_seconds=90.0, retry_timeouts=False)
            raise AssertionError("expected McpBridgeTimeout on non-retried timeout")
        except m.McpBridgeTimeout:
            pass
        assert c_err.timeouts == [440.0], f"non-retried timeout was retried or clamped: {c_err.timeouts}"
        out["checks"]["nonRetriedHonorsFullPerAttemptTimeout"] = True

        out["status"] = "pass"
        print(json.dumps(out, indent=2))
        return 0
    finally:
        path.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
