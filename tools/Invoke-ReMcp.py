#!/usr/bin/env python3
"""Stdio MCP client with non-blocking writes, per-request timeouts, and clean tree lifecycle."""
from __future__ import annotations

import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time
from typing import Any


class McpToolError(RuntimeError):
    """Non-bridge MCP tool error; never retried."""


class McpBridgeTimeout(TimeoutError):
    """Bridge/timeout retry budget exhausted."""


BRIDGE_MARKERS = (
    "bridge_error",
    "the hyper-v socket target process has ended",
    "remote session might have ended",
    "a failure occurred while attempting to connect to the target virtual machine",
    "the credential is invalid",
)


def response_text(response: dict) -> str:
    return "\n".join(item.get("text", "") for item in response.get("content", []) if item.get("type") == "text")


class Client:
    """Newline-delimited JSON-RPC stdio client.

    A background writer thread owns pipe writes and flushes so a server that stops
    reading stdin can never block the caller thread. On timeout/retry recovery,
    restart() tree-kills the whole process tree and spawns a fresh MCP server.
    """

    def __init__(self, command: list[str], timeout: float, env: dict[str, str] | None = None):
        self.command = list(command)
        self.timeout = float(timeout)
        self.env = dict(env) if env is not None else os.environ.copy()
        self.counter = 0
        self._init_params: dict[str, Any] | None = None
        self._closed = False
        self.process: subprocess.Popen | None = None
        self.messages: queue.Queue[dict[str, Any]] = queue.Queue()
        self.errors: list[str] = []
        self._write_q: queue.Queue[Any] = queue.Queue()
        self._spawn()

    def _spawn(self) -> None:
        self.messages = queue.Queue()
        self.errors = []
        self._write_q = queue.Queue()
        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self.env,
        )
        self.process = proc
        q = self.messages
        wq = self._write_q
        threading.Thread(target=self._read_stdout, args=(proc, q), daemon=True).start()
        threading.Thread(target=self._read_stderr, args=(proc,), daemon=True).start()
        threading.Thread(target=self._writer_loop, args=(proc, wq, q), daemon=True).start()

    def _read_stdout(self, proc: subprocess.Popen, q: queue.Queue) -> None:
        try:
            for line in proc.stdout:
                try:
                    q.put(json.loads(line))
                except json.JSONDecodeError:
                    q.put({"raw": line.rstrip()})
        except Exception:
            pass

    def _read_stderr(self, proc: subprocess.Popen) -> None:
        try:
            for line in proc.stderr:
                self.errors.append(line.rstrip())
                if len(self.errors) > 200:
                    del self.errors[:100]
        except Exception:
            pass

    def _writer_loop(self, proc: subprocess.Popen, wq: queue.Queue, q: queue.Queue) -> None:
        while True:
            item = wq.get()
            if item is None:
                break
            try:
                if proc.stdin is None:
                    raise BrokenPipeError("stdin closed")
                proc.stdin.write(item)
                proc.stdin.flush()
            except Exception as exc:
                q.put({"_writer_dead": True, "error": str(exc)})
                break

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        budget = self.timeout if timeout is None else max(0.1, float(timeout))
        deadline = time.monotonic() + budget
        self.counter += 1
        request_id = self.counter
        proc = self.process
        q = self.messages
        if proc is None or proc.poll() is not None:
            raise RuntimeError(f"MCP server exited {getattr(proc, 'returncode', None)}: " + " | ".join(self.errors[-8:]))

        line = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}) + "\n"
        self._write_q.put(line)  # Non-blocking put into unbounded queue; writer thread flushes.

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("Timed out waiting for MCP response; " + " | ".join(self.errors[-8:]))
            if proc.poll() is not None and q.empty():
                raise RuntimeError(f"MCP server exited {proc.returncode}: " + " | ".join(self.errors[-8:]))
            try:
                message = q.get(timeout=min(0.2, remaining))
            except queue.Empty:
                continue
            if not isinstance(message, dict):
                continue
            if message.get("_writer_dead"):
                raise RuntimeError("MCP stdin writer failed: " + str(message.get("error")))
            if message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError(json.dumps(message["error"]))
                return message.get("result")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        if self.process is None or self.process.poll() is not None:
            return
        self._write_q.put(json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}}) + "\n")

    def initialize(self, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        p = params or {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-mcp-client", "version": "1.0"}}
        r = self.request("initialize", p, timeout=timeout)
        self._init_params = p
        self.notify("notifications/initialized")
        return r

    def restart(self, timeout: float = 25.0) -> Any:
        """Kill current server process tree and spawn a fresh instance, re-initializing if done before."""
        init_params = self._init_params
        self.close()
        self._closed = False
        self._spawn()
        if init_params is not None:
            return self._restart_init(init_params, timeout)
        return None

    def _restart_init(self, init_params: dict[str, Any], timeout: float) -> Any:
        r = self.request("initialize", init_params, timeout=timeout)
        self.notify("notifications/initialized")
        return r

    def close(self) -> None:
        proc = self.process
        if proc is None:
            return
        try:
            self._write_q.put(None)  # Signal writer thread to exit.
        except Exception:
            pass
        if proc.poll() is None:
            if os.name == "nt":
                try:
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=10)
                except Exception:
                    pass
            else:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except Exception:
                    pass


def call_tool_retry(
    client: Client,
    tool: str,
    arguments: dict,
    timeout: float = 20.0,
    bridge_retry_seconds: float = 0.0,
    max_restarts: int = 3,
    retry_timeouts: bool = True,
) -> dict:
    """Call an MCP tool with bounded per-attempt timeouts and bounded bridge retries.

    - Non-bridge isError responses raise McpToolError immediately (never retried).
    - Unexpected non-timeout RuntimeError raises immediately.
    - Timeouts and bridge errors retry within bridge_retry_seconds.
    - After 2 consecutive timeouts (server-side wedge / stopped reading stdin), restarts
      the MCP process tree and re-initializes it up to max_restarts times per call,
      only when sufficient retry budget remains.
    """
    # bridge_retry_seconds is a cumulative retry budget, NOT a ceiling on a single
    # attempt's timeout. When retry_timeouts=False (non-idempotent guest_exec) the
    # single explicit timeout must be honored end-to-end.
    retry_until = (time.monotonic() + bridge_retry_seconds) if (bridge_retry_seconds > 0 and retry_timeouts) else None
    last_err = ""
    consecutive_timeouts = 0
    restarts = 0

    while True:
        remaining = (retry_until - time.monotonic()) if retry_until is not None else timeout
        if remaining <= 0:
            raise McpBridgeTimeout(f"{tool} bridge retry budget exhausted: {last_err}")
        budget = min(float(timeout), remaining) if retry_until is not None else float(timeout)

        try:
            r = client.request("tools/call", {"name": tool, "arguments": arguments}, timeout=max(0.1, budget))
        except RuntimeError as exc:
            msg = str(exc)
            is_timeout = "Timed out waiting for MCP response" in msg or "MCP server exited" in msg or "MCP stdin writer failed" in msg
            if not is_timeout:
                raise
            if not retry_timeouts:
                raise McpBridgeTimeout(f"{tool} timed out/connection lost without retry (retry_timeouts=False): {msg[:200]}")
            last_err = msg[:300]
            consecutive_timeouts += 1
        else:
            txt = response_text(r)
            low = txt.lower()
            bridge = any(marker in low for marker in BRIDGE_MARKERS)
            if r.get("isError") and not bridge:
                raise McpToolError(f"{tool} error: {txt[:600]}")
            if not bridge:
                return r
            last_err = txt[:300]
            consecutive_timeouts = 0

        if retry_until is None or time.monotonic() >= retry_until:
            raise McpBridgeTimeout(f"{tool} timed out/bridge failed (bridge_retry_seconds={bridge_retry_seconds}): {last_err}")

        # Reconnect after repeated timeouts when enough retry budget remains.
        if consecutive_timeouts >= 2 and restarts < max_restarts:
            budget_after = retry_until - time.monotonic()
            if budget_after > 15.0:
                restarts += 1
                try:
                    client.restart(timeout=min(20.0, budget_after - 10.0))
                    consecutive_timeouts = 0
                except Exception as rex:
                    last_err = f"MCP reconnect failed: {str(rex)[:200]}"
            else:
                time.sleep(min(3.0, max(0.05, budget_after)))
        else:
            time.sleep(min(3.0, max(0.05, retry_until - time.monotonic())))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", help="tool to call; omit to list tools")
    parser.add_argument("--arguments", default="{}", help="JSON object of tool arguments")
    parser.add_argument("--schema", action="store_true", help="include schemas when listing")
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- followed by server command")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("provide -- followed by the MCP server command")
    client = Client(command, args.timeout)
    try:
        client.initialize(timeout=args.timeout)
        if args.tool:
            res = client.request("tools/call", {"name": args.tool, "arguments": json.loads(args.arguments)}, timeout=args.timeout)
        else:
            res = client.request("tools/list", {}, timeout=args.timeout)
        if args.schema and not args.tool:
            print(json.dumps(res, indent=2))
        elif args.tool:
            print(json.dumps(res, indent=2))
        else:
            print(json.dumps({"tools": [{"name": t["name"]} for t in res.get("tools", [])]}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc), "stderr": client.errors[-8:]}, indent=2), file=sys.stderr)
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
