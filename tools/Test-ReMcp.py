#!/usr/bin/env python3
"""Smoke-test a stdio MCP server without launching a target VM or artifact.

Example:
  python tools/Test-ReMcp.py --require vm_start --require kd_connect -- \
    dotnet <workbench>/third_party/windbg-mcp/publish/WinDbgMCP.Server.dll
"""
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


class McpSmoke:
    def __init__(self, command: list[str], timeout: float):
        self.timeout = timeout
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=os.environ.copy(),
        )
        self.messages: queue.Queue[dict[str, Any]] = queue.Queue()
        self.errors: list[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            try:
                self.messages.put(json.loads(line))
            except json.JSONDecodeError:
                self.messages.put({"raw": line.rstrip()})

    def _read_stderr(self) -> None:
        assert self.process.stderr is not None
        for line in self.process.stderr:
            self.errors.append(line.rstrip())

    def call(self, payload: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()

    def response(self, request_id: int) -> dict[str, Any]:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None and self.messages.empty():
                raise RuntimeError(
                    f"MCP server exited with {self.process.returncode}; "
                    + " | ".join(self.errors[-8:])
                )
            try:
                message = self.messages.get(timeout=min(0.25, deadline - time.monotonic()))
            except queue.Empty:
                continue
            if message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError(f"MCP error: {message['error']}")
                return message
        raise RuntimeError(f"Timed out waiting for MCP response (id={request_id}, timeout={self.timeout:.0f}s); " + " | ".join(self.errors[-8:]))

    def close(self) -> None:
        if self.process.poll() is None:
            if sys.platform == "win32":
                import subprocess as sp
                sp.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"], capture_output=True, timeout=10)
            else:
                self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require", action="append", default=[], help="Required tool name; repeatable")
    parser.add_argument("--protocol-version", default="2025-06-18")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Server command after --")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a server command is required after --")

    smoke = McpSmoke(command, args.timeout)
    try:
        smoke.call({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": args.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "re-workbench-smoke", "version": "1.0"},
            },
        })
        initialized = smoke.response(1)
        server_info = initialized.get("result", {}).get("serverInfo", {})
        smoke.call({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        smoke.call({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listing = smoke.response(2)
        tools = listing.get("result", {}).get("tools", [])
        names = {tool.get("name") for tool in tools}
        missing = [name for name in args.require if name not in names]
        if missing:
            raise RuntimeError("Missing required tools: " + ", ".join(missing))
        print(json.dumps({
            "serverInfo": server_info,
            "toolCount": len(tools),
            "requiredTools": args.require,
            "status": "ok",
        }, indent=2))
        return 0
    finally:
        smoke.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"MCP smoke test failed: {exc}", file=sys.stderr)
        sys.exit(1)
