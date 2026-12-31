#!/usr/bin/env python3
"""Non-interactive Hyper-V guest helper using the project MCP wrapper and saved credential.

Never triggers a GUI credential prompt. Wraps guest_exec with bounded retries on transient
PowerShell Direct bridge failures and returns clean JSON on stdout.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "tools" / "Start-ReHyperVMcp.ps1"

spec = importlib.util.spec_from_file_location("re_mcp_invoker", ROOT / "tools" / "Invoke-ReMcp.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Client = module.Client


def text_of(response: dict) -> str:
    return "\n".join(item.get("text", "") for item in response.get("content", []) if item.get("type") == "text")


def body_of(response: dict) -> dict:
    value = response.get("structuredContent")
    if isinstance(value, dict):
        return value
    for item in response.get("content", []):
        if item.get("type") == "text":
            try:
                parsed = json.loads(item["text"])
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
    return {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", default="RE-Win11-Lab")
    parser.add_argument("--exec", dest="command", help="PowerShell command to execute in guest")
    parser.add_argument("--put", nargs=2, metavar=("LOCAL", "GUEST"), help="Copy a local file into guest")
    parser.add_argument("--retry-seconds", type=float, default=90)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--no-lock", action="store_true", help="Skip single-owner VM lock (only when caller already holds the lease)")
    args = parser.parse_args()
    if not args.command and not args.put:
        parser.error("provide --exec or --put")

    import sys as _sys
    _sys.path.insert(0, str(ROOT / "tools"))
    from re_vm_lock import ReVmLock

    client = Client(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(WRAPPER), "-VmName", args.vm],
        args.timeout,
    )
    lock = None if args.no_lock else ReVmLock(args.vm, owner="Invoke-ReGuest.py")
    try:
        if lock is not None:
            lock.__enter__()
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-guest-helper", "version": "1.0"}})
        client.notify("notifications/initialized")

        call_tool_retry = module.call_tool_retry

        def call(tool: str, arguments: dict, retry_seconds: float) -> dict:
            try:
                return call_tool_retry(client, tool, arguments, timeout=20.0, bridge_retry_seconds=retry_seconds)
            except Exception as exc:
                raise RuntimeError(str(exc)) from exc

        out: dict = {"vm": args.vm}
        if args.put:
            local_path, guest_path = args.put
            out["put"] = body_of(call("guest_put_file", {"vm_name": args.vm, "local_path": local_path, "guest_path": guest_path, "overwrite": True, "confirm_path": guest_path}, args.retry_seconds))
        if args.command:
            response = call("guest_exec", {"vm_name": args.vm, "command": args.command}, args.retry_seconds)
            b = body_of(response)
            execution = b.get("execution", {}) if isinstance(b.get("execution"), dict) else {}
            out["exitCode"] = execution.get("exit_code", execution.get("exitCode"))
            out["output"] = execution.get("output", text_of(response))
            out["hadErrors"] = execution.get("had_errors", False)
            out["errorRecords"] = execution.get("error_records", [])
            out["outputTruncated"] = execution.get("output_truncated", False)
            out["raw"] = b if not execution else None
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1
    finally:
        client.close()
        if lock is not None:
            lock.__exit__(None, None, None)


if __name__ == "__main__":
    raise SystemExit(main())
