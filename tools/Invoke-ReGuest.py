#!/usr/bin/env python3
"""Non-interactive Hyper-V guest helper using the project MCP wrapper and saved credential.

Never triggers a GUI credential prompt. Wraps guest_exec / guest_put_file / guest_get_file
with bounded retries on transient bridge errors and returns clean JSON on stdout.

Reliability guarantees:
- --timeout sets BOTH guest_exec `timeout_seconds` (server-side PowerShell Direct timeout)
  and the MCP per-request budget (+20s margin), so --timeout is never silently ignored.
- guest_exec never retries host-side timeouts by default (a timed-out guest command may still
  be running in the guest; blind retry spawns duplicate targets/monitors). Pass --retry-timeouts
  only for proven idempotent commands. Transient bridge connection errors still retry within
  --retry-seconds.
- --exec-file passes a UTF-8 .ps1 file's exact text (no bash/PowerShell quote mangling).
- Files outside HYPERV_MCP_TRANSFER_ROOT are staged through a temporary directory under the
  transfer root automatically.
- Outer process exit code reflects success: 0 only when guest exitCode==0 (and no hadErrors
  unless --allow-had-errors) and transfer succeeded; non-zero otherwise.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "tools" / "Start-ReHyperVMcp.ps1"
TRANSFER_ROOT = Path(os.environ.get("HYPERV_MCP_TRANSFER_ROOT", str(ROOT / "cases" / ".scratch" / "hyperv-transfer"))).resolve()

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


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _stage_path(suffix: str = ".tmp") -> Path:
    d = TRANSFER_ROOT / "_re_guest_staging"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{uuid.uuid4().hex}{suffix}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vm", default="RE-Win11-Lab")
    parser.add_argument("--exec", dest="command", help="PowerShell command to execute in guest (verbatim)")
    parser.add_argument("--exec-file", type=Path, help="Read PowerShell script text from UTF-8 file (avoids quote escaping bugs)")
    parser.add_argument("--put", nargs=2, metavar=("LOCAL", "GUEST"), help="Copy a host file into guest (hash verified by server)")
    parser.add_argument("--get", nargs=2, metavar=("GUEST", "LOCAL"), help="Copy a guest file to host (hash verified by server)")
    parser.add_argument("--retry-seconds", type=float, default=90)
    parser.add_argument("--timeout", type=float, default=240, help="Guest command timeout seconds (MCP budget = timeout+20s)")
    parser.add_argument("--retry-timeouts", action="store_true", help="DANGER: allow guest_exec timeout retries (only for idempotent commands)")
    parser.add_argument("--allow-had-errors", action="store_true", help="Exit 0 even if guest reported non-terminating PowerShell had_errors")
    parser.add_argument("--no-lock", action="store_true", help="Skip single-owner VM lock (only when caller already holds the lease)")
    args = parser.parse_args()

    script_text = None
    if args.exec_file is not None:
        if not args.exec_file.is_file():
            parser.error(f"--exec-file not found: {args.exec_file}")
        script_text = args.exec_file.read_text(encoding="utf-8-sig")
    elif args.command is not None:
        script_text = args.command

    if script_text is None and not args.put and not args.get:
        parser.error("provide --exec, --exec-file, --put, or --get")

    sys.path.insert(0, str(ROOT / "tools"))
    from re_vm_lock import ReVmLock

    client = Client(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(WRAPPER), "-VmName", args.vm],
        args.timeout + 30.0,
    )
    lock = None if args.no_lock else ReVmLock(args.vm, owner="Invoke-ReGuest.py")
    staged_temps: list[Path] = []
    try:
        if lock is not None:
            lock.__enter__()
        client.initialize(
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-guest-helper", "version": "2.0"}},
            timeout=min(90.0, args.timeout),
        )

        call_tool_retry = module.call_tool_retry

        def call(tool: str, arguments: dict, per_attempt_timeout: float, allow_timeout_retry: bool) -> dict:
            # Never let the cumulative bridge retry window cut a first attempt short.
            bridge_budget = max(float(args.retry_seconds), float(per_attempt_timeout) + 5.0)
            return call_tool_retry(
                client,
                tool,
                arguments,
                timeout=per_attempt_timeout,
                bridge_retry_seconds=bridge_budget,
                retry_timeouts=allow_timeout_retry,
            )

        out: dict = {"vm": args.vm, "status": "pass"}
        failed = False

        if args.put:
            local_s, guest_s = args.put
            local_p = Path(local_s).resolve()
            put_local = local_p
            if not _is_under(local_p, TRANSFER_ROOT):
                put_local = _stage_path(local_p.suffix or ".bin")
                staged_temps.append(put_local)
                put_local.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(local_p, put_local)
            b = body_of(call("guest_put_file", {
                "vm_name": args.vm, "local_path": str(put_local), "guest_path": guest_s,
                "overwrite": True, "confirm_path": guest_s,
            }, args.timeout, True))
            out["put"] = b

        if args.get:
            guest_s, local_s = args.get
            dest_p = Path(local_s).resolve()
            dl_local = _stage_path(Path(guest_s).suffix or ".bin")
            staged_temps.append(dl_local)
            b = body_of(call("guest_get_file", {
                "vm_name": args.vm, "guest_path": guest_s, "local_path": str(dl_local),
                "overwrite": True, "confirm_path": str(dl_local),
            }, args.timeout, True))
            out["get"] = b
            src_file = Path(dl_local)
            # Server may place downloaded file at requested path; locate it if structured response names another
            if not src_file.is_file() and isinstance(b, dict):
                for k in ("local_path", "path", "host_path", "downloaded_to"):
                    v = b.get(k)
                    if isinstance(v, str) and Path(v).is_file():
                        src_file = Path(v)
                        break
            if src_file.is_file():
                dest_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dest_p)
                out["getLocalPath"] = str(dest_p)
                out["getLocalBytes"] = dest_p.stat().st_size
            else:
                failed = True
                out["getError"] = "guest_get_file returned without a downloadable local file"
            if out.get("getError"):
                print(f"Invoke-ReGuest --get failed ({args.vm}): {out['getError']} (staged={dl_local})", file=sys.stderr)

        if script_text is not None:
            guest_timeout = max(10, min(3600, int(args.timeout)))
            response = call("guest_exec", {
                "vm_name": args.vm, "command": script_text, "timeout_seconds": guest_timeout,
            }, args.timeout + 20.0, args.retry_timeouts)
            b = body_of(response)
            execution = b.get("execution", {}) if isinstance(b.get("execution"), dict) else {}
            out["exitCode"] = execution.get("exit_code", execution.get("exitCode"))
            out["output"] = execution.get("output", text_of(response))
            out["hadErrors"] = bool(execution.get("had_errors", False))
            out["errorRecords"] = execution.get("error_records", [])
            out["outputTruncated"] = execution.get("output_truncated", False)
            out["raw"] = b if not execution else None
            ec = out["exitCode"]
            if ec != 0 or (out["hadErrors"] and not args.allow_had_errors):
                failed = True

        if failed:
            out["status"] = "fail"
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if not failed else 1
    except Exception as exc:
        err_obj = {"status": "error", "vm": args.vm, "error": str(exc)}
        if args.get:
            err_obj["get"] = list(args.get)
        print(f"Invoke-ReGuest error ({args.vm}): {exc}" + (f" while --get {args.get[0]} -> {args.get[1]}" if args.get else ""), file=sys.stderr)
        print(json.dumps(err_obj, indent=2, ensure_ascii=False))
        return 2
    finally:
        for p in staged_temps:
            try:
                if p.exists():
                    p.unlink()
            except Exception:
                pass
        client.close()
        if lock is not None:
            lock.__exit__(None, None, None)


if __name__ == "__main__":
    raise SystemExit(main())
