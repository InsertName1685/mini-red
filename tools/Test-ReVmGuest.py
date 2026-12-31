#!/usr/bin/env python3
"""Live VMware guest acceptance: checkpoint, execute, interact, debug, restore.

Requires tools/Configure-ReVmware.ps1 to have been completed locally. Secrets
stay in the MCP server's appsettings.json and are never printed by this test.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "third_party" / "windbg-mcp" / "publish" / "WinDbgMCP.Server.dll"
OUT = ROOT / "cases" / ".scratch" / "vm-guest-acceptance"
FIXTURE = OUT / "fixture.txt"
DBGSRV = Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\dbgsrv.exe")

spec = importlib.util.spec_from_file_location("re_mcp_invoker", ROOT / "tools" / "Invoke-ReMcp.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Client = module.Client


def text(result: dict) -> str:
    return "\n".join(item.get("text", "") for item in result.get("content", []) if item.get("type") == "text")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-debug", action="store_true")
    parser.add_argument("--no-restore", action="store_true", help="Retain the test state for manual inspection")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text("reverse-engineering-workbench guest acceptance\n", encoding="utf-8")
    fixture_hash = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    snapshot = "re-workbench-acceptance-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    result = {"status": "running", "snapshot": snapshot, "steps": [], "cleanup": {}, "fixtureSha256": fixture_hash}
    client = Client(["dotnet", str(SERVER)], 120)
    snapshot_created = False
    debugger_connected = False
    notepad_pid = None

    def record(name: str, value: str) -> str:
        result["steps"].append({"name": name, "output": value})
        print(f"[{name}] {value[:1200]}")
        return value

    def call(tool: str, arguments: dict | None = None) -> str:
        response = client.request("tools/call", {"name": tool, "arguments": arguments or {}})
        value = text(response)
        if response.get("isError") or any(marker in value.lower() for marker in ("failed:", "a password is required", "cannot open vm", "not connected to dbgsrv")):
            raise RuntimeError(f"{tool}: {value}")
        return value

    def state() -> str:
        return call("get_system_state")

    def field(value: str, name: str) -> str:
        match = re.search(rf"^{re.escape(name)}\s*(.+)$", value, re.MULTILINE)
        return match.group(1).strip() if match else ""

    try:
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-vm-acceptance", "version": "1.0"}})
        client.notify("notifications/initialized")
        initial = record("initial_state", state())
        initial_power = field(initial, "VM Power:")
        result["initialPower"] = initial_power
        record("snapshot_list", call("vm_snapshot_list"))
        record("snapshot_create", call("vm_snapshot_create", {"name": snapshot}))
        snapshot_created = True
        if initial_power.lower() != "running":
            record("vm_start", call("vm_start", {"headless": True}))
        deadline = time.monotonic() + 180
        while True:
            current = state()
            if "VMware Tools:      running" in current and "Guest Ops Available: True" in current:
                record("guest_ready", current)
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("VMware Tools/guest operations did not become ready: " + current)
            time.sleep(5)
        record("guest_whoami", call("guest_run_command", {"command": "whoami & echo RE_GUEST_OK", "timeoutSeconds": 30}))
        guest_fixture = r"C:\Windows\Temp\re-workbench-fixture.txt"
        record("transfer_to_guest", call("guest_transfer_to_vm", {"hostPath": str(FIXTURE), "guestPath": guest_fixture}))
        guest_hash = record("guest_hash", call("guest_run_command", {"command": f"certutil -hashfile {guest_fixture} SHA256", "timeoutSeconds": 30}))
        if fixture_hash.lower() not in guest_hash.lower().replace(" ", ""):
            raise RuntimeError("guest fixture SHA-256 did not match")
        record("guest_start_notepad", call("guest_run_command", {"command": r'start "" /min C:\Windows\System32\notepad.exe', "timeoutSeconds": 30}))
        time.sleep(3)
        processes = record("guest_processes", call("guest_list_processes"))
        match = re.search(r"notepad\.exe\D+(\d+)", processes, re.IGNORECASE)
        if not match:
            raise RuntimeError("Notepad PID was not observed")
        notepad_pid = int(match.group(1))
        result["notepadPid"] = notepad_pid
        record("guest_screenshot", call("vm_screenshot", {"outputPath": str(OUT / "guest.png")}))

        if not args.skip_debug:
            if not DBGSRV.is_file():
                raise RuntimeError(f"host dbgsrv.exe not found: {DBGSRV}")
            record("guest_make_debug_dir", call("guest_run_command", {"command": r"if not exist C:\Tools\DbgSrv mkdir C:\Tools\DbgSrv", "timeoutSeconds": 30}))
            record("transfer_dbgsrv", call("guest_transfer_to_vm", {"hostPath": str(DBGSRV), "guestPath": r"C:\Tools\DbgSrv\dbgsrv.exe"}))
            record("start_dbgsrv", call("guest_run_command", {"command": r'start "" /b C:\Tools\DbgSrv\dbgsrv.exe -t tcp:port=5064', "timeoutSeconds": 30}))
            time.sleep(3)
            ip = field(state(), "VM IP Address:")
            if not ip or ip == "unknown":
                raise RuntimeError("guest IP unavailable for dbgsrv")
            record("dbgsrv_connect", call("umd_dbgsrv_connect", {"vmIpAddress": ip, "port": 5064}))
            debugger_connected = True
            record("dbgsrv_attach", call("umd_dbgsrv_execute", {"action": "attach", "argument": str(notepad_pid)}))
            record("dbgsrv_lm", call("umd_dbgsrv_execute", {"action": "command", "argument": "lm", "timeoutSeconds": 30}))
            record("dbgsrv_detach", call("umd_dbgsrv_execute", {"action": "detach"}))
            record("dbgsrv_disconnect", call("umd_dbgsrv_execute", {"action": "disconnect"}))
            debugger_connected = False
        result["status"] = "pass"
    except Exception as exc:
        result["status"] = "fail"
        result["error"] = str(exc)
        print(f"ACCEPTANCE FAILURE: {exc}")
    finally:
        if debugger_connected:
            try:
                record("cleanup_debugger", call("umd_dbgsrv_execute", {"action": "disconnect"}))
            except Exception as exc:
                result["cleanup"]["debugger"] = str(exc)
        if notepad_pid is not None:
            try:
                record("cleanup_notepad", call("guest_kill_process", {"pid": notepad_pid}))
            except Exception as exc:
                result["cleanup"]["notepad"] = str(exc)
        if snapshot_created and not args.no_restore:
            try:
                record("snapshot_restore", call("vm_snapshot_restore", {"name": snapshot}))
                result["cleanup"]["snapshotRestored"] = True
                if result.get("initialPower", "").lower() != "running":
                    record("restore_power_off", call("vm_stop", {"hard": True}))
            except Exception as exc:
                result["cleanup"]["snapshotRestored"] = False
                result["cleanup"]["restoreError"] = str(exc)
                result["status"] = "fail"
        result["cleanup"]["snapshotRetained"] = snapshot_created
        result["finishedUtc"] = datetime.now(timezone.utc).isoformat()
        (OUT / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        client.close()
    print(json.dumps({"status": result["status"], "result": str(OUT / "result.json"), "snapshot": snapshot}, indent=2))
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
