#!/usr/bin/env python3
"""Live Hyper-V MCP acceptance: checkpoint, guest I/O, console, CDB, restore."""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
VM = "RE-Win11-Lab"
OUT = ROOT / "cases" / ".scratch" / "hyperv-guest-acceptance"
TRANSFER = ROOT / "cases" / ".scratch" / "hyperv-transfer"
CDB = Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe")
WRAPPER = ROOT / "tools" / "Start-ReHyperVMcp.ps1"

spec = importlib.util.spec_from_file_location("re_mcp_invoker", ROOT / "tools" / "Invoke-ReMcp.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
Client = module.Client


def body(response: dict) -> dict:
    value = response.get("structuredContent")
    if isinstance(value, dict):
        return value
    for item in response.get("content", []):
        if item.get("type") == "text":
            try:
                parsed = json.loads(item.get("text", ""))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
    return {}


def text(response: dict) -> str:
    return "\n".join(item.get("text", "") for item in response.get("content", []) if item.get("type") == "text")


def parse_checkpoint_items(response: dict) -> list[dict[str, str]]:
    """Strict fail-closed parser for checkpoint_list.

    Raises on empty/unparseable bodies (e.g. body() == {}) so an inventory failure
    can never be mistaken for "zero checkpoints on the VM".
    """
    value = body(response)
    items = None
    if isinstance(value, dict):
        if isinstance(value.get("checkpoints"), list):
            items = value["checkpoints"]
        elif isinstance(value.get("snapshots"), list):
            items = value["snapshots"]
    if not isinstance(items, list):
        raise RuntimeError(f"checkpoint_list missing checkpoints list: {text(response)[:300]}")
    parsed: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            raise RuntimeError(f"checkpoint_list non-object entry: {item!r}")
        cid = item.get("id") or item.get("snapshot_id")
        cname = item.get("name")
        if not isinstance(cid, str) or not cid.strip() or not isinstance(cname, str):
            raise RuntimeError(f"checkpoint_list entry missing valid id/name: {item!r}")
        parsed.append({"id": cid.lower(), "name": cname})
    return parsed


def select_deletable_test_checkpoint(
    snapshot_id: str | None, initial_ids: set[str], allowed: bool
) -> str | None:
    """Return snapshot_id ONLY if it is positively identified, non-initial, and deletion is allowed."""
    if not snapshot_id or not allowed:
        return None
    sid = str(snapshot_id).strip().lower()
    if not sid or sid in {i.lower() for i in initial_ids}:
        return None
    return sid


REQUIRED_CLEANUP_KEYS = frozenset({"fixture", "cdb", "notepad"})
GUEST_CLEANUP_COMMAND = "[pscustomobject]@{fixture=[bool](Test-Path 'C:\\Tools\\re-hyperv-fixture.txt'); cdb=[bool](Test-Path 'C:\\Tools\\Cdb\\cdb.exe'); notepad=[bool](Get-Process -Name notepad -ErrorAction SilentlyContinue)} | ConvertTo-Json -Compress"


def parse_guest_cleanup_state(response: dict) -> dict[str, bool]:
    """Return guest cleanup state ONLY if execution.output is valid JSON with exactly
    fixture/cdb/notepad all strictly boolean False. Raises RuntimeError otherwise.
    """
    value = body(response)
    execution = value.get("execution") if isinstance(value, dict) else None
    if not isinstance(execution, dict):
        raise RuntimeError("guest cleanup verification response is missing execution object")
    output = execution.get("output")
    if not isinstance(output, str) or not output.strip():
        raise RuntimeError(f"guest cleanup verification missing non-empty execution.output: {str(execution)[:200]}")
    try:
        state = json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"guest cleanup output is not valid JSON: {output[:120]!r}") from exc
    if not isinstance(state, dict) or set(state.keys()) != REQUIRED_CLEANUP_KEYS:
        raise RuntimeError(f"guest cleanup keys must be exactly {sorted(REQUIRED_CLEANUP_KEYS)}: {state!r}")
    for key in ("fixture", "cdb", "notepad"):
        if state[key] is not False:
            raise RuntimeError(f"guest cleanup {key} is not explicitly False: {state[key]!r} (state={state})")
    return state


def finalize_guest_cleanup(
    call: Callable[..., dict],
    record: Callable[[str, dict], dict],
    *,
    no_restore: bool,
    initial_listed: bool,
    initial_snapshot_ids: set[str],
    snapshot_created: bool,
    snapshot_id: str | None,
    result: dict[str, Any],
    cleanup_verify_timeout: float = 150.0,
) -> dict[str, Any]:
    """Restore -> verify guest artifacts explicitly absent -> delete ONLY our own test checkpoint.

    - Never deletes pre-existing checkpoints, before guest verification, on failed restore,
      on malformed/unverified guest cleanup, or under --no-restore.
    - Retains rollback/ambiguous checkpoints on failure and reports their IDs/names.
    - Never swallows inventory/verification errors. Always returns result (never raises out).
    """
    initial_set = {i.lower() for i in initial_snapshot_ids}
    result["cleanup"]["verified"] = False
    sid_normalized = snapshot_id.lower() if snapshot_id else None
    can_restore = (
        initial_listed and snapshot_created and bool(sid_normalized)
        and sid_normalized not in initial_set and not no_restore
    )
    if can_restore:
        try:
            record("restore_power_off", call("vm_power", {"vm_name": VM, "action": "turn_off", "confirm_vm": VM}))
            record("restore_wait_off", call("vm_get", {"vm_name": VM, "wait_for": ["Off"], "timeout_seconds": 90}))
            record("checkpoint_restore", call("checkpoint", {"vm_name": VM, "action": "restore", "snapshot_id": snapshot_id, "confirm_vm": VM, "confirm_snapshot_id": snapshot_id}))
            record("restore_start", call("vm_power", {"vm_name": VM, "action": "start"}))
            result["cleanup"]["snapshotRestored"] = True
        except Exception as exc:
            result["cleanup"]["snapshotRestored"] = False
            result["cleanup"]["restoreError"] = str(exc)
            result["status"] = "fail"

        # Verify fixture/cdb/notepad are ALL explicitly False BEFORE considering deletion.
        if result["cleanup"].get("snapshotRestored") is True:
            cleanup_deadline = time.monotonic() + max(0.0, float(cleanup_verify_timeout))
            while True:
                try:
                    verification = call("guest_exec", {"vm_name": VM, "command": GUEST_CLEANUP_COMMAND}, retry_seconds=30)
                    state = parse_guest_cleanup_state(verification)
                    record("cleanup_verify", verification)
                    if state != {"fixture": False, "cdb": False, "notepad": False}:
                        raise RuntimeError(f"guest artifacts remained after restore: {state}")
                    result["cleanup"]["verified"] = True
                    break
                except Exception as exc:
                    if time.monotonic() >= cleanup_deadline:
                        result["cleanup"]["verificationError"] = f"post-restore guest cleanup verification failed: {exc}"
                        result["status"] = "fail"
                        break
                    time.sleep(min(5.0, max(0.0, cleanup_deadline - time.monotonic())))

        # Delete ONLY after BOTH verified restore AND verified clean guest state.
        allowed_to_delete = (
            result["cleanup"].get("snapshotRestored") is True
            and result["cleanup"].get("verified") is True
        )
        deletable = select_deletable_test_checkpoint(snapshot_id, initial_set, allowed_to_delete)
        if deletable:
            try:
                call("checkpoint", {"vm_name": VM, "action": "delete", "snapshot_id": snapshot_id, "confirm_vm": VM, "confirm_snapshot_id": snapshot_id})
                result["cleanup"]["snapshotDeleted"] = True
            except Exception as del_exc:
                result["cleanup"]["snapshotDeleted"] = False
                result["cleanup"]["deleteError"] = str(del_exc)
        else:
            result["cleanup"]["snapshotDeleted"] = False
            if result["cleanup"].get("snapshotRestored") is not True:
                result["cleanup"].setdefault("retainedReason", "restore failed or unverified; rollback checkpoint retained")
            else:
                result["cleanup"].setdefault("retainedReason", "guest cleanup not verified; rollback checkpoint retained")
            result["status"] = "fail"
    elif snapshot_created and not no_restore:
        result["cleanup"]["snapshotRestored"] = False
        result["cleanup"]["snapshotDeleted"] = False
        result["cleanup"]["retainedReason"] = "no positively identified test snapshot_id; checkpoints retained"
        result["status"] = "fail"
    elif no_restore:
        # --no-restore explicitly means keep guest state AND its rollback checkpoint; never delete.
        result["cleanup"]["snapshotRestored"] = False
        result["cleanup"]["snapshotDeleted"] = False
        result["cleanup"]["retainedReason"] = "--no-restore requested; test checkpoint and guest state retained"

    # Read-only inventory verification (fail-closed on ANY inventory or verification error).
    if not initial_listed:
        result["cleanup"]["inventoryVerified"] = False
        result["cleanup"]["verificationError"] = "initial checkpoint inventory was never verified; no deletion permitted"
        result["status"] = "fail"
    else:
        try:
            after_items = parse_checkpoint_items(call("checkpoint_list", {"vm_name": VM}, retry_seconds=30))
            after_ids = {item["id"] for item in after_items}
            result["cleanup"]["checkpointIdsAfter"] = sorted(after_ids)
            missing_initial = sorted(initial_set - after_ids)
            if missing_initial:
                raise RuntimeError(f"pre-existing checkpoints missing after run: {missing_initial}")
            retained = [item for item in after_items if item["id"] not in initial_set]
            result["cleanup"]["retainedCheckpoints"] = retained
            result["cleanup"]["inventoryVerified"] = True
            if retained and not no_restore:
                result["status"] = "fail"
                result["cleanup"].setdefault("retainedReason", "test/unidentified checkpoints retained after run")
        except Exception as inv_exc:
            result["cleanup"]["inventoryVerified"] = False
            result["cleanup"]["verificationError"] = str(inv_exc)
            result["status"] = "fail"

    result["cleanup"]["snapshotRetained"] = bool(snapshot_id and not result["cleanup"].get("snapshotDeleted", False))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-restore", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    TRANSFER.mkdir(parents=True, exist_ok=True)
    fixture = TRANSFER / "re-hyperv-fixture.txt"
    fixture.write_text("Hyper-V guest acceptance fixture\n", encoding="utf-8")
    fixture_hash = hashlib.sha256(fixture.read_bytes()).hexdigest()
    snapshot = "re-hyperv-acceptance-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    result = {"status": "running", "vm": VM, "snapshot": snapshot, "fixtureSha256": fixture_hash, "steps": [], "cleanup": {}}
    sys.path.insert(0, str(ROOT / "tools"))
    from re_vm_lock import ReVmLock
    vm_lock = ReVmLock(VM, owner="Test-ReHyperVGuest.py")
    try:
        vm_lock.__enter__()
    except Exception as lock_exc:
        result["status"] = "fail"
        result["error"] = f"VM lock unavailable: {lock_exc}"
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 1
    client = Client(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(WRAPPER)], 60)
    snapshot_id = None
    snapshot_created = False
    initial_snapshot_ids: set[str] = set()
    initial_listed = False

    def record(name: str, response: dict) -> dict:
        value = body(response)
        result["steps"].append({"name": name, "result": value or text(response)})
        print(f"[{name}] {json.dumps(value or text(response), ensure_ascii=False)[:1800]}", flush=True)
        return response

    call_tool_retry = module.call_tool_retry

    def call(tool: str, arguments: dict, retry_seconds: int = 0) -> dict:
        # Server checkpoint budget is 240s + up to 60s recovery; client cap must exceed both.
        cap = 340.0 if tool == "checkpoint" else (90.0 if tool in ("guest_put_file", "guest_get_file") else 20.0)
        response = call_tool_retry(client, tool, arguments, timeout=cap, bridge_retry_seconds=max(0.0, float(retry_seconds)))
        value = text(response).lower()
        if response.get("isError") or any(marker in value for marker in ("failed", "refused", "password is required", "not_found")):
            raise RuntimeError(f"{tool}: {text(response)}")
        return response

    try:
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "re-hyperv-acceptance", "version": "1.0"}})
        client.notify("notifications/initialized")
        record("vm_get", call("vm_get", {"vm_name": VM}))
        initial_items = parse_checkpoint_items(call("checkpoint_list", {"vm_name": VM}, retry_seconds=30))
        initial_snapshot_ids = {item["id"] for item in initial_items}
        initial_listed = True
        result["cleanup"]["checkpointIdsBefore"] = sorted(initial_snapshot_ids)

        created = record("checkpoint_create", call("checkpoint", {"vm_name": VM, "action": "create", "name": snapshot}))
        created_body = body(created)
        checkpoint_info = created_body.get("checkpoint", created_body)
        candidate_id = checkpoint_info.get("snapshot_id") or checkpoint_info.get("id") or checkpoint_info.get("checkpoint_id")
        if not candidate_id:
            listed_items = parse_checkpoint_items(call("checkpoint_list", {"vm_name": VM}, retry_seconds=30))
            matches = [item["id"] for item in listed_items if item["name"] == snapshot and item["id"] not in initial_snapshot_ids]
            if len(matches) == 1:
                candidate_id = matches[0]
        if not candidate_id:
            raise RuntimeError("checkpoint ID was not returned")
        snapshot_id = str(candidate_id).lower()
        if snapshot_id in initial_snapshot_ids:
            raise RuntimeError("resolved snapshot_id collides with a pre-existing checkpoint; refusing to use it")
        snapshot_created = True
        result["snapshotId"] = snapshot_id
        record("guest_identity", call("guest_exec", {"vm_name": VM, "command": "whoami; Write-Output RE_GUEST_OK; hostname"}, retry_seconds=150))
        guest_fixture = r"C:\Tools\re-hyperv-fixture.txt"
        record("guest_put_file", call("guest_put_file", {"vm_name": VM, "local_path": str(fixture), "guest_path": guest_fixture, "overwrite": True, "confirm_path": guest_fixture}))
        hashed = record("guest_hash", call("guest_exec", {"vm_name": VM, "command": f"(Get-FileHash -Algorithm SHA256 '{guest_fixture}').Hash"}, retry_seconds=60))
        if fixture_hash.lower() not in text(hashed).lower():
            raise RuntimeError("guest fixture hash mismatch")
        record("console_escape", call("console_input", {"vm_name": VM, "actions": [{"type": "keys", "keys": ["escape"]}]}))
        record("start_notepad", call("guest_exec", {"vm_name": VM, "command": "Start-Process -FilePath notepad.exe; Start-Sleep -Seconds 2"}, retry_seconds=60))
        processes = record("notepad_process", call("guest_report", {"vm_name": VM, "what": "processes", "name_contains": "notepad"}))
        if "notepad" not in text(processes).lower():
            raise RuntimeError("Notepad was not observed in the guest")
        screenshot = call("console_screenshot", {"vm_name": VM, "max_width": 1000})
        record("console_screenshot", screenshot)
        for item in screenshot.get("content", []):
            if item.get("type") == "image":
                (OUT / "console.png").write_bytes(base64.b64decode(item["data"]))
        if not CDB.is_file():
            raise RuntimeError(f"host cdb.exe not found: {CDB}")
        record("make_cdb_dir", call("guest_exec", {"vm_name": VM, "command": "New-Item -ItemType Directory -Force C:\\Tools\\Cdb | Out-Null"}, retry_seconds=60))
        cdb_fixture = TRANSFER / "cdb.exe"
        shutil.copyfile(CDB, cdb_fixture)
        record("transfer_cdb", call("guest_put_file", {"vm_name": VM, "local_path": str(cdb_fixture), "guest_path": r"C:\Tools\Cdb\cdb.exe", "overwrite": True, "confirm_path": r"C:\Tools\Cdb\cdb.exe"}))
        debug = record("cdb_debug", call("guest_exec", {"vm_name": VM, "command": r"& C:\Tools\Cdb\cdb.exe -n -c 'lm; q' C:\Windows\System32\where.exe"}, retry_seconds=60))
        if "ModLoad" not in text(debug) and "Windows Debugger" not in text(debug):
            raise RuntimeError("CDB did not produce debugger/module evidence")
        result["status"] = "pass"
    except Exception as exc:
        result["status"] = "fail"
        result["error"] = str(exc)
        print(f"ACCEPTANCE FAILURE: {exc}")
    finally:
        try:
            finalize_guest_cleanup(
                call, record,
                no_restore=args.no_restore,
                initial_listed=initial_listed,
                initial_snapshot_ids=initial_snapshot_ids,
                snapshot_created=snapshot_created,
                snapshot_id=snapshot_id,
                result=result,
            )
            result["finishedUtc"] = datetime.now(timezone.utc).isoformat()
            (OUT / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        finally:
            client.close()
            vm_lock.__exit__(None, None, None)
    print(json.dumps({"status": result["status"], "result": str(OUT / "result.json"), "snapshotId": snapshot_id}, indent=2))
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
