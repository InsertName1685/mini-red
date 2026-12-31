#!/usr/bin/env python3
"""Exclusive per-VM owner lock with stale-owner and PID-reuse checks.

Only one operator process may hold a VM lease. Locks are atomic create-only files
recording the owner PID and OS process creation timestamp; stale locks are reclaimed
only when the owning process is provably gone (or its PID was reused by a new process).
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_ROOT = ROOT / "lab" / "locks"


def _process_creation_time(pid: int) -> str | None:
    """Return process CreationDate CIM string or None if process does not exist."""
    if pid <= 0:
        return None
    ps = (
        f"$p = Get-CimInstance Win32_Process -Filter \"ProcessId={int(pid)}\" -ErrorAction SilentlyContinue; "
        "if ($null -ne $p) { $p.CreationDate.ToUniversalTime().ToString('o') }"
    )
    try:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=10)
        value = out.stdout.strip()
        return value or None
    except Exception:
        # If we cannot query, conservatively treat process as alive when pid exists
        return "unknown"


def acquire(vm: str, owner: str, lock_root: Path | None = None) -> dict:
    base = (lock_root or LOCK_ROOT) / vm
    base.mkdir(parents=True, exist_ok=True)
    path = base / f"{vm}.lock"
    token = uuid.uuid4().hex
    my_created = _process_creation_time(os.getpid())
    record = {
        "vm": vm,
        "pid": os.getpid(),
        "owner": owner,
        "token": token,
        "processCreatedUtc": my_created,
        "acquiredUtc": time.time(),
    }
    for _attempt in range(3):
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(record, f, indent=2)
            record["_path"] = str(path)
            return record
        except FileExistsError:
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                existing = {"pid": -1, "owner": "corrupt-lock"}
            owner_pid = int(existing.get("pid") or -1)
            current_created = _process_creation_time(owner_pid) if owner_pid > 0 else None
            recorded_created = existing.get("processCreatedUtc")
            alive_same_process = bool(
                owner_pid > 0
                and current_created is not None
                and (recorded_created in (None, "unknown") or recorded_created == current_created or current_created == "unknown")
            )
            if alive_same_process:
                raise RuntimeError(f"VM {vm} is already owned by PID {owner_pid} ({existing.get('owner')}); single live operator required")
            # Stale or reused PID: remove and retry atomic create.
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except PermissionError:
                time.sleep(0.2)
    raise RuntimeError(f"Could not acquire lock for VM {vm} after stale-lock cleanup")


def release(record: dict) -> bool:
    path = Path(record["_path"])
    if not path.exists():
        return False
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if current.get("token") != record.get("token"):
        return False
    path.unlink(missing_ok=True)
    return True


class ReVmLock:
    def __init__(self, vm: str, owner: str, lock_root: Path | None = None):
        self.vm, self.owner, self.lock_root = vm, owner, lock_root
        self.record: dict | None = None

    def __enter__(self):
        self.record = acquire(self.vm, self.owner, self.lock_root)
        return self.record

    def __exit__(self, exc_type, exc, tb):
        if self.record:
            release(self.record)
            self.record = None
