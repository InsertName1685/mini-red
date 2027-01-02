#!/usr/bin/env python3
"""Cross-session Windows host Hyper-V serialization gate (crash-safe OS byte lock + holder JSON).

Cross-session contract between independent sessions sharing one Windows host Hyper-V service:
  - Lock file:    <tempdir>/.mred_host_hyperv_serialize.lock  (byte 0 `msvcrt.locking` LK_NBLCK; override MRED_HOST_GATE_LOCK)
  - Holder JSON:  <tempdir>/.mred_host_hyperv_holder.json     (atomic tmp + os.replace; override MRED_HOST_GATE_HOLDER)

Rules both sessions follow:
  1. Both sides MUST acquire this OS lock BEFORE any live `vmms` mutation (`Restore-VMSnapshot`,
     `Checkpoint-VM`, `New-VM`, `Remove-VM`, `Start-VM` for target runs, `Convert-VHD`/`Merge-VHD`),
     not merely before guest exec — and hold it continuously across the entire run window.
  2. Never block merely because a configured target VM is `Running` (a running-state baseline snapshot
     stays `Running` when idle). Wrappers defer only on:
       - OS byte lock held by another holder (or `holder.json` `active: true` with a LIVE holder PID), or
       - an active lease in a configured read-only case-memory database (`MRED_HOST_GATE_LEASE_CASE` / `MRED_HOST_GATE_LEASE_ROOT`), or
       - transient configured target-VM states `Restoring` / `Saving` / `Paused` / `In Service` / `Starting` / `Stopping`
         (checked without holding the OS lock so two sessions can never deadlock).
  3. `wrap --owner <owner> -- <cmd...>` acquires the lock IN THE WRAPPER PROCESS ITSELF (lock fd marked
     non-inheritable) and holds it across the entire child process lifetime, forwarding child stdin/stdout/
     stderr transparently and returning the child's exact exit code. Wrapper crash/kill -> Windows kernel
     releases the byte lock automatically on handle close.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

if os.name == "nt":
    import msvcrt

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent

DEFAULT_LOCK_PATH = Path(os.environ.get("MRED_HOST_GATE_LOCK") or str(Path(tempfile.gettempdir()) / "mred_host_hyperv_serialize.lock"))
DEFAULT_HOLDER_JSON = Path(os.environ.get("MRED_HOST_GATE_HOLDER") or str(Path(tempfile.gettempdir()) / "mred_host_hyperv_holder.json"))
LEASE_CASE_NAME = os.environ.get("MRED_HOST_GATE_LEASE_CASE", "")
LEASE_CASE_ROOT = os.environ.get("MRED_HOST_GATE_LEASE_ROOT", "")
TARGET_VM_NAME = os.environ.get("MRED_HOST_GATE_VM_NAME", "")
RE_TRANSIENT_STATES = frozenset({"Restoring", "Saving", "Paused", "In Service", "Starting", "Stopping", "Saved"})
STILL_ACTIVE = 259


class GateError(Exception):
    pass


class GateTimeoutError(GateError):
    pass


def pid_alive(pid: int) -> bool:
    """Windows-safe liveness check (never uses os.kill(pid, 0), which on Windows can terminate processes)."""
    pid = int(pid or 0)
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    from ctypes import wintypes
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def _open_lock_fd(lock_path: Path) -> int:
    Path(lock_path).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        os.set_inheritable(fd, False)
        if os.fstat(fd).st_size < 64:
            os.ftruncate(fd, 64)
    except Exception:
        os.close(fd)
        raise
    return fd


def _try_lock_byte0(fd: int) -> bool:
    if os.name != "nt":
        return True
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        return True
    except OSError as exc:
        if exc.errno in (13, 36, 11, 33):
            return False
        raise


def _unlock_byte0(fd: int) -> None:
    try:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
    finally:
        os.close(fd)


def probe_lock_free(lock_path: Path | str) -> bool:
    """Non-blocking test of OS byte-0 lock (briefly acquires & releases if free). Never holds lock."""
    p = Path(lock_path)
    if not p.exists():
        return True
    fd = _open_lock_fd(p)
    got = False
    try:
        got = _try_lock_byte0(fd)
        return got
    finally:
        if got:
            _unlock_byte0(fd)
        else:
            os.close(fd)


def read_holder(holder_json: Path | str) -> dict[str, Any] | None:
    p = Path(holder_json)
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def holder_is_active_live(holder: dict[str, Any] | None, pid_fn: Callable[[int], bool] = pid_alive) -> bool:
    if not isinstance(holder, dict) or not holder.get("active"):
        return False
    try:
        pid = int(holder.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    return bool(pid and pid_fn(pid))


def write_holder_atomic(holder_json: Path | str, payload: dict[str, Any]) -> None:
    p = Path(holder_json)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".tmp_{os.getpid()}_{uuid.uuid4().hex[:6]}")
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
        os.replace(tmp, p)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def default_re_lease_checker(case_name: str | None = None, case_root: str | None = None) -> tuple[bool, dict[str, Any]]:
    """Read-only `re_memory.py --case <configured-case> status` check; fails closed on error when configured."""
    cn = str(case_name if case_name is not None else LEASE_CASE_NAME).strip()
    cr = str(case_root if case_root is not None else LEASE_CASE_ROOT).strip()
    if not cn or not cr:
        return False, {"skipped": True, "reason": "lease_check_not_configured"}
    script = HERE / "re_memory.py"
    env = dict(os.environ, RE_CASE_ROOT=cr, PYTHONDONTWRITEBYTECODE="1")
    try:
        r = subprocess.run(
            [sys.executable, "-B", str(script), "--case", cn, "status"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, env=env,
        )
        doc = json.loads((r.stdout or "").strip())
        leases = doc.get("active_leases") or []
        names: list[str] = []
        for item in leases:
            if isinstance(item, dict):
                names.append(str(item.get("resource") or item.get("name") or ""))
            else:
                names.append(str(item))
        target_res = f"vm:{TARGET_VM_NAME}" if TARGET_VM_NAME else ""
        active = any((target_res in n) if target_res else bool(n) for n in names)
        return active, {"active_lease_resources": names, "rc": r.returncode}
    except Exception as exc:
        # Fail closed: do not run concurrent VM jobs if lease status cannot be verified.
        return True, {"error": f"{type(exc).__name__}: {str(exc)[:200]}", "fail_closed": True}


def default_re_transient_checker() -> tuple[bool, dict[str, Any]]:
    """Read-only `Get-VM -Name <configured-vm>` transient state check. NEVER blocks merely on `Running`."""
    target_vm = str(TARGET_VM_NAME).strip()
    if not target_vm:
        return False, {"skipped": True, "reason": "transient_check_not_configured"}
    safe_vm = target_vm.replace("'", "''")
    ps = (
        f"$v = Get-VM -Name '{safe_vm}' -ErrorAction SilentlyContinue | Select-Object -First 1;"
        "if ($null -eq $v) { [pscustomobject]@{exists=$false;state='';status=''} | ConvertTo-Json -Compress }"
        "else { [pscustomobject]@{exists=$true;state=[string]$v.State;status=[string]$v.Status} | ConvertTo-Json -Compress }"
    )
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-Command", ps],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        doc = json.loads((r.stdout or "").strip())
        st = str(doc.get("state") or "")
        status_txt = str(doc.get("status") or "")
        busy = bool(doc.get("exists")) and (st in RE_TRANSIENT_STATES or "restor" in status_txt.lower())
        return busy, {"exists": doc.get("exists"), "state": st, "status": status_txt}
    except Exception as exc:
        # WMI/PS transient error alone must never deadlock; OS byte lock + lease check remain authoritative.
        return False, {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}


class GateHandle:
    def __init__(self, fd: int, lock_path: Path, holder_json: Path, payload: dict[str, Any]) -> None:
        self.fd = fd
        self.lock_path = lock_path
        self.holder_json = holder_json
        self.payload = dict(payload)
        self.token = str(payload["token"])
        self.released = False
        self._stop_hb = threading.Event()
        self._hb_thread: threading.Thread | None = None

    def start_heartbeat(self, interval_s: float = 10.0) -> None:
        def _loop() -> None:
            while not self._stop_hb.wait(interval_s):
                try:
                    cur = read_holder(self.holder_json)
                    if cur and cur.get("token") == self.token:
                        upd = dict(cur)
                        upd["updated_epoch"] = time.time()
                        write_holder_atomic(self.holder_json, upd)
                except Exception:
                    pass
        self._hb_thread = threading.Thread(target=_loop, name="mred-hv-gate-hb", daemon=True)
        self._hb_thread.start()

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        self._stop_hb.set()
        try:
            if self._hb_thread and self._hb_thread.is_alive():
                self._hb_thread.join(timeout=1.5)
        except Exception:
            pass
        try:
            cur = read_holder(self.holder_json)
            if cur is not None and cur.get("token") == self.token:
                write_holder_atomic(self.holder_json, {
                    "active": False, "token": self.token, "owner": self.payload.get("owner"),
                    "released_epoch": time.time(), "previous_acquired_epoch": self.payload.get("acquired_epoch"),
                })
        except Exception:
            pass
        try:
            _unlock_byte0(self.fd)
        except Exception:
            try:
                os.close(self.fd)
            except Exception:
                pass


def acquire_host_hyperv_gate(
    *,
    owner: str,
    vm_name: str = "",
    lock_path: Path | str = DEFAULT_LOCK_PATH,
    holder_json: Path | str = DEFAULT_HOLDER_JSON,
    timeout_s: float = 900.0,
    poll_s: float = 5.0,
    defer_on_re_lease: bool | None = None,
    defer_on_re_transient: bool | None = None,
    re_lease_checker: Callable[[], tuple[bool, dict[str, Any]]] | None = None,
    re_transient_checker: Callable[[], tuple[bool, dict[str, Any]]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    pid_fn: Callable[[int], bool] = pid_alive,
) -> GateHandle:
    owner = str(owner or "").strip()
    if not owner or len(owner) > 120 or any(c in owner for c in "\r\n\x00"):
        raise GateError(f"invalid owner string {owner!r}")
    do_lease = True if defer_on_re_lease is None else bool(defer_on_re_lease)
    do_transient = True if defer_on_re_transient is None else bool(defer_on_re_transient)
    lease_chk = re_lease_checker or default_re_lease_checker
    trans_chk = re_transient_checker or default_re_transient_checker

    lock_path = Path(lock_path)
    holder_json = Path(holder_json)
    t_start = clock_fn()
    last_blocker: dict[str, Any] = {}
    first_iter = True
    last_expensive_check = -1e9

    while True:
        now_c = clock_fn()
        if not first_iter and (now_c - t_start) >= float(timeout_s):
            raise GateTimeoutError(f"Timed out after {round(now_c - t_start, 2)}s waiting for host Hyper-V gate (owner={owner}, last_blocker={last_blocker})")
        first_iter = False

        # 1) Read-only lease check (cached for <=10s to avoid hammering sqlite while polling lock).
        lease_busy = False
        if do_lease and (now_c - last_expensive_check >= 10.0):
            lease_busy, info = lease_chk()
            last_expensive_check = clock_fn()
            if lease_busy:
                last_blocker = {"reason": "configured_vm_lease_active", **info}
                sleep_fn(min(float(poll_s), 10.0))
                continue

        # 2) holder.json active with live PID guard (defense in depth alongside byte-0 OS lock).
        hdoc = read_holder(holder_json)
        if holder_is_active_live(hdoc, pid_fn) and str(hdoc.get("owner") or "") != owner:
            last_blocker = {"reason": "holder_json_active_live_pid", "holder_owner": hdoc.get("owner"), "holder_pid": hdoc.get("pid")}
            sleep_fn(min(float(poll_s), 5.0))
            continue

        # 3) Atomic OS byte-0 lock attempt (never held while deferring on external conditions -> zero deadlock).
        fd = _open_lock_fd(lock_path)
        got = False
        try:
            got = _try_lock_byte0(fd)
        except Exception:
            os.close(fd)
            raise
        if not got:
            os.close(fd)
            last_blocker = {"reason": "os_byte_lock_busy"}
            sleep_fn(min(float(poll_s), 10.0))
            continue

        # 4) We hold fd; verify transient target-VM state (only if enabled) and release immediately if busy.
        if do_transient:
            try:
                trans_busy, tinfo = trans_chk()
            except Exception as exc:
                trans_busy, tinfo = False, {"checker_error": str(exc)[:160]}
            if trans_busy:
                last_blocker = {"reason": "configured_vm_transient_state", **tinfo}
                _unlock_byte0(fd)  # release OS lock BEFORE sleeping/waiting
                sleep_fn(min(float(poll_s), 10.0))
                continue
            # Double-check lease one final time right after winning lock (catches sub-second TOCTOU with Main):
            if do_lease:
                lease_now, linfo = lease_chk()
                if lease_now:
                    last_blocker = {"reason": "lease_became_active_during_lock_attempt", **linfo}
                    _unlock_byte0(fd)
                    sleep_fn(min(float(poll_s), 10.0))
                    continue

        token = uuid.uuid4().hex
        now_wall = time.time()
        payload = {
            "active": True, "owner": owner, "vm_name": str(vm_name), "pid": os.getpid(), "token": token,
            "acquired_epoch": now_wall, "updated_epoch": now_wall, "lock_path": str(lock_path),
            "holder_json": str(holder_json), "protocol": "mred-host-hyperv-byte0-v1",
        }
        try:
            write_holder_atomic(holder_json, payload)
        except Exception:
            _unlock_byte0(fd)
            raise
        handle = GateHandle(fd, lock_path, holder_json, payload)
        handle.start_heartbeat(10.0)
        return handle


class host_hyperv_gate:
    """Context manager wrapping acquire_host_hyperv_gate/release."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.handle: GateHandle | None = None

    def __enter__(self) -> GateHandle:
        self.handle = acquire_host_hyperv_gate(**self.kwargs)
        return self.handle

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.handle is not None:
            self.handle.release()
            self.handle = None


def _resolve_holder_for_lock(lock_path: Path | str, holder_json: Path | str | None) -> Path:
    if holder_json:
        return Path(holder_json)
    lp = Path(lock_path)
    # Keep exact default pair mapping; custom lock paths default to custom holder override or sibling default naming.
    if lp.resolve() == DEFAULT_LOCK_PATH.resolve():
        return DEFAULT_HOLDER_JSON
    return lp.with_name(".mred_host_hyperv_holder.json")


def cmd_wrap(ns: argparse.Namespace) -> int:
    cmd = list(ns.cmd_argv or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write(json.dumps({"status": "error", "ok": False, "error_code": "empty_wrap_command"}) + "\n")
        return 2
    lp = Path(ns.lock_path)
    hp = _resolve_holder_for_lock(lp, ns.holder_json)
    handle: GateHandle | None = None
    proc: subprocess.Popen[Any] | None = None
    try:
        handle = acquire_host_hyperv_gate(
            owner=ns.owner, vm_name=ns.vm_name, lock_path=lp, holder_json=hp,
            timeout_s=float(ns.timeout_s), poll_s=float(ns.poll_s),
            defer_on_re_lease=(False if ns.no_defer_re_lease else None),
            defer_on_re_transient=(False if ns.no_defer_re_transient else None),
        )
        sys.stderr.write(json.dumps({"gate_event": "acquired", "owner": ns.owner, "pid": os.getpid(), "token": handle.token}) + "\n")
        sys.stderr.flush()
        proc = subprocess.Popen(cmd)
        try:
            return int(proc.wait())
        except KeyboardInterrupt:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
            except Exception:
                pass
            return 130
    except GateTimeoutError as exc:
        sys.stderr.write(json.dumps({"status": "error", "ok": False, "error_code": "gate_timeout", "message": str(exc)[:500]}) + "\n")
        return 124
    except Exception as exc:
        sys.stderr.write(json.dumps({"status": "error", "ok": False, "error_code": "wrap_error", "message": f"{type(exc).__name__}: {str(exc)[:500]}"}) + "\n")
        return 1
    finally:
        if handle is not None:
            handle.release()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ReHostHypervGate.py", allow_abbrev=False, description="Cross-session host Hyper-V OS byte-lock gate.")
    p.add_argument("--self-test", action="store_true", help="Run in-memory deterministic gate self-check (zero file/VM writes).")
    sub = p.add_subparsers(dest="cmd")

    s_st = sub.add_parser("status", allow_abbrev=False, help="Print JSON status of lock and holder")
    s_st.add_argument("--lock-path", default=str(DEFAULT_LOCK_PATH))
    s_st.add_argument("--holder-json", default="")
    s_st.add_argument("--no-lease-query", action="store_true", help="Skip read-only re_memory lease query")

    s_h = sub.add_parser("hold", allow_abbrev=False, help="Hold lock for fixed duration (synchronization/testing)")
    s_h.add_argument("--owner", required=True)
    s_h.add_argument("--duration-s", type=float, required=True)
    s_h.add_argument("--lock-path", default=str(DEFAULT_LOCK_PATH))
    s_h.add_argument("--holder-json", default="")
    s_h.add_argument("--vm-name", default="")
    s_h.add_argument("--timeout-s", type=float, default=900.0)
    s_h.add_argument("--poll-s", type=float, default=5.0)
    s_h.add_argument("--no-defer-re-lease", action="store_true")
    s_h.add_argument("--no-defer-re-transient", action="store_true")
    s_h.add_argument("--ready-file", default="", help="Write JSON marker file once lock acquired")

    s_w = sub.add_parser("wrap", allow_abbrev=False, help="Acquire lock in wrapper process and run child command to completion")
    s_w.add_argument("--owner", required=True)
    s_w.add_argument("--vm-name", default="")
    s_w.add_argument("--lock-path", default=str(DEFAULT_LOCK_PATH))
    s_w.add_argument("--holder-json", default="")
    s_w.add_argument("--timeout-s", type=float, default=900.0)
    s_w.add_argument("--poll-s", type=float, default=5.0)
    s_w.add_argument("--no-defer-re-lease", action="store_true")
    s_w.add_argument("--no-defer-re-transient", action="store_true")
    s_w.add_argument("cmd_argv", nargs=argparse.REMAINDER, help="Child command after `--`")
    return p


def _self_test() -> dict[str, Any]:
    ok_pid = pid_alive(os.getpid()) and (not pid_alive(99999991))
    checks = [
        ("pid_alive_self_true_and_absurd_pid_false", ok_pid),
        ("default_paths_portable_filenames", DEFAULT_LOCK_PATH.name == "mred_host_hyperv_serialize.lock" and DEFAULT_HOLDER_JSON.name == "mred_host_hyperv_holder.json"),
        ("stale_holder_dead_pid_inactive", not holder_is_active_live({"active": True, "pid": 99999991})),
        ("transient_never_blocks_running_by_default", RE_TRANSIENT_STATES.isdisjoint({"Running"})),
        ("default_checkers_skip_when_unconfigured", default_re_lease_checker()[0] is False and default_re_transient_checker()[0] is False),
    ]
    return {"status": "pass" if all(b for _, b in checks) else "fail", "ok": all(b for _, b in checks), "count": len(checks), "passed": sum(1 for _, b in checks if b)}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--self-test"]:
        doc = _self_test()
        sys.stdout.write(json.dumps(doc, ensure_ascii=True, sort_keys=True) + "\n")
        return 0 if doc["ok"] else 1
    parser = build_parser()
    ns = parser.parse_args(argv)
    if getattr(ns, "self_test", False) and ns.cmd is None:
        doc = _self_test()
        sys.stdout.write(json.dumps(doc, ensure_ascii=True, sort_keys=True) + "\n")
        return 0 if doc["ok"] else 1
    if ns.cmd == "status":
        lp = Path(ns.lock_path)
        hp = _resolve_holder_for_lock(lp, ns.holder_json)
        free = probe_lock_free(lp)
        hdoc = read_holder(hp)
        lease_active = None
        lease_info: dict[str, Any] = {"skipped": True}
        if not ns.no_lease_query:
            lease_active, lease_info = default_re_lease_checker()
        sys.stdout.write(json.dumps({"status": "ok", "lock_free": free, "holder": hdoc, "holder_active_live": holder_is_active_live(hdoc), "re_lab_lease_active": lease_active, "lease_info": lease_info}, ensure_ascii=True) + "\n")
        return 0
    if ns.cmd == "hold":
        if not (0.1 <= float(ns.duration_s) <= 86400.0):
            sys.stderr.write(json.dumps({"status": "error", "error_code": "bad_duration"}) + "\n")
            return 2
        lp = Path(ns.lock_path)
        hp = _resolve_holder_for_lock(lp, ns.holder_json)
        h = acquire_host_hyperv_gate(
            owner=ns.owner, vm_name=ns.vm_name, lock_path=lp, holder_json=hp,
            timeout_s=float(ns.timeout_s), poll_s=float(ns.poll_s),
            defer_on_re_lease=(False if ns.no_defer_re_lease else None),
            defer_on_re_transient=(False if ns.no_defer_re_transient else None),
        )
        try:
            if ns.ready_file:
                Path(ns.ready_file).write_text(json.dumps({"acquired": True, "pid": os.getpid(), "token": h.token}) + "\n", encoding="utf-8")
            time.sleep(float(ns.duration_s))
        finally:
            h.release()
        sys.stdout.write(json.dumps({"status": "ok", "released": True}) + "\n")
        return 0
    if ns.cmd == "wrap":
        return cmd_wrap(ns)
    sys.stdout.write(json.dumps({"status": "error", "ok": False, "error_code": "subcommand_required"}) + "\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
