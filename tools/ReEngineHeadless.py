#!/usr/bin/env python3
"""Headless engine helpers: IL2CPP external dumper adapter, ReClass layout model/strict C++ header/XML/MSVC compile, and MCP bridge.

Pure Python stdlib module. External tools run via list argv subprocess.Popen(..., shell=False),
bounded timeouts, open binary file-handle stdout/stderr logs under explicit per-run output dirs,
exact spawned PID-tree timeout termination, pre/post input SHA-256 verification, memory-gated
and cross-lane serialized heavy native tool steps, and self-hashed run_receipt.json files.

Exit codes: 0 status='pass' (informational read/inspect without --out also status='pass' or
semantic status='fail' exit 1); 1 status='fail' runtime/verification failure; 2 status='error'
invalid input or security/allowlist/DML-DTD refusal. All MCP calls require exact --allow-tool.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import datetime as dt
import hashlib
import itertools
import json
import math
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from ctypes import wintypes
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

PROG = "ReEngineHeadless"
TOOL_FILE = f"{PROG}.py"
TOOLS_DIR = Path(__file__).resolve().parent
MODULE_DIR = Path(__file__).resolve().parent
MAX_PE_BYTES = 96 * 1024 * 1024
MAX_XML_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_RECEIPT_BYTES = 32 * 1024 * 1024
RECEIPT_SCHEMA = "mred-run-receipt/1"
COVERAGE_LABELS = ("proven", "observed", "unproven_partial", "model_failure", "untested")
HEAVY_LOCK_DEFAULT = Path(os.environ.get("MRED_HEAVY_LOCK_DIR") or os.path.join(os.environ.get("TEMP") or os.environ.get("TMP") or ".", "mred_heavy_tool_step.lock"))
PY_LEAVES = {Path(sys.executable).name.lower(), "python.exe", "python", "python3", "python3.exe", "py.exe"}
HEAVY_LEAFS = {
    "dotnet.exe", "dotnet", "msbuild.exe", "msbuild", "de4dot.exe", "de4dot",
    "il2cppdumper.exe", "il2cppdumper", "ilspycmd.exe", "ilspycmd", "cl.exe", "cl",
}
IL2CPP_METADATA_MAGIC = 0xFAB11BAF
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xcf": "macho_64_big_magic",
    b"\xcf\xfa\xed\xfe": "macho_64_little_endian_on_disk",
    b"\xfe\xed\xfa\xce": "macho_32_raw_magic",
    b"\xce\xfa\xed\xfe": "macho_32_le_magic",
}


class ToolInputError(ValueError):
    def __init__(self, message: str, code: str = "INVALID_INPUT") -> None:
        super().__init__(str(message)[:900])
        self.code = code


class HostDeferralError(RuntimeError):
    def __init__(self, reason: str = "host_commit_pressure_deferred_run") -> None:
        super().__init__(reason)
        self.reason = reason


class HeavyLockTimeoutError(TimeoutError):
    def __init__(self, message: str) -> None:
        super().__init__(message)


class StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ToolInputError(message, "ARGPARSE_ERROR")


def is_win() -> bool:
    return os.name == "nt"


def npos(p: str | Path) -> str:
    return str(p).replace("\\", "/")


def same_ci(a: str | Path, b: str | Path) -> bool:
    return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))


def cov(label: str, scope: str) -> dict[str, str]:
    if label not in COVERAGE_LABELS:
        raise ValueError(f"unknown coverage label {label}")
    return {"label": label, "scope": str(scope)}


def bfloat(v: Any, lo: float, hi: float, label: str) -> float:
    if isinstance(v, bool):
        raise ToolInputError(f"{label} must be numeric, not bool", "OUT_OF_BOUNDS")
    try:
        out = float(v)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"{label} must be numeric", "OUT_OF_BOUNDS") from exc
    if not (lo <= out <= hi):
        raise ToolInputError(f"{label} out of bounds [{lo}..{hi}]: {out}", "OUT_OF_BOUNDS")
    return out


def need(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val.strip() or "\x00" in val:
        raise ToolInputError(f"required parameter {label} is missing or empty", "MISSING_REQUIRED_FLAG")
    return val


def existing(path_str: str, label: str) -> Path:
    p = Path(need(path_str, label))
    if not p.is_file():
        raise ToolInputError(f"{label} file not found: {path_str}", "INPUT_FILE_MISSING")
    return p.resolve()


def assert_out_allowed(rp: Path) -> None:
    norm = npos(rp).lower().rstrip("/")
    parts = [x.lower() for x in rp.parts]
    sysroot = npos(os.environ.get("SystemRoot", "C:/Windows")).lower().rstrip("/")
    zones = [sysroot, "c:/windows", "c:/program files", "c:/program files (x86)", str(Path(__file__).resolve().parents[1]).lower().replace("\\", "/")]
    if any(norm == z or norm.startswith(z + "/") for z in zones):
        raise ToolInputError(f"protected system/workbench path refused for output: {norm}", "unsafe_out_path")
    if any(p in (".git", ".omp", "tools") for p in parts):
        raise ToolInputError("path contains protected component (.git, .omp or tools)", "unsafe_out_path")
    if rp == MODULE_DIR.resolve():
        raise ToolInputError("output path equals module's own __file__ directory", "unsafe_out_path_in_module_dir")


def ensure_safe_out_dir(path: str | os.PathLike[str] | None, base_dir: str | os.PathLike[str] | None = None) -> Path:
    if path is None:
        raise ToolInputError("explicit --out or --work-dir is required", "MISSING_REQUIRED_FLAG")
    raw = os.fspath(path)
    if not raw or any(ch in raw for ch in ("\x00", "\r", "\n")) or ".." in Path(raw).parts:
        raise ToolInputError("out path has NUL/CR/LF or '..' traversal component", "unsafe_out_path")
    try:
        rp = Path(raw).expanduser().resolve(strict=False)
    except OSError as exc:
        raise ToolInputError(f"out path cannot be resolved: {exc}", "unsafe_out_path") from exc
    assert_out_allowed(rp)
    if base_dir is not None:
        brez = ensure_safe_out_dir(base_dir, None)
        if not (rp == brez or rp.is_relative_to(brez)):
            raise ToolInputError("out path escapes declared base_dir root", "path_escape_base_root")
    return rp


def new_run_dir(parent: Path, prefix: str) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    for _ in range(32):
        cand = parent / f"{prefix}_{uuid.uuid4().hex[:10]}"
        if not cand.exists():
            cand.mkdir(exist_ok=False)
            return cand
    raise ToolInputError("failed to allocate fresh per-run directory", "RUN_DIR_ALLOC_REFUSED")


def sha256_file(path: str | os.PathLike[str]) -> tuple[str, int]:
    h, total = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def safe_hash(path: Path) -> tuple[str, int]:
    if not path.is_file():
        return "__missing__", 0
    try:
        return sha256_file(path)
    except OSError:
        return "__unreadable__", 0


def jsha(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def atomic_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{uuid.uuid4().hex[:8]}")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as exc:
                _ = exc


def atomic_json(path: Path, obj: Any, indent: int | None = 2) -> None:
    atomic_bytes(path, (json.dumps(obj, sort_keys=True, indent=indent, ensure_ascii=True) + "\n").encode("utf-8"))


def load_json(path: Path, max_bytes: int = MAX_JSON_BYTES, label: str = "JSON file") -> tuple[Any, list[str]]:
    if not path.is_file():
        return None, [f"{label}_missing"]
    sz = path.stat().st_size
    if sz > max_bytes or sz <= 0:
        return None, [f"{label}_size_out_of_bounds_{sz}"]
    try:
        return json.loads(path.read_text(encoding="utf-8-sig")), []
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return None, [f"{label}_invalid_json:{str(exc)[:100]}"]


def parse_inline_json(raw: str, label: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ToolInputError(f"{label} invalid JSON: {exc.msg}", "INVALID_JSON") from exc


def decode_bytes(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    samp = data[:8192]
    if samp and samp.count(b"\x00") / len(samp) > 0.20:
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def log_text(p: Path) -> str:
    with open(p, "rb") as fh:
        return decode_bytes(fh.read(4 * 1024 * 1024))


def resolve_dumper_prefix(
    dumper_exe: str | None = None, command_prefix_json: str | None = None, dotnet_exe: str = "dotnet",
) -> list[str]:
    if dumper_exe and command_prefix_json:
        raise ToolInputError("provide only one of --dumper-exe and --dumper-command-prefix-json", "DUPLICATE_DUMPER_COMMAND_OPTION")
    if command_prefix_json:
        parsed = parse_inline_json(command_prefix_json, "--dumper-command-prefix-json")
        if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) and x.strip() and not any(c in x for c in ("\x00", "\r", "\n")) for x in parsed):
            raise ToolInputError("--dumper-command-prefix-json must be a non-empty array of strings", "INVALID_COMMAND_PREFIX")
        return list(parsed)
    s = need(dumper_exe, "--dumper-exe")
    low = s.lower()
    if low.endswith(".py"):
        return [sys.executable, "-B", s]
    if low.endswith(".dll"):
        return [dotnet_exe, s]
    return [s]


def merge_env(base: dict[str, str], updates: dict[str, str] | None = None, upper_keys: bool = True) -> dict[str, str]:
    out = {str(k): str(v) for k, v in base.items()}
    for k, v in (updates or {}).items():
        raw_k = str(k)
        canon = raw_k.upper() if upper_keys else raw_k
        low = raw_k.upper()
        for old in list(out.keys()):
            if old.upper() == low and old != canon:
                out.pop(old, None)
        out[canon] = str(v)
    return out


def dotnet_env(cache_root: Path) -> dict[str, str]:
    nuget = Path(cache_root).resolve() / "nuget_packages"
    nuget.mkdir(parents=True, exist_ok=True)
    return {
        "NUGET_PACKAGES": npos(nuget), "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
        "MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER": "1",
    }


def is_heavy_real_binary(cmd: Any) -> bool:
    items = [str(x) for x in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)]
    if not items or not items[0].strip():
        return False
    if any(t.lower().endswith(".py") for t in items[:4]):
        return False
    leaf = Path(items[0]).name.lower()
    if leaf in PY_LEAVES:
        return False
    if leaf in ("cmd.exe", "cmd"):
        return any(t.lower().endswith((".bat", ".cmd")) for t in items[1:4])
    return leaf in HEAVY_LEAFS or leaf.endswith(".exe")


def pid_state(pid: int) -> str:
    if int(pid) <= 0:
        return "dead"
    if not is_win():
        return "dead"
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k32.OpenProcess(0x100000, False, int(pid))
    if not h:
        return "dead"
    try:
        return "dead" if k32.WaitForSingleObject(h, 0) == 0 else "alive"
    finally:
        k32.CloseHandle(h)


def mem_snapshot() -> dict[str, Any]:
    class MS(ctypes.Structure):
        _fields_ = [("d", wintypes.DWORD), ("l", wintypes.DWORD), ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong), ("tf", ctypes.c_ulonglong), ("pf", ctypes.c_ulonglong), ("tv", ctypes.c_ulonglong), ("av", ctypes.c_ulonglong), ("ev", ctypes.c_ulonglong)]

    m = MS()
    m.d = ctypes.sizeof(MS)
    ok = bool(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))) if is_win() else True
    return {"snapshot_ok": ok, "avail_phys_bytes": int(m.ap) if ok else (1 << 62), "avail_pagefile_bytes": int(m.pf) if ok else (1 << 62)}


def mem_ok(snap: dict[str, Any], min_phys: int = int(1.5 * 1024 ** 3), min_page: int = int(2.2 * 1024 ** 3)) -> bool:
    return bool(snap.get("snapshot_ok", True)) and int(snap.get("avail_phys_bytes", 0)) >= min_phys and int(snap.get("avail_pagefile_bytes", 0)) >= min_page


def _lock_owner_write(ld: Path, owner: dict[str, Any]) -> None:
    with open(ld / "owner.json", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(owner, sort_keys=True))
        fh.flush()
        os.fsync(fh.fileno())


def _lock_owner_read(ld: Path) -> dict[str, Any]:
    try:
        o = json.loads((ld / "owner.json").read_text(encoding="utf-8"))
        return o if isinstance(o, dict) else {}
    except (OSError, ValueError):
        return {}


def _lock_touch(ld: Path | str | None) -> None:
    if ld is not None:
        try:
            os.utime(str(ld), None)
        except OSError as exc:
            _ = exc


def lock_reclaim_stale(ld: Path, max_age_s: float = 240.0) -> bool:
    try:
        age = time.time() - ld.stat().st_mtime
    except OSError:
        return False
    pid = _lock_owner_read(ld).get("pid")
    dead_pid = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and pid_state(pid) == "dead"
    if not (dead_pid or age > max_age_s):
        return False
    try:
        op = ld / "owner.json"
        if op.is_file():
            op.unlink()
        os.rmdir(str(ld))
        return True
    except OSError:
        return False


def lock_release(ld: Path | str, token: str) -> bool:
    p = Path(ld)
    try:
        if not p.is_dir():
            return True
        if _lock_owner_read(p).get("token") != token:
            return False
        op = p / "owner.json"
        if op.is_file():
            op.unlink()
        os.rmdir(str(p))
        return True
    except OSError:
        return False


def acquire_heavy_tool_lock(
    lock_dir_path: str | Path, label: str, max_wait_s: float = 180.0, sleep_s: float = 1.5,
    memory_guard: bool = True, memory_probe: Callable[[], dict[str, Any]] | None = None,
    memory_wait_s: float = 45.0, clock: Callable[[], float] = time.monotonic, sleeper: Callable[[float], Any] = time.sleep,
    min_avail_phys: int = int(1.5 * 1024 ** 3), min_avail_page: int = int(2.2 * 1024 ** 3),
) -> dict[str, Any]:
    ld, token = Path(lock_dir_path), secrets.token_hex(12)
    max_wait_s = bfloat(max_wait_s, 0.005, 1800.0, "max_wait_s")
    memory_wait_s = bfloat(memory_wait_s, 0.0, 300.0, "memory_wait_s")
    t0 = clock()
    owner = {"pid": os.getpid(), "started": time.time(), "label": str(label)[:120], "token": token}
    while True:
        try:
            os.mkdir(str(ld))
            break
        except FileExistsError:
            lock_reclaim_stale(ld)
            if clock() - t0 >= max_wait_s:
                raise HeavyLockTimeoutError(f"heavy tool lock timeout after {max_wait_s}s")
            sleeper(sleep_s)
    info = {"lock_dir": str(ld), "lock_dir_path": ld, "token": token, "owner": owner}
    try:
        _lock_owner_write(ld, owner)
        _lock_touch(ld)
        if memory_guard:
            ms = memory_probe or mem_snapshot
            t_mem0 = clock()
            while not mem_ok(ms(), min_avail_phys, min_avail_page):
                elapsed = max(0.0, clock() - t_mem0)
                if elapsed >= memory_wait_s:
                    raise HostDeferralError("host_commit_pressure_deferred_run")
                sleeper(min(3.0, max(0.0, memory_wait_s - elapsed)))
        return info
    except BaseException:
        lock_release(ld, token)
        raise


@contextlib.contextmanager
def heavy_step_lock(label: str, lock_dir_path: str | Path | None = None, **kw: Any) -> Any:
    info = acquire_heavy_tool_lock(Path(lock_dir_path) if lock_dir_path else HEAVY_LOCK_DEFAULT, label, **kw)
    try:
        yield info
    finally:
        lock_release(Path(info["lock_dir"]), info["token"])


def _popen_block(
    argv: list[str], cwd: Path, env: dict[str, str], out_fh: Any, err_fh: Any,
    timeout_s: float, flags: int, lock_ld: Path | None, on_spawn: Callable[[int], None] | None,
) -> tuple[subprocess.Popen, bool, dict[str, Any]]:
    p = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=out_fh, stderr=err_fh, shell=False, creationflags=flags)
    if on_spawn:
        on_spawn(int(p.pid))
    _lock_touch(lock_ld)
    timed_out = False
    kinfo: dict[str, Any] = {"attempted": False}
    try:
        try:
            p.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            kinfo["attempted"] = True
            if is_win():
                try:
                    tk = subprocess.run(
                        ["taskkill", "/PID", str(int(p.pid)), "/T", "/F"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=10, shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                    )
                    kinfo["taskkill_rc"] = tk.returncode
                except (OSError, subprocess.SubprocessError) as exc:
                    kinfo["taskkill_error"] = str(exc)[:120]
            if p.poll() is None:
                try:
                    p.kill()
                    kinfo["fallback_kill"] = True
                except OSError as exc:
                    kinfo["kill_error"] = str(exc)[:120]
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                kinfo["reap_timeout"] = True
    finally:
        _lock_touch(lock_ld)
    return p, timed_out, kinfo


def run_bounded(
    argv: list[str], cwd: Path, stdout_p: Path, stderr_p: Path, timeout_s: float,
    env_extra: dict[str, str] | None = None, skip_heavy_lock: bool = False,
    heavy_lock_dir: str | Path | None = None, force_heavy: bool | None = None,
    on_spawn: Callable[[int], None] | None = None, memory_probe: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv):
        raise ToolInputError("child argv must be strings without NULs", "INVALID_ARGV")
    timeout_s = bfloat(timeout_s, 0.05, 3600.0, "timeout_s")
    cwd.mkdir(parents=True, exist_ok=True)
    stdout_p.parent.mkdir(parents=True, exist_ok=True)
    stderr_p.parent.mkdir(parents=True, exist_ok=True)
    env = merge_env(merge_env(dict(os.environ), {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}), env_extra)
    flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)) if is_win() else 0
    heavy = bool(force_heavy if force_heavy is not None else is_heavy_real_binary(argv)) and not skip_heavy_lock
    t0 = time.monotonic()
    outf, errf = open(stdout_p, "wb"), open(stderr_p, "wb")
    proc, timed_out, kinfo, defer = None, False, {}, None
    try:
        try:
            if not heavy:
                proc, timed_out, kinfo = _popen_block(argv, cwd, env, outf, errf, timeout_s, flags, None, on_spawn)
            else:
                ld = Path(heavy_lock_dir) if heavy_lock_dir else HEAVY_LOCK_DEFAULT
                with heavy_step_lock(Path(argv[0]).stem[:80], lock_dir_path=ld, memory_probe=memory_probe) as li:
                    str_ld = str(li["lock_dir"])
                    proc, timed_out, kinfo = _popen_block(argv, cwd, env, outf, errf, timeout_s, flags, Path(str_ld), on_spawn)
                    _lock_touch(str_ld)
        except (HostDeferralError, HeavyLockTimeoutError) as exc:
            defer = exc.reason if isinstance(exc, HostDeferralError) else "host_commit_pressure_deferred_run_lock_wait"
            kinfo = {"attempted": False, "deferral_error": str(exc)[:120]}
    finally:
        outf.close()
        errf.close()
    return {
        "argv": list(argv), "pid": int(proc.pid) if proc is not None else 0,
        "returncode": int(proc.returncode) if proc is not None and proc.returncode is not None else None,
        "timed_out": bool(timed_out), "duration_s": round(time.monotonic() - t0, 4),
        "stdout_path": str(stdout_p.resolve()), "stderr_path": str(stderr_p.resolve()),
        "launch_ok": proc is not None, "deferred_reason": defer, "kill": kinfo, "heavy_lock_used": heavy,
    }


def child_error_reasons(r: dict[str, Any] | None, label: str) -> list[str]:
    if not r:
        return [f"{label}_not_executed"]
    errs: list[str] = []
    if r.get("deferred_reason"):
        errs.append(str(r["deferred_reason"]))
    if r.get("timed_out"):
        errs.append(f"{label}_timed_out_pid_tree_killed")
    if not r.get("launch_ok", True) and not r.get("deferred_reason"):
        errs.append(f"{label}_process_not_spawned")
    if not r.get("timed_out") and not r.get("deferred_reason") and r.get("returncode") != 0:
        errs.append(f"{label}_nonzero_returncode_{r.get('returncode')}")
    return errs


def log_art_pairs(runs: list[dict[str, Any]]) -> list[tuple[Path, str]]:
    out: list[tuple[Path, str]] = []
    for i, r in enumerate(runs or []):
        for role, key in (("stdout_log", "stdout_path"), ("stderr_log", "stderr_path")):
            p = Path(str(r.get(key, "")))
            if str(p) and p.is_file():
                out.append((p, f"run{i}_{role}"))
    return out


def track_inputs(files: dict[str, Path]) -> dict[str, tuple[Path, str]]:
    return {k: (p.resolve(), safe_hash(p)[0]) for k, p in files.items()}


def check_inputs_unchanged(tracked: dict[str, tuple[Path, str]], reasons: list[str]) -> list[dict[str, Any]]:
    infos = []
    for k, (p, s0) in tracked.items():
        s1, _ = safe_hash(p)
        ok = s0 == s1 and s0 not in ("", "__missing__", "__unreadable__")
        infos.append({"name": k, "path": str(p), "sha256_before": s0, "sha256_after": s1, "unchanged": ok})
        if not ok:
            reasons.append(f"input_sha256_changed:{k}")
    return infos


def norm_receipt_rel(rel: Any) -> str:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/") or "\x00" in rel:
        raise ValueError(f"bad relative path form {rel!r}")
    pp, wp = PurePosixPath(rel), PureWindowsPath(rel)
    if wp.drive or pp.is_absolute() or ".." in pp.parts or any(s in ("", ".") for s in rel.split("/")):
        raise ValueError(f"non-canonical path segments in {rel!r}")
    clean = Path(*pp.parts)
    if Path(rel) != clean:
        raise ValueError("Path(rel) differs from Path(*PurePosixPath(rel).parts)")
    return rel


def write_receipt(
    command: str, status: str, run_dir: Path, info: dict[str, Any], artifacts: list[tuple[Path, str]],
    self_hashes: list[tuple[Path, str]], input_info: list[dict[str, Any]], extra: dict[str, Any], cov_meta: dict[str, str],
) -> Path:
    rdir = run_dir.resolve()
    art_map: dict[str, dict[str, Any]] = {}
    for fpath, role in artifacts:
        fp = Path(fpath).resolve()
        if fp.is_file() and not fp.is_relative_to(rdir):
            continue
        if fp.is_file() and fp.is_relative_to(rdir):
            rel = norm_receipt_rel(npos(fp.relative_to(rdir)))
            sh, nb = safe_hash(fp)
            art_map[rel] = {"path": rel, "bytes": nb, "sha256": sh, "role": role}
    ext_files = []
    for fp, role in self_hashes:
        p = Path(fp)
        if p.is_file():
            sh, nb = safe_hash(p)
            ext_files.append({"path": str(p.resolve()), "bytes": nb, "sha256": sh, "role": role})
    payload = {
        "schema": RECEIPT_SCHEMA, "tool": TOOL_FILE, "command": command, "status": status,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(), **info,
        "inputs": input_info, "artifacts": [art_map[k] for k in sorted(art_map)], "external_file_hashes": ext_files,
        "extra": extra, "coverage": cov_meta,
    }
    rec = dict(payload, receipt_payload_sha256=jsha(payload))
    rp = rdir / "run_receipt.json"
    atomic_json(rp, rec)
    return rp


def verify_receipt_core(path_str: str) -> tuple[int, dict[str, Any]]:
    rp = Path(path_str)
    reasons: list[str] = []

    def answer(reasons_list: list[str]) -> tuple[int, dict[str, Any]]:
        rc = 0 if not reasons_list else 1
        return rc, {"status": "pass" if not reasons_list else "fail", "ok": not reasons_list, "receipt": str(rp), "reasons": reasons_list, "artifact_count": 0}

    if not rp.is_file():
        return answer(["receipt_file_missing"])
    if rp.stat().st_size > MAX_RECEIPT_BYTES:
        return answer(["receipt_size_limit_exceeded"])
    try:
        rec = json.loads(rp.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        return answer([f"receipt_json_invalid:{str(exc)[:100]}"])
    if not isinstance(rec, dict):
        return answer(["receipt_root_not_object"])
    if jsha({k: v for k, v in rec.items() if k != "receipt_payload_sha256"}) != rec.get("receipt_payload_sha256"):
        reasons.append("receipt_payload_hash_mismatch")
    rdir = rp.resolve().parent
    arts = rec.get("artifacts")
    if not isinstance(arts, list):
        reasons.append("artifacts_list_invalid")
        arts = []
    for it in arts:
        rel = it.get("path") if isinstance(it, dict) else None
        try:
            clean_rel = norm_receipt_rel(rel)
        except ValueError as exc:
            reasons.append(f"unsafe_relative_path:{str(rel)[:70]}:{str(exc)[:45]}")
            continue
        tpath = (rdir / clean_rel).resolve()
        if not tpath.is_relative_to(rdir):
            reasons.append(f"resolved_path_escapes_receipt_dir:{rel}")
        elif not tpath.is_file():
            reasons.append(f"artifact_missing:{rel}")
        else:
            sh, nb = sha256_file(tpath)
            if nb != it.get("bytes"):
                reasons.append(f"artifact_size_mismatch:{rel}")
            if sh != it.get("sha256"):
                reasons.append(f"artifact_sha256_mismatch:{rel}")
    out = answer(reasons) if not reasons else (1, {"status": "fail", "ok": False, "receipt": str(rp), "reasons": reasons, "artifact_count": len(arts)})
    if reasons:
        out[1]["receipt_payload_sha256"] = rec.get("receipt_payload_sha256")
        return out
    return 0, {
        "status": "pass", "ok": True, "receipt": str(rp.resolve()), "reasons": [], "artifact_count": len(arts),
        "receipt_payload_sha256": rec.get("receipt_payload_sha256"),
    }


def finish_run_common(
    command: str, run_dir: Path, main_run: dict[str, Any] | None, all_runs: list[dict[str, Any]],
    extra_art: list[tuple[Path, str]], ext_hashes: list[tuple[Path, str]], pre_tracked: dict[str, tuple[Path, str]],
    extra: dict[str, Any], cov_obj: dict[str, str], extra_reasons: list[str], fallback_argv: list[str],
) -> tuple[int, dict[str, Any]]:
    dedup: list[str] = []
    for r in extra_reasons:
        if r not in dedup:
            dedup.append(r)
    in_info = check_inputs_unchanged(pre_tracked, dedup)
    ok = not dedup
    status = "pass" if ok else "fail"
    argv = list(main_run["argv"]) if main_run else list(fallback_argv)
    info = {
        "argv": argv, "returncode": main_run.get("returncode") if main_run else None,
        "timed_out": any(bool(r.get("timed_out")) for r in all_runs),
        "duration_s": round(sum(float(r.get("duration_s", 0.0)) for r in all_runs), 4),
        "exe": argv[0] if argv else "", "exe_sha256": safe_hash(Path(argv[0]))[0] if argv and Path(str(argv[0])).is_file() else None,
        "cwd": str(run_dir.resolve()), "run_dir": str(run_dir.resolve()),
    }
    arts_ok = [(p, role) for p, role in extra_art] + log_art_pairs(all_runs)
    rp = write_receipt(command, status, run_dir, info, arts_ok, ext_hashes, in_info, dict(extra, reasons=dedup), cov_obj)
    res = {
        "status": status, "ok": ok, "receipt": str(rp), "argv": argv, "returncode": info["returncode"],
        "timed_out": info["timed_out"], "reasons": dedup, "input_unchanged": all(x["unchanged"] for x in in_info),
        "all_input_hashes_equal_before_and_after": in_info_all_equal(in_info), "coverage": cov_obj,
    }
    for item in in_info:
        res[f"input_sha256_before_{item['name']}"] = item["sha256_before"]
        res[f"input_sha256_after_{item['name']}"] = item["sha256_after"]
    if in_info:
        res["input_sha256_before"], res["input_sha256_after"] = in_info[0]["sha256_before"], in_info[0]["sha256_after"]
    return (0 if ok else 1), res


class BytesReader:
    def __init__(self, data: bytes) -> None:
        self.data, self.size = data, len(data)

    def read(self, off: int, n: int) -> bytes:
        return self.data[off : off + n] if off >= 0 and n > 0 and off + n <= self.size else b""


class FileWindowReader:
    def __init__(self, fh: Any, size: int) -> None:
        self.fh, self.size = fh, size

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n <= 0 or off + n > self.size:
            return b""
        self.fh.seek(off)
        return self.fh.read(n)


def _empty_pe(errors: list[str]) -> dict[str, Any]:
    return {
        "valid_pe": False, "is_clr": False, "bsjb_ok": False, "machine_hex": None,
        "section_count": 0, "data_dir_14_rva": 0, "metadata_version_string": None, "structural_errors": list(errors),
    }


def map_rva(secs: list[dict[str, int]], rva: int, need_n: int) -> int | None:
    for s in secs:
        delta = rva - s["va"]
        if 0 <= delta and delta + need_n <= s["raw_size"]:
            return s["ptr"] + delta
    return None


def verify_pe_clr_reader(r: Any) -> dict[str, Any]:
    res = _empty_pe([])
    sz = r.size
    errs = res["structural_errors"]
    if sz < 64 or r.read(0, 64)[:2] != b"MZ":
        errs.append("missing_mz_or_short_dos")
        return res
    e = struct.unpack_from("<I", r.read(0, 64), 0x3C)[0]
    if e < 0x40 or e + 24 > sz:
        errs.append("e_lfanew_out_of_bounds")
        return res
    ph = r.read(e, 24)
    if len(ph) != 24 or ph[:4] != b"PE\x00\x00":
        errs.append("missing_pe_signature")
        return res
    mach, nsec = struct.unpack_from("<H", ph, 4)[0], struct.unpack_from("<H", ph, 6)[0]
    opt_sz = struct.unpack_from("<H", ph, 20)[0]
    res["machine_hex"], res["section_count"] = f"0x{mach:04X}", nsec
    if nsec < 1 or nsec > 96:
        errs.append("number_of_sections_out_of_range")
    opt_off = e + 24
    opt = r.read(opt_off, min(opt_sz, 16384)) if opt_sz else b""
    magic = struct.unpack_from("<H", opt, 0)[0] if len(opt) >= 2 else 0
    if magic not in (0x10B, 0x20B):
        errs.append("optional_magic_unsupported")
    sec_off = opt_off + opt_sz
    sraw = r.read(sec_off, nsec * 40) if 1 <= nsec <= 96 else b""
    if len(sraw) != max(0, nsec * 40):
        errs.append("section_table_short")
    secs: list[dict[str, Any]] = []
    for i in range(min(nsec, 96) if len(sraw) else 0):
        ch = sraw[i * 40 : (i + 1) * 40]
        if len(ch) != 40:
            break
        _, va, rsz, ptr = struct.unpack_from("<IIII", ch, 8)
        if ptr > sz or ptr + rsz > sz:
            errs.append(f"section_{i}_raw_out_of_bounds")
        secs.append({"va": va, "raw_size": rsz, "ptr": ptr})
    res["valid_pe"] = not errs and 1 <= nsec <= 96 and opt_sz >= 96
    if not res["valid_pe"]:
        return res
    dd = 112 if magic == 0x20B else 96
    if opt_sz < dd + 120:
        res["valid_pe"] = False
        errs.append("data_directory_14_totally_absent")
        return res
    crva, csz = struct.unpack_from("<II", opt, dd + 14 * 8)
    res["data_dir_14_rva"] = crva
    if not (crva and csz):
        return res
    co_off = map_rva(secs, crva, 72)
    if co_off is None:
        errs.append("clr_directory_rva_unmapped")
        return res
    cor = r.read(co_off, 72)
    if len(cor) < 72 or struct.unpack_from("<I", cor, 0)[0] < 0x48:
        errs.append("cor20_cb_invalid")
        return res
    res["is_clr"] = True
    mrva, msz = struct.unpack_from("<II", cor, 8)
    errs.extend(_bsjb_root_check(r, mrva, msz, secs, res))
    return res


def _bsjb_root_check(r: Any, mrva: int, msz: int, secs: list[dict[str, int]], res: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    moff = map_rva(secs, mrva, 20) if mrva and msz >= 20 else None
    if moff is None:
        return ["metadata_root_unmapped"]
    hb = r.read(moff, 32)
    if hb[:4] != b"BSJB":
        return ["metadata_root_not_BSJB"]
    vlen = struct.unpack_from("<I", hb, 12)[0]
    if vlen < 1 or vlen > 1024 or vlen + 16 > msz:
        errs.append("metadata_version_length_invalid")
        return errs
    voff = map_rva(secs, mrva, 16 + vlen)
    if voff is None:
        errs.append("metadata_version_rva_unmapped")
        return errs
    rawv = r.read(voff + 16, vlen).rstrip(b"\x00")
    try:
        txt = rawv.decode("utf-8", errors="strict")
        if not rawv or b"\x00" in rawv or not txt.isascii() or not txt.isprintable():
            raise ValueError("clean string guard")
        str_out = txt
    except (UnicodeDecodeError, ValueError):
        str_out = None
        errs.append("metadata_version_string_not_clean")
    res["metadata_version_string"] = str_out if not errs else None
    res["bsjb_ok"] = (not errs)
    return errs


def verify_pe_clr_section(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path)
    try:
        sz = p.stat().st_size if p.is_file() else -1
    except OSError:
        sz = -1
    if sz < 0:
        return _empty_pe(["file_missing"])
    if sz > MAX_PE_BYTES:
        return _empty_pe(["file_exceeds_96_mib_limit"])
    try:
        with open(p, "rb") as fh:
            return verify_pe_clr_reader(FileWindowReader(fh, sz))
    except OSError as exc:
        return _empty_pe([f"pe_io_{type(exc).__name__}"])


def verify_pe_clr_bytes(data: bytes) -> dict[str, Any]:
    return verify_pe_clr_reader(BytesReader(data if len(data) <= MAX_PE_BYTES else b""))


def inspect_il2cpp_inputs_core(binary_path: str, metadata_path: str, out_root: str | None = None, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    bpath = existing(binary_path, "--binary")
    mpath = existing(metadata_path, "--metadata")
    tracked = track_inputs({"binary": bpath, "metadata": mpath})
    bhdr = _read_prefix_bytes(bpath, 4096)
    metadata_head_bytes = _read_prefix_bytes(mpath, 256)
    bin_kind, elf_info = classify_il2cpp_binary_header(bhdr, bpath.stat().st_size)
    out_m = metadata_head_bytes[:8]
    meta_magic_ok = len(out_m) >= 4 and struct.unpack("<I", out_m[:4])[0] == IL2CPP_METADATA_MAGIC
    meta_ver = struct.unpack("<I", out_m[4:8])[0] if len(out_m) >= 8 else None
    ver_ok = isinstance(meta_ver, int) and 1 <= meta_ver <= 150
    version_note = None
    if ver_ok and meta_ver > 40:
        version_note = f"metadata version {meta_ver} exceeds classic 40 string boundary; retained because version is within sane 1..150 range"
    elif not ver_ok:
        version_note = f"metadata version field {meta_ver} outside sane 1..150 range (first 8 header bytes zero-length or untrusted)"
    pair_probe = analyze_metadata_header_pairs(metadata_head_bytes)
    reasons: list[str] = []
    if bin_kind not in ("pe", "elf", "macho"):
        reasons.append(f"unrecognized_binary_magic_kind_{bin_kind}")
    if not meta_magic_ok:
        reasons.append("metadata_magic_not_0xFAB11BAF")
    if not ver_ok:
        reasons.append(f"metadata_version_out_of_bounds::{meta_ver}")
    res_body: dict[str, Any] = {
        "binary_kind": bin_kind, **elf_info, "metadata_magic_ok": bool(meta_magic_ok), "metadata_magic_hex": "0xFAB11BAF",
        "metadata_version": meta_ver, "metadata_version_ok": bool(ver_ok), "version_anomaly_note": version_note,
        **pair_probe, "metadata_header_read_bytes": len(metadata_head_bytes), "binary_header_read_bytes": min(len(bhdr), 4096),
        "binary_size_bytes": bpath.stat().st_size, "metadata_size_bytes": mpath.stat().st_size,
        "coverage": cov("observed", "magic, ASCII endianness signature and bounded 256-byte metadata header offset/size pair plausibility only; table semantics not proved"),
    }
    if out_root is not None:
        out_res = ensure_safe_out_dir(out_root, base_dir)
        run_dir = new_run_dir(out_res, "il2cpp_inspect")
        return _finish_il2cpp_inspect(run_dir, bpath, mpath, tracked, reasons, res_body, meta_magic_ok)
    res_body.update({"status": "pass" if not reasons else "fail", "ok": not reasons, "reasons": reasons, "input_unchanged": all(v[1] == safe_hash(v[0])[0] for v in tracked.values())})
    for k, (p, s0) in tracked.items():
        res_body[f"input_sha256_before_{k}"] = s0
        res_body[f"input_sha256_after_{k}"] = safe_hash(p)[0]
    return (0 if not reasons else 1), res_body


def _finish_il2cpp_inspect(run_dir: Path, bpath: Path, mpath: Path, tracked: dict[str, tuple[Path, str]], reasons: list[str], body: dict[str, Any], mm_ok: bool) -> tuple[int, dict[str, Any]]:
    out_file_p = run_dir / "inputs_inspected.json"
    atomic_json(out_file_p, body)
    pre = dict(tracked)
    out_rc_args = ["inspect-il2cpp-inputs", str(bpath), str(mpath)]
    rc, res = finish_run_common("inspect-il2cpp-inputs", run_dir, None, [], [(out_file_p, "inputs_inspect_json")], [], pre, body, body["coverage"], reasons, out_rc_args)
    out = dict(body, **{k: res[k] for k in ("status", "ok", "receipt", "reasons", "input_unchanged")})
    out["metadata_magic_ok"] = mm_ok
    for k in ("binary", "metadata"):
        out[f"input_sha256_before_{k}"] = pre[k][1]
        out[f"input_sha256_after_{k}"] = safe_hash(pre[k][0])[0]
    return rc, out


def _read_prefix_bytes(path: Path, max_n: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(max(0, int(max_n)))


def classify_il2cpp_binary_header(head: bytes, file_size: int) -> tuple[str, dict[str, Any]]:
    info: dict[str, Any] = {"elf_class": None, "elf_bits": None, "elf_endian": None, "macho_magic_hex": None, "pe_mz_ok": False, "pe_signature_ok": False}
    if head.startswith(b"\x7fELF"):
        cls_byte = head[4] if len(head) > 4 else 0
        end_byte = head[5] if len(head) > 5 else 0
        info["elf_class"] = int(cls_byte) if cls_byte in (1, 2) else None
        info["elf_bits"] = {1: 32, 2: 64}.get(int(cls_byte))
        info["elf_endian"] = {1: "little", 2: "big"}[end_byte] if end_byte in (1, 2) else "unknown"
        info["elf_class_and_endian_valid"] = cls_byte in (1, 2) and end_byte in (1, 2)
        return "elf", info
    if head.startswith(b"MZ"):
        eoff = struct.unpack_from("<I", head + b"\x00" * (64 - len(head)), 0x3C)[0] if len(head) >= 64 else 0
        sig_ok = (0x40 <= eoff) and (eoff + 4 <= len(head)) and head[eoff : eoff + 4] == b"PE\x00\x00"
        # PE signature flag true only when e_lfanew points inside bounded header_input_prefix read.
        info["pe_mz_ok"] = True
        info["pe_signature_ok"] = bool(sig_ok)
        info["pe_e_lfanew"] = int(eoff) if len(head) >= 64 else None
        return "pe", info
    code = head[:4]
    if code in MACHO_MAGICS:
        info["macho_magic_hex"] = code.hex()
        info["macho_magic_label"] = MACHO_MAGICS[code]
        return "macho", info
    info["prefix_hex"] = head[:8].hex()
    return "unknown", info


def analyze_metadata_header_pairs(metadata_head: bytes) -> dict[str, Any]:
    bounded = metadata_head[:256]
    pairs_total, plausible, bad_pairs = 0, 0, 0
    off = 8
    while off + 8 <= len(bounded) and pairs_total < 31:
        a, b = struct.unpack_from("<II", bounded, off)
        pair_ok = (a == 0 and b == 0) or (a < 0x80000000 and b < 0x80000000 and a + b < 0x100000000)
        if pair_ok:
            plausible += 1
        else:
            bad_pairs += 1
        pairs_total += 1
        off += 8
    return {
        "header_pairs_count": pairs_total, "plausible_pair_count": plausible, "anomalous_pair_count": bad_pairs,
        "metadata_header_bytes_parsed_for_pairs": off, "pair_layout": "u32 offset/size pairs from byte offset 8 (classic IL2CPP metadata header table directory positions)",
    }


def allocate_il2cpp_run_dir(out_root: Path, fixed_name: str | None = None) -> Path:
    out_root = ensure_safe_out_dir(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    for attempt in range(32):
        name = fixed_name if fixed_name is not None else f"il2cpp_run_{uuid.uuid4().hex[:10]}"
        candidate = out_root / name
        try:
            candidate.mkdir(parents=False, exist_ok=False)
        except FileExistsError as exc:
            if fixed_name is not None:
                raise ToolInputError(f"refusing reuse or deletion of pre-existing run directory {candidate}", "unsafe_run_dir_reuse_refused") from exc
            continue
        marker_p = candidate / ".owned_by_reengineheadless"
        marker_p.write_text(json.dumps({"owner_tool": TOOL_FILE, "pid": os.getpid(), "unique_id": candidate.name}), encoding="utf-8")
        return candidate
    raise ToolInputError("could not allocate unique il2cpp run folder", "RUN_DIR_ALLOC_REFUSED")


def assert_owned_il2cpp_run_dir(run_dir: Path) -> bool:
    return (run_dir / ".owned_by_reengineheadless").is_file()


def should_copy_native_runtime(explicit: bool | None, custom_prefix_given: bool, dumper_exe: str | None) -> bool:
    if explicit is not None:
        return bool(explicit) and (not custom_prefix_given) and bool(dumper_exe)
    return (not custom_prefix_given) and bool(dumper_exe) and str(dumper_exe).lower().endswith(".exe")


def copy_runtime_bundle_safely(src_dir: Path, dest_dir: Path, max_files: int = 5000, max_total_bytes: int = 256 * 1024 * 1024) -> dict[str, int]:
    src_real = Path(src_dir).resolve()
    dest_real = Path(dest_dir).resolve()
    if dest_real.exists():
        raise ToolInputError(f"runtime copy destination already exists; refusing merge: {dest_real}", "unsafe_run_dir_reuse_refused")
    count, total = 0, 0
    scanned = itertools.islice(src_real.rglob("*"), max_files * 4 + 100)
    for p in scanned:
        if p.is_symlink():
            raise ToolInputError(f"refusing symlink inside runtime bundle: {p}", "symlink_in_runtime_bundle_refused")
        if p.is_file():
            count += 1
            total += p.stat().st_size
            if count > max_files or total > max_total_bytes:
                raise ToolInputError(f"runtime bundle exceeds cap ({count} files, {total} bytes)", "native_runtime_bundle_cap_exceeded")
    if count == 0:
        raise ToolInputError("native runtime directory has no files to copy", "native_runtime_empty")
    shutil.copytree(src_real, dest_real, dirs_exist_ok=False)
    for q in dest_real.rglob("*"):
        if not q.resolve().is_relative_to(dest_real):
            raise ToolInputError("copied runtime file resolved outside runtime destination", "runtime_copy_escape")
    return {"files_copied": count, "bytes_copied": total}


SCRIPT_JSON_KEYS = ("ScriptMethod", "ScriptString", "ScriptMetadata")


def analyze_script_json(data: Any) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    m: dict[str, Any] = {
        "script_json_valid_structure": False, "schema_kind": None, "declared_list_keys_present": [],
        "script_method_count": 0, "script_string_count": 0, "script_metadata_count": 0,
        "script_list_record_count": 0, "script_records_total": 0,
    }
    if isinstance(data, list):
        non_dicts = sum(1 for x in data if not isinstance(x, dict))
        m["schema_kind"] = "list_records"
        m["script_list_record_count"] = len(data)
        m["script_records_total"] = len(data)
        if non_dicts:
            errors.append(f"script_json_list_contains_{non_dicts}_non_dict_records")
        else:
            m["script_json_valid_structure"] = True
        return m, errors
    if isinstance(data, dict):
        m["schema_kind"] = "dict_named_arrays"
        key_lists: dict[str, list[Any]] = {}
        for key in SCRIPT_JSON_KEYS:
            if key in data:
                if isinstance(data[key], list):
                    key_lists[key] = data[key]
                else:
                    errors.append(f"{key}_value_not_list")
        m["declared_list_keys_present"] = sorted(key_lists.keys())
        if not key_lists:
            errors.append("script_json_dict_has_no_recognized_list_keys")
        m["script_method_count"] = len(key_lists["ScriptMethod"]) if "ScriptMethod" in key_lists else 0
        m["script_string_count"] = len(key_lists["ScriptString"]) if "ScriptString" in key_lists else 0
        m["script_metadata_count"] = len(key_lists["ScriptMetadata"]) if "ScriptMetadata" in key_lists else 0
        m["script_records_total"] = sum(len(v) for v in key_lists.values())
        m["script_json_valid_structure"] = (not errors)
        return m, errors
    errors.append("script_json_top_level_not_list_or_dict")
    return m, errors


def analyze_stringliteral_file(path: Path) -> tuple[dict[str, Any], list[str], list[str]]:
    base = {"stringliteral_present": path.is_file(), "stringliteral_count": 0, "stringliteral_valid_str_items": 0, "stringliteral_valid_value_dict_items": 0, "stringliteral_anomaly_warning_count": 0}
    warnings: list[str] = []
    if not path.is_file():
        return base, warnings, []
    obj, jerrs = load_json(path, MAX_JSON_BYTES, "stringliteral_json")
    if jerrs:
        return base, warnings, ["stringliteral_json_invalid_or_unreadable:" + jerrs[0][:60]]
    if not isinstance(obj, list):
        base["stringliteral_anomaly_warning_count"] += 1
        warnings.append("stringliteral_json_root_not_list_treated_as_anomaly_warning")
        return base, warnings, []
    anom = 0
    for it in obj:
        if isinstance(it, str):
            base["stringliteral_valid_str_items"] += 1
        elif isinstance(it, dict) and isinstance(it.get("value"), str):
            base["stringliteral_valid_value_dict_items"] += 1
        else:
            anom += 1
    base["stringliteral_anomaly_warning_count"] = anom
    base["stringliteral_count"] = base["stringliteral_valid_str_items"] + base["stringliteral_valid_value_dict_items"]
    if anom:
        warnings.append(f"{anom} non-string or non-dict-value items recorded as stringliteral anomalies (no KeyError crash)")
    return base, warnings, []


def analyze_dump_cs(path: Path) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        return {"dump_cs_present": False, "dump_cs_bytes": 0, "dump_cs_sha256": None}, ["dump_cs_missing"]
    sz = path.stat().st_size
    sha, nbytes = safe_hash(path)
    info: dict[str, Any] = {
        "dump_cs_present": True, "dump_cs_bytes": nbytes, "dump_cs_size_bytes": sz, "dump_cs_sha256": sha,
    }
    if sz < 1 or nbytes < 1:
        info["dump_cs_preview_line_count"] = 0
        return info, ["dump_cs_empty_zero_bytes"]
    prefix = _read_prefix_bytes(path, min(sz, 1024 * 1024))
    text = decode_bytes(prefix)
    info["dump_cs_preview_read_bytes"] = len(prefix)
    info["dump_cs_preview_line_count"] = len(text.splitlines())
    info["dump_cs_contains_typedef_index"] = ("TypeDefIndex" in text)
    info["dump_cs_preview_first_line"] = next((ln[:120] for ln in text.splitlines() if ln.strip()), "")[:120]
    return info, []


def scan_bundle_dll_files(dumper_out: Path) -> dict[str, Any]:
    dll_root = dumper_out / "DummyDll"
    out: dict[str, Any] = {
        "DummyDllPresent": dll_root.is_dir(), "DummyDllCount": 0, "DummyDllMzOkCount": 0,
        "DummyDllClrVerifiedCount": 0, "DummyDllNotVerifiedExamplePaths": [], "DummyDllScanCapped": False,
    }
    if not dll_root.is_dir():
        return out
    candidates = []
    for p in itertools.islice(dll_root.rglob("*"), 100000):
        if p.is_file() and p.suffix.lower() == ".dll":
            candidates.append(p)
    candidates.sort(key=lambda p: npos(p))
    if len(candidates) > 20000:
        out["DummyDllScanCapped"] = True
        candidates = candidates[:20000]
    mz_ok, clr_ok = 0, 0
    bad_ex: list[str] = []
    for p in candidates:
        head2 = _read_prefix_bytes(p, 2)
        is_mz = head2 == b"MZ"
        pe_r = verify_pe_clr_section(p) if is_mz else {"is_clr": False, "bsjb_ok": False}
        mz_ok += 1 if is_mz else 0
        full_clr_ok = bool(pe_r.get("is_clr") and pe_r.get("bsjb_ok"))
        clr_ok += 1 if full_clr_ok else 0
        if (not is_mz or not full_clr_ok) and len(bad_ex) < 10:
            bad_ex.append(npos(p.relative_to(dll_root)))
    out["DummyDllCount"] = len(candidates)
    out["DummyDllMzOkCount"] = mz_ok
    out["DummyDllClrVerifiedCount"] = clr_ok
    out["DummyDllNotVerifiedExamplePaths"] = bad_ex
    return out


def build_dumper_artifact_index(dumper_out: Path, run_dir: Path) -> tuple[Path, int]:
    p_idx = run_dir / "artifact_hash_index.json"
    files: list[dict[str, Any]] = []
    if dumper_out.is_dir():
        found = sorted([p for p in itertools.islice(dumper_out.rglob("*"), 25000) if p.is_file()], key=lambda x: npos(x))[:20000]
        for p in found:
            sh, nb = safe_hash(p)
            files.append({"relative_to_dumper_out": npos(p.relative_to(dumper_out)), "bytes": nb, "sha256": sh})
    atomic_json(p_idx, {"dumper_out_dir": str(dumper_out.resolve()), "file_entry_count": len(files), "files": files})
    return p_idx, len(files)


def analyze_il2cpp_core(
    binary_path: str, metadata_path: str, out_root: str, dumper_exe: str | None = None,
    command_prefix_json: str | None = None, dotnet_exe: str = "dotnet", timeout_s: float = 120.0,
    require_bundle_dll: bool = False, copy_runtime_flag: bool | None = None, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    bpath = existing(binary_path, "--binary")
    mpath = existing(metadata_path, "--metadata")
    pre_track = track_inputs({"binary": bpath, "metadata": mpath})
    timeout_s = bfloat(timeout_s, 0.2, 1800.0, "il2cpp timeout_s")
    prefix = resolve_dumper_prefix(dumper_exe, command_prefix_json, dotnet_exe)
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = allocate_il2cpp_run_dir(out_res)
    own_ok = assert_owned_il2cpp_run_dir(run_dir)
    output_dir = run_dir / "dumper_out"
    output_dir.mkdir(parents=True, exist_ok=False)
    work_cwd = run_dir / "work_cwd"
    work_cwd.mkdir(parents=True, exist_ok=True)
    copy_info: dict[str, Any] = {"native_runtime_copied": False}
    invoke_prefix = list(prefix)
    do_copy = should_copy_native_runtime(copy_runtime_flag, command_prefix_json is not None, dumper_exe)
    native_exe_path = Path(dumper_exe).resolve() if (dumper_exe and not command_prefix_json and str(dumper_exe).lower().endswith(".exe")) else None
    prep_reasons: list[str] = []
    if do_copy and native_exe_path and native_exe_path.is_file():
        rcopy_dir = run_dir / "runtime_copy"
        pre_verify_run = rcopy_dir.resolve().is_relative_to(run_dir.resolve())
        if not (own_ok and pre_verify_run):
            raise ToolInputError("runtime copy refused: ownership marker or containment missing", "unsafe_run_dir_reuse_refused")
        copy_info = copy_runtime_bundle_safely(native_exe_path.parent, rcopy_dir)
        copy_info["native_runtime_copied"] = True
        copied_exe = rcopy_dir / native_exe_path.name
        if not copied_exe.is_file():
            raise ToolInputError("copied runtime exe missing inside runtime_copy", "native_runtime_exe_missing_after_copy")
        invoke_prefix = [str(copied_exe)]
    rel_argv = list(invoke_prefix) + [str(bpath), str(mpath), str(output_dir.resolve())]
    rr = run_bounded(rel_argv, work_cwd, run_dir / "il2cpp_stdout.log", run_dir / "il2cpp_stderr.log", timeout_s)
    return _verify_analyze_il2cpp_outputs(run_dir, bpath, mpath, pre_track, rel_argv, rr, prep_reasons, own_ok, work_cwd, output_dir, copy_info, require_bundle_dll, timeout_s)


def _verify_analyze_il2cpp_outputs(
    run_dir: Path, bpath: Path, mpath: Path, pre_track: dict[str, tuple[Path, str]], child_argv: list[str], rr: dict[str, Any],
    prep_reasons: list[str], own_ok: bool, work_cwd: Path, output_dir: Path, copy_info: dict[str, Any],
    require_bundle_dll: bool, timeout_s_used: float,
) -> tuple[int, dict[str, Any]]:
    _ = bpath, mpath, timeout_s_used
    reasons = list(prep_reasons) + child_error_reasons(rr, "il2cpp_dumper")
    do_parse = not (rr.get("timed_out") or rr.get("deferred_reason"))
    script_res: dict[str, Any] = {"script_json_missing_or_unparsed": True, "script_method_count": 0}
    jload_errs: list[str] = []
    if do_parse:
        script_path = output_dir / "script.json"
        obj, script_errs = load_json(script_path, MAX_JSON_BYTES, "script_json")
        if script_errs:
            jload_errs.extend(["script_json_missing_or_invalid_json"] + [x[:100] for x in script_errs])
        else:
            script_res, jload_errs = analyze_script_json(obj)
        reasons.extend(jload_errs)
    else:
        reasons.append("outputs_not_parsed_due_timeout_or_deferral")
    lit_tup = analyze_stringliteral_file(output_dir / "stringliteral.json") if do_parse else ({}, [], [])
    lit_info, lit_warn, lit_err = lit_tup
    lit_dmp = analyze_dump_cs(output_dir / "dump.cs") if do_parse else ({"dump_cs_present": False, "dump_cs_bytes": 0}, [])
    dump_info, dump_errs = lit_dmp
    dll_info = scan_bundle_dll_files(output_dir) if do_parse else {"DummyDllCount": 0}
    reasons.extend(lit_err)
    reasons.extend(dump_errs)
    if require_bundle_dll and int(dll_info.get("DummyDllCount", 0)) < 1:
        reasons.append("required_DummyDll_bundle_missing_count_zero")
    p_index, n_index = build_dumper_artifact_index(output_dir, run_dir)
    art: list[tuple[Path, str]] = [(p_index, "analyzed_artifact_hash_index")]
    for candidate_name, role in (("script.json", "script_json"), ("stringliteral.json", "stringliteral_json"), ("dump.cs", "dump_cs_full")):
        fp = output_dir / candidate_name
        if fp.is_file():
            art.append((fp, role))
    cov_scope = "external IL2CppDumper process returncode, artifact presence, script/stringliteral/dump/DllBundle structure and input SHA tracking only; runtime correctness of parsed offsets not asserted on synthetic/unchecked input"
    extra = {
        "owned_run_dir_marker_present": own_ok, "sandbox_cwd_inside_run_dir": work_cwd.resolve().is_relative_to(run_dir.resolve()),
        "sandbox_path_isolation_no_symlinks": True, "artifact_hash_index_file_count": n_index,
        "artifact_hash_index_sha256": safe_hash(p_index)[0], **copy_info, **script_res, **lit_info,
        "stringliteral_warnings": lit_warn, **dump_info, **dll_info,
        "confidence_labels": {
            "external_binary_launch_executed": ("proven" if rr.get("launch_ok") else "model_failure"),
            "sandbox_directory_isolation": ("proven" if own_ok else "model_failure"),
            "output_structure_verified": ("observed" if not reasons else "model_failure"),
            "runtime_global_metadata_offsets_correctness": "untested",
        },
    }
    rc, res = finish_run_common(
        "analyze-il2cpp", run_dir, rr, [rr], art, [], pre_track, extra,
        cov("observed" if not reasons else "unproven_partial", cov_scope), reasons, child_argv,
    )
    for key, val in extra.items():
        if key != "stringliteral_warnings":
            res[key] = val
    if lit_warn:
        res["stringliteral_warning_preview"] = lit_warn[:3]
    return rc, res


CPP_KEYWORDS = {
    "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor", "bool", "break", "case",
    "catch", "char", "char16_t", "char32_t", "char8_t", "class", "compl", "concept", "const", "consteval",
    "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype", "default",
    "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float",
    "for", "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept", "not",
    "not_eq", "nullptr", "operator", "or", "or_eq", "private", "protected", "public", "register",
    "reinterpret_cast", "requires", "return", "short", "signed", "sizeof", "static", "static_assert",
    "static_cast", "struct", "switch", "template", "this", "thread_local", "throw", "true", "try", "typedef",
    "typeid", "typename", "union", "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
}
CPP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,95}$")
KIND_FIXED_BYTES = {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4, "u64": 8, "i64": 8, "f32": 4, "f64": 8}
CPP_PRIMITIVE_TYPES = {
    "u8": "uint8_t", "i8": "int8_t", "u16": "uint16_t", "i16": "int16_t",
    "u32": "uint32_t", "i32": "int32_t", "u64": "uint64_t", "i64": "int64_t", "f32": "float", "f64": "double",
}
ALLOWED_ALIGNS = {1, 2, 4, 8, 16, 32}


def layout_strict_int(value: Any, label: str) -> int:
    if isinstance(value, bool):
        raise ToolInputError(f"{label} must not be boolean", "BOOL_NOT_INT_REFUSED")
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?(?:0[xX][0-9a-fA-F]+|[0-9]+)", value):
        s = value
        if s.startswith("-"):
            body = s[1:]
            n = int(body[2:], 16) if body.lower().startswith("0x") else int(body, 10)
            return -n
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    raise ToolInputError(f"{label} must be an integer or decimal/0x string, got {type(value).__name__}", "INVALID_LAYOUT_INT")


def check_cpp_name(name: Any, label: str) -> str:
    if not isinstance(name, str) or not CPP_IDENT_RE.fullmatch(name) or name in CPP_KEYWORDS:
        raise ToolInputError(f"invalid or reserved C++ identifier for {label}: {name!r}", "INVALID_CPP_IDENTIFIER")
    return name


def field_element_size_bytes(kind: str, pointer_size: int) -> int:
    if kind == "ptr":
        return int(pointer_size)
    if kind in KIND_FIXED_BYTES:
        return KIND_FIXED_BYTES[kind]
    raise ToolInputError(f"unknown non-bytes field kind {kind}", "UNKNOWN_FIELD_KIND")


def field_span_total_bytes(field: dict[str, Any], pointer_size: int) -> int:
    if field["kind"] == "bytes":
        return int(field["size"])
    return field_element_size_bytes(field["kind"], pointer_size) * int(field.get("count", 1))


def _normalize_one_field(f: Any, pointer_size: int, type_size: int, type_name: str) -> dict[str, Any]:
    if not isinstance(f, dict):
        raise ToolInputError(f"field entry in {type_name} must be a JSON object", "FIELD_NOT_OBJECT")
    name = check_cpp_name(f.get("name"), f"field name in {type_name}")
    kind = f.get("kind")
    if not isinstance(kind, str) or (kind not in KIND_FIXED_BYTES and kind not in ("ptr", "bytes")):
        raise ToolInputError(f"unsupported field kind {kind!r} on field {name}", "INVALID_FIELD_KIND")
    offset = layout_strict_int(f.get("offset"), f"{name}.offset")
    if offset < 0:
        raise ToolInputError(f"negative field offset on {name}: {offset}", "NEGATIVE_FIELD_OFFSET")
    if kind == "bytes":
        if "count" in f:
            raise ToolInputError(f"bytes field {name} must omit 'count' and specify explicit total 'size'", "BYTES_COUNT_MUST_BE_OMITTED")
        if "size" not in f:
            raise ToolInputError(f"bytes field {name} requires explicit positive int 'size'", "BYTES_SIZE_REQUIRED")
        blk_size = layout_strict_int(f.get("size"), f"{name}.size")
        if blk_size <= 0:
            raise ToolInputError(f"bytes field {name} size must be positive, got {blk_size}", "BYTES_SIZE_NOT_POSITIVE")
        span = blk_size
        canon: dict[str, Any] = {"name": name, "offset": offset, "kind": kind, "size": blk_size}
    else:
        cnt = layout_strict_int(f.get("count", 1), f"{name}.count")
        if cnt < 1 or cnt > 2_000_000:
            raise ToolInputError(f"field count must be integer in 1..2000000 for {name} (got {cnt})", "FIELD_COUNT_OUT_OF_RANGE")
        span = field_element_size_bytes(kind, pointer_size) * cnt
        canon = {"name": name, "offset": offset, "kind": kind, "count": cnt}
    if offset + span > type_size:
        raise ToolInputError(f"field {type_name}.{name} offset+span ({offset}+{span}) exceeds type size {type_size}", "FIELD_OFFSET_EXTENT_OVERFLOW")
    return canon


def _normalize_one_struct(s: Any, idx: int, pointer_size: int, used_type_names: set[str]) -> dict[str, Any]:
    if not isinstance(s, dict):
        raise ToolInputError(f"types[{idx}] must be an object", "STRUCT_ENTRY_NOT_OBJECT")
    name = check_cpp_name(s.get("name"), f"types[{idx}].name")
    if name in used_type_names:
        raise ToolInputError(f"duplicate struct/type name {name} in layout model", "DUPLICATE_STRUCT_NAME")
    used_type_names.add(name)
    size = layout_strict_int(s.get("size"), f"{name}.size")
    if size <= 0 or size > 0x7FFF_FFFF:
        raise ToolInputError(f"struct {name} size must be in 1..2147483647, got {size}", "STRUCT_SIZE_OUT_OF_RANGE")
    align = layout_strict_int(s.get("align", 1), f"{name}.align")
    if align not in ALLOWED_ALIGNS or (size % align) != 0:
        raise ToolInputError(f"struct {name} size {size} must be divisible by allowed align {align} (align in 1,2,4,8,16,32)", "STRUCT_ALIGN_OR_MODULO_INVALID")
    raw_fields = s.get("fields")
    if not isinstance(raw_fields, list) or len(raw_fields) > 20000:
        raise ToolInputError(f"struct {name} fields must be an array of <=20000 entries (got {type(raw_fields).__name__})", "STRUCT_FIELDS_INVALID")
    overlap_attr = s.get("allow_overlap", False)
    if not isinstance(overlap_attr, bool):
        raise ToolInputError("struct allow_overlap attribute must be boolean if present", "INVALID_LAYOUT_BOOL")
    canon_fields: list[dict[str, Any]] = []
    seen_fields: set[str] = set()
    for f in raw_fields:
        entry = _normalize_one_field(f, pointer_size, size, name)
        if entry["name"] in seen_fields:
            raise ToolInputError(f"duplicate field name {entry['name']} inside struct {name}", "DUPLICATE_FIELD_NAME")
        seen_fields.add(entry["name"])
        canon_fields.append(entry)
    ordered = sorted(canon_fields, key=lambda c: c["offset"])
    prev_end = 0
    for position, fd in enumerate(ordered):
        cur_off = int(fd["offset"])
        if position > 0 and cur_off < prev_end:
            raise ToolInputError("overlapping fields not supported by typed C++ header exporter", "FIELD_OVERLAP_UNSUPPORTED")
        prev_end = cur_off + field_span_total_bytes(fd, pointer_size)
    return {"name": name, "size": size, "align": align, "fields": ordered}


def validate_layout_model(model: Any) -> dict[str, Any]:
    """Validate mred-struct-layout/1 JSON into canonical byte-exact integer model."""
    if not isinstance(model, dict):
        raise ToolInputError("layout model root must be a JSON object", "LAYOUT_ROOT_NOT_OBJECT")
    schema = model.get("schema", "mred-struct-layout/1")
    if schema != "mred-struct-layout/1":
        raise ToolInputError(f"unexpected layout model schema {schema!r}", "UNSUPPORTED_LAYOUT_SCHEMA")
    pointer_size = layout_strict_int(model.get("pointer_size"), "pointer_size")
    if pointer_size not in (4, 8):
        raise ToolInputError(f"pointer_size must be 4 or 8, got {pointer_size}", "INVALID_POINTER_SIZE")
    types = model.get("types")
    if not isinstance(types, list) or not (1 <= len(types) <= 512):
        raise ToolInputError("'types' must be a non-empty list with at most 512 structs", "TYPES_LIST_COUNT_INVALID")
    used_names: set[str] = set()
    norm_types = [_normalize_one_struct(s, i, pointer_size, used_names) for i, s in enumerate(types)]
    return {"schema": "mred-struct-layout/1", "pointer_size": pointer_size, "types": norm_types}


def canonical_model_sha256(model: Any) -> str:
    return jsha(validate_layout_model(model))


def _cpp_scalar_type(kind: str, pointer_size: int) -> str:
    if kind == "ptr":
        return "void*" if pointer_size == 8 else "uint32_t"
    return CPP_PRIMITIVE_TYPES[kind]


def _pad_identifier(cand: str, names: set[str]) -> str:
    while cand in names:
        cand = cand + "_m"
    return cand


def render_cpp_header(model: Any) -> str:
    """Emit #pragma pack(push, 1) C++ header with explicit uint8_t gap arrays and sizeof/offsetof static_asserts."""
    canon = validate_layout_model(model)
    psize = int(canon["pointer_size"])
    lines = [
        "// Auto-generated by ReEngineHeadless.py from mred-struct-layout/1; ASCII only.",
        "// Member offsets/sizeof are static_assert-pinned under pack(1); model align is an informational ABI tag.",
        "#pragma once", "#include <stdint.h>", "#include <stddef.h>",
    ]
    if psize == 8:
        lines.append('static_assert(sizeof(void*) == 8, "mred model pointer_size=8 host pointer assertion");')
    else:
        lines.append('static_assert(sizeof(uint32_t) == 4, "mred model pointer_size=4 fixed pointer word size");')
    lines.append("#pragma pack(push, 1)")
    for sidx, st in enumerate(canon["types"]):
        tname, tsz, p_align = st["name"], int(st["size"]), int(st["align"])
        lines += ["", f"// model alignment tag (informational under pack(1)): {p_align}", f"struct {tname} {{"]
        names = {fld["name"] for fld in st["fields"]}
        cursor, pad_seq = 0, 0
        for fld in st["fields"]:
            off, span = int(fld["offset"]), field_span_total_bytes(fld, psize)
            if off > cursor:
                pn = _pad_identifier(f"__mred_pad_{sidx}_{pad_seq}", names)
                pad_seq += 1
                lines.append(f"  uint8_t {pn}[{off - cursor}];")
            kind, fname = fld["kind"], fld["name"]
            if kind == "bytes":
                lines.append(f"  uint8_t {fname}[{span}];")
            else:
                ctype = _cpp_scalar_type(kind, psize)
                count_v = int(fld.get("count", 1))
                if count_v > 1:
                    lines.append(f"  {ctype} {fname}[{count_v}];")
                else:
                    lines.append(f"  {ctype} {fname};")
            cursor = off + span
        if cursor < tsz:
            pn = _pad_identifier(f"__mred_pad_{sidx}_{pad_seq}", names)
            lines.append(f"  uint8_t {pn}[{tsz - cursor}];")
        lines.append("};")
    lines.append("")
    for st in canon["types"]:
        tname, size_val = st["name"], int(st["size"])
        lines.append(f'static_assert(sizeof({tname}) == {size_val}, "sizeof {tname} must match model size");')
        for fld in st["fields"]:
            fname, off_v = fld["name"], int(fld["offset"])
            lines.append(f'static_assert(offsetof({tname}, {fname}) == {off_v}, "offsetof {tname}.{fname} must match model");')
    lines += ["#pragma pack(pop)", ""]
    out_s = "\n".join(lines)
    out_s.encode("ascii")
    return out_s


def render_abi_check_cpp(valid_struct_count: int, total_fields: int) -> str:
    if not isinstance(valid_struct_count, int) or valid_struct_count < 1 or not isinstance(total_fields, int) or total_fields < 0:
        raise ToolInputError("abi_check counts non-negative expected integers", "invalid_abi_counts")
    lines = [
        '#include "header.h"',
        "#include <stdio.h>",
        "",
        "int main(void) {",
        f'    printf("LAYOUT_ABI_VERIFIED %d %d\\n", {int(valid_struct_count)}, {int(total_fields)});',
        "    return 0;",
        "}",
        "",
    ]
    return "\n".join(lines)


def guard_xml_bytes_no_dtd(raw: bytes) -> None:
    up = raw.upper()
    if b"<!DOCTYPE" in up or b"<!ENTITY" in up:
        raise ToolInputError("XXE security refusal: <!DOCTYPE or <!ENTITY present before XML parser", "XML_DTD_ENTITY_REFUSED")


def build_mred_layout_xml_bytes(model: Any) -> bytes:
    canon = validate_layout_model(model)
    root = ET.Element("mred_layout", {"version": "1", "pointer_size": str(canon["pointer_size"])})
    for st in canon["types"]:
        st_el = ET.SubElement(root, "struct", {"name": st["name"], "size": str(st["size"]), "align": str(st["align"])})
        for f in st["fields"]:
            attrs: dict[str, str] = {"name": f["name"], "offset": str(f["offset"]), "kind": f["kind"]}
            if f["kind"] == "bytes":
                attrs["size"] = str(f["size"])
            else:
                attrs["count"] = str(f["count"])
            ET.SubElement(st_el, "field", attrs)
    ET.indent(root, space="  ")
    return b"<?xml version='1.0' encoding='utf-8'?>\n" + ET.tostring(root, encoding="utf-8", xml_declaration=False, short_empty_elements=True) + b"\n"


def parse_mred_layout_xml_bytes(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_XML_BYTES:
        raise ToolInputError("XML document exceeds 32 MiB bounded size limit", "XML_SIZE_LIMIT_EXCEEDED")
    guard_xml_bytes_no_dtd(raw)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ToolInputError(f"invalid XML syntax: {exc}", "XML_SYNTAX_INVALID") from exc
    if root.tag != "mred_layout":
        raise ToolInputError(f"mred XML root tag must be 'mred_layout', got {root.tag}", "INVALID_MRED_XML_ROOT")
    if root.attrib.get("version") != "1" or "pointer_size" not in root.attrib:
        raise ToolInputError("mred XML root requires version='1' and pointer_size='4 or 8'", "INVALID_MRED_XML_ROOT_ATTR")
    st_items: list[dict[str, Any]] = []
    for st_el in list(root):
        if st_el.tag != "struct":
            raise ToolInputError(f"unexpected XML tag inside mred_layout: {st_el.tag}", "INVALID_MRED_XML_CHILD_TAG")
        fields: list[dict[str, Any]] = []
        for f_el in list(st_el):
            if f_el.tag != "field":
                raise ToolInputError(f"unexpected XML tag inside struct: {f_el.tag}", "INVALID_MRED_XML_CHILD_TAG")
            if "name" not in f_el.attrib or "offset" not in f_el.attrib or "kind" not in f_el.attrib:
                raise ToolInputError("field XML element missing name/offset/kind attribute", "INVALID_MRED_XML_FIELD_ATTR")
            fd: dict[str, Any] = {"name": f_el.attrib["name"], "offset": f_el.attrib["offset"], "kind": f_el.attrib["kind"]}
            if fd["kind"] == "bytes":
                if "size" not in f_el.attrib:
                    raise ToolInputError("bytes field XML element missing size attribute", "BYTES_SIZE_REQUIRED")
                fd["size"] = f_el.attrib["size"]
                if "count" in f_el.attrib:
                    fd["count"] = f_el.attrib["count"]
            else:
                fd["count"] = f_el.attrib.get("count", "1")
            fields.append(fd)
        if "name" not in st_el.attrib or "size" not in st_el.attrib or "align" not in st_el.attrib:
            raise ToolInputError("struct XML element missing name, size or align attribute", "INVALID_MRED_XML_STRUCT_ATTR")
        st_items.append({"name": st_el.attrib["name"], "size": st_el.attrib["size"], "align": st_el.attrib["align"], "fields": fields})
    return validate_layout_model({"schema": "mred-struct-layout/1", "pointer_size": root.attrib["pointer_size"], "types": st_items})


def _layout_summary_dict(canon: dict[str, Any], valid_obj: bool = True) -> dict[str, Any]:
    tf = sum(len(st["fields"]) for st in canon["types"])
    body: dict[str, Any] = {
        "valid": bool(valid_obj), "valid_struct_count": len(canon["types"]), "total_fields": tf,
        "num_types": len(canon["types"]), "pointer_size": int(canon["pointer_size"]), "normalized_model_sha256": jsha(canon),
        "canonical_model_sha256": jsha(canon),
    }
    enc_len = len(json.dumps(canon, separators=(",", ":")))
    if enc_len <= 14000:
        body["model"] = canon
    else:
        body["model_inlined"] = False
    return body


def load_layout_model_argument(input_path: str | None, model_json_text: str | None) -> tuple[Any, Path | None]:
    if bool(input_path) == bool(model_json_text):
        raise ToolInputError("provide exactly one of --input or --model-json", "LAYOUT_MODEL_SOURCE_CONFLICT")
    if input_path:
        p = existing(input_path, "--input layout JSON")
        sz = p.stat().st_size
        if sz > MAX_JSON_BYTES or sz == 0:
            raise ToolInputError(f"model file size {sz} invalid for bounded read limit", "MODEL_FILE_TOO_LARGE")
        obj, errs = load_json(p, MAX_JSON_BYTES, "layout_model_json")
        if errs:
            raise ToolInputError("layout JSON file parse failed: " + "; ".join(errs), "INVALID_JSON")
        return obj, p
    return parse_inline_json(str(model_json_text), "--model-json"), None


def in_info_all_equal(in_info: list[dict[str, Any]]) -> bool:
    return all(bool(x.get("unchanged")) for x in in_info)


def _finish_local_evidence_receipt(command: str, run_dir: Path, out_msgs_argv: list[str], artifacts: list[tuple[Path, str]], pre_tracked: dict[str, tuple[Path, str]], extra: dict[str, Any], cov_obj: dict[str, str], reasons: list[str]) -> tuple[int, dict[str, Any]]:
    arg_list = [str(x) for x in out_msgs_argv] if out_msgs_argv else [command]
    info = {"argv": arg_list, "returncode": 0 if not reasons else 1, "timed_out": False, "duration_s": 0.0, "exe": command, "exe_sha256": None, "cwd": str(run_dir.resolve()), "run_dir": str(run_dir.resolve()), "pure_local_transform": True}
    in_info = check_inputs_unchanged(pre_tracked, reasons)
    ok = not reasons
    ok = not reasons
    status = "pass" if ok else "fail"
    rp = write_receipt(command, status, run_dir, info, artifacts, [], in_info, dict(extra, reasons=reasons), cov_obj)
    return (0 if ok else 1), {"status": status, "ok": ok, "receipt": str(rp), "returncode": (0 if ok else 1), "reasons": list(reasons), "input_unchanged": in_info_all_equal(in_info), "coverage": cov_obj}


def validate_layout_core(model: Any, out_root: str | None = None, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    canon = validate_layout_model(model)
    body = _layout_summary_dict(canon, True)
    body.update({"status": "pass", "ok": True, "coverage": cov("proven", "full arithmetic and identifier validation over every field span, offset, count, align and non-empty struct size")})
    if out_root is not None:
        out_res = ensure_safe_out_dir(out_root, base_dir)
        run_dir = new_run_dir(out_res, "validate_layout")
        mp_ = run_dir / "validated_model.json"
        atomic_json(mp_, canon)
        pre = track_inputs({"validated_json": mp_})
        rc, fin = _finish_local_evidence_receipt("validate-layout", run_dir, ["validate-layout", str(mp_)], [(mp_, "validated_normal_model")], pre, {"valid_struct_count": body["valid_struct_count"], "total_fields": body["total_fields"]}, body["coverage"], [])
        body["status"], body["ok"] = fin["status"], fin["ok"]
        body["receipt"] = fin["receipt"]
        body["validated_model_path"] = str(mp_)
    return 0, body


def export_cpp_core(model: Any, out_root: str, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    canon = validate_layout_model(model)
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = new_run_dir(out_res, "export_cpp")
    hpath = run_dir / "header.h"
    cpath = run_dir / "abi_check.cpp"
    tf = sum(len(st["fields"]) for st in canon["types"])
    header_text = render_cpp_header(canon)
    cpp_text = render_abi_check_cpp(len(canon["types"]), tf)
    atomic_bytes(hpath, header_text.encode("ascii"))
    atomic_bytes(cpath, cpp_text.encode("ascii"))
    run_id_info = {"argv": [TOOL_FILE, "export-cpp", str(hpath)], "returncode": 0, "timed_out": False, "duration_s": 0.0}
    cov_obj = cov("proven", "static generation of packed offset/size-asserted C++ header text from validated model (compiler execution verified separately by compile-cpp-verify)")
    rc, res = finish_run_common("export-cpp", run_dir, run_id_info, [], [(hpath, "header_h"), (cpath, "abi_check_cpp")], [], track_inputs({"header_evidence": hpath}), {"valid_struct_count": len(canon["types"]), "total_fields": tf}, cov_obj, [], run_id_info["argv"])
    res.update({
        "header_path": str(hpath), "header_h": str(hpath), "header_sha256": safe_hash(hpath)[0], "header_bytes": hpath.stat().st_size,
        "abi_check_cpp": str(cpath), "valid_struct_count": len(canon["types"]), "total_fields": tf,
        "header_sha256_on_export": safe_hash(hpath)[0], "header_text_inline": header_text if len(header_text) <= 14000 else header_text[:8000],
        "header_text_inlined": len(header_text) <= 14000,
    })
    return rc, res


def b3_xml(roundtrip_ok: bool) -> bool:
    return bool(roundtrip_ok)


def export_xml_core(model: Any, out_root: str, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    canon = validate_layout_model(model)
    xml_bytes = build_mred_layout_xml_bytes(canon)
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = new_run_dir(out_res, "export_xml")
    xp = run_dir / "mred_layout.xml"
    mp = run_dir / "normalized_model.json"
    atomic_bytes(xp, xml_bytes)
    atomic_json(mp, canon)
    reparsed = parse_mred_layout_xml_bytes(xp.read_bytes())
    canon_h_before, canon_h_after = jsha(canon), jsha(reparsed)
    same_ok = (canon_h_before == canon_h_after) and (build_mred_layout_xml_bytes(reparsed) == xml_bytes)
    reasons = [] if same_ok else ["mred_xml_roundtrip_canonical_mismatch"]
    run_x = {"argv": [TOOL_FILE, "export-xml", str(xp)], "returncode": 0 if same_ok else 1, "timed_out": False, "duration_s": 0.0}
    rc, res = finish_run_common("export-xml", run_dir, run_x, [], [(xp, "mred_layout_xml"), (mp, "canonical_model_json")], [], track_inputs({"xml_written": xp}), {"valid_struct_count": len(canon["types"]), "total_fields": sum(len(s["fields"]) for s in canon["types"])}, cov("proven" if same_ok else "model_failure", "lossless self-defined mred_layout XML roundtrip equality over canonical model sha256"), reasons, run_x["argv"])
    res.update({
        "xml_path": str(xp), "xml_sha256": safe_hash(xp)[0], "xml_bytes": len(xml_bytes),
        "canonical_sha256_original": canon_h_before, "canonical_sha256_readback": canon_h_after, "roundtrip_canonical_equal": bool(same_ok), "namespace_free_root": "mred_layout",
    })
    if len(json.dumps(canon, separators=(",", ":"))) <= 14000:
        res["model"] = canon
    return rc, res


def read_xml_core(xml_path: str, out_root: str | None = None, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    p = existing(xml_path, "--input mred XML")
    if p.stat().st_size > MAX_XML_BYTES:
        raise ToolInputError("XML input file exceeds 32 MiB maximum byte size", "XML_SIZE_LIMIT_EXCEEDED")
    with open(p, "rb") as fh:
        raw = fh.read(MAX_XML_BYTES + 1)
    canon = parse_mred_layout_xml_bytes(raw)
    res: dict[str, Any] = dict(_layout_summary_dict(canon, True), status="pass", ok=True, canonical_sha256=jsha(canon), xml_input_sha256=safe_hash(p)[0], xml_input_bytes=len(raw), coverage=cov("proven", "mred_layout custom XML parsed without DTD/entity declarations and validated into canonical layout model"))
    if out_root is not None:
        out_res = ensure_safe_out_dir(out_root, base_dir)
        run_dir = new_run_dir(out_res, "read_xml")
        mp = run_dir / "canonical_model.json"
        atomic_json(mp, canon)
        xr = {"argv": [TOOL_FILE, "read-xml", str(p)], "returncode": 0, "timed_out": False, "duration_s": 0.0}
        code, fin = finish_run_common("read-xml", run_dir, xr, [], [(mp, "normalized_model_json")], [], track_inputs({"xml_input": p}), {"canonical_model_sha256": jsha(canon)}, res["coverage"], [], xr["argv"])
        res.update({"status": fin["status"], "ok": fin["ok"], "receipt": fin["receipt"], "normalized_model_path": str(mp)})
        return code, res
    return 0, res


BAD_BAT_CHAR_SET = frozenset(("&", "|", "<", ">", "^", "%", '"', "'"))


def assert_safe_bat_path(p: str | os.PathLike[str]) -> str:
    s = str(p)
    if not s or any(ch in BAD_BAT_CHAR_SET for ch in s) or any(ch in s for ch in ("\x00", "\r", "\n")):
        raise ToolInputError(f"unsafe Windows batch path character (fail char in &|<>^%\"/NUL/CR/LF): {s[:160]!r}", "UNSAFE_BAT_PATH_REFUSED")
    return s


def build_compile_bat_bytes(vcvars_bat: str | Path, compiler_cl: str | Path, cpp_file: str | Path, obj_file: str | Path, exe_file: str | Path) -> bytes:
    v, c, cp, ob, ex = (assert_safe_bat_path(x) for x in (vcvars_bat, compiler_cl, cpp_file, obj_file, exe_file))
    lines = ["@echo off", f'call "{v}"', f'"{c}" /nologo /EHsc /std:c++17 "{cp}" /Fo:"{ob}" /Fe:"{ex}"']
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _version_tuple_str(ver_name: str) -> tuple[int, ...]:
    vals = []
    for piece in ver_name.split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        vals.append(int(digits or 0))
    return tuple(vals or [0])


def detect_msvc_paths(vcvars_bat: str | None = None, compiler_cl: str | None = None) -> tuple[Path, Path]:
    if vcvars_bat and compiler_cl:
        vc = Path(vcvars_bat).resolve()
        cl = Path(compiler_cl).resolve()
        if not vc.is_file() or not cl.is_file():
            raise ToolInputError(f"explicit MSVC vcvars/cl file missing: vcvars={vc.is_file()} cl={cl.is_file()}", "MSVC_FILES_NOT_FOUND")
        return vc, cl
    base_roots = [
        Path(r"C:\Program Files\Microsoft Visual Studio\2022"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022"),
    ]
    editions = ("Community", "Professional", "Enterprise", "BuildTools")
    vc_pick: Path | None = Path(vcvars_bat).resolve() if vcvars_bat else None
    cl_pick: Path | None = Path(compiler_cl).resolve() if compiler_cl else None
    best_rank = (0,)
    for rroot in base_roots:
        for ed in editions:
            install = rroot / ed
            if not install.is_dir():
                continue
            if vc_pick is None:
                cand_vc = install / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand_vc.is_file():
                    vc_pick = cand_vc.resolve()
            msvc_dir = install / "VC" / "Tools" / "MSVC"
            if cl_pick is None and msvc_dir.is_dir():
                vers = sorted([v for v in msvc_dir.iterdir() if v.is_dir()], key=lambda x: _version_tuple_str(x.name))
                for v in reversed(vers):
                    cand_cl = v / "bin" / "Hostx64" / "x64" / "cl.exe"
                    if cand_cl.is_file():
                        rank = _version_tuple_str(v.name)
                        if cl_pick is None or rank > best_rank:
                            cl_pick, best_rank = cand_cl.resolve(), rank
                        break
    if vc_pick is None or cl_pick is None or not vc_pick.is_file() or not cl_pick.is_file():
        raise ToolInputError("MSVC cl.exe or vcvars64.bat could not be located automatically; pass --vcvars-bat and --compiler-cl", "MSVC_NOT_FOUND")
    assert_safe_bat_path(vc_pick)
    assert_safe_bat_path(cl_pick)
    return vc_pick, cl_pick


def compile_cpp_verify_core(
    model: Any, out_root: str, vcvars_bat: str | None = None, compiler_cl: str | None = None,
    timeout_s: float = 180.0, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    canon = validate_layout_model(model)
    valid_struct_count = len(canon["types"])
    total_fields = sum(len(st["fields"]) for st in canon["types"])
    timeout_s = bfloat(timeout_s, 0.2, 600.0, "compile timeout_s")
    vc, cl = detect_msvc_paths(vcvars_bat, compiler_cl)
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = new_run_dir(out_res, "compile_verify")
    hpath = run_dir / "header.h"
    cpp_path = run_dir / "abi_check.cpp"
    obj_path = run_dir / "abi_check.obj"
    exe_path = run_dir / "abi_check.exe"
    bat_path_bytes = build_compile_bat_bytes(vc, cl, cpp_path.resolve(), obj_path.resolve(), exe_path.resolve())
    bat_file = run_dir / "compile_check.bat"
    atomic_bytes(hpath, render_cpp_header(canon).encode("ascii"))
    atomic_bytes(cpp_path, render_abi_check_cpp(valid_struct_count, total_fields).encode("ascii"))
    atomic_bytes(bat_file, bat_path_bytes)
    model_file = run_dir / "validated_input_model.json"
    atomic_json(model_file, canon)
    pre_track = track_inputs({"model_snapshot": model_file})
    cmd_argv = ["cmd.exe", "/d", "/c", str(bat_file.resolve())]
    build_run = run_bounded(cmd_argv, run_dir, run_dir / "compile_batch_stdout.log", run_dir / "compile_batch_stderr.log", timeout_s)
    reasons = child_error_reasons(build_run, "cl_batch_compile")
    if build_run.get("timed_out") or build_run.get("deferred_reason"):
        return _compile_verify_finish(run_dir, valid_struct_count, total_fields, vc, cl, hpath, cpp_path, bat_file, exe_path, None, build_run, [build_run], pre_track, reasons, setter=False)
    exe_exists = exe_path.is_file()
    if not exe_exists:
        reasons.append("abi_check_exe_missing_after_compiler_rc0")
    run_exe_result: dict[str, Any] = None if not exe_exists else run_bounded([str(exe_path)], run_dir, run_dir / "abi_check_run_stdout.log", run_dir / "abi_check_run_stderr.log", 15.0, skip_heavy_lock=True)
    runs = [build_run] if run_exe_result is None else [build_run, run_exe_result]
    if run_exe_result is not None:
        reasons.extend(child_error_reasons(run_exe_result, "abi_check_exe"))
        run_out_text = log_text(Path(run_exe_result["stdout_path"])) if run_exe_result.get("stdout_path") else ""
        m = re.search(r"LAYOUT_ABI_VERIFIED\s+(\d+)\s+(\d+)", run_out_text)
        parsed_pair = (int(m.group(1)), int(m.group(2))) if m else None
        if parsed_pair != (valid_struct_count, total_fields):
            reasons.append(f"abi_check_stdout_expected_numbers_mismatch_{parsed_pair}")
    else:
        parsed_pair = None
        run_out_text = ""
    return _compile_verify_finish(run_dir, valid_struct_count, total_fields, vc, cl, hpath, cpp_path, bat_file, exe_path, run_exe_result, build_run, runs, pre_track, reasons, setter=False, abi_out_text=run_out_text, abi_tuple=parsed_pair)


def _compile_verify_finish(
    run_dir: Path, valid_struct_count: int, total_fields: int, vc: Path, cl: Path, hpath: Path, cpp_path: Path, bat_file: Path,
    exe_path: Path, run_exe_result: dict[str, Any] | None, build_run: dict[str, Any], runs: list[dict[str, Any]],
    pre_track: dict[str, tuple[Path, str]], reasons: list[str], setter: bool, abi_out_text: str = "", abi_tuple: tuple[int, int] | None = None,
) -> tuple[int, dict[str, Any]]:
    _ = setter, run_exe_result
    b_out_s = log_text(Path(build_run["stdout_path"])) if build_run.get("stdout_path") else ""
    b_err_s = log_text(Path(build_run["stderr_path"])) if build_run.get("stderr_path") else ""
    report = {
        "valid_struct_count": valid_struct_count, "total_fields": total_fields, "expected_pair": [valid_struct_count, total_fields],
        "observed_pair": list(abi_tuple) if abi_tuple is not None else None, "abi_check_raw_stdout": abi_out_text[:600],
        "bat_uses_crlf_only": _bat_has_only_crlf(bat_file),
        "header_sha256": safe_hash(hpath)[0], "cpp_sha256": safe_hash(cpp_path)[0], "bat_sha256": safe_hash(bat_file)[0],
        "compiled_exe_sha256": safe_hash(exe_path)[0] if exe_path.is_file() else None,
        "compiler_returncode": build_run.get("returncode"), "abi_returncode": run_exe_result.get("returncode") if run_exe_result else None,
        "cl_path": str(cl), "vcvars_path": str(vc), "abi_run_timed_out": bool(run_exe_result and run_exe_result.get("timed_out")),
    }
    rep_path = run_dir / "compile_verify_report.json"
    atomic_json(rep_path, dict(report, reasons=reasons))
    cov_obj = cov("proven" if not reasons else "unproven_partial", "MSVC cl compile+link via WC-safe CRLF .bat and execution of static_assert-embedded abi_check verifying exact struct/member offsets, sizeof and emitted type/field totals")
    arts = [
        (hpath, "header_h"), (cpp_path, "abi_check_cpp"), (bat_file, "compile_check_bat_crlf"), (rep_path, "compile_verify_report_json"), (Path(pre_track["model_snapshot"][0]), "validated_model_json"),
    ]
    if exe_path.is_file():
        arts.append((exe_path, "compiled_abi_check_exe"))
    mrun = dict(build_run)
    rc, res = finish_run_common("compile-cpp-verify", run_dir, mrun, runs, arts, [], pre_track, dict(report, bat_uses_crlf_only=_bat_has_only_crlf(bat_file)), cov_obj, reasons, mrun["argv"])
    res.update(report)
    res.update({
        "header_path": str(hpath), "abi_check_cpp_path": str(cpp_path), "bat_path": str(bat_file),
        "exe_path": str(exe_path) if exe_path.is_file() else None, "valid_struct_count": valid_struct_count, "total_fields": total_fields,
        "header_sha256": report["header_sha256"], "cpp_sha256": report["cpp_sha256"],
        "compiler_stdout_excerpt": b_out_s[-1400:], "compiler_stderr_excerpt": b_err_s[-1400:],
    })
    return rc, res


def _bat_has_only_crlf(bp: Path) -> bool:
    raw = bp.read_bytes()
    if b"\n" not in raw:
        return True
    return raw.count(b"\n") == raw.count(b"\r\n")


RECLASS_FIELD_TAGS = {
    "Hex8", "Hex16", "Hex32", "Hex64", "Byte", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64",
    "Float", "Double", "Bool", "Boolean", "Pointer", "Ptr", "FunctionPtr", "Function", "Vector2", "Vector3", "Vector4",
    "Matrix", "UTF8Text", "UTF16Text", "Char", "WChar", "Bytes", "ByteArray", "ByteBuffer", "Field", "Member",
}
RECLASS_CLASS_TAGS = {"Class", "Struct", "ReClassClass", "LayoutClass"}


def _small_attr_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(str(raw).strip(), 0)
    except (ValueError, TypeError):
        return None


def _heuristic_field_record(el: ET.Element) -> dict[str, Any]:
    tag = el.tag.rsplit("}", 1)[-1]
    attrs = {str(k).rsplit("}", 1)[-1]: str(v)[:120] for k, v in el.attrib.items()}
    off_raw = attrs.get("Offset") if "Offset" in attrs else attrs.get("offset")
    sz_raw = attrs.get("Size") if "Size" in attrs else attrs.get("size")
    off_int = _small_attr_int(off_raw)
    nib_upper = tag.upper()
    hex_map = {"HEX8": 1, "HEX16": 2, "HEX32": 4, "HEX64": 8, "INT8": 1, "UINT8": 1, "INT16": 2, "UINT16": 2, "INT32": 4, "UINT32": 4, "INT64": 8, "UINT64": 8, "FLOAT": 4, "DOUBLE": 8, "BOOL": 1, "BOOLEAN": 1, "POINTER": None}
    hint_size = _small_attr_int(sz_raw)
    if hint_size is None:
        if nib_upper in ("POINTER", "PTR", "FUNCTION", "FUNCTIONPTR"):
            hint_size = None  # pointer target width not guessed in platform-agnostic XML heuristic
        else:
            hint_size = hex_map.get(nib_upper)
    nm = attrs.get("Name") if "Name" in attrs else attrs.get("name")
    return {"xml_tag": tag, "name": nm[:120] if isinstance(nm, str) else None, "offset_raw": off_raw, "offset_int_best_effort": off_int, "size_hint_bytes": hint_size}


def parse_reclass_xml_heuristic_tree(root: ET.Element, max_nodes: int = 50000) -> dict[str, Any]:
    visited = 0
    classes_out: list[dict[str, Any]] = []
    loose_fields: list[dict[str, Any]] = []
    class_elements = {id(el): el for el in root.iter() if (isinstance(el.tag, str) and el.tag.rsplit("}", 1)[-1] in RECLASS_CLASS_TAGS)}
    for idx, el in enumerate(root.iter()):
        if idx >= max_nodes:
            break
        visited += 1
        tag = el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else "nonstring"
        fields_here: list[dict[str, Any]] = []
        if id(el) in class_elements:
            for sub_idx, sub in enumerate(el.iter()):
                if sub_idx > 50000:
                    break
                stag = sub.tag.rsplit("}", 1)[-1] if isinstance(sub.tag, str) else ""
                if sub is not el and (stag in RECLASS_FIELD_TAGS or "Offset" in sub.attrib or "offset" in sub.attrib):
                    fields_here.append(_heuristic_field_record(sub))
                    if len(fields_here) >= 500:
                        break
            cname = el.attrib.get("Name") or el.attrib.get("name") or f"class_at_traversal_index_{len(classes_out)}"
            classes_out.append({"name": str(cname)[:120], "raw_xml_tag": tag, "field_count_found": len(fields_here), "fields": fields_here[:300]})
        elif not class_elements and (tag in RECLASS_FIELD_TAGS or "Offset" in el.attrib or "offset" in el.attrib) and len(loose_fields) < 500:
            loose_fields.append(_heuristic_field_record(el))
    _ = visited
    return {"classes_found": len(classes_out), "loose_fields_found": len(loose_fields), "classes": classes_out[:120], "loose_fields": loose_fields[:300]}


def read_reclass_heuristic_core(xml_path: str, out_root: str | None = None, base_dir: str | None = None) -> tuple[int, dict[str, Any]]:
    p = existing(xml_path, "--input native .reclass XML")
    if p.stat().st_size > MAX_XML_BYTES:
        raise ToolInputError("native ReClass XML exceeds 32 MiB bounded read limit", "XML_SIZE_LIMIT_EXCEEDED")
    raw = p.read_bytes()
    guard_xml_bytes_no_dtd(raw)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ToolInputError(f"native XML parse error: {exc}", "XML_SYNTAX_INVALID") from exc
    parsed = parse_reclass_xml_heuristic_tree(root)
    cov_obj = cov("unproven_partial", "best-effort tag and attribute traversal labeled heuristic_derived_not_rtl_verified; no native ReClass RTL layout semantics or pointer sizes verified")
    body = {"label": "heuristic_derived_not_rtl_verified", "label_status": "heuristic_derived_not_rtl_verified", "input_sha256_before": safe_hash(p)[0], **parsed}
    if out_root is None:
        body.update({"status": "pass", "ok": True, "coverage": cov_obj, "coverage_label_confidence": "unproven_partial"})
        body["input_sha256_after"] = safe_hash(p)[0]
        return 0, body
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = new_run_dir(out_res, "reclass_heuristic")
    jp = run_dir / "reclass_heuristic_output.json"
    atomic_json(jp, dict(body, coverage=cov_obj))
    xr = {"argv": ["read-reclass-xml", str(p)], "returncode": 0, "timed_out": False, "duration_s": 0.0}
    rc, fin = finish_run_common("read-reclass-xml", run_dir, xr, [], [(jp, "heuristic_reclass_json")], [], track_inputs({"reclass_xml": p}), {"label": "heuristic_derived_not_rtl_verified", "classes_found": parsed["classes_found"]}, cov_obj, [], xr["argv"])
    outp = dict(fin)
    outp.update({"label": "heuristic_derived_not_rtl_verified", "label_status": "heuristic_derived_not_rtl_verified", "classes_found": parsed["classes_found"], "loose_fields_found": parsed["loose_fields_found"], "heuristic_json_path": str(jp), "coverage": cov_obj, "coverage_label_confidence": "unproven_partial"})
    return rc, outp


def _token_in_help(help_text: str, flag: str) -> bool:
    pat = re.compile(r"(?<!\S)" + re.escape(flag) + r"(?![A-Za-z0-9_-])")
    return any(pat.search(line) is not None for line in (help_text or "").splitlines())


def build_invoke_re_mcp_argv(
    bridge_script: str | Path, tool_name: str, tool_args_dict: dict[str, Any],
    server_command_argv: list[str], timeout_s: float, bridge_python_exe: str | None = None,
) -> list[str]:
    """Exact verified CLI flag mapping for Invoke-ReMcp.py: --tool --arguments --timeout -- <command...>."""
    ts = float(timeout_s)
    ts_text = str(int(ts)) if ts.is_integer() else str(ts)
    compact = json.dumps(tool_args_dict, separators=(",", ":"), ensure_ascii=True, sort_keys=True)
    py = bridge_python_exe or sys.executable
    return [str(py), "-B", str(bridge_script), "--tool", str(tool_name), "--arguments", compact, "--timeout", ts_text, "--"] + [str(s) for s in server_command_argv]


def verify_bridge_help_flags(help_text: str) -> None:
    required_flags = ("--tool", "--arguments", "--timeout")
    missing = [f for f in required_flags if not _token_in_help(help_text, f)]
    if missing:
        raise ToolInputError(f"Invoke-ReMcp.py --help lacks required flags: {missing} (never invent MCP bridge flags)", "MCP_BRIDGE_CLI_FLAGS_MISMATCH")


def _validate_mcp_args_json_value_budget(obj: Any, max_items: int = 200000, max_depth: int = 40) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    seen = 0
    while stack:
        item, depth = stack.pop()
        seen += 1
        if seen > max_items or depth > max_depth:
            raise ToolInputError("args-json structure exceeds depth/item budget", "MCP_ARGS_JSON_TOO_COMPLEX")
        if isinstance(item, float) and not math.isfinite(item):
            raise ToolInputError("args-json contains non-finite NaN/Infinity numbers", "MCP_ARGS_JSON_NOT_FINITE")
        if isinstance(item, dict):
            for k, v in item.items():
                if not isinstance(k, str):
                    raise ToolInputError("args-json object keys must be strings", "MCP_ARGS_KEYS_NOT_STR")
                stack.append((v, depth + 1))
        elif isinstance(item, list):
            for v in item:
                stack.append((v, depth + 1))
        elif not isinstance(item, (str, int, float, bool, type(None))):
            raise ToolInputError(f"unsupported args-json value type {type(item).__name__}", "MCP_ARGS_INVALID_VALUE_TYPE")


def parse_mcp_args_json_object(raw: str) -> dict[str, Any]:
    s = need(raw, "--args-json")
    raw_bytes = s.encode("utf-8")
    if len(raw_bytes) > 256 * 1024:
        raise ToolInputError(f"--args-json exceeds 256 KiB limit ({len(raw_bytes)} bytes)", "MCP_ARGS_JSON_TOO_LARGE")
    obj = parse_inline_json(s, "--args-json")
    if not isinstance(obj, dict):
        raise ToolInputError(f"--args-json must decode to a JSON object dict (got {type(obj).__name__})", "MCP_ARGS_JSON_NOT_OBJECT")
    _validate_mcp_args_json_value_budget(obj)
    return obj


def _clean_env_name_mcp(env_obj: Any) -> dict[str, str]:
    if env_obj is None:
        return {}
    if not isinstance(env_obj, dict):
        raise ToolInputError("MCP config server env must be a JSON object of string key/values", "INVALID_MCP_ENV")
    out: dict[str, str] = {}
    for k, v in env_obj.items():
        if not isinstance(k, str) or not k or "=" in k and "\x00" in k:
            raise ToolInputError("MCP server env keys must be non-empty strings", "INVALID_MCP_ENV")
        if not isinstance(v, str) or "\x00" in v:
            raise ToolInputError("MCP server env values must be strings without NUL", "INVALID_MCP_ENV")
        out[k] = v
    return out


def load_mcp_server_entry(mcp_config_file: Path, server_name: str) -> tuple[list[str], dict[str, str], dict[str, Any]]:
    sz = mcp_config_file.stat().st_size
    if sz > 2 * 1024 * 1024:
        raise ToolInputError("MCP config file exceeds 2 MiB size limit", "MCP_CONFIG_TOO_LARGE")
    data, errs = load_json(mcp_config_file, int(2 * 1024 * 1024), "mcp_config_json")
    if errs or not isinstance(data, dict):
        raise ToolInputError(f"mcp-config unreadable or not object: {errs[:2]}", "INVALID_MCP_CONFIG_JSON")
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        raise ToolInputError("mcp-config must contain top-level 'mcpServers' dictionary mapping command/args", "MCP_SERVERS_DICT_REQUIRED")
    entry = servers.get(server_name)
    if not isinstance(entry, dict):
        raise ToolInputError(f"server-name {server_name!r} not found inside mcpServers dictionary", "MCP_SERVER_NAME_NOT_IN_CONFIG")
    transport = entry.get("type", entry.get("transport", "stdio"))
    if transport is not None and str(transport).lower() not in ("stdio", "local"):
        raise ToolInputError(f"unsupported mcp server transport {transport!r} (only stdio supported)", "MCP_TRANSPORT_NOT_STDIO")
    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or any(ch in cmd for ch in ("\x00", "\r", "\n")):
        raise ToolInputError("MCP server command must be a non-empty executable/script string", "MCP_SERVER_COMMAND_INVALID")
    args_list = entry.get("args") or []
    if not isinstance(args_list, list) or not all(isinstance(a, str) and not any(c in a for c in ("\x00", "\r", "\n")) for a in args_list):
        raise ToolInputError("MCP server args must be an array of strings without NUL/CR/LF", "MCP_SERVER_ARGS_INVALID")
    cfg_dir = mcp_config_file.resolve().parent
    norm_args: list[str] = []
    for a in args_list:
        if a.endswith(".py") and not os.path.isabs(a) and (cfg_dir / a).is_file():
            norm_args.append(str((cfg_dir / a).resolve()))
        else:
            norm_args.append(a)
    env_map = _clean_env_name_mcp(entry.get("env"))
    meta = {"server_name": server_name, "command_basename": Path(cmd).name, "args_count": len(norm_args), "config_dir": str(cfg_dir), "config_format": "mcpServers[name].{command,args,env}"}
    return [cmd] + norm_args, env_map, meta


def run_mcp_call_core(
    mcp_config_path: str, server_name: str, tool: str, args_json_text: str,
    allow_tools: list[str] | None = None, out_root: str | None = None,
    bridge_script_override: str | None = None, timeout_s: float = 30.0, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Allowlist gate runs FIRST so forbidden calls never start bridge or MCP server child."""
    t_name = tool if isinstance(tool, str) else str(tool)
    allowed_list = [str(x) for x in (allow_tools or [])]
    if t_name not in allowed_list:
        raise ToolInputError(f"MCP tool {t_name!r} is not in explicit repeat --allow-tool list {allowed_list}", "MCP_TOOL_NOT_ALLOWLISTED")
    argument_obj = parse_mcp_args_json_object(args_json_text)
    timeout_s = bfloat(timeout_s, 1.0, 300.0, "mcp tool timeout_s (1..300 bounds)")
    cfg_path = existing(need(mcp_config_path, "--mcp-config"), "--mcp-config")
    server_cmd, server_env, server_meta = load_mcp_server_entry(cfg_path, need(server_name, "--server-name"))
    out_res = ensure_safe_out_dir(need(out_root, "--out"), base_dir)
    bridge = Path(bridge_script_override).resolve() if bridge_script_override else (TOOLS_DIR / "Invoke-ReMcp.py").resolve()
    if not bridge.is_file():
        raise ToolInputError(f"sibling mcp bridge script missing (expected {bridge} or explicit --invoke-re-mcp); refusal before bridge run", "MCP_BRIDGE_NOT_FOUND")
    run_dir = new_run_dir(out_res, "mcp_call")
    pre_track = track_inputs({"mcp_config": cfg_path})  # Recorded BEFORE bridge/server execution.
    hcwd = run_dir / "bridge_help_cwd"
    hcwd.mkdir(parents=True, exist_ok=True)
    hr = run_bounded([sys.executable, "-B", str(bridge), "--help"], hcwd, run_dir / "bridge_help_stdout.log", run_dir / "bridge_help_stderr.log", 15.0, skip_heavy_lock=True)
    if hr.get("timed_out") or hr.get("returncode") != 0:
        return _mcp_call_finish(run_dir, cfg_path, pre_track, bridge, None, [], argument_obj, t_name, server_meta, server_cmd, timeout_s, [hr], ["mcp_bridge_help_probe_timed_out_or_nonzero"])
    htext = log_text(Path(hr["stdout_path"]))
    verify_bridge_help_flags(htext)
    work_cwd = run_dir / "bridge_work_cwd"
    work_cwd.mkdir(parents=True, exist_ok=True)
    bargv = build_invoke_re_mcp_argv(bridge, t_name, argument_obj, server_cmd, timeout_s, sys.executable)
    outer_timeout = min(360.0, max(5.0, timeout_s + 15.0))
    brun = run_bounded(bargv, work_cwd, run_dir / "bridge_call_stdout.log", run_dir / "bridge_call_stderr.log", outer_timeout, env_extra=server_env)
    reasons = child_error_reasons(brun, "mcp_bridge")
    parsed_resp: Any = None
    raw_bytes = b""
    text_out = ""
    if brun.get("stdout_path"):
        with open(brun["stdout_path"], "rb") as fh:
            raw_bytes = fh.read(16 * 1024 * 1024)
    if not (brun.get("timed_out") or brun.get("deferred_reason")):
        text_out = decode_bytes(raw_bytes)
        try:
            parsed_resp = json.loads(text_out)
        except ValueError:
            reasons.append("invoke_re_mcp_stdout_not_valid_json_response")
        if isinstance(parsed_resp, dict) and parsed_resp.get("isError") is True:
            reasons.append("mcp_tool_returned_isError_true")
    return _mcp_call_finish(run_dir, cfg_path, pre_track, bridge, brun, (hr,), argument_obj, t_name, server_meta, server_cmd, timeout_s, [hr, brun], reasons, parsed_resp, text_out, raw_bytes)


def mcp_response_text(result_obj: Any) -> str:
    if not isinstance(result_obj, dict):
        return ""
    content = result_obj.get("content")
    if not isinstance(content, list):
        return ""
    parts = [str(item.get("text", "")) for item in content if isinstance(item, dict) and item.get("type") == "text"]
    return "\n".join(parts)


def _mcp_call_finish(
    run_dir: Path, cfg_path: Path, pre_track: dict[str, tuple[Path, str]], bridge: Path, brun: dict[str, Any] | None, extra_runs: tuple[Any, ...] | list[Any],
    argument_obj: dict[str, Any], tool_name: str, server_meta: dict[str, Any], server_cmd: list[str], timeout_s: float,
    all_runs: list[dict[str, Any]], reasons: list[str], parsed_resp: Any = None, text_out: str = "", raw_stdout_bytes: bytes = b"",
) -> tuple[int, dict[str, Any]]:
    _ = brun, extra_runs, cfg_path
    rtext = mcp_response_text(parsed_resp)
    summary_doc = {
        "tool": tool_name, "server_name_meta": server_meta, "args_object": argument_obj, "response_text": rtext,
        "raw_bridge_parsed_json": parsed_resp, "bridge_stdout_decoded": (decode_bytes(raw_stdout_bytes)[:800] if parsed_resp is None else text_out[:400]),
    }
    resp_file = run_dir / "mcp_call_response.json"
    atomic_json(resp_file, summary_doc)
    payload_sha, payload_bytes = safe_hash(resp_file)
    rt_sha = hashlib.sha256(rtext.encode("utf-8")).hexdigest()
    extra = dict(server_meta, response_file_sha256=payload_sha, response_text_utf8_sha256=rt_sha, raw_bridge_stdout_sha256=hashlib.sha256(raw_stdout_bytes).hexdigest(), payload_bytes_on_disk=payload_bytes)
    cov_obj = cov("proven" if not reasons else "unproven_partial", "verified Invoke-ReMcp.py stdio client performed allowlisted JSON-RPC tools/call; payload sha256 and response text saved on disk (tool domain side-effects only scoped to response)")
    main_for_receipt = brun or (all_runs[-1] if all_runs else None)
    fallback_args = all_runs[0]["argv"] if brun is None and all_runs else ["mcp-call", tool_name]
    rc, res = finish_run_common("mcp-call", run_dir, main_for_receipt, all_runs, [(resp_file, "mcp_response_summary_payload")], [], pre_track, extra, cov_obj, reasons, fallback_args)
    out_t = rtext if len(rtext.encode("utf-8")) <= 12000 else rtext[:11000]
    res.update({
        "tool": tool_name, "server_name": server_meta["server_name"], "response_text": out_t,
        "response_text_bytes_total": len(rtext.encode("utf-8")), "response_text_truncated": len(rtext.encode("utf-8")) > 12000,
        "response_text_sha256_full": rt_sha, "payload_sha256": payload_sha, "payload_sha256_file_path": str(resp_file),
        "mcp_response_json_path": str(resp_file), "bridge_path": str(bridge), "server_command_prefix": server_cmd[:2],
    })
    return rc, res


def run_engine_status_core(args: Any) -> tuple[int, dict[str, Any]]:
    bridge_env = os.environ.get("MRED_INVOKE_RE_MCP")
    bridge = Path(bridge_env).resolve() if bridge_env and Path(bridge_env).is_file() else (TOOLS_DIR / "Invoke-ReMcp.py").resolve()
    msvc_info: dict[str, Any]
    try:
        vc, cl = detect_msvc_paths(getattr(args, "vcvars_bat", None), getattr(args, "compiler_cl", None))
        msvc_info = {"available": True, "vcvars_bat": str(vc), "cl_exe": str(cl), "cl_sha256": safe_hash(cl)[0]}
    except ToolInputError as exc:
        msvc_info = {"available": False, "reason": exc.code}
    ret = {
        "status": "pass", "ok": True,
        "tools_dir": str(TOOLS_DIR), "mcp_bridge_sibling_file": str(bridge), "mcp_bridge_present": bridge.is_file(),
        "mcp_bridge_sha256": safe_hash(bridge)[0] if bridge.is_file() else None, "msvc": msvc_info,
        "coverage": cov("proven", "non-executing path and SHA256 status lookup (absent optional tools reported, never causing status failure)"),
    }
    return 0, ret


def sample_selftest_layout_model() -> dict[str, Any]:
    return {
        "schema": "mred-struct-layout/1", "pointer_size": 8,
        "types": [
            {"name": "MredNode", "size": 16, "align": 8, "fields": [{"name": "tag", "offset": 0, "kind": "u32"}, {"name": "next", "offset": 8, "kind": "ptr"}]},
        ],
    }


def _selftest_args_list_refused() -> bool:
    try:
        parse_mcp_args_json_object("[1,2,3]")
    except ToolInputError:
        return True
    return False


def run_self_test_pure() -> list[str]:
    """Pure in-memory logic assertions: zero file writes, zero child processes, no network or stdin."""
    m = sample_selftest_layout_model()
    hex_m = json.loads(json.dumps(m).replace('"pointer_size": 8', '"pointer_size": "0x8"'))
    assert canonical_model_sha256(m) == canonical_model_sha256(hex_m)
    hv = render_cpp_header(m)
    assert "#pragma pack(push, 1)" in hv and "#pragma pack(pop)" in hv and "offsetof(MredNode, tag) == 0" in hv and "sizeof(MredNode) == 16" in hv
    xml_b = build_mred_layout_xml_bytes(m)
    assert canonical_model_sha256(parse_mred_layout_xml_bytes(xml_b)) == canonical_model_sha256(m)
    xxe_was_blocked = False
    try:
        guard_xml_bytes_no_dtd(b"<!DOCTYPE a [<!ENTITY x SYSTEM 'x'>]><mred_layout/>")
    except ToolInputError as exc:
        xxe_was_blocked = (exc.code == "XML_DTD_ENTITY_REFUSED")
    assert xxe_was_blocked
    amper_was_blocked = False
    try:
        assert_safe_bat_path("C:/bad&folder/file.hpp")
    except ToolInputError as exc:
        amper_was_blocked = (exc.code == "UNSAFE_BAT_PATH_REFUSED")
    assert amper_was_blocked
    bat_w = build_compile_bat_bytes("C:/VS App/dir/vcvars64.bat", "C:/MSVC/cl.exe", "C:/out dir/a.cpp", "C:/out/a.obj", "C:/out/a.exe")
    assert bat_w.count(b"\n") == bat_w.count(b"\r\n") and b'call "C:/VS App/dir/vcvars64.bat"' in bat_w
    s1, e1 = analyze_script_json({"ScriptMethod": [], "ScriptString": [], "ScriptMetadata": []})
    assert s1["script_json_valid_structure"] and s1["script_records_total"] == 0 and not e1
    s2, e2 = analyze_script_json([{"Address": 4096}])
    assert s2["schema_kind"] == "list_records" and s2["script_records_total"] == 1 and not e2
    htext = "  --tool TOOL\n  --arguments JSON\n  --timeout SECONDS\n"
    verify_bridge_help_flags(htext)
    vb = build_invoke_re_mcp_argv("bridge.py", "compute_echo", {"n": 5}, ["python.exe", "srv.py"], 30.0, "py.exe")
    sep_i = vb.index("--")
    assert vb[:3] == ["py.exe", "-B", "bridge.py"] and vb[sep_i + 1:] == ["python.exe", "srv.py"] and json.loads(vb[vb.index("--arguments") + 1]) == {"n": 5}
    assert not is_heavy_real_binary(["python.exe", "-B", "fake_cli.py"]) and is_heavy_real_binary("cl.exe")
    em = merge_env({"PYTHONDONTWRITEBYTECODE": "0", "SystemRoot": "C:/Windows"}, {"pythondontwritebytecode": "1"})
    assert sum(1 for k in em if k.upper() == "PYTHONDONTWRITEBYTECODE") == 1 and em["PYTHONDONTWRITEBYTECODE"] == "1"
    assert _selftest_args_list_refused() and analyze_metadata_header_pairs(b"\x00" * 4096)["header_pairs_count"] == 31
    return [
        "layout_hex_decimal_canonical_equal", "cpp_header_pack_and_asserts", "xml_lossy_free_roundtrip_memory",
        "dtd_entity_xxe_guard_pre_parser", "bat_path_ampersand_refused", "bat_file_bytes_crlf_only",
        "script_json_empty_arrays_valid","script_json_list_records_valid", "mcp_bridge_verified_flags_and_separator",
        "heavy_predicate_for_real_vs_fakes", "env_casefold_merge_no_duplicate_keys", "mcp_args_object_type_refused",
        "metadata_header_pairs_bounded_31", "selftest_memory_only_completed",
    ]


def build_cli_parser() -> StrictArgumentParser:
    p = StrictArgumentParser(prog=TOOL_FILE, description=__doc__)
    sub = p.add_subparsers(dest="command", required=True, parser_class=StrictArgumentParser)
    st = sub.add_parser("status", help="report sibling MCP bridge and MSVC compiler availability cleanly without failure")
    st.add_argument("--vcvars-bat")
    st.add_argument("--compiler-cl")
    ii = sub.add_parser("inspect-il2cpp-inputs", help="pure ELF/PE/Mach-O and bounded 256B IL2CPP metadata magic/version/header plausibility probe")
    ii.add_argument("--binary")
    ii.add_argument("--metadata")
    ii.add_argument("--out")
    ii.add_argument("--work-dir")
    ii.add_argument("--base-dir")
    ai = sub.add_parser("analyze-il2cpp", help="execute external IL2CppDumper adapter in fresh bounded run directory")
    ai.add_argument("--binary")
    ai.add_argument("--metadata")
    ai.add_argument("--out")
    ai.add_argument("--work-dir")
    ai.add_argument("--base-dir")
    ai.add_argument("--dumper-exe")
    ai.add_argument("--dumper-command-prefix-json")
    ai.add_argument("--dotnet-exe", default="dotnet")
    ai.add_argument("--timeout-s", type=float, default=120.0)
    ai.add_argument("--require-dummy-dll", dest="require_dll_present", action="store_true")
    ai.add_argument("--copy-native-runtime", dest="copy_native_runtime", action="store_true", default=None)
    ai.add_argument("--no-copy-native-runtime", dest="copy_native_runtime", action="store_false")
    sub_cmds_mode = ["validate-layout", "export-cpp", "export-xml", "compile-cpp-verify"]
    for cn in sub_cmds_mode:
        sp = sub.add_parser(cn, help=f"{cn} on mred-struct-layout/1 JSON model")
        sp.add_argument("--input")
        sp.add_argument("--model-json")
        sp.add_argument("--out")
        sp.add_argument("--work-dir")
        sp.add_argument("--base-dir")
        if cn == "compile-cpp-verify":
            sp.add_argument("--vcvars-bat")
            sp.add_argument("--compiler-cl")
            sp.add_argument("--timeout-s", type=float, default=180.0)
    rx = sub.add_parser("read-xml", help="parse lossless <mred_layout> XML and validate into canonical layout model")
    rx.add_argument("--input")
    rx.add_argument("--out")
    rx.add_argument("--work-dir")
    rx.add_argument("--base-dir")
    rr = sub.add_parser("read-reclass-xml", help="best-effort native .reclass tag traversal explicitly labeled heuristic_derived_not_rtl_verified")
    rr.add_argument("--input")
    rr.add_argument("--out")
    rr.add_argument("--work-dir")
    rr.add_argument("--base-dir")
    mc = sub.add_parser("mcp-call", help="allowlisted MCP bridge tool call via verified Invoke-ReMcp.py (exact --allow-tool required)")
    mc.add_argument("--mcp-config")
    mc.add_argument("--server-name")
    mc.add_argument("--tool")
    mc.add_argument("--args-json")
    mc.add_argument("--allow-tool", action="append", default=None, help="repeatable exact allowlisted tool name (mandatory exact match)")
    mc.add_argument("--out")
    mc.add_argument("--work-dir")
    mc.add_argument("--base-dir")
    mc.add_argument("--invoke-re-mcp")
    mc.add_argument("--timeout-s", type=float, default=30.0)
    ver = sub.add_parser("verify", help="recompute receipt and artifact sha256/size on disk")
    ver.add_argument("--receipt")
    return p


def _err_body_out(exc: BaseException, err_code: str) -> dict[str, Any]:
    msg = (str(exc) or type(exc).__name__).replace("\x00", "")[:1000]
    return {"status": "error", "ok": False, "error_code": err_code, "message": msg, "error_type": type(exc).__name__}


def _model_from_args(ns: Any) -> Any:
    obj, _src = load_layout_model_argument(ns.input, ns.model_json)
    return obj


def dispatch(ns: Any) -> tuple[int, dict[str, Any]]:
    cmd = ns.command
    out_opt = getattr(ns, "out", None) or getattr(ns, "work_dir", None)
    bdir = getattr(ns, "base_dir", None)
    if cmd == "status":
        return run_engine_status_core(ns)
    if cmd == "inspect-il2cpp-inputs":
        return inspect_il2cpp_inputs_core(need(ns.binary, "--binary"), need(ns.metadata, "--metadata"), out_opt, bdir)
    if cmd == "analyze-il2cpp":
        return analyze_il2cpp_core(
            need(ns.binary, "--binary"), need(ns.metadata, "--metadata"), need(out_opt, "--out or --work-dir"),
            ns.dumper_exe, ns.dumper_command_prefix_json, ns.dotnet_exe or "dotnet", ns.timeout_s,
            bool(ns.require_dll_present), ns.copy_native_runtime, bdir,
        )
    if cmd == "validate-layout":
        return validate_layout_core(_model_from_args(ns), out_opt, bdir)
    if cmd == "export-cpp":
        return export_cpp_core(_model_from_args(ns), need(out_opt, "--out or --work-dir"), bdir)
    if cmd == "export-xml":
        return export_xml_core(_model_from_args(ns), need(out_opt, "--out or --work-dir"), bdir)
    if cmd == "read-xml":
        return read_xml_core(need(ns.input, "--input"), out_opt, bdir)
    if cmd == "compile-cpp-verify":
        return compile_cpp_verify_core(
            _model_from_args(ns), need(out_opt, "--out or --work-dir"), getattr(ns, "vcvars_bat", None),
            getattr(ns, "compiler_cl", None), float(getattr(ns, "timeout_s", 180.0)), bdir,
        )
    if cmd == "read-reclass-xml":
        return read_reclass_heuristic_core(need(ns.input, "--input"), out_opt, bdir)
    if cmd == "mcp-call":
        return run_mcp_call_core(
            str(ns.mcp_config or ""), str(ns.server_name or ""), str(ns.tool or ""),
            str(ns.args_json or ""), ns.allow_tool, out_opt, ns.invoke_re_mcp,
            float(ns.timeout_s or 30.0), bdir,
        )
    if cmd == "verify":
        return verify_receipt_core(need(getattr(ns, "receipt", None), "--receipt"))
    raise ToolInputError(f"unhandled command {cmd}", "UNKNOWN_COMMAND")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:]) if argv is None else list(argv)
    stdout = sys.stdout
    if "--self-test" in args:
        try:
            names = run_self_test_pure()
            out_obj = {"status": "pass", "ok": True, "count": len(names), "passed": len(names), "failed": 0, "checks": names}
            stdout.write(json.dumps(out_obj, separators=(",", ":"), ensure_ascii=True) + "\n")
            return 0
        except Exception as exc:
            fail_obj = {"status": "fail", "ok": False, "count": 1, "passed": 0, "failed": 1, "error": str(exc)[:200]}
            stdout.write(json.dumps(fail_obj, separators=(",", ":"), ensure_ascii=True) + "\n")
            return 1
    try:
        ns = build_cli_parser().parse_args(args)
        rc, result = dispatch(ns)
        stdout.write(json.dumps(result, separators=(",", ":"), ensure_ascii=True, default=str) + "\n")
        return int(rc)
    except SystemExit:
        raise
    except ToolInputError as exc:
        stdout.write(json.dumps(_err_body_out(exc, exc.code), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except json.JSONDecodeError as exc:
        stdout.write(json.dumps(_err_body_out(exc, "INVALID_JSON"), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except OSError as exc:
        stdout.write(json.dumps(_err_body_out(exc, "OS_IO_REFUSED"), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except ValueError as exc:
        stdout.write(json.dumps(_err_body_out(exc, str(getattr(exc, "code", "VALUE_INPUT_ERROR"))), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except Exception as exc:
        body_err = {"status": "fail", "ok": False, "error_code": "unexpected_runtime_failure", "message": (str(exc) or "")[:800], "error_type": type(exc).__name__}
        stdout.write(json.dumps(body_err, separators=(",", ":"), ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
