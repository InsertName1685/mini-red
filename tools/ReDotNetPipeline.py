#!/usr/bin/env python3
"""Headless .NET pipeline: verify PE/CLR metadata, dnlib inspector, ILSpy decompile, de4dot wrapper.

Pure stdlib runtime. External tools run with list argv subprocess.Popen(..., shell=False), bounded
timeouts, binary open-handle stdout/stderr logs in explicit per-run output folders, exact spawned
PID-tree timeout termination, pre/post input SHA-256 tracking, and self-hashed run_receipt.json.
Exit codes: 0 status='pass', 1 status='fail' (runtime/verification), 2 status='error' (input/security).
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import datetime as dt
import hashlib
import itertools
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from ctypes import wintypes
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

PROG = "ReDotNetPipeline"
TOOL_FILE = f"{PROG}.py"
MODULE_DIR = Path(__file__).resolve().parent
MAX_PE_BYTES = 96 * 1024 * 1024
MAX_JSON_BYTES = 48 * 1024 * 1024
MAX_RECEIPT_BYTES = 32 * 1024 * 1024
MAX_LOG_TEXT_BYTES = 8 * 1024 * 1024
RECEIPT_SCHEMA = "mred-run-receipt/1"
DE4DOT_URL = "https://api.github.com/repos/de4dot/de4dot/releases?per_page=10"
DE4DOT_UA = "mini-red-dotnet-tool/1"
MAX_DE4DOT_ZIP_BYTES = 300 * 1024 * 1024
LABELS = ("proven", "observed", "unproven_partial", "model_failure", "untested")
DE4DOT_FLAG_RE = re.compile(r"^-{1,2}[A-Za-z][A-Za-z0-9_-]{0,40}$")
HELP_END_RE_TEMPLATE = "(?<![\\w./-]){}(?![\\w-])"
HEAVY_LOCK_DEFAULT = Path(os.environ.get("MRED_HEAVY_LOCK_DIR") or os.path.join(os.environ.get("TEMP") or os.environ.get("TMP") or ".", "mred_heavy_tool_step.lock"))
PY_LEAVES = {Path(sys.executable).name.lower(), "python.exe", "python", "python3", "python3.exe", "py.exe"}
HEAVY_base_names = {
    "dotnet.exe", "dotnet", "msbuild.exe", "msbuild", "de4dot.exe", "de4dot",
    "il2cppdumper.exe", "il2cppdumper", "ilspycmd.exe", "ilspycmd", "cl.exe", "cl",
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
    if label not in LABELS:
        raise ValueError(f"invalid coverage label {label}")
    return {"label": label, "scope": str(scope)}


def bfloat(v: Any, lo: float, hi: float, label: str) -> float:
    if isinstance(v, bool):
        raise ToolInputError(f"{label} must be real number, not bool", "OUT_OF_BOUNDS")
    try:
        out = float(v)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"{label} is not numeric", "OUT_OF_BOUNDS") from exc
    if not (lo <= out <= hi):
        raise ToolInputError(f"{label} out of bounds [{lo}..{hi}]: {out}", "OUT_OF_BOUNDS")
    return out


def need(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val.strip() or "\x00" in val:
        raise ToolInputError(f"missing or invalid required parameter {label}", "MISSING_REQUIRED_FLAG")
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
        raise ToolInputError(f"protected directory zone refused for outputs: {norm}", "unsafe_out_path")
    if any(p in (".git", ".omp", "tools") for p in parts):
        raise ToolInputError("path contains protected component (.git, .omp or tools)", "unsafe_out_path")
    mdir = MODULE_DIR.resolve()
    if rp == mdir:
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
            c = fh.read(1024 * 1024)
            if not c:
                break
            h.update(c)
            total += len(c)
    return h.hexdigest(), total


def safe_hash(path: Path) -> tuple[str, int]:
    if not path.is_file():
        return "__missing__", 0
    try:
        return sha256_file(path)
    except OSError:
        return "__unreadable__", 0


def jsha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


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
        return decode_bytes(fh.read(MAX_LOG_TEXT_BYTES))


def command_prefix(exe: str | os.PathLike[str], dotnet: str | None = None) -> list[str]:
    s = str(exe)
    if s.lower().endswith(".py"):
        return [sys.executable, "-B", s]
    if s.lower().endswith(".dll"):
        return [dotnet or "dotnet", s]
    return [s]


def resolve_executable_argv(exe: str | os.PathLike[str]) -> list[str]:
    """Python script .py runs via [sys.executable, '-B', script.py]; native exe direct list argv."""
    s = str(exe)
    return [sys.executable, "-B", s] if s.lower().endswith(".py") else [s]


def command_prefix_strings(val: Any, label: str) -> list[str]:
    if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() and not any(c in x for c in ("\x00", "\r", "\n")) for x in val):
        raise ToolInputError(f"{label} must be non-empty JSON array of command strings", "INVALID_COMMAND_PREFIX")
    return list(val)


def merge_env(base: dict[str, str], extra: dict[str, str] | None = None) -> dict[str, str]:
    out = {str(k): str(v) for k, v in base.items()}
    for k, v in (extra or {}).items():
        key = str(k).upper()
        for old in list(out.keys()):
            if old.upper() == key and old != key:
                out.pop(old, None)
        out[key] = str(v)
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
    return leaf in HEAVY_base_names or leaf.endswith(".exe")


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
                raise HeavyLockTimeoutError(f"heavy tool step lock wait timeout ({max_wait_s}s)")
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
    """Run list argv with shell=False, binary file handle logs, exact PID tree kill and optional heavy lock."""
    if not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv):
        raise ToolInputError("child argv must be non-empty strings without NULs", "INVALID_ARGV")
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
                with heavy_step_lock(heavy_label_for(argv), lock_dir_path=ld, memory_probe=memory_probe) as li:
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


def heavy_label_for(argv: list[str]) -> str:
    return Path(argv[0]).stem[:80] if argv else "heavy_step"


def run_wo_reasons(r: dict[str, Any] | None, label: str = "child") -> list[str]:
    if not r:
        return [f"{label}_not_executed"]
    out: list[str] = []
    if r.get("deferred_reason"):
        out.append(str(r["deferred_reason"]))
    if r.get("timed_out"):
        out.append(f"{label}_timed_out_pid_tree_killed")
    if not r.get("launch_ok", True) and not r.get("deferred_reason"):
        out.append(f"{label}_launch_failed")
    if not r.get("deferred_reason") and not r.get("timed_out") and r.get("returncode") != 0:
        out.append(f"{label}_nonzero_exit_{r.get('returncode')}")
    return out


def run_logs(runs: list[dict[str, Any]]) -> list[tuple[Path, str]]:
    pairs: list[tuple[Path, str]] = []
    for i, r in enumerate(runs or []):
        for role, key in (("stdout_log", "stdout_path"), ("stderr_log", "stderr_path")):
            p = Path(r.get(key, ""))
            if str(p) and p.is_file():
                pairs.append((p, f"step{i}_{role}"))
    return pairs


def track_inputs(files: dict[str, Path]) -> dict[str, tuple[Path, str]]:
    return {k: (p.resolve(), safe_hash(p)[0]) for k, p in files.items()}


def check_inputs_unchanged(tracked: dict[str, tuple[Path, str]], reasons: list[str]) -> list[dict[str, Any]]:
    infos = []
    for k, (p, s0) in tracked.items():
        s1, _ = safe_hash(p)
        ok = (s0 == s1) and s0 not in ("", "__missing__", "__unreadable__")
        infos.append({"name": k, "path": str(p), "sha256_before": s0, "sha256_after": s1, "unchanged": ok})
        if not ok:
            reasons.append(f"input_sha256_changed:{k}")
    return infos


def write_receipt(
    command: str, status: str, run_dir: Path, info: dict[str, Any], artifacts: list[tuple[Path, str]],
    self_hashes: list[tuple[Path, str]], input_info: list[dict[str, Any]], extra: dict[str, Any], cov_meta: dict[str, str],
) -> Path:
    rdir = run_dir.resolve()
    art_map: dict[str, dict[str, Any]] = {}
    for fpath, role in artifacts:
        fp = Path(fpath).resolve()
        if not fp.is_file() or not fp.is_relative_to(rdir):
            continue
        rel = norm_receipt_path(npos(fp.relative_to(rdir)))
        sha, nb = safe_hash(fp)
        art_map[rel] = {"path": rel, "bytes": nb, "sha256": sha, "role": role}
    own_ext = []
    for p, role in self_hashes:
        sh, nb = safe_hash(Path(p))
        pclear = Path(p)
        if pclear.is_file():
            own_ext.append({"path": str(pclear.resolve()), "bytes": nb, "sha256": sh, "role": role})
    payload = {
        "schema": RECEIPT_SCHEMA, "tool": TOOL_FILE, "command": command, "status": status,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(), **info,
        "inputs": input_info, "artifacts": [art_map[k] for k in sorted(art_map)], "external_file_hashes": own_ext,
        "extra": extra, "coverage": cov_meta,
    }
    rec = dict(payload, receipt_payload_sha256=jsha(payload))
    rp = rdir / "run_receipt.json"
    atomic_json(rp, rec)
    return rp


def norm_receipt_path(rel: str) -> str:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/") or "\x00" in rel:
        raise ValueError(f"unacceptable relative path string: {rel!r}")
    pp = PurePosixPath(rel)
    wp = PureWindowsPath(rel)
    if wp.drive or ".." in pp.parts or any(s in ("", ".") for s in rel.split("/")):
        raise ValueError(f"non-canonical relative path segments in {rel!r}")
    if Path(rel) != Path(*pp.parts):
        raise ValueError(f"Path(rel) != path(parts) for {rel!r}")
    return rel


def verify_receipt_core(path_str: str) -> tuple[int, dict[str, Any]]:
    rp = Path(path_str)
    def fail(reasons: list[str]) -> tuple[int, dict[str, Any]]:
        return 1, {"status": "fail", "ok": False, "receipt": str(rp), "reasons": reasons, "artifact_count": 0}
    if not rp.is_file() or rp.stat().st_size > MAX_RECEIPT_BYTES:
        return fail(["receipt_missing_or_size_invalid"])
    try:
        rec = json.loads(rp.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        return fail([f"receipt_json_invalid:{str(exc)[:90]}"])
    if not isinstance(rec, dict):
        return fail(["receipt_root_not_object"])
    reasons: list[str] = []
    if rec.get("receipt_payload_sha256") != jsha({k: v for k, v in rec.items() if k != "receipt_payload_sha256"}):
        reasons.append("receipt_payload_hash_mismatch")
    rdir = rp.resolve().parent
    arts = rec.get("artifacts")
    if not isinstance(arts, list):
        reasons.append("artifacts_list_invalid")
        arts = []
    for item in arts:
        rel = item.get("path") if isinstance(item, dict) else None
        try:
            clean_rel = norm_receipt_path(rel)
        except ValueError as exc:
            reasons.append(f"unsafe_relative_path:{str(rel)[:60]}:{str(exc)[:40]}")
            continue
        tpath = (rdir / clean_rel).resolve()
        if not tpath.is_relative_to(rdir):
            reasons.append(f"resolved_path_escapes_receipt_dir:{rel}")
        elif not tpath.is_file():
            reasons.append(f"artifact_missing:{rel}")
        else:
            sh, nb = sha256_file(tpath)
            if nb != item.get("bytes"):
                reasons.append(f"artifact_size_mismatch:{rel}")
            if sh != item.get("sha256"):
                reasons.append(f"artifact_sha256_mismatch:{rel}")
    if not isinstance(rec.get("argv"), list) or not all(isinstance(x, str) for x in rec.get("argv")):
        reasons.append("receipt_argv_not_string_array")
    rcode = 0 if not reasons else 1
    return rcode, {
        "status": "pass" if not reasons else "fail", "ok": not reasons, "receipt": str(rp.resolve()),
        "reasons": reasons, "artifact_count": len(arts), "receipt_payload_sha256": rec.get("receipt_payload_sha256"),
        "claimed_status": rec.get("status"),
    }


def finish_run_common(
    command: str, run_dir: Path, main_run: dict[str, Any] | None, all_runs: list[dict[str, Any]],
    extra_art: list[tuple[Path, str]], ext_hashes: list[tuple[Path, str]], tracked: dict[str, tuple[Path, str]],
    extra: dict[str, Any], cov_obj: dict[str, str], extra_reasons: list[str], fallback_argv: list[str],
) -> tuple[int, dict[str, Any]]:
    dedup_reasons: list[str] = []
    for rsn in extra_reasons:
        if rsn not in dedup_reasons:
            dedup_reasons.append(rsn)
    in_info = check_inputs_unchanged(tracked, dedup_reasons)
    ok = not dedup_reasons
    status = "pass" if ok else "fail"
    main_argv = list(main_run["argv"]) if main_run else list(fallback_argv)
    tot_dur = round(sum(float(r.get("duration_s", 0.0)) for r in all_runs), 4)
    info = {
        "argv": main_argv, "returncode": main_run.get("returncode") if main_run else None,
        "timed_out": any(bool(r.get("timed_out")) for r in all_runs), "duration_s": tot_dur,
        "exe": main_argv[0] if main_argv else "", "exe_sha256": exe_hash_of(main_argv[0] if main_argv else ""),
        "cwd": str(run_dir.resolve()), "run_dir": str(run_dir.resolve()),
    }
    rp = write_receipt(command, status, run_dir, info, extra_art + run_logs(all_runs), ext_hashes, in_info, dict(extra, reasons=dedup_reasons), cov_obj)
    res = {
        "status": status, "ok": ok, "receipt": str(rp), "argv": main_argv, "returncode": info["returncode"],
        "timed_out": info["timed_out"], "reasons": dedup_reasons, "input_unchanged": all(x["unchanged"] for x in in_info),
        "input_sha256_after": {x["name"]: x["sha256_after"] for x in in_info}, "coverage": cov_obj,
    }
    for key, val in (in_info[0].items() if in_info else ()):
        if key not in res:
            res["input_" + key] = val
    return (0 if ok else 1), res


def exe_hash_of(path: str) -> str | None:
    f = resolve_exe(path)
    return safe_hash(Path(f))[0] if f else None


def resolve_exe(exe: str) -> str | None:
    if not exe:
        return None
    p = Path(exe)
    if p.is_file():
        return str(p.resolve())
    w = shutil.which(exe)
    return str(Path(w).resolve()) if w and Path(w).is_file() else None


def empty_pe(errors: list[str]) -> dict[str, Any]:
    return {
        "valid_pe": False, "is_clr": False, "bsjb_ok": False, "machine_hex": None,
        "section_count": 0, "data_dir_14_rva": 0, "metadata_version_string": None, "structural_errors": list(errors),
    }


class SliceReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.size = len(data)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n <= 0 or off + n > self.size:
            return b""
        return self.data[off : off + n]


class FileWindowReader:
    def __init__(self, fh: Any, size: int) -> None:
        self.fh = fh
        self.size = size

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n <= 0 or off + n > self.size:
            return b""
        self.fh.seek(off)
        return self.fh.read(n)


def map_rva(sections: list[dict[str, int]], rva: int, need_n: int) -> int | None:
    for s in sections:
        delta = rva - s["va"]
        if 0 <= delta and delta + need_n <= s["raw_size"]:
            return s["ptr"] + delta
    return None


def check_bsjb(reader: Any, meta_rva: int, meta_size: int, secs: list[dict[str, int]]) -> tuple[bool, str | None, list[str]]:
    errs: list[str] = []
    off = map_rva(secs, meta_rva, 20) if meta_rva and meta_size >= 20 else None
    if off is None:
        return False, None, ["metadata_directory_zero_or_unmapped"]
    h = reader.read(off, 32)
    if len(h) < 20:
        return False, None, ["metadata_root_short_read"]
    if h[:4] != b"BSJB":
        errs.append("metadata_root_not_BSJB")
    ver_len = struct.unpack_from("<I", h, 12)[0]
    if ver_len < 1 or ver_len > 1024:
        errs.append("metadata_version_length_out_of_range")
        return False, None, errs
    f_off = map_rva(secs, meta_rva, 16 + ver_len)
    if f_off is None:
        errs.append("metadata_version_unmapped")
        return False, None, errs
    if meta_size and ver_len + 16 > meta_size:
        errs.append("metadata_declared_size_too_small")
        return False, None, errs
    raw_v = reader.read(f_off + 16, ver_len)
    clean = raw_v.rstrip(b"\x00")
    if not clean or b"\x00" in clean:
        return False, None, ["metadata_version_bytes_not_clean"]
    try:
        txt = clean.decode("utf-8", errors="strict")
        if not txt.isascii() or not txt.isprintable():
            raise ValueError("not printable ascii")
        ver_s = txt
    except (UnicodeDecodeError, ValueError):
        ver_s = None
        errs.append("metadata_version_not_printable_ascii")
    return (not errs), ver_s, errs


def pe_from_reader(reader: Any) -> dict[str, Any]:
    res = empty_pe([])
    sz = reader.size
    errs = res["structural_errors"]
    if sz < 64:
        errs.append("file_too_small_for_dos_header")
        return res
    dos = reader.read(0, 64)
    if dos[:2] != b"MZ":
        errs.append("missing_mz_signature")
        return res
    e = struct.unpack_from("<I", dos, 0x3C)[0]
    if e < 0x40 or e + 24 > sz:
        errs.append("e_lfanew_out_of_bounds")
        return res
    ph = reader.read(e, 24)
    if ph[:4] != b"PE\x00\x00" or len(ph) != 24:
        errs.append("missing_pe_signature")
        return res
    mach = struct.unpack_from("<H", ph, 4)[0]
    nsec = struct.unpack_from("<H", ph, 6)[0]
    opt_sz = struct.unpack_from("<H", ph, 20)[0]
    res["machine_hex"], res["section_count"] = f"0x{mach:04X}", nsec
    if nsec < 1 or nsec > 96:
        errs.append("number_of_sections_out_of_range")
    opt_off = e + 24
    opt = reader.read(opt_off, min(opt_sz, 16384)) if opt_sz >= 2 else b""
    magic = struct.unpack_from("<H", opt, 0)[0] if len(opt) >= 2 else 0
    if magic not in (0x10B, 0x20B):
        errs.append(f"unsupported_optional_magic_0x{magic:04X}")
    sec_off = opt_off + opt_sz
    sraw = reader.read(sec_off, nsec * 40) if 1 <= nsec <= 96 else b""
    if len(sraw) != max(0, nsec * 40):
        errs.append("section_headers_table_out_of_bounds")
    secs: list[dict[str, int]] = []
    for i in range(nsec):
        chunk = sraw[i * 40 : (i + 1) * 40]
        if len(chunk) != 40:
            break
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", chunk, 8)
        if rptr > sz or rptr + rsz > sz:
            errs.append(f"section_{i}_raw_bounds_exceed_file")
        secs.append({"va": va, "raw_size": rsz, "ptr": rptr})
    res["valid_pe"] = not errs and (1 <= nsec <= 96) and len(sraw) == nsec * 40 and opt_sz >= 96
    if not res["valid_pe"]:
        return res
    dd = 112 if magic == 0x20B else 96
    if opt_sz < dd + 15 * 8 or opt_off + dd + 15 * 8 > sz:
        res["valid_pe"] = False
        errs.append("data_directory_14_not_in_optional_header")
        return res
    clr_rva, clr_sz = struct.unpack_from("<II", opt, dd + 14 * 8)
    res["data_dir_14_rva"] = clr_rva
    if clr_rva == 0 or clr_sz == 0:
        return res
    co_off = map_rva(secs, clr_rva, 72)
    if co_off is None:
        errs.append("clr_directory_rva_unmapped")
        return res
    cor = reader.read(co_off, 72)
    if len(cor) < 72 or struct.unpack_from("<I", cor, 0)[0] < 0x48:
        errs.append("cor20_cb_too_small_or_cor20_short")
        return res
    res["is_clr"] = True
    mrva, msz = struct.unpack_from("<II", cor, 8)
    res["bsjb_ok"], res["metadata_version_string"], merr = check_bsjb(reader, mrva, msz, secs)
    errs.extend(merr)
    return res


def verify_pe_clr_section(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path)
    try:
        sz = p.stat().st_size if p.is_file() else -1
    except OSError:
        sz = -1
    if sz < 0:
        return empty_pe(["file_missing"])
    if sz > MAX_PE_BYTES:
        return empty_pe(["file_size_exceeds_96_mib_limit"])
    try:
        with open(p, "rb") as fh:
            return pe_from_reader(FileWindowReader(fh, sz))
    except OSError as exc:
        return empty_pe([f"pe_read_error:{type(exc).__name__}"])


def verify_pe_clr_bytes(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_PE_BYTES:
        return empty_pe(["file_size_exceeds_96_mib_limit"])
    return pe_from_reader(SliceReader(data))


def list_parse_dotools(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in (text or "").splitlines():
        cols = line.strip().split()
        if len(cols) >= 2 and cols[0].lower() == "ilspycmd" and re.match(r"^\d", cols[1]):
            rows.append({"package_id": cols[0], "version": cols[1], "command": cols[2] if len(cols) >= 3 else "ilspycmd"})
    return rows


def parse_dotnet_tool_list(text: str) -> list[dict[str, str]]:
    return list_parse_dotools(text)


def find_ilspycmd_binary(install_dir: Path, is_windows_host: bool | None = None) -> Path | None:
    d = Path(install_dir)
    if not d.is_dir():
        return None
    win = is_win() if is_windows_host is None else is_windows_host
    if win and (d / "ilspycmd.exe").is_file():
        return d / "ilspycmd.exe"
    all_cands = [p for p in itertools.islice(d.rglob("*"), 50000) if p.is_file() and p.name.lower().startswith("ilspycmd")]
    exes = [p for p in all_cands if p.name.lower().endswith(".exe") or p.name.lower() == "ilspycmd"]
    if win and exes:
        all_cands = exes
    if not win:
        non_dll = [p for p in all_cands if not p.suffix or p.suffix.lower() in ("", ".exe")]
        all_cands = non_dll or all_cands
    all_cands.sort(key=lambda p: (0 if p.parent == d else 1, len(str(p)), str(p).lower()))
    return all_cands[0] if all_cands else None


def choose_install_action(has_existing: bool, upgrade: bool) -> str:
    if upgrade:
        return "update" if has_existing else "install"
    return "skip" if has_existing else "install"


def build_install_ilspy_plan(install_dir: str, cache_root: str, dotnet_exe: str = "dotnet", upgrade: bool = False, version: str | None = None, skip_listed: bool = False) -> dict[str, Any]:
    d, r = validate_install_dirs(install_dir, cache_root)
    base = command_prefix(dotnet_exe)
    list_argv = base + ["tool", "list", "--tool-path", str(d)]
    install_argv = base + ["tool", "install", "ilspycmd", "--tool-path", str(d)]
    if version:
        ver_str = need(version, "version")
        if not re.fullmatch(r"[0-9A-Za-z.\-+]{1,64}", ver_str):
            raise ToolInputError("invalid package version string", "INVALID_PACKAGE_VERSION")
        install_argv += ["--version", ver_str]
    update_argv = list(install_argv)
    update_argv[update_argv.index("install")] = "update"
    return {
        "install_dir": str(d), "cache_root": str(r), "install_dir_inside_cache": True, "never_omit_tool_path": True,
        "list_argv": list_argv, "install_argv_if_absent": install_argv, "update_argv_if_upgrade_and_listed": update_argv,
        "rule_notes": "if tool listed and --upgrade false: skip install cleanly; --upgrade true with listed entry runs update",
        "skip_listed_option_recorded": skip_listed, "will_execute_now": False, "coverage": cov("observed", "pure plan only"),
    }


def validate_install_dirs(install_dir: str, cache_root: str) -> tuple[Path, Path]:
    d = ensure_safe_out_dir(install_dir)
    r = ensure_safe_out_dir(cache_root)
    if not d.is_relative_to(r):
        raise ToolInputError(f"install-dir must be inside canonical cache_root: {d} not in {r}", "install_dir_outside_cache_root")
    return d, r


def extract_tool_version(text: str, mode: str) -> str:
    lines = [x.strip() for x in (text or "").splitlines() if x.strip()]
    if not lines:
        return ""
    m = re.search(r"\b(\d+\.\d+\.\d+(?:\.[\w+-]+)?)\b", text)
    if mode == "--version":
        return lines[0][:120] if (len(lines[0]) <= 120 or not m) else m.group(1)[:80]
    return m.group(1) if m else lines[0][:120]


def probe_tool_version(exe_path: Path, run_dir: Path, env_extra: dict[str, str]) -> tuple[str, list[dict[str, Any]]]:
    runs: list[dict[str, Any]] = []
    for idx, fl in enumerate(("--version", "--help")):
        op, ep = run_dir / f"tool_ver_{idx}_stdout.log", run_dir / f"tool_ver_{idx}_stderr.log"
        rr = run_bounded([str(exe_path), fl], run_dir, op, ep, 30.0, env_extra, skip_heavy_lock=True)
        runs.append(rr)
        merged = log_text(Path(rr["stdout_path"])) + "\n" + log_text(Path(rr["stderr_path"]))
        if rr.get("returncode") == 0 and not rr.get("timed_out") and not rr.get("deferred_reason") and merged.strip():
            ver = extract_tool_version(merged, fl)
            if ver:
                return ver, runs
    return "", runs


def run_install_ilspycmd(
    install_dir: str, cache_root: str, dotnet_exe: str = "dotnet", upgrade: bool = False,
    version: str | None = None, timeout_s: float = 300.0, runner_fn: Callable[..., dict[str, Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    d, r = validate_install_dirs(install_dir, cache_root)
    timeout_s = bfloat(timeout_s, 1.0, 1200.0, "install timeout_s")
    plan = build_install_ilspy_plan(str(d), str(r), dotnet_exe, upgrade, version)
    r.mkdir(parents=True, exist_ok=True)
    run_dir = new_run_dir(r, "ilspycmd_install")
    env_extra = dotnet_env(r)
    runner = runner_fn or run_bounded
    list_argv = plan["list_argv"]
    rlist = runner(list_argv, run_dir, run_dir / "tool_list_stdout.log", run_dir / "tool_list_stderr.log", min(60.0, timeout_s), env_extra)
    existing = next((x for x in list_parse_dotools(log_text(Path(rlist["stdout_path"]))) if x["package_id"].lower() == "ilspycmd"), None)
    action = choose_install_action(existing is not None, upgrade)
    main_argv = plan["install_argv_if_absent"] if action == "install" else (plan["update_argv_if_upgrade_and_listed"] if action == "update" else list_argv)
    runs = [rlist]
    main_run = rlist
    if action in ("install", "update"):
        main_run = run_bounded(main_argv, run_dir, run_dir / "tool_install_stdout.log", run_dir / "tool_install_stderr.log", timeout_s, env_extra)
        runs.append(main_run)
    exe_res = find_ilspycmd_binary(d)
    ver_str, vruns = probe_tool_version(exe_res, run_dir, env_extra) if (exe_res and exe_res.suffix.lower() == ".exe") else ("", [])
    runs.extend(vruns)
    reasons: list[str] = []
    list_nonzero = rlist.get("returncode") not in (0, None) and not (rlist.get("timed_out") or rlist.get("deferred_reason"))
    if action == "skip":
        if rlist.get("timed_out") or rlist.get("deferred_reason"):
            reasons.extend(run_wo_reasons(rlist, "tool_list"))
        elif list_nonzero:
            reasons.append(f"tool_list_nonzero_{rlist.get('returncode')}")
    else:
        reasons.extend(run_wo_reasons(main_run, f"dotnet_tool_{action}"))
    if exe_res is None:
        reasons.append("ilspycmd_exe_missing_after_install")
    bsha, bsize = safe_hash(exe_res) if exe_res else (None, 0)
    dot_file = resolve_exe(dotnet_exe)
    inputs = track_inputs({"dotnet": Path(dot_file)}) if dot_file else {}
    extra = {
        "version": ver_str or None, "binary_sha256": bsha, "binary_bytes": bsize, "install_action": action,
        "install_skipped_existing": action == "skip", "previous_list_version": existing["version"] if existing else None,
    }
    rc, res = finish_run_common(
        "install-ilspycmd", run_dir, main_run, runs, [], [(exe_res, "ilspycmd_binary")] if exe_res else [],
        inputs, extra, cov("proven" if exe_res else "unproven_partial", "NuGet tool argv and binary --version/--help probes verified; target assemblies untouched"), reasons, main_argv,
    )
    res.update({
        "install_dir": str(d), "cache_root": str(r), "ilspycmd_path": str(exe_res) if exe_res else None,
        "version": ver_str or None, "binary_sha256": bsha, "binary_bytes": bsize, "install_action": action,
        "install_performed": action in ("install", "update"), "install_skipped_existing": action == "skip",
        "list_argv": list_argv, "command_argv": main_argv,
        "list_argv_has_tool_path": "--tool-path" in list_argv and "--tool-path" in plan["install_argv_if_absent"],
    })
    return rc, res


DNLIB_PROGRAM_CS = r'''using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using dnlib.DotNet;

public sealed class MethodDto
{
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("token")] public string Token { get; set; } = "";
}

public sealed class TypeDto
{
    [JsonPropertyName("namespace")] public string Namespace { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("full_name")] public string FullName { get; set; } = "";
    [JsonPropertyName("token")] public string Token { get; set; } = "";
    [JsonPropertyName("method_count")] public long MethodCount { get; set; }
    [JsonPropertyName("field_count")] public long FieldCount { get; set; }
    [JsonPropertyName("method_names")] public List<string> MethodNames { get; set; } = new List<string>();
    [JsonPropertyName("methods")] public List<MethodDto> Methods { get; set; } = new List<MethodDto>();
}

public sealed class InspectDto
{
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("file_path")] public string FilePath { get; set; } = "";
    [JsonPropertyName("file_sha256")] public string FileSha256 { get; set; } = "";
    [JsonPropertyName("mvid")] public string Mvid { get; set; } = "";
    [JsonPropertyName("assembly_name")] public string AssemblyName { get; set; } = "";
    [JsonPropertyName("type_count")] public long TypeCount { get; set; }
    [JsonPropertyName("non_module_type_count")] public long NonModuleTypeCount { get; set; }
    [JsonPropertyName("method_count")] public long MethodCount { get; set; }
    [JsonPropertyName("field_count")] public long FieldCount { get; set; }
    [JsonPropertyName("max_types")] public int MaxTypes { get; set; }
    [JsonPropertyName("max_methods_per_type")] public int MaxMethodsPerType { get; set; }
    [JsonPropertyName("types")] public List<TypeDto> Types { get; set; } = new List<TypeDto>();
}

public sealed class ErrorDto
{
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("error_code")] public string ErrorCode { get; set; } = "";
    [JsonPropertyName("error_message")] public string ErrorMessage { get; set; } = "";
}

public static class Program
{
    private static List<TypeDef> AllTypes(ModuleDef module)
    {
        var stack = new Stack<TypeDef>();
        var found = new List<TypeDef>();
        var roots = new List<TypeDef>();
        foreach (var rt in module.GetTypes()) roots.Add(rt);
        for (int i = roots.Count - 1; i >= 0; i--) stack.Push(roots[i]);
        while (stack.Count > 0)
        {
            var t = stack.Pop();
            found.Add(t);
            var nested = new List<TypeDef>();
            foreach (var nt in t.NestedTypes) nested.Add(nt);
            for (int j = nested.Count - 1; j >= 0; j--) stack.Push(nested[j]);
        }
        return found;
    }

    private static string ShaFile(string p)
    {
        using (var fs = System.IO.File.OpenRead(p))
            return BitConverter.ToString(SHA256.Create().ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
    }

    private static InspectDto Inspect(string path, int maxTypes, int maxMethodsPerType)
    {
        var r = new InspectDto { Ok = true, FilePath = path, FileSha256 = ShaFile(path), MaxTypes = maxTypes, MaxMethodsPerType = maxMethodsPerType };
        ModuleDefMD module = ModuleDefMD.Load(path);
        r.Mvid = module.Mvid.ToString();
        r.AssemblyName = module.Assembly == null ? "" : (module.Assembly.Name?.ToString() ?? "");
        foreach (var t in AllTypes(module))
        {
            string tn = t.Name?.ToString() ?? "";
            string ns = t.Namespace?.ToString() ?? "";
            r.TypeCount++;
            long fc = t.Fields.Count, mc = t.Methods.Count;
            r.MethodCount += mc;
            r.FieldCount += fc;
            if (tn != "<Module>") r.NonModuleTypeCount++;
            if (tn != "<Module>" && r.Types.Count < maxTypes)
            {
                var ud = new TypeDto
                {
                    Namespace = ns, Name = tn, FullName = ns.Length > 0 ? ns + "." + tn : tn,
                    Token = t.MDToken.ToString(), MethodCount = mc, FieldCount = fc
                };
                for (int j = 0; j < t.Methods.Count && j < maxMethodsPerType; j++)
                {
                    var m = t.Methods[j];
                    string mn = m.Name?.ToString() ?? "";
                    ud.MethodNames.Add(mn);
                    ud.Methods.Add(new MethodDto { Name = mn, Token = m.MDToken.ToString() });
                }
                r.Types.Add(ud);
            }
        }
        return r;
    }

    public static int Main(string[] args)
    {
        var opts = new JsonSerializerOptions { WriteIndented = false };
        string outPath = (args != null && args.Length > 1) ? args[1] : "dnlib_error.json";
        try
        {
            if (args == null || args.Length < 3) throw new ArgumentException("expected assembly_path out_json_path max_types");
            int maxTypes = int.Parse(args[2], CultureInfo.InvariantCulture);
            int maxMethods = 8;
            string mm = Environment.GetEnvironmentVariable("MRED_DNLIB_MAX_METHODS_PER_TYPE");
            if (!string.IsNullOrEmpty(mm)) { int v; if (int.TryParse(mm, out v)) maxMethods = v; }
            maxMethods = Math.Max(1, Math.Min(256, maxMethods));
            System.IO.File.WriteAllText(outPath, JsonSerializer.Serialize(Inspect(args[0], maxTypes, maxMethods), opts));
            return 0;
        }
        catch (Exception ex)
        {
            string msg = ex.Message ?? "";
            if (msg.Length > 400) msg = msg.Substring(0, 400);
            System.IO.File.WriteAllText(outPath, JsonSerializer.Serialize(new ErrorDto { Ok = false, ErrorCode = ex.GetType().Name, ErrorMessage = msg }, opts));
            return 2;
        }
    }
}
'''


def build_dnlib_helper_sources(dnlib_version: str = "4.5.0") -> tuple[str, str]:
    if not re.fullmatch(r"[0-9A-Za-z.\-]{3,40}", str(dnlib_version)):
        raise ToolInputError("invalid dnlib NuGet version string", "INVALID_PACKAGE_VERSION")
    csproj = "\n".join([
        '<Project Sdk="Microsoft.NET.Sdk">', '  <PropertyGroup>', '    <OutputType>Exe</OutputType>',
        '    <TargetFramework>net9.0</TargetFramework>', '    <AssemblyName>MredDnlibInspector</AssemblyName>',
        '    <ImplicitUsings>disable</ImplicitUsings>', '    <Nullable>disable</Nullable>', '  </PropertyGroup>',
        '  <ItemGroup>', f'    <PackageReference Include="dnlib" Version="{dnlib_version}" />',
        '  </ItemGroup>', '</Project>', ''
    ])
    return DNLIB_PROGRAM_CS, csproj


def dnlib_cache_key(cs_text: str, csproj_text: str, dnlib_version: str) -> str:
    return hashlib.sha256(b"\x00".join([cs_text.encode("utf-8"), csproj_text.encode("utf-8"), str(dnlib_version).encode("utf-8")])).hexdigest()[:16]


def validate_dnlib_result(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return ["dnlib_json_root_not_object"]
    if obj.get("ok") is False:
        return [f"helper_reported_error:{str(obj.get('error_code', 'unknown'))[:60]}"]
    errs: list[str] = []
    if obj.get("ok") is not True:
        errs.append("dnlib_ok_not_true")
    for key in ("type_count", "non_module_type_count", "method_count", "field_count"):
        v = obj.get(key)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            errs.append(f"{key}_not_nonnegative_int")
    tc, nc = obj.get("type_count"), obj.get("non_module_type_count")
    if type(tc) is int and type(nc) is int and nc > tc:
        errs.append("non_module_exceeds_total_types")
    if not isinstance(obj.get("mvid"), str) or not isinstance(obj.get("types"), list):
        errs.append("mvid_or_types_sample_not_string_or_list")
    return errs


def helper_cache_valid(rec_file: Path, helper_dll: Path, ckey: str) -> bool:
    if not (rec_file.is_file() and helper_dll.is_file()):
        return False
    try:
        rec = json.loads(rec_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(rec, dict) or rec.get("status") != "pass" or rec.get("cache_key") != ckey:
        return False
    body = {k: v for k, v in rec.items() if k != "self_sha256"}
    if rec.get("self_sha256") != jsha(body) or rec.get("dll_sha256") != safe_hash(helper_dll)[0]:
        return False
    return helper_dll.with_name("MredDnlibInspector.deps.json").is_file() and helper_dll.with_name("MredDnlibInspector.runtimeconfig.json").is_file()


def ensure_dnlib_helper(
    cache_root: Path, dotnet: str = "dotnet", dnlib_version: str = "4.5.0", timeout_s: float = 300.0,
    log_dir: Path | None = None, builder_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    cs, proj = build_dnlib_helper_sources(dnlib_version)
    key = dnlib_cache_key(cs, proj, dnlib_version)
    root = Path(cache_root).resolve()
    sdir, bdir = root / f"dnlib_src_{key}", root / f"dnlib_build_{key}"
    sdir.mkdir(parents=True, exist_ok=True)
    bdir.mkdir(parents=True, exist_ok=True)
    cproj_p, cs_p = sdir / "MredDnlibInspector.csproj", sdir / "Program.cs"
    for p, txt in ((cproj_p, proj), (cs_p, cs)):
        if not p.is_file() or p.read_text(encoding="utf-8") != txt:
            atomic_bytes(p, txt.encode("utf-8"))
    hdll, recp = bdir / "MredDnlibInspector.dll", sdir / "helper_build_receipt.json"
    if helper_cache_valid(recp, hdll, key):
        sha, _ = safe_hash(hdll)
        return {"ok": True, "reused_cache": True, "helper_dll_path": str(hdll), "helper_dll_sha256": sha, "cache_key": key, "build_run": None, "build_receipt_file": str(recp), "reasons": []}
    ldir = Path(log_dir).resolve() if log_dir else sdir
    ldir.mkdir(parents=True, exist_ok=True)
    argv = command_prefix(dotnet) + ["build", str(cproj_p.resolve()), "-c", "Release", "-o", str(bdir.resolve())]
    run = builder_fn(argv, sdir, dotnet_env(root), timeout_s) if builder_fn else run_bounded(argv, sdir, ldir / f"build_{key}_stdout.log", ldir / f"build_{key}_stderr.log", timeout_s, dotnet_env(root))
    artifacts_ok = hdll.is_file() and (bdir / "MredDnlibInspector.deps.json").is_file() and (bdir / "MredDnlibInspector.runtimeconfig.json").is_file()
    ok = artifacts_ok and run.get("returncode") == 0 and not run.get("timed_out") and not run.get("deferred_reason")
    rec: dict[str, Any] = {
        "status": "pass" if ok else "fail", "cache_key": key, "dnlib_version": dnlib_version, "dll_path": str(hdll),
        "dll_sha256": safe_hash(hdll)[0], "argv": argv, "returncode": run.get("returncode"), "duration_s": run.get("duration_s"),
    }
    rec["self_sha256"] = jsha(rec)
    atomic_json(recp, rec)
    return {
        "ok": ok, "reused_cache": False, "helper_dll_path": str(hdll), "helper_dll_sha256": rec["dll_sha256"],
        "cache_key": key, "build_run": run, "build_receipt_file": str(recp), "reasons": [] if ok else ["dnlib_helper_build_failed"],
    }


def list_commands_ok(obj: Any, max_types: int) -> dict[str, Any]:
    _ = max_types
    types = obj.get("types") if isinstance(obj, dict) and isinstance(obj.get("types"), list) else []
    prev = []
    for t in types[:24]:
        if isinstance(t, dict):
            mns = [str(m)[:60] for m in (t.get("method_names") or [])[:8]]
            prev.append({"namespace": str(t.get("namespace", ""))[:100], "name": str(t.get("name", ""))[:100], "methods": mns})
    return {
        "mvid": obj.get("mvid") if isinstance(obj, dict) else None,
        "assembly_name": obj.get("assembly_name") if isinstance(obj, dict) else None,
        "type_count": obj.get("type_count") if isinstance(obj, dict) else None,
        "non_module_type_count": obj.get("non_module_type_count") if isinstance(obj, dict) else None,
        "method_count": obj.get("method_count") if isinstance(obj, dict) else None,
        "field_count": obj.get("field_count") if isinstance(obj, dict) else None,
        "types_preview": prev, "result_json_out_mvid_matched_or_int_ok": not validate_dnlib_result(obj),
    }


def _prepare_inspect_argv(
    helper_prefix_json: str | None, helper_dll_path: str | None, src: Path, result_p: Path,
    max_types: int, cache_root: Path, run_dir: Path, dotnet_exe: str, dnlib_version: str,
) -> tuple[list[str] | None, list[dict[str, Any]], dict[str, Any] | None, list[str]]:
    if helper_prefix_json:
        pfx = command_prefix_strings(parse_inline_json(helper_prefix_json, "helper_command_prefix_json"), "helper_command_prefix_json")
        return pfx + [str(src), str(result_p), str(max_types)], [], None, []
    if helper_dll_path:
        hp = existing(helper_dll_path, "helper_dll_path")
        return command_prefix(dotnet_exe) + [str(hp), str(src), str(result_p), str(max_types)], [], None, []
    b = ensure_dnlib_helper(cache_root, dotnet=dotnet_exe, dnlib_version=dnlib_version, log_dir=run_dir)
    brun = [b["build_run"]] if b.get("build_run") and b["build_run"].get("returncode") is not None else []
    if not b["ok"]:
        return None, brun, b, list(b.get("reasons", []))
    return command_prefix(dotnet_exe) + [b["helper_dll_path"], str(src), str(result_p), str(max_types)], brun, b, []


def run_inspect_core(
    input_path: str, out_root: str, max_types: int = 200, max_methods_per_type: int = 8,
    dotnet_exe: str = "dotnet", cache_root: str | None = None, helper_command_prefix_json: str | None = None,
    helper_dll_path: str | None = None, dnlib_version: str = "4.5.0", timeout_s: float = 90.0, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    src = existing(input_path, "input assembly")
    track = track_inputs({"assembly": src})
    if type(max_types) is not int or not (1 <= max_types <= 5000):
        raise ToolInputError("max_types must be int 1..5000", "MAX_TYPES_OUT_OF_RANGE")
    if type(max_methods_per_type) is not int or not (1 <= max_methods_per_type <= 256):
        raise ToolInputError("max_methods_per_type must be int 1..256", "OUT_OF_BOUNDS")
    timeout_s = bfloat(timeout_s, 0.2, 600.0, "inspect timeout_s")
    out_res = ensure_safe_out_dir(out_root, base_dir)
    run_dir = new_run_dir(out_res, "inspect_run")
    cache_res = ensure_safe_out_dir(cache_root, base_dir) if cache_root else ensure_safe_out_dir(out_res / "dnlib_helper_cache")
    result_p = run_dir / "inspect_result.json"
    child_argv, runs, binfo, reasons = _prepare_inspect_argv(helper_command_prefix_json, helper_dll_path, src, result_p, max_types, cache_res, run_dir, dotnet_exe, dnlib_version)
    cenv = dotnet_env(cache_res)
    cenv = merge_env(cenv, {"MRED_DNLIB_MAX_METHODS_PER_TYPE": str(max_methods_per_type)})
    crun = None
    if child_argv is not None:
        crun = run_bounded(child_argv, run_dir, run_dir / "inspect_stdout.log", run_dir / "inspect_stderr.log", timeout_s, cenv)
        runs.append(crun)
        reasons.extend([x for x in run_wo_reasons(crun, "inspect_helper") if "exit" not in x])
    payload, jerrs = load_json(result_p, MAX_JSON_BYTES, "inspect_result_json") if crun is not None else (None, ["dnlib_helper_not_run"])
    reasons.extend(jerrs)
    reasons.extend(validate_dnlib_result(payload) if payload is not None else [])
    arts = ([(result_p, "dnlib_inspect_result_json")] if result_p.is_file() else [])
    ext = [(Path(binfo["helper_dll_path"]), "helper_dll")] if binfo and binfo.get("helper_dll_path") else []
    rc, res = finish_run_common(
        "inspect", run_dir, crun, runs, arts, ext, track,
        {"mvid": (payload or {}).get("mvid") if isinstance(payload, dict) else None, "binfo": {k: binfo.get(k) for k in ("cache_key", "reused_cache", "helper_dll_sha256")} if binfo else None},
        cov("observed" if not reasons else "unproven_partial", "dnlib pure metadata table enumeration via ModuleDefMD.Load (IL not executed)"), reasons, child_argv or [dotnet_exe],
    )
    res["result_json"] = str(result_p)
    res["result_json_sha256"] = safe_hash(result_p)[0]
    if payload is not None and not validate_dnlib_result(payload):
        res.update(list_commands_ok(payload, max_types))
    res["helper_build_reused_cache"] = binfo.get("reused_cache") if binfo else None
    return rc, res


def help_flag_in_text(help_text: str, flag_token: str) -> bool:
    """Strict token search on help lines: token preceded by whitespace/start, not part of longer flag."""
    if not help_text or not flag_token:
        return False
    pat = re.compile(r"(?<!\S)" + re.escape(flag_token) + r"(?![A-Za-z0-9_-])")
    return any(pat.search(line) is not None for line in help_text.splitlines())


def parse_help_tokens(help_text: str) -> set[str]:
    out: set[str] = set()
    for line in (help_text or "").splitlines():
        for m in re.finditer(HELP_END_RE_TEMPLATE.format(r"--?[A-Za-z][A-Za-z0-9_-]*"), line):
            out.add(m.group(0))
    return out


def extract_help_tokens(help_text: str) -> set[str]:
    return parse_help_tokens(help_text)


def build_ilspy_body_argv(help_text: str, out_dir: str, assembly_path: str, type_name: str | None = None) -> list[str]:
    if type_name is not None:
        if not isinstance(type_name, str) or not (1 <= len(type_name) <= 512) or any(c in type_name for c in ("\r", "\n", "\x00")):
            raise ToolInputError("type_name must be 1..512 chars without CR/LF/NUL", "INVALID_TYPE_NAME")
        tf = "-t" if help_flag_in_text(help_text, "-t") else ("--type" if help_flag_in_text(help_text, "--type") else None)
        if tf is None:
            raise ToolInputError("ilspycmd help has neither -t nor --type", "ilspy_type_flag_missing")
        return [tf, type_name, assembly_path]
    of = "-o" if help_flag_in_text(help_text, "-o") else ("--output" if help_flag_in_text(help_text, "--output") else None)
    if of is None:
        raise ToolInputError("ilspycmd help lacks -o or --output switch strict token", "ilspy_output_flag_missing")
    if not help_flag_in_text(help_text, "-p"):
        raise ToolInputError("ilspycmd help lacks strict -p project switch", "ilspy_project_flag_missing")
    return ["-p", of, out_dir, assembly_path]


def build_ilspy_argv(help_text: str, ilspy_exe: str, assembly_path: str, out_dir: str, type_name: str | None = None) -> list[str]:
    """Whole: [ilspy_exe, '-p', '-o', out_dir, asm]; single (type_name given): [ilspy_exe, '-t', type, asm] stdout."""
    return [str(ilspy_exe)] + build_ilspy_body_argv(help_text, str(out_dir), str(assembly_path), type_name)


def sanitize_stem_name(text: str, max_len: int = 96) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._-") or "item"
    h8 = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    return f"{clean[:max_len]}_{h8}"


def _read_head_bytes(path: Path, max_n: int) -> bytes:
    if not path.is_file():
        return b""
    with open(path, "rb") as fh:
        return fh.read(max_n)


def _run_ilspy_single(
    prefix: list[str], tail: list[str], type_name: str, run_dir: Path, timeout_s: float,
) -> tuple[dict[str, Any], list[tuple[Path, str]], list[str], dict[str, Any]]:
    sub = run_dir / f"single_{hashlib.sha256(type_name.encode('utf-8')).hexdigest()[:10]}"
    sub.mkdir(exist_ok=False)
    out_bin, err_bin = sub / "ilspycmd_stdout.log", sub / "ilspycmd_stderr.log"
    rr = run_bounded(list(prefix) + list(tail), sub, out_bin, err_bin, timeout_s, skip_heavy_lock=False)
    reasons = run_wo_reasons(rr, "ilspycmd_single")
    raw = _read_head_bytes(out_bin, 32 * 1024 * 1024)
    n_bytes = out_bin.stat().st_size if out_bin.is_file() else 0
    text = decode_bytes(raw)
    cs_path = run_dir / f"ilspydump_{sanitize_stem_name(type_name)}.cs"
    if n_bytes > 32 * 1024 * 1024:
        reasons.append("single_stdout_size_over_32mib_cap")
    if not text.strip():
        reasons.append("single_decoded_text_empty")
    elif not any(k in text for k in ("class", "namespace", "struct")):
        reasons.append("single_output_lacks_csharp_keyword_class_namespace_or_struct")
    if not reasons:
        expected_cs_bytes_v = text.encode("utf-8")
        atomic_bytes(cs_path, expected_cs_bytes_v)
        if _read_head_bytes(cs_path, 33 * 1024 * 1024) != expected_cs_bytes_v:
            reasons.append("single_utf8_write_verify_mismatch")
    art = run_logs([rr]) + ([(cs_path, "single_decompiled_cs")] if cs_path.is_file() else [])
    st = {
        "cs_path": str(cs_path) if cs_path.is_file() else None, "output_cs_path": str(cs_path) if cs_path.is_file() else None,
        "cs_sha256": safe_hash(cs_path)[0] if cs_path.is_file() else None, "decoded_chars": len(text),
        "stdout_bytes": n_bytes, "single_work_cwd": str(sub),
    }
    return rr, art, reasons, st


def _verify_project_manifest(project_out: Path, run_dir: Path) -> tuple[dict[str, Any], list[str]]:
    reasons: list[str] = []
    paths_sorted: list[Path] = []
    if project_out.is_dir():
        found = [p for p in itertools.islice(project_out.rglob("*"), 50000) if p.is_file() and p.suffix.lower() in (".csproj", ".cs")]
        paths_sorted = sorted(found, key=lambda p: npos(p))
    csproj_files = [p for p in paths_sorted if p.suffix.lower() == ".csproj"]
    cs_files = [p for p in paths_sorted if p.suffix.lower() == ".cs"]
    big_cs = [p for p in cs_files if p.stat().st_size > 32]
    if not csproj_files:
        reasons.append("missing_csproj_files")
    if not cs_files:
        reasons.append("missing_cs_files")
    elif not big_cs:
        reasons.append("all_cs_files_tiny_le_32_bytes")
    files_list = [{"path": npos(p.resolve().relative_to(run_dir.resolve())), "bytes": p.stat().st_size, "sha256": safe_hash(p)[0]} for p in paths_sorted if p.resolve().is_relative_to(run_dir.resolve())]
    idx_p = run_dir / "ilspy_files_manifest.json"
    atomic_json(idx_p, {"files": files_list, "csproj_count": len(csproj_files), "cs_file_count": len(cs_files), "nontrivial_cs_count": len(big_cs)})
    stats = {
        "csproj_count": len(csproj_files), "cs_file_count": len(cs_files), "nontrivial_cs_count": len(big_cs),
        "files_manifest_path": str(idx_p), "files_manifest_sha256": safe_hash(idx_p)[0], "tracked_manifest_entries": len(files_list),
    }
    return stats, reasons


def _run_ilspy_whole(
    prefix: list[str], help_text: str, src: Path, run_dir: Path, timeout_s: float,
) -> tuple[dict[str, Any], list[tuple[Path, str]], list[str], dict[str, Any]]:
    proj_out = run_dir / "project_out"
    proj_out.mkdir(parents=True, exist_ok=False)
    tail = build_ilspy_body_argv(help_text, str(proj_out), str(src), None)
    raw_args = [str(prefix[-1])] + tail
    rr = run_bounded(list(prefix) + tail, run_dir, run_dir / "ilspycmd_stdout.log", run_dir / "ilspycmd_stderr.log", timeout_s)
    reasons = run_wo_reasons(rr, "ilspycmd")
    st: dict[str, Any] = {"project_out_dir": str(proj_out)}
    files: list[tuple[Path, str]] = []
    if not (rr.get("timed_out") or rr.get("deferred_reason")):
        st, v_errors = _verify_project_manifest(proj_out, run_dir)
        st["project_out_dir"] = str(proj_out)
        reasons.extend(v_errors)
    manifest_p = run_dir / "ilspy_files_manifest.json"
    if manifest_p.is_file():
        try:
            for item in json.loads(manifest_p.read_text(encoding="utf-8")).get("files", [])[:5000]:
                fp = run_dir / item["path"]
                if fp.is_file() and not fp.name.startswith("ilspy_files_manifest"):
                    files.append((fp, "project_output_file"))
        except (ValueError, KeyError) as exc:
            _ = exc
        files.append((manifest_p, "ilspy_manifest_json"))
    st["raw_ilspy_argv"] = raw_args
    return rr, run_logs([rr]) + files, reasons, st


def run_decompile_core(
    input_path: str, out_root: str, ilspycmd_exe: str | None = None, type_name: str | None = None,
    command_json: str | None = None, timeout_s: float = 120.0, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    src = existing(input_path, "input assembly")
    track = track_inputs({"input": src})
    out_res = ensure_safe_out_dir(out_root, base_dir)
    timeout_s = bfloat(timeout_s, 0.2, 900.0, "decompile timeout_s")
    if type_name is not None and (not isinstance(type_name, str) or not (1 <= len(type_name) <= 512) or any(c in type_name for c in ("\r", "\n", "\x00"))):
        raise ToolInputError("type_name must be 1..512 chars without CR/LF/NUL", "INVALID_TYPE_NAME")
    if command_json:
        prefix = command_prefix_strings(parse_inline_json(command_json, "command_json"), "command_json")
    else:
        prefix = resolve_executable_argv(need(ilspycmd_exe, "--ilspycmd-exe"))
    run_dir = new_run_dir(out_res, "decompile_run")
    hdir = run_dir / "help_cwd"
    hdir.mkdir(parents=True, exist_ok=True)
    hrun = run_bounded(prefix + ["--help"], hdir, run_dir / "help_stdout.log", run_dir / "help_stderr.log", min(30.0, timeout_s), skip_heavy_lock=True)
    help_txt = log_text(Path(hrun["stdout_path"])) + "\n" + log_text(Path(hrun["stderr_path"]))
    if not help_txt.strip():
        raise ToolInputError("ilspycmd --help gave empty output; cannot verify switches", "ilspy_help_empty")
    if type_name is not None:
        tail = build_ilspy_body_argv(help_txt, str(run_dir / "single_unused"), str(src), type_name)
        single_argv_proven = build_ilspy_argv(help_txt, ilspycmd_exe or prefix[-1], str(src), str(run_dir / "single_unused"), type_name)
        crun, art, reasons, st = _run_ilspy_single(prefix, tail, type_name, run_dir, timeout_s)
    else:
        crun, art, reasons, st = _run_ilspy_whole(prefix, help_txt, src, run_dir, timeout_s)
        single_argv_proven = build_ilspy_argv(help_txt, ilspycmd_exe or prefix[-1], str(src), str(run_dir / "project_out"), None)
    reasons.extend([r for r in run_wo_reasons(hrun, "ilspycmd_help") if "nonzero" not in r and "exit" not in r])
    arts = art + [(Path(hrun["stdout_path"]), "help_stdout"), (Path(hrun["stderr_path"]), "help_stderr")]
    cov_l = "observed" if not reasons else "unproven_partial"
    rc, res = finish_run_common(
        "decompile", run_dir, crun, [hrun, crun], arts, [], track,
        {"help_returncode": hrun.get("returncode")}, cov(cov_l, "external ilspycmd output checks only; semantic equivalence to original source code is not guaranteed"), reasons, single_argv_proven,
    )
    res.update(st)
    res["mode"] = "single_type" if type_name is not None else "whole_project"
    res["raw_ilspy_args"] = single_argv_proven
    res["file_manifest_path"] = st.get("files_manifest_path")
    res["help_flags"] = sorted(parse_help_tokens(help_txt))[:128]
    return rc, res


def select_de4dot_output_switch(help_text: str) -> str:
    if help_flag_in_text(help_text, "-o"):
        return "-o"
    if help_flag_in_text(help_text, "--output"):
        return "--output"
    raise ToolInputError("de4dot --help contains neither strict -o nor --output token; refusing guess", "DE4DOT_OUTPUT_SWITCH_UNVERIFIED")


def validate_de4dot_flags(flags: list[str] | None, help_text: str) -> list[str]:
    vals = list(flags or [])
    help_tokens = parse_help_tokens(help_text)
    strict_line_hits: set[str] = set()
    for line in (help_text or "").splitlines():
        for m in re.finditer(r"(?<!\S)(--?[A-Za-z][A-Za-z0-9_-]*)(?=\s|,|\]|=|$)", line):
            strict_line_hits.add(m.group(1))
    allowed_tokens = help_tokens | strict_line_hits
    out: list[str] = []
    for fl in vals:
        if not isinstance(fl, str) or not DE4DOT_FLAG_RE.fullmatch(fl):
            raise ToolInputError(f"de4dot flag fails regex ^-{{1,2}}[A-Za-z][A-Za-z0-9_-]{{0,40}}$: {fl!r}", "INVALID_DE4DOT_FLAG_FORMAT")
        if fl in ("-o", "--output", "--out"):
            raise ToolInputError(f"reserved output flag not allowed via --de4dot-flag: {fl}", "DE4DOT_RESERVED_OUTPUT_FLAG")
        if fl not in allowed_tokens:
            raise ToolInputError(f"requested de4dot flag {fl} not present in help tokens; refusing before run", "DE4DOT_FLAG_NOT_IN_HELP")
        out.append(fl)
    return out


def refuse_in_place_output(input_path: str | Path, output_path: str | Path) -> None:
    if same_ci(input_path, output_path):
        raise ToolInputError("refuse de4dot in-place overwrite output == input", "refuse_in_place_input_overwrite")


def choose_de4dot_asset(releases: Any) -> dict[str, Any]:
    if not isinstance(releases, list):
        raise ToolInputError("GitHub releases API did not return a JSON list", "de4dot_releases_not_list")
    notes: list[str] = []
    candidates: list[tuple[int, int, str, str, dict[str, Any]]] = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        tag = str(rel.get("tag_name", ""))
        if rel.get("draft"):
            notes.append(f"skipped draft release {tag}")
            continue
        for asset in (rel.get("assets") or []):
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name", ""))
            if not name.lower().endswith(".zip"):
                continue
            low = name.lower()
            prio = 0 if "net48" in low else (1 if "win" in low else 2)
            candidates.append((prio, len(name), low, tag, asset))
    if not candidates:
        tags = [str(r.get("tag_name")) for r in releases if isinstance(r, dict)][:10]
        msg = f"no non-draft .zip release asset on {DE4DOT_URL} (release_count={len(releases)}, tags={tags}); official de4dot release binaries are absent"
        raise ToolInputError(msg, "de4dot_official_release_zip_absent")
    candidates.sort(key=lambda row: (row[0], row[1], row[2]))
    prio, _, _, tag, asset = candidates[0]
    return {"tag_name": tag, "asset": asset, "priority": ("net48" if prio == 0 else ("win" if prio == 1 else "zip")), "selection_notes": notes[:10]}


def _zip_entry_bad_reason(info: zipfile.ZipInfo) -> str:
    raw = info.filename
    norm = raw.replace("\\", "/")
    if "\x00" in norm or norm.startswith(("/", "\\")):
        return "zip_entry_absolute_or_nul"
    if PureWindowsPath(raw).drive or (len(norm) > 1 and norm[1] == ":"):
        return "zip_entry_drive_qualified"
    parts = PurePosixPath(norm).parts
    if ".." in parts or any(part == "" for part in norm.strip("/").split("/")):
        return "zip_entry_dot_or_empty_component"
    mode_type = (info.external_attr >> 16) & 0o170000
    if mode_type == 0o120000:
        return "zip_entry_is_symlink"
    if mode_type not in (0, 0o100000, 0o040000):
        return "zip_entry_special_file_mode"
    return ""


def stream_member_to_file(zf: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, budget_remaining: int) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    limit = min(int(info.file_size), max(0, int(budget_remaining)))
    written = 0
    with zf.open(info, mode="r") as src, open(target, "wb") as dst:
        while True:
            want = min(1024 * 1024, max(1, limit - written + 1))
            chunk = src.read(want)
            if not chunk:
                break
            written += len(chunk)
            if written > limit or written > int(info.file_size):
                raise ToolInputError("zip member decompressed byte count exceeds declared/cap budget", "zip_bomb_cap_exceeded")
            dst.write(chunk)
    if written != int(info.file_size):
        raise ToolInputError(f"zip member size mismatch ({written} != {info.file_size})", "zip_entry_size_mismatch")
    return written


def safe_extract_zip(zip_path: Path | str, dest_dir: Path | str, max_files: int = 20000, max_total_bytes: int = 768 * 1024 * 1024) -> dict[str, Any]:
    root = Path(dest_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    count, total = 0, 0
    extracted: list[str] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = list(itertools.islice(zf.infolist(), max_files + 10))
            if len(infos) > max_files:
                raise ToolInputError("zip archive exceeds file count cap", "zip_too_many_entries")
            for info in infos:
                why = _zip_entry_bad_reason(info)
                if why:
                    raise ToolInputError(f"unsafe zip entry {info.filename!r}: {why}", "unsafe_zip_entry")
                norm = info.filename.replace("\\", "/")
                target = (root / norm.rstrip("/")).resolve()
                if not target.is_relative_to(root):
                    raise ToolInputError("zip target escapes destination root", "zip_path_escape")
                if info.is_dir() or norm.endswith("/"):
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                count += 1
                budget = max_total_bytes - total
                if int(info.file_size) > budget:
                    raise ToolInputError("zip total uncompressed budget exceeded", "zip_total_size_cap")
                total += stream_member_to_file(zf, info, target, budget)
                extracted.append(norm)
    except zipfile.BadZipFile as exc:
        raise ToolInputError(f"invalid deflate/zip archive structure: {exc}", "invalid_zip_archive") from exc
    return {"extracted_file_count": count, "uncompressed_bytes": total, "files": sorted(extracted)[:1000], "files_capped_list": len(extracted)}


def download_zip_stream(url: str, dest: Path, max_bytes: int, timeout_s: float = 90.0, opener: Callable[..., Any] | None = None) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise ToolInputError("download asset URL must be HTTPS", "non_https_download_refused")
    op = opener or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": DE4DOT_UA})
    dest.parent.mkdir(parents=True, exist_ok=True)
    h, total, status, final_url = hashlib.sha256(), 0, None, url
    try:
        with op(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl() if hasattr(resp, "geturl") else url
            cl_val = resp.headers.get("Content-Length") if getattr(resp, "headers", None) is not None else None
            if cl_val and int(cl_val) > max_bytes:
                raise ToolInputError(f"Content-Length {cl_val} exceeds archive budget {max_bytes}", "download_size_cap")
            with open(dest, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ToolInputError("streamed download exceeded byte cap", "download_size_cap")
                    h.update(chunk)
                    out.write(chunk)
    except urllib.error.HTTPError as exc:
        raise ToolInputError(f"HTTP {exc.code} downloading release asset", f"http_error_{exc.code}") from exc
    except urllib.error.URLError as exc:
        raise ToolInputError(f"network error downloading release asset: {exc.reason}", "download_network_error") from exc
    if total > max_bytes or total == 0:
        raise ToolInputError(f"downloaded size {total} invalid (0 or above {max_bytes})", "download_size_invalid")
    return {"sha256": h.hexdigest(), "bytes": total, "http_status": status, "final_url": final_url}


def publisher_digest_hex(digest_val: Any) -> str | None:
    if digest_val is None or digest_val == "":
        return None
    if not isinstance(digest_val, str):
        raise ToolInputError("publisher digest field is not string/null", "invalid_publisher_digest")
    s = digest_val.strip()
    if s.lower().startswith("sha256="):
        s = s[7:].strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", s):
        raise ToolInputError("unrecognized publisher digest format (expected sha256 64 hex)", "invalid_publisher_digest")
    return s.lower()


def fetch_releases_payload(opener: Callable[..., Any] | None = None, timeout_s: float = 25.0, url: str = DE4DOT_URL) -> tuple[list[Any], dict[str, Any]]:
    op = opener or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": DE4DOT_UA, "Accept": "application/vnd.github+json"})
    try:
        with op(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            data = bytearray()
            while True:
                chunk = resp.read(262144)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > 8 * 1024 * 1024:
                    raise ToolInputError("GitHub releases JSON exceeded 8 MiB read budget", "release_response_too_large")
    except urllib.error.HTTPError as exc:
        raise ToolInputError(f"GitHub HTTP {exc.code} querying {url}", f"de4dot_releases_http_{exc.code}") from exc
    except urllib.error.URLError as exc:
        raise ToolInputError(f"network probe failure querying {url}: {exc.reason}", "de4dot_releases_network_error") from exc
    try:
        releases = json.loads(bytes(data).decode("utf-8"))
    except ValueError as exc:
        raise ToolInputError("GitHub releases response was not valid UTF-8 JSON", "de4dot_releases_invalid_json") from exc
    meta = {"url": url, "http_status": status, "release_count": len(releases) if isinstance(releases, list) else -1, "non_json_list": not isinstance(releases, list)}
    if not isinstance(releases, list):
        raise ToolInputError(f"GitHub releases endpoint returned JSON non-list type {type(releases).__name__}", "de4dot_releases_not_list")
    meta["tags"] = [str(r.get("tag_name", "")) for r in releases[:20] if isinstance(r, dict)]
    return releases, meta


def run_install_de4dot(
    install_dir: str, cache_root: str, opener: Callable[..., Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    d, r = validate_install_dirs(install_dir, cache_root)
    r.mkdir(parents=True, exist_ok=True)
    run_dir = new_run_dir(r, "de4dot_install")
    api_meta: dict[str, Any] = {}
    try:
        releases, api_meta = fetch_releases_payload(opener=opener)
        chosen = choose_de4dot_asset(releases)
    except ToolInputError as exc:
        atomic_json(run_dir / "de4dot_api_probe.json", dict(api_meta, error_code=exc.code, error_message=str(exc)))
        raise
    asset = chosen["asset"]
    asset_url = need(str(asset.get("browser_download_url", "")), "browser_download_url")
    pub_hex = publisher_digest_hex(asset.get("digest"))
    expected_size = asset.get("size")
    if isinstance(expected_size, int) and expected_size > MAX_DE4DOT_ZIP_BYTES:
        raise ToolInputError(f"asset size {expected_size} above 300 MiB cap", "de4dot_asset_oversize")
    safe_leaf = re.sub(r"[^A-Za-z0-9._-]+", "_", str(asset.get("name", "de4dot.zip")))[:120]
    zip_path = run_dir / "downloads" / f"{sanitize_stem_name(chosen['tag_name'], 32)}_{safe_leaf}"
    dl = download_zip_stream(asset_url, zip_path, MAX_DE4DOT_ZIP_BYTES, opener=opener)
    if pub_hex is not None and dl["sha256"].lower() != pub_hex:
        raise ToolInputError("downloaded zip sha256 does not match GitHub publisher digest", "download_sha256_digest_mismatch")
    extract_dir = ensure_safe_out_dir(d)
    ex = safe_extract_zip(zip_path, extract_dir)
    idx_p = run_dir / "extract_manifest.json"
    atomic_json(idx_p, dict(ex, archive_url=asset_url, archive_sha256=dl["sha256"], archive_bytes=dl["bytes"]))
    all_exes = [p for p in itertools.islice(extract_dir.rglob("*"), 30000) if p.is_file() and p.name.lower() == "de4dot.exe"]
    all_exes.sort(key=lambda p: (len(p.parts), str(p).lower()))
    exe = all_exes[0] if all_exes else None
    help_run = None
    reasons: list[str] = []
    if exe is not None:
        hdir = run_dir / "help_cwd"
        hdir.mkdir(parents=True, exist_ok=True)
        help_run = run_bounded([str(exe), "--help"], hdir, run_dir / "de4dot_help_stdout.log", run_dir / "de4dot_help_stderr.log", 15.0, skip_heavy_lock=True)
    else:
        reasons.append("de4dot_exe_not_found_after_unpack")
    extra_self = [(exe, "de4dot_exe"), (zip_path, "downloaded_release_zip")] if exe else [(zip_path, "downloaded_release_zip")]
    argv_base = ["de4dot_release_bundle", asset_url, str(zip_path)]
    return _finish_install_de4dot_res(
        run_dir, help_run, zip_path, idx_p, extra_self, api_meta, pub_hex, dl, chosen, exe, reasons, d, r, argv_base,
    )


def _finish_install_de4dot_res(
    run_dir: Path, help_run: dict[str, Any] | None, zip_path: Path, idx_p: Path,
    extra_self: list[tuple[Path, str]], api_meta: dict[str, Any], pub_hex: str | None, dl: dict[str, Any],
    chosen: dict[str, Any], exe: Path | None, reasons: list[str], d_in: Path, r_root: Path, argv_base: list[str],
) -> tuple[int, dict[str, Any]]:
    mrun = help_run if help_run else {
        "argv": argv_base, "returncode": 0 if exe is not None else 1, "timed_out": False, "duration_s": 0.0, "stdout_path": str(idx_p), "stderr_path": str(idx_p)
    }
    arts = [(idx_p, "extract_manifest"), (zip_path, "downloaded_zip")] if zip_path.is_file() else [(idx_p, "extract_manifest")]
    rruns = [help_run] if help_run else []
    cov_c = cov("proven" if pub_hex else "observed", "downloaded zip sha256 recorded and publisher digest verified when GitHub supplied digest field; archive entries sanitized")
    rc, res = finish_run_common("install-de4dot", run_dir, mrun, rruns, arts, extra_self, {}, dict(chosen, tags=api_meta.get("tags")), cov_c, reasons, argv_base)
    res.update({
        "tag_name": chosen["tag_name"], "asset_name": chosen["asset"].get("name"), "archive_url": asset_url_for(chosen),
        "archive_sha256": dl["sha256"], "archive_bytes": dl["bytes"], "publisher_digest": pub_hex,
        "publisher_digest_verified": pub_hex is not None, "install_root": str(d_in), "cache_root": str(r_root),
        "de4dot_exe": str(exe) if exe else None, "de4dot_exe_sha256": safe_hash(exe)[0] if exe else None,
        "install_dir": str(d_in),
    })
    return rc, res


def asset_url_for(chosen: dict[str, Any]) -> str:
    return str(chosen["asset"].get("browser_download_url", ""))


def run_de4dot_compare(
    in_before: Path, in_after: Path, out_dir: Path, helper_prefix_json: str | None, cache_root: Path, dotnet_exe: str, env_extra: dict[str, str],
) -> tuple[dict[str, Any], list[tuple[Path, str]], list[str], list[dict[str, Any]]]:
    if helper_prefix_json:
        pfx = command_prefix_strings(parse_inline_json(helper_prefix_json, "compare helper prefix json"), "compare helper prefix json")
        build_runs: list[dict[str, Any]] = []
    else:
        b = ensure_dnlib_helper(cache_root, dotnet=dotnet_exe, log_dir=out_dir)
        if not b["ok"]:
            return {}, [], ["compare_helper_build_failed"], ([b["build_run"]] if b.get("build_run") else [])
        pfx = command_prefix(dotnet_exe) + [b["helper_dll_path"]]
        build_runs = ([b["build_run"]] if b.get("build_run") else [])
    work = out_dir / "compare_meta_work"
    work.mkdir(parents=True, exist_ok=True)
    objs, runs, errs = [], list(build_runs), []
    for idx, label_tuple in enumerate((("before", in_before), ("after", in_after))):
        nm, p = label_tuple
        target = work / f"{nm}_inspect.json"
        rr = run_bounded(pfx + [str(p), str(target), "5000"], work, work / f"{nm}_stdout.log", work / f"{nm}_stderr.log", 60.0, env_extra)
        runs.append(rr)
        obj, je = load_json(target, MAX_JSON_BYTES, f"{nm}_inspect_json")
        errs.extend(je)
        errs.extend(validate_dnlib_result(obj) if obj is not None else [])
        objs.append(obj or {})
    rect: dict[str, Any] = {"ok": len(errs) == 0, "note": "raw numeric delta statistics only; deltas and byte sizes never alone prove obfuscation removed", "library_movement_not_inferred_from_size_alone": True}
    for field in ("type_count", "non_module_type_count", "method_count", "field_count"):
        vb = int(objs[0].get(field) or 0)
        va = int(objs[1].get(field) or 0)
        rect[f"{field}_before"], rect[f"{field}_after"], rect[f"{field}_delta"] = vb, va, (va - vb)
    summary_p = out_dir / "metadata_compare.json"
    atomic_json(summary_p, rect)
    return rect, [(summary_p, "metadata_compare_json")], (errs if errs else []), runs


def _resolve_d4_out_path(run_dir: Path, src: Path, output_path_override: str | None) -> Path:
    if output_path_override is None:
        ext = src.suffix if src.suffix else ".dll"
        return (run_dir / "outputs" / f"{src.stem}.de4dot{ext}").resolve()
    cand_p = Path(output_path_override)
    refuse_in_place_output(src, cand_p)
    cand = cand_p.resolve()
    if not cand.is_relative_to(run_dir.resolve()):
        raise ToolInputError("explicit --output-path must be inside the tool-owned per-run directory tree", "output_path_outside_run_root")
    if same_ci(src, cand):
        raise ToolInputError("refuse_in_place_input_overwrite", "refuse_in_place_input_overwrite")
    return cand


def run_deobfuscate_core(
    input_path: str, out_root: str, de4dot_exe: str | None = None, command_json: str | None = None,
    de4dot_flags: list[str] | None = None, allow_identical_output: bool = False, compare_metadata: bool = False,
    compare_helper_prefix_json: str | None = None, output_path_override: str | None = None, dotnet_exe: str = "dotnet",
    cache_root: str | None = None, timeout_s: float = 180.0, base_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    src = existing(input_path, "--input assembly")
    in_sha, in_size = safe_hash(src)
    out_res = ensure_safe_out_dir(out_root, base_dir)
    timeout_s = bfloat(timeout_s, 0.2, 900.0, "deobfuscate timeout_s")
    if command_json:
        prefix = command_prefix_strings(parse_inline_json(command_json, "--de4dot-command-json"), "--de4dot-command-json")
    else:
        prefix = command_prefix(need(de4dot_exe, "--de4dot-exe"))
    if output_path_override:
        refuse_in_place_output(src, Path(output_path_override))
    out_res.mkdir(parents=True, exist_ok=True)
    run_dir = new_run_dir(out_res, "de4dot_run")
    out_path = _resolve_d4_out_path(run_dir, src, output_path_override)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    hdir = run_dir / "help_cwd"
    hdir.mkdir(parents=True, exist_ok=True)
    hr = run_bounded(prefix + ["--help"], hdir, run_dir / "de4dot_help_stdout.log", run_dir / "de4dot_help_stderr.log", 15.0, skip_heavy_lock=True)
    htext = log_text(Path(hr["stdout_path"])) + "\n" + log_text(Path(hr["stderr_path"]))
    return _run_deob_after_help(input_path, src, in_sha, in_size, run_dir, prefix, htext, hr, out_path, de4dot_flags or [], allow_identical_output, compare_metadata, compare_helper_prefix_json, dotnet_exe, cache_root, out_res, timeout_s)


def _run_deob_after_help(
    src_orig_str: str, src: Path, in_sha: str, in_size: int, run_dir: Path, prefix: list[str], htext: str,
    hr: dict[str, Any], out_path: Path, flag_opts: list[str], allow_identical: bool, compare_metadata: bool,
    cmp_prefix: str | None, dotnet_exe: str, cache_root_raw: str | None, out_res: Path, timeout_s: float,
) -> tuple[int, dict[str, Any]]:
    _ = src_orig_str, in_size
    if hr.get("timed_out") or hr.get("deferred_reason") or not htext.strip():
        reasons = ["de4dot_help_probe_failed_or_empty"]
        rr_fake = dict(hr, argv=prefix + ["--help"])
        return finish_run_common("deobfuscate", run_dir, rr_fake, [hr], run_logs([hr]), [], {}, {}, cov("unproven_partial", "pre-run help unavailable"), reasons, prefix + ["--help"])
    oswitch = select_de4dot_output_switch(htext)
    vflags = validate_de4dot_flags(flag_opts, htext)
    refuse_in_place_output(src, out_path)
    argv = prefix + vflags + [oswitch, str(out_path), str(src)]
    rr = run_bounded(argv, run_dir, run_dir / "de4dot_stdout.log", run_dir / "de4dot_stderr.log", timeout_s)
    reasons = run_wo_reasons(rr, "de4dot")
    pe_after: dict[str, Any] = {}
    sha_changed = False
    if out_path.is_file() and not same_ci(out_path, src):
        pe_after = verify_pe_clr_section(out_path)
        if not (pe_after.get("is_clr") and pe_after.get("bsjb_ok")):
            reasons.append("output_pe_clr_metadata_not_valid")
        out_sha, _ = safe_hash(out_path)
        sha_changed = out_sha != in_sha
        if not sha_changed and not allow_identical:
            reasons.append("output_sha256_identical_to_input_without_allow_identical_output")
    else:
        reasons.append("output_missing_or_same_file_as_input")
    extra: dict[str, Any] = {"sha_changed": sha_changed, "output_sha256": safe_hash(out_path)[0] if out_path.is_file() else None, "output_pe_clr": pe_after, "output_switch_used": oswitch, "verified_flags": vflags}
    arts = [(out_path, "deobfuscated_output")] if out_path.is_file() else []
    runs = [hr, rr]
    if compare_metadata and out_path.is_file() and not same_ci(out_path, src):
        c_cache = ensure_safe_out_dir(cache_root_raw) if cache_root_raw else ensure_safe_out_dir(run_dir / "dnlib_cmp_cache")
        c_env = dotnet_env(c_cache)
        c_res, c_art, c_err, c_runs = run_de4dot_compare(src, out_path, run_dir, cmp_prefix, c_cache, dotnet_exe, c_env)
        extra["metadata_compare"] = c_res
        arts.extend(c_art)
        runs.extend(c_runs)
        if c_err:
            reasons.extend([f"compare_metadata:{x}" for x in c_err])
    track = {"input": (src, in_sha)}
    cov_obj = cov("proven" if not reasons else "unproven_partial", "de4dot external wrapper verification checks distinct output path, unchanged input SHA-256 and valid PE CLR BSJB metadata root; crypto-meaning not blindly inferred from size")
    rc, res = finish_run_common("deobfuscate", run_dir, rr, runs, arts, [], track, extra, cov_obj, reasons, argv)
    res.update({"output_path": str(out_path) if out_path.is_file() else None, "output_exists": out_path.is_file(), "sha_changed": sha_changed, "allow_identical_output": allow_identical})
    if "metadata_compare" in extra:
        res["metadata_compare"] = extra["metadata_compare"]
    return rc, res


def artifact_info_of(p_str: str | None) -> dict[str, Any]:
    if not p_str:
        return {"path": None, "exists": False, "sha256": None, "bytes": 0}
    p = Path(p_str)
    sh, nb = safe_hash(p) if p.is_file() else (None, 0)
    return {"path": str(p), "exists": p.is_file(), "sha256": sh, "bytes": nb, "executable_or_script": p.name.lower()}


def run_status_core(args: Any) -> tuple[int, dict[str, Any]]:
    candidates = {
        "dotnet": args.dotnet_exe or shutil.which("dotnet") or r"C:\Program Files\dotnet\dotnet.exe",
        "ilspycmd": args.ilspycmd_exe or shutil.which("ilspycmd"),
        "de4dot": args.de4dot_exe or shutil.which("de4dot"),
    }
    tp_info = {}
    if args.tool_path:
        tp = Path(args.tool_path)
        tp_info["given_tool_path"] = str(tp)
        tp_info["ilspycmd_binary_in_dir"] = artifact_info_of(str(find_ilspycmd_binary(tp)) if find_ilspycmd_binary(tp) else None)
    cache_scan = []
    if args.cache_root:
        cr = Path(args.cache_root)
        if cr.is_dir():
            cache_scan = [norm_path_safe_local(x.name) for x in itertools.islice(cr.glob("dnlib_build_*"), 200) if (x / "MredDnlibInspector.dll").is_file()]
    res = {
        "status": "pass", "ok": True, "components": {k: artifact_info_of(str(v)) if v else artifact_info_of(None) for k, v in candidates.items()},
        "tool_path_lookup": tp_info, "dnlib_helper_builds_found": cache_scan,
        "coverage": cov("proven", "filesystem existence checks and streaming SHA-256 hashing only; status never fails when tools are absent"),
    }
    return 0, res


def norm_path_safe_local(s: str) -> str:
    return str(s)


def run_plan_core(args: Any) -> tuple[int, dict[str, Any]]:
    mode = need(args.mode, "--mode")
    if mode == "install-ilspycmd":
        res = build_install_ilspy_plan(need(args.install_dir, "--install-dir"), need(args.cache_root, "--cache-root"), args.dotnet_exe or "dotnet", bool(args.upgrade), args.version)
        return 0, {"status": "pass", "ok": True, "plan_kind": mode, **res}
    if mode == "decompile":
        if args.help_text_override is not None:
            ht = args.help_text_override
        else:
            ht = "  -p, --project\n  -o, --output <directory>\n  -t, --type <type-name>\n"
        asm = str(Path(need(args.input, "--input")).resolve())
        out_root = str(Path(need(args.out, "--out")).resolve()) if args.out else str(Path.cwd() / "plan_out_non_written")
        argv = build_ilspy_argv(ht, args.ilspycmd_exe or "ilspycmd", asm, out_root, args.type)
        return 0, {"status": "pass", "ok": True, "plan_kind": mode, "argv": argv, "planned_only_no_files_written": True, "coverage": cov("observed", "pure argv formatting from help model")}
    if mode == "deobfuscate":
        inp = str(Path(need(args.input, "--input")).resolve())
        out_root = ensure_safe_out_dir(need(args.out, "--out"), args.base_dir)
        intended = (Path(need(args.output_path, "--output-path")).resolve() if args.output_path else (out_root / f"planned_{Path(inp).name}")).resolve()
        refuse_in_place_output(inp, intended)
        pfx = command_prefix_strings(parse_inline_json(args.de4dot_command_json, "--de4dot-command-json"), "--de4dot-command-json")[0:0] if args.de4dot_command_json else command_prefix(need(args.de4dot_exe, "--de4dot-exe"))
        flags_out_required = args.de4dot_command_json
        _ = flags_out_required
        ht = args.help_text_override or "  -o, --output FILE   output\n"
        oswitch = select_de4dot_output_switch(ht)
        vflags = validate_de4dot_flags(args.de4dot_flag or [], ht)
        argv = pfx + vflags + [oswitch, str(intended), inp]
        return 0, {"status": "pass", "ok": True, "plan_kind": mode, "argv": argv, "note": "argv uses parsed help_tokens in real run; strict flags validated here against help model", "will_execute_now": False, "coverage": cov("observed", "pure plan only")}
    raise ToolInputError(f"unsupported plan mode {mode!r}", "UNKNOWN_PLAN_MODE")


def _make_sample_pe_bytes(plus: bool = True, pure_clr: bool = True) -> bytes:
    b = bytearray(0x600)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\x00\x00"
    osz = 0xF0 if plus else 0xE0
    struct.pack_into("<H", b, 0x84, 0x8664 if plus else 0x14C)
    struct.pack_into("<H", b, 0x86, 2)
    struct.pack_into("<H", b, 0x94, osz)
    op = 0x98
    struct.pack_into("<H", b, op, 0x20B if plus else 0x10B)
    dd = op + (112 if plus else 96)
    if pure_clr:
        struct.pack_into("<II", b, dd + 14 * 8, 0x3000, 72)
    s1, s2 = op + osz, op + osz + 40
    b[s1 : s1 + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", b, s1 + 8, 0x200, 0x2000, 0x200, 0x200)
    b[s2 : s2 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", b, s2 + 8, 0x200, 0x3000, 0x200, 0x400)
    struct.pack_into("<IHHII", b, 0x400, 0x48, 2, 5, 0x3100, 0x80)
    b[0x500:0x504] = b"BSJB"
    vs = b"v4.0.30319\x00"
    struct.pack_into("<I", b, 0x50C, len(vs))
    b[0x510 : 0x510 + len(vs)] = vs
    return bytes(b[:0x600])


def run_self_test_pure() -> list[str]:
    checks: list[tuple[str, bool]] = []
    pe32p = verify_pe_clr_bytes(_make_sample_pe_bytes(True, True))
    checks.append(("pe32plus_clr_bsjb_in_memory", pe32p["valid_pe"] and pe32p["is_clr"] and pe32p["bsjb_ok"] and pe32p["machine_hex"] == "0x8664"))
    pe32 = verify_pe_clr_bytes(_make_sample_pe_bytes(False, True))
    checks.append(("pe32_clr_bsjb_in_memory", pe32["valid_pe"] and pe32["is_clr"] and pe32["machine_hex"] == "0x014C"))
    nonc = verify_pe_clr_bytes(_make_sample_pe_bytes(True, False))
    checks.append(("non_clr_clean_pe", nonc["valid_pe"] and not nonc["is_clr"] and nonc["structural_errors"] == []))
    wrong = bytearray(_make_sample_pe_bytes(True, True))
    wrong[0x500] = ord("X")
    wres = verify_pe_clr_bytes(bytes(wrong))
    checks.append(("bad_metadata_signature_detected", wres["is_clr"] and not wres["bsjb_ok"] and len(wres["structural_errors"]) > 0))
    checks.append(("ilspy_whole_strict_help", build_ilspy_argv("-p, --project\n-o, --output <dir>", "ilspycmd", "in.dll", "outdir") == ["ilspycmd", "-p", "-o", "outdir", "in.dll"]))
    checks.append(("ilspy_single_stdout_mode", build_ilspy_argv("-t, --type", "ilspycmd", "in.dll", "ignored", "N.C") == ["ilspycmd", "-t", "N.C", "in.dll"]))
    checks.append(("strict_help_avoids_substring_prefix", not help_flag_in_text("  --output <dir>", "-o") and help_flag_in_text("  --output <dir>", "--output")))
    checks.append(("de4dot_switch_prefers_dash_o", select_de4dot_output_switch("  -o, --output <file>") == "-o" and select_de4dot_output_switch("  --output <file>") == "--output"))
    checks.append(("de4dot_flag_valid_known", validate_de4dot_flags(["--verbose"], "  --verbose   show logs") == ["--verbose"]))
    checks.append(("heavy_predicate_distinguishes_py_fake", not is_heavy_real_binary(["python.exe", "-B", "fake.py"]) and is_heavy_real_binary(["dotnet.exe", "build"])))
    checks.append(("env_merge_casefold_single_entry", list(merge_env({"Path": "x", "keep": "y"}, {"DOTNET_NOLOGO": "1", "dotnet_nologo": "2"}).keys()).count("DOTNET_NOLOGO") == 1))
    checks.append(("null_safe_decode_wide_bytes", "abc" in decode_bytes("abc\x00".encode("utf-16-le")) and decode_bytes(b"plain text") == "plain text"))
    checks.append(("tool_list_json_parser", list_parse_dotools("Package Id Version Commands\nilspycmd 9.1.0 ilspycmd")[0]["version"] == "9.1.0"))
    checks.append(("publisher_digest_prefix_parsing", publisher_digest_hex("SHA256=" + "a" * 64) == "a" * 64 and publisher_digest_hex(None) is None))
    checks.append(("safe_rel_path_normalization", norm_receipt_path("logs/a.log") == "logs/a.log" and PurePosixPath("..") != PurePosixPath("logs")))
    failed = [n for n, ok_i in checks if not ok_i]
    if failed:
        raise ValueError("self-test failed checks: " + ", ".join(failed))
    return [n for n, _ in checks]


def build_cli_parser() -> StrictArgumentParser:
    p = StrictArgumentParser(prog=TOOL_FILE, description=__doc__)
    sub = p.add_subparsers(dest="command", required=True, parser_class=StrictArgumentParser)
    s = sub.add_parser("status", help="probe dotnet, ilspycmd, de4dot and dnlib cache paths without failure")
    s.add_argument("--dotnet-exe"), s.add_argument("--ilspycmd-exe"), s.add_argument("--de4dot-exe"), s.add_argument("--tool-path"), s.add_argument("--cache-root")
    pl = sub.add_parser("plan", help="pure plan generation without executing child processes")
    pl.add_argument("--mode", required=True, choices=["install-ilspycmd", "decompile", "deobfuscate"])
    for n, default, typ in [
        ("--install-dir", None, None), ("--cache-root", None, None), ("--dotnet-exe", None, None), ("--version", None, None),
        ("--input", None, None), ("--out", None, None), ("--ilspycmd-exe", None, None), ("--type", None, None),
        ("--help-text-override", None, None), ("--de4dot-exe", None, None), ("--de4dot-command-json", None, None),
        ("--output-path", None, None), ("--base-dir", None, None),
    ]:
        pl.add_argument(n, default=default, type=typ)
    pl.add_argument("--upgrade", action="store_true")
    pl.add_argument("--de4dot-flag", action="append", default=[])
    ins = sub.add_parser("install-ilspycmd", help="install ilspycmd via dotnet tool install --tool-path (bounded)")
    ins.add_argument("--install-dir"), ins.add_argument("--cache-root"), ins.add_argument("--dotnet-exe", default="dotnet")
    ins.add_argument("--upgrade", action="store_true"), ins.add_argument("--version"), ins.add_argument("--timeout-s", type=float, default=300.0)
    q = sub.add_parser("inspect", help="run pure dnlib metadata helper on .NET assembly")
    q.add_argument("--input"), q.add_argument("--out"), q.add_argument("--base-dir"), q.add_argument("--max-types", type=int, default=200)
    q.add_argument("--max-methods-per-type", type=int, default=8), q.add_argument("--dotnet-exe", default="dotnet")
    q.add_argument("--cache-root"), q.add_argument("--helper-command-prefix-json"), q.add_argument("--helper-dll-path")
    q.add_argument("--dnlib-version", default="4.5.0"), q.add_argument("--timeout-s", type=float, default=90.0)
    d = sub.add_parser("decompile", help="decompile via ilspycmd verified -p/-o or single -t stdout mode")
    d.add_argument("--input"), d.add_argument("--out"), d.add_argument("--base-dir"), d.add_argument("--ilspycmd-exe")
    d.add_argument("--ilspycmd-command-json"), d.add_argument("--type"), d.add_argument("--timeout-s", type=float, default=120.0)
    di = sub.add_parser("install-de4dot", help="download official GitHub de4dot .zip release when available (safe zip extraction)")
    di.add_argument("--install-dir"), di.add_argument("--cache-root")
    dob = sub.add_parser("deobfuscate", help="wrap de4dot with strict output/flag/help/CLR/input-integrity verification")
    dob.add_argument("--input"), dob.add_argument("--out"), dob.add_argument("--base-dir"), dob.add_argument("--de4dot-exe")
    dob.add_argument("--de4dot-command-json"), dob.add_argument("--de4dot-flag", action="append", default=[])
    dob.add_argument("--allow-identical-output", action="store_true"), dob.add_argument("--compare-metadata", action="store_true")
    dob.add_argument("--compare-helper-prefix-json"), dob.add_argument("--output-path"), dob.add_argument("--dotnet-exe", default="dotnet")
    dob.add_argument("--cache-root"), dob.add_argument("--timeout-s", type=float, default=180.0)
    v = sub.add_parser("verify", help="verify self-hash, relative path safety and artifact sha/size on disk")
    v.add_argument("--receipt")
    return p


def _err_payload(exc: BaseException, code: str) -> dict[str, Any]:
    msg = str(exc).replace("\x00", "")[:1000] or type(exc).__name__
    return {"status": "error", "ok": False, "error_code": code, "message": msg, "error_type": type(exc).__name__}


def dispatch(ns: Any) -> tuple[int, dict[str, Any]]:
    c = ns.command
    if c == "status":
        return run_status_core(ns)
    if c == "plan":
        return run_plan_core(ns)
    if c == "install-ilspycmd":
        return run_install_ilspycmd(need(ns.install_dir, "--install-dir"), need(ns.cache_root, "--cache-root"), ns.dotnet_exe or "dotnet", bool(ns.upgrade), ns.version, ns.timeout_s)
    if c == "inspect":
        return run_inspect_core(
            need(ns.input, "--input"), need(ns.out, "--out"), ns.max_types, ns.max_methods_per_type,
            ns.dotnet_exe or "dotnet", ns.cache_root, ns.helper_command_prefix_json, ns.helper_dll_path,
            ns.dnlib_version or "4.5.0", ns.timeout_s, ns.base_dir,
        )
    if c == "decompile":
        return run_decompile_core(need(ns.input, "--input"), need(ns.out, "--out"), ns.ilspycmd_exe, ns.type, ns.ilspycmd_command_json, ns.timeout_s, ns.base_dir)
    if c == "install-de4dot":
        return run_install_de4dot(need(ns.install_dir, "--install-dir"), need(ns.cache_root, "--cache-root"))
    if c == "deobfuscate":
        return run_deobfuscate_core(
            need(ns.input, "--input"), need(ns.out, "--out"), ns.de4dot_exe, ns.de4dot_command_json,
            ns.de4dot_flag, bool(ns.allow_identical_output), bool(ns.compare_metadata), ns.compare_helper_prefix_json,
            ns.output_path, ns.dotnet_exe or "dotnet", ns.cache_root, ns.timeout_s, ns.base_dir,
        )
    if c == "verify":
        return verify_receipt_core(need(ns.receipt, "--receipt"))
    raise ToolInputError(f"unknown subcommand {c}", "UNKNOWN_SUBCOMMAND")


def normalize_de4_flag_cli_args(argv: list[str]) -> list[str]:
    """Allow --de4dot-flag --flag-name (values starting with '-') without argparse swallowing flags."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == "--de4dot-flag" and i + 1 < len(argv) and argv[i + 1] != "":
            out.append(f"--de4dot-flag={argv[i + 1]}")
            i += 2
            continue
        out.append(argv[i])
        i += 1
    return out


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:]) if argv is None else list(argv)
    stdout = sys.stdout
    if "--self-test" in args:
        try:
            names = run_self_test_pure()
            out = {"status": "pass", "ok": True, "count": len(names), "passed": len(names), "failed": 0, "checks": names}
            stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=True) + "\n")
            return 0
        except Exception as exc:
            out = {"status": "fail", "ok": False, "count": 1, "passed": 0, "failed": 1, "error": str(exc)[:200]}
            stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=True) + "\n")
            return 1
    try:
        ns = build_cli_parser().parse_args(normalize_de4_flag_cli_args(args))
        rc, payload = dispatch(ns)
        stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=True, default=str) + "\n")
        return int(rc)
    except SystemExit as exc:
        raise exc
    except ToolInputError as exc:
        stdout.write(json.dumps(_err_payload(exc, exc.code), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except json.JSONDecodeError as exc:
        stdout.write(json.dumps(_err_payload(exc, "INVALID_JSON"), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except OSError as exc:
        stdout.write(json.dumps(_err_payload(exc, "OS_INPUT_IO_ERROR"), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except ValueError as exc:
        code = getattr(exc, "code", "VALUE_INPUT_ERROR")
        stdout.write(json.dumps(_err_payload(exc, str(code)), separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    except Exception as exc:
        payload = {
            "status": "fail", "ok": False, "error_code": "unexpected_runtime_failure",
            "message": str(exc)[:800], "error_type": type(exc).__name__,
        }
        stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())


