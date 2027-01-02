#!/usr/bin/env python3
"""WinDbg Time Travel Debugging launch/attach wrapper plus windbg-tool CLI and MCP stdio client.

Pure Python stdlib only: list-argv execution (never shell interpolation), bounded helper
timeouts with exact spawned-PID-tree cleanup, fresh per-run directories with canonical
self-hashed relative receipts, streamed archive sanitation, portable TTD staging outside
WindowsApps, and shared heavy-tool memory-commit safety locking.
"""

from __future__ import annotations

import argparse
from collections import deque
import ctypes
from ctypes import wintypes
import glob
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

TOOL_NAME = "ReTtdTrace"
TOOL_VERSION = "1.0.0"
CHUNK_BYTES = 1024 * 1024
MAX_LOG_DECODE_BYTES = 8 * 1024 * 1024
MAX_ZIP_MEMBER_BYTES = 400 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_MSIX_COMPRESSED_BYTES = 600 * 1024 * 1024
MAX_WT_DOWNLOAD_BYTES = 512 * 1024 * 1024
MAX_ZIP_MEMBERS = 20000
MCP_MAX_FRAME_BYTES = 16 * 1024 * 1024
MCP_MAX_LINE_BYTES = 4 * 1024 * 1024
PINNED_WT_REPO = "Devolutions/windbg-tool"
PINNED_WT_TAG = "v0.4.0"
PINNED_WT_ASSET_NAME = "windbg-tool-x64.zip"
PINNED_WT_URL = "https://github.com/Devolutions/windbg-tool/releases/download/v0.4.0/windbg-tool-x64.zip"
PINNED_WT_SIZE = 14711160
PINNED_WT_SHA256 = "303bd4bc81357fa258362b2d2bb4073d91e414b6d1535bd09644b16ab39f8f12"
DEFAULT_HEAVY_LOCK_DIR = Path(os.environ.get("MRED_HEAVY_LOCK_DIR") or os.path.join(os.environ.get("TEMP") or os.environ.get("TMP") or ".", "mred_heavy_tool_step.lock"))
HEAVY_EXE_BASENAMES = frozenset({"ttd.exe", "ttdanalyze.exe", "windbg-tool.exe"})
ROOT_COMMAND_CANDIDATES = ("trace", "open", "session", "mcp", "server", "serve", "run", "replay", "exec", "command", "debug")
TTD_KNOWN_FLAGS = ("-acceptEula", "-help", "-launch", "-attach", "-out", "-maxFile", "-ring", "-maxMB", "-numVCpu", "-noUI", "-timestampFileName", "-module", "-wait", "-stop")
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,120}$")
PID_RE = re.compile(r"\bPID\s*[:=]\s*(\d+)", re.I)
TRACE_LINE_RE = re.compile(r"(?:trace\s+(?:file|written(?:\s+to)?)|\.run)([^\r\n]{0,220})", re.I)
RUN_PATH_RE = re.compile(r"[A-Za-z]:[^\s\"'<>\r\n]+\.run|[^\s\"'<>\r\n]+\.run", re.I)
TRACE_CTX_RE = re.compile(r"(?:trace\s+file|dumped\s+to)\s*[:=]?\s+([^\r\n]+?\.run)", re.I)
POSITION_RE = re.compile(r"\bposition\b[^\r\n]{0,80}", re.I)
MSIX_LINK_RE = re.compile(r"https://[^\"'\s<>]+\.(?:msixbundle|appxbundle|msix|appx)", re.I)


class ToolInputError(Exception):
    def __init__(self, message, category="cli", error_code=None, extra=None):
        super().__init__(message)
        self.message, self.category = str(message), str(category)
        auto = self.message if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,80}", self.message) else None
        self.error_code = error_code or auto or self.category
        self.extra = dict(extra) if isinstance(extra, dict) else {}


class ToolArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ToolInputError(message, category="cli", error_code="cli_invalid_arguments")


class ArchiveSecurityError(ValueError):
    """Dangerous archive member name, type, size, ratio, or collision."""


class DownloadLimitError(RuntimeError):
    """Download stream exceeded its byte cap."""


def child_env(extra=None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    for k, v in (extra or {}).items():
        env[str(k)] = str(v)
    return env


def no_window_flags():
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0))


def resolve_program_command(exe_path_str):
    s = str(exe_path_str)
    return [str(sys.executable), "-B", s] if s.lower().endswith(".py") else [s]


def _is_under(child, parent):
    try:
        c, p = os.path.commonpath([str(Path(child).resolve()), str(Path(parent).resolve())]), str(Path(parent).resolve())
        if os.name == "nt":
            return c.lower() == p.lower()
        return c == p
    except (ValueError, OSError):
        return False


def _is_under_noralias(child, parent):
    try:
        c = os.path.normcase(str(Path(child).resolve()))
        p = os.path.normcase(str(Path(parent).resolve()))
        return os.path.normcase(os.path.commonpath([c, p])) == p
    except (ValueError, OSError):
        return False


def _unlink_quiet(path):
    try:
        os.unlink(str(path))
        return True
    except OSError:
        return False


def ensure_safe_out_dir(path, work_root=None):
    raw = str(path)
    if not raw or "\x00" in raw:
        raise ToolInputError("out_dir_invalid_text", error_code="unsafe_out_dir")
    resolved = Path(raw).expanduser().resolve()
    if work_root is not None and not _is_under_noralias(resolved, Path(str(work_root)).expanduser().resolve()):
        raise ToolInputError("out_dir_outside_work_root", error_code="unsafe_out_dir")
    roots = ("C:/Windows", "C:/Program Files", "C:/Program Files (x86)", str(Path(__file__).resolve().parents[1]))
    if any(_is_under_noralias(resolved, Path(r)) for r in roots):
        raise ToolInputError("out_dir_forbidden_system_or_workbench_prefix", error_code="unsafe_out_dir")
    for part in [s.lower() for s in resolved.parts]:
        if part in (".git", ".omp", "lab"):
            raise ToolInputError("out_dir_forbidden_directory_component", error_code="unsafe_out_dir")
    if _is_under_noralias(resolved, Path(__file__).resolve().parent):
        raise ToolInputError("out_dir_inside_module_directory", error_code="unsafe_out_dir")
    if resolved == Path(resolved.anchor):
        raise ToolInputError("out_dir_is_filesystem_root", error_code="unsafe_out_dir")
    return resolved


def hash_file_sha256(path, chunk_size=CHUNK_BYTES):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def is_safe_relative_path(rel):
    if not isinstance(rel, str) or not rel or "\x00" in rel or ":" in rel or rel.startswith(("/", "\\")):
        return False
    norm = rel.replace("\\", "/")
    if any(part in ("", ".", "..") for part in norm.split("/")) or ".." in Path(rel).parts:
        return False
    p, wp = Path(rel), PureWindowsPath(rel)
    return not (p.is_absolute() or bool(p.drive) or wp.is_absolute() or bool(wp.drive))


def canonical_receipt_sha256(receipt_without_sha):
    text = json.dumps(receipt_without_sha, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (path.name + f".tmp.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        data = json.dumps(obj, ensure_ascii=False, sort_keys=False, indent=2).encode("utf-8") + b"\n"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(str(tmp), str(path))
    finally:
        if tmp.exists():
            _unlink_quiet(tmp)


def _load_json_quiet(path):
    try:
        p = Path(path)
        if p.is_file() and p.stat().st_size <= 16 * 1024 * 1024:
            obj = json.loads(p.read_text(encoding="utf-8"))
            return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    return {}


def artifact_entries(run_dir, rel_names):
    run_dir, out = Path(run_dir), {}
    for r in rel_names:
        p = run_dir / r
        if p.is_file():
            out[str(r).replace("\\", "/")] = {"bytes": int(p.stat().st_size), "sha256": hash_file_sha256(p)}
    return out


def finish_run_receipt(run_dir, core, artifact_rels):
    rec = dict(core)
    rec["artifacts"] = artifact_entries(run_dir, artifact_rels)
    rec["receipt_sha256"] = canonical_receipt_sha256(rec)
    atomic_write_json(Path(run_dir) / "receipt.json", rec)
    return rec


def fresh_run_dir(out_root, prefix="run"):
    out_root = Path(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    for _ in range(50):
        candidate = out_root / f"{prefix}_{stamp}_{secrets.token_hex(4)}"
        try:
            candidate.mkdir(parents=False, exist_ok=False)
            return candidate
        except FileExistsError:
            continue
    raise OSError("could_not_create_unique_fresh_run_dir")


def _bound_paths(args):
    raw_out = getattr(args, "out", None) or str(Path(tempfile.gettempdir()) / "mini_red_ttd_runs")
    work_root = getattr(args, "work_root", None)
    out_root = ensure_safe_out_dir(raw_out, work_root=work_root)
    out_root.mkdir(parents=True, exist_ok=True)
    c_arg = getattr(args, "cache_dir", None)
    cache_root = Path(c_arg).expanduser().resolve() if c_arg else (out_root / ".tool_cache").resolve()
    if c_arg and work_root is not None:
        ensure_safe_out_dir(cache_root, work_root=work_root)
    cache_root.mkdir(parents=True, exist_ok=True)
    return out_root, cache_root


def compact_bounded(obj, char_limit=14000):
    try:
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        text = '{"status":"error","ok":false,"error_code":"unserializable_output"}'
    if len(text.encode("utf-8", errors="replace")) <= min(char_limit, 15500):
        return text
    keep = ("status", "ok", "returncode", "error_code", "error_kind", "error_type", "run_id", "reasons", "verify", "reason")
    out = {k: (str(obj[k])[:240] if isinstance(obj[k], str) else obj[k]) for k in keep if k in obj}
    if isinstance(obj.get("reasons"), list):
        out["reasons"] = [str(x)[:120] for x in obj["reasons"][:10]]
    out["summary_truncated_for_stdout"] = True
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))[:char_limit]


def print_json_line(obj):
    sys.stdout.write(compact_bounded(obj) + "\n")
    sys.stdout.flush()


def verify_receipt(receipt_path):
    p = Path(str(receipt_path))
    if not p.is_file():
        raise FileNotFoundError(f"receipt file not found: {p}")
    if p.stat().st_size > 64 * 1024 * 1024:
        raise ToolInputError("receipt_file_too_large", error_code="malformed_receipt_file")
    try:
        receipt = json.loads(p.read_text(encoding="utf-8"))
    except UnicodeDecodeError as e:
        raise ToolInputError(f"receipt_not_utf8: {e}", error_code="malformed_receipt_file") from None
    if not isinstance(receipt, dict):
        raise ToolInputError("receipt_root_not_object", error_code="malformed_receipt_file")
    reasons = []
    stripped = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    actual_self = canonical_receipt_sha256(stripped)
    expected_self = receipt.get("receipt_sha256")
    if not isinstance(expected_self, str):
        reasons.append("receipt_sha256_missing_or_invalid")
    elif expected_self != actual_self:
        reasons.append("receipt_sha256_mismatch")
    rdir = p.resolve().parent
    arts = receipt.get("artifacts")
    verified = 0
    if not isinstance(arts, dict) or not arts:
        reasons.append("artifacts_map_missing_or_empty")
        arts = {} if not isinstance(arts, dict) else arts
    for idx, (rel, meta) in enumerate(arts.items()):
        label = rel if is_safe_relative_path(rel) and len(rel) < 160 else f"artifact_index_{idx}"
        if not is_safe_relative_path(rel) or Path(rel).is_absolute() or ".." in Path(rel).parts:
            reasons.append(f"unsafe_relative_artifact_path:{label}")
            continue
        full = (rdir / rel).resolve()
        bad_reason = None
        if not full.is_relative_to(rdir) or full == rdir:
            bad_reason = "artifact_escapes_receipt_parent"
        elif not isinstance(meta, dict) or type(meta.get("bytes")) is not int or not isinstance(meta.get("sha256"), str):
            bad_reason = "artifact_metadata_invalid"
        elif not full.is_file():
            bad_reason = "artifact_missing"
        elif int(full.stat().st_size) != meta["bytes"]:
            bad_reason = "artifact_size_mismatch"
        elif hash_file_sha256(full) != meta["sha256"].lower():
            bad_reason = "artifact_sha256_mismatch"
        if bad_reason:
            reasons.append(f"{bad_reason}:{label}")
        else:
            verified += 1
    details = receipt.get("new_traces_detail")
    if isinstance(details, list):
        for item in details:
            if isinstance(item, dict) and "path" in item and not is_safe_relative_path(item["path"]):
                reasons.append("trace_detail_path_not_relative_safe")
    return not reasons, reasons, {"verified_files": verified, "receipt_sha256": actual_self}


def is_pid_alive(pid):
    try:
        ip = int(pid)
        if ip <= 0:
            return False
        if os.name != "nt":
            os.kill(ip, 0)
            return True
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x100000, False, ip)
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(h, 0) == 0x102
        finally:
            k32.CloseHandle(h)
    except (OSError, ValueError, TypeError):
        return False


def launch_needs_heavy_lock(argv, force_heavy_arg=False, heavy=False):
    if heavy or force_heavy_arg:
        return True
    for item in list(argv)[:3]:
        name = os.path.basename(str(item)).lower()
        if name.endswith(".exe") and name in HEAVY_EXE_BASENAMES:
            return True
    return False


class HeavyToolLockHandle:
    def __init__(self, lock_dir, token, label):
        self.lock_dir, self.token, self.label = Path(lock_dir), token, str(label)
        self._released = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()
        return False

    def touch(self):
        try:
            os.utime(str(self.lock_dir), None)
        except OSError:
            pass

    def release(self):
        if self._released:
            return
        self._released = True
        owner_file = self.lock_dir / "owner.json"
        owns_here = False
        try:
            info = json.loads(owner_file.read_bytes()[:65536].decode("utf-8", errors="replace"))
            owns_here = isinstance(info, dict) and info.get("token") == self.token
        except (OSError, ValueError):
            owns_here = False
        if owns_here:
            _unlink_quiet(owner_file)
            try:
                os.rmdir(str(self.lock_dir))
            except OSError:
                return

    close = release


def _lock_owner_stale(lock_dir, stale_age_s):
    lp = Path(lock_dir)
    try:
        age_sec = time.time() - lp.stat().st_mtime
    except OSError:
        return False
    info = _load_json_quiet(lp / "owner.json")
    pid_val = info.get("pid")
    if isinstance(pid_val, int) and pid_val > 0 and time.time() - float(info.get("started") or time.time()) > -1.0:
        if info.get("pid"):
            # Quick ownership mtime guard also honors age > stale_age_s or dead owner PIDs.
            return (not is_pid_alive(pid_val)) or age_sec > float(stale_age_s)
    return age_sec > float(stale_age_s)


def acquire_heavy_tool_lock(lock_dir_path, label, timeout_s=180.0, poll_interval_s=1.5, stale_age_s=240.0):
    lp = Path(lock_dir_path)
    if lp.is_symlink():
        raise OSError("heavy_lock_path_must_not_be_symlink")
    lp.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + float(timeout_s)
    while True:
        try:
            os.mkdir(str(lp))
        except FileExistsError:
            if _lock_owner_stale(lp, stale_age_s):
                _unlink_quiet(lp / "owner.json")
                try:
                    os.rmdir(str(lp))
                except OSError:
                    pass
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError("heavy_tool_lock_acquire_timeout")
            time.sleep(min(float(poll_interval_s), max(0.05, deadline - time.monotonic())))
            continue
        token = secrets.token_hex(16)
        tmp_owner = lp / f"owner.json.tmp.{os.getpid()}"
        try:
            owner_doc = {"pid": int(os.getpid()), "label": str(label)[:120], "token": token, "started": time.time()}
            with open(tmp_owner, "w", encoding="utf-8") as fh:
                json.dump(owner_doc, fh)
            os.replace(str(tmp_owner), str(lp / "owner.json"))
            os.utime(str(lp), None)
        except OSError:
            _unlink_quiet(tmp_owner)
            raise
        return HeavyToolLockHandle(lp, token, str(label))


class _MemStat(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def read_global_memory_snapshot():
    m = _MemStat()
    m.dwLength = ctypes.sizeof(_MemStat)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
        raise OSError("GlobalMemoryStatusEx failed")
    return {"avail_phys_gb": round(m.ullAvailPhys / (1024 ** 3), 3), "avail_pagefile_gb": round(m.ullAvailPageFile / (1024 ** 3), 3), "load_percent": int(m.dwMemoryLoad)}


def check_host_memory_ready(retries=45, sleep_s=1.0, reader=None):
    probe = reader or read_global_memory_snapshot
    last = {}
    for i in range(max(1, int(retries) + 1)):
        last = probe()
        if last.get("avail_phys_gb", 0.0) >= 1.5 and last.get("avail_pagefile_gb", 0.0) >= 2.2:
            return True, last
        if i < retries:
            time.sleep(float(sleep_s))
    return False, last


def kill_spawned_tree(proc):
    if proc is None:
        return
    if proc.poll() is None and os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"], shell=False, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, env=child_env(),
                           creationflags=no_window_flags())
        except (OSError, subprocess.SubprocessError):
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return


def run_argv_to_files(argv, cwd, stdout_file, stderr_file, timeout_s, label="ttd",
                      force_heavy=False, heavy_override=None, lock_dir=None, mem_reader=None, mem_sleep_s=1.0, mem_retries=45):
    argv_list = [str(x) for x in argv]
    is_heavy = launch_needs_heavy_lock(argv_list, force_heavy_arg=force_heavy)
    if heavy_override is not None:
        is_heavy = bool(heavy_override) or is_heavy
    out_path, err_path = Path(stdout_file), Path(stderr_file)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    err_path.parent.mkdir(parents=True, exist_ok=True)
    Path(cwd).mkdir(parents=True, exist_ok=True)
    with _optional_heavy_context(is_heavy, lock_dir, label) as hlock:
        if is_heavy:
            if hlock is not None:
                hlock.touch()
            ok_mem, mem_snap = check_host_memory_ready(retries=mem_retries, sleep_s=mem_sleep_s, reader=mem_reader)
            if not ok_mem:
                open(out_path, "ab").close()
                open(err_path, "ab").close()
                return {"spawned": False, "timed_out": False, "returncode": None, "pid": None, "elapsed_s": 0.0,
                        "deferred_reason": "host_commit_pressure_deferred_run", "memory_snapshot": mem_snap}
            if hlock is not None:
                hlock.touch()
        with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
            t0 = time.monotonic()
            try:
                proc = subprocess.Popen(argv_list, shell=False, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=child_env())
            except OSError as e:
                return {"spawned": False, "timed_out": False, "returncode": None, "pid": None, "elapsed_s": round(time.monotonic() - t0, 3),
                        "spawn_error_type": type(e).__name__, "spawn_error": str(e)[:300]}
            timed_out, last_touch, deadline = False, t0, t0 + float(timeout_s)
            try:
                while True:
                    if proc.poll() is not None:
                        break
                    now = time.monotonic()
                    if now >= deadline:
                        timed_out = True
                        kill_spawned_tree(proc)
                        break
                    time.sleep(min(0.2, max(0.01, deadline - now)))
                    if hlock is not None and time.monotonic() - last_touch > 1.0:
                        hlock.touch()
                        last_touch = time.monotonic()
            finally:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    kill_spawned_tree(proc)
            return {"spawned": True, "timed_out": timed_out, "returncode": proc.returncode if proc.returncode is not None else -1,
                    "pid": int(proc.pid), "elapsed_s": round(time.monotonic() - t0, 3)}


import contextlib as _contextlib


def _optional_heavy_context(is_heavy, lock_dir, label):
    if is_heavy:
        lp = lock_dir if lock_dir is not None else DEFAULT_HEAVY_LOCK_DIR
        return acquire_heavy_tool_lock(lp, label, timeout_s=180.0, poll_interval_s=1.5)
    return _contextlib.nullcontext(None)


# ============================ TTD pure builders and discovery ============================

def decode_log_bytes(data):
    if not isinstance(data, (bytes, bytearray)):
        return str(data)
    b = bytes(data)
    if b.startswith(b"\xff\xfe"):
        return b[2:].decode("utf-16le", errors="replace")
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16be", errors="replace")
    if b.startswith(b"\xef\xbb\xbf"):
        return b[3:].decode("utf-8", errors="replace")
    sample = b[:65536]
    if sample and sample.count(b"\x00") / len(sample) > 0.15:
        odd, even = sample[1:4096:2], sample[0:4096:2]
        enc = "utf-16le" if (odd.count(b"\x00") >= even.count(b"\x00")) else "utf-16be"
        return b.decode(enc, errors="replace")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("utf-8", errors="replace")


def support_flags_from_help(help_text):
    return {f: bool(re.search(r"(?<![\w])" + re.escape(f) + r"(?![\w])", help_text or "", re.I)) for f in TTD_KNOWN_FLAGS}


def has_support(support_flags, token):
    if not isinstance(support_flags, dict):
        return False
    if token in support_flags:
        return bool(support_flags[token])
    low = token.lower()
    for k, v in support_flags.items():
        if str(k).lower() == low:
            return bool(v)
    return False


def looks_like_ttd_help(text):
    low = (text or "").lower()
    return bool(("ttd" in low and "trace" in low and "-launch" in low) or ("usage: ttd.exe" in low and "-launch" in low))


def _ttd_global_flags(max_file_mb, ring, num_vcpus, out_dir, accept_eula, extra_safe_options, supported_tokens, allow_no_help_option_set, no_ui):
    if max_file_mb is not None and (not isinstance(max_file_mb, int) or isinstance(max_file_mb, bool) or not (1 <= max_file_mb <= 32768)):
        raise ValueError(f"max_file_mb must be int 1..32768, got {max_file_mb!r}")
    if num_vcpus is not None and (not isinstance(num_vcpus, int) or isinstance(num_vcpus, bool) or not (1 <= num_vcpus <= 64)):
        raise ValueError(f"num_vcpus must be int 1..64, got {num_vcpus!r}")
    allowed = None if supported_tokens is None else {str(t).lower() for t in supported_tokens}

    def chk(token):
        if allowed is not None and not allow_no_help_option_set and token.lower() not in allowed:
            raise ValueError(f"unsupported TTD option absent from verified -help: {token}")

    out_str = None
    if out_dir is not None:
        raw_out = str(out_dir)
        if not raw_out or "\x00" in raw_out:
            raise ValueError("out_dir must be non-empty and free of NUL")
        out_str = str(Path(raw_out).resolve())
    extras = [str(x) for x in extra_safe_options]
    for tok in extras:
        if not tok or "\x00" in tok or tok.lower() in ("-launch", "-attach", "-monitor", "-out"):
            raise ValueError(f"unsafe extra_safe_options token: {tok[:60]}")
    opts = []
    if accept_eula:
        chk("-acceptEula")
        opts.append("-acceptEula")
    if no_ui and accept_eula and (allowed is None or allow_no_help_option_set or "-noui" in allowed):
        opts.append("-noUI")
    if ring:
        chk("-ring")
        opts.append("-ring")
    if max_file_mb is not None:
        chk("-maxFile")
        opts.extend(["-maxFile", str(max_file_mb)])
    if num_vcpus is not None:
        chk("-numVCpu")
        opts.extend(["-numVCpu", str(num_vcpus)])
    opts.extend(extras)
    if out_str is not None:
        chk("-out")
        opts.extend(["-out", out_str])
    return opts


def build_ttd_launch_argv(ttd_exe, target_exe, target_args=(), out_dir=None, max_file_mb=256, ring=False,
                          num_vcpus=None, accept_eula=True, extra_safe_options=(), supported_tokens=None,
                          allow_no_help_option_set=False, include_launch_flag=True, no_ui=True):
    opts = _ttd_global_flags(max_file_mb, ring, num_vcpus, out_dir, accept_eula, extra_safe_options,
                             supported_tokens, allow_no_help_option_set, no_ui)
    ttd_s = str(ttd_exe)
    if not ttd_s or "\x00" in ttd_s:
        raise ValueError("ttd_exe must be non-empty non-NUL string")
    target_p = Path(str(target_exe))
    try:
        exists_ok = target_p.is_file()
    except OSError:
        exists_ok = False
    if not exists_ok:
        raise FileNotFoundError(f"target_exe does not exist as an existing file: {target_exe}")
    allowed = None if supported_tokens is None else {str(t).lower() for t in supported_tokens}
    tail = []
    if include_launch_flag:
        if allowed is not None and not allow_no_help_option_set and "-launch" not in allowed:
            raise ValueError("unsupported TTD option absent from verified -help: -launch")
        tail.append("-launch")
    t_args = [str(a) for a in target_args]
    if any("\x00" in s for s in t_args):
        raise ValueError("target_args must not contain NUL characters")
    return [ttd_s] + opts + tail + [str(target_p.resolve())] + t_args


def build_ttd_attach_argv(ttd_exe, pid, out_dir=None, max_file_mb=256, ring=False, num_vcpus=None,
                          accept_eula=True, extra_safe_options=(), supported_tokens=None,
                          allow_no_help_option_set=False, no_ui=True):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
        raise ValueError(f"attach pid must be int > 4, got {pid!r}")
    opts = _ttd_global_flags(max_file_mb, ring, num_vcpus, out_dir, accept_eula, extra_safe_options,
                             supported_tokens, allow_no_help_option_set, no_ui)
    allowed = None if supported_tokens is None else {str(t).lower() for t in supported_tokens}
    if allowed is not None and not allow_no_help_option_set and "-attach" not in allowed:
        raise ValueError("unsupported TTD option absent from verified -help: -attach")
    ttd_s = str(ttd_exe)
    if not ttd_s or "\x00" in ttd_s:
        raise ValueError("ttd_exe invalid")
    return [ttd_s] + opts + ["-attach", str(int(pid))]


def iter_ttd_candidates(ttd_dir="AUTO", ttd_exe=None):
    ordered, seen = [], set()

    def push(p):
        if p:
            key = str(p).lower()
            if key not in seen:
                seen.add(key)
                ordered.append(Path(str(p)))

    if ttd_exe:
        push(ttd_exe)
    if ttd_dir and str(ttd_dir).upper() != "AUTO":
        base = Path(str(ttd_dir))
        for fn in ("TTD.exe", "TTD.py"):
            try:
                if (base / fn).is_file():
                    push(base / fn)
            except OSError:
                continue
    try:
        pattern = str(Path("C:/Program Files/WindowsApps")) + r"\Microsoft.WinDbg_*_x64_*\amd64\ttd"
        dirs_found = sorted(glob.glob(pattern), reverse=True)
    except (OSError, PermissionError):
        dirs_found = []
    for d in dirs_found:
        try:
            if (Path(d) / "TTD.exe").is_file():
                push(Path(d) / "TTD.exe")
        except OSError:
            continue
    for hit in (shutil.which("TTD.exe"), shutil.which("TTD")):
        if hit:
            push(hit)
    return ordered


def _has_dir_symlink(path_to_dir):
    cur = Path(path_to_dir)
    for _ in range(40):
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
        if cur.parent == cur:
            return False
        cur = cur.parent
    return False


def stage_portable_ttd(src_ttd_dir, dest_dir):
    src, dest = Path(str(src_ttd_dir)), Path(str(dest_dir)).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if _has_dir_symlink(dest):
        raise ArchiveSecurityError("portable_ttd_destination_has_symlink_component")
    try:
        entries = sorted(src.iterdir(), key=lambda e: e.name.lower())
    except OSError as e:
        raise OSError(f"ttd_source_directory_unreadable: {e}") from e
    copied = 0
    for entry in entries:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        name = entry.name
        is_regular_flat = stat.S_ISREG(st.st_mode) and Path(name).name == name and entry.suffix.lower() in (".exe", ".dll", ".sys")
        if not is_regular_flat or st.st_size <= 0 or st.st_size > MAX_ZIP_MEMBER_BYTES:
            continue
        final_p, tmp_p = dest / name, dest / (name + f".part.{os.getpid()}")
        try:
            if final_p.parent.resolve() != dest:
                raise ArchiveSecurityError("portable_ttd_flat_copy_escaped_destination")
            shutil.copyfile(str(entry), str(tmp_p))
            os.replace(str(tmp_p), str(final_p))
            copied += 1
        except OSError:
            _unlink_quiet(tmp_p)
            raise
    exe_out = dest / "TTD.exe"
    if not copied or not exe_out.is_file():
        raise ArchiveSecurityError("staged_portable_folder_lacks_TTD.exe")
    return exe_out


def probe_ttd_help_once(command_list, work_cwd, timeout_s=15.0, label="ttd_help"):
    work_cwd = Path(work_cwd)
    work_cwd.mkdir(parents=True, exist_ok=True)
    out_p, err_p = work_cwd / (label + "_out.bin"), work_cwd / (label + "_err.bin")
    res = run_argv_to_files(command_list, work_cwd, out_p, err_p, timeout_s, label=label)
    raw_out = out_p.read_bytes()[:2 * 1024 * 1024] if out_p.is_file() else b""
    raw_err = err_p.read_bytes()[:1024 * 1024] if err_p.is_file() else b""
    text = decode_log_bytes((raw_out + (b"\n" if raw_out and raw_err else b"") + raw_err)[:3 * 1024 * 1024])
    flags = support_flags_from_help(text)
    ok = bool(res.get("spawned") and not res.get("timed_out") and res.get("returncode") == 0 and looks_like_ttd_help(text))
    low_support = {k.lower(): v for k, v in flags.items()}
    return {"ok": ok, "returncode": res.get("returncode"), "timed_out": bool(res.get("timed_out")),
            "spawn_error": res.get("spawn_error"), "help_text": text,
            "help_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "support_flags": flags,
            "support_flags_lower": low_support, "flags_found": [k for k, v in flags.items() if v]}


def get_ttd_profile(cache_dir, run_dir, ttd_dir="AUTO", ttd_exe=None, force_probe=False):
    cache_root, run_dir = Path(str(cache_dir)).resolve(), Path(run_dir).resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_file = cache_root / "ttd_probe.json"
    entries = _load_json_quiet(cache_file).get("entries")
    entries = dict(entries) if isinstance(entries, dict) else {}
    tried = []
    for cand in iter_ttd_candidates(ttd_dir=ttd_dir, ttd_exe=ttd_exe):
        try:
            if not cand.is_file():
                continue
            sha = hash_file_sha256(cand)
        except OSError:
            continue
        cached = entries.get(sha)
        if not force_probe and isinstance(cached, dict) and cached.get("support_flags") and cached.get("help_sha256"):
            tracked = Path(str(cached.get("ttd_exe") or ""))
            usable = tracked if tracked.is_file() else cand.resolve()
            out = dict(cached)
            out.update(ttd_exe=str(usable), ttd_exe_sha256=sha, cache_hit=True)
            out.setdefault("help_sha256", "")
            out["probe_help_cached_noEulaRerun"] = True
            return out
        is_py = str(cand).lower().endswith(".py")
        probe = probe_ttd_help_once(resolve_program_command(str(cand)) + ["-acceptEula", "-help"], run_dir / "probe_work", 15.0, "ttd_help")
        entry_try = {"candidate_file": cand.name, "returncode": probe["returncode"], "ok": probe["ok"]}
        chosen = cand.resolve()
        allowed_probe_in_wapps = (not is_py) and str(cand).lower().endswith(".exe") and "windowsapps" in str(cand).lower()
        if not probe["ok"] and allowed_probe_in_wapps and (probe.get("spawn_error") or probe.get("returncode") not in (None, 0) or True):
            try:
                stage_exe = stage_portable_ttd(cand.parent, cache_root / "ttd_runtime" / sha[:16])
                p2 = probe_ttd_help_once(resolve_program_command(str(stage_exe)) + ["-acceptEula", "-help"], run_dir / "probe_work", 15.0, "ttd_staged_help")
                entry_try["staged_attempt_ok"] = p2["ok"]
                if p2["ok"]:
                    probe, chosen = p2, Path(stage_exe).resolve()
            except (OSError, ArchiveSecurityError) as e:
                entry_try["stage_error"] = f"{type(e).__name__}: {str(e)[:120]}"
        tried.append(entry_try)
        if probe["ok"]:
            chosen = Path(chosen).resolve()
            sha_final = hash_file_sha256(chosen)
            support_tokens = ["-" + k[1:].lower() for k in tracked_flags_present(probe["support_flags"])]
            entry = {"ttd_exe": str(chosen), "ttd_exe_sha256": sha_final, "ttd_exe_bytes": int(chosen.stat().st_size),
                     "help_sha256": probe["help_sha256"], "support_flags": probe["support_flags"],
                     "support_flags_lower": probe["support_flags_lower"], "flags_found": probe["flags_found"],
                     "supported_tokens": support_tokens + list(probe["support_flags_lower"].keys()),
                     "help_file_name": f"ttd_help_{probe['help_sha256'][:16]}.txt",
                     "staged_portable": chosen.parent.resolve() != cand.parent.resolve()}
            try:
                (cache_root / entry["help_file_name"]).write_text(probe["help_text"], encoding="utf-8", newline="\n")
                cache_doc = {"entries": dict(list({sha_final: entry, **entries}.items())[:16]), "ttd_probe_schema": 1}
                atomic_write_json(cache_file, cache_doc)
            except OSError:
                pass
            out = dict(entry)
            out.update(cache_hit=False, tried=tried, probe_help_cached_noEulaRerun=False)
            return out
    return {"cache_hit": False, "probe_error": "no_ttd_help_probe_succeeded", "tried": tried}


def tracked_flags_present(support_flags):
    return [k for k, v in support_flags.items() if v]


# ============================ Streamed ZIP/MSIX sanitation ============================

class _BoundedReader:
    def __init__(self, src, byte_cap):
        self.src, self.byte_cap, self.bytes_read = src, int(byte_cap), 0

    def read(self, size=-1):
        chunk = self.src.read(size)
        if chunk:
            self.bytes_read += len(chunk)
            if self.bytes_read > self.byte_cap:
                raise ArchiveSecurityError(f"stream_exceeded_declared_cap_{self.byte_cap}")
        return chunk

    def close(self):
        return None


def check_zip_info_safe(info, running_total=0, max_member_bytes=MAX_ZIP_MEMBER_BYTES, max_total_bytes=MAX_ZIP_TOTAL_BYTES):
    raw_name = info.filename
    if not raw_name or "\x00" in raw_name or len(raw_name) > 512:
        raise ArchiveSecurityError("zip_member_name_empty_has_nul_or_too_long")
    norm = raw_name.replace("\\", "/")
    if norm.startswith(("/", "\\")) or (len(norm) >= 2 and norm[1] == ":"):
        raise ArchiveSecurityError("zip_member_absolute_or_drive_path_forbidden")
    p = PurePosixPath(norm)
    if p.is_absolute() or ".." in p.parts:
        raise ArchiveSecurityError("zip_member_parent_traversal_forbidden")
    trimmed = norm[:-1] if norm.endswith("/") else norm
    parts = trimmed.split("/")
    if any(part in ("", ".") for part in parts):
        raise ArchiveSecurityError("zip_member_empty_or_dot_segment_forbidden")
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    unix_type = unix_mode & 0o170000
    is_dir = norm.endswith("/") or info.is_dir()
    if unix_type == 0o120000 or stat.S_ISLNK(unix_mode):
        raise ArchiveSecurityError("symlink_zip_member_forbidden")
    if unix_type not in (0, 0o040000, 0o100000) or (unix_type == 0o040000 and not is_dir):
        raise ArchiveSecurityError("non_regular_special_file_zip_member_forbidden")
    if is_dir:
        if info.file_size != 0:
            raise ArchiveSecurityError("zip_directory_entry_must_have_zero_size")
        return running_total
    if type(info.file_size) is not int or info.file_size < 0 or info.file_size > int(max_member_bytes):
        raise ArchiveSecurityError(f"zip_member_uncompressed_size_exceeds_cap_{int(max_member_bytes)}")
    c_size = int(getattr(info, "compress_size", 0) or 0)
    if info.file_size >= 16 * 1024 * 1024 and info.file_size / float(max(1, c_size)) > 200.0:
        raise ArchiveSecurityError("zip_decompression_bomb_ratio_exceeded")
    new_total = running_total + info.file_size
    if new_total > int(max_total_bytes):
        raise ArchiveSecurityError("zip_archive_cumulative_uncompressed_size_exceeds_cap")
    return new_total


def preflight_zip_members(infos, max_members=MAX_ZIP_MEMBERS, max_member_bytes=MAX_ZIP_MEMBER_BYTES, max_total_bytes=MAX_ZIP_TOTAL_BYTES):
    if not isinstance(infos, list) or len(infos) > int(max_members):
        raise ArchiveSecurityError("archive_member_count_exceeds_cap_or_not_list")
    total = 0
    for info in infos:
        total = check_zip_info_safe(info, total, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes)
    return total


def _stream_zip_member_verified(zf, info, final_target, max_member_bytes=MAX_ZIP_MEMBER_BYTES, total_state=None):
    final_target = Path(final_target)
    tmp_target = final_target.parent / f"{final_target.name}.writing.{os.getpid()}.{secrets.token_hex(4)}"
    remaining = MAX_ZIP_TOTAL_BYTES if total_state is None else int(total_state[0])
    try:
        with zf.open(info, "r") as src_fh, open(tmp_target, "wb") as dst_fh:
            counter_src = _BoundedReader(src_fh, min(int(max_member_bytes), remaining, int(info.file_size) + 1))
            shutil.copyfileobj(counter_src, dst_fh, CHUNK_BYTES)
        written = int(counter_src.bytes_read)
        if written != int(info.file_size):
            raise ArchiveSecurityError("zip_member_actual_stream_size_differs_from_declared_file_size")
        os.replace(str(tmp_target), str(final_target))
        if total_state is not None:
            total_state[0] = max(0, int(total_state[0]) - written)
        return int(written)
    except BaseException:
        _unlink_quiet(tmp_target)
        raise


def is_selectable_ttd_inner_member(filename):
    if not filename or filename.endswith("/") or "\\" in filename or "\x00" in filename:
        return False
    norm = filename.replace("\\", "/")
    parts = PurePosixPath(norm).parts
    if len(parts) not in (1, 2) or any(p in ("", ".", "..") for p in parts):
        return False
    base = parts[-1]
    if len(parts) - 1 not in (0, 1) or "." not in base or "TTD" not in base:
        return False
    return base.rsplit(".", 1)[1].lower() in ("exe", "dll")


def extract_ttd_nested_msix(bundle_zip_path, dest_dir, inner_tmp_dir, max_inner_member_bytes=MAX_ZIP_MEMBER_BYTES):
    """Stream outer x64 .msix/.appx member to disk temp, sanitize inner, flat-extract TTD files.

    Returns (sorted_extracted_paths, metadata_dict). Any failure cleans up partial files
    created by this invocation and never leaves topology outside dest_dir.
    inner_tmp_path is always unlinked from its exact path inside finally.
    """
    bundle_path = Path(bundle_zip_path).resolve()
    dest_root = Path(dest_dir).resolve()
    inner_dir = Path(inner_tmp_dir).resolve()
    inner_dir.mkdir(parents=True, exist_ok=True)
    inner_tmp_path = inner_dir / f"inner_archive_{os.getpid()}_{secrets.token_hex(8)}.msix"
    created_paths = []
    try:
        with zipfile.ZipFile(bundle_path, "r") as outer_z:
            outer_infos = outer_z.infolist()
            preflight_zip_members(outer_infos, max_member_bytes=MAX_ZIP_MEMBER_BYTES, max_total_bytes=MAX_ZIP_TOTAL_BYTES)
            outer_matches = []
            for info in outer_infos:
                norm = info.filename.replace("\\", "/")
                if info.is_dir() or norm.endswith("/"):
                    continue
                base = PurePosixPath(norm).name.lower()
                if (base.endswith(".msix") or base.endswith(".appx")) and "x64" in base:
                    outer_matches.append(info)
            if not outer_matches:
                raise ToolInputError("outer_bundle_has_no_x64_msix_member", category="archive_structure", error_code="missing_inner_x64_msix")
            inner_zip_info = sorted(outer_matches, key=lambda i: i.filename)[0]
            inner_tmp_path.parent.mkdir(parents=True, exist_ok=True)
            inner_disk_bytes = stream_inner_zip_to_disk(outer_z, inner_zip_info, inner_tmp_path)
            inner_outer_basename = PurePosixPath(inner_zip_info.filename.replace("\\", "/")).name

        with zipfile.ZipFile(inner_tmp_path, "r") as inner_z:
            inner_infos = inner_z.infolist()
            declared_uncompressed_total = sum(int(i.file_size) for i in inner_infos if type(i.file_size) is int)
            if declared_uncompressed_total > 2 * 1024 * 1024 * 1024:
                raise ArchiveSecurityError("inner_msix_declared_uncompressed_sum_over_2GB_guard")
            preflight_zip_members(inner_infos, max_member_bytes=max_inner_member_bytes, max_total_bytes=MAX_ZIP_TOTAL_BYTES)
            chosen_inner = []
            seen_bases = set()
            for info in inner_infos:
                if is_selectable_ttd_inner_member(info.filename):
                    flat_name = PurePosixPath(info.filename.replace("\\", "/")).name
                    if flat_name in seen_bases:
                        raise ArchiveSecurityError(f"duplicate_flat_ttd_member_name_collision_{flat_name}")
                    seen_bases.add(flat_name)
                    chosen_inner.append((info, flat_name))
            dest_root.mkdir(parents=True, exist_ok=True)
            if _has_dir_symlink(dest_root):
                raise ArchiveSecurityError("msix_destination_dir_is_or_contains_symlink")
            budget_state = [MAX_ZIP_TOTAL_BYTES]
            for info, flat_name in chosen_inner:
                final_p = dest_root / flat_name
                if final_p.parent.resolve() != dest_root.resolve() or final_p.is_symlink():
                    raise ArchiveSecurityError("flat_target_is_not_direct_child_of_dest_dir")
                _stream_zip_member_verified(inner_z, info, final_p, max_inner_member_bytes, budget_state)
                created_paths.append(final_p)
            meta = {"outer_x64_inner_member_basename": inner_outer_basename,
                    "inner_disk_bytes_written": int(inner_disk_bytes), "inner_declared_uncompressed_sum": int(declared_uncompressed_total),
                    "inner_total_members_inspected": len(inner_infos), "selected_ttd_file_count": len(chosen_inner),
                    "selected_flat_names": sorted(seen_bases)}
            return sorted(created_paths, key=lambda p: p.name.lower()), meta
    except BaseException:
        for created in created_paths:
            if created.parent.resolve() == dest_root and created.is_file() and not created.is_symlink():
                _unlink_quiet(created)
        raise
    finally:
        _unlink_quiet(inner_tmp_path)


def stream_inner_zip_to_disk(outer_z, inner_zip_info, inner_tmp_path):
    written = 0
    try:
        with outer_z.open(inner_zip_info, "r") as src_fh, open(inner_tmp_path, "wb") as dst_fh:
            bounded = _BoundedReader(src_fh, MAX_ZIP_MEMBER_BYTES)
            shutil.copyfileobj(bounded, dst_fh, CHUNK_BYTES)
            written = int(bounded.bytes_read)
        return written
    except BaseException:
        _unlink_quiet(inner_tmp_path)
        raise


def extract_windbg_zip_staged(zip_path, dest_dir):
    zip_path, dest_root = Path(zip_path).resolve(), Path(dest_dir).resolve()
    created = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            preflight_zip_members(infos)
            dest_root.mkdir(parents=True, exist_ok=True)
            budget = [MAX_ZIP_TOTAL_BYTES]
            for info in infos:
                norm = info.filename.replace("\\", "/")
                if info.is_dir() or norm.endswith("/"):
                    continue
                p = PurePosixPath(norm)
                cur_dir = dest_root
                for part in p.parent.parts:
                    cur_dir = cur_dir / part
                    if not cur_dir.resolve().is_relative_to(dest_root.resolve()) or cur_dir.is_symlink():
                        raise ArchiveSecurityError("windbg_zip_subdirectory_escape")
                    cur_dir.mkdir(exist_ok=True)
                final_p = cur_dir / p.name
                if not final_p.resolve().is_relative_to(dest_root.resolve()) or final_p.is_symlink():
                    raise ArchiveSecurityError("windbg_zip_final_file_target_escape")
                _stream_zip_member_verified(zf, info, final_p, MAX_ZIP_MEMBER_BYTES, budget)
                created.append(final_p)
    except BaseException:
        for c in created:
            _unlink_quiet(c)
        raise
    candidates = []
    for p in created:
        nm = p.name.lower()
        if nm.endswith(".exe") and nm.startswith("windbg-tool"):
            score = (40 if nm == "windbg-tool.exe" else 20) + (-30 if "arm64" in nm else 0)
            candidates.append((score, str(p), p))
    if not candidates:
        for c in created:
            _unlink_quiet(c)
        raise ArchiveSecurityError("windbg_zip_archive_contains_no_windbg_tool_executable")
    candidates.sort(key=lambda t: (-t[0], t[1]))
    return candidates[0][2].resolve(), created


# ============================ HTTP streaming with caps/digests ============================

class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3
    max_repeats = 2

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme.lower() != "https":
            raise urllib.error.URLError("redirect_target_is_not_https_scheme")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _github_host_ok(url):
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host == "github.com" or host.endswith(".github.com") or host.endswith(".githubusercontent.com")


def http_stream_download(url, dst_path, max_bytes, timeout_s=60, github_only=True):
    u = str(url)
    if urllib.parse.urlparse(u).scheme.lower() != "https":
        raise ToolInputError("download_url_must_be_https", error_code="insecure_download_scheme")
    if github_only and not _github_host_ok(u):
        raise ToolInputError("windbg_download_host_must_be_github", error_code="untrusted_download_host")
    dst = Path(dst_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / (dst.name + f".part.{os.getpid()}.{secrets.token_hex(4)}")
    sha = hashlib.sha256()
    total = 0
    final_url = u
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    req = urllib.request.Request(u, headers={"User-Agent": "mini-red-ttd/1"})
    try:
        with opener.open(req, timeout=timeout_s) as resp, open(tmp, "wb") as fh:
            final_url = str(resp.geturl())
            while True:
                chunk = resp.read(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > int(max_bytes):
                    raise DownloadLimitError(f"http_stream_exceeded_byte_cap_{max_bytes}")
                sha.update(chunk)
                fh.write(chunk)
        os.replace(str(tmp), str(dst))
        return {"path": str(dst), "bytes": total, "sha256": sha.hexdigest(), "final_url": final_url}
    except BaseException:
        _unlink_quiet(tmp)
        raise


def http_fetch_bounded(url, max_bytes, timeout_s=20, extra_headers=None, github_only=True):
    if urllib.parse.urlparse(str(url)).scheme.lower() != "https":
        raise ToolInputError("fetch_url_must_be_https", error_code="insecure_download_scheme")
    if github_only and not _github_host_ok(str(url)):
        raise ToolInputError("github_fetch_host_not_allowed", error_code="untrusted_download_host")
    headers = {"User-Agent": "mini-red-ttd/1", "Accept": "*/*"}
    for k, v in (extra_headers or {}).items():
        headers[str(k)] = str(v)
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    total = 0
    with tempfile.TemporaryFile() as tf:
        with opener.open(urllib.request.Request(str(url), headers=headers), timeout=timeout_s) as resp:
            while True:
                chunk = resp.read(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > int(max_bytes):
                    raise DownloadLimitError(f"bounded_fetch_exceeded_{max_bytes}")
                tf.write(chunk)
        tf.flush()
        tf.seek(0)
        return tf.read(int(max_bytes) + 1)


# ============================ windbg-tool discovery, help and builders ============================

def _score_wt_asset_name(name):
    nm = (name or "").lower()
    s = 1000 if nm == PINNED_WT_ASSET_NAME.lower() else 0
    if "x64" in nm and "arm64" not in nm:
        s += 100
    if "arm64" in nm or "-arm" in nm:
        s -= 500
    if nm.endswith(".zip"):
        s += 30
    return s


def _repo_full_name_ok(s):
    return isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", s) is not None


def discover_windbg_repo_and_releases(repo_override=None):
    """Search GitHub API with UA mini-red-ttd/1; README <=32KB + description evidence check."""
    ua = {"User-Agent": "mini-red-ttd/1", "Accept": "application/vnd.github+json"}
    search_url = "https://api.github.com/search/repositories?q=windbg-tool+in:name&per_page=20"
    try:
        raw_search = http_fetch_bounded(search_url, 8 * 1024 * 1024, timeout_s=20, extra_headers=ua)
        data = json.loads(raw_search.decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, ValueError, ToolInputError) as e:
        return {"ok": False, "status": "untested", "error": f"github_repository_search_error:{type(e).__name__}:{str(e)[:180]}"}
    items = []
    for item in data.get("items", []) if isinstance(data, dict) else []:
        if isinstance(item, dict) and _repo_full_name_ok(item.get("full_name")):
            items.append(item)
    ranked = sorted(items, key=lambda r: (0 if r.get("fork") else 1, int(r.get("stargazers_count") or 0)), reverse=True)
    order = ([{"full_name": repo_override, "description": "", "html_url": f"https://github.com/{repo_override}"}] if _repo_full_name_ok(repo_override) else []) + ranked
    seen, rejected, chosen = set(), [], None
    for item in order[:10]:
        full = item["full_name"]
        if full in seen:
            continue
        seen.add(full)
        desc = str(item.get("description") or "")
        html_url = str(item.get("html_url") or f"https://github.com/{full}")
        readme_api = f"https://api.github.com/repos/{full}/readme"
        try:
            raw_readme = http_fetch_bounded(readme_api, 32768, timeout_s=15, extra_headers={"Accept": "application/vnd.github.raw+json"})
        except (OSError, urllib.error.URLError, ValueError, ToolInputError) as e:
            rejected.append({"repo": full, "reason": f"readme_fetch_{type(e).__name__}"})
            continue
        readme_text = raw_readme.decode("utf-8", errors="replace")
        low = (desc + "\n" + readme_text).lower()
        has_windbg = "windbg" in low
        has_mcp_or_trace = "mcp" in low or "trace" in low
        ev = {"full_name": full, "html_url": html_url, "description": desc, "readme_url": readme_api,
              "readme_bytes_examined": len(raw_readme), "readme_cap_bytes": 32768,
              "readme_mentions_windbg": "windbg" in readme_text.lower(), "description_mentions_windbg": "windbg" in desc.lower(),
              "description_and_readme_mentions_windbg": has_windbg, "description_and_readme_mentions_mcp_or_trace": has_mcp_or_trace}
        if has_windbg and has_mcp_or_trace:
            chosen = ev
            break
        rejected.append({"repo": full, "reason": "lacks_required_windbg_and_mcp_or_trace_evidence_in_desc_or_32kb_readme"})
    if chosen is None:
        return {"ok": False, "status": "untested", "error": "no_candidate_satisfied_repository_evidence_rule", "rejected": rejected}
    rel_api = f"https://api.github.com/repos/{chosen['full_name']}/releases?per_page=20"
    try:
        releases_raw = http_fetch_bounded(rel_api, 16 * 1024 * 1024, timeout_s=20, extra_headers=ua)
        releases = json.loads(releases_raw.decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, ValueError, ToolInputError) as e:
        return {"ok": False, "status": "untested", "error": f"github_releases_fetch_error:{type(e).__name__}", "chosen_repo": chosen}
    assets = []
    for rel in releases if isinstance(releases, list) else []:
        if not isinstance(rel, dict) or rel.get("prerelease") is not False or rel.get("draft"):
            continue
        for a in rel.get("assets") or []:
            name = str(a.get("name") or "")
            dl = str(a.get("browser_download_url") or "")
            if name.lower().endswith((".zip", ".exe")) and dl.startswith("https://") and _github_host_ok(dl):

                assets.append({"release_tag": str(rel.get("tag_name") or ""), "name": name, "browser_download_url": dl,
                               "size": a.get("size"), "publisher_digest": a.get("digest"), "api_asset_url": a.get("url"),
                               "api_asset_id": a.get("id")})
    if not assets:
        return {"ok": False, "status": "untested", "error": "no_non_prerelease_zip_or_exe_release_assets_found", "chosen_repo": chosen}
    best = sorted(assets, key=lambda a: _score_wt_asset_name(a["name"]), reverse=True)[0]
    return {"ok": True, "chosen_repo": chosen, "asset": best, "filtered_assets": assets,
            "releases_api_url": rel_api, "search_api_url": search_url, "rejected": rejected}


def parse_windbg_root_commands(root_help):
    out = []
    for m in re.finditer(r"^\s{2}([a-z][a-z0-9-]{1,30})\s", root_help or "", re.M):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def exact_option_in_text(text, opt):
    if not opt or not opt.startswith("-") or " " in opt:
        return False
    return re.search(r"(?<![\w-])" + re.escape(opt) + r"(?![\w-])", text or "") is not None


def resolve_windbg_tool_exe(exe_arg=None, cache_dir=None):
    candidate = exe_arg or os.environ.get("WINDBG_TOOL_EXE")
    if candidate:
        p = Path(str(candidate)).expanduser().resolve()
        if not p.is_file():
            raise ToolInputError("windbg_tool_exe_file_missing_or_not_file", error_code="windbg_tool_missing")
        return p
    if cache_dir:
        state = _load_json_quiet(Path(str(cache_dir)) / "windbg_tool_state.json")
        val = str(state.get("windbg_tool_exe") or "")
        if val:
            p = Path(val)
            if p.is_file():
                return p.resolve()
    hit = shutil.which("windbg-tool.exe") or shutil.which("windbg-tool")
    if hit and Path(hit).is_file():
        return Path(hit).resolve()
    raise ToolInputError("windbg_tool_exe_not_found_in_arg_env_or_cache", error_code="windbg_tool_missing")


def probe_windbg_help_cache(wt_exe, cache_dir, extra_help_cmds=(), timeout_s=20.0):
    cache_root = Path(str(cache_dir)).resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    tp = Path(wt_exe).resolve()
    st = tp.stat()
    b_sha, b_mtime = hash_file_sha256(tp), int(getattr(st, "st_mtime_ns", 0))
    meta_path = cache_root / "windbg_tool_help_meta.json"
    meta = _load_json_quiet(meta_path)
    fresh_identity = meta.get("binary_sha256") == b_sha and meta.get("binary_mtime_ns") == b_mtime
    cache_index = dict(meta.get("files")) if (fresh_identity and isinstance(meta.get("files"), dict)) else {}

    def capture_help(help_file_name, argv_suffix):
        target_file = cache_root / help_file_name
        info_cached = cache_index.get(help_file_name)
        if isinstance(info_cached, dict) and info_cached.get("returncode") == 0 and target_file.is_file():
            try:
                if hash_file_sha256(target_file) == info_cached.get("sha256") and target_file.stat().st_size < 4 * 1024 * 1024:
                    return True, target_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        err_file = cache_root / f".{help_file_name}.stderr"
        result = run_argv_to_files(resolve_program_command(wt_exe) + list(argv_suffix), cache_root / "help_probe_cwd",
                                   target_file, err_file, timeout_s, label="w_help_" + help_file_name[:10])
        _unlink_quiet(err_file)
        rc = result.get("returncode") if result.get("returncode") is not None else -1
        txt = target_file.read_text(encoding="utf-8", errors="replace")[:4 * 1024 * 1024] if target_file.is_file() else ""
        ok = bool(result.get("spawned") and not result.get("timed_out") and rc == 0 and txt.strip())
        cache_index[help_file_name] = {"returncode": rc, "sha256": hash_file_sha256(target_file) if target_file.is_file() else "", "ok": ok}
        return ok, txt

    root_ok, root_help = capture_help("help_root.txt", ["--help"])
    root_commands = parse_windbg_root_commands(root_help) if root_ok else []
    ordered_subs = []
    for c in list(ROOT_COMMAND_CANDIDATES) + [str(x) for x in extra_help_cmds]:
        if c not in ordered_subs:
            ordered_subs.append(c)
    subhelps = {}
    for sub in ordered_subs:
        if sub in root_commands:
            ok_sub, sub_text = capture_help(f"help_{sub}.txt", [sub, "--help"])
            if ok_sub:
                subhelps[sub] = sub_text
    try:
        atomic_write_json(meta_path, {"binary_sha256": b_sha, "binary_bytes": int(st.st_size), "binary_mtime_ns": b_mtime, "files": cache_index})
    except OSError:
        pass
    return {"root_help": root_help, "root_help_ok": bool(root_ok and root_help.strip()), "root_commands": root_commands,
            "subhelps": subhelps, "probed_help_files_in_cache": sorted(k for k, v in cache_index.items() if isinstance(v, dict) and v.get("ok"))}


def _digit_mentioned_positional_trace(sub_help_text):
    s = sub_help_text or ""
    for line in s.splitlines():
        if line.strip().lower().startswith("usage:") and re.search(r"<(?:TRACE|TRACE_PATH|TRACE_FILE|RUN|TRACE_RUN|FILE|PATH)>", line, re.I):
            return True
    if "Arguments:" in s:
        return bool(re.search(r"^\s{2}(?:<TRACE[A-Z0-9_]*>|<PATH>|TRACE_PATH\b)", s, re.M))
    return False


def build_open_trace_argv(wt_prefix, root_help, root_commands, subhelps, trace_file_abs):
    root_sub = next((c for c in ("open", "trace", "session") if c in (root_commands or [])), None)
    primary_text = subhelps.get(root_sub, "") if root_sub else ""
    for text, prefix in ((primary_text, [root_sub] if root_sub else []), (root_help or "", [])):
        if text and exact_option_in_text(text, "--trace-file"):
            return {"supported": True, "argv": list(wt_prefix) + prefix + ["--trace-file", str(trace_file_abs)], "method": "option:--trace-file"}
    for text, prefix in ((primary_text, [root_sub] if root_sub else []), (root_help or "", [])):
        for opt in ("--trace", "--trace-path"):
            if text and exact_option_in_text(text, opt):
                return {"supported": True, "argv": list(wt_prefix) + prefix + [opt, str(trace_file_abs)], "method": f"option:{opt}"}
    if root_commands and "open" in root_commands and _digit_mentioned_positional_trace(subhelps.get("open", "")):
        return {"supported": True, "argv": list(wt_prefix) + ["open", str(trace_file_abs)], "method": "positional-after-open-subcommand"}
    return {"supported": False, "argv": [], "reasons": ["trace_file_flag_or_open_positional_not_supported_by_help"], "method": "unsupported"}


def _read_id_option_from_help(text):
    for opt in ("--session", "--session-id", "--id"):
        if exact_option_in_text(text or "", opt):
            return opt
    return None


def build_replay_command_argv(wt_prefix, root_help, root_commands, subhelps, *,
                              trace_file_abs=None, session_id=None, target_command=None, cursor_token=None):
    if session_id is not None and (not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id)):
        return {"supported": False, "argv": [], "reasons": ["session_id_must_match_1_to_120_alnum_dash_underscore"]}
    if target_command is not None and (not isinstance(target_command, str) or len(target_command) < 1 or len(target_command) > 2048 or "\x00" in target_command):
        return {"supported": False, "argv": [], "reasons": ["command_text_invalid_or_contains_NUL"]}
    preferred_subs = [c for c in ("command", "exec", "run", "replay", "open", "trace", "debug", "session", "cursor", "info") if c in (root_commands or [])]
    if target_command is not None:
        for sub in preferred_subs:
            sh = subhelps.get(sub, "")
            if not sh or not exact_option_in_text(sh, "--command"):
                continue
            id_opt = _read_id_option_from_help(sh)
            argv, used_id_for_argv = list(wt_prefix) + [sub], None
            if trace_file_abs is not None:
                if exact_option_in_text(sh, "--trace-file"):
                    argv += ["--trace-file", str(trace_file_abs)]
                elif exact_option_in_text(sh, "--trace"):
                    argv += ["--trace", str(trace_file_abs)]
                elif sub == "open" and _digit_mentioned_positional_trace(sh):
                    argv.append(str(trace_file_abs))
                else:
                    continue
            elif session_id is not None and id_opt:
                argv += [id_opt, str(session_id)]
                used_id_for_argv = id_opt
            else:
                continue
            argv += ["--command", target_command]
            if cursor_token:
                if not exact_option_in_text(sh, "--cursor"):
                    continue
                argv += ["--cursor", str(cursor_token)]
            return {"supported": True, "argv": argv, "subcommand": sub, "id_option_used": used_id_for_argv, "id_option": id_opt}
    if session_id is not None and target_command is None:
        for sub in ["info"] + [c for c in preferred_subs if c != "info"]:
            sh = subhelps.get(sub, "") or (subhelps.get("info", "") if sub == "info" else "")
            id_opt = _read_id_option_from_help(sh)
            if id_opt:
                return {"supported": True, "argv": list(wt_prefix) + [sub, id_opt, str(session_id)], "subcommand": sub,
                        "id_option_used": id_opt, "id_option": id_opt}
    id_hint = _read_id_option_from_help(" ".join(x for x in subhelps.values() if x))
    return {"supported": False, "argv": [], "reasons": ["replay_command_switches_not_supported_in_verified_help"], "id_option": id_hint}


# ============================ Framed MCP stdio session client ============================

from collections import deque as _deque


class _TailStream:
    """Bounded pushback buffer draining via read1 so interactive tiny JSON lines never stall."""

    def __init__(self, raw, initial=b""):
        self.raw, self.tail = raw, bytearray(initial)

    def readline(self, limit=65536):
        limit = max(16, int(limit))
        while True:
            nl = self.tail.find(b"\n")
            if 0 <= nl + 1 <= limit:
                line = bytes(self.tail[:nl + 1])
                del self.tail[:nl + 1]
                return line
            if len(self.tail) >= limit:
                line = bytes(self.tail[:limit])
                del self.tail[:limit]
                return line
            room_left = limit - len(self.tail)
            more = self.raw.readline(room_left)
            if not more:
                rest = bytes(self.tail)
                self.tail.clear()
                return rest
            self.tail.extend(more)

    def read_exact(self, count):
        left, out = int(count), bytearray()
        while left > 0:
            if self.tail:
                take = min(left, len(self.tail))
                out.extend(self.tail[:take])
                del self.tail[:take]
                left -= take
                continue
            chunk = self.raw.read(min(65536, left))
            if not chunk:
                raise EOFError("eof_in_lsp_frame_body")
            out.extend(chunk)
            left -= len(chunk)
        return bytes(out)


def mcp_session_env(allow_shared_daemon=False):
    env = child_env()
    if allow_shared_daemon:
        env.pop("WINDBG_TOOL_MCP_IN_PROCESS", None)
    else:
        env["WINDBG_TOOL_MCP_IN_PROCESS"] = "1"
    return env
class WindbgMcpSession:
    """JSON-RPC 2.0 stdio MCP client: newline default or explicit Content-Length framing."""

    def __init__(self, command, args=None, cwd=None, lsp_framing=False, default_timeout_s=15.0, mcp_args=None, allow_shared_daemon=False):
        self.command = command
        self.allow_shared_daemon = bool(allow_shared_daemon)
        self.args = list(mcp_args if (args is None and mcp_args is not None) else (args if args is not None else []))
        self.cwd = str(cwd) if cwd else None
        self.lsp_framing = bool(lsp_framing)
        self.default_timeout_s = float(default_timeout_s)
        self.proc = None
        self._cond = threading.Condition()
        self._inbox = _deque(maxlen=512)
        self._stderr_tail = _deque(maxlen=512)
        self.stderr_lines_total = 0
        self.stderr_bytes_total = 0
        self.inbox_overflow_dropped = 0
        self.non_json_stdout_lines = 0
        self.inbound_framing = None
        self.reader_error = None
        self._eof = False
        self._closed = False
        self._close_stats = {}
        self._write_lock = threading.Lock()
        self._next_req_id = 3
        self._threads = []

    def start(self):
        if self.proc is not None:
            return self
        argv = ([str(x) for x in self.command] if isinstance(self.command, (list, tuple)) else resolve_program_command(str(self.command))) + [str(a) for a in self.args]
        if self.cwd:
            Path(self.cwd).mkdir(parents=True, exist_ok=True)
        if launch_needs_heavy_lock(argv):
            hctx = acquire_heavy_tool_lock(DEFAULT_HEAVY_LOCK_DIR, "windbg_tool_native_mcp", timeout_s=180.0, poll_interval_s=1.5)
            ok_mem, _ = check_host_memory_ready(retries=45, sleep_s=1.0)
            if not ok_mem:
                hctx.release()
                raise OSError("host_commit_pressure_deferred_run_mcp_native_spawn_refused")
            self._heavy_session_lock = hctx
            hctx.touch()
        try:
            self.proc = subprocess.Popen(argv, shell=False, cwd=self.cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=mcp_session_env(self.allow_shared_daemon))
        except OSError:
            if getattr(self, '_heavy_session_lock', None) is not None:
                self._heavy_session_lock.release()
                self._heavy_session_lock = None
            raise
        t_err = threading.Thread(target=self._stderr_reader, daemon=True, name="mcp-stderr-reader")
        t_out = threading.Thread(target=self._stdout_reader, daemon=True, name="mcp-stdout-reader")
        self._threads = [t_err, t_out]
        t_err.start()
        t_out.start()
        return self

    def _stderr_reader(self):
        stream = self.proc.stderr
        try:
            while True:
                chunk = stream.readline(65536)
                if not chunk:
                    break
                with self._cond:
                    self.stderr_lines_total += 1
                    self.stderr_bytes_total += len(chunk)
                    self._stderr_tail.append(bytes(chunk[-2048:]))
        except (OSError, ValueError) as e:
            with self._cond:
                if self.reader_error is None:
                    self.reader_error = "stderr_reader_" + type(e).__name__
                self._cond.notify_all()

    def _stdout_reader(self):
        stream = self.proc.stdout
        try:
            seed = stream.readline(1048576)
            if not seed:
                return
            if seed.startswith(b"Content-Length:"):
                self.inbound_framing = "lsp"
                self._lsp_stream_loop(stream, seed)
            else:
                self.inbound_framing = "newline"
                self._ndjson_stream_loop(stream, seed)
        except Exception as e:
            with self._cond:
                self.reader_error = f"stdout_reader_{type(e).__name__}:{str(e)[:280]}"
        finally:
            self._mark_eof()

    def _lsp_stream_loop(self, stream, seed_line):
        held = seed_line
        clen, headers_seen = None, 0
        while True:
            while True:
                ln = held if held is not None else stream.readline(8192)
                held = None
                if not ln:
                    return
                if not ln.strip():
                    if headers_seen == 0:
                        continue
                    break
                headers_seen += 1
                m = re.search(rb"Content-Length\s*:\s*(\d+)", ln, re.I)
                if m:
                    clen = int(m.group(1))
            needed = clen
            if needed is None or needed <= 0 or needed > MCP_MAX_FRAME_BYTES:
                raise ValueError("invalid_lsp_content_length_header_value")
            body = bytearray()
            while len(body) < needed:
                part = stream.read(min(65536, needed - len(body)))
                if not part:
                    return
                body.extend(part)
            clen, headers_seen = None, 0
            self._handle_raw_frame(bytes(body))

    def _ndjson_stream_loop(self, stream, seed_line):
        pending = seed_line
        while pending:
            frame = bytearray(pending)
            while not frame.endswith(b"\n") and len(frame) < 8 * 1024 * 1024:
                extra = stream.readline(min(65536, 8 * 1024 * 1024 - len(frame)))
                if not extra:
                    break
                frame.extend(extra)
            if len(frame) >= 8 * 1024 * 1024 and not frame.endswith(b"\n"):
                tail_part = frame[-1:]
                overflow_left = 0
                while tail_part and not tail_part.endswith(b"\n") and overflow_left < 64 * 1024 * 1024:
                    tail_part = stream.readline(65536)
                    if not tail_part:
                        break
                    overflow_left += len(tail_part)
                with self._cond:
                    self.non_json_stdout_lines += 1
                pending = b"" if not tail_part else stream.readline(1048576)
            else:
                self._handle_raw_frame(bytes(frame))
                pending = stream.readline(1048576)

    def _handle_raw_frame(self, raw_bytes):
        trimmed = bytes(raw_bytes).strip()
        if not trimmed:
            return
        try:
            parsed = json.loads(trimmed.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            with self._cond:
                self.non_json_stdout_lines += 1
            return
        if not isinstance(parsed, dict):
            with self._cond:
                self.non_json_stdout_lines += 1
            return
        with self._cond:
            if len(self._inbox) >= int(self._inbox.maxlen or 512):
                self.inbox_overflow_dropped += 1
            self._inbox.append(parsed)
            self._cond.notify_all()

    def _mark_eof(self):
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def send_json(self, obj):
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        frame = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        del body
        if self.lsp_framing:
            wire = f"Content-Length: {len(frame)}\r\n\r\n".encode("ascii") + frame
        else:
            wire = frame + b"\n"
        with self._write_lock:
            if self.proc is None or self.proc.stdin is None:
                raise RuntimeError("mcp_session_not_started_or_closed")
            try:
                self.proc.stdin.write(wire)
                self.proc.stdin.flush()
            except (OSError, ValueError) as e:
                raise RuntimeError(f"mcp_stdin_write_failed:{type(e).__name__}") from e

    def read_message(self, msg_id, timeout_s=None):
        tmo = float(self.default_timeout_s if timeout_s is None else timeout_s)
        deadline = time.monotonic() + tmo
        target_id = int(msg_id)
        with self._cond:
            while True:
                items = list(self._inbox)
                found_index = -1
                for idx, item in enumerate(items):
                    if isinstance(item, dict) and type(item.get("id")) is int and item.get("id") == target_id:
                        found_index = idx
                        break
                if found_index >= 0:
                    result_msg = items[found_index]
                    self._inbox.clear()
                    self._inbox.extend(v for pos, v in enumerate(items) if pos != found_index)
                    return result_msg
                if self._eof:
                    tail_snip = bytes(b"".join(self._stderr_tail))[-1024:].decode("utf-8", errors="replace")
                    raise RuntimeError(f"mcp_stdout_eof_before_reply_id_{target_id}:{self.reader_error or 'closed'}:{tail_snip[-200:]}")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"mcp_timeout_waiting_message_id_{target_id}_after_{tmo}s")
                hl_watch = getattr(self, '_heavy_session_lock', None)
                if hl_watch is not None:
                    try:
                        hl_watch.touch()
                    except OSError:
                        touch_exception_nonfatal = None
                self._cond.wait(timeout=min(remaining, 0.5))

    def request(self, req_id, method, params, timeout_s=None):
        self.send_json({"jsonrpc": "2.0", "id": int(req_id), "method": str(method), "params": params if params is not None else {}})
        return self.read_message(int(req_id), timeout_s)

    def initialize(self, timeout_s=None):
        params = {"protocolVersion": "2024-11-05", "capabilities": {"client": {}}, "clientInfo": {"name": "mini-red-ttd-adapter", "version": "1.0"}}
        params["capabilities"] = {}
        resp = self.request(1, "initialize", params, timeout_s)
        if not isinstance(resp, dict) or "error" in resp:
            raise RuntimeError("mcp_initialize_error_or_non_dict_response")
        res = resp.get("result")
        if not isinstance(res, dict) or not isinstance(res.get("protocolVersion"), str) or not isinstance(res.get("capabilities"), dict):
            raise RuntimeError("mcp_initialize_result_missing_protocolVersion_or_capabilities")
        self.send_json({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return res

    def list_tools(self, timeout_s=None):
        resp = self.request(2, "tools/list", {}, timeout_s)
        if not isinstance(resp, dict) or "error" in resp or not isinstance(resp.get("result"), dict) or not isinstance(resp["result"].get("tools"), list):
            raise RuntimeError("mcp_tools_list_missing_tools_list_attribute")
        return list(resp["result"]["tools"])

    def call_tool(self, tool_name, arguments=None, timeout_s=60.0, req_id=None):
        if not isinstance(tool_name, str) or not tool_name or "\x00" in tool_name or len(tool_name) > 200:
            raise ValueError("MCP tool name invalid")
        resolved_id = int(self._next_req_id if req_id is None else req_id)
        if req_id is None:
            self._next_req_id += 1
        resp = self.request(resolved_id, "tools/call", {"name": tool_name, "arguments": dict(arguments or {})}, timeout_s)
        if not isinstance(resp, dict) or "error" in resp:
            raise RuntimeError("mcp_tools_call_returned_jsonrpc_error")
        return resp.get("result")

    def terminate_timed(self, proc):
        stats = {"process_returncode": None, "stdin_closed": True, "terminate_sent": False, "kill_sent": False}
        try:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except (OSError, ValueError):
                stats["stdin_closed"] = False
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                    stats["terminate_sent"] = True
                except (OSError, ValueError):
                    pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        stats["kill_sent"] = True
                    except (OSError, ValueError):
                        pass
                    # Exact spawned root PID tree fallback via taskkill only on this spawned PID.
                    if os.name == "nt" and proc.poll() is None:
                        try:
                            subprocess.run(["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"], shell=False, check=False,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                                           creationflags=no_window_flags(), env=child_env())
                        except (OSError, subprocess.SubprocessError):
                            pass
                    try:
                        proc.kill()
                    except (OSError, ValueError):
                        pass
        finally:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            for thread in self._threads:
                try:
                    thread.join(timeout=1.5)
                except RuntimeError:
                    pass
            for handle in (proc.stdout, proc.stderr):
                try:
                    if handle is not None:
                        handle.close()
                except (OSError, ValueError):
                    pass
        stats["process_returncode"] = proc.returncode
        return stats

    def close(self):
        if self._closed:
            return dict(self._close_stats)
        self._closed = True
        if self.proc is not None:
            self._close_stats = self.terminate_timed(self.proc)
            self._close_stats["process_pid"] = int(self.proc.pid)
            self._close_stats["isolation_mode"] = "mcp_in_process_isolated" if not self.allow_shared_daemon else ("shared_daemon_explicitly_allowed")
        hrel = getattr(self, '_heavy_session_lock', None)
        if hrel is not None:
            try:
                hrel.touch()
                hrel.release()
            except OSError as e:
                self._close_stats['heavy_lock_release_error'] = str(e)[:120]
            self._heavy_session_lock = None
        return dict(self._close_stats)

    def __enter__(self):
        return self.start() if self.proc is None else self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


# ============================ Trace discovery and record pipeline ============================

def query_target_image_info(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
        return {"verified": False, "reason": "pid_must_be_integer_greater_than_4", "pid": pid}
    if os.name != "nt":
        return {"verified": False, "reason": "win32_QueryFullProcessImageNameW_unavailable_here", "pid": int(pid)}
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    h = k32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return {"verified": False, "reason": "open_process_failed", "win_error": int(ctypes.get_last_error() or 0), "pid": int(pid)}
    try:
        buf = ctypes.create_unicode_buffer(32768)
        length = wintypes.DWORD(len(buf))
        ok = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(length))
        if not ok:
            return {"verified": False, "reason": "query_full_image_name_failed", "pid": int(pid)}
        image_path = str(buf.value)
        is_file_ok = False
        try:
            is_file_ok = Path(image_path).is_file()
        except OSError:
            is_file_ok = False
        return {"verified": bool(is_file_ok), "image_path": image_path, "image_name": Path(image_path).name,
                "image_bytes": int(Path(image_path).stat().st_size) if is_file_ok else 0, "pid": int(pid),
                "reason": None if is_file_ok else "image_path_not_existing_file"}
    except OSError as e:
        return {"verified": False, "reason": f"query_oserror_{type(e).__name__}", "pid": int(pid)}
    finally:
        k32.CloseHandle(h)


def decode_first_sixteen_hex(path):
    with open(path, "rb") as fh:
        return fh.read(16).hex()


def parse_ttd_log_bytes(out_bytes, err_bytes):
    combined = decode_log_bytes(out_bytes) + ("\n" if out_bytes and err_bytes else "") + decode_log_bytes(err_bytes)
    pids_set = set()
    for match in PID_RE.finditer(combined):
        val = int(match.group(1))
        if 0 <= val < 2**31:
            pids_set.add(val)
        if len(pids_set) >= 10000:
            break
    pids = sorted(pids_set)[:200]
    explicit, seen_low = [], set()
    for match in RUN_PATH_RE.finditer(combined):
        token_path = match.group(0).strip().strip('"').rstrip(".,;)")
        if token_path and token_path.lower() not in seen_low:
            seen_low.add(token_path.lower())
            explicit.append(token_path[:300])
        if len(explicit) >= 40:
            break
    for match in TRACE_CTX_RE.finditer(combined):
        token_path = match.group(1).strip().strip('"').rstrip(".,;)")
        if token_path and token_path.lower() not in seen_low:
            seen_low.add(token_path.lower())
            explicit.append(token_path[:300])
        if len(explicit) >= 40:
            break
    guessed = [p[:240] for p in explicit if not re.match(r"^[A-Za-z]:[\\/]", p) and not p.startswith("\\\\")]
    line_samples = []
    for match in TRACE_LINE_RE.finditer(combined):
        frag = match.group(0)[:220]
        if frag not in line_samples:
            line_samples.append(frag)
        if len(line_samples) >= 12:
            break
    return {"pids": pids, "pids_count": len(pids_set), "explicit_paths_literal_in_log": explicit[:40],
            "guessed_relative_candidates": guessed[:40], "trace_line_context_samples": line_samples}


def _bounded_log_bytes(path):
    try:
        p = Path(path)
        return p.read_bytes()[:MAX_LOG_DECODE_BYTES] if p.is_file() else b""
    except OSError:
        return b""


def snapshot_run_files(root):
    result = set()
    try:
        candidates = list(Path(root).rglob("*.run"))
    except OSError:
        return result
    for p in candidates:
        try:
            if p.is_file() and not p.is_symlink():
                result.add(str(p.resolve()))
        except OSError:
            continue
    return result


def classify_new_trace_files(before_paths, after_paths, size_map, min_trace_bytes):
    new_list = sorted(str(s) for s in (set(after_paths) - set(before_paths)) if str(s).lower().endswith(".run"))
    qualifying, too_small = [], []
    for sp in new_list:
        size_bytes = int(size_map.get(sp, 0) or 0)
        entry = (sp, size_bytes)
        if size_bytes > 0 and size_bytes >= int(min_trace_bytes):
            qualifying.append(entry)
        else:
            too_small.append(entry)
    return {"new_total_paths": [s for s, _ in qualifying] + [s for s, _ in too_small], "qualifying": qualifying, "too_small": too_small}


def _rel_posix_inside_file(abs_path_str, run_dir):
    p = Path(str(abs_path_str)).resolve()
    r = Path(run_dir).resolve()
    if not p.is_relative_to(r) or p == r:
        return None
    rel_s = p.relative_to(r).as_posix()
    return rel_s if is_safe_relative_path(rel_s) else None


def perform_ttd_record(mode, ttd_path, run_dir, profile, *, target_exe=None, target_args=(), pid=0,
                      max_file_mb=256, ring=False, num_vcpus=None, accept_eula=True, extra_safe_options=(),
                      explicit_out_file=None, timeout_s=180, min_trace_bytes=4096, precreated_trace_dir=None):
    run_dir = Path(run_dir).resolve()
    trace_dir = Path(precreated_trace_dir).resolve() if precreated_trace_dir is not None else run_dir / "traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    out_target = str(Path(explicit_out_file).resolve()) if explicit_out_file is not None else str(trace_dir.resolve())
    support_tokens_true = [k for k, v in (profile.get("support_flags") or {}).items() if v]
    if not support_tokens_true:
        support_tokens_true = None
    if mode == "launch":
        ttd_only_argv = build_ttd_launch_argv(ttd_path, target_exe, target_args, out_dir=out_target, max_file_mb=max_file_mb,
                                              ring=ring, num_vcpus=num_vcpus, accept_eula=accept_eula,
                                              extra_safe_options=extra_safe_options, supported_tokens=support_tokens_true,
                                              allow_no_help_option_set=False, no_ui=True)
    else:
        ttd_only_argv = build_ttd_attach_argv(ttd_path, pid, out_dir=out_target, max_file_mb=max_file_mb, ring=ring,
                                              num_vcpus=num_vcpus, accept_eula=accept_eula,
                                              extra_safe_options=extra_safe_options, supported_tokens=support_tokens_true,
                                              allow_no_help_option_set=False, no_ui=True)
    ttd_prefix = resolve_program_command(ttd_path)
    full_argv = ttd_prefix + ttd_only_argv[1:]
    (run_dir / "command_argv.json").write_text(json.dumps({"argv": full_argv}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    before_paths = snapshot_run_files(run_dir)
    runs_cwd = run_dir / "ttd_cwd"
    runs_cwd.mkdir(parents=True, exist_ok=True)
    out_log, err_log = run_dir / "ttd.part.out.log", run_dir / "ttd.err.log"
    run_info = run_argv_to_files(full_argv, runs_cwd, out_log, err_log, timeout_s, label=f"ttd_{mode}")

    after_paths = snapshot_run_files(run_dir)
    size_map = {}
    for raw_p in after_paths:
        try:
            size_map[raw_p] = int(Path(raw_p).stat().st_size)
        except OSError:
            size_map[raw_p] = 0
    cls = classify_new_trace_files(before_paths, after_paths, size_map, min_trace_bytes)
    parsed_logs = parse_ttd_log_bytes(_bounded_log_bytes(out_log), _bounded_log_bytes(err_log))
    (run_dir / "ttd_log_parse.json").write_text(json.dumps(parsed_logs, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    all_inside_details = []

    def build_details(entries_with_flag):
        for abs_p, size_b in entries_with_flag:
            rel = _rel_posix_inside_file(abs_p, run_dir)
            if rel:
                fp = Path(abs_p)
                all_inside_details.append({"path": rel, "bytes": int(size_b), "sha256": hash_file_sha256(fp),
                                           "magic_hex": decode_first_sixteen_hex(fp), "meets_min_trace_bytes": bool(size_b >= int(min_trace_bytes) and size_b > 0)})

    build_details([(s, size_map.get(s, 0)) for s in cls["new_total_paths"]])
    qualifying_details = [d for d in all_inside_details if d["meets_min_trace_bytes"]]
    ignored_outside_count = max(0, len(cls["new_total_paths"]) - len(all_inside_details))

    reasons, special_reason = [], None
    if run_info.get("deferred_reason") == "host_commit_pressure_deferred_run":
        reasons.append("host_commit_pressure_deferred_run")
    elif not run_info.get("spawned"):
        reasons.append("ttd_failed_to_spawn")
    if run_info.get("timed_out"):
        reasons.append("ttd_timeout")
    if run_info.get("spawned") and not run_info.get("timed_out") and run_info.get("returncode") != 0:
        reasons.append("ttd_nonzero_exit")
    if not all_inside_details:
        reasons.append("no_new_trace_files_created")
    elif not qualifying_details:
        reasons.append("new_trace_files_below_min_bytes")

    # Deduplicate preserving order
    reasons = list(dict.fromkeys(reasons))
    ok = not reasons
    status_text = "pass" if ok else "fail"
    artifact_rels = [d["path"] for d in all_inside_details] + [
        "ttd.part.out.log", "ttd.err.log", "command_argv.json", "ttd_log_parse.json"]
    core = {
        "tool": TOOL_NAME, "kind": f"record-{mode}", "status": status_text, "ok": ok, "returncode": 0 if ok else 1,
        "run_id": run_dir.name, "ttd_returncode": run_info.get("returncode"), "ttd_pid": run_info.get("pid"),
        "timed_out": bool(run_info.get("timed_out")), "elapsed_s": run_info.get("elapsed_s"),
        "spawn_error": run_info.get("spawn_error"), "deferred_reason": run_info.get("deferred_reason"),
        "ttd_exe_sha256": profile.get("ttd_exe_sha256"), "ttd_exe_sha256_of_invoked": hash_file_sha256(ttd_path) if Path(ttd_path).is_file() else None,
        "ttd_probe_cache_hit": bool(profile.get("cache_hit")), "help_sha256": profile.get("help_sha256"),
        "support_flags": profile.get("support_flags") or {}, "mode": mode, "target_pid_requested": int(pid) if mode == "attach" else None,
        "min_trace_bytes": int(min_trace_bytes), "max_file_mb": max_file_mb, "ring": bool(ring), "num_vcpus": num_vcpus,
        "timeout_s": int(timeout_s), "new_trace_count": len(all_inside_details), "qualifying_new_trace_count": len(qualifying_details),
        "new_trace_files": [d["path"] for d in all_inside_details], "new_traces_detail": all_inside_details,
        "qualifying_traces": qualifying_details,
        "stale_preexisting_run_count_ignored": len(before_paths - set(cls["new_total_paths"])),
        "stale_ignored_rel_paths": [_rel_posix_inside_file(s, run_dir) for s in sorted(before_paths)[:20] if _rel_posix_inside_file(s, run_dir)],
        "pids_parsed": parsed_logs["pids"], "explicit_trace_match_count": len(parsed_logs["explicit_paths_literal_in_log"]),
        "guessed_trace_match_count": len(parsed_logs["guessed_relative_candidates"]),
        "raw_logs": ["ttd.part.out.log", "ttd.err.log"], "reasons": reasons, "trace_log_parse_file_rel": "ttd_log_parse.json",
    }
    if ignored_outside_count:
        core["ignored_outside_run_dir_new_paths_count"] = int(ignored_outside_count)
    rec = finish_run_receipt(run_dir, core, artifact_rels)
    summary = {
        "status": status_text, "ok": ok, "returncode": 0 if ok else 1, "reasons": list(reasons), "run_id": run_dir.name,
        "ttd_returncode": core["ttd_returncode"], "timed_out": core["timed_out"], "new_trace_count": core["new_trace_count"],
        "qualifying_new_trace_count": len(qualifying_details), "new_trace_files": core["new_trace_files"][:20],
        "qualifying_traces_sample": qualifying_details[:5], "receipt_sha256": rec["receipt_sha256"],
        "ttd_exe_sha256": core["ttd_exe_sha256"], "cache_hit": core["ttd_probe_cache_hit"],
        "pids_parsed": parsed_logs["pids"][:20], "stale_run_count_ignored": core["stale_preexisting_run_count_ignored"],
    }
    for k in ("spawn_error", "deferred_reason"):
        if core.get(k):
            summary[k] = core[k]
    return summary, (0 if ok else 1)


def _validate_record_common_options(timeout_s, min_trace_bytes):
    if not isinstance(timeout_s, int) or isinstance(timeout_s, bool) or not (5 <= timeout_s <= 1200):
        raise ToolInputError("timeout_s_must_be_int_5_to_1200", error_code="invalid_option_range")
    if not isinstance(min_trace_bytes, int) or isinstance(min_trace_bytes, bool) or not (0 <= min_trace_bytes <= 64 * 1024 * 1024 * 1024):
        raise ToolInputError("min_trace_bytes_must_be_nonnegative", error_code="invalid_option_range")


def _validate_trace_out_file_collision(trace_out_file, run_dir):
    if trace_out_file is None:
        return None
    t_file = Path(str(trace_out_file)).expanduser()
    try:
        if t_file.exists():
            raise ToolInputError("TRACE_PATH_COLLISION", category="trace_collided", error_code="TRACE_PATH_COLLISION")
        if not t_file.parent.is_dir():
            raise ToolInputError("trace_out_file_parent_directory_must_exist", error_code="trace_parent_missing")
    except OSError as e:
        raise ToolInputError(f"trace_out_file_stat_error_{type(e).__name__}", error_code="trace_out_file_invalid") from None
    resolved = t_file.resolve()
    if resolved.suffix.lower() != ".run" or not resolved.is_relative_to(Path(run_dir).resolve()):
        raise ToolInputError("trace_out_file_must_be_dot_run_inside_run_dir", error_code="trace_out_file_invalid")
    return resolved


def run_record_launch(args):
    _validate_record_common_options(args.timeout_s, args.min_trace_bytes)
    target_exe = str(Path(args.launch_executable).expanduser().resolve())
    if not Path(target_exe).is_file():
        raise ToolInputError("launch_executable_not_found_as_file", error_code="target_exe_missing")
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="record")
    out_file_checked = _validate_trace_out_file_collision(getattr(args, "trace_out_file", None), run_dir)
    profile = get_ttd_profile(cache_root, run_dir, ttd_dir=args.ttd_dir, ttd_exe=args.ttd_exe, force_probe=bool(args.force_ttd_probe))
    if not profile.get("ttd_exe"):
        note = run_dir / "probe_failure.json"
        note.write_text(json.dumps({"profile": profile}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        rec = finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "record-launch", "status": "fail", "ok": False,
                                 "returncode": 1, "run_id": run_dir.name, "reasons": ["ttd_help_profile_unverified"],
                                 "new_traces_detail": []}, ["probe_failure.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name,
                "reasons": ["ttd_help_profile_unverified"], "receipt_sha256": rec["receipt_sha256"]}, 1
    try:
        return perform_ttd_record("launch", str(Path(profile["ttd_exe"]).resolve()), run_dir, profile,
                                  target_exe=target_exe, target_args=tuple(args.target_args or ()),
                                  max_file_mb=args.max_file_mb, ring=bool(args.ring), num_vcpus=args.num_vcpus,
                                  accept_eula=args.accept_eula, extra_safe_options=tuple(args.extra_option or ()),
                                  explicit_out_file=out_file_checked, timeout_s=args.timeout_s,
                                  min_trace_bytes=args.min_trace_bytes)
    except ValueError as e:
        raise ToolInputError(str(e)[:240], category="unsupported_ttd_option", error_code="unsupported_ttd_option") from None


def run_record_attach(args):
    if not getattr(args, "allow_attach", False):
        raise ToolInputError("ATTACH_ACK_REQUIRED", category="attach_ack_required", error_code="ATTACH_ACK_REQUIRED")
    pid = args.pid
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 4:
        raise ToolInputError("pid_must_be_greater_than_4", error_code="invalid_pid")
    _validate_record_common_options(args.timeout_s, args.min_trace_bytes)
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="record")
    img_info = query_target_image_info(pid)
    if not img_info.get("verified"):
        info_p = run_dir / "unverified_target.json"
        info_p.write_text(json.dumps(img_info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        rec = finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "record-attach", "status": "fail", "ok": False,
                                 "returncode": 1, "run_id": run_dir.name, "pid": int(pid),
                                 "reasons": ["target_process_image_unverifiable"], "new_traces_detail": [],
                                 "attach_refused_before_spawn": True}, ["unverified_target.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name,
                "reasons": ["target_process_image_unverifiable"], "image_verified": False,
                "receipt_sha256": rec["receipt_sha256"]}, 1
    out_file_checked = _validate_trace_out_file_collision(getattr(args, "trace_out_file", None), run_dir)
    profile = get_ttd_profile(cache_root, run_dir, ttd_dir=args.ttd_dir, ttd_exe=args.ttd_exe, force_probe=bool(args.force_ttd_probe))
    if not profile.get("ttd_exe"):
        note = run_dir / "probe_failure.json"
        note.write_text(json.dumps({"profile": profile}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "record-attach", "status": "fail", "ok": False,
                                     "returncode": 1, "run_id": run_dir.name, "reasons": ["ttd_help_profile_unverified"],
                                     "new_traces_detail": []}, ["probe_failure.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name, "reasons": ["ttd_help_profile_unverified"]}, 1
    try:
        return perform_ttd_record("attach", str(Path(profile["ttd_exe"]).resolve()), run_dir, profile, pid=int(pid),
                                  max_file_mb=args.max_file_mb, ring=bool(args.ring), num_vcpus=args.num_vcpus,
                                  accept_eula=args.accept_eula, extra_safe_options=tuple(args.extra_option or ()),
                                  explicit_out_file=out_file_checked, timeout_s=args.timeout_s,
                                  min_trace_bytes=args.min_trace_bytes)
    except ValueError as e:
        raise ToolInputError(str(e)[:240], category="unsupported_ttd_option", error_code="unsupported_ttd_option") from None


def run_find_ttd(args):
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="find_ttd")
    profile = get_ttd_profile(cache_root, run_dir, ttd_dir=args.ttd_dir, ttd_exe=args.ttd_exe, force_probe=bool(args.force_probe))
    p_dump = run_dir / "ttd_verified_profile.json"
    p_dump.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ok = bool(profile.get("ttd_exe")) and bool(profile.get("support_flags"))
    core = {"tool": TOOL_NAME, "kind": "find-ttd", "status": "pass" if ok else "fail", "ok": ok, "returncode": 0 if ok else 1,
            "run_id": run_dir.name, "ttd_exe_sha256": profile.get("ttd_exe_sha256"), "help_sha256": profile.get("help_sha256"),
            "flags_found": profile.get("flags_found") or [], "support_flags": profile.get("support_flags") or {},
            "cache_hit": bool(profile.get("cache_hit")), "support_flags_file_rel": "ttd_verified_profile.json",
            "reasons": [] if ok else [profile.get("probe_error") or "ttd_probe_failed"], "verified_by_runtime_execution": ok}
    rec = finish_run_receipt(run_dir, core, ["ttd_verified_profile.json"])
    summary = dict(core)
    summary.pop("support_flags", None)
    summary["support_flags_true_tokens"] = sorted(k for k, v in (profile.get("support_flags") or {}).items() if v)
    summary["support_flags_all_false"] = [k for k, v in (profile.get("support_flags") or {}).items() if not v]
    summary["ttd_exe_name"] = Path(str(profile["ttd_exe"])).name if profile.get("ttd_exe") else None
    summary["tried_count"] = len(profile.get("tried") or [])
    summary["receipt_sha256"] = rec["receipt_sha256"]
    return summary, (0 if ok else 1)


def run_install_ttd(args):
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="install_ttd")
    inner_tmp_dir = cache_root / "inner_msix_staging"
    dest_dir = Path(str(args.dest_dir)).expanduser().resolve() if args.dest_dir else (run_dir / "ttd_flat").resolve()
    if args.dest_dir:
        # Ensure explicit external dest is under out_root/work-root containment for safe receipt ownership; default uses run_dir.
        if not dest_dir.is_relative_to(run_dir.resolve()):
            raise ToolInputError("dest_dir_must_stay_inside_run_directory_for_verifiable_artifacts", error_code="unsafe_out_dir")
    bundle_path = None
    transport_sha = None
    diagnostic_links = []
    if args.bundle_file:
        p_b = Path(str(args.bundle_file)).expanduser().resolve()
        if not p_b.is_file():
            raise ToolInputError("bundle_file_not_found", error_code="bundle_file_missing")
        bundle_path = p_b
    else:
        try:
            if args.windbg_msix_url:
                target_url = str(args.windbg_msix_url)
                diagnostic_links = [target_url]
            else:
                html_bytes = http_fetch_bounded("https://aka.ms/windbg/download", 8 * 1024 * 1024, timeout_s=20, extra_headers={"Accept": "text/html,*/*"}, github_only=False)
                html_text = html_bytes.decode("utf-8", errors="replace")
                seen_links = []
                for link in MSIX_LINK_RE.findall(html_text):
                    if link not in seen_links:
                        seen_links.append(link)
                diagnostic_links = seen_links
                target_url = next((x for x in seen_links if "windbg" in x.lower()), seen_links[0]) if seen_links else None
                if not target_url:
                    raise DownloadLimitError("download_page_contained_no_msix_or_msixbundle_links")
            dl_path = cache_root / f"windbg_msix_transport_{secrets.token_hex(8)}.bundle"
            dl = http_stream_download(target_url, dl_path, MAX_MSIX_COMPRESSED_BYTES, timeout_s=args.timeout_s, github_only=False)
            transport_sha = dl["sha256"]
            bundle_path = Path(dl["path"])
        except (OSError, urllib.error.URLError, ValueError, DownloadLimitError) as e:
            links_doc = {"diagnostic_msix_links": diagnostic_links[:50], "diagnostic_links_count": len(diagnostic_links), "transport_error": f"{type(e).__name__}: {str(e)[:200]}"}
            (run_dir / "download_diagnostic_links.json").write_text(json.dumps(links_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "install-ttd", "status": "untested", "ok": False,
                                         "returncode": 1, "run_id": run_dir.name, "error": links_doc["transport_error"],
                                         "diagnostic_links_count": len(diagnostic_links), "reasons": ["msix_download_unavailable_clean_untested"],
                                         "operator_trust_broken_files_created": 0, "new_traces_detail": []},
                               ["download_diagnostic_links.json"])
            return {"status": "untested", "ok": False, "returncode": 1, "error_code": "msix_download_untested",
                    "error": links_doc["transport_error"], "diagnostic_links_count": len(diagnostic_links),
                    "diagnostic_links_sample": diagnostic_links[:5], "reasons": ["msix_download_unavailable_clean_untested"]}, 1

    try:
        extracted, ex_meta = extract_ttd_nested_msix(bundle_path, dest_dir, inner_tmp_dir)
    except (zipfile.BadZipFile, EOFError) as e:
        raise ToolInputError(f"malformed_zip_or_msix_structure_{type(e).__name__}", error_code="invalid_malformed_archive") from None
    rels_inside = [p.resolve().relative_to(run_dir.resolve()).as_posix() for p in extracted if p.resolve().is_relative_to(run_dir.resolve())]
    ttd_exe = next((p for p in extracted if p.name.lower() == "ttd.exe"), None)
    verified_rt = False
    rt_rc = None
    if ttd_exe and ttd_exe.is_file() and ttd_exe.resolve().is_relative_to(run_dir.resolve()):
        pr = probe_ttd_help_once(resolve_program_command(str(ttd_exe.resolve())) + ["-acceptEula", "-help"], run_dir / "post_install_probe", 15.0, "post_ttd")
        verified_rt = bool(pr["ok"])
        rt_rc = pr["returncode"]
    core = {"tool": TOOL_NAME, "kind": "install-ttd", "status": "pass" if verified_rt else "unproven_partial",
            "ok": bool(verified_rt), "returncode": 0 if verified_rt else 1, "run_id": run_dir.name,
            "extracted_count": len(extracted), "extracted_relative_files": rels_inside[:50],
            "ttd_exe_sha256": hash_file_sha256(ttd_exe) if ttd_exe and ttd_exe.is_file() else None,
            "transport_sha256": transport_sha, "verified_by_runtime_execution": verified_rt,
            "post_extract_help_returncode": rt_rc, "diagnostic_links_count": len(diagnostic_links), "extraction_safety": ex_meta,
            "reasons": [] if verified_rt else ["extracted_files_present_but_TTD_exe_help_execution_not_verified_or_external"],
            "new_traces_detail": []}
    rec = finish_run_receipt(run_dir, core, rels_inside)
    summary = dict(core)
    summary.pop("extraction_safety", None)
    summary["receipt_sha256"] = rec["receipt_sha256"]
    return summary, (0 if core["ok"] else 1)


def _stage_persistent_payload(src_root, dst_root, rel_files):
    src_root, dst_root = Path(src_root), Path(dst_root).resolve()
    staged = []
    for rel_p in rel_files:
        rel_norm = str(rel_p).replace("\\", "/")
        try:
            src_full = (src_root.resolve() / rel_norm).resolve()
            rel_true = PurePosixPath(str(rel_p.replace("\\", "/"))) if isinstance(rel_p, str) else rel_norm
            rel_local = Path(*PurePosixPath(rel_norm).parts)
        except (ValueError, TypeError):
            raise ArchiveSecurityError("invalid_relative_payload_entry_shape")
        target = (dst_root / rel_local).resolve()
        if not target.is_relative_to(dst_root) or target == dst_root:
            raise ArchiveSecurityError("persistent_payload_copy_target_escape")
        if target.is_symlink():
            raise ArchiveSecurityError("persistent_payload_file_symlink_refused")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(str(src_full), str(target))
        staged.append(target.resolve())
    return staged


def run_install_windbg_tool(args):
    """Install windbg-tool from pinned verified GitHub asset, --release-url, cached zip, or real repo discovery."""
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="wt_install")
    expected_sha, expected_size = None, None
    publisher_evidence = {}
    source_mode = "pinned_default_v0_4_0"
    linked_files_to_record = []

    if args.asset_zip_file:
        src_zip = Path(str(args.asset_zip_file)).expanduser().resolve()
        if not src_zip.is_file():
            raise ToolInputError("asset_zip_file_missing", error_code="file_not_found")
        dl_path = _copy_file_into_dir(src_zip, cache_root / "asset_archives")
        expected_sha = str(args.publisher_sha256 or "").lower() or hash_file_sha256(dl_path)
        source_mode = "local_asset_zip_for_test_or_operator_offline_install"
    elif args.release_url or args.discover_repo or args.repo:
        if args.release_url:
            asset_name = Path(urllib.parse.urlparse(str(args.release_url)).path).name or "windbg-tool-release.zip"
            target = str(args.release_url)
            expected_sha = str(args.publisher_sha256 or "").lower() or None
        else:
            source_mode = "github_api_discovery"
            disc = discover_windbg_repo_and_releases(repo_override=args.repo)
            publisher_evidence["discovery"] = {k: v for k, v in disc.items() if k != "filtered_assets"}
            if not disc.get("ok"):
                diagnostics_p = run_dir / "windbg_discovery_untested.json"
                diagnostics_p.write_text(json.dumps(publisher_evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                status_txt = disc.get("status", "untested")
                finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "install-windbg-tool", "status": status_txt, "ok": False,
                                             "returncode": 1, "run_id": run_dir.name, "error": disc.get("error"), "reasons": ["windbg_tool_discovery_or_probe_unavailable_no_fake_binary_created"],
                                             "new_traces_detail": []}, ["windbg_discovery_untested.json"])
                return {"status": status_txt, "ok": False, "returncode": 1, "error_code": "windbg_tool_untested",
                        "error": disc.get("error"), "reasons": ["windbg_tool_discovery_or_probe_unavailable_no_fake_binary_created"]}, 1
            chosen_a = disc["asset"]
            asset_name = chosen_a["name"]
            target = chosen_a["browser_download_url"]
            expected_sha = (str(chosen_a.get("publisher_digest") or "").replace("sha256:", "").strip().lower() or None)
            expected_size = int(chosen_a["size"]) if isinstance(chosen_a.get("size"), int) else None
            if target.lower() == PINNED_WT_URL.lower():
                expected_sha, expected_size = PINNED_WT_SHA256, PINNED_WT_SIZE
        url_low = target.lower()
        if not (url_low.endswith(".zip") or url_low.endswith(".exe")):
            url_low_name = urllib.parse.urlparse(target).path.lower()
            if not (url_low_name.endswith(".zip") or url_low_name.endswith(".exe")):
                raise ToolInputError("release_url_asset_must_end_in_zip_or_exe", error_code="invalid_release_asset_url")
        if asset_name.lower().endswith(".zip") == False or asset_name.lower().endswith(".exe"):
            source_mode += "_direct_exe_asset" if asset_name.lower().endswith(".exe") else ""
        try:
            u_hash_tag = hashlib.sha256((str(target) + ':' + str(expected_sha or '')).encode('utf-8')).hexdigest()[:16]
            dl_path = cache_root / "asset_archives" / f"wt_dl_{u_hash_tag}.asset"
            if dl_path.exists():
                _unlink_quiet(dl_path)
            dl_info = http_stream_download(target, dl_path, MAX_WT_DOWNLOAD_BYTES, timeout_s=args.timeout_s, github_only=True)
        except (OSError, urllib.error.URLError, DownloadLimitError, ToolInputError) as e:
            err_doc = {"error": f"{type(e).__name__}: {str(e)[:300]}", "url_attempted_host": urllib.parse.urlparse(target).hostname}
            p_err = run_dir / "windbg_download_untested.json"
            p_err.write_text(json.dumps(err_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "install-windbg-tool", "status": "untested", "ok": False,
                                         "returncode": 1, "run_id": run_dir.name, "error": err_doc["error"],
                                         "reasons": ["network_or_transport_unavailable"], "new_traces_detail": []}, ["windbg_download_untested.json"])
            return {"status": "untested", "ok": False, "returncode": 1, "error_code": "windbg_tool_download_untested",
                    "error": err_doc["error"], "reasons": ["network_or_transport_unavailable"]}, 1
    else:
        target = PINNED_WT_URL
        expected_sha = str(args.publisher_sha256 or PINNED_WT_SHA256).strip().lower()
        expected_size = PINNED_WT_SIZE if expected_sha == PINNED_WT_SHA256.lower() else None
        source_mode = "pinned_default_official_github_release_v0_4_0"
        cache_hash_suffix = hashlib.sha256(target.encode("utf-8")).hexdigest()[:16]
        dl_path = cache_root / "asset_archives" / f"wt_pinned_dl_{cache_hash_suffix}.zip"
        expected_archive_bytes_zero = 0
        del expected_archive_bytes_zero
        try:
            http_stream_download(target, dl_path, MAX_WT_DOWNLOAD_BYTES, timeout_s=args.timeout_s, github_only=True)
        except (OSError, urllib.error.URLError, DownloadLimitError, ToolInputError) as e:
            err_doc = {"error": f"{type(e).__name__}: {str(e)[:300]}", "url_attempted": target}
            p_err = run_dir / "windbg_download_untested.json"
            p_err.write_text(json.dumps(err_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "install-windbg-tool", "status": "untested", "ok": False,
                                         "returncode": 1, "run_id": run_dir.name, "error": err_doc["error"],
                                         "reasons": ["network_or_transport_unavailable"], "new_traces_detail": []}, ["windbg_download_untested.json"])
            return {"status": "untested", "ok": False, "returncode": 1, "error_code": "windbg_tool_download_untested",
                    "error": err_doc["error"], "url_attempted_exact": target, "reasons": ["network_or_transport_unavailable"],
                    "archive_integrity_states_recorded_for_status": "untested"}, 1

    actual_sha = hash_file_sha256(dl_path)
    actual_size = int(dl_path.stat().st_size)
    if expected_size is not None and actual_size != int(expected_size):
        _unlink_quiet(dl_path)
        raise ArchiveSecurityError(f"windbg_asset_size_mismatch_expected_{expected_size}_got_{actual_size}")
    if expected_sha and actual_sha.lower() != expected_sha.lower():
        _unlink_quiet(dl_path)
        raise ArchiveSecurityError(f"windbg_asset_publisher_sha256_digest_mismatch_expected_{expected_sha}_got_{actual_sha}")

    extract_root = run_dir / "wt_extracted"
    try:
        wt_exe_in_run, extracted_files = extract_windbg_zip_staged(dl_path, extract_root)
    except zipfile.BadZipFile as e:
        raise ToolInputError("windbg_asset_zip_corrupt_or_not_zip", error_code="archive_bad_zip") from None

    payload_rel = _rel_posix_inside_file(wt_exe_in_run, run_dir)
    persistent_root = cache_root / "windbg_tool_runtime" / f"{PINNED_WT_SHA256[:12]}"
    if args.asset_zip_file or args.release_url or args.repo:
        persistent_root = cache_root / "windbg_tool_runtime" / f"release_{actual_sha[:12]}"
    persistent_root.mkdir(parents=True, exist_ok=True)
    rel_exes = {p.resolve().relative_to(extract_root.resolve()).as_posix() for p in extracted_files}
    staged_persistent = _stage_persistent_payload(extract_root, persistent_root, rel_exes)
    wt_exe_persistent = next((p for p in staged_persistent if p.name == Path(wt_exe_in_run).name), None)
    if wt_exe_persistent is None:
        raise ArchiveSecurityError("could_not_stage_persistent_windbg_tool_exe")

    hd = probe_windbg_help_cache(str(wt_exe_persistent), cache_root, timeout_s=20.0)
    verified_run = bool(hd.get("root_help_ok"))
    help_rels = []
    for help_name in ["help_root.txt"] + [f"help_{s}.txt" for s in hd.get("subhelps", {})]:
        cf = cache_root / help_name
        if cf.is_file():
            dst_h = run_dir / "help_copies" / help_name
            dst_h.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(cf), str(dst_h))
            help_rels.append(f"help_copies/{help_name}")

    state_doc = {"windbg_tool_exe": str(wt_exe_persistent), "windbg_tool_exe_sha256": hash_file_sha256(wt_exe_persistent),
                 "root_help_sha256": hash_file_sha256(cache_root / "help_root.txt") if (cache_root / "help_root.txt").is_file() else None,
                 "subcommand_help_files": [f"help_{k}.txt" for k in sorted(hd.get("subhelps", {}))],
                 "cache_help_files": hd.get("probed_help_files_in_cache") or [], "source_mode": source_mode,
                 "publisher_evidence": publisher_evidence, "install_verified_by_help": verified_run,
                 "downloaded_archive_bytes": actual_size, "downloaded_archive_sha256": actual_sha}
    atomic_write_json(cache_root / "windbg_tool_state.json", state_doc)
    manifest_p = run_dir / "install_manifest_summary.json"
    manifest_p.write_text(json.dumps(state_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    artifact_rels = list(dict.fromkeys(list(help_rels) + [payload_rel, "install_manifest_summary.json", "payload_exe_rel.txt"]))
    artifact_rels = [r for r in artifact_rels if r]
    (run_dir / "payload_exe_rel.txt").write_text(str(payload_rel) + "\n", encoding="utf-8")
    core = {"tool": TOOL_NAME, "kind": "install-windbg-tool", "status": "pass" if verified_run else "fail",
            "ok": verified_run, "returncode": 0 if verified_run else 1, "run_id": run_dir.name, "source_mode": source_mode,
            "asset_archive_sha256": actual_sha, "asset_archive_bytes": actual_size,
            "windbg_tool_exe_sha256": state_doc["windbg_tool_exe_sha256"], "root_help_sha256": state_doc["root_help_sha256"],
            "root_commands": parse_windbg_root_commands(hd.get("root_help", "")), "help_subcommands_cached": sorted(hd.get("subhelps", {}).keys()),
            "subcommand_help_cache_names": state_doc["subcommand_help_files"], "help_cache_dir_help_files_verified": len(state_doc["cache_help_files"]),
            "verified_by_runtime_execution": verified_run, "binary_leaf_selected_name": Path(wt_exe_in_run).name,
            "publisher_evidence_sha_fields_in_reports": publisher_evidence != {}, "new_traces_detail": [],
            "reasons": [] if verified_run else ["installed_windbg_tool_root_help_probe_failed"]}
    # Exact selected leaf recorded
    core["payload_leaf_rel_path"] = payload_rel
    rec = finish_run_receipt(run_dir, core, artifact_rels)
    summary = dict(core)
    summary["receipt_sha256"] = rec["receipt_sha256"]
    return summary, (0 if verified_run else 1)


def _copy_file_into_dir(src_path, dst_dir):
    d = Path(dst_dir)
    d.mkdir(parents=True, exist_ok=True)
    out = d / Path(src_path).name
    shutil.copyfile(str(src_path), str(out))
    return out.resolve()


def _read_slice_text(path):
    try:
        p = Path(path)
        if not p.is_file():
            return ""
        return decode_log_bytes(p.read_bytes()[:MAX_LOG_DECODE_BYTES])
    except OSError:
        return ""


def run_status(args):
    try:
        out_root, cache_root = _bound_paths(args)
    except ToolInputError:
        out_root, cache_root = None, Path(str(args.cache_dir)).resolve() if getattr(args, "cache_dir", None) else default_status_cache()
    candidates = [str(c) for c in iter_ttd_candidates(ttd_dir=getattr(args, "ttd_dir", "AUTO"), ttd_exe=args.ttd_exe) if _candidate_exists_safe(c)]
    ttd_cache_info = _load_json_quiet(cache_root / "ttd_probe.json") if cache_root else {}
    wt_state = _load_json_quiet(cache_root / "windbg_tool_state.json") if cache_root else {}
    try:
        mem = read_global_memory_snapshot()
    except OSError as e:
        mem = {"error": f"{type(e).__name__}: {str(e)[:120]}"}
    payload = {
        "status": "pass", "ok": True, "tool": TOOL_NAME, "tool_version": TOOL_VERSION,
        "ttd_candidate_count": len(candidates), "ttd_candidates_display": candidates[:8],
        "ttd_probe_cache_present": bool(ttd_cache_info.get("entries")), "ttd_cached_probe_entries": len(ttd_cache_info.get("entries") or {}),
        "windbg_tool_cached_exe_basename": Path(str(wt_state.get("windbg_tool_exe") or "")).name if wt_state.get("windbg_tool_exe") else None,
        "windbg_tool_cached_help_ok": bool(wt_state.get("install_verified_by_help")),
        "default_heavy_lock_dir": str(DEFAULT_HEAVY_LOCK_DIR), "host_memory_snapshot": mem,
        "attach_ack_explicit_required": True,
    }
    return payload, 0


def default_status_cache():
    return Path(tempfile.gettempdir()) / "mini_red_ttd_runs" / ".status_cache_readonly"


def _candidate_exists_safe(p):
    try:
        return Path(str(p)).is_file()
    except OSError:
        return False


def run_open_trace(args):
    tf = Path(str(args.trace_file)).expanduser()
    try:
        exists = tf.is_file()
        size_b = int(tf.stat().st_size) if exists else 0
    except OSError:
        exists, size_b = False, 0
    if not exists:
        raise ToolInputError("trace_file_missing_or_not_regular_file", error_code="trace_file_missing")
    if size_b == 0:
        raise ToolInputError("trace_file_is_zero_bytes", error_code="trace_file_empty")
    if not isinstance(args.timeout_s, int) or not (5 <= args.timeout_s <= 600):
        raise ToolInputError("timeout_s_must_be_int_5_to_600", error_code="invalid_option_range")
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="open_trace")
    wt_path = resolve_windbg_tool_exe(args.windbg_tool_exe, cache_root)
    wt_prefix = resolve_program_command(str(wt_path.resolve()))
    hd = probe_windbg_help_cache(str(wt_path.resolve()), cache_root, extra_help_cmds=("open", "trace", "session"), timeout_s=20.0)
    plan = build_open_trace_argv(wt_prefix, hd["root_help"], hd["root_commands"], hd["subhelps"], str(tf.resolve()))
    if not plan.get("supported"):
        rej_p = run_dir / "unsupported_open_trace_switch.json"
        rej_p.write_text(json.dumps({"rejected_reasons": plan.get("reasons"), "method": plan.get("method")}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "open-trace", "status": "fail", "ok": False, "returncode": 1,
                                     "run_id": run_dir.name, "refused_before_subprocess_spawn": True,
                                     "reasons": ["open_trace_switch_not_verified_in_help", "unsupported_switch_clean_refusal"],
                                     "help_root_sha256": hash_file_sha256(cache_root / "help_root.txt") if (cache_root / "help_root.txt").is_file() else None,
                                     "new_traces_detail": []}, ["unsupported_open_trace_switch.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name,
                "reasons": ["open_trace_switch_not_verified_in_help"], "refused_before_subprocess_spawn": True}, 1

    arr_p = run_dir / "command_argv.json"
    arr_p.write_text(json.dumps({"argv": plan["argv"], "method": plan.get("method")}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cwd_run = run_dir / "open_private_dir"
    cwd_run.mkdir(parents=True, exist_ok=True)
    out_log, err_log = run_dir / "open_stdout.log", run_dir / "open_stderr.log"
    res = run_argv_to_files(plan["argv"], cwd_run, out_log, err_log, args.timeout_s, label="windbg_open")
    parsed = _parse_session_like_tokens(_read_slice_text(out_log) + "\n" + _read_slice_text(err_log), args.trace_file)
    (run_dir / "open_result_parse.json").write_text(json.dumps(parsed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    bang_found = bool(parsed["bang_error_detected"])
    ttd_ok = bool(res.get("spawned") and not res.get("timed_out") and not res.get("spawn_error")
                  and res.get("returncode") == 0 and not bang_found)
    reasons = []
    if parsed.get("deferred_reason") == "host_commit_pressure_deferred_run":
        reasons.append("host_commit_pressure_deferred_run")
    elif not res.get("spawned"):
        reasons.append("windbg_tool_spawn_failed")
        if res.get("spawn_error"):
            reasons.append("spawn_error_present")
    if res.get("timed_out"):
        reasons.append("open_trace_timeout")
    if res.get("returncode") not in (None, 0):
        reasons.append("windbg_tool_nonzero_exit_code")
    if bang_found:
        reasons.append("bang_error_text_detected_in_output")
    status_s = "pass" if not reasons else "fail"
    rels = ["command_argv.json", "open_stdout.log", "open_stderr.log", "open_result_parse.json"]
    finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "open-trace", "status": status_s, "ok": not reasons,
                                 "returncode": 0 if not reasons else 1, "run_id": run_dir.name,
                                 "windbg_tool_returncode": res.get("returncode"), "windbg_tool_sha256": hash_file_sha256(wt_path),
                                 "command_method": plan.get("method"), "bang_error_detected": bang_found,
                                 "timed_out": bool(res.get("timed_out")), "programmatic_parse_fields": parsed.get("fields", {}),
                                 "reasons": reasons, "raw_stdout_file_rel": "open_stdout.log", "new_traces_detail": []}, rels)
    return {"status": status_s, "ok": not reasons, "returncode": 0 if not reasons else 1, "run_id": run_dir.name,
            "windbg_tool_returncode": res.get("returncode"), "timed_out": bool(res.get("timed_out")), "reasons": reasons,
            "bang_error_detected": bang_found, "programmatic_parse_fields": parsed.get("fields", {}),
            "command_method": plan.get("method")}, (0 if not reasons else 1)


def _parse_session_like_tokens(combined_text, trace_file_str):
    text = combined_text or ""
    sid_m = re.search(r"\"session_id\"\s*:\s*\"?([A-Za-z0-9_-]{1,120})\"?", text)
    cid_m = re.search(r"\"cursor_id\"\s*:\s*\"?([A-Za-z0-9_-]{1,120})\"?", text)
    pos_m = [m.group(0)[:120] for m in POSITION_RE.finditer(text[:2 * 1024 * 1024])][:10]
    pos_count = sum(1 for _ in POSITION_RE.finditer(text[:2 * 1024 * 1024]))
    fields = {"session_id_observed": sid_m.group(1) if sid_m else None, "cursor_id_observed": cid_m.group(1) if cid_m else None,
              "position_matches_count": int(pos_count), "position_context_sample": pos_m,
              "namespaces": "programmatic_parse_fields_is_regex_derived_only_raw_output_in_hashed_log_files"}
    out = {"fields": fields, "bang_error_detected": bool(re.search(r"!error", text, re.I)), "attempted_trace_file_suffix": Path(str(trace_file_str)).name}
    return out


def run_replay_command(args):
    timeout_s = args.timeout_s
    if not isinstance(timeout_s, int) or not (5 <= timeout_s <= 300):
        raise ToolInputError("replay_timeout_s_must_be_int_5_to_300", error_code="invalid_option_range")
    trace_f = None
    if args.session_id is not None:
        if not isinstance(args.session_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", args.session_id):
            raise ToolInputError("session_id_must_match_A-Za-z0-9_underscore_dash_1_to_120", error_code="invalid_session_id")
    else:
        if not args.trace_file:
            raise ToolInputError("trace_file_or_session_id_required", error_code="missing_trace_or_session")
        p = Path(str(args.trace_file)).expanduser()
        try:
            ok_f = p.is_file()
            sz = int(p.stat().st_size) if ok_f else 0
        except OSError:
            ok_f, sz = False, 0
        if not ok_f or sz < 1024:
            raise ToolInputError("trace_file_must_exist_and_be_at_least_1024_bytes_for_replay",
                                 error_code="trace_file_missing_or_too_small", extra={"trace_size_bytes": int(sz)})
        trace_f = str(p.resolve())
    if args.command_text is None and args.session_id is not None:
        command_text = None
    else:
        command_text = args.command_text
    if command_text is not None and ("\x00" in str(command_text) or not str(command_text).strip()):
        raise ToolInputError("command_text_cannot_be_empty_or_NUL", error_code="invalid_command_text")

    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="replay_cmd")
    wt_path = resolve_windbg_tool_exe(args.windbg_tool_exe, cache_root)
    wt_prefix = resolve_program_command(str(wt_path.resolve()))
    hd = probe_windbg_help_cache(str(wt_path.resolve()), cache_root,
                                 extra_help_cmds=("info", "exec", "command", "run", "replay", "open", "trace", "session", "debug"),
                                 timeout_s=20.0)
    plan = build_replay_command_argv(wt_prefix, hd["root_help"], hd["root_commands"], hd["subhelps"],
                                     trace_file_abs=trace_f, session_id=args.session_id, target_command=command_text,
                                     cursor_token=args.cursor_token)
    if not plan.get("supported"):
        (run_dir / "replay_refusal_reasons.json").write_text(json.dumps({"reasons": plan.get("reasons")}, ensure_ascii=False) + "\n", encoding="utf-8")
        finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "replay-command", "status": "fail", "ok": False, "returncode": 1,
                                     "run_id": run_dir.name, "reasons": ["replay_switches_unsupported_in_help_refused_cleanly"],
                                     "programmatic_parse_fields": {}, "new_traces_detail": []}, ["replay_refusal_reasons.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name,
                "reasons": list(plan.get("reasons") or ["replay_switches_unsupported_in_help_refused_cleanly"]),
                "command_switch_refused_cleanly": True}, 1

    (run_dir / "command_argv.json").write_text(json.dumps({"argv": plan["argv"], "id_option": plan.get("id_option")}, ensure_ascii=False) + "\n", encoding="utf-8")
    cwd_p = run_dir / "replay_private"
    cwd_p.mkdir(parents=True, exist_ok=True)
    out_log, err_log = run_dir / "replay_stdout.log", run_dir / "replay_stderr.log"
    res = run_argv_to_files(plan["argv"], cwd_p, out_log, err_log, timeout_s, label="wt_replay")
    text_comb = _read_slice_text(out_log) + "\n" + _read_slice_text(err_log)
    pos_iter = POSITION_RE.finditer(text_comb[:MAX_LOG_DECODE_BYTES])
    pos_matches = []
    pos_count = 0
    for m in pos_iter:
        pos_count += 1
        if len(pos_matches) < 12:
            pos_matches.append(m.group(0)[:120])
        if pos_count > 50000:
            break
    cur_matches = []
    for m in re.finditer(r"\"cursor_id\"\s*:\s*\"?([A-Za-z0-9_-]{1,120})|\bcursor_token\s*[:=]\s*\"?([A-Za-z0-9_.-]{1,120})", text_comb):
        val = m.group(1) or m.group(2)
        if val and val not in cur_matches:
            cur_matches.append(val)
        if len(cur_matches) >= 20:
            break
    bang_error = bool(re.search(r"!error", text_comb[:MAX_LOG_DECODE_BYTES], re.I))
    prog_fields = {"position_matches_total_capped": pos_count, "position_matches": pos_matches,
                   "cursor_tokens_observed": cur_matches[:10], "bang_error_detected": bang_error,
                   "read_note": "position_info_extracted_programmatically_raw_stdout_saved_and_hashed_in_replay_stdout_log"}
    parse_file = run_dir / "programmatic_parse.json"
    parse_file.write_text(json.dumps(prog_fields, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    ok = bool(res.get("spawned") and not res.get("timed_out") and res.get("returncode") == 0 and not bang_error)
    reasons = []
    if res.get("deferred_reason"):
        reasons.append(res["deferred_reason"])
    if not res.get("spawned"):
        reasons.append("windbg_tool_not_spawned")
    if res.get("timed_out"):
        reasons.append("replay_command_timeout")
    if res.get("returncode") not in (None, 0):
        reasons.append("windbg_tool_nonzero_exit")
    if bang_error:
        reasons.append("bang_error_output_must_not_be_classified_as_success")
    status_s = "pass" if ok else "fail"
    rels = ["command_argv.json", "replay_stdout.log", "replay_stderr.log", "programmatic_parse.json"]
    core = {"tool": TOOL_NAME, "kind": "replay-command", "status": status_s, "ok": ok, "returncode": 0 if ok else 1,
            "run_id": run_dir.name, "windbg_tool_returncode": res.get("returncode"), "timed_out": bool(res.get("timed_out")),
            "bang_error_detected": bang_error, "id_option": plan.get("id_option"), "id_option_used": plan.get("id_option_used"),
            "programmatic_parse_fields": prog_fields, "reasons": reasons, "raw_stdout_log_rel": "replay_stdout.log", "new_traces_detail": []}
    rec = finish_run_receipt(run_dir, core, rels)
    return {"status": status_s, "ok": ok, "returncode": 0 if ok else 1, "run_id": run_dir.name, "reasons": reasons,
            "windbg_tool_returncode": res.get("returncode"), "bang_error_detected": bang_error,
            "id_option": plan.get("id_option"), "programmatic_parse_fields": prog_fields,
            "receipt_sha256": rec["receipt_sha256"]}, (0 if ok else 1)


def run_verify_command(args):
    ok, reasons, info = verify_receipt(args.receipt)
    return {"status": "pass" if ok else "fail", "ok": ok, "returncode": 0 if ok else 1, "reasons": list(reasons),
            "verified_files": info["verified_files"], "receipt_sha256": info["receipt_sha256"]}, (0 if ok else 1)


def _kv_pairs(items, error_code):
    out = {}
    for raw in items or ():
        s = str(raw)
        if "=" not in s:
            raise ToolInputError("argument_pair_requires_KEY_EQUALS_VALUE_syntax", error_code=error_code)
        k, v = s.split("=", 1)
        if not k or "\x00" in k or "\x00" in v or len(k) > 120:
            raise ToolInputError("argument_pair_has_empty_or_NUL_key", error_code=error_code)
        out[k] = _parse_prim_value(v)
    return out


def _parse_prim_value(v):
    if v == "true":
        return True
    if v == "false":
        return False
    if v == "null":
        return None
    if re.fullmatch(r"-?\d{1,18}", v or ""):
        return int(v)
    return v


def _find_tool_schema(tools, name):
    for item in tools:
        if isinstance(item, dict) and item.get("name") == name:
            schema = item.get("inputSchema")
            return item, (schema if isinstance(schema, dict) else None)
    return None, None


def _tool_result_is_error(obj):
    return isinstance(obj, dict) and obj.get("isError") is True


def _extract_session_and_cursor_from_obj(obj):
    source_obj = obj.get("structuredContent") if (isinstance(obj, dict) and isinstance(obj.get("structuredContent"), dict) and obj.get("structuredContent")) else obj
    txt = json.dumps(source_obj, ensure_ascii=False) if not isinstance(source_obj, str) else source_obj
    m_s = re.search(r"\"?session_id\"?\s*[:=]\s*\"?([A-Za-z0-9_-]{1,120})", txt)
    m_c = re.search(r"\"?cursor_id\"?\s*[:=]\s*\"?([A-Za-z0-9_-]{1,120})", txt)
    return (m_s.group(1) if m_s else None), (m_c.group(1) if m_c else None)


def _flatten_tool_result_text(res):
    try:
        base = json.dumps(res, ensure_ascii=False)
    except (TypeError, ValueError):
        base = str(res)
    extras = []
    if isinstance(res, dict) and isinstance(res.get("content"), list):
        for entry in res["content"][:64]:
            if isinstance(entry, dict) and isinstance(entry.get("text"), str):
                extras.append(entry["text"][:20000])
    return base + "\n" + "\n".join(extras)


def _mcp_call_decide(descriptor_schema, user_kv, auto_bind_values, allow_auto_bind_names):
    if not isinstance(descriptor_schema, dict) or not isinstance(descriptor_schema.get("properties"), dict):
        return {"call_supported": False, "reason": "tool_inputSchema_missing_properties_dict"}
    props = descriptor_schema["properties"]
    accepted, dropped = {}, []
    for k, v in (user_kv or {}).items():
        if k in props:
            accepted[k] = v
        else:
            dropped.append(k)
    if allow_auto_bind_names:
        for bind_key, bind_val in (auto_bind_values or {}).items():
            if bind_key in props and bind_key not in accepted and bind_val is not None:
                accepted[bind_key] = bind_val if not isinstance(bind_val, str) else str(bind_val)
    required = descriptor_schema.get("required")
    required_keys = [str(x) for x in required] if isinstance(required, list) else []
    missing_required = [k for k in required_keys if k not in accepted]
    return {"call_supported": not missing_required, "arguments": accepted, "dropped_non_schema_keys": sorted(dropped),
            "missing_required_keys": missing_required, "reason": None if not missing_required else "missing_required_schema_arguments"}


def run_mcp_probe(args):
    timeout_init = args.mcp_timeout_s
    if not isinstance(timeout_init, int) or not (1 <= timeout_init <= 120):
        raise ToolInputError("mcp_timeout_s_must_be_int_1_to_120", error_code="invalid_option_range")
    call_timeout = args.call_timeout_s
    if not isinstance(call_timeout, int) or not (5 <= call_timeout <= 600):
        raise ToolInputError("call_timeout_s_must_be_int_5_to_600", error_code="invalid_option_range")
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="mcp_probe")
    wt_file = resolve_windbg_tool_exe(args.mcp_exe, cache_root)
    base_cmd = resolve_program_command(str(wt_file.resolve()))
    extra_mcp_args = list(args.mcp_args) if args.mcp_args is not None else ([] if str(wt_file).lower().endswith(".py") else ["mcp"])
    cwd_session = run_dir / "mcp_cwd"
    cwd_session.mkdir(exist_ok=True)
    session_store_default = run_dir / "session_state.json"
    session_file_external = Path(str(args.session_file)).expanduser().resolve() if args.session_file else None
    prior_store = _load_json_quiet(session_file_external) if session_file_external else {}
    prior_sid = prior_store.get("session_id") if isinstance(prior_store, dict) else None
    prior_cid = prior_store.get("cursor_id") if isinstance(prior_store, dict) else None

    open_arg_kv = _kv_pairs(args.open_arg, "invalid_open_arg_pair")
    then_arg_kv = _kv_pairs(getattr(args, "then_arg", None), "invalid_then_arg_pair")

    sess = WindbgMcpSession(base_cmd, args=extra_mcp_args, cwd=str(cwd_session), lsp_framing=bool(args.lsp_framing),
                            default_timeout_s=timeout_init, allow_shared_daemon=bool(getattr(args, "allow_shared_daemon", False)))
    mcp_ok, initialize_result, tools = False, None, []
    handshake_steps_done = {"initialize_response_valid": False, "initialized_notification_sent": True, "tools_list_valid": False}
    err_text = None
    open_result, then_result = None, None
    sess_id = prior_sid
    cur_id = prior_cid
    open_decide_info = None
    then_decide_info = None
    open_called_name = None
    called_then_name = None
    sid_bound_for_then, cid_bound_for_then = None, None
    tools_raw_bounded = []
    try:
        sess.start()
        try:
            initialize_result = sess.initialize(timeout_init)
            handshake_steps_done["initialize_response_valid"] = True
            handshake_steps_done["initialized_notification_sent"] = True
        except (TimeoutError, RuntimeError, ValueError, OSError) as e:
            err_text = f"initialize_handshake_error:{type(e).__name__}:{str(e)[:200]}"
        if handshake_steps_done["initialize_response_valid"]:
            try:
                tools = sess.list_tools(timeout_init)
                handshake_steps_done["tools_list_valid"] = True
            except (TimeoutError, RuntimeError, ValueError, OSError) as e:
                err_text = f"tools_list_error:{type(e).__name__}:{str(e)[:200]}"

        mcp_ok = bool(handshake_steps_done["initialize_response_valid"] and handshake_steps_done["tools_list_valid"])
        if mcp_ok:
            # Save bounded list of tool descriptors (cap 2000 entries) and write full JSON list to <run>/tools_list.json.
            tools_raw_bounded = [dict(t) if isinstance(t, dict) else {"non_dict_entry": repr(type(t).__name__)} for t in tools[:2000]]
            (run_dir / "tools_list.json").write_text(json.dumps(tools_raw_bounded, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

            if args.call_open:
                if not args.open_tool_name:
                    open_decide_info = {"call_performed": False, "reason": "open_tool_name_not_supplied_default_none_never_silently_chose_mutation_tool"}
                else:
                    desc, schema = _find_tool_schema(tools, args.open_tool_name)
                    if desc is None:
                        open_decide_info = {"call_performed": False, "reason": "requested_open_tool_not_in_tools_list"}
                    else:
                        dec = _mcp_call_decide(schema, open_arg_kv, {}, False)
                        open_decide_info = dict(dec)
                        if dec["call_supported"]:
                            try:
                                open_result = sess.call_tool(args.open_tool_name, dec["arguments"], timeout_s=call_timeout, req_id=3)
                                if _tool_result_is_error(open_result):
                                    raise RuntimeError("mcp_open_tool_result_isError_true_not_a_successful_open")
                                open_called_name = args.open_tool_name
                                open_decide_info["call_performed"] = True
                                (run_dir / "mcp_open_call_result.json").write_text(json.dumps(open_result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                                oid_sid, oid_cid = _extract_session_and_cursor_from_obj(open_result)
                                if oid_sid is not None:
                                    sess_id = oid_sid
                                if oid_cid is not None:
                                    cur_id = oid_cid
                            except (TimeoutError, RuntimeError, ValueError, OSError) as e:
                                open_decide_info["call_performed"] = False
                                open_decide_info["call_error"] = f"{type(e).__name__}: {str(e)[:200]}"
                            open_decide_info.pop("call_supported", None)
                        else:
                            open_decide_info["call_performed"] = False

            if args.then_call_tool:
                desc_t, schema_t = _find_tool_schema(tools, args.then_call_tool)
                if desc_t is None:
                    then_decide_info = {"call_performed": False, "reason": "then_tool_not_in_tools_list"}
                else:
                    dec_t = _mcp_call_decide(schema_t, then_arg_kv, {"session_id": sess_id, "cursor_id": cur_id}, True)
                    then_decide_info = dict(dec_t)
                    sid_bound_for_then = sess_id
                    cid_bound_for_then = cur_id
                    if dec_t["call_supported"]:
                        try:
                            then_result = sess.call_tool(args.then_call_tool, dec_t["arguments"], timeout_s=call_timeout, req_id=4)
                            if _tool_result_is_error(then_result):
                                raise RuntimeError("mcp_then_tool_result_isError_true_failure_preserved")
                            called_then_name = args.then_call_tool
                            then_decide_info["call_performed"] = True
                            (run_dir / "mcp_then_call_result.json").write_text(json.dumps(then_result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                        except (TimeoutError, RuntimeError, ValueError, OSError) as e:
                            then_decide_info["call_performed"] = False
                            then_decide_info["call_error"] = f"{type(e).__name__}: {str(e)[:200]}"
                        then_decide_info.pop("call_supported", None)
                    else:
                        then_decide_info["call_performed"] = False
    finally:
        close_stats = sess.close()

    # Persist session state locally into run directory and optional explicit session store file (atomic).
    state_payload = {"session_id": sess_id, "cursor_id": cur_id, "schema_version": 1,
                     "semantics": "local_client_side_json_handle_cache_only_simulated_external_session_persistence"}
    atomic_write_json(session_store_default, state_payload)
    if session_file_external is not None:
        try:
            session_file_external.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(session_file_external, state_payload)
        except OSError as e:
            state_payload["session_file_write_error"] = f"{type(e).__name__}:{str(e)[:120]}"

    stderr_tail_raw = b"".join(list(sess._stderr_tail))[-65536:]
    (run_dir / "mcp_stderr_tail.bin").write_bytes(stderr_tail_raw)
    art_rels = ["session_state.json", "mcp_stderr_tail.bin"]
    if mcp_ok and (run_dir / "tools_list.json").is_file():
        art_rels.append("tools_list.json")
    if (run_dir / "mcp_open_call_result.json").is_file():
        art_rels.append("mcp_open_call_result.json")
    if (run_dir / "mcp_then_call_result.json").is_file():
        art_rels.append("mcp_then_call_result.json")
    meta_close_path = run_dir / "mcp_session_close_stats.json"
    meta_close_doc = {"close_stats": close_stats, "handshake_steps_done": handshake_steps_done, "mcp_err_text": err_text,
                      "inbound_stdout_framing": sess.inbound_framing, "lsp_framing_requested": bool(args.lsp_framing),
                      "non_json_stdout_lines": sess.non_json_stdout_lines, "inbox_overflow_dropped": sess.inbox_overflow_dropped,
                      "sessions_cwd_rel": "mcp_cwd"}
    meta_close_path.write_text(json.dumps(meta_close_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    art_rels.append("mcp_session_close_stats.json")

    tool_names = [str(t["name"]) for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]
    then_text = _flatten_tool_result_text(then_result) if then_result is not None else ""
    pos_in_then = [m.group(0)[:100] for m in POSITION_RE.finditer(then_text[:1000000])][:10]
    then_prog_fields = {"then_call_performed": called_then_name is not None, "then_call_tool_name": called_then_name,
                        "position_in_snapshot_result": (("position" in then_text.lower()) if then_result is not None else None),
                        "session_id_bound_to_then_call": sid_bound_for_then if called_then_name else None,
                        "session_id_in_then_text": (bool(str(sid_bound_for_then) in then_text) if (called_then_name and sid_bound_for_then is not None) else None),
                        "position_matches_list": pos_in_then,
                        "previous_session_loaded_from_store_file": prior_sid is not None or prior_cid is not None}

    reasons = []
    if not mcp_ok:
        reasons.append(err_text or "mcp_handshake_or_tools_list_failed")
    for explicit_diag in (open_decide_info, then_decide_info):
        if isinstance(explicit_diag, dict) and explicit_diag.get("call_performed") is False and explicit_diag.get("call_error"):
            reasons.append("explicit_mcp_call_error:" + str(explicit_diag["call_error"])[:160])
    status_s = "pass" if (mcp_ok and not reasons) else "fail"
    mcp_ok = status_s == "pass"
    status_s = "pass" if mcp_ok else "fail"
    core = {"tool": TOOL_NAME, "kind": "mcp-probe", "status": status_s, "ok": mcp_ok, "returncode": 0 if mcp_ok else 1,
            "run_id": run_dir.name, "mcp_handshake_proven": mcp_ok, "mcp_protocol_version": initialize_result.get("protocolVersion") if isinstance(initialize_result, dict) else None,
            "server_info_name_only": (initialize_result.get("serverInfo") or {}).get("name") if isinstance((initialize_result or {}).get("serverInfo"), dict) else None,
            "tools_count": len(tools), "tool_names": tool_names[:180], "tools_list_file_rel": "tools_list.json" if mcp_ok else None,
            "call_open_performed": open_called_name is not None, "open_tool_name_used": open_called_name,
            "call_open_diagnostics_rel": open_decide_info, "orchestration": then_decide_info, "programmatic_parse_fields": then_prog_fields,
            "session_state_in_run_rel": "session_state.json", "session_store_file_semantics": state_payload["semantics"],
            "session_handles_extent": {"session_id_present": sess_id is not None, "cursor_id_present": cur_id is not None},
            "stderr_debug_lines_total": sess.stderr_lines_total, "stderr_bytes_read": sess.stderr_bytes_total,
            "close_stats_rel": "mcp_session_close_stats.json", "cleanup_stats": close_stats, "reasons": reasons, "new_traces_detail": []}
    rec = finish_run_receipt(run_dir, core, art_rels)
    out_summary = {"status": status_s, "ok": mcp_ok, "returncode": 0 if mcp_ok else 1, "reasons": reasons,
                   "mcp_handshake_proven": mcp_ok, "mcp_protocol_version": core["mcp_protocol_version"],
                   "tools_count": core["tools_count"], "tool_names_count": len(tool_names), "tool_names_sample": tool_names[:20],
                   "tool_names_exact_in_receipt": True, "call_open_performed": core["call_open_performed"],
                   "then_call_tool_performed": called_then_name is not None, "programmatic_parse_fields": then_prog_fields,
                   "session_state_in_run_written": True, "session_id_loaded_or_bound": (sess_id is not None),
                   "stderr_debug_lines_total": sess.stderr_lines_total, "close_stats": close_stats,
                   "errors_handshake_or_tools": err_text, "probe_work_cwd_created": True, "run_id": run_dir.name,
                   "receipt_sha256": rec["receipt_sha256"]}
    return out_summary, (0 if mcp_ok else 1)


def run_plan_launch(args):
    _validate_record_common_options(args.timeout_s, args.min_trace_bytes)
    target_exe = str(Path(args.launch_executable).expanduser().resolve())
    out_root, cache_root = _bound_paths(args)
    run_dir = fresh_run_dir(out_root, prefix="plan_launch")
    planned_trace_dir = run_dir / "planned_traces"
    planned_trace_dir.mkdir(parents=True, exist_ok=False)
    profile = get_ttd_profile(cache_root, run_dir, ttd_dir=args.ttd_dir, ttd_exe=args.ttd_exe, force_probe=bool(args.force_ttd_probe))
    if not profile.get("ttd_exe"):
        p = run_dir / "probe_failure.json"
        p.write_text(json.dumps({"profile_error": profile.get("probe_error")}, ensure_ascii=False) + "\n", encoding="utf-8")
        finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "plan-launch", "status": "fail", "ok": False, "returncode": 1,
                                     "run_id": run_dir.name, "reasons": ["ttd_help_profile_unverified"], "new_traces_detail": []}, ["probe_failure.json"])
        return {"status": "fail", "ok": False, "returncode": 1, "reasons": ["ttd_help_profile_unverified"], "run_id": run_dir.name}, 1
    try:
        pure_argv = build_ttd_launch_argv(profile["ttd_exe"], target_exe, tuple(args.target_args or ()), out_dir=str(planned_trace_dir),
                                          max_file_mb=args.max_file_mb, ring=bool(args.ring), num_vcpus=args.num_vcpus,
                                          accept_eula=args.accept_eula, extra_safe_options=tuple(args.extra_option or ()),
                                          supported_tokens=[k for k, v in (profile.get("support_flags") or {}).items() if v] or None,
                                          allow_no_help_option_set=False, no_ui=True)
    except ValueError as e:
        raise ToolInputError(str(e)[:200], category="unsupported_ttd_option", error_code="unsupported_ttd_option") from None
    pl_doc = {"ttd_only_argv": pure_argv, "target_args_untouched_after_launch": True, "planned_trace_directory_rel": "planned_traces"}
    (run_dir / "plan_payload.json").write_text(json.dumps(pl_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    rec = finish_run_receipt(run_dir, {"tool": TOOL_NAME, "kind": "plan-launch", "status": "pass", "ok": True, "returncode": 0,
                                       "run_id": run_dir.name, "ttd_only_argv": [Path(str(pure_argv[0])).name] + pure_argv[1:],
                                       "launch_index": pure_argv.index("-launch") if "-launch" in pure_argv else -1,
                                       "out_directory_already_created_in_run_plan": True, "new_traces_detail": [],
                                       "reasons": []}, ["plan_payload.json"])
    return {"status": "pass", "ok": True, "returncode": 0, "run_id": run_dir.name, "ttd_only_argv": pure_argv,
            "out_dir_relative_in_run_trees": "planned_traces", "receipt_sha256": rec["receipt_sha256"]}, 0


def run_self_test():
    checks = []

    def check(name, condition):
        if not condition:
            raise AssertionError("self_test_failed:" + name)
        checks.append(name)

    check("utf16le_bom_decodes", "PID:101" in decode_log_bytes(b"\xff\xfe" + "PID:101\r\ntrace".encode("utf-16le")))
    check("utf16le_null_ratio_decodes_without_bom", "trace" in decode_log_bytes("Trace written to file.run\r\n".encode("utf-16le")).lower())
    check("utf8_decodes_clean_ascii", decode_log_bytes("plain-trace log".encode("utf-8")) == "plain-trace log")

    args_out = str(Path(tempfile.gettempdir()).resolve())
    ta = ("arg with spaces", "& echo bad", '"quoted arg"')
    argv_plain = build_ttd_launch_argv("TTD.exe", sys.executable, target_args=ta, out_dir=args_out)
    li = argv_plain.index("-launch")
    tail_expected = ["-launch", str(Path(sys.executable).resolve())] + list(ta)
    check("launch_flag_is_last_option_before_program_tail_unchanged", argv_plain[li:] == tail_expected and len(argv_plain) - li == len(tail_expected))
    check("acceptEula_and_out_precede_launch_and_noui_present", argv_plain[1] == "-acceptEula" and "-out" in argv_plain[:li] and "-noUI" in argv_plain[:li])
    check("future_target_args_after_launch_never_prefixed_ttd", argv_plain[len(argv_plain) - len(ta):] == list(ta))

    check("max_file_bounds_reject_0_and_999999", _raises_type(ValueError, lambda: build_ttd_launch_argv("t.exe", sys.executable, max_file_mb=0)) and _raises_type(ValueError, lambda: build_ttd_launch_argv("t.exe", sys.executable, max_file_mb=999999)))
    check("vcpus_bounds_reject_zero_and_over_64", _raises_type(ValueError, lambda: build_ttd_launch_argv("t.exe", sys.executable, num_vcpus=0)) and _raises_type(ValueError, lambda: build_ttd_launch_argv("t.exe", sys.executable, num_vcpus=65)))
    partial_sup = {"-acceptEula", "-maxFile", "-out", "-launch"}
    check("absent_ring_flag_in_help_raises_valueerror", _raises_type(ValueError, lambda: build_ttd_launch_argv("t.exe", sys.executable, ring=True, supported_tokens=partial_sup)))
    check("allow_no_help_option_set_explicit_override_builds", "-ring" in build_ttd_launch_argv("t.exe", sys.executable, ring=True, supported_tokens=partial_sup, allow_no_help_option_set=True))

    at_argv = build_ttd_attach_argv("TTD.exe", 4321, out_dir=args_out)
    check("attach_tail_matches_pid_at_end", at_argv[-2:] == ["-attach", "4321"] and "-out" in at_argv[:-2] and _raises_type(ValueError, lambda: build_ttd_attach_argv("TTD.exe", 4)))
    check("heavy_lock_predicate_truth_table", launch_needs_heavy_lock([r"C:\x\TTD.exe", "-help"]) and launch_needs_heavy_lock([r"C:\x\TTDAnalyze.exe"]) and launch_needs_heavy_lock([r"C:\x\windbg-tool.exe", "mcp"]) and not launch_needs_heavy_lock([sys.executable, "-B", "mock_ttd.py"]) and launch_needs_heavy_lock(["x"], force_heavy_arg=True))

    zi_ok = zipfile.ZipInfo("TTD.exe")
    zi_ok.file_size, zi_ok.compress_size = 12345, 9000
    zi_bad1, zi_bad2, zi_bad3 = zipfile.ZipInfo("../evil.dll"), zipfile.ZipInfo("C:/evil.dll"), zipfile.ZipInfo("TTD.exe")
    zi_bad3.external_attr = 0o120777 << 16
    check("zip_single_member_validator_ok_on_normal_file", check_zip_info_safe(zi_ok, 0) == 12345)
    check("zip_validator_rejects_traversal_drive_and_symlink", _raises_type(ArchiveSecurityError, lambda: check_zip_info_safe(zi_bad1)) and _raises_type(ArchiveSecurityError, lambda: check_zip_info_safe(zi_bad2)) and _raises_type(ArchiveSecurityError, lambda: check_zip_info_safe(zi_bad3)))
    zi_over = zipfile.ZipInfo("big.dll")
    zi_over.file_size = MAX_ZIP_MEMBER_BYTES + 1
    check("zip_single_member_over_400MB_cap_rejected", _raises_type(ArchiveSecurityError, lambda: check_zip_info_safe(zi_over)) and not is_selectable_ttd_inner_member("nested/deep1/deep2/TTD.exe") and is_selectable_ttd_inner_member("amd64/TTDReplay.dll") and is_selectable_ttd_inner_member("TTD.exe"))

    check("exact_option_distinguishes_prefix_names", exact_option_in_text("--trace-file F", "--trace-file") and not exact_option_in_text("--trace-file F", "--trace") and exact_option_in_text("  --session <ID>", "--session") and not exact_option_in_text("  --session-id <ID>", "--session"))
    cmds = parse_windbg_root_commands("Usage: x\nCommands:\n  open    Open trace\n  trace   Trace ops\n  mcp     MCP server\nOptions:\n  --help\n      continuation\n")
    check("root_command_indent_parsing_exact_tokens", cmds == ["open", "trace", "mcp"])
    check("relative_path_safety_guard", is_safe_relative_path("traces/x.run") and not is_safe_relative_path("../x.run") and not is_safe_relative_path("C:/x.run") and not is_safe_relative_path("trace/../../x.run"))

    before_p = {"C:/a/old01.run"}
    cgood = classify_new_trace_files(before_p, before_p | {"C:/a/new01.run"}, {"C:/a/old01.run": 999999, "C:/a/new01.run": 5000}, 4096)
    cempty = classify_new_trace_files(before_p, before_p, {"C:/a/old01.run": 999999}, 4096)
    check("snapshot_diff_ignores_stale_run_files", cgood["new_total_paths"] == ["C:/a/new01.run"] and len(cgood["qualifying"]) == 1 and not cempty["new_total_paths"])
    parsed_lg = parse_ttd_log_bytes("Recording of process (PID:40968) on trace file: C:\\tmp\\p01.run".encode("utf-8"), b"")
    check("log_regex_parses_pid2600_and_trace_path", parsed_lg["pids"] == [40968] and any("p01.run" in p for p in parsed_lg["explicit_paths_literal_in_log"]))
    check("session_id_regex_1_to_120_clean", bool(SESSION_ID_RE.fullmatch("sess-001_a")) and not SESSION_ID_RE.fullmatch("bad/id;rm") and not SESSION_ID_RE.fullmatch("x" * 121))
    check("compact_bounded_caps_below_16kb", len(compact_bounded({"status": "pass", "reasons": ["x" * 100000]}).encode("utf-8")) < 16000)
    return {"status": "pass", "ok": True, "count": len(checks), "passed": len(checks), "failed": 0, "checks": checks}


def _raises_type(expected_cls, fn):
    try:
        fn()
    except expected_cls:
        return True
    except Exception:
        return False
    return False


def _common_out_options(sp):
    sp.add_argument("--out", default=None)
    sp.add_argument("--work-root", default=None)
    sp.add_argument("--cache-dir", default=None)


def _ttd_selector_options(sp):
    sp.add_argument("--ttd-dir", default="AUTO")
    sp.add_argument("--ttd-exe", default=None)


def _parser():
    p = ToolArgumentParser(prog=TOOL_NAME, description="TTD recording and windbg-tool replay/Attach/MCP tool.")
    p.add_argument("--self-test", action="store_true", help="Run pure in-memory self-test checks and exit.")
    sub = p.add_subparsers(dest="command", required=False)

    run_status_p = sub.add_parser("status")
    run_status_p.add_argument("--ttd-dir", default="AUTO")
    run_status_p.add_argument("--ttd-exe", default=None)
    run_status_p.add_argument("--cache-dir", default=None)
    run_status_p.add_argument("--out", default=None)

    ftd = sub.add_parser("find-ttd")
    _common_out_options(ftd); _ttd_selector_options(ftd)
    ftd.add_argument("--force-probe", action="store_true", default=False)

    itd = sub.add_parser("install-ttd")
    _common_out_options(itd)
    itd.add_argument("--windbg-msix-url", default=None)
    itd.add_argument("--bundle-file", default=None)
    itd.add_argument("--dest-dir", default=None)
    itd.add_argument("--timeout-s", type=int, default=120)

    for cmd_name in ("plan-launch", "record-launch"):
        sp = sub.add_parser(cmd_name)
        _common_out_options(sp); _ttd_selector_options(sp)
        sp.add_argument("--force-ttd-probe", action="store_true", default=False)
        sp.add_argument("--launch-executable", "--target-exe", dest="launch_executable", required=True)
        sp.add_argument("--target-arg", "--dtarget-arg", dest="target_args", action="append", default=None)
        sp.add_argument("--max-file-mb", dest="max_file_mb", type=int, default=256)
        sp.add_argument("--ring", action="store_true", default=False)
        sp.add_argument("--num-vcpus", dest="num_vcpus", type=int, default=None)
        sp.add_argument("--accept-eula", dest="accept_eula", action=argparse.BooleanOptionalAction, default=True)
        sp.add_argument("--extra-option", action="append", default=None)
        sp.add_argument("--trace-out-file", default=None)
        sp.add_argument("--timeout-s", type=int, default=180)
        sp.add_argument("--min-trace-bytes", type=int, default=4096)

    rat = sub.add_parser("record-attach")
    _common_out_options(rat); _ttd_selector_options(rat)
    rat.add_argument("--force-ttd-probe", action="store_true", default=False)
    rat.add_argument("--pid", type=int, required=True)
    rat.add_argument("--allow-attach", action="store_true", default=False)
    rat.add_argument("--max-file-mb", dest="max_file_mb", type=int, default=256)
    rat.add_argument("--ring", action="store_true", default=False)
    rat.add_argument("--num-vcpus", dest="num_vcpus", type=int, default=None)
    rat.add_argument("--accept-eula", dest="accept_eula", action=argparse.BooleanOptionalAction, default=True)
    rat.add_argument("--extra-option", action="append", default=None)
    rat.add_argument("--trace-out-file", default=None)
    rat.add_argument("--timeout-s", type=int, default=180)
    rat.add_argument("--min-trace-bytes", type=int, default=4096)

    iwt = sub.add_parser("install-windbg-tool")
    _common_out_options(iwt)
    iwt.add_argument("--release-url", default=None)
    iwt.add_argument("--repo", default=None)
    iwt.add_argument("--discover-repo", action="store_true", default=False)
    iwt.add_argument("--asset-zip-file", default=None)
    iwt.add_argument("--publisher-sha256", default=None)
    iwt.add_argument("--timeout-s", type=int, default=90)

    ot = sub.add_parser("open-trace")
    _common_out_options(ot)
    ot.add_argument("--trace-file", required=True)
    ot.add_argument("--windbg-tool-exe", "--windbg-tool", dest="windbg_tool_exe", default=None)
    ot.add_argument("--timeout-s", type=int, default=120)

    rc = sub.add_parser("replay-command")
    _common_out_options(rc)
    rc.add_argument("--trace-file", default=None)
    rc.add_argument("--session-id", default=None)
    rc.add_argument("--command", dest="command_text", default=None)
    rc.add_argument("--cursor-token", default=None)
    rc.add_argument("--windbg-tool-exe", "--windbg-tool", dest="windbg_tool_exe", default=None)
    rc.add_argument("--timeout-s", type=int, default=60)

    mp = sub.add_parser("mcp-probe")
    _common_out_options(mp)
    mp.add_argument("--windbg-tool-exe", "--windbg-tool", "--exe", dest="mcp_exe", default=None)
    mp.add_argument("--mcp-arg", dest="mcp_args", action="append", default=None)
    mp.add_argument("--lsp-framing", action="store_true", default=False)
    mp.add_argument("--allow-shared-daemon", action="store_true", default=False)
    mp.add_argument("--call-open", action="store_true", default=False)
    mp.add_argument("--open-tool-name", default=None)
    mp.add_argument("--open-arg", action="append", default=None)
    mp.add_argument("--then-call-tool", "--call-tool", dest="then_call_tool", default=None)
    mp.add_argument("--then-arg", "--call-arg", action="append", dest="then_arg", default=None)
    mp.add_argument("--session-file", default=None)
    mp.add_argument("--mcp-timeout-s", type=int, default=15)
    mp.add_argument("--call-timeout-s", type=int, default=60)

    vp = sub.add_parser("verify")
    vp.add_argument("--receipt", required=True)
    return p


def _tool_main_dispatch(command_name, args):
    table = {
        "status": run_status, "find-ttd": run_find_ttd, "install-ttd": run_install_ttd,
        "plan-launch": run_plan_launch, "record-launch": run_record_launch, "record-attach": run_record_attach,
        "install-windbg-tool": run_install_windbg_tool, "open-trace": run_open_trace, "replay-command": run_replay_command,
        "mcp-probe": run_mcp_probe, "verify": run_verify_command,
    }
    fn = table.get(command_name)
    if fn is None:
        raise ToolInputError("unknown_or_missing_subcommand", category="cli", error_code="missing_subcommand")
    return fn(args)


def main(argv=None):
    try:
        args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
        if getattr(args, "self_test", False):
            print_json_line(run_self_test())
            return 0
        payload, code = _tool_main_dispatch(getattr(args, "command", None), args)
        print_json_line(payload)
        return int(code)
    except ToolInputError as e:
        payload = {"status": "error", "ok": False, "error_code": e.error_code, "message": e.message, "error_type": type(e).__name__}
        for k, v in e.extra.items():
            payload[k] = v if isinstance(v, (int, bool, str, type(None))) else str(v)[:200]
        print_json_line(payload)
        return 2
    except ArchiveSecurityError as e:
        print_json_line({"status": "error", "ok": False, "error_code": "archive_security_violation", "message": str(e)[:400], "error_type": type(e).__name__})
        return 2
    except json.JSONDecodeError as e:
        print_json_line({"status": "error", "ok": False, "error_code": "json_decode_error", "message": str(e)[:400], "error_type": type(e).__name__})
        return 2
    except FileNotFoundError as e:
        print_json_line({"status": "error", "ok": False, "error_code": "file_not_found", "message": str(e)[:400], "error_type": type(e).__name__})
        return 2
    except OSError as e:
        print_json_line({"status": "error", "ok": False, "error_code": "os_error", "message": str(e)[:400], "error_type": type(e).__name__})
        return 2
    except ValueError as e:
        print_json_line({"status": "error", "ok": False, "error_code": "invalid_value", "message": str(e)[:400], "error_type": type(e).__name__})
        return 2
    except Exception as e:
        print_json_line({"status": "error", "ok": False, "error_code": "internal_error", "message": f"{type(e).__name__}: {str(e)[:200]}", "error_type": type(e).__name__})
        return 2


if __name__ == "__main__":
    sys.exit(main())
