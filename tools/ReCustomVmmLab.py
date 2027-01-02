#!/usr/bin/env python3
"""Custom VMM source patching, key-sync auditing, and offline MSVC artifact builders.

Contract:
- Pure stdlib runtime. Explicit `--help`, `--self-test` (pure memory, zero FS/process/network/temp writes),
  `capabilities`, `audit-keys`, `patch-plan`, `stage-patch`, `restore-patch`, `build-driver`, `build-ping-client`.
- `stage-patch` copies a source tree into a fresh caller-owned directory and patches ONLY that copy, saving
  byte-exact original backups. `restore-patch` uses all-or-nothing compare-and-swap hash checks before touching
  any file and restores byte-identical original content.
- Custom VMM source facts encoded here come from primary source inspection of `jonomango/hv`:
  * Driver load via SCM/manual mapper (`hv.sys` DriverEntry; README: load via Windows SCM or manual mapper).
  * `hv/main.cpp` registers `driver->DriverUnload = driver_unload` -> `hv::stop()` devirtualizes on SCM stop/unload.
  * `um/main.cpp` is NOT a driver loader: assumes HV already running, hides physical pages, then loops waiting on
    interactive keyboard `GetAsyncKeyState(VK_RETURN)` — unsafe to drive unattended via PS Direct session 0.
  * `hypercall_key` is declared separately in `hv/hypercalls.h` and `um/hv.h`; altering only kernel header causes
    wrong-key VMCALL to inject #UD (invalid opcode) per `emulate_vmcall` (`code = rax & 0xFF`, `key = rax >> 8`).
  * Headless ping client here packs `(key & ((1<<56)-1)) << 8 | code` explicitly into a 7-qword packet matching
    `um/hv.asm` register loads; `--self-layout-only` never calls VMCALL and reports `vmcall_attempts=0`.
- Maturity: offline source patch, reversible restoration, MSBuild kernel `.sys` compilation and `--self-layout-only`
  host verification are machine-checkable. VMCALL ping and driver loading are NEVER executed on a host by this module.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

TOOL_VERSION = "1.0.0"
MAX_KEY_56 = (1 << 56) - 1
EXPECTED_PACKET_OFFSETS = [0, 8, 16, 24, 32, 40, 48]
EXPECTED_PACKET_SIZE = 56

HEADERS_KEY_RE = re.compile(
    r"(inline[ \t]+constexpr[ \t]+uint64_t[ \t]+hypercall_key[ \t]*=[ \t]*)"
    r"(0[xX][0-9a-fA-F_']+|[0-9_']+)([uUlL]*)"
)
SIGNATURE_RE = re.compile(
    r"hypervisor_signature[ \t]*=[ \t]*('([A-Za-z0-9]{1,8})'|0[xX][0-9a-fA-F]+|([0-9]+))[ \t]*;"
)
CPUID_PROLOGUE_RE = re.compile(
    r"(void\s+emulate_cpuid\s*\(\s*vcpu\*[ \t]+const[ \t]+cpu[ \t]*\)\s*\{[ \t]*\r?\n"
    r"[ \t]*auto\s+const\s+ctx\s*=\s*cpu->ctx;[ \t]*\r?\n(?:[ \t]*\r?\n)?"
    r"[ \t]*int\s+regs\[4\];[ \t]*\r?\n"
    r"[ \t]*__cpuidex\(regs,\s*ctx->eax,\s*ctx->ecx\);[ \t]*\r?\n)"
)
SDK_VER_RE = re.compile(r"^10\.0\.\d{1,7}\.\d{1,7}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
OWNER_FILE_NAME = ".mred_patch_stage_owner.json"


class ToolInputError(ValueError):
    def __init__(self, message: str, error_code: str = "invalid_input") -> None:
        super().__init__(str(message)[:600])
        self.error_code = str(error_code)[:80]


class StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ToolInputError(message, "cli_parse_error")


def stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def atomic_write_bytes(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:10]}.part"
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def atomic_write_json(path: Path, obj: dict[str, Any]) -> None:
    raw = (json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw)


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def _blocked_prefixes() -> list[Path]:
    vals = [
        "C:/Windows", "C:/Program Files", "C:/Program Files (x86)", "C:/lab",
        str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]),
    ]
    out: list[Path] = []
    for s in vals:
        try:
            out.append(Path(s).resolve())
        except OSError:
            continue
    return out


def validate_out_dir(raw: str | Path, work_root: str | Path | None = None) -> Path:
    p = Path(raw).expanduser().resolve()
    if p == Path(p.anchor).resolve():
        raise ToolInputError("Refusing filesystem root as --out directory", "filesystem_root_refused")
    for bp in _blocked_prefixes():
        if is_within(p, bp):
            raise ToolInputError(f"Refusing protected/system/repository/lab output path: {p}", "protected_output_path")
    if work_root is not None:
        wr = Path(work_root).expanduser().resolve()
        if p == wr or not is_within(p, wr):
            raise ToolInputError(f"--staged-dir/--out {p} must be strict descendant of work-root {wr}", "out_outside_work_root")
    return p


def validate_guest_c_path(path_str: str) -> str:
    if not isinstance(path_str, str) or len(path_str) > 240:
        raise ToolInputError("Guest path length invalid", "invalid_guest_path_length")
    if not re.match(r"^C:\\", path_str):
        raise ToolInputError("Guest path must be an absolute space-free C:\\... path", "guest_path_not_drive_rooted")
    parts = path_str[3:].split("\\")
    if not parts or any(not re.match(r"^[A-Za-z][A-Za-z0-9_.-]{0,39}$", part or "") or part in (".", "..") for part in parts):
        raise ToolInputError(f"Unsafe segment in guest path {path_str!r}", "guest_path_segment_invalid")
    for part in parts:
        if part.endswith("."):
            raise ToolInputError("Trailing dot in guest path segment", "guest_path_trailing_dot")
    return path_str


def host_memory_summary() -> dict[str, float]:
    if os.name != "nt":
        return {"available_physical_gb": 0.0, "available_commit_gb": 0.0}

    class MemStat(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    m = MemStat()
    m.dwLength = ctypes.sizeof(MemStat)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return {
        "available_physical_gb": round(m.ullAvailPhys / (1024 ** 3), 3),
        "available_commit_gb": round(m.ullAvailPageFile / (1024 ** 3), 3),
    }


def _pid_terminated(pid: int) -> bool:
    if pid <= 0:
        return True
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return False
        except OSError:
            return True
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(0x00100000, False, int(pid))
    if not handle:
        return True
    try:
        return int(k32.WaitForSingleObject(handle, 0)) == 0
    finally:
        k32.CloseHandle(handle)


@contextlib.contextmanager
def heavy_build_lock(lock_dir: str | Path, label: str, max_wait_seconds: float = 120.0):
    """Cross-process atomic mkdir lock; cleans up ONLY its own token and nonrecursively rmdir()s."""
    lock_path = Path(lock_dir).expanduser().resolve()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    deadline = time.monotonic() + max_wait_seconds
    acquired = False
    while time.monotonic() < deadline:
        try:
            lock_path.mkdir()
            owner_file = lock_path / "owner.json"
            raw_owner = (json.dumps({"pid": os.getpid(), "label": str(label)[:100], "token": token}) + "\n").encode("utf-8")
            with open(owner_file, "wb") as fh:
                fh.write(raw_owner)
            acquired = True
            break
        except FileExistsError:
            stale = False
            try:
                owner_file = lock_path / "owner.json"
                if owner_file.is_file():
                    doc = json.loads(owner_file.read_text(encoding="utf-8"))
                    if _pid_terminated(int(doc.get("pid") or 0)):
                        stale = True
                try:
                    if time.time() - lock_path.stat().st_mtime > 300:
                        stale = True
                except OSError:
                    pass
                if stale:
                    try:
                        owner_file.unlink()
                    except OSError:
                        pass
                    try:
                        lock_path.rmdir()
                    except OSError:
                        pass
                    continue
            except Exception:
                pass
            time.sleep(1.0)
    if not acquired:
        raise ToolInputError("Heavy-build lock not acquired within deadline", "heavy_build_lock_timeout")
    try:
        yield
    finally:
        removed_own_token = False
        try:
            owner_file = lock_path / "owner.json"
            if owner_file.is_file():
                doc = json.loads(owner_file.read_text(encoding="utf-8"))
                if doc.get("token") == token:
                    owner_file.unlink()
                    removed_own_token = True
        finally:
            if removed_own_token:
                try:
                    lock_path.rmdir()
                except OSError:
                    pass


def pe_header_facts(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    size = p.stat().st_size
    if size < 1024:
        return {"path": str(p), "pe_ok": False, "reason": "file_smaller_than_1024_bytes", "bytes": size}
    with open(p, "rb") as fh:
        dos = fh.read(64)
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        if e_lfanew > size - 128:
            return {"path": str(p), "pe_ok": False, "reason": "e_lfanew_out_of_bounds", "bytes": size}
        fh.seek(e_lfanew)
        sig = fh.read(4)
        file_hdr = fh.read(20)
        num_secs = struct.unpack_from("<H", file_hdr, 2)[0] if len(file_hdr) == 20 else 0
        opt_size = struct.unpack_from("<H", file_hdr, 16)[0] if len(file_hdr) == 20 else 0
        opt = fh.read(opt_size)
    machine = struct.unpack_from("<H", file_hdr, 0)[0] if len(file_hdr) >= 2 else None
    magic = struct.unpack_from("<H", opt, 0)[0] if sig == b"PE\x00\x00" and len(opt) >= 2 else None
    subsystem = struct.unpack_from("<H", opt, 68)[0] if sig == b"PE\x00\x00" and len(opt) >= 70 else None
    return {
        "path": str(p), "bytes": size, "pe_ok": (sig == b"PE\x00\x00" and 1 <= num_secs <= 96),
        "machine": machine, "machine_hex": hex(machine) if machine is not None else None,
        "optional_magic": magic, "subsystem": subsystem, "section_count": num_secs,
        "is_x64_native_driver": bool(sig == b"PE\x00\x00" and machine == 0x8664 and subsystem == 1),
        "is_x64_console_exe": bool(sig == b"PE\x00\x00" and machine == 0x8664 and subsystem == 3),
    }


def run_logged_child(argv: list[str], cwd: Path, log_dir: Path, tag: str, timeout_s: float, extra_env: dict[str, str] | None = None) -> dict[str, Any]:
    log_dir.mkdir(parents=True, exist_ok=True)
    out_path = log_dir / f"{tag}.stdout.bin"
    err_path = log_dir / f"{tag}.stderr.bin"
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    t0 = time.time()
    timed_out = False
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    if extra_env:
        env.update(extra_env)
    with open(out_path, "wb") as of, open(err_path, "wb") as ef:
        proc = subprocess.Popen(
            argv, cwd=str(cwd), stdout=of, stderr=ef, stdin=subprocess.DEVNULL,
            env=env, creationflags=flags,
        )
        rc = None
        try:
            rc = proc.wait(timeout=max(1.0, min(float(timeout_s), 1800.0)))
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "nt":
                try:
                    subprocess.run(["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"], capture_output=True, timeout=15)
                except Exception:
                    pass
            try:
                proc.kill()
            except Exception:
                pass
            try:
                rc = proc.wait(timeout=15.0)
            except subprocess.TimeoutExpired:
                rc = -98
    return {
        "argv": [str(x) for x in argv], "returncode": int(rc) if rc is not None else -98,
        "timed_out": timed_out, "elapsed_s": round(time.time() - t0, 3),
        "stdout_dir_file": str(out_path), "stderr_file": str(err_path),
        "stdout_sha256": stream_sha256(out_path), "stderr_sha256": stream_sha256(err_path),
    }


def run_child_inside_heavy_lock(
    argv: list[str], cwd: Path, log_dir: Path, tag: str, timeout_s: float,
    lock_path: Path | None = None, min_avail_phys_gb: float = 0.0, min_avail_commit_gb: float = 0.0,
) -> dict[str, Any]:
    if lock_path is None:
        return run_logged_child(argv, cwd, log_dir, tag, timeout_s)
    with heavy_build_lock(lock_path, f"customvmm-{tag}"):
        mem_before = host_memory_summary()
        mem_wait: list[dict[str, float]] = []
        deadline = time.monotonic() + 45.0
        ready = True
        while True:
            cur = host_memory_summary()
            mem_wait.append(cur)
            if cur["available_physical_gb"] >= min_avail_phys_gb and cur["available_commit_gb"] >= min_avail_commit_gb:
                ready = True
                break
            if time.monotonic() > deadline:
                ready = False
                break
            time.sleep(1.5)
        if not ready:
            return {
                "status": "deferred_host_commit_pressure", "returncode": -97, "timed_out": False,
                "ready_memory_check": mem_wait[-1], "memory_poll_count": len(mem_wait),
            }
        result = run_logged_child(argv, cwd, log_dir, tag, timeout_s)
        result["ready_memory_before"] = mem_before
        result["memory_poll_count"] = len(mem_wait)
        return result


def parse_key_56bit(value_text: str) -> int:
    text = str(value_text).strip().replace("_", "").replace("'", "")
    text = re.sub(r"[uUlL]+$", "", text)
    if not re.match(r"^(0[xX][0-9a-fA-F]+|[0-9]+)$", text):
        raise ToolInputError(f"Key must be decimal or 0x-hex integer literal, got {value_text!r}", "key_literal_syntax")
    val = int(text, 16 if text.lower().startswith("0x") else 10)
    if val < 1 or val > MAX_KEY_56:
        raise ToolInputError(f"Key must fit unsigned 56-bit range [1..{MAX_KEY_56}]", "key_out_of_56bits")
    return int(val)


HEADER_ALLOWED_PATTERN = re.compile(
    r"(?P<pre>inline\s+constexpr\s+uint64_t\s+hypercall_key\s*=\s*)"
    r"(?P<num>0[xX][0-9a-fA-F_']+|[0-9_']+)(?P<suf>[uUlL]*)(?P<end>\s*;)"
)


def read_release_header(path: Path, max_bytes: int = 2 * 1024 * 1024) -> bytes:
    if not path.is_file():
        raise ToolInputError(f"Missing expected source header {path}", "source_header_missing")
    if path.stat().st_size > max_bytes:
        raise ToolInputError(f"Source header larger than 2 MiB cap: {path}", "header_too_large")
    return path.read_bytes()


def parse_hypercall_key_only(raw: bytes) -> int:
    matches = list(HEADER_ALLOWED_PATTERN.finditer(raw.decode("utf-8", errors="strict")))
    if len(matches) != 1:
        raise ToolInputError(f"Expected 1 hypercall_key assignment, found {len(matches)}", "hypercall_key_anchor_count")
    return parse_key_56bit(matches[0].group("num"))


def audit_hypercall_keys(source_root: str | Path) -> dict[str, Any]:
    root = Path(source_root).resolve()
    if not root.is_dir():
        raise ToolInputError(f"Source root directory missing: {root}", "source_root_missing")
    kp, up = root / "hv" / "hypercalls.h", root / "um" / "hv.h"
    kb, ub = read_release_header(kp), read_release_header(up)
    kv, uv = parse_hypercall_key_only(kb), parse_hypercall_key_only(ub)
    return {
        "root": str(root),
        "kernel_key_decimal": str(kv), "kernel_key_hex": hex(kv),
        "usermode_key_decimal": str(uv), "usermode_key_hex": hex(uv),
        "kernel_header_sha256": sha256_bytes(kb), "usermode_header_sha256": sha256_bytes(ub),
        "keys_equal": kv == uv,
        "warning_when_mismatched": None if kv == uv else (
            "hv/hypercalls.h and um/hv.h declare hypercall_key separately; VMCALL code packs (RAX>>8) key, wrong key "
            "triggers injected #UD from Hypervisor emulator before ping result"
        ),
    }


def extract_hv_signature_literal(source_root: str | Path) -> dict[str, str]:
    root = Path(source_root).resolve()
    for rel in ("hv/hv.h", "um/hv.h"):
        p = root / Path(rel)
        if p.is_file():
            text = read_release_header(p).decode("utf-8", errors="strict")
            matches = list(SIGNATURE_RE.finditer(text))
            if len(matches) == 1:
                token = matches[0].group(1)
                if matches[0].group(2) is not None:
                    return {"signature_literal": token, "source_header": str(p), "canonical_c_literal": token}
                if matches[0].group(3) is not None:
                    val_dec = int(matches[0].group(3), 10)
                    return {"signature_literal": str(val_dec), "source_header": str(p), "canonical_c_literal": str(val_dec)}
                num_text = matches[0].group(1).lower()
                return {"signature_literal": num_text, "source_header": str(p), "canonical_c_literal": num_text}
    raise ToolInputError("hypervisor_signature literal not uniquely found in hv/hv.h or um/hv.h", "signature_literal_missing")


def patch_key_header_bytes(raw: bytes, new_key_value: int | str) -> bytes:
    key_val = parse_key_56bit(str(new_key_value))
    lf = raw.decode("utf-8", errors="strict").replace("\r\n", "\n")
    out, count = HEADER_ALLOWED_PATTERN.subn(lambda m: f"{m.group('pre')}{key_val}{m.group('suf')}{m.group('end')}", lf, count=1)
    if count != 1 or parse_hypercall_key_only(out.encode("utf-8")) != key_val:
        raise ToolInputError("Header key patch failed exact post-parse check", "key_post_patch_verify_failed")
    return out.encode("utf-8")


def canonical_cpuid_policy_lines(hide_bit31: bool, zero_hv_range: bool) -> list[str]:
    if not isinstance(hide_bit31, bool) or not isinstance(zero_hv_range, bool) or not (hide_bit31 or zero_hv_range):
        raise ToolInputError("Both policy flags must be bool and at least one True", "cpuid_policy_selection_invalid")
    blocks: list[tuple[str, list[str]]] = []
    if hide_bit31:
        blocks.append(("ctx->eax == 0x01u", ["regs[2] &= ~(1u << 31);"]))
    if zero_hv_range:
        blocks.append(("ctx->eax >= 0x40000000u && ctx->eax <= 0x4FFFFFFFu", [
            "regs[0] = 0;", "regs[1] = 0;", "regs[2] = 0;", "regs[3] = 0;",
        ]))
    lines = [
        "", "  // MRED_HV_CPUID_POLICY_V1: partial hypervisor CPUID disclosure suppression.",
        "  // Leaves VM-exit timing, MSRs, TLFS outside scope, ACPI/SMBIOS/PCI and firmware signals visible.",
    ]
    for idx, (cond, body) in enumerate(blocks):
        lines.append(f"  {'if' if idx == 0 else '} else if'} ({cond}) {{")
        lines.extend("    " + stmt for stmt in body)
    lines.append("  }")
    return lines


def patch_cpuid_exit_handler_bytes(raw: bytes, hide_bit31: bool = True, zero_hv_range: bool = True) -> bytes:
    raw_text = raw.decode("utf-8", errors="strict")
    matches = list(CPUID_PROLOGUE_RE.finditer(raw_text))
    if len(matches) != 1:
        raise ToolInputError(
            f"Expected exactly 1 pristine emulate_cpuid __cpuidex anchor (got {len(matches)}); patch refuses already-patched/ambiguous code",
            "cpuid_anchor_ambiguous_or_already_patched",
        )
    body = "\n".join(canonical_cpuid_policy_lines(hide_bit31, zero_hv_range)) + "\n"
    lf = raw_text.replace("\r\n", "\n")
    out_text, n = CPUID_PROLOGUE_RE.subn(lambda m: m.group(1) + body, lf, count=1)
    if n != 1 or out_text.count("MRED_HV_CPUID_POLICY_V1") != 1:
        raise ToolInputError("CPUID policy marker invariant mismatch", "cpuid_post_invariant_failed")
    return out_text.encode("utf-8")


def _walk_pruned_files(root: Path, max_files: int = 5000, max_total_bytes: int = 256 * 1024 * 1024) -> list[Path]:
    skip_dir_lower = {".git", ".vs", "node_modules", "__pycache__", ".mred_patch_original"}
    skip_named_exact = {"build", "0build"}
    collected: list[Path] = []
    total = 0
    for dirpath, dirs, files in os.walk(root):
        dpath = Path(dirpath)
        dirs[:] = [
            d for d in dirs
            if d.lower() not in skip_dir_lower and d.lower() != "debug" and d.lower() != "release"
            and not d.lower().startswith("build_") and not d.lower().startswith("obj_")
        ]
        for fn in files:
            fp = dpath / fn
            st = fp.lstat()
            if fp.is_symlink() or bool(getattr(st, "st_file_attributes", 0) & 0x400):
                raise ToolInputError(f"Refusing link/reparse entry in source tree: {fp}", "reparse_point_in_source")
            collected.append(fp)
            total += st.st_size
            if len(collected) > max_files or total > max_total_bytes:
                raise ToolInputError("Source tree exceeds file count or uncompressed byte safety cap", "source_tree_size_cap")
    return sorted(collected, key=lambda p: str(p.relative_to(root)).replace("\\", "/"))


def _copy_streaming_hash(src: Path, dst: Path) -> str:
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    tmp = dst.parent / f".{dst.name}.{uuid.uuid4().hex[:8]}.part"
    try:
        with open(src, "rb") as rf, open(tmp, "wb") as wf:
            for chunk in iter(lambda: rf.read(1024 * 1024), b""):
                h.update(chunk)
                wf.write(chunk)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, dst)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    return h.hexdigest()


def compute_source_hashes(root: Path) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    for fp in _walk_pruned_files(root):
        rel = fp.relative_to(root).as_posix()
        out[rel] = (fp.stat().st_size, stream_sha256(fp))
    return out


def stage_and_patch_tree(
    source_root: str | Path, work_root: str | Path, staged_dir: str | Path, *,
    mode: str = "both", hide_bit31: bool = True, zero_hv_range: bool = True,
    hypercall_key: int | str | None = None,
) -> dict[str, Any]:
    if mode not in ("none", "cpuid", "key", "both"):
        raise ToolInputError(f"Unsupported stage-patch mode {mode}", "unknown_stage_patch_mode")
    src_root = Path(source_root).expanduser().resolve()
    if not src_root.is_dir():
        raise ToolInputError(f"Source root directory missing: {src_root}", "source_root_missing")
    wr = Path(work_root).expanduser().resolve()
    st_dir = validate_out_dir(staged_dir, work_root=str(wr))
    if src_root == st_dir or is_within(st_dir, src_root):
        raise ToolInputError("staged-dir must not be inside source-root (would recurse during copy)", "staged_inside_source")
    if st_dir.exists():
        raise ToolInputError(f"staged-dir already exists (must be fresh path so only owned files are created): {st_dir}", "staged_dir_already_exists")
    if mode in ("key", "both") and hypercall_key is None:
        raise ToolInputError("mode 'key' or 'both' requires --hypercall-key string", "hypercall_key_required_for_mode")
    key_int: int | None = None
    if hypercall_key is not None:
        key_int = parse_key_56bit(str(hypercall_key))

    src_snapshot = compute_source_hashes(src_root)
    # Refuse patching source that cannot match exact anchors BEFORE creating destination files.
    planned: dict[str, bytes] = {}
    originals_bytes: dict[str, bytes] = {}
    if mode in ("key", "both"):
        for rel in ("hv/hypercalls.h", "um/hv.h"):
            raw = read_release_header(src_root / rel)
            originals_bytes[rel] = raw
            planned[rel] = patch_key_header_bytes(raw, key_int)
    if mode in ("cpuid", "both"):
        rel = "hv/exit-handlers.cpp"
        raw = read_release_header(src_root / Path(rel), max_bytes=4 * 1024 * 1024)
        originals_bytes[rel] = raw
        planned[rel] = patch_cpuid_exit_handler_bytes(raw, bool(hide_bit31), bool(zero_hv_range))

    st_dir.mkdir(parents=True, exist_ok=False)
    token = uuid.uuid4().hex
    atomic_write_json(st_dir / OWNER_FILE_NAME, {"tool": "ReCustomVmmLab.py", "owner_token": token, "created_utc_epoch": time.time()})
    (st_dir / ".mred_patch_original").mkdir(parents=True, exist_ok=True)
    copied_count = 0
    for rel, (_sz, _sha) in src_snapshot.items():
        src_fp = src_root / Path(rel)
        dst_fp = st_dir / Path(rel)
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_fp, dst_fp)  # binary exact streaming OS copy, never text roundtrip CRLF/encoding shift

    entries: list[dict[str, Any]] = []
    for rel in sorted(originals_bytes.keys()):
        orig_raw = originals_bytes[rel]
        new_raw = planned[rel]
        backup_fp = st_dir / ".mred_patch_original" / Path(rel)
        backup_fp.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(backup_fp, orig_raw)
        target_fp = st_dir / Path(rel)
        atomic_write_bytes(target_fp, new_raw)
        orig_sha = sha256_bytes(orig_raw)
        new_sha = sha256_bytes(new_raw)
        written_sha = stream_sha256(target_fp)
        if written_sha != new_sha:
            raise ToolInputError(f"Atomic write verification failed for staged {rel}", "staged_write_verify_failed")
        entries.append({
            "rel_path": rel, "before_sha256": orig_sha, "after_sha256": new_sha,
            "before_bytes": len(orig_raw), "after_bytes": len(new_raw), "backup_relpath": f".mred_patch_original/{rel}",
        })

    after_src_snapshot = compute_source_hashes(src_root)
    source_unchanged = (after_src_snapshot == src_snapshot)
    manifest = {
        "schema_version": 1, "tool": "ReCustomVmmLab.py", "owner_token": token,
        "source_root_readonly": str(src_root), "mode": mode,
        "source_root_unchanged_verified": source_unchanged, "entries": entries,
    }
    atomic_write_json(st_dir / "reversible_patch_manifest.json", manifest)
    if not source_unchanged:
        raise ToolInputError("Original source root changed during staging; refusing success claim", "original_source_root_mutated")
    return {
        "status": "pass", "staged_dir": str(st_dir), "owner_token": token,
        "manifest_path": str(st_dir / "reversible_patch_manifest.json"),
        "files_copied": len(src_snapshot), "patch_file_count": len(entries), "entries": entries,
        "original_source_root_sha_unchanged": source_unchanged,
        "line_ending_note": "Modified staged files encode UTF-8 LF; restore reads untouched byte backups so post-restore raw SHA equals original CRLF/LF bytes exactly.",
    }


def restore_staged_patch(staged_dir: str | Path) -> dict[str, Any]:
    st_dir = Path(staged_dir).expanduser().resolve()
    owner_file = st_dir / OWNER_FILE_NAME
    manifest_file = st_dir / "reversible_patch_manifest.json"
    if not st_dir.is_dir() or not owner_file.is_file() or not manifest_file.is_file():
        raise ToolInputError("Staged directory missing owner marker or patch manifest", "unowned_restore_target")
    owner_doc = json.loads(owner_file.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    token_or = owner_doc.get("owner_token")
    if not token_or or manifest.get("owner_token") != token_or:
        raise ToolInputError("Owner token and patch manifest mismatch — refusing restore", "owner_token_mismatch")

    reasons: list[str] = []
    plan: list[tuple[Path, bytes, bool]] = []
    for idx, ent in enumerate(manifest.get("entries") or []):
        if not isinstance(ent, dict):
            reasons.append(f"entry[{idx}] not object")
            continue
        rel = str(ent.get("rel_path") or "")
        backup_rel = str(ent.get("backup_relpath") or "")
        pure_rel = Path(rel)
        pure_bak = Path(backup_rel)
        invalid_rel = pure_rel.is_absolute() or pure_rel.drive != "" or ".." in pure_rel.parts or "\\" in rel or rel.startswith("/")
        invalid_bak = pure_bak.is_absolute() or pure_bak.drive != "" or ".." in pure_bak.parts or not backup_rel.startswith(".mred_patch_original/")
        if invalid_rel or invalid_bak:
            reasons.append(f"unsafe relative path in manifest entry {idx}: {rel} / {backup_rel}")
            continue
        target_fp = st_dir / pure_rel
        backup_fp = st_dir / pure_bak
        if not target_fp.is_file() or not backup_fp.is_file():
            reasons.append(f"target or backup missing: {rel}")
            continue
        if target_fp.stat().st_size > 8 * 1024 * 1024 or backup_fp.stat().st_size > 8 * 1024 * 1024:
            reasons.append(f"target/backup exceeds CAS restore size window: {rel}")
            continue
        cur_sha = stream_sha256(target_fp)
        bak_sha = stream_sha256(backup_fp)
        expected_before = str(ent.get("before_sha256") or "")
        expected_after = str(ent.get("after_sha256") or "")
        if bak_sha != expected_before:
            reasons.append(f"backup hash corrupt for {rel}: {bak_sha} != {expected_before}")
            continue
        raw_bak = backup_fp.read_bytes()
        if cur_sha == expected_after:
            plan.append((target_fp, raw_bak, True))
        elif cur_sha == expected_before:
            plan.append((target_fp, raw_bak, False))  # already matches baseline (idempotent)
        else:
            reasons.append(f"key CAS conflict on {rel}: current sha {cur_sha[:16]} differs from both baseline and patched sha (suspected user edits since patch)")

    if reasons:
        return {
            "status": "fail", "ok": False, "staged_dir": str(st_dir),
            "reasons": reasons, "files_written": 0, "already_baselined_skipped": 0,
            "all_or_nothing_rollback_performed": False,
        }
    to_write = [item for item in plan if item[2]]
    for target_fp, raw_bak, _changed in to_write:
        atomic_write_bytes(target_fp, raw_bak)
    # Explicit verified post-loop rehash bounded directly from verified plan entries
    post_ok = True
    for idx, ent in enumerate(manifest.get("entries") or []):
        if stream_sha256(st_dir / Path(ent["rel_path"])) != str(ent.get("before_sha256")):
            post_ok = False
    return {
        "status": "pass" if post_ok else "fail",
        "ok": bool(post_ok), "staged_dir": str(st_dir),
        "files_restored": len(to_write), "already_baselined_skipped": len(plan) - len(to_write),
        "source_raw_byte_hashes_restored": post_ok,
        "reasons": [] if post_ok else ["post-restore disk hash check found mismatch"],
    }


def find_msvc_toolchain() -> dict[str, str | None]:
    env_bat = os.environ.get("MRED_VCVARS64_BAT")
    vs_root = Path("C:/Program Files/Microsoft Visual Studio/2022")
    vcvars_candidates: list[Path] = []
    if env_bat:
        p = Path(env_bat)
        if p.is_file():
            vcvars_candidates.append(p)
    elif vs_root.is_dir():
        for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
            cand = vs_root / edition / "VC/Auxiliary/Build/vcvars64.bat"
            if cand.is_file():
                vcvars_candidates.append(cand)
    if not vcvars_candidates:
        return {"vcvars64_bat": None, "cl_exe": None, "ml64_exe": None, "msbuild_exe": None}
    vcvars = vcvars_candidates[0]
    # vcvars = .../VC/Auxiliary/Build/vcvars64.bat: parents[0]=Build, [1]=Auxiliary, [2]=VC, [3]=<Edition>.
    msvc_base = vcvars.parents[2] / "Tools/MSVC"
    if not msvc_base.is_dir():
        return {"vcvars64_bat": str(vcvars), "cl_exe": None, "ml64_exe": None, "msbuild_exe": None}
    ms_dir: Path | None = None
    best_coords: list[int] = []
    for d in msvc_base.iterdir():
        if d.is_dir() and re.match(r"^\d+\.\d+", d.name):
            coords = [int(x) for x in re.findall(r"\d+", d.name)[:4]]
            if coords > best_coords:
                best_coords = coords
                ms_dir = d
    cl_exe = (ms_dir / "bin/Hostx64/x64/cl.exe").resolve() if ms_dir else None
    ml64_exe = (ms_dir / "bin/Hostx64/x64/ml64.exe").resolve() if ms_dir else None
    msbuild: Path | None = None
    for candidate in (vcvars.parents[4] / "MSBuild/Current/Bin/amd64/MSBuild.exe", vcvars.parents[3] / "MSBuild/Current/Bin/amd64/MSBuild.exe"):
        if candidate.is_file():
            msbuild = candidate.resolve()
            break
    if msbuild is None and env_bat:
        base2022 = Path("C:/Program Files/Microsoft Visual Studio/2022")
        for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
            cand = base2022 / edition / "MSBuild/Current/Bin/amd64/MSBuild.exe"
            if cand.is_file():
                msbuild = cand.resolve()
                break
    ret = {
        "vcvars64_bat": str(vcvars),
        "cl_exe": str(cl_exe) if cl_exe and cl_exe.is_file() else None,
        "ml64_exe": str(ml64_exe) if ml64_exe and ml64_exe.is_file() else None,
        "msbuild_exe": str(msbuild) if msbuild and msbuild.is_file() else None,
    }
    return ret


def detect_latest_sdk_version() -> str | None:
    inc_root = Path("C:/Program Files (x86)/Windows Kits/10/Include")
    lib_root = Path("C:/Program Files (x86)/Windows Kits/10/Lib")
    if not inc_root.is_dir() or not lib_root.is_dir():
        return None
    best: tuple[list[int], str] | None = None
    for d in inc_root.iterdir():
        if not (re.match(r"^10\.0\.\d+\.\d+$", d.name) and (d / "km" / "ntddk.h").is_file() and (lib_root / d.name / "km" / "x64" / "ntoskrnl.lib").is_file()):
            continue
        nums = [int(x) for x in d.name.split(".")]
        if best is None or nums > best[0]:
            best = (nums, d.name)
    return best[1] if best else None


def render_vmcall_asm() -> str:
    return "\n".join([
        ".code",
        "mred_vcall_raw proc",
        "  mov rax, [rcx]",
        "  mov rdx, [rcx + 10h]",
        "  mov r8,  [rcx + 18h]",
        "  mov r9,  [rcx + 20h]",
        "  mov r10, [rcx + 28h]",
        "  mov r11, [rcx + 30h]",
        "  mov rcx, [rcx + 08h]",
        "  vmcall",
        "  ret",
        "mred_vcall_raw endp",
        "end",
        "",
    ])


def render_ping_client_cpp(hypercall_key: int | str, signature_literal: str) -> str:
    """Small non-interactive headless VMCALL ping client printing stdin-safe key=value lines."""
    key_val = parse_key_56bit(str(hypercall_key))
    sig = str(signature_literal).strip()
    if not (re.match(r"^'[A-Za-z0-9]{1,8}'$", sig) or re.match(r"^0[xX][0-9a-fA-F]+$", sig) or re.match(r"^[0-9]+$", sig)):
        raise ToolInputError(f"Unsafe signature literal {signature_literal!r}", "signature_literal_syntax")
    key_code = f"0x{key_val:X}ULL"
    lines = [
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <cstring>",
        "#include <string>",
        "#include <vector>",
        "#include <cstdarg>",
        "#include <windows.h>",
        "#include <cwchar>",
        "#include <cstddef>",
        "",
        'extern "C" unsigned long long mred_vcall_raw(void* packet_ptr);',
        "",
        "struct alignas(8) VcallPacket {",
        "  uint64_t rax_packed;",
        "  uint64_t rcx_a0;",
        "  uint64_t rdx_a1;",
        "  uint64_t r8_a2;",
        "  uint64_t r9_a3;",
        "  uint64_t r10_a4;",
        "  uint64_t r11_a5;",
        "};",
        'static_assert(sizeof(VcallPacket) == 56, "VcallPacket must be 56 bytes");',
        "",
        f"static constexpr unsigned long long kKey = {key_code};",
        f"static constexpr unsigned long long kSig = {sig};",
        "static volatile unsigned long long g_vmcall_calls_attempted = 0;",
        "static unsigned long g_filter_code_value = 0;",
        "static int record_seh_filter(unsigned long code_val) { g_filter_code_value = code_val; return 1; }",
        "",
        "bool call_ping_once(unsigned long& seh_code, unsigned long long& out_rax) {",
        "  VcallPacket p;",
        "  std::memset(&p, 0, sizeof(p));",
        "  p.rax_packed = ((kKey & 0x00FFFFFFFFFFFFFFULL) << 8) | 0ULL;",
        "  seh_code = 0;",
        "  out_rax = 0;",
        "  g_vmcall_calls_attempted += 1;",
        "  __try {",
        "    out_rax = mred_vcall_raw(&p);",
        "    return true;",
        "  } __except (record_seh_filter(GetExceptionCode())) {",
        "    return false;",
        "  }",
        "}",
        "",
        "static bool safe_arg(const char* arg, const char* flag) { return arg && std::strcmp(arg, flag) == 0; }",
        "",
        "int main(int argc, char** argv) {",
        '  if (argc == 2 && safe_arg(argv[1], "--self-layout-only")) {',
        "    const unsigned off[7] = {0u, (unsigned)offsetof(VcallPacket, rcx_a0), (unsigned)offsetof(VcallPacket, rdx_a1),",
        "      (unsigned)offsetof(VcallPacket, r8_a2), (unsigned)offsetof(VcallPacket, r9_a3),",
        "      (unsigned)offsetof(VcallPacket, r10_a4), (unsigned)offsetof(VcallPacket, r11_a5)};",
        "    std::printf(\"mode=self_layout_only\\n\");",
        "    std::printf(\"packet_bytes=%u\\n\", (unsigned)sizeof(VcallPacket));",
        "    std::printf(\"packet_align=%u\\n\", (unsigned)alignof(VcallPacket));",
        "    std::printf(\"offsets=%u,%u,%u,%u,%u,%u,%u\\n\", (unsigned)offsetof(VcallPacket, rax_packed), off[1], off[2], off[3], off[4], off[5], off[6]);",
        "    std::printf(\"expected_offsets_ok=%d\\n\", (off[0]==0u && off[1]==8u && off[2]==16u && off[3]==24u && off[4]==32u && off[5]==40u && off[6]==48u) ? 1 : 0);",
        "    std::printf(\"vmcall_attempts=%llu\\n\", (unsigned long long)g_vmcall_calls_attempted);",
        "    std::printf(\"status=pass\\n\");",
        "    return 0;",
        "  }",
        '  if (argc < 2 || !safe_arg(argv[1], "--i-confirm-inside-guest-vm") || (argc % 2) != 0) {',
        "    std::printf(\"status=refused_ping_requires_explicit_inside_guest_flag\\n\");",
        "    return 3;",
        "  }",
        "  int count = 1;",
        "  int interval_ms = 0;",
        "  for (int i = 2; i + 1 < argc; i += 2) {",
        '    if (safe_arg(argv[i], "--count")) count = std::atoi(argv[i + 1]);',
        '    else if (safe_arg(argv[i], "--interval-ms")) interval_ms = std::atoi(argv[i + 1]);',
        "    else { std::printf(\"status=unknown_arg\\n\"); return 2; }",
        "  }",
        "  if (count < 1 || count > 20 || interval_ms < 0 || interval_ms > 100) {",
        "    std::printf(\"status=bounds_fail_count_or_interval\\n\"); return 2;",
        "  }",
        "  unsigned matched = 0;",
        "  for (int n = 0; n < count; ++n) {",
        "    unsigned long seh_code = 0; unsigned long long ret_val = 0;",
        "    bool returned = call_ping_once(seh_code, ret_val);",
        "    bool ok = returned && ret_val == kSig;",
        "    if (ok) matched += 1;",
        "    std::printf(\"ping_index=%d returned=%d seh_hex=0x%08lX rax_hex=0x%llX match=%d\\n\",",
        "      n, returned ? 1 : 0, seh_code, ret_val, ok ? 1 : 0);",
        "    std::fflush(stdout);",
        "    if (n + 1 < count && interval_ms > 0) Sleep((DWORD)interval_ms);",
        "  }",
        "  std::printf(\"status=%s\\nmatched_pings=%u of %d\\n\", (matched == (unsigned)count) ? \"all_matched\" : \"partial_or_zero_match\", matched, (unsigned)count);",
        "  // Exit 0 only if all pings matched; exit 10 for clean no-match diagnosis (distinguishes tool exit from crash).",
        "  return (matched == (unsigned)count) ? 0 : 10;",
        "}",
        "",
    ]
    return "#include <cstdlib>\n" + "\n".join(lines) + "\n"


def render_layout_parser_from_kv(text: str) -> dict[str, Any]:
    out: dict[str, str] = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def prepare_vcproj_compatibility(raw: bytes, sdk_version: str, suppress_c4996: bool) -> bytes:
    if sdk_version is not None and not SDK_VER_RE.match(str(sdk_version)):
        raise ToolInputError(f"Invalid SDK version '{sdk_version}' (expected 10.0.NNNNN.N)", "invalid_sdk_version")
    txt = raw.decode("utf-8-sig", errors="strict").replace("\r\n", "\n").lstrip("\ufeff")
    txt, n_sdk = re.subn(
        r"<WindowsTargetPlatformVersion>[^<]+</WindowsTargetPlatformVersion>",
        f"<WindowsTargetPlatformVersion>{sdk_version}</WindowsTargetPlatformVersion>",
        txt,
        count=1,
    )
    if n_sdk != 1:
        txt = txt.replace("<PropertyGroup Label=\"Globals\">", f"<PropertyGroup Label=\"Globals\">\n    <WindowsTargetPlatformVersion>{sdk_version}</WindowsTargetPlatformVersion>", 1)
    if suppress_c4996:
        def _merged_warn(m: re.Match) -> str:
            body = m.group(1)
            existing = [x for x in body.split(";") if x and x != "4996"]
            return "<DisableSpecificWarnings>" + ";".join(["4996"] + existing) + "</DisableSpecificWarnings>"
        txt, _ = re.subn(r"<DisableSpecificWarnings>([^<]*)</DisableSpecificWarnings>", _merged_warn, txt)
    return txt.encode("utf-8")


def compute_dry_patch_files(
    source_root: str | Path, *, mode: str, hide_bit31: bool, zero_hv_range: bool,
    hypercall_key: str | None,
) -> dict[str, tuple[bytes, bytes]]:
    if mode not in ("none", "cpuid", "key", "both"):
        raise ToolInputError(f"Unknown patch mode {mode}", "unknown_patch_mode")
    src = Path(source_root).resolve()
    if not src.is_dir():
        raise ToolInputError(f"Missing source root {src}", "source_root_missing")
    key_int: int | None = None
    if mode in ("key", "both"):
        if hypercall_key is None:
            raise ToolInputError("Key modes require --hypercall-key value", "hypercall_key_required_for_mode")
        key_int = parse_key_56bit(str(hypercall_key))
    out: dict[str, tuple[bytes, bytes]] = {}
    if mode in ("key", "both"):
        for rel in ("hv/hypercalls.h", "um/hv.h"):
            orig_b = read_release_header(src / rel)
            out[rel] = (orig_b, patch_key_header_bytes(orig_b, key_int))  # type: ignore[arg-type]
    if mode in ("cpuid", "both"):
        orig_c = read_release_header(src / "hv" / "exit-handlers.cpp", max_bytes=4 * 1024 * 1024)
        out["hv/exit-handlers.cpp"] = (orig_c, patch_cpuid_exit_handler_bytes(orig_c, hide_bit31, zero_hv_range))
    return out


def capabilities_manifest() -> dict[str, Any]:
    return {
        "status": "pass",
        "tool_version": TOOL_VERSION,
        "microsoft_hyperv_hypervisor_binary_hvix64_source_rewrite": {
            "maturity": "unsupported_closed_source_hvix64",
            "why": "Microsoft Hyper-V hvix64/hvax64 is closed-source hypervisor root code and cannot be rebuilt from source like a user driver.",
            "alternatives": [
                "Hyper-V VM configuration tuning (ExposeVirtualizationExtensions, CPU count, vTPM, Secure Boot, nested config) via ReHypervisorLab plan-hyperv-config",
                "QEMU/KVM or configurable open hypervisor source modifications on dedicated lab hosts",
                "Own custom Intel VT-x guest hypervisor source builds (for example jonomango/hv) inside isolated disposable VMs with ExposeVirtualizationExtensions=True",
            ],
        },
        "custom_vmm_source_patch_and_offline_build": {
            "maturity": "host_offline_compilation_supported_and_live_proven_elsewhere_by_session_receipt; module feature supports deterministic stage-patch, restore-patch and build-driver",
            "project_example": "https://github.com/jonomango/hv",
            "verified_repo_commit_example": "a6399508a6acd354a2bc06ebc0952366c33ac263",
            "sdk_compatibility_note": "Stock jonomango/hv.vcxproj hard pins WindowsTargetPlatformVersion 10.0.18362.0 and calls ExAllocatePoolWithTag, so modern host SDK builds pass SDK override or project SDK retarget plus explicit C4996 handling.",
        },
        "headless_vmm_ping_client_contract": {
            "maturity": "offline_builder_implemented_and_self_layout_only_host_verified; real VMCALL ping untested_on_host_by_design",
            "builds_client_without_keyboard_loop": True,
            "packet_layout": {
                "bytes": 56,
                "q0_rax": "bits 0..7 = hypercall code (0x00=ping), bits 8..63 = hypercall_key",
                "arguments": ["RCX=arg0/[packet+8]", "RDX=arg1/[packet+16]", "R8=arg2/[packet+24]", "R9=arg3/[packet+32]", "R10=arg4/[packet+40]", "R11=arg5/[packet+48]"],
            },
            "exit_code_clause": {"0": "layout self-test pass (no vmcall executed) or all --ping iterations matched signature", "3": "refused missing explicit --i-confirm-inside-guest-vm flag or unpaired option tokens (expected lone flag followed by zero or more --key value pairs)", "10": "bounded ping(s) returned cleanly but zero matched hypervisor signature (absent HV OR rejected key OR wrong signature)"},
        },
        "custom_vmm_source_level_traps_verified_from_code": [
            "um/main.cpp assumes HV is already running; it is NOT a .sys driver loader; it hides physical pages then loops forever until interactive keyboard GetAsyncKeyState(VK_RETURN) is pressed, so PS Direct/non-interactive runs will hang without keyboard events unless replaced by a bounded headless client.",
            "Both hv/hypercalls.h and um/hv.h define independent hypercall_key=69420 constants. Patching only hv/hypercalls.h desynchronizes userland key, and kernel emulate_vmcall responds to wrong key by injecting #UD (caught by SEH -> looks identical to hypervisor not running).",
            "hypercall_key is encoded in RAX bits 8..63 (shift 8), so max legal 56-bit key is (1<<56)-1 and key must be non-zero; parser enforces that range.",
            "hv.h hardcodes Windows kernel struct offsets (e.g. DirectoryTableBase=0x28, KPCR PRCB=0x180, various PsGet* byte-pattern signatures). DriverEntry calls find_offsets + hv::start; failure can return STATUS_HV_OPERATION_FAILED or fail partway. Always attach guest debugging/DbgPrint capture or verify robustly in disposable VM, never assume SCM start alone proves hypervisor live.",
            "Loading custom VMM or HyperDbg on the bare host while host is already Microsoft Hyper-V root partition risks VMXON/VMX-limit failure or bluescreen. Execute only inside a dedicated isolated disposable guest VM with nested VT-x enabled, never RE-Win11-Lab.",
            "Official prebuilt HyperDbg v0.25.1 archive hyperkd.sys embeds test signer WDKTestCert runneradmin (ephemeral CI test root untrusted on clean machines, Get-AuthenticodeSignature UnknownError on host); MRED observed CLI is NotSigned. Re-sign drivers with a trusted test root on isolated test harness or build dev-signed binaries and address Secure Boot/test-signing and documented PatchGuard constraints.",
        ],
        "source_truth_labels": {
            "local_code_source_facts": "proven_from_read_path_contents",
            "ring_zero_load_and_hypervisor_ping_on_live_guest": "untested_within_this_module",
        },
        "official_references": [
            "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery",
            "https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/device-and-driver-installation",
            "https://github.com/jonomango/hv",
            "https://docs.hyperdbg.org/commands/extension-commands/syscall",
            "https://docs.hyperdbg.org/commands/debugging-commands/events",
        ],
    }


def _add_policy_flags(p: StrictParser) -> None:
    p.set_defaults(hide_hv_bit31=True, zero_hv_leaves=False)
    p.add_argument("--hide-hv-bit31", dest="hide_hv_bit31", action="store_true")
    p.add_argument("--keep-hv-bit31", dest="hide_hv_bit31", action="store_false")
    p.add_argument("--zero-hv-leaves", dest="zero_hv_leaves", action="store_true")
    p.add_argument("--keep-hv-leaves", dest="zero_hv_leaves", action="store_false")


def _assert_bat_path_text(path_text: str) -> str:
    s = str(path_text)
    bad = ("\"", "%", "&", "|", "<", ">", "^", "`", "\x00", "\r", "\n")
    if not s or any(ch in s for ch in bad):
        raise ToolInputError(f"Unsafe character in batch path parameter: {s!r}", "bat_path_metacharacter")
    return s


def build_ping_batch_lines(
    vcvars_bat: str, ml64_exe: str, cl_exe: str,
    asm_path: str, asm_obj: str, cpp_path: str, cpp_obj: str, exe_out: str,
) -> list[str]:
    paths = [_assert_bat_path_text(p) for p in (vcvars_bat, ml64_exe, cl_exe, asm_path, asm_obj, cpp_path, cpp_obj, exe_out)]
    vc, ml, cl, ap, ao, cp, co, ep = paths
    return [
        "@echo off",
        f'call "{vc}"',
        "if errorlevel 1 exit /b 11",
        f'"{ml}" /nologo /c /Fo"{ao}" "{ap}"',
        "if errorlevel 1 exit /b 12",
        f'"{cl}" /nologo /std:c++17 /EHsc /O2 /MT /D_CRT_SECURE_NO_WARNINGS "{cp}" /Fo"{co}" /Fe"{ep}" "{ao}"',
        "if errorlevel 1 exit /b 13",
        "exit /b 0",
    ]


def write_bat_ascii(path: Path, lines: list[str]) -> None:
    for ln in lines:
        if any(ch in str(ln) for ch in ("\x00", "\r", "\n")):
            raise ToolInputError("Control newline inside batch line forbidden", "bat_line_newline")
    raw = ("\r\n".join(str(x) for x in lines) + "\r\n").encode("ascii")
    atomic_write_bytes(path, raw)


def _run_tool_parser(prog: str, args: list[str]) -> StrictParser:
    return StrictParser(prog=f"ReCustomVmmLab.py {prog}")


def command_capabilities(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("capabilities", rest)
    p.parse_args(rest)
    return capabilities_manifest()


def command_audit_keys(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("audit-keys", rest)
    p.add_argument("--source-root", required=True)
    p.add_argument("--require-equal", action="store_true")
    ns = p.parse_args(rest)
    doc = audit_hypercall_keys(ns.source_root)
    doc["status"] = "fail" if (ns.require_equal and not doc["keys_equal"]) else "pass"
    return doc


def command_patch_plan(rest: list[str]) -> dict[str, Any]:
    import difflib
    p = _run_tool_parser("patch-plan", rest)
    p.add_argument("--source-root", required=True)
    p.add_argument("--mode", choices=("none", "cpuid", "key", "both"), default="both")
    p.add_argument("--hypercall-key", default=None)
    _add_policy_flags(p)
    ns = p.parse_args(rest)
    planned = compute_dry_patch_files(
        ns.source_root, mode=ns.mode, hide_bit31=ns.hide_hv_bit31,
        zero_hv_range=ns.zero_hv_leaves, hypercall_key=ns.hypercall_key,
    )
    diffs: list[str] = []
    files_summary: list[dict[str, Any]] = []
    for rel in sorted(planned):
        before_b, after_b = planned[rel]
        before_t = before_b.decode("utf-8").replace("\r\n", "\n").splitlines(keepends=True)
        after_t = after_b.decode("utf-8").splitlines(keepends=True)
        part = "".join(difflib.unified_diff(before_t, after_t, fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        if len(part) <= 32768:
            diffs.append(part)
        files_summary.append({
            "rel_path": rel, "before_bytes": len(before_b), "after_bytes": len(after_b),
            "before_sha256": sha256_bytes(before_b), "after_sha256": sha256_bytes(after_b),
            "sha_changed": sha256_bytes(before_b) != sha256_bytes(after_b),
            "unified_diff_char_count": len(part),
        })
    return {"status": "pass", "mode": ns.mode, "write_count": 0, "files": files_summary, "unified_diff": "".join(diffs)}


def command_stage_patch(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("stage-patch", rest)
    p.add_argument("--source-root", required=True)
    p.add_argument("--work-root", required=True)
    p.add_argument("--staged-dir", required=True)
    p.add_argument("--mode", choices=("none", "cpuid", "key", "both"), default="both")
    p.add_argument("--hypercall-key", default=None)
    _add_policy_flags(p)
    ns = p.parse_args(rest)
    return stage_and_patch_tree(
        ns.source_root, ns.work_root, ns.staged_dir, mode=ns.mode,
        hide_bit31=ns.hide_hv_bit31, zero_hv_range=ns.zero_hv_leaves,
        hypercall_key=ns.hypercall_key,
    )


def command_restore_patch(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("restore-patch", rest)
    p.add_argument("--staged-dir", required=True)
    ns = p.parse_args(rest)
    return restore_staged_patch(ns.staged_dir)


def parse_key_value_lines(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for ln in str(text).splitlines():
        ln = ln.strip()
        if "=" in ln:
            k, v = ln.split("=", 1)
            result[k.strip()] = v.strip()
    return result


def _default_heavy_lock_path() -> Path:
    env_val = os.environ.get("MRED_HEAVY_BUILD_LOCK")
    if env_val:
        return Path(env_val)
    return Path(tempfile.gettempdir()) / "mini-red-shared-heavy-vmm-build.lock"


def build_ping_client_offline(
    out_parent: str | Path, *, hypercall_key: str | int | None = None,
    from_source_root: str | Path | None = None, signature_literal: str | None = None,
    timeout_s: float = 180.0, heavy_lock_dir: str | Path | None = None, use_heavy_lock: bool = True,
) -> dict[str, Any]:
    sig_token = signature_literal
    source_root_info = None
    key_from_src: int | None = None
    if from_source_root is not None:
        audit_k = audit_hypercall_keys(from_source_root)
        key_from_src = int(audit_k["kernel_key_decimal"])
        sig_info = extract_hv_signature_literal(from_source_root)
        source_root_info = {
            "root": str(Path(from_source_root).resolve()),
            "kernel_key_hex": audit_k["kernel_key_hex"],
            "signature_literal_token": sig_info["signature_literal"],
            "signature_source_header": sig_info["source_header"],
        }
        if sig_token is None:
            sig_token = sig_info["signature_literal"]
    if hypercall_key is None:
        if key_from_src is None:
            raise ToolInputError("Provide --key or --from-source-root for ping client compilation", "ping_key_missing")
        key_int = key_from_src
    else:
        key_int = parse_key_56bit(str(hypercall_key))
        if key_from_src is not None and key_int != key_from_src:
            raise ToolInputError("--key conflicts with key read from --from-source-root kernel header", "key_conflict_with_source_header")
    if sig_token is None:
        sig_token = "'fr0g'"

    tools = find_msvc_toolchain()
    if not (tools["vcvars64_bat"] and tools["ml64_exe"] and tools["cl_exe"]):
        return {"status": "fail", "reasons": ["msvc_toolchain_missing_on_host"], "toolchain": tools}

    base_out = validate_out_dir(out_parent)
    run_dir = base_out / f"hv_ping_build_{uuid.uuid4().hex[:10]}"
    run_dir.mkdir(parents=True, exist_ok=False)
    bdir = run_dir / "build"
    bdir.mkdir(parents=True, exist_ok=True)
    asm_p = bdir / "mred_ping_vcall.asm"
    cpp_p = bdir / "mred_ping_client.cpp"
    asm_obj = bdir / "mred_ping_vcall.obj"
    cpp_obj = bdir / "mred_ping_client.obj"
    exe_out = bdir / "mred_hv_ping_client.exe"
    bat_p = bdir / "compile_ping_client.bat"
    bat_lines = build_ping_batch_lines(
        str(tools["vcvars64_bat"]), str(tools["ml64_exe"]), str(tools["cl_exe"]),
        str(asm_p), str(asm_obj), str(cpp_p), str(cpp_obj), str(exe_out),
    )
    asm_bytes = render_vmcall_asm().encode("utf-8")
    cpp_text = render_ping_client_cpp(key_int, str(sig_token))
    atomic_write_bytes(asm_p, asm_bytes)
    atomic_write_bytes(cpp_p, cpp_text.encode("utf-8"))
    write_bat_ascii(bat_p, bat_lines)
    hashes_src_before = (stream_sha256(asm_p), stream_sha256(cpp_p))

    lock_dir = _default_heavy_lock_path() if use_heavy_lock and heavy_lock_dir is None else (Path(heavy_lock_dir) if heavy_lock_dir is not None else None)
    cmd_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"
    comp_res = run_child_inside_heavy_lock(
        [str(cmd_exe), "/d", "/c", str(bat_p)], bdir, run_dir / "logs", "compile_ping_client",
        timeout_s=timeout_s, lock_path=lock_dir, min_avail_phys_gb=1.0, min_avail_commit_gb=1.5,
    )
    comp_res["argv"] = [str(x) for x in comp_res["argv"]]
    hashes_src_after = (stream_sha256(asm_p), stream_sha256(cpp_p))
    src_files_unchanged = (hashes_src_before == hashes_src_after)
    pe_info = pe_header_facts(exe_out) if exe_out.is_file() else {"pe_ok": False}
    exec_run: dict[str, Any] = {}
    if comp_res.get("returncode") == 0 and not comp_res.get("timed_out") and pe_info.get("is_x64_console_exe"):
        exec_run = run_logged_child([str(exe_out), "--self-layout-only"], run_dir, run_dir / "logs", "run_layout_only_selftest", 10.0)
        raw_text = Path(exec_run["stdout_dir_file"]).read_bytes().decode("utf-8", errors="replace")[:16384]
        exec_run["parsed_kv"] = parse_key_value_lines(raw_text)
        exec_run["stdout_text"] = raw_text[:2000]

    kv = exec_run.get("parsed_kv") or {}
    offsets_list: list[int] = []
    try:
        offsets_list = [int(x) for x in kv.get("offsets", "").split(",") if x != ""]
    except ValueError:
        offsets_list = []
    layout_ok = (
        exec_run.get("returncode") == 0
        and not exec_run.get("timed_out", False)
        and kv.get("status") == "pass"
        and kv.get("packet_bytes") == str(EXPECTED_PACKET_SIZE)
        and kv.get("offsets") == "0,8,16,24,32,40,48"
        and offsets_list == EXPECTED_PACKET_OFFSETS
        and kv.get("expected_offsets_ok") == "1"
        and kv.get("vmcall_attempts") == "0"
    )
    pass_all = (
        comp_res.get("returncode") == 0 and not comp_res.get("timed_out")
        and pe_info.get("is_x64_console_exe") and src_files_unchanged and layout_ok
    )
    return {
        "status": "pass" if pass_all else "fail",
        "run_dir": str(run_dir), "exe_path": str(exe_out) if exe_out.is_file() else None,
        "exe_sha256": stream_sha256(exe_out) if exe_out.is_file() else None,
        "exe_bytes": exe_out.stat().st_size if exe_out.is_file() else 0,
        "pe_facts": pe_info,
        "key_hex_compiled_in": hex(key_int),
        "signature_token_compiled_in": str(sig_token),
        "source_tree_input_root": source_root_info,
        "generated_sources_sha256": {
            "mred_ping_vcall.asm": sha256_bytes(asm_bytes), "mred_ping_client.cpp": stream_sha256(cpp_p),
            "source_files_unchanged_during_compile": src_files_unchanged,
            "cpp_source_mentions_only_one_call_site_function": cpp_text.count("call_ping_once(") == 2,
        },
        "compile_result": comp_res,
        "host_layout_selftest_result": exec_run,
        "labels": {
            "compiler_toolchain_detected_and_compiled_native_x64_client": "proven" if pe_info.get("is_x64_console_exe") else "unproven_partial",
            "client_abi_packet_layout_and_register_packet_offsets_host_selftested": "proven" if layout_ok else "model_failure",
            "host_executed_only_self_layout_mode_zero_vmcall_executions": "proven" if layout_ok and kv.get("vmcall_attempts") == "0" else "unproven_partial",
            "real_vmcall_ping_inside_live_guest_hypervisor": "untested",
        },
    }


def build_driver_offline(
    source_root: str | Path, out_parent: str | Path, *,
    sdk_version: str | None = None, suppress_c4996: bool = False, timeout_s: float = 240.0,
    heavy_lock_dir: str | Path | None = None, use_heavy_lock: bool = True,
) -> dict[str, Any]:
    src_root = Path(source_root).resolve()
    if not src_root.is_dir():
        raise ToolInputError(f"Source root missing: {src_root}", "source_root_missing")
    src_hv_dir: Path | None = None
    ia32_out_src: Path | None = None
    if (src_root / "hv" / "hv.vcxproj").is_file():
        src_hv_dir = src_root / "hv"
        ia32_out_src = src_root / "extern" / "ia32-doc" / "out"
    elif (src_root / "hv.vcxproj").is_file():
        src_hv_dir = src_root
        ia32_out_src = src_root.parent / "extern" / "ia32-doc" / "out"
    if src_hv_dir is None:
        raise ToolInputError("Expected hv/hv.vcxproj or hv.vcxproj in source root", "hv_driver_project_missing")
    sdk = sdk_version or detect_latest_sdk_version()
    if not sdk or not SDK_VER_RE.match(sdk):
        return {"status": "fail", "reasons": ["no_compatible_windows_sdk_installed"], "sdk_version": sdk}
    if Path("C:/Program Files (x86)/Windows Kits/10/Include", sdk, "km/ntddk.h").is_file() is False:
        return {"status": "fail", "reasons": ["selected_sdk_wdk_km_ntddk_h_missing"], "sdk_version": sdk}

    tools = find_msvc_toolchain()
    if not tools["msbuild_exe"]:
        return {"status": "fail", "reasons": ["msbuild_not_found"], "toolchain": tools}

    src_files_before = {p.name: stream_sha256(p) for p in sorted(src_hv_dir.iterdir()) if p.is_file() and p.suffix.lower() in (".cpp", ".h", ".hpp", ".inl", ".asm", ".vcxproj")}
    base_out = validate_out_dir(out_parent)
    run_dir = base_out / f"hv_driver_build_{uuid.uuid4().hex[:10]}"
    tree_root = run_dir / "tree_root"
    dst_hv = tree_root / "hv"
    dst_hv.mkdir(parents=True, exist_ok=False)
    for p in sorted(src_hv_dir.iterdir()):
        if p.is_file() and p.suffix.lower() in (".cpp", ".h", ".hpp", ".inl", ".asm", ".vcxproj"):
            if p.is_symlink():
                raise ToolInputError(f"Refusing symlink source file: {p}", "symlink_driver_source")
            shutil.copyfile(p, dst_hv / p.name)
    if ia32_out_src is not None and ia32_out_src.is_dir():
        dst_ia = tree_root / "extern" / "ia32-doc" / "out"
        dst_ia.mkdir(parents=True, exist_ok=True)
        ia_files = sorted(x for x in ia32_out_src.iterdir() if x.is_file())
        if len(ia_files) > 2000:
            raise ToolInputError("Unexpectedly large ia32-doc out directory (>2000 files)", "ia32_headers_count_cap")
        for fp in ia_files:
            if fp.is_symlink():
                raise ToolInputError("Refusing symlink header in ia32-doc", "symlink_header_refused")
            shutil.copyfile(fp, dst_ia / fp.name)

    vcx_copy = dst_hv / "hv.vcxproj"
    vcx_before_sha = stream_sha256(vcx_copy)
    original_vcx_bytes = vcx_copy.read_bytes()
    compat_bytes = prepare_vcproj_compatibility(original_vcx_bytes, str(sdk), suppress_c4996)
    atomic_write_bytes(vcx_copy, compat_bytes)
    vcx_after_sha = stream_sha256(vcx_copy)

    out_dir = run_dir / "driver_out"
    int_dir = run_dir / "driver_obj"
    out_dir.mkdir(parents=True, exist_ok=True)
    int_dir.mkdir(parents=True, exist_ok=True)
    out_arg = str(out_dir.resolve()).replace(os.sep, "/") + "/"
    int_arg = str(int_dir.resolve()).replace(os.sep, "/") + "/"
    sln_arg = str(tree_root.resolve()).replace(os.sep, "/") + "/"
    msb_argv = [
        str(tools["msbuild_exe"]), str(vcx_copy.resolve()), "/t:Rebuild",
        "/p:Configuration=Release", "/p:Platform=x64", "/p:SignMode=Off",
        f"/p:SolutionDir={sln_arg}", f"/p:WindowsTargetPlatformVersion={sdk}",
        f"/p:OutDir={out_arg}", f"/p:IntDir={int_arg}",
        "/m:1", "/nodeReuse:false", "/nologo", "/v:minimal",
    ]
    lock_dir = _default_heavy_lock_path() if use_heavy_lock and heavy_lock_dir is None else (Path(heavy_lock_dir) if heavy_lock_dir is not None else None)
    run_res = run_child_inside_heavy_lock(
        msb_argv, run_dir, run_dir / "logs", "msbuild_hv_driver", timeout_s,
        lock_path=lock_dir, min_avail_phys_gb=1.2, min_avail_commit_gb=1.6,
    )
    sys_candidates = sorted(out_dir.rglob("*.sys")) if out_dir.is_dir() else []
    pe_rows = []
    for sp in sys_candidates:
        pe_f = pe_header_facts(sp)
        pe_rows.append({
            "path": str(sp), "bytes": sp.stat().st_size, "sha256": stream_sha256(sp),
            "machine_hex": pe_f.get("machine_hex"), "subsystem": pe_f.get("subsystem"),
            "is_x64_native_driver": pe_f.get("is_x64_native_driver"),
        })
    uniq_sys_shas = sorted({r["sha256"] for r in pe_rows})
    src_files_after = {p.name: stream_sha256(p) for p in sorted(src_hv_dir.iterdir()) if p.is_file() and p.suffix.lower() in (".cpp", ".h", ".hpp", ".inl", ".asm", ".vcxproj")}
    src_unmodified = (src_files_before == src_files_after)
    pass_ok = (
        run_res.get("returncode") == 0 and not run_res.get("timed_out")
        and len(uniq_sys_shas) == 1 and len(pe_rows) >= 1
        and all(r.get("is_x64_native_driver") for r in pe_rows)
        and src_unmodified
    )
    return {
        "status": "pass" if pass_ok else "fail",
        "run_dir": str(run_dir), "sdk_version": str(sdk),
        "msbuild_result": run_res,
        "staged_vcxproj_compatibility_patch": {
            "staged_copy_path": str(vcx_copy), "before_sha256": vcx_before_sha,
            "after_sha256": vcx_after_sha, "suppress_c4996": bool(suppress_c4996),
            "original_project_source_hash_verified_unchanged": src_unmodified,
        },
        "driver_artifacts": pe_rows,
        "unique_driver_sha256s": uniq_sys_shas,
        "primary_driver": pe_rows[0] if pe_rows else None,
        "labels": {
            "custom_vmm_kernel_driver_offline_msbuild_compiled_to_x64_subsystem_1_driver_pe": "proven" if pass_ok else "model_failure",
            "ring_zero_load_or_vmcall_execution_on_host": "never_executed",
            "guest_ring0_custom_hypervisor_load_and_ping": "untested_inside_this_offline_command",
        },
    }


def plan_guest_scm_hypervisor_flow(
    vm_name: str, service_name: str, guest_driver_path: str, guest_ping_client_path: str,
    driver_sha256: str, *, ping_count: int = 2, operation_timeout_s: int = 45,
) -> dict[str, Any]:
    if str(vm_name).lower() in ("re-win11-lab", "default switch"):
        raise ToolInputError(f"Refusing shared/protected VM name '{vm_name}' in custom VMM SCM load planner", "protected_vm_name_forbidden")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$", str(vm_name)) or ".." in vm_name:
        raise ToolInputError("Invalid vm_name token", "invalid_vm_name")
    if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$", str(service_name)) or ".." in service_name:
        raise ToolInputError("Invalid Windows service name", "invalid_service_name")
    driver_p = validate_guest_c_path(guest_driver_path)
    client_p = validate_guest_c_path(guest_ping_client_path)
    if len(str(driver_sha256)) != 64 or not re.match(r"^[0-9a-fA-F]{64}$", driver_sha256):
        raise ToolInputError("driver_sha256 must be 64 hex characters", "invalid_expected_sha256")
    if isinstance(ping_count, bool) or not isinstance(ping_count, int) or not (1 <= ping_count <= 20):
        raise ToolInputError("ping_count must be int 1..20", "invalid_ping_count")
    if isinstance(operation_timeout_s, bool) or not isinstance(operation_timeout_s, int) or not (10 <= operation_timeout_s <= 180):
        raise ToolInputError("operation_timeout_s must be int 10..180", "invalid_operation_timeout")

    ps_client_cmd = (
        f"& '{client_p}' --i-confirm-inside-guest-vm --count {ping_count} --interval-ms 20; "
        "$probeExit=$LASTEXITCODE"
    )
    stages = [
        {
            "stage_id": "preupload_hash_and_config_check", "where": "guest_ps_direct",
            "required_lease_resource": f"vm:{vm_name}",
            "powershell_lines": [
                f"$expected='{driver_sha256.lower()}'; $actual=(Get-FileHash -LiteralPath '{driver_p}' -Algorithm SHA256).Hash.ToLowerInvariant()",
                "if ($actual -ne $expected) { Write-Output 'mred_stage=hash_mismatch'; exit 91 }",
                "Write-Output ('mred_driver_sha256=' + $actual)",
            ],
            "acceptable_exit_codes": [0],
            "note": "Never create service if uploaded driver SHA-256 does not match pre-registered hash.",
        },
        {
            "stage_id": "scm_create_driver_service", "where": "guest_ps_direct",
            "powershell_lines": [
                "$Sc = Join-Path $env:SystemRoot 'System32\\sc.exe'",
                f"$Svc = '{service_name}'",
                f"$BinPath = '{driver_p}'",
                "& $Sc create $Svc type= kernel binPath= $BinPath start= demand",
                "Write-Output ('mred_sc_create_rc=' + $LASTEXITCODE)",
            ],
            "acceptable_exit_codes": [0],
            "note": "Array-token PowerShell native invocation avoids cmd.exe quoting; sc.exe accepts token pairs type= kernel and binPath= <path>.",
        },
        {
            "stage_id": "scm_start_driver_service_bounded", "where": "guest_ps_direct",
            "operation_timeout_s": operation_timeout_s,
            "powershell_lines": [
                "$Sc = Join-Path $env:SystemRoot 'System32\\sc.exe'",
                f"$Svc = '{service_name}'",
                "& $Sc start $Svc",
                "Write-Output ('mred_sc_start_rc=' + $LASTEXITCODE)",
                f"$svcObj = Get-Service -Name $Svc -ErrorAction SilentlyContinue; if ($svcObj) {{ Write-Output ('mred_service_status_int=' + [int]$svcObj.Status) }}",
            ],
            "acceptable_exit_codes": [0],
            "expected_negative_scm_win32_examples_for_diagnosis_only": [
                {"code": 577, "hex": "0x241", "meaning": "ERROR_INVALID_IMAGE_HASH (Windows driver signature policy rejected unsigned/untrusted test-root driver)"},
                {"code": 1275, "hex": "0x4fb", "meaning": "ERROR_DRIVER_BLOCKED (driver blocked by Windows code integrity/CI policy)"},
            ],
        },
        {
            "stage_id": "headless_bounded_hypercall_ping_no_keyboard_loop", "where": "guest_ps_direct",
            "operation_timeout_s": min(30, max(10, ping_count * 2)),
            "powershell_lines": [ps_client_cmd, "Write-Output ('mred_ping_client_exit=' + $probeExit)", "exit $probeExit"],
            "acceptable_exit_codes": [0, 10],
            "interpretation_labels": {
                "0": "all bounded PING hypercalls returned expected hypervisor signature (strong active signature evidence)",
                "10": "clean non-crashing probe returned but zero pings matched; EITHER hypervisor not virtualized OR wrong hypercall_key OR signature mismatch — combine with mred_sc_start_rc and DbgPrint/kernel debugging before claiming HV absent",
            },
        },
        {
            "stage_id": "scm_stop_driver_calls_driver_unload_stop", "where": "guest_ps_direct",
            "operation_timeout_s": operation_timeout_s,
            "powershell_lines": [
                "$Sc = Join-Path $env:SystemRoot 'System32\\sc.exe'",
                f"$Svc = '{service_name}'",
                "& $Sc stop $Svc",
                "Write-Output ('mred_sc_stop_rc=' + $LASTEXITCODE)",
            ],
            "acceptable_exit_codes": [0, 1062],
            "note": "Exit 1062 (ERROR_SERVICE_NOT_ACTIVE) is acceptable idempotent stop when driver already unloaded after guest crash. hv/main.cpp registers driver->DriverUnload -> hv::stop() which issues unload hypercall per VCPU.",
        },
        {
            "stage_id": "scm_delete_driver_service", "where": "guest_ps_direct",
            "powershell_lines": [
                "$Sc = Join-Path $env:SystemRoot 'System32\\sc.exe'",
                f"$Svc = '{service_name}'",
                "& $Sc delete $Svc",
                "Write-Output ('mred_sc_delete_rc=' + $LASTEXITCODE)",
            ],
            "acceptable_exit_codes": [0, 1060],
        },
    ]
    return {
        "status": "pass",
        "maturity_label": "guest_ps_direct_command_plan_not_executed_by_planner",
        "vm_name": vm_name, "lease_resource": f"vm:{vm_name}",
        "host_runt_unmodified": True, "host_can_always_recover_via_checkpoint_even_if_guest_os_hangs": True,
        "local_coordination_lease_rule": "Acquire case-memory lease on the coordination case (never a protected project case); resource must be vm:<vm_name> for own isolated disposable VM only.",
        "order_and_rollback_invariant": "Acquire lease -> checkpoint -> upload + verify sha -> create -> start -> bounded headless ping -> stop -> delete -> guest evidence pull -> host Restore-VMSnapshot of own baseline -> release lease in finally. On timeout or guest crash, host forcibly restores own VM checkpoint and then removes the disposable VM (never assumes guest transport responsiveness).",
        "never_touch_references": "Never run on a protected/shared VM, never use another VM's baseline checkpoint for a different isolated VM, and never load drivers on host OS.",
        "stages": stages,
        "checkpoint_and_scm_parameters": {
            "vm_name": vm_name, "service_name": service_name, "guest_driver_path": driver_p,
            "guest_ping_client_path": client_p, "driver_sha256": driver_sha256.lower(), "ping_count": ping_count,
        },
    }


def command_build_driver(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("build-driver", rest)
    p.add_argument("--source-root", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--sdk-version", default=None)
    p.add_argument("--suppress-legacy-c4996", action="store_true")
    p.add_argument("--timeout-s", type=float, default=240.0)
    p.add_argument("--heavy-lock-dir", default=None)
    p.add_argument("--no-heavy-lock", action="store_true")
    ns = p.parse_args(rest)
    if not (5.0 <= float(ns.timeout_s) <= 900.0):
        raise ToolInputError("--timeout-s must be 5..900 seconds", "timeout_out_of_bounds")
    return build_driver_offline(
        ns.source_root, ns.out, sdk_version=ns.sdk_version,
        suppress_c4996=bool(ns.suppress_legacy_c4996), timeout_s=float(ns.timeout_s),
        heavy_lock_dir=ns.heavy_lock_dir, use_heavy_lock=not bool(ns.no_heavy_lock),
    )


def command_build_ping_client(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("build-ping-client", rest)
    p.add_argument("--out", required=True)
    p.add_argument("--key", default=None)
    p.add_argument("--from-source-root", default=None)
    p.add_argument("--signature-literal", default=None)
    p.add_argument("--timeout-s", type=float, default=180.0)
    p.add_argument("--heavy-lock-dir", default=None)
    p.add_argument("--no-heavy-lock", action="store_true")
    ns = p.parse_args(rest)
    if not (5.0 <= float(ns.timeout_s) <= 900.0):
        raise ToolInputError("--timeout-s must be 5..900 seconds", "timeout_out_of_bounds")
    return build_ping_client_offline(
        ns.out, hypercall_key=ns.key, from_source_root=ns.from_source_root,
        signature_literal=ns.signature_literal, timeout_s=float(ns.timeout_s),
        heavy_lock_dir=ns.heavy_lock_dir, use_heavy_lock=not bool(ns.no_heavy_lock),
    )


def command_plan_scm_flow(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("plan-scm-flow", rest)
    p.add_argument("--vm-name", required=True)
    p.add_argument("--service-name", required=True)
    p.add_argument("--guest-driver-path", required=True)
    p.add_argument("--guest-ping-client-path", required=True)
    p.add_argument("--driver-sha256", required=True)
    p.add_argument("--ping-count", type=int, default=2)
    p.add_argument("--timeout-s", type=int, default=45)
    ns = p.parse_args(rest)
    return plan_guest_scm_hypervisor_flow(
        ns.vm_name, ns.service_name, ns.guest_driver_path, ns.guest_ping_client_path,
        ns.driver_sha256, ping_count=ns.ping_count, operation_timeout_s=ns.timeout_s,
    )


SIGN_SUBJECT_RE = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9 .-]{2,47}$")

PS_SIGN_CREATE_CERT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$subj = $env:MRED_SIGN_SUBJECT
$cerOut = $env:MRED_SIGN_CER_OUT
$out = @{ ok = $false; thumbprint = $null; subject = $null; cer_sha256 = $null; error = $null }
try {
  $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subj -CertStoreLocation 'Cert:\CurrentUser\My' -KeySpec Signature -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddHours(12) -FriendlyName 'MiniRedIsolatedLabTestSign' -ErrorAction Stop
  Export-Certificate -Cert $c -FilePath $cerOut -Force -ErrorAction Stop | Out-Null
  $out.thumbprint = [string]$c.Thumbprint
  $out.subject = [string]$c.Subject
  $out.cer_sha256 = (Get-FileHash -LiteralPath $cerOut -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
  $out.ok = $true
} catch {
  $out.error = [string]$_.Exception.Message
}
$out | ConvertTo-Json -Depth 3 -Compress
"""

PS_SIGN_CLEANUP_CERT = r"""
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$thumb = [string]$env:MRED_SIGN_THUMBPRINT
$removed = $true
if ($thumb -match '^[0-9A-Fa-f]{40}$') {
  $p = 'Cert:\CurrentUser\My\' + $thumb.ToUpperInvariant()
  try {
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }
  } catch {}
  $removed = (-not (Test-Path -LiteralPath $p))
} else {
  $removed = ($thumb -eq '')
}
$out = @{ ok = [bool]$removed; cert_store_removed = [bool]$removed; thumbprint = $thumb }
$out | ConvertTo-Json -Depth 2 -Compress
"""

PS_SIGN_INSPECT_SIGNATURE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$p = $env:MRED_SIGN_TARGET_SYS
$out = @{ ok = $false; status = $null; signer_thumbprint = $null; signer_subject = $null; error = $null }
try {
  $sig = Get-AuthenticodeSignature -FilePath $p -ErrorAction Stop
  $out.status = [string]$sig.Status
  if ($null -ne $sig.SignerCertificate) {
    $out.signer_thumbprint = [string]$sig.SignerCertificate.Thumbprint
    $out.signer_subject = [string]$sig.SignerCertificate.Subject
  }
  $out.ok = ($null -ne $sig.SignerCertificate -and [string]$sig.Status -ne 'NotSigned')
} catch { $out.error = [string]$_.Exception.Message }
$out | ConvertTo-Json -Depth 3 -Compress
"""


def validate_sign_subject(subject: str) -> str:
    s = str(subject)
    if not SIGN_SUBJECT_RE.match(s):
        raise ToolInputError("subject must be simple CN=<3..48 alnum space dot dash> DN (no commas/slashes/quotes)", "invalid_cert_subject")
    return s


def find_signtool() -> str | None:
    root = Path("C:/Program Files (x86)/Windows Kits/10/bin")
    if not root.is_dir():
        return None
    cands: list[tuple[list[int], Path]] = []
    for d in root.iterdir():
        if not re.match(r"^10\.0\.\d+\.\d+$", d.name):
            continue
        p = d / "x64" / "signtool.exe"
        if p.is_file():
            cands.append(([int(x) for x in d.name.split(".")], p))
    if not cands:
        return None
    cands.sort(key=lambda t: t[0])
    return str(cands[-1][1])


def pe_security_directory_facts(path: Path) -> dict[str, Any]:
    with open(path, "rb") as fh:
        raw = fh.read(65536)
    if len(raw) < 0x200 or raw[:2] != b"MZ":
        return {"ok": False, "reason": "not_mz"}
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    dd_base = opt + (112 if magic == 0x20B else 96 if magic == 0x10B else 0)
    if not dd_base or dd_base + 5 * 8 > len(raw):
        return {"ok": False, "reason": "short_pe_headers"}
    sec_off, sec_size = struct.unpack_from("<II", raw, dd_base + 4 * 8)
    total_size = Path(path).stat().st_size
    present = bool(sec_off != 0 and sec_size >= 188 and (sec_off + sec_size) <= total_size)
    return {
        "ok": present, "security_dir_file_offset": sec_off, "security_dir_bytes": sec_size,
        "file_bytes": total_size, "in_bounds": bool(sec_off + sec_size <= total_size),
    }


def _extract_last_json_line(raw: str) -> dict[str, Any]:
    for ln in reversed((raw or "").splitlines()):
        s = ln.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    raise ToolInputError("Expected JSON object on stdout from PowerShell child", "ps_json_missing")


def sign_test_driver_offline(
    driver_path: str | Path, out_dir_raw: str | Path, *, subject: str = "CN=MiniRedLabTestSign",
    signtool_path: str | None = None, timeout_s: float = 90.0, runner: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Test-sign a COPY of an x64 kernel .sys with a temporary self-signed cert from CurrentUser\\My.

    Never writes a PFX, never puts a password on argv, never imports into Root/TrustedPublisher on host,
    never modifies the original .sys, and always removes the temporary CurrentUser\\My cert in `finally`.
    """
    drv = Path(driver_path).expanduser().resolve()
    if not drv.is_file() or drv.suffix.lower() != ".sys":
        raise ToolInputError(f"driver_path must be existing .sys file: {drv}", "driver_sys_missing")
    pe_in = pe_header_facts(drv)
    subj_clean = validate_sign_subject(subject)
    out_dir = validate_out_dir(out_dir_raw)
    if out_dir.exists():
        raise ToolInputError(f"--out directory must be a fresh non-existing path (refusing overwrite): {out_dir}", "sign_out_dir_already_exists")
    if timeout_s < 10.0 or timeout_s > 600.0:
        raise ToolInputError("timeout_s must be in [10..600]", "timeout_out_of_bounds")
    st_exe = Path(signtool_path).expanduser().resolve() if signtool_path else None
    if st_exe is None:
        found = find_signtool()
        st_exe = Path(found) if found else None
    if st_exe is None or not st_exe.is_file():
        raise ToolInputError("signtool.exe not found (install Windows SDK/WDK or pass --signtool)", "signtool_missing")

    call_runner = runner or (lambda argv, cwd, log_dir, tag, t_s, extra_env=None: run_logged_child(argv, cwd, log_dir, tag, t_s, extra_env))
    orig_sha_before = stream_sha256(drv)
    out_dir.mkdir(parents=True, exist_ok=False)
    log_dir = out_dir / "host_sign_logs"
    signed_drv = out_dir / (drv.stem + ".signed.sys")
    cer_out = out_dir / (drv.stem + ".testroot.cer")
    shutil.copyfile(drv, signed_drv)  # sign only our own private copy

    def ps_child(script: str, tag: str, env_map: dict[str, str]) -> dict[str, Any]:
        b64 = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        res = call_runner(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64], out_dir, log_dir, tag, timeout_s, env_map)
        if res.get("timed_out"):
            raise ToolInputError(f"{tag} timed out after {timeout_s}s", "sign_ps_timeout")
        stdout_text = Path(res["stdout_dir_file"]).read_bytes().decode("utf-8", errors="replace") if res.get("stdout_dir_file") and Path(res["stdout_dir_file"]).is_file() else str(res.get("stdout", ""))
        return _extract_last_json_line(stdout_text)

    thumbprint: str | None = None
    cert_created = False
    cleanup_info: dict[str, Any] = {}
    stages: list[dict[str, Any]] = []
    failure: dict[str, Any] | None = None
    sig_verify: dict[str, Any] = {}
    sec_facts: dict[str, Any] = {}
    try:
        cinfo = ps_child(PS_SIGN_CREATE_CERT, "001_create_test_cert", {"MRED_SIGN_SUBJECT": subj_clean, "MRED_SIGN_CER_OUT": str(cer_out)})
        if not cinfo.get("ok") or not re.match(r"^[0-9A-Fa-f]{40}$", str(cinfo.get("thumbprint") or "")):
            raise ToolInputError(f"New-SelfSignedCertificate failed: {cinfo.get('error')}", "test_cert_create_failed")
        thumbprint = str(cinfo["thumbprint"]).upper()
        cert_created = True
        stages.append({"stage": "create_nonexportable_test_cert_in_CurrentUser_My", "ok": True, "thumbprint": thumbprint, "cer_sha256": cinfo.get("cer_sha256")})

        sargs = [str(st_exe), "sign", "/v", "/fd", "SHA256", "/sha1", thumbprint, str(signed_drv)]
        sres = call_runner(sargs, out_dir, log_dir, "002_signtool_sign_sha1_store_lookup", timeout_s, None)
        if sres.get("timed_out") or int(sres.get("returncode", -1)) != 0:
            raise ToolInputError(f"signtool sign failed (rc={sres.get('returncode')}, timed_out={sres.get('timed_out')})", "signtool_sign_failed")
        stages.append({"stage": "signtool_sign_from_store_no_pfx_no_password_argv", "ok": True, "argv_no_password": True})

        sec_facts = pe_security_directory_facts(signed_drv)
        if not sec_facts.get("ok"):
            raise ToolInputError("Signed driver lacks embedded PE IMAGE_DIRECTORY_ENTRY_SECURITY certificate table", "pe_cert_table_missing")
        sinfo = ps_child(PS_SIGN_INSPECT_SIGNATURE, "003_verify_authenticode_thumbprint", {"MRED_SIGN_TARGET_SYS": str(signed_drv)})
        sig_verify = sinfo
        if not sinfo.get("ok") or str(sinfo.get("signer_thumbprint") or "").upper() != thumbprint:
            raise ToolInputError(f"Get-AuthenticodeSignature signer thumbprint mismatch: got {sinfo}", "signer_thumbprint_mismatch")

        stages.append({"stage": "verify_pe_security_table_and_signer_thumbprint", "ok": True})
    except Exception as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:600], "code": getattr(exc, "error_code", None)}
    finally:
        cenv = {"MRED_SIGN_THUMBPRINT": thumbprint or ""}
        try:
            cleanup_info = ps_child(PS_SIGN_CLEANUP_CERT, "999_finally_remove_currentuser_my_test_cert", cenv)
        except Exception as cexc:
            cleanup_info = {"ok": False, "cert_store_removed": False, "error": f"{type(cexc).__name__}: {str(cexc)[:200]}"}

    orig_sha_after = stream_sha256(drv)
    signed_sha = stream_sha256(signed_drv) if signed_drv.is_file() else None
    clean_ok = bool(cleanup_info.get("ok")) and bool(cleanup_info.get("cert_store_removed"))
    ok = failure is None and clean_ok and signed_sha is not None and orig_sha_after == orig_sha_before
    status = "pass" if ok else "fail"
    labels = {
        "driver_copy_test_signed_and_thumbprint_verified": "proven" if ok else "untested" if failure is None else "model_failure",
        "temporary_private_key_non_exportable_and_currentuser_my_cert_removed": "proven" if clean_ok else "model_failure",
        "host_root_or_trustedpublisher_store_modified": "proven_false_by_design",
        "guest_root_trust_import_and_ring0_driver_load": "untested_by_this_tool",
    }
    return {
        "status": status, "ok": ok, "driver_input": str(drv), "driver_input_sha256_before": orig_sha_before,
        "driver_input_sha256_after": orig_sha_after, "original_driver_unchanged": orig_sha_after == orig_sha_before,
        "input_pe_is_x64_native_driver": bool(pe_in.get("is_x64_native_driver")) if pe_in else None,
        "signed_driver_path": str(signed_drv) if signed_drv.is_file() else None, "signed_driver_sha256": signed_sha,
        "test_root_cer_path": str(cer_out) if cer_out.is_file() else None,
        "test_root_cer_sha256": stream_sha256(cer_out) if cer_out.is_file() else None,
        "cert_thumbprint": thumbprint, "cert_subject": subj_clean, "signtool_path": str(st_exe),
        "pe_security_directory": sec_facts, "authenticode_inspection": sig_verify,
        "pfx_written": False, "password_used_or_on_argv": False, "cleanup": cleanup_info,
        "cleanup_clean": clean_ok, "stages": stages, "failure": failure, "maturity_labels": labels,
    }


def command_sign_test_driver(rest: list[str]) -> dict[str, Any]:
    p = _run_tool_parser("sign-test-driver", rest)
    p.add_argument("--driver", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--subject", default="CN=MiniRedLabTestSign")
    p.add_argument("--signtool", default=None)
    p.add_argument("--timeout-s", type=float, default=90.0)
    ns = p.parse_args(rest)
    return sign_test_driver_offline(
        ns.driver, ns.out, subject=ns.subject, signtool_path=ns.signtool, timeout_s=float(ns.timeout_s),
    )


SUBCOMMAND_HANDLERS: dict[str, tuple[str, Callable[[list[str]], dict[str, Any]]]] = {
    "capabilities": ("Capability maturity matrix and source-verified custom VMM / HyperDbg caveats.", command_capabilities),
    "audit-keys": ("Read-only audit comparing hv/hypercalls.h and um/hv.h hypercall_key values.", command_audit_keys),
    "patch-plan": ("Compute source patch and unified diff in memory with zero writes.", command_patch_plan),
    "stage-patch": ("Copy source tree into a fresh owned staged-dir and apply reversible structured patches only to copy.", command_stage_patch),
    "restore-patch": ("Restore staged files from byte-exact backups using all-or-nothing hash CAS guards.", command_restore_patch),
    "build-driver": ("Compile staged unmodified/patched hv.sys with MSVC MSBuild into fresh isolated build directories (never loads driver).", command_build_driver),
    "build-ping-client": ("Compile non-interactive VMCALL ping client and run ONLY --self-layout-only self-test (never executes VMCALL on host).", command_build_ping_client),
    "plan-scm-flow": ("Render pure JSON guest SCM create/start/ping/stop/delete + checkpoint recovery command plan for an isolated disposable VM (never operates host or VM).", command_plan_scm_flow),
    "sign-test-driver": ("Test-sign a copy of an x64 .sys with a temporary non-exportable self-signed CurrentUser\\My cert via signtool /sha1 (no PFX, no password argv, no host Root trust change, cert removed in finally).", command_sign_test_driver),
}


def _pure_self_tests() -> dict[str, Any]:
    checks: list[tuple[str, bool]] = []

    def expect_raises(name: str, fn: Callable[[], Any]) -> None:
        raised = False
        try:
            fn()
        except ToolInputError:
            raised = True
        checks.append((name, raised))

    sample_h = b'#pragma once\ninline constexpr uint64_t hypercall_key = 69420;\n'
    key_ok = (parse_key_56bit("0x1234") == 0x1234 and parse_key_56bit("69420ULL") == 69420)
    checks.append(("key_hex_and_uLL_decimal_suffix_parse", key_ok))
    expect_raises("zero_key_refused", lambda: parse_key_56bit("0"))
    expect_raises("overflow_57bit_key_refused", lambda: parse_key_56bit(str(1 << 57)))
    expect_raises("negative_key_refused", lambda: parse_key_56bit("-5"))
    patched_h = patch_key_header_bytes(sample_h, 0x123456)
    checks.append(("patch_key_replaces_once_and_post_parses", parse_hypercall_key_only(patched_h) == 0x123456 and patched_h.count(b";") == 1))
    expect_raises("malformed_header_key_anchor_refused", lambda: patch_key_header_bytes(b"no key line", 10))
    sample_cpp = (
        b"void emulate_cpuid(vcpu* const cpu) {\n"
        b"  auto const ctx = cpu->ctx;\n\n"
        b"  int regs[4];\n"
        b"  __cpuidex(regs, ctx->eax, ctx->ecx);\n"
        b"  ctx->rax = regs[0];\n}\n"
    )
    out_c = patch_cpuid_exit_handler_bytes(sample_cpp, True, True)
    checks.append(("cpuid_patch_inserts_marker_and_preserves_prologue_anchor",
                   out_c.count(b"MRED_HV_CPUID_POLICY_V1") == 1 and b"__cpuidex(regs, ctx->eax, ctx->ecx);" in out_c))
    expect_raises("already_patched_cpuid_anchor_refused", lambda: patch_cpuid_exit_handler_bytes(out_c, True, True))
    expect_raises("both_false_cpuid_policy_refused", lambda: patch_cpuid_exit_handler_bytes(sample_cpp, False, False))

    asm = render_vmcall_asm()
    checks.append(("asm_order_loads_rdx_before_clobbering_rcx_with_args0",
                   asm.index("mov rdx") < asm.index("mov rcx, [rcx + 08h]") and asm.index("mov r11") < asm.index("mov rcx, [rcx + 08h]")))
    cpp_src = render_ping_client_cpp(69420, "'fr0g'")
    checks.append(("cpp_has_no_keyboard_loop_and_has_self_layout_mode_no_vmcall_counter_0",
                   "GetAsyncKeyState" not in cpp_src and "--self-layout-only" in cpp_src and "vmcall_attempts=%llu" in cpp_src))
    expect_raises("cpp_unsafe_signature_token_refused", lambda: render_ping_client_cpp(1, "'bad\";x"))
    bad_bat_lines = build_ping_batch_lines(r"C:\t\vc.bat", r"C:\t\ml64.exe", r"C:\t\cl.exe", r"C:\t\a.asm", r"C:\t\a.obj", r"C:\t\b.cpp", r"C:\t\b.obj", r"C:\t\o.exe")
    checks.append(("batch_lines_use_explicit_quotes_and_if_errorlevel_clean", any('if errorlevel 1' in l for l in bad_bat_lines) and 'call "C:\\t\\vc.bat"' in bad_bat_lines[1]))
    expect_raises("batch_metachar_in_path_refused", lambda: build_ping_batch_lines(r"C:\t&bad.bat", r"C:\m.exe", r"C:\c.exe", "a", "b", "c", "d", "e"))
    ctx_a = validate_guest_c_path(r"C:\mreddisp\exp01\hv.sys")
    checks.append(("safe_guest_path_roundtrip", ctx_a == r"C:\mreddisp\exp01\hv.sys"))
    expect_raises("guest_path_traversal_refused", lambda: validate_guest_c_path(r"C:\lab\..\evil\hv.sys"))
    expect_raises("guest_path_semicolon_space_refused", lambda: validate_guest_c_path(r"C:\my dir\hv.sys"))
    expect_raises("planning_refuses_re_win11_lab_in_scm_flow", lambda: plan_guest_scm_hypervisor_flow("RE-Win11-Lab", "MredSvc", r"C:\mred\hv.sys", r"C:\mred\ping.exe", "a" * 64))
    flow = plan_guest_scm_hypervisor_flow("MredDisp-Test01", "MredSvc", r"C:\mred\hv.sys", r"C:\mred\ping.exe", "b" * 64)
    checks.append(("plan_scm_flow_has_stop_delete_idempotent_and_ping_exit_codes", len(flow["stages"]) == 6 and flow["stages"][3]["acceptable_exit_codes"] == [0, 10]))
    expect_raises("validate_out_dir_refuses_workbench_repo_root", lambda: validate_out_dir(str(Path(__file__).resolve().parents[1] / "tools")))
    checks.append(("sign_subject_valid_cn_accepted", validate_sign_subject("CN=MiniRedLabTestSign") == "CN=MiniRedLabTestSign"))
    expect_raises("sign_subject_comma_dn_refused", lambda: validate_sign_subject("CN=a,OU=b"))
    expect_raises("sign_subject_slash_refused", lambda: validate_sign_subject("CN=a/b"))
    expect_raises("sign_subject_quote_refused", lambda: validate_sign_subject('CN=a"b'))

    total = len(checks)
    passed = sum(1 for _, ok in checks if ok)
    failed = total - passed
    return {
        "status": "pass" if failed == 0 else "fail",
        "ok": failed == 0, "count": total, "passed": passed, "failed": failed,
        "checks": [n for n, ok in checks if ok], "failed_checks": [n for n, ok in checks if not ok],
    }


def run_root_help() -> int:
    lines = [
        f"ReCustomVmmLab.py {TOOL_VERSION} — custom VMM source patch, reversible staging, MSVC builders and guest SCM plans (stdlib only)",
        "",
        "Usage: python -B tools/ReCustomVmmLab.py [--self-test | --help | <subcommand> [options]]",
        "",
        "Subcommands:",
    ]
    for name in sorted(SUBCOMMAND_HANDLERS):
        desc = SUBCOMMAND_HANDLERS[name][0]
        lines.append(f"  {name:<20} {desc}")
    lines += [
        "",
        "Output/exit convention: handlers emit ONE compact JSON object on stdout.",
        "  exit 0: status=pass; exit 1: operation ran but status=fail (including CAS conflict restore failure);",
        "  exit 2: CLI / input refusal (single-line JSON error, never Python Traceback on stderr).",
        "  Subcommand --help prints normal argparse help and exits 0.",
        "NEVER loads drivers on host, never executes VMCALL on host (client tested only with --self-layout-only), never touches VMs.",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        return run_root_help()
    if args and args[0] == "--self-test":
        doc = _pure_self_tests()
        emit_single_line_json(doc)
        return 0 if doc["status"] == "pass" else 1
    if not args:
        emit_single_line_json({"status": "error", "ok": False, "error_code": "command_required", "allowed_subcommands": sorted(SUBCOMMAND_HANDLERS)})
        return 2
    cmd = args[0]
    if cmd not in SUBCOMMAND_HANDLERS:
        emit_single_line_json({"status": "error", "ok": False, "error_code": "unknown_subcommand", "command": cmd, "allowed_subcommands": sorted(SUBCOMMAND_HANDLERS)})
        return 2
    try:
        payload = SUBCOMMAND_HANDLERS[cmd][1](args[1:])
    except ToolInputError as exc:
        emit_single_line_json({"status": "error", "ok": False, "error_code": exc.error_code, "error_type": type(exc).__name__, "message": str(exc)})
        return 2
    except (FileNotFoundError, PermissionError, OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        emit_single_line_json({"status": "error", "ok": False, "error_code": "runtime_input_or_io_error", "error_type": type(exc).__name__, "message": str(exc)[:500]})
        return 2
    emit_single_line_json(payload)
    return 0 if payload.get("status") == "pass" else 1


def emit_single_line_json(obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    sys.stdout.write(raw)
    sys.stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
