#!/usr/bin/env python3
"""Pure offline validator for Win64 CONTEXT layout, user GetThreadContext flags, thread access rights, and DR0-VDP plan.

Never opens a process/thread or calls Windows APIs. Validates offsets, sizes, masks, and builds dry-run byte templates so
agents catch access-mask, XSTATE-context-flags, ctypes handle-truncation, and undersized CONTEXT mistakes before running.
"""
from __future__ import annotations

import argparse
import json
import struct
from typing import Iterable

X64_CONTEXT_SIZE = 0x4D0  # 1232 bytes; native SDK sizeof(CONTEXT)==1232 / _Alignof(CONTEXT)==16 verified
X64_CONTEXT_ALIGN = 16

CONTEXT_FLAGS = {
    "CONTEXT_AMD64": 0x00100000,
    "CONTEXT_CONTROL": 0x00100001,
    "CONTEXT_INTEGER": 0x00100002,
    "CONTEXT_SEGMENTS": 0x00100004,
    "CONTEXT_FLOATING_POINT": 0x00100008,
    "CONTEXT_DEBUG_REGISTERS": 0x00100010,
    "CONTEXT_XSTATE": 0x00100040,
}

# Preset values computed by bitwise OR of prefixed WDK constants (never arithmetic '+').
CONTEXT_PRESETS = {
    "minimal_integer_control": (
        CONTEXT_FLAGS["CONTEXT_AMD64"] | CONTEXT_FLAGS["CONTEXT_CONTROL"] | CONTEXT_FLAGS["CONTEXT_INTEGER"]
    ),
    "debug_registers_only": CONTEXT_FLAGS["CONTEXT_DEBUG_REGISTERS"],
    "context_full_amd64": (
        CONTEXT_FLAGS["CONTEXT_CONTROL"] | CONTEXT_FLAGS["CONTEXT_INTEGER"] | CONTEXT_FLAGS["CONTEXT_FLOATING_POINT"]
    ),
}

X64_CONTEXT_OFFSETS = {
    "ContextFlags": 0x30, "EFlags": 0x44,
    "Dr0": 0x48, "Dr1": 0x50, "Dr2": 0x58, "Dr3": 0x60, "Dr6": 0x68, "Dr7": 0x70,
    "Rax": 0x78, "Rcx": 0x80, "Rdx": 0x88, "Rbx": 0x90, "Rsp": 0x98, "Rbp": 0xA0, "Rsi": 0xA8, "Rdi": 0xB0,
    "R8": 0xB8, "R9": 0xC0, "R10": 0xC8, "R11": 0xD0, "R12": 0xD8, "R13": 0xE0, "R14": 0xE8, "R15": 0xF0, "Rip": 0xF8,
}

THREAD_RIGHTS = {
    "THREAD_TERMINATE": 0x0001,
    "THREAD_SUSPEND_RESUME": 0x0002,
    "THREAD_GET_CONTEXT": 0x0008,
    "THREAD_SET_CONTEXT": 0x0010,
    "THREAD_SET_INFORMATION": 0x0020,
    "THREAD_QUERY_INFORMATION": 0x0040,
    "THREAD_QUERY_LIMITED_INFORMATION": 0x0800,
}

# Clears low byte (0..7 = L0..G3 enables) and bits 16..27 (RW0..2 and LEN0..2 mode fields), preserving upper control bits.
DR7_CLEAR_ENABLE_AND_SLOT012_MODES_MASK = 0xFFFFFFFFF000FF00


def combine_context_flags(names: Iterable[str]) -> int:
    """Bitwise-OR named WDK CONTEXT_* flags (automatically ensures CONTEXT_AMD64 bit)."""
    mask = 0
    count = 0
    for raw_name in names:
        name = raw_name.strip()
        if not name:
            continue
        if name not in CONTEXT_FLAGS:
            raise ValueError(f"unknown WDK context flag name {name!r}; valid: {sorted(CONTEXT_FLAGS)}")
        mask |= CONTEXT_FLAGS[name]
        count += 1
    if count == 0:
        raise ValueError("at least one CONTEXT_* flag name is required")
    return mask | CONTEXT_FLAGS["CONTEXT_AMD64"]


def validate_thread_open_rights(
    access: int,
    *,
    require_suspend: bool = False,
    require_get_context: bool = False,
    require_set_context: bool = False,
) -> dict:
    access_u = int(access) & 0xFFFFFFFF
    issues: list[str] = []
    hints: list[str] = []
    bits = THREAD_RIGHTS
    needed_min = 0
    if require_suspend:
        needed_min |= bits["THREAD_SUSPEND_RESUME"]
        if not (access_u & bits["THREAD_SUSPEND_RESUME"]):
            msg = (
                "missing THREAD_SUSPEND_RESUME (0x0002): OpenThread can return a valid non-null handle yet SuspendThread "
                "fails for every thread with GetLastError()==5 (ERROR_ACCESS_DENIED)"
            )
            if access_u & bits["THREAD_SET_INFORMATION"]:
                msg += "; caller provided 0x0020 which is THREAD_SET_INFORMATION, not THREAD_SUSPEND_RESUME"
            issues.append(msg)
    if require_get_context:
        needed_min |= bits["THREAD_GET_CONTEXT"]
        if not (access_u & bits["THREAD_GET_CONTEXT"]):
            issues.append("missing THREAD_GET_CONTEXT (0x0008): GetThreadContext on a handle lacking this right fails with Win32 access denied (5)")
    if require_set_context:
        needed_min |= bits["THREAD_SET_CONTEXT"]
        if not (access_u & bits["THREAD_SET_CONTEXT"]):
            issues.append("missing THREAD_SET_CONTEXT (0x0010): SetThreadContext on a handle lacking this right fails with Win32 access denied (5)")
    granted = [name for name, bit in sorted(THREAD_RIGHTS.items(), key=lambda kv: kv[1]) if access_u & bit]
    known_bits = sum(THREAD_RIGHTS.values())
    if access_u & ~known_bits:
        hints.append("mask contains other/unexpected higher access bits; verify least-privilege desired mask explicitly")
    return {
        "ok": len(issues) == 0,
        "access_hex": f"0x{access_u:x}",
        "least_privilege_mask_for_requested_ops": f"0x{needed_min:x}",
        "recognized_rights": granted,
        "issues": issues,
        "hints": hints,
        "access_rule": "THREAD_SUSPEND_RESUME is 0x0002; 0x0020 is THREAD_SET_INFORMATION.",
    }


def validate_thread_context_request(
    *,
    buffer_size_bytes: int,
    context_flags: int,
    pointer_aligned_16: bool = True,
    xstate_structure_supplied: bool = False,
) -> dict:
    size = int(buffer_size_bytes)
    flags = int(context_flags) & 0xFFFFFFFF
    issues: list[str] = []
    warnings: list[str] = []
    if size < X64_CONTEXT_SIZE:
        issues.append(
            f"undersized CONTEXT buffer: size={size} bytes < sizeof(CONTEXT)={X64_CONTEXT_SIZE} (0x4d0); "
            "writing into smaller buffers risks STATUS_HEAP_CORRUPTION (0xC0000374) or overwrite at free time"
        )
    if not pointer_aligned_16:
        issues.append("CONTEXT pointer is not 16-byte aligned (SDK _Alignof(CONTEXT)=16; prefer page-aligned VirtualAlloc >=4KB)")
    if not (flags & CONTEXT_FLAGS["CONTEXT_AMD64"]):
        issues.append("ContextFlags missing CONTEXT_AMD64 bit 0x00100000 (include once via bitwise OR '|', not sum '+')")
    # Isolate distinctive flag bits: WDK CONTEXT_* constants all embed CONTEXT_AMD64 (0x100000), so direct `flags & CONTEXT_XSTATE`
    # tests nothing else when both are nonzero — mask off CONTEXT_AMD64 to test the unique 0x40 XSTATE flag bit.
    xstate_distinct_bits = CONTEXT_FLAGS["CONTEXT_XSTATE"] & ~CONTEXT_FLAGS["CONTEXT_AMD64"]  # 0x40 only
    if (flags & xstate_distinct_bits) != 0:
        if not xstate_structure_supplied:
            issues.append(
                "CONTEXT_XSTATE (0x00100040) is set on a standard fixed-size CONTEXT without an extended XSTATE structure/address: "
                "on tested Windows 11 build 26300 GetThreadContext rejects both 0x00100040 and minidump-style 0x0010005f with Win32 error 87 "
                "(ERROR_INVALID_PARAMETER) after header-only prefix writes; use 0x00100003 (AMD64|CONTROL|INTEGER) for RIP/RSP/GPR reads"
            )
        else:
            warnings.append(
                "CONTEXT_XSTATE size depends on enabled extended feature masks; fixed sizeof(CONTEXT) alone does not prove XSTATE capacity"
            )
    return {
        "ok": len(issues) == 0,
        "size": size,
        "expected_min_size": X64_CONTEXT_SIZE,
        "context_flags": f"0x{flags:08x}",
        "minimal_rip_rsp_gpr_flags_hex": "0x00100003",
        "offsets_hex": {k: f"0x{v:x}" for k, v in X64_CONTEXT_OFFSETS.items()},
        "issues": issues,
        "warnings": warnings,
    }


def x64_dr7_for_single_local_exec(current_dr7: int) -> int:
    """Preserve non-DR0 contexts bits, clear all L0..G3 enabled flags and DR0 RW/LEN fields, set L0 and local exact LE."""
    clear = 0xFF | (0x3 << 16) | (0x3 << 18)
    keep_mask = (~clear) & ((1 << 64) - 1)
    return ((int(current_dr7) & keep_mask) | 0x101) & ((1 << 64) - 1)


def make_dr0_zero_execution_context_bytes(*, context_buffer_size: int = X64_CONTEXT_SIZE, current_dr7: int = 0) -> bytes:
    """Build a dry-run CONTEXT byte buffer for DR0=0 execute bp (never calls Win32 APIs itself)."""
    size = int(context_buffer_size)
    if size < X64_CONTEXT_SIZE:
        raise ValueError(
            f"context_buffer_size={size} is smaller than sizeof(CONTEXT)={X64_CONTEXT_SIZE}; pass >=1232 in a 16-aligned allocation"
        )
    buf = bytearray(size)
    struct.pack_into("<I", buf, X64_CONTEXT_OFFSETS["ContextFlags"], CONTEXT_FLAGS["CONTEXT_DEBUG_REGISTERS"])
    for name in ("Dr0", "Dr1", "Dr2", "Dr3", "Dr6"):
        struct.pack_into("<Q", buf, X64_CONTEXT_OFFSETS[name], 0)
    new_d7 = x64_dr7_for_single_local_exec(current_dr7)
    struct.pack_into("<Q", buf, X64_CONTEXT_OFFSETS["Dr7"], new_d7)
    return bytes(buf)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="op", required=True)

    p_con = sub.add_parser("context", help="Validate fixed CONTEXT size, alignment and GetThreadContext ContextFlags")
    p_con.add_argument("--size", required=True, type=lambda s: int(s, 0))
    p_con.add_argument("--flags", required=True, type=lambda s: int(s, 0))
    p_con.add_argument("--unaligned", action="store_true")
    p_con.add_argument("--xstate-struct", action="store_true")

    p_rig = sub.add_parser("rights", help="Validate OpenThread access mask for required suspend/get/set operations")
    p_rig.add_argument("--access", required=True, type=lambda s: int(s, 0))
    p_rig.add_argument("--require-suspend", action="store_true")
    p_rig.add_argument("--require-get-context", action="store_true")
    p_rig.add_argument("--require-set-context", action="store_true")

    p_flg = sub.add_parser("flags", help="Bitwise-OR named WDK CONTEXT_* flags into ContextFlags value")
    p_flg.add_argument("--names", required=True, help="Comma-separated WDK constant names")

    p_pln = sub.add_parser("plan-dr0-zero", help="Generate dry-run CONTEXT bytes for DR0 hardware exec breakpoint at VA 0")
    p_pln.add_argument("--buf-size", default=X64_CONTEXT_SIZE, type=lambda s: int(s, 0))
    p_pln.add_argument("--dr7", default=0, type=lambda s: int(s, 0))

    args = ap.parse_args()
    if args.op == "context":
        d = validate_thread_context_request(
            buffer_size_bytes=args.size, context_flags=args.flags,
            pointer_aligned_16=(not args.unaligned), xstate_structure_supplied=args.xstate_struct,
        )
        print(json.dumps(d, separators=(",", ":")))
        return 0 if d["ok"] else 2
    if args.op == "rights":
        d = validate_thread_open_rights(
            args.access, require_suspend=args.require_suspend,
            require_get_context=args.require_get_context, require_set_context=args.require_set_context,
        )
        print(json.dumps(d, separators=(",", ":")))
        return 0 if d["ok"] else 2
    if args.op == "flags":
        try:
            m = combine_context_flags(args.names.split(","))
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, separators=(",", ":")))
            return 2
        print(json.dumps({"ok": True, "context_flags": f"0x{m:x}"}, separators=(",", ":")))
        return 0

    try:
        payload = make_dr0_zero_execution_context_bytes(context_buffer_size=args.buf_size, current_dr7=args.dr7)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, separators=(",", ":")))
        return 2
    ctx_flags = struct.unpack_from("<I", payload, 0x30)[0]
    dr0_val = struct.unpack_from("<Q", payload, 0x48)[0]
    dr7_val = struct.unpack_from("<Q", payload, 0x70)[0]
    print(json.dumps({
        "ok": True, "buffer_length": len(payload), "context_flags_hex": f"0x{ctx_flags:x}",
        "dr0_hex": f"0x{dr0_val:x}", "dr7_hex": f"0x{dr7_val:x}", "context_hex": payload.hex(),
    }, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
