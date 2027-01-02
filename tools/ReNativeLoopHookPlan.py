#!/usr/bin/env python3
"""Pure offline Windows x64 VEH/DRx trace planner and zero-RIP minidump triage helper.

Never opens target processes, touches debuggers/VMs, or calls Win32 APIs. Stdlib only.
Supports CLI plans plus `--self-test` and offline `--dump <minidump> --json` (lazy use of
sibling ReMinidumpInspect.MinidumpReader without touching any live process).
Rule anchor: DROP-DUMP-BEFORE-ZERO-CAPTURE.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile
from typing import Any, Iterable, Sequence

X64_CONTEXT_SIZE = 0x4D0
X64_CONTEXT_ALIGN = 16

CONTEXT_REQUIRED_OFFSETS: dict[str, int] = {
    "CtxFlags": 0x30,
    "EFlags": 0x44,
    "Dr0": 0x48,
    "Dr1": 0x50,
    "Dr2": 0x58,
    "Dr3": 0x60,
    "Dr6": 0x68,
    "Dr7": 0x70,
    "RSP": 0x98,
    "RIP": 0xF8,
}

CONTEXT_AMD64 = 0x00100000
DEBUG_CONTEXT_FLAGS = CONTEXT_AMD64 | 0x10 | 0x1  # 0x00100011

THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_QUERY_INFORMATION = 0x0040  # 0x0020 is THREAD_SET_INFORMATION, not required here.
OPENTHREAD_ACCESS_FOR_ZERO_BP = (
    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION
)  # 0x005a

FLAG_TF = 0x100
FLAG_RF = 0x10000
DR6_B_MASK = 0xF
DR6_BD_BIT = 1 << 13

STATUS_BREAKPOINT = 0x80000003
STATUS_SINGLE_STEP = 0x80000004
STATUS_ACCESS_VIOLATION = 0xC0000005
STATUS_ILLEGAL_INSTRUCTION = 0xC000001D
EXCEPTION_CONTINUE_EXECUTION = -1
EXCEPTION_CONTINUE_SEARCH = 0

RING_MAGIC = b"MREDTR1\x00"
RING_HEADER_SIZE = 0x40
RING_SLOT_SIZE = 0x20
RING_CAPACITY = 32768
RING_TOTAL_BYTES = RING_HEADER_SIZE + RING_CAPACITY * RING_SLOT_SIZE
assert RING_TOTAL_BYTES == 32768 * 32 + 64 == 0x100040

RING_OFF_MAGIC = 0x00
RING_OFF_TOT = 0x08
RING_OFF_NEXT_SLOT = 0x10
RING_OFF_CAP = 0x14
RING_OFF_FLAGS = 0x18
RING_OFF_VERSION = 0x1C
RING_OFF_LAST_SITE = 0x20
RING_SLOT_STRUCT_FORMAT = "<QIIQQ"  # site_rva, kind, owner_tid32, post_target_rip, post_rsp (32 bytes)
assert struct.calcsize(RING_SLOT_STRUCT_FORMAT) == RING_SLOT_SIZE

KIND_CALL_DIRECT = 1
KIND_CALL_INDIRECT = 2
KIND_RET = 3
KIND_JMP = 4

IN_FLIGHT_SLOT_COUNT = 512

STREAM_THREAD_LIST = 3
STREAM_EXCEPTION = 6
CRASHHANDLER_WARNING_CODE = "CRASHHANDLER_SECONDARY_FATAL_MISATTRIBUTION"
RULE_ANCHOR = "DROP-DUMP-BEFORE-ZERO-CAPTURE"
MSVC_COL_FORMAT = "<5I"
MSVC_TD_NAME_OFFSET = 0x10


def _require_plain_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an int (bools rejected), got {type(value).__name__}")
    return value


def parse_tid_value(value: int | str | None, label: str = "tid") -> int | None:
    """Parse int OR string TID: '0x6dc' -> 1756 (hex prefixed), '1756' -> 1756 (decimal, never 0x1756)."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{label}: bool is not a thread id")
    if isinstance(value, int):
        out = value
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValueError(f"{label}: empty tid string")
        out = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    else:
        raise ValueError(f"{label}: unsupported tid type {type(value).__name__}")
    if out < 0 or out > 0xFFFFFFFF:
        raise ValueError(f"{label}: tid {out} outside uint32 range")
    return out


def _parse_rip_value(value: Any, label: str = "rip") -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} must not be bool")
    if isinstance(value, int):
        out = value
    elif isinstance(value, str):
        s = value.strip().lower()
        out = int(s, 16) if (s.startswith("0x")) else int(s, 10)
    else:
        raise ValueError(f"{label}: unsupported type")
    if out < 0 or out > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"{label} outside uint64 range")
    return out


def is_canonical_x64_va(va: int) -> bool:
    if isinstance(va, bool) or not isinstance(va, int):
        raise ValueError("va must be an int")
    return (0 <= va <= 0x00007FFFFFFFFFFF) or (0xFFFF800000000000 <= va <= 0xFFFFFFFFFFFFFFFF)


def _validate_slot(slot: Any) -> int:
    if isinstance(slot, bool) or not isinstance(slot, int) or not (0 <= slot <= 3):
        raise ValueError(f"slot must be an int in 0..3, got {slot!r}")
    return slot


def dr6_slot_hit(dr6: int, slot: int) -> bool:
    """True iff DR6 Bx bit (1 << slot) is set; never full-equality compare DR6 (sticky bits e.g. 0xffff0ff2)."""
    d6 = _require_plain_int(dr6, "dr6")
    _validate_slot(slot)
    return bool(d6 & (1 << slot))


def dr7_for_slot_local_exec(current_dr7: int, slot: int) -> int:
    """new_dr7 = (current_dr7 & ~((0x3 << (2*s)) | (0xF << (16+4*s)))) | (1 << (2*s))."""
    _validate_slot(slot)
    d7 = _require_plain_int(current_dr7, "current_dr7") & 0xFFFFFFFFFFFFFFFF
    clear_mask = (0x3 << (2 * slot)) | (0xF << (16 + 4 * slot))
    return (d7 & ~clear_mask) | (1 << (2 * slot))


def dr_exec_zero_plan(slot: int = 1, dr7_in: int = 0x400, target_va: int = 0) -> dict[str, Any]:
    """Dry-run plan to arm DR[slot] for an execute breakpoint at linear `target_va` (default VA 0).

    DR7 slot assignments:
      - L(s) local enable bit position = 2*s (s=0 -> 0, s=1 -> 2, s=2 -> 4, s=3 -> 6).
      - G(s) global enable bit position = 2*s+1 (left CLEARED so global bp pool stays clean).
      - Pair enable field mask = 0x3 << (2*s); clear L(s) and G(s) before setting only L(s).
      - RW(s) field is 2 bits at 16+4*s and LEN(s) is 2 bits at 18+4*s -> group mask = 0xF << (16+4*s)
        clears to RW(s)=00 (instruction execute) and LEN(s)=00 (1 byte), values of RG/LEN all zeroed.
      - Formula verified: for s=0 clear_mask=0x00000003, for s=1 clear_mask=0x00F0000C (=0xC|0x00F00000).
      - Default dr7_in=0x400 preserves reserved bit 10 (0x400), yielding DR7=0x404 for DR1 (s=1).
    """
    _validate_slot(slot)
    dr7_in_u = _require_plain_int(dr7_in, "dr7_in") & 0xFFFFFFFFFFFFFFFF
    tv = _require_plain_int(target_va, "target_va")
    if not is_canonical_x64_va(tv):
        raise ValueError(f"target_va {tv:#x} is not a canonical x64 linear address")

    enable_bit_pos = 2 * slot
    enable_only_mask = 1 << enable_bit_pos
    pair_enable_clear_mask = 0x3 << (2 * slot)
    rw_len_clear_mask = 0xF << (16 + 4 * slot)
    clear_mask = pair_enable_clear_mask | rw_len_clear_mask
    new_dr7 = (dr7_in_u & ~clear_mask) | enable_only_mask
    dr_key = f"Dr{slot}"

    return {
        "ok": True,
        "slot": slot,
        "dr_index": slot,
        "dr_register": dr_key,
        "dr_register_offset_in_context": CONTEXT_REQUIRED_OFFSETS[dr_key],
        "target_va": tv,
        "target_va_hex": hex(tv),
        "target_canonical": True,
        "context_offsets": dict(CONTEXT_REQUIRED_OFFSETS),
        "context_offsets_hex": {k: f"0x{v:x}" for k, v in CONTEXT_REQUIRED_OFFSETS.items()},
        "context_flags": DEBUG_CONTEXT_FLAGS,       # 0x00100011
        "context_flags_hex": f"0x{DEBUG_CONTEXT_FLAGS:08x}",
        "context_flags_has_xstate": bool(DEBUG_CONTEXT_FLAGS & 0x40),
        "open_thread_access": OPENTHREAD_ACCESS_FOR_ZERO_BP,  # 0x005a
        "open_thread_access_hex": f"0x{OPENTHREAD_ACCESS_FOR_ZERO_BP:04x}",
        "open_thread_access_formula": "0x0002 | 0x0008 | 0x0010 | 0x0040",  # SUSPEND_RESUME|GET|SET|QUERY
        "enable_bit_pos": enable_bit_pos,            # 2 * s
        "enable_bit": enable_only_mask,              # 1 << (2*s)
        "enable_mask": enable_only_mask,
        "pair_enable_clear_mask": pair_enable_clear_mask,  # 0x3 << (2*s)
        "enable_clear_mask": pair_enable_clear_mask,
        "rw_len_clear_mask": rw_len_clear_mask,      # 0xF << (16+4*s)
        "clear_mask": clear_mask,                    # C | M00000 for s=1
        "clear_mask_hex": hex(clear_mask),
        "dr7_input": dr7_in_u,
        "dr7_input_hex": hex(dr7_in_u),
        "dr7": new_dr7,                              # exact formula result for input dr7
        "dr7_hex": hex(new_dr7),
        "dr7_for_zero_input": enable_only_mask,
        "dr6_match_mask": (1 << slot),
        "DR6": {
            "match_mask": (1 << slot),
            "slot_match_formula": f"(ctx->Dr6 & {1 << slot:#x}) != 0",
            "example_live_dr6_hex_for_dr1": "0xffff0ff2",
            "never_use_full_equality": True,
        },
        "context_patch": {"ContextFlags": DEBUG_CONTEXT_FLAGS, dr_key: tv, "Dr7": new_dr7},
        "context_size_min_bytes": X64_CONTEXT_SIZE,
        "context_align_bytes": X64_CONTEXT_ALIGN,
        "expected_exception": {
            "code": STATUS_SINGLE_STEP,
            "code_hex": "0x80000004",
            "ctx_rip": tv,
            "verify_condition": f"code == {STATUS_SINGLE_STEP:#x} and ctx->RIP == {tv:#x} and (ctx->Dr6 & {1 << slot:#x}) != 0",
            "mechanism": "#DB hardware execution trap raised BEFORE CPU reads first opcode byte at linear target (pre-zero-page-fault)",
        },
        "handoff_and_park_notes": [
            "Arm via OpenThread(0x005A) -> SuspendThread -> 16-byte-aligned CONTEXT (>=1232 bytes) with ContextFlags=0x00100011 (NO XSTATE bit 0x40; never pass raw minidump flags 0x10005f which fail GetThreadContext with Win32 error 87), write Dr[slot]=target_va and Dr7, SetThreadContext, ResumeThread once in finally.",
            "Preserve other hardware breakpoints: only touch DR[slot] and clear_mask; never run a global DR7 wipe that clears L0..G3 enables used by parallel anchors (contrast legacy one-shot DR0 plan that wipes all slots).",
            "If arming own running thread inside user-mode VEH monitor code: ModifyContext on suspended target thread, or SetThreadContext on paused target thread handles via OpenThread.",
            f"First-chance VEH sees ExceptionCode 0x80000004 STATUS_SINGLE_STEP with ctx->RIP == {tv:#x} and (ctx->Dr6 & {1 << slot:#x}) != 0 (treat BD bit 13 separately as MOV-DR guard). Intercept BEFORE user exception stack unwinding/Crashpad path alters memory.",
            "Write CONTEXT and guarded stack bytes (only read AT [RSP] and ABOVE, never trust below-RSP KUED frames) via CreateFileA + WriteFile from preallocated buffers.",
            "Park ONLY one winning thread by one-shot atomic CAS (`InterlockedCompareExchange` state claim); owner spins/sleeps in VEH so debugger/crash-handler code never replaces its trapped RIP=0 stack; NEVER `EXCEPTION_CONTINUE_EXECUTION` to linear 0 (that faults again).",
            "Set shared state flag so outside/monitor helper writes the SINGLE full MiniDumpWriteDump(midstall.dmp) AFTER trace ring and context dump saved and owning thread is parked.",
        ],
        "local_enable_task_switch_caveat": "DR7 L(s) bits can be cleared across task switches on IA-32 protected-mode hardware task switches; user Windows 64 processes do not use hardware task switching between threads, but G(s) stays deliberately unset (L1 example DR7=0x404 with default 0x400 base bit preserved).",
        "rule_anchor": RULE_ANCHOR,
    }


def plan_native_step_hook(
    orig_len: int,
    push_below_rsp_emulation: bool = False,
    *,
    site_va: int | None = None,
    saved_rip: int | None = None,
    use_saved_rip_minus_1: bool = False,
    kind: int = KIND_CALL_DIRECT,
) -> dict[str, Any]:
    """Validate and produce non-corrupting native restore + TF call/RET hook passthrough plan.

    Rejections (ValueError):
      - push_below_rsp_emulation=True (manual push below saved RSP inside VEH corrupts stack).
      - orig_len non-int/bool or outside 1..8.
      - use_saved_rip_minus_1=True without explicit saved_rip, or combined with site_va.

    Resume rule: resume RIP is exact instruction start (`site_va` = host + site_rva). Never
    implicitly uses saved_rip - 1. Writing CC re-arm uses exactly 1 byte 0xCC at site_va.
    """
    if not isinstance(push_below_rsp_emulation, bool):
        raise ValueError("push_below_rsp_emulation must be a bool")
    if push_below_rsp_emulation:
        raise ValueError(
            "REJECTED push-below-saved-RSP emulation: writing retaddr to new_rsp = old_saved_rsp - 8 and setting "
            "ctx->RSP = new_rsp fails on Win64 because KiUserExceptionDispatcher, ntdll handler-chain frames, "
            "and VEH call frames live at addresses BELOW old_saved_rsp; remaining handler epilogues overwrite "
            "stack near old_saved_rsp - 8 before NtContinue returns to user mode, clobbering your fake return "
            "address and leading to unknown int3 RVAs / bogus faults. Emulate calls/returns by restoring exact "
            "original instruction bytes + TF single-step native CPU passthrough (or on a separately allocated "
            f"shadow stack handler epilogues never touch). Anchor: {RULE_ANCHOR}."
        )

    if isinstance(orig_len, bool) or not isinstance(orig_len, int):
        raise ValueError(f"orig_len must be an integer in 1..8, got {orig_len!r}")
    if not (1 <= orig_len <= 8):
        raise ValueError(f"orig_len must be in 1..8 (bytes of original instruction), got {orig_len}")
    if isinstance(kind, bool) or kind not in (KIND_CALL_DIRECT, KIND_CALL_INDIRECT, KIND_RET, KIND_JMP):
        raise ValueError(f"kind must be int in 1..4, got {kind!r}")

    if site_va is not None:
        if isinstance(site_va, bool) or not isinstance(site_va, int) or not is_canonical_x64_va(site_va):
            raise ValueError(f"site_va must be a canonical x64 int VA, got {site_va!r}")

    if use_saved_rip_minus_1:
        if site_va is not None:
            raise ValueError("cannot pass both site_va and use_saved_rip_minus_1=True; specify explicit single policy")
        if saved_rip is None:
            raise ValueError("use_saved_rip_minus_1=True requires explicit saved_rip argument")
        if isinstance(saved_rip, bool) or not isinstance(saved_rip, int) or not (1 <= saved_rip <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("saved_rip must be uint64 int >= 1 for explicit saved_rip - 1 mode")

    if use_saved_rip_minus_1:
        resume_val = saved_rip - 1  # type: ignore[operator]
        policy_name = "explicit_opt_in_saved_rip_minus_1"
        policy_text = f"explicit opt-in only: ctx->Rip = saved_rip - 1 = {resume_val:#x}"
    elif site_va is not None:
        resume_val = site_va
        policy_name = "exact_site_address"
        policy_text = f"ctx->Rip = exact instruction start = {site_va:#x} (host + site_rva)"
    else:
        resume_val = None
        policy_name = "exact_site_address_formula"
        policy_text = "ctx->Rip = host + site_rva (exact instruction start site_va); do not substitute saved_rip - 1 without explicit verification"

    expected_site_plus_orig = (site_va + orig_len) if site_va is not None else f"site_va + {orig_len}"
    is_direct_call_e8 = kind == KIND_CALL_DIRECT and orig_len == 5
    expected_call_return_str = f"{site_va + orig_len:#x}" if site_va is not None and kind == KIND_CALL_DIRECT else expected_site_plus_orig

    return {
        "ok": True,
        "mode": "native_restore_tf_passthrough",
        "orig_len": orig_len,
        "orig_len_min": 1,
        "orig_len_max": 8,
        "restore_exact_length_bytes": orig_len,
        "patch_hook_byte_hex": "0xcc",
        "patch_hook_byte_count": 1,
        "rehook_on_db_byte_hex": "0xcc",
        "rehook_on_db_byte_count": 1,
        "tf_bit_value": FLAG_TF,
        "eflags_clear_tf_mask_hex": "0xfffffeff",
        "kind": kind,
        "kind_label": {1: "CALL_DIRECT_E8", 2: "CALL_INDIRECT", 3: "RET", 4: "JMP"}[kind],
        "push_below_rsp_emulation": False,
        "premise_rejected_note": "Below-saved-RSP stack writes during exception dispatch get overwritten by dispatcher/VEH epilogues before NtContinue; software hook never manually pushes a fake return address.",
        "cc_exception_code": STATUS_BREAKPOINT,             # 0x80000003
        "cc_exception_code_hex": hex(STATUS_BREAKPOINT),
        "db_exception_code": STATUS_SINGLE_STEP,            # 0x80000004
        "db_exception_code_hex": hex(STATUS_SINGLE_STEP),
        "site_patch": {
            "patched_byte_at_site": "0xcc",
            "patch_width_bytes": 1,
            "rearm_byte_value_on_db": "0xcc",
            "rearm_write_width_on_db_bytes": 1,
            "why_1_byte_rearm_not_orig_len": "CPU traps at the first byte 0xCC of the instruction before executing tail bytes; writing orig_len CCs instead corrupts bytes of following instructions.",
        },
        "side_table": {
            "sorted_by": "site_rva",
            "stored_fields_per_site": ["site_rva (key)", "original_bytes first 8 bytes (captured pre-patch at load)", "orig_len (1..8)"],
        },
        "restore_in_bp": {
            "bytes_slice": f"original_bytes[0:{orig_len}]",
            "length_bytes_to_restore": orig_len,
            "forbidden_length_bytes_to_restore": 8 if orig_len != 8 else None,
            "write_only_exact_length_note": f"Write EXACTLY {orig_len} bytes (`memcpy(site_va, original_bytes, orig_len)`), NEVER blit the full 8-byte snapshot across adjacent instructions (particularly required when orig_len={orig_len} < 8)." if orig_len < 8 else f"Write EXACTLY orig_len={orig_len} bytes (slice [:orig_len]); never exceed orig_len.",
            "steps": [
                f"VirtualProtect(site_va, {orig_len}, PAGE_EXECUTE_READWRITE /*0x40*/, &old_prot)",
                '2) memcpy(site_va, original_bytes, orig_len) copies exactly the orig_len-byte slice original_bytes[:orig_len]',
                "VirtualProtect(site_va, orig_size, old_prot, &tmp_prot)",
                "FlushInstructionCache(GetCurrentProcess(), site_va, orig_len)",
            ],
        },
        "veh_bp_steps": [
            "Match ExceptionCode==0x80000003 to interned site entry via host VA -> site_rva lookup.",
            "Claim in-flight slot in 512-entry table storing u64 key `(site_rva << 32) | (owner_tid32 & 0xffffffff)`.",
            f"Restore exact original bytes `original_bytes[:{orig_len}]` ({orig_len} bytes only) under VirtualProtect.",
            'Set ctx->Rip to exact instruction start site_va (host + site_rva); set TF in ctx->EFlags via bitwise OR with 0x100 (TF bit 8).',
            "Return `EXCEPTION_CONTINUE_EXECUTION` (-1 / 0xffffffff; NEVER return 0 / EXCEPTION_CONTINUE_SEARCH for handled trap).",
        ],
        "native_cpu_passthrough": {
            "what_cpu_does": "After NtContinue, real CPU executes the real CALL/RET/JMP on real user stack (push/pop performed by CPU microcode, not hook code).",
            "post_call_at_callee_entry": {
                "ctx_rip": "actual CALL target address (callee entry VA)",
                "stack_at_rsp": ("exact return address `site_va + orig_len`" if kind != KIND_RET else "old stack top popped by RET"),
                "expected_return_qword_at_rsp": ("`site_va + orig_len` = site+5 for E8 rel32 orig_len=5; check ctx[ RSP ] == expected only when disassembly confirms direct E8 CALL" if kind == KIND_CALL_DIRECT else ("`site_va + orig_len` if CALL else `old [RSP]`" if kind == KIND_RET else str(expected_call_return_str))),
                "rsp_change": "RSP_after == RSP_before - 8 for CALL; +8 (+imm16 for C2) for RET",
                "note": "Measured in #DB BEFORE any callee instruction runs because CPU TF trap fires on completing the transfer instruction; callee has not executed helper code yet.",
            },
            "direct_e8_reference_formula": {
                "expected_return_qword_expr": f"site_va + {orig_len}" if kind == KIND_CALL_DIRECT else None,
                "expected_rsp_after_call_expr": "RSP_before - 8" if kind in (KIND_CALL_DIRECT, KIND_CALL_INDIRECT) else ("RSP_before + 8" if kind == KIND_RET else "RSP_before"),
                "expected_for_this_site_if_supplied": (site_va + orig_len if is_direct_call_e8 and site_va is not None else None),
            },
        },
        "veh_db_steps": [
            "Match ExceptionCode==0x80000004 on same TID against active in-flight slot; inspect ctx->Dr6 bits B0..B3 and BD bit13 to avoid mis-consuming an unrelated hardware debug breakpoint trap.",
            "Rewrite ONE byte 0xCC at exact site_va under VirtualProtect (width = 1 byte; keep all other instruction bytes original).",
            "Clear TF in saved context: `ctx->EFlags = ctx->EFlags & ~0x100` (clear mask 0xfffffeff) so callee executes normally without single-stepping.",
            "Clear that thread's in-flight slot.",
            "Push event `(site_rva, kind, post_target_rip=ctx->Rip, post_rsp=ctx->Rsp)` (with owner_tid32 packed in ring slot) to IN-MEMORY circular ring; update header tot/next_slot in RAM on EVERY event with plain stores (zero disk WriteFile per hook).",
            "If `post_target_rip == 0` (ctx->Rip == 0 on transfer arrival): write ring + full pre-fault GPR/stack bundle to file and PARK owning thread immediately (Sleep loop / hold in VEH) BEFORE zero page fault executes; never resume to VA 0.",
        ],
        "ring": {
            "header_bytes": RING_HEADER_SIZE,      # 0x40
            "entry_bytes": RING_SLOT_SIZE,         # 0x20 (32B)
            "entries": RING_CAPACITY,             # 32768
            "total_bytes": RING_TOTAL_BYTES,      # 1048640 == 0x100040
            "total_bytes_hex": f"0x{RING_TOTAL_BYTES:x}",
            "total_formula": "32768 * 32 + 64 = 0x100040",
            "struct_record": "struct RingEntry { uint64_t site_rva; uint32_t kind; uint32_t owner_tid32; uint64_t post_target_rip; uint64_t post_rsp; }; sizeof==32",
            "header_fields": {
                "magic_offset_hex": "0x0",
                "magic_value": RING_MAGIC.decode("ascii", "replace"),
                "tot_offset_hex": "0x8 (uint64 total published monotonically)",
                "next_slot_offset_hex": "0x10 (uint32 physical write cursor == tot % cap)",
                "cap_offset_hex": "0x14 (uint32 capacity = 32768)",
                "flags_offset_hex": "0x18 (uint32 flags: bit0 enabled, bit1 trace_saved, bit2 owning_thread_parked)",
            },
            "plain_store_event_pseudocode": (
                "uint32_t i = ring->next_slot; ring->slots[i].site_rva = site_rva; ring->slots[i].kind = kind; "
                "ring->slots[i].owner_tid32 = tid; ring->slots[i].post_target_rip = ctx->Rip; ring->slots[i].post_rsp = ctx->Rsp; "
                "uint64_t nt = ring->tot + 1; ring->tot = nt; ring->next_slot = (uint32_t)(nt % ring->cap); // all plain RAM stores"
            ),
            "rpm_reader_consistency": "External RPM monitor snapshots read tot_before and next_slot_before, copy min(tot, cap)*32 slot bytes, then re-read tot_after: accept snapshot only if tot_before == tot_after (and next_slot == tot % cap); otherwise retry read.",
        },
        "stack_trust_warning": {
            "untrusted_region": "qwords BELOW saved context RSP (addresses `[RSP - k*8]`) are overwritten by KiUserExceptionDispatcher's CONTEXT + EXCEPTION_RECORD stack frames and nested VEH frames",
            "trusted_region": "qwords AT `[RSP]` (e.g. exact caller-pushed post-CALL return address `site_va + 5` at callee entry) and ABOVE `[RSP]` (cold stack above may also contain dead prior-frame history)",
            "cross_verification": "Before treating a stack qword `q` as an active return address, verify with `.pdata` unwind info / Capstone bounded decode that a real `CALL` ends at `q` (`call_site_va + call_len == q`); do not confuse cold leftover stack words with live frames.",
            "tid_identification_rule": "Match log hex TID string (e.g. `0x6dc` == decimal 1756) against decimal ThreadList ThreadId using parse_tid_value; never assume ThreadList index 0 / TID1 is initiator.",
        },
        "trace_starvation_and_monitor_dump_rules": [
            "Raw TF single-instruction loop loops starve on hypervisors: ~135,000 instructions cause ~135,000 #DB VM-exits/trap transitions (~20 seconds). Single-step TF ONLY tiny CFG-local instruction windows, never whole startup functions.",
            "Startup outer functions spend thousands of string formatting / heap iteration instructions before reaching failure: naive instruction budgets 4096 or 16384 abort trace before reaching cause. Track callsites/events or use wide min-external-search monitoring rather than small instruction-step caps.",
            "While trace mode is enabled: SKIP mid-run multi-MB (~283MB) MiniDumpWriteDump(midstall.dmp) on `S_STEP >= 80` or `S_EXC_N` and SKIP background GetThreadContext sampling polls. Huge dumps freeze/suspend the traced thread for seconds while peer worker threads trip fatal int3;ud2 logging (`0xC000001D`).",
            "Write final full ring + context capture FIRST, park owning thread SECOND, then let monitor perform ONE final MiniDumpWriteDump (midstall.dmp).",
            "Bisection reading of ring: with event-per-CALL-callee-entry hooking, K events for a loop child CALL site plus ZERO events for the known next unconditional body/post-loop CALL site and identical RSP across all K loop entries proves calls 1..K-1 returned cleanly and execution failed inside CALL #K's child subtree (or unlogged code before next site).",
        ],
        "resume_rip": resume_val,               # int when site_va or explicit -1 supplied, else None
        "resume_rip_policy": policy_name,
        "resume_rip_rule": policy_text,
        "site_va": site_va,
        "rule_anchor": RULE_ANCHOR,
    }


def chronological_ring_selection(tot: int, cap: int, slots: Sequence[Any]) -> list[Any]:
    """Return surviving entries ordered oldest -> newest from physical slots 0..cap-1.

    tot == 0 -> [] (with len(slots) == cap). tot < cap -> physical indices 0..tot-1.
    tot >= cap -> all cap slots live; oldest survivor at physical index (tot % cap)
    (== header next_slot). Rejects negative totals/caps, bool inputs, len(slots) != cap.
    """
    _require_plain_int(tot, "tot")
    _require_plain_int(cap, "cap")
    if tot < 0:
        raise ValueError(f"tot must be >= 0, got {tot}")
    if cap < 0:
        raise ValueError(f"cap must be >= 0, got {cap}")
    if isinstance(slots, (str, bytes, bytearray, memoryview)) or not isinstance(slots, Sequence):
        raise ValueError("slots must be a sequence of entries (list/tuple), not raw str/bytes")
    if len(slots) != cap:
        raise ValueError(f"len(slots)={len(slots)} != cap={cap}")
    if cap == 0:
        if tot != 0:
            raise ValueError("cap == 0 with nonzero tot is invalid")
        return []
    if tot == 0:
        return []
    if tot < cap:
        order = list(range(tot))
    else:
        start = tot % cap
        order = [(start + k) % cap for k in range(cap)]
    return [slots[i] for i in order]


class TraceRingModel:
    """Byte-exact RAM-only circular trace ring model backed by one real bytearray.

    Header = 64 bytes (0x40), slots = 32768 by default each 32 bytes (0x20), total bytes 0x100040.
    Each publish writes the 32-byte record into physical slot next_slot, then updates inline
    header tot and next_slot via plain RAM struct.pack_into integer stores (no file writes).
    Slot format `<QIIQQ` (site_rva, kind, owner_tid32, post_target_rip, post_rsp).
    """

    def __init__(self, capacity: int = RING_CAPACITY) -> None:
        _require_plain_int(capacity, "capacity")
        if capacity <= 0 or capacity > 16_777_216:
            raise ValueError(f"capacity must be in 1..16777216, got {capacity}")
        self.capacity = capacity
        self.size_bytes = RING_HEADER_SIZE + capacity * RING_SLOT_SIZE
        self.total_bytes = self.size_bytes
        self.size = self.size_bytes
        self.buf = bytearray(self.size_bytes)
        struct.pack_into("<8s", self.buf, RING_OFF_MAGIC, RING_MAGIC)
        struct.pack_into("<I", self.buf, RING_OFF_CAP, capacity)
        struct.pack_into("<I", self.buf, RING_OFF_VERSION, 1)
        self.set_flags(1)

    def set_flags(self, flags_value: int) -> None:
        fv = _require_plain_int(flags_value, "flags_value") & 0xFFFFFFFF
        struct.pack_into("<I", self.buf, RING_OFF_FLAGS, fv)

    def header(self) -> dict[str, Any]:
        b = self.buf
        magic = bytes(b[RING_OFF_MAGIC:RING_OFF_MAGIC + 8])
        tot = struct.unpack_from("<Q", b, RING_OFF_TOT)[0]
        next_slot = struct.unpack_from("<I", b, RING_OFF_NEXT_SLOT)[0]
        cap = struct.unpack_from("<I", b, RING_OFF_CAP)[0]
        flags = struct.unpack_from("<I", b, RING_OFF_FLAGS)[0]
        version = struct.unpack_from("<I", b, RING_OFF_VERSION)[0]
        last_site = struct.unpack_from("<Q", b, RING_OFF_LAST_SITE)[0]
        return {
            "magic_hex": magic.hex(), "magic_ascii": magic[:7].decode("ascii", "replace"), "magic_ok": magic == RING_MAGIC, "tot": tot,
            "next_slot": next_slot, "cap": cap, "flags": flags,
            "version": version, "last_site_rva": last_site,
        }

    def publish(self, site_rva: int, kind: int, post_target_rip: int, post_rsp: int, owner_tid32: int = 0) -> int:
        sr = _require_plain_int(site_rva, "site_rva")
        kd = _require_plain_int(kind, "kind")
        rp = _require_plain_int(post_target_rip, "post_target_rip")
        rs = _require_plain_int(post_rsp, "post_rsp")
        td = _require_plain_int(owner_tid32, "owner_tid32")
        for label, val, hi in (
            ("site_rva", sr, (1 << 64) - 1), ("kind", kd, 0xFFFFFFFF), ("owner_tid32", td, 0xFFFFFFFF),
            ("post_target_rip", rp, (1 << 64) - 1), ("post_rsp", rs, (1 << 64) - 1),
        ):
            if val < 0 or val > hi:
                raise ValueError(f"{label} value {val} out of unsigned field bounds 0..{hi}")

        hdr_tot = struct.unpack_from("<Q", self.buf, RING_OFF_TOT)[0]
        write_idx = struct.unpack_from("<I", self.buf, RING_OFF_NEXT_SLOT)[0]
        if not (0 <= write_idx < self.capacity):
            raise ValueError(f"header next_slot {write_idx} outside cap {self.capacity}")

        slot_off = RING_HEADER_SIZE + write_idx * RING_SLOT_SIZE
        struct.pack_into(RING_SLOT_STRUCT_FORMAT, self.buf, slot_off, sr, kd, td, rp, rs)

        new_tot = hdr_tot + 1
        next_v = new_tot % self.capacity
        struct.pack_into("<Q", self.buf, RING_OFF_TOT, new_tot)
        struct.pack_into("<I", self.buf, RING_OFF_NEXT_SLOT, next_v)
        struct.pack_into("<Q", self.buf, RING_OFF_LAST_SITE, sr)
        return write_idx

    append = publish


def read_trace_ring(raw: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Pure offline / external-RPM decode of raw ring bytes via magic/tot/next_slot/cap.

    Returns chronological `entries` (4-tuples site_rva, kind, post_target_rip, post_rsp) and
    `records` dicts (including owner_tid32 and physical_slot). Validates `next_slot == tot % cap`
    so torn RPM snapshots raise ValueError for retry rather than silently misordering slots.
    """
    if len(raw) < RING_HEADER_SIZE:
        raise ValueError(f"raw buffer {len(raw)} smaller than 64-byte ring header")
    magic = bytes(raw[RING_OFF_MAGIC:RING_OFF_MAGIC + 8])
    if magic != RING_MAGIC:
        raise ValueError(f"bad ring magic {magic!r}")
    tot = struct.unpack_from("<Q", raw, RING_OFF_TOT)[0]
    next_slot = struct.unpack_from("<I", raw, RING_OFF_NEXT_SLOT)[0]
    cap = struct.unpack_from("<I", raw, RING_OFF_CAP)[0]
    flags = struct.unpack_from("<I", raw, RING_OFF_FLAGS)[0]
    need_bytes = RING_HEADER_SIZE + cap * RING_SLOT_SIZE
    if len(raw) < need_bytes:
        raise ValueError(f"raw size {len(raw)} < required {need_bytes} for cap={cap}")
    expected_next = (tot % cap) if cap > 0 else 0
    if next_slot != expected_next:
        raise ValueError(f"inconsistent header next_slot={next_slot} != tot%cap={expected_next} (torn snapshot, retry)")

    if tot == 0 or cap == 0:
        return {"tot": tot, "next_slot": next_slot, "cap": cap, "flags": flags, "count_live": 0, "records": [], "entries": []}

    phys_records: list[dict[str, int]] = []
    for phys in range(cap):
        off = RING_HEADER_SIZE + phys * RING_SLOT_SIZE
        sr, kd, td, rp, rs = struct.unpack_from(RING_SLOT_STRUCT_FORMAT, raw, off)
        phys_records.append({"site_rva": sr, "kind": kd, "owner_tid32": td, "post_target_rip": rp, "post_rsp": rs, "physical_slot": phys})
    ordered = chronological_ring_selection(tot, cap, phys_records)
    entries = [(r["site_rva"], r["kind"], r["post_target_rip"], r["post_rsp"]) for r in ordered]
    return {
        "tot": tot, "next_slot": next_slot, "cap": cap, "flags": flags,
        "count_live": len(ordered), "records": ordered, "entries": entries,
    }


def simulate_veh_below_rsp_push_overwrite(
    old_saved_rsp: int,
    fake_return_addr: int,
    epilogue_frame_writes_rel: Sequence[tuple[int, int]] | None = None,
    stack_size: int = 0x1000,
) -> dict[str, Any]:
    """Byte-buffer simulation of manual VEH fake ret push at saved_RSP-8 vs remaining epilogue stores.

    Manual push writes `<Q fake_return_addr` into a real bytearray at `old_saved_rsp - 8` and
    sets modeled context RSP to `old_saved_rsp - 8`. Then every span `(lo_rel, hi_rel)` (8-byte
    multiples relative to `old_saved_rsp`) overwrites that exact byte subrange with deterministic
    packed frame-spill qwords (values never depend on matching the target address).

    Default spans `((-0x20, 0),)` write 32 bytes `[RSP_old-32, RSP_old)` = qwords at offsets
    -32, -24, -16, -8 -> last qword lands exactly on `old_saved_rsp - 8`.
    Negative control spans `((-0x40, -0x10),)` write only `[-64, -16)` and never reach -8, so the
    fake return survives — proving overlap geometry is the causal mechanism.
    """
    rsp0 = _require_plain_int(old_saved_rsp, "old_saved_rsp")
    if not is_canonical_x64_va(rsp0) or rsp0 < 0x10000:
        raise ValueError(f"old_saved_rsp {rsp0:#x} must be a user stack VA >= 0x10000")
    fake_ret_val = _require_plain_int(fake_return_addr, "fake_return_addr") & 0xFFFFFFFFFFFFFFFF
    _require_plain_int(stack_size, "stack_size")
    if stack_size < 0x100 or stack_size > 16 * 1024 * 1024:
        raise ValueError("stack_size must be in [0x100, 16777216]")

    stack_base = rsp0 - (stack_size - 0x200)
    mem = bytearray(stack_size)
    caller_return_at_old_rsp = 0xAABBCCDD11223344
    struct.pack_into("<Q", mem, rsp0 - stack_base, caller_return_at_old_rsp)

    manual_new_rsp = rsp0 - 8
    struct.pack_into("<Q", mem, manual_new_rsp - stack_base, fake_ret_val)

    spans = list(epilogue_frame_writes_rel) if epilogue_frame_writes_rel is not None else [(-0x20, 0x0)]
    total_q_stores = 0
    for lo_rel, hi_rel in spans:
        lo = _require_plain_int(lo_rel, "lo_rel")
        hi = _require_plain_int(hi_rel, "hi_rel")
        if lo % 8 != 0 or hi % 8 != 0 or lo > hi:
            raise ValueError(f"frame span ({lo}, {hi}) must be 8-byte aligned and non-empty bounds ok (lo <= hi)")
        start_addr = rsp0 + lo
        end_addr = rsp0 + hi
        if start_addr < stack_base or end_addr > stack_base + stack_size:
            raise ValueError("frame span exceeds byte buffer model stack")
        nq = (hi - lo) // 8
        if nq == 0:
            continue
        vals = [
            (0xDEADB00000000000 | (total_q_stores * 0x105 & 0xFFFFFF00) | ((q + total_q_stores) & 0xFF)) & 0xFFFFFFFFFFFFFFFF
            for q in range(nq)
        ]
        struct.pack_into("<" + "Q" * nq, self_mem_target := mem, start_addr - stack_base, *vals)
        total_q_stores += nq

    val_at_pushed_slot_after = struct.unpack_from("<Q", mem, manual_new_rsp - stack_base)[0]
    # CPU executes 'ret' with RSP restored to modified ctx->RSP (manual_new_rsp):
    cpu_ret_target_rip = struct.unpack_from("<Q", mem, manual_new_rsp - stack_base)[0]
    rsp_after_ret = manual_new_rsp + 8

    return {
        "old_saved_rsp": rsp0,
        "manual_new_rsp": manual_new_rsp,
        "fake_return_offset_below_saved_rsp": manual_new_rsp - rsp0,
        "fake_return_addr_written": fake_ret_val,
        "epilogue_frame_writes_rel": [[int(a), int(b)] for a, b in spans],
        "epilogue_qword_stores_done": total_q_stores,
        "value_at_new_rsp_after_epilogues": val_at_pushed_slot_after,
        "cpu_ret_target_rip": cpu_ret_target_rip,
        "rsp_after_ret": rsp_after_ret,
        "fake_return_survived_to_cpu_ret": cpu_ret_target_rip == fake_ret_val,
        "caller_return_qword_at_old_rsp_untouched": struct.unpack_from("<Q", mem, rsp0 - stack_base)[0] == caller_return_at_old_rsp,
        "false_positive_mismatch_chain_note": (
            "If epilogues clobber [old_saved_rsp - 8], RET pops the wrong code address while RSP still advances by 8 "
            "back to old_saved_rsp. Execution enters arbitrary mid-function code with an apparently balanced outer "
            "stack, causing downstream unknown int3 RVAs and cascading bogus memory faults."
        ),
    }


def simulate_native_passthrough_calls(
    trials: int = 30,
    fail_at_call_1based: int | None = None,
    site_va: int = 0x140001000,
    image_base: int = 0x140000000,
    owner_tid32: int = 1756,
    ring_capacity: int = RING_CAPACITY,
) -> dict[str, Any]:
    """Pure byte-buffer simulation of repeated CC-hooked CALL restore+TF native CPU passthrough.

    Real `bytearray` code and stack memory. Per hooked CALL:
      1) Verify first byte is 0xCC, claim slot in a 512*8 u64 byte-array table (`slots_bufs`).
      2) Restore EXACTLY `orig_len` bytes at site_va (`orig8[:orig_len]`), verify outside-slice
         bytes of a 32-byte surrounding window unchanged.
      3) Set RIP = exact site start and TF (EFlags |= 0x100), then simulate returning VEH: write
         8 KUED/VEH epilogue scratch qwords strictly below caller's `pre_rsp` (including `pre_rsp - 8`).
      4) CPU fetches from `site_va` (sees real opcode `0xE8`, not `0xCC`), decodes rel32, decrements RSP
         by 8, writes `<Q (site_va + orig_len)>` to `[new_rsp]` AFTER VEH returned (overwriting junk!),
         and transfers RIP to callee entry with TF trap causing next #DB (`0x80000004`).
      5) #DB handler writes single byte 0xCC at site_va (1-byte only verified by window diff), clears
         TF, frees u64 slot in `slots_bufs`, reads `[RSP]` (top at post RSP) and records into real binary
         `TraceRingModel.buf` (updating RAM header tot/next_slot on every event).
      6) Callee runs real NOP/RET machine bytes from code buffer (`0x90` and `0xC3` executed by a tiny 12-line
         byte interpreter on the same stack buffer) returning to `site_va+5` with original `pre_rsp`.
      7) On `fail_at_call_1based = K`, iteration K already emitted its CALL-site #DB ring event and entered
         callee, then an inner nested call transfers to target VA == 0: inner #DB-event rule emits event
         with post_target_rip == 0 into ring, writes catch-and-park, sets ring state flags in RAM header
         (TRACE_SAVED | THREAD_PARKED bits 1|2 | bit0 = enabled => 7) and breaks loop before post-loop call.
         If all `trials` loops finish cleanly, outer body runs the separate next unconditional CALL site
         `site_va + 0x40` (`follow_on_site`), producing exactly 1 follow-on ring event (or 0 if faulted).
    """
    tn = _require_plain_int(trials, "trials")
    if tn < 1 or tn > 100000:
        raise ValueError("trials must be in 1..100000")
    ft = fail_at_call_1based
    if ft is not None:
        ft_n = _require_plain_int(ft, "fail_at_call_1based")
        if ft_n < 1 or ft_n > tn:
            raise ValueError(f"fail_at_call_1based ({ft_n}) must be in 1..trials ({tn})")
    site_va_i = _require_plain_int(site_va, "site_va")
    img_b = _require_plain_int(image_base, "image_base")
    if not is_canonical_x64_va(site_va_i) or site_va_i <= img_b:
        raise ValueError("site_va must be canonical and > image_base")
    oid_tid = _require_plain_int(owner_tid32, "owner_tid32")

    site_off_child = site_va_i - img_b
    child_site_rva = site_off_child
    follow_site_off = site_off_child + 0x40
    follow_site_va = img_b + follow_site_off
    follow_site_rva = follow_site_off

    body_bytes = b"\x90" * 8 + b"\xc3"
    child_callee_off = site_off_child + 0x300
    follow_callee_off = site_off_child + 0x800
    code_size = max(0x10000, site_off_child + 0x2000)
    code = bytearray(code_size)

    def put_e8_call(code_arg: bytearray, place_off_in: int, target_va_in: int) -> None:
        next_ip_in = (img_b + place_off_in) + 5
        rel32_v = target_va_in - next_ip_in
        if place_off_in < 0 or place_off_in + 5 > len(code_arg):
            raise ValueError("CALL placement out of code_range")
        code_arg[place_off_in] = 0xE8
        struct.pack_into("<i", code_arg, place_off_in + 1, rel32_v)

    put_e8_call(code, site_off_child, img_b + child_callee_off)
    put_e8_call(code, follow_site_off, img_b + follow_callee_off)
    code[child_callee_off:child_callee_off + len(body_bytes)] = body_bytes
    code[follow_callee_off:follow_callee_off + len(body_bytes)] = body_bytes

    orig_table_8 = {
        child_site_rva: bytes(code[site_off_child:site_off_child + 8]),
        follow_site_rva: bytes(code[follow_site_off:follow_site_off + 8]),
    }

    # Install 1-byte 0xCC hooks AFTER snapshot:
    code[site_off_child] = 0xCC
    code[follow_site_off] = 0xCC

    slots_bytes = bytearray(IN_FLIGHT_SLOT_COUNT * 8)  # 512 u64 keys in byte-buffer state memory
    ring = TraceRingModel(capacity=ring_capacity)

    stack_base_va = 0x7FF700100000
    stack_buf = bytearray(0x20000)
    outer_caller_pre_call_rsp = stack_base_va + 0x10000
    outer_caller_old_rsp_ret_q = img_b + 0x77778
    struct.pack_into("<Q", stack_buf, outer_caller_pre_call_rsp - stack_base_va, outer_caller_old_rsp_ret_q)

    def write_stack_u64(va_addr: int, val: int) -> None:
        o = va_addr - stack_base_va
        if o < 0 or o + 8 > len(stack_buf):
            raise ValueError("stack write out of model bounds")
        struct.pack_into("<Q", stack_buf, o, val & 0xFFFFFFFFFFFFFFFF)

    def read_stack_u64(va_addr: int) -> int:
        o = va_addr - stack_base_va
        if o < 0 or o + 8 > len(stack_buf):
            raise ValueError("stack read out of model bounds")
        return struct.unpack_from("<Q", stack_buf, o)[0]

    def claim_slot_u64(key_u64: int) -> int:
        for idx_s in range(IN_FLIGHT_SLOT_COUNT):
            if struct.unpack_from("<Q", slots_bytes, idx_s * 8)[0] == 0:
                struct.pack_into("<Q", slots_bytes, idx_s * 8, key_u64)
                return idx_s
        raise RuntimeError("512 in-flight slots exhausted")

    def release_slot_u64(index_slot: int) -> None:
        struct.pack_into("<Q", slots_bytes, index_slot * 8, 0)

    def trace_one_hooked_call(site_addr: int, orig8: bytes, pre_call_rsp: int, step_no_label: int) -> dict[str, Any]:
        orig_len = 5
        so = site_addr - img_b
        if code[so] != 0xCC:
            raise RuntimeError("expected CC at hooked site at BP entry")
        key_site_tid = ((site_addr - img_b) << 32) | (oid_tid & 0xFFFFFFFF)  # site_rva<<32 | tid32
        slot_idx = claim_slot_u64(key_site_tid)

        around_before = bytes(code[so - 8:so + 24])
        code[so:so + orig_len] = orig8[:orig_len]  # restore EXACT original length (5) only!
        around_after_restore = bytes(code[so - 8:so + 24])
        restore_exact_width_ok = (
            around_after_restore[:8] == around_before[:8]
            and around_after_restore[8 + orig_len:] == around_before[8 + orig_len:]
            and code[so:so + orig_len] == orig8[:orig_len]
        )

        eflags_with_tf = 0x202 | FLAG_TF  # 0x302
        # Simulate KUED/handler stack frames BELOW saved user RSP (strictly < pre_call_rsp):
        for rel_scr in (-8, -16, -24, -32, -40, -48, -56, -64):
            write_stack_u64(pre_call_rsp + rel_scr, 0x7777000000000000 | ((rel_scr + 100) << 8) | (step_no_label & 0xFF))
        junk_at_future_push_qword = read_stack_u64(pre_call_rsp - 8)

        # NtContinue returns to exact site RIP:
        ctx_rip_resumed = site_addr
        fetched_opcode = code[ctx_rip_resumed - img_b]
        if fetched_opcode != 0xE8:
            raise RuntimeError(f"CPU fetched {fetched_opcode:#x} instead of E8")
        rel32_dec = struct.unpack_from("<i", code, (ctx_rip_resumed + 1) - img_b)[0]

        # Real CPU CALL: RSP decremented by 8; return address written to [RSP] by CPU AFTER VEH exited:
        post_stack_ptr = pre_call_rsp - 8
        write_stack_u64(post_stack_ptr, site_addr + orig_len)  # exact site+orig_len written by CPU microcode
        callee_entry_pc = (site_addr + orig_len + rel32_dec) & 0xFFFFFFFFFFFFFFFF

        # TF #DB traps at callee_entry_pc BEFORE any callee byte executes; VEH clears TF in context:
        eflags_cleared_db = eflags_with_tf & ~FLAG_TF
        code[so] = 0xCC  # write single 1-byte 0xCC at site_va!
        after_rehook_win = bytes(code[so - 8:so + 24])
        rehook_1byte_ok = (
            code[so] == 0xCC
            and code[so + 1:so + orig_len] == orig8[1:orig_len]
            and after_rehook_win[:8] == around_after_restore[:8]
            and after_rehook_win[8 + 1:] == around_after_restore[8 + 1:]
        )
        release_slot_u64(slot_idx)

        top_q_at_post_rsp = read_stack_u64(post_stack_ptr)
        qword_below_post_rsp = read_stack_u64(post_stack_ptr - 8)
        append_physical_idx = ring.append(site_addr - img_b, KIND_CALL_DIRECT, callee_entry_pc, post_stack_ptr, owner_tid32=oid_tid)

        return {
            "ctx_rip_resumed": ctx_rip_resumed,
            "ctx_rip_is_exact_site": ctx_rip_resumed == site_addr,
            "restored_bytes_hex_in_site_slice": code[so + 1:so + 5].hex(),
            "restored_original_exact_bytes_before_rehook_verified": (code[so + 1:so + orig_len] == orig8[1:orig_len] and restore_exact_width_ok),
            "restore_exact_width_untouched_neighbors": restore_exact_width_ok,
            "rehook_1byte_only_and_neighbors_clean": rehook_1byte_ok,
            "eflags_with_tf_or_0x100_bit_present": bool(eflags_with_tf & FLAG_TF),
            "veh_db_cleared_tf": (eflags_cleared_db & FLAG_TF) == 0,
            "sample_inside_call_loop_identity_ok": restore_exact_width_ok,
            "inflight_u64_key_at_claim_before_release_nonzero": (key_site_tid != 0 and slot_idx >= 0),
            "inflight_slot_freed_in_byte_array": struct.unpack_from("<Q", slots_bytes, slot_idx * 8)[0] == 0,
            "pre_rvsp_for_call": pre_call_rsp,
            "post_rsp_after_transfer": post_stack_ptr,
            "rsp_decremented_by_8": (pre_call_rsp - post_stack_ptr) == 8,
            "post_target_rip_callee_entry": callee_entry_pc,
            "top_qword_read_at_post_rsp": top_q_at_post_rsp,
            "qword_below_post_rsp_is_still_untrusted_veh_junk": qword_below_post_rsp != top_q_at_post_rsp and qword_below_post_rsp != 0,
            "junk_existed_in_cpu_push_slot_before_cpu_call": junk_at_future_push_qword != 0 and junk_at_future_push_qword != (site_addr + orig_len),
            "append_physical_ring_slot_index": append_physical_idx,
            "record_addr_target": callee_entry_pc,
            "record_addr_top_rsp": post_stack_ptr,
        }

    outer_post_rsp_list: list[int] = []
    outer_top_qword_list: list[int] = []
    clean_finish_stack_verifications: list[bool] = []
    failure_payload: dict[str, Any] | None = None

    for trial_index in range(1, tn + 1):
        # Dirty stack memory around loop SP BEFORE call (proves results come from real CPU push, not leftover bytes):
        for rel_dirty in range(-0x80, 8, 8):
            if rel_dirty != 0:  # keep outer caller qword at [RSP] off limits when dirtying below RSP
                write_stack_u64(outer_caller_pre_call_rsp + rel_dirty, 0x5555000000000000 | ((trial_index << 8) | (rel_dirty & 0xFF)))
        r_step = trace_one_hooked_call(site_va_i, orig_table_8[child_site_rva], outer_caller_pre_call_rsp, trial_index)
        outer_post_rsp_list.append(r_step["post_rsp_after_transfer"])
        outer_top_qword_list.append(r_step["top_qword_read_at_post_rsp"])

        if ft is not None and trial_index == ft:
            # Th K-th outer CALL has logged callee-entry #DB ring event; fault happens inside its subtree before it returns.
            # Inner call pushes its own return address one slot BELOW post_rsp (at post_rsp - 8, strictly below [RSP] of outer):
            inner_fault_post_rsp = r_step["post_rsp_after_transfer"] - 8
            inner_call_site_plus_5 = img_b + child_callee_off + 5
            write_stack_u64(inner_fault_post_rsp, inner_call_site_plus_5)
            zero_target_rip = 0
            # Handle #DB with post_target_rip == 0 rule: record into ring and park immediately BEFORE zero page fault:
            ring.append(child_site_rva + 0x100, KIND_CALL_INDIRECT, zero_target_rip, inner_fault_post_rsp, owner_tid32=oid_tid)
            ring.set_flags(1 | 2 | 4)  # enabled (bit0) | trace_saved (bit1) | owning_thread_parked (bit2)
            hdr_now = ring.header()
            # Build binary pre-fault bundle from captured context + guarded stack qwords AT [RSP] and above:
            bundle_hdr_bytes = struct.pack("<QQQQ", zero_target_rip, inner_fault_post_rsp, hdr_now["tot"], hdr_now["next_slot"])
            st_start_off = inner_fault_post_rsp - stack_base_va
            guarded_stack_slice = bytes(stack_buf[st_start_off:st_start_off + 0x40])
            bundle_bin = bundle_hdr_bytes + guarded_stack_slice
            failure_payload = {
                "fault_iteration_1based": trial_index,
                "ctx_rip_on_null_transfer": zero_target_rip,
                "thread_parked_before_zero_page_fault": ((hdr_now["flags"] & 2) != 0 and (hdr_now["flags"] & 4) != 0),
                "ring_tot_at_moment_of_park": hdr_now["tot"],
                "bundle_non_null_and_matches_ring_tot_written_inline": len(bundle_bin) > 80 and struct.unpack_from("<Q", bundle_bin, 16)[0] == hdr_now["tot"],
                "bundle_top_qword_matches_inner_call_return": struct.unpack_from("<Q", bundle_bin, 32)[0] == inner_call_site_plus_5,
            }
            break

        # Callee executes natively through real code_mem NOP+RET bytes at [post_target_rip_callee_entry]:
        cur_pc = r_step["post_target_rip_callee_entry"]
        cur_rsp = r_step["post_rsp_after_transfer"]
        cpu_steps = 0
        returned_ok_from_bytes = False
        while cpu_steps < 64:
            op_b = code[cur_pc - img_b]
            if op_b == 0x90:  # NOP
                cur_pc += 1
                cpu_steps += 1
                continue
            if op_b == 0xC3:  # RET -> pop `[RSP]` into RIP and RSP += 8
                old_rsp_stack_top = read_stack_u64(cur_rsp)
                cur_rsp = cur_rsp + 8
                cur_pc = old_rsp_stack_top
                cpu_steps += 1
                returned_ok_from_bytes = (cur_pc == site_va_i + 5 and cur_rsp == outer_caller_pre_call_rsp)
                break
            raise RuntimeError(f"unexpected callee byte {op_b:#x} at RIP {cur_pc:#x}")
        if not returned_ok_from_bytes:
            raise RuntimeError(f"native CPU simulation failed to return cleanly to S+5 on trial {trial_index}: rip={cur_pc:#x}, rsp={cur_rsp:#x}")
        clean_finish_stack_verifications.append(returned_ok_from_bytes)

    if failure_payload is None:
        r_next = trace_one_hooked_call(follow_site_va, orig_table_8[follow_site_rva], outer_caller_pre_call_rsp, tn + 1)
        _ = r_next

    decoded_ring = read_trace_ring(ring.buf)
    all_recs = decoded_ring["records"]
    child_recs = [r for r in all_recs if r["site_rva"] == child_site_rva and r["kind"] == KIND_CALL_DIRECT]
    follow_recs = [r for r in all_recs if r["site_rva"] == follow_site_rva]
    child_rsp_set = set(r["post_rsp"] for r in child_recs)
    header_now = ring.header()

    return {
        "trials_requested": tn,
        "failed": failure_payload is not None,
        "fault_call_1based": (failure_payload["fault_iteration_1based"] if failure_payload else None),
        "failure_payload": failure_payload,
        "child_site_rva": child_site_rva,
        "follow_on_site_rva": follow_site_rva,
        "child_call_event_count": len(child_recs),
        "follow_on_call_event_count": len(follow_recs),
        "expected_top_qword_value_int": int(site_va_i + 5),
        "sample_top_qword_first": int(outer_top_qword_list[0]) if outer_top_qword_list else 0,
        "sample_top_qword_last": int(outer_top_qword_list[-1]) if outer_top_qword_list else 0,
        "all_inflight_slots_zero_until_end_of_run": all(struct.unpack_from("<Q", slots_bytes, i * 8)[0] == 0 for i in range(IN_FLIGHT_SLOT_COUNT)),
        "known_next_unconditional_body_site_absent": len(follow_recs) == 0,
        "ring_header_tot": decoded_ring["tot"],
        "ring_tot_equals_header_value": header_now["tot"] == decoded_ring["tot"],
        "ring_next_slot_matches_tot_mod_cap": header_now["next_slot"] == (header_now["tot"] % header_now["cap"]),
        "ring_count_live_records": decoded_ring["count_live"],
        "ring_byte_size": ring.size,
        "distinct_post_rsp_count_across_child_events": len(child_rsp_set),
        "identical_post_rsp_across_all_child_events": len(child_rsp_set) == 1 and len(child_recs) > 0,
        "all_observed_top_qwords_equal_site_plus_orig_len": all(q == (site_va_i + 5) for q in outer_top_qword_list) and len(outer_top_qword_list) > 0,
        "observed_top_qword_count": len(outer_top_qword_list),
        "all_child_ret_popped_to_next_rip_at_original_rsp": bool(clean_finish_stack_verifications) and all(clean_finish_stack_verifications) and (len(clean_finish_stack_verifications) == (tn if failure_payload is None else ft - 1)),
        "caller_return_qword_at_own_rsp_untouched": read_stack_u64(outer_caller_pre_call_rsp) == outer_caller_old_rsp_ret_q,
        "clean_prior_iterations_verified_returned_to_outer_loop": (len(child_recs) - 1) if failure_payload else len(clean_finish_stack_verifications),
        "analysis_caveat": (
            "When each hook emits its event at concern callee-entry #DB (TF #DB after real CALL), K entries with identical RSP "
            "and zero entries at the post-loop follow-on site prove iterations 1..K-1 returned all the way around the loop "
            "and execution failed inside iteration K's callee subtree (pre-next-hooked-point), not in K-1 as naive footer checks claim."
        ),
    }


def analyze_ring_bisection(
    ring_records: Sequence[dict[str, Any]],
    loop_call_site_rva: int,
    next_body_call_site_rva: int,
    expected_loop_calls: int | None = None,
    events_written_at_callee_entry: bool = True,
) -> dict[str, Any]:
    """Pure ring-bisection inference from decoded ring entry dicts.

    Given records dicts with fields `site_rva` (and optional `kind`/`post_rsp`), find count of
    outer loop CALL site events and count of next unconditional body / post-loop CALL site events.

    When `expect_loop_calls` is supplied:
      - Clean completion signature: `loop_count == expected_loop_calls` AND `next_body_count > 0`.
      - Subtree-stop signature: `0 < loop_count <= expected_loop_calls` AND `next_body_count == 0`.
        With entry-writing #DB hooks (default), identical RSP across outer loop events means iterations
        `1..(loop_count-1)` crossed loop header cleanly back to call site, so minimum suspect child
        call slot (1-based) is `loop_count` ("inside call #K or later").
    """
    loop_va = _require_plain_int(loop_call_site_rva, "loop_call_site_rva")
    next_va = _require_plain_int(next_body_call_site_rva, "next_body_call_site_rva")
    exp_n = None if expected_loop_calls is None else _require_plain_int(expected_loop_calls, "expected_loop_calls")
    loop_hits = [r for r in ring_records if r.get("site_rva") == loop_va]
    next_hits = [r for r in ring_records if r.get("site_rva") == next_va]
    rsp_vals = [int(r.get("post_rsp")) for r in loop_hits if r.get("post_rsp") is not None]
    same_rsp_all = bool(rsp_vals) and len(set(rsp_vals)) == 1
    n_loop = len(loop_hits)

    if len(next_hits) > 0:
        called_iteration_floor = exp_n if (exp_n is not None and n_loop >= exp_n) else n_loop
        clean_completed = called_iteration_floor
        min_suspect = None
        signature = "loop_completed_and_next_body_site_observed"
    else:
        clean_completed = (n_loop - 1) if (n_loop >= 1 and events_written_at_callee_entry) else n_loop
        min_suspect = n_loop if n_loop >= 1 else (1 if exp_n == 0 or exp_n is None else 1)
        signature = (
            "next_body_site_not_observed_partial_or_stopped_in_loop"
            if n_loop > 0 else
            "even_first_loop_call_site_never_emitted_event_or_trace_never_started"
        )

    end_exceeded_budget = (exp_n is not None and n_loop < exp_n)
    return {
        "loop_call_events": n_loop,
        "next_body_call_events": len(next_hits),
        "expected_loop_calls": exp_n,
        "same_post_rsp_across_loop_entries": same_rsp_all,
        "cleanly_completed_iterations_lower_bound_proven": clean_completed,
        "minimum_suspect_child_call_1based_when_entry_events": min_suspect,
        "consistent_with_stopping_inside_kth_child_or_later_before_next_point": bool(len(next_hits) == 0 and n_loop >= 1),
        "signature": signature,
        "note": (
            "Bounds depend on WHEN ring event is written: events written at call-callee-entry #DB prove prior "
            "iterations returned; events written only on call-return prove `n_loop` completed and fault hit in call `n_loop+1`. "
            "If multiple RSP values appear across loop entries, stack-frame drift or different call paths occurred — do not claim clean frame proof."
        ),
        "events_written_at_callee_entry": bool(events_written_at_callee_entry),
        "observed_loop_count_below_expected_iteration_budget": end_exceeded_budget,
    }


def locate_zero_rip_threads(
    minidump_reader_or_threads_list: Any,
    init_begin_tid: int | str | None = None,
) -> list[dict[str, Any]]:
    """Rank candidate root-cause threads whose saved ThreadList trap CONTEXT RIP equals 0.

    Pure helper for parsed thread dicts `[{'tid': ..., 'rip': ..., 'rsp': ..., 'symbol': ...}]`,
    also accepting an unopened/live `MinidumpReader`-like object exposing `.threads` and
    `.thread_context(t)`. Returns NEW candidate dicts (input dicts never mutated) sorted
    deterministically by `(score desc, tid asc)` for entries with `rip == 0` ONLY.

    Ranking:
      - `tid == init_begin_tid` adds +100 (`matches_init_begin_tid`). Accept int, decimal text
        `'1756'`, or `'0x'` prefixed hex text `'0x6dc'` — `'0x6dc'` and `1756` match identically.
      - `rsp != 0` adds +10 (`nonzero_rsp`) vs null RSP penalty -10; canonical low user-mode
        RSP (`[0x10000, 0x800000000000)`) adds +10.
      - If keys `stack_start`/`stack_size` supplied and `stack_start <= rsp < stack_start + stack_size`:
        +15 (`rsp_inside_declared_stack_range`), else -5 if bounds present and violated.
      - If caller supplied boolean `stack_readable_at_rsp` (+25 if True, -20 if False).
      - Tie-break ascending `tid` for full determinism.
    """
    init_tid_int = parse_tid_value(init_begin_tid, "init_begin_tid") if init_begin_tid is not None else None

    src: Any = minidump_reader_or_threads_list
    extracted: list[dict[str, Any]] = []
    if src is not None and hasattr(src, "threads") and callable(getattr(src, "thread_context", None)):
        for td in list(src.threads):
            try:
                tc = dict(src.thread_context(td))
            except Exception:
                tc = {}
            rip_v = tc.get("rip", 0)
            rsp_v = tc.get("rsp", 0)
            tid_v = td.get("tid", tc.get("tid")) if isinstance(td, dict) else tc.get("tid")
            sym = None
            if callable(getattr(src, "symbolize", None)) and rip_v:
                try:
                    sym = src.symbolize(rip_v)
                except Exception:
                    sym = None
            rec = {
                "tid": tid_v, "rip": rip_v, "rsp": rsp_v, "symbol": sym,
                "stack_start": (td.get("stack_start") if isinstance(td, dict) else None),
            }
            if isinstance(td, dict):
                rec["stack_size"] = td.get("stack_size")
            extracted.append(rec)
    else:
        try:
            items_iter = list(src)
        except TypeError as exc:
            raise ValueError("expected iterable of thread dicts or MinidumpReader-like object") from exc
        for item in items_iter:
            if not isinstance(item, dict):
                raise ValueError("each thread entry must be a dict with keys 'tid' and 'rip'")
            extracted.append(dict(item))

    ranked: list[dict[str, Any]] = []
    for entry in extracted:
        if "tid" not in entry or "rip" not in entry:
            raise ValueError("thread dict must contain 'tid' and 'rip' keys")
        tid_i = parse_tid_value(entry["tid"], "thread tid")
        assert tid_i is not None
        rip_i = _parse_rip_value(entry["rip"], "thread rip")
        rsp_i = _parse_rip_value(entry.get("rsp", 0), "thread rsp")
        if rip_i != 0:
            continue

        score = 0
        reasons: list[str] = []
        if init_tid_int is not None and tid_i == init_tid_int:
            score += 100
            reasons.append("matches_init_begin_tid")

        if rsp_i == 0:
            score -= 10
            reasons.append("null_rsp")
        else:
            score += 10
            reasons.append("nonzero_rsp")
            if is_canonical_x64_va(rsp_i) and 0x10000 <= rsp_i < 0x0000800000000000:
                score += 10
                reasons.append("canonical_low_user_rsp")
            else:
                reasons.append("non_user_half_rsp")

        has_b = "stack_start" in entry and entry.get("stack_start") is not None
        has_sz = "stack_size" in entry and entry.get("stack_size") is not None
        if has_b or has_sz:
            sb = _parse_rip_value(entry.get("stack_start", 0), "stack_start") if entry.get("stack_start") is not None else 0
            ssz = int(entry.get("stack_size") or 0)
            if ssz > 0 and (sb <= rsp_i < (sb + ssz)):
                score += 15
                reasons.append("rsp_inside_declared_stack_range")
            else:
                score -= 5
                reasons.append("rsp_outside_declared_stack_range_or_zero_preference")

        read_flag = entry.get("stack_readable_at_rsp")
        if read_flag is True:
            score += 25
            reasons.append("stack_qwords_readable_at_rsp")
        elif read_flag is False:
            score -= 20
            reasons.append("stack_unreadable_at_rsp")

        out = dict(entry)
        out.update({
            "tid": tid_i,
            "rip": rip_i,
            "rsp": rsp_i,
            "tid_hex": f"0x{tid_i:x}",
            "rip_hex": "0x0",
            "rsp_hex": f"0x{rsp_i:x}",
            "score": score,
            "reasons": reasons,
        })
        ranked.append(out)

    ranked.sort(key=lambda r: (-int(r["score"]), int(r["tid"])))
    return ranked


def _load_minidump_reader_class():
    """Lazy import of sibling trusted workbench tool ReMinidumpInspect.MinidumpReader (offline file only)."""
    fallback_base = str(Path.cwd())
    this_file_str = globals().get("__file__") or str(Path(fallback_base) / "tools" / "ReNativeLoopHookPlan.py")
    tool_dir = Path(this_file_str).resolve().parent
    tstr = str(tool_dir)
    if tstr not in sys.path:
        sys.path.insert(0, tstr)
    from ReMinidumpInspect import MinidumpReader  # type: ignore
    return MinidumpReader


def diagnose_minidump_dump(dump_path: str | Path, init_begin_tid: int | str | None = None) -> dict[str, Any]:
    """Offline pure-file triage of a `.dmp` minidump to locate ThreadList `RIP == 0` threads.

    Opens file strictly READ-ONLY via `MinidumpReader` and never inspects live processes. Ranks
    zero-RIP threads with `locate_zero_rip_threads` and, when any exist, emits Crashpad / secondary
    `0xC000001D` (`int3; ud2`) misattribution warning pointing the analyst to inspect that thread's
    GPRs and stack AT/ABOVE `RSP` instead of threads showing FATAL logging/crash-handler strings.
    """
    MdrCls = _load_minidump_reader_class()
    p_obj = Path(dump_path)
    warnings_out: list[str] = []
    raw_records: list[dict[str, Any]] = []
    module_count = 0
    thr_count = 0
    exc_info: dict[str, Any] | None = None
    other_sample: list[dict[str, Any]] = []
    modules_short: list[dict[str, str]] = []

    with MdrCls(str(p_obj)) as dr:
        module_count = len(dr.modules)
        thr_count = len(dr.threads)
        for mb, msz, mname in dr.modules[:64]:
            modules_short.append({"name": mname, "base_hex": hex(mb), "size_hex": hex(msz)})

        s_es = dr.streams.get(STREAM_EXCEPTION)
        if s_es is not None:
            es_sz, es_rva = s_es
            pos = dr.f.tell()
            try:
                dr.f.seek(es_rva)
                buf_es = dr.f.read(min(es_sz, 32)) if es_sz else b""
            finally:
                dr.f.seek(pos)
            if len(buf_es) >= 28 and es_sz >= 28:
                es_tid = struct.unpack_from("<I", buf_es, 0)[0]
                ex_code = struct.unpack_from("<I", buf_es, 8)[0]
                ex_addr = struct.unpack_from("<Q", buf_es, 24)[0]
                exc_info = {
                    "present": True,
                    "thread_id": es_tid,
                    "thread_id_hex": hex(es_tid),
                    "exception_code": ex_code,
                    "exception_code_hex": hex(ex_code),
                    "exception_address_hex": hex(ex_addr),
                    "symbol_hint": dr.symbolize(ex_addr) if ex_addr else None,
                }
            else:
                exc_info = {"present": True, "truncated": True, "data_size": es_sz}

        for t in dr.threads:
            tc = dr.thread_context(t)
            tid_v = int(t["tid"])
            rip_v = int(tc.get("rip", 0))
            rsp_v = int(tc.get("rsp", 0))
            ss_start = int(t.get("stack_start", 0))
            ss_size = int(t.get("stack_size", 0))
            sym_str = dr.symbolize(rip_v)
            base_rec: dict[str, Any] = {
                "tid": tid_v,
                "rip": rip_v,
                "rsp": rsp_v,
                "symbol": sym_str,
                "stack_start": ss_start,
                "stack_size": ss_size,
            }
            if rip_v != 0 and len(other_sample) < 32:
                base_rec_public = {
                    "tid": tid_v, "tid_hex": hex(tid_v), "rip_hex": hex(rip_v), "rsp_hex": hex(rsp_v), "symbol": sym_str,
                }
                other_sample.append(base_rec_public)

            if rip_v == 0:
                readable_at_rsp = False
                if rsp_v > 0x10000 and is_canonical_x64_va(rsp_v):
                    q_try = dr.read(rsp_v, 8)
                    readable_at_rsp = (q_try is not None and len(q_try) == 8)
                base_rec["stack_readable_at_rsp"] = readable_at_rsp
                top_q_list: list[dict[str, str]] = []
                if readable_at_rsp:
                    for qi in range(16):
                        if qi >= 4:
                            break
                        qva = rsp_v + qi * 8
                        qb = dr.read(qva, 8)
                        if qb is None or len(qb) != 8:
                            break
                        qv = struct.unpack("<Q", qb)[0]
                        sym_q = dr.symbolize(qv) if qv else None
                        top_q_list.append({"slot_off_from_rsp_hex": hex(qi * 8), "value_hex": hex(qv), "symbol_or_hex": sym_q})
                base_rec["top_qwords_at_rsp"] = top_q_list
            raw_records.append(base_rec)

    ranked = locate_zero_rip_threads(raw_records, init_begin_tid=init_begin_tid)
    zero_tids = [int(r["tid"]) for r in ranked]
    init_parsed = parse_tid_value(init_begin_tid) if init_begin_tid is not None else None

    if ranked:
        best = ranked[0]
        warn_msg = (
            f"CRASHHANDLER_SECONDARY_FATAL_MISATTRIBUTION ({RULE_ANCHOR}): found {len(ranked)} ThreadList thread(s) "
            f"with saved trap RIP==0 (best match TID {best['tid']} ({best['tid_hex']}), RSP={best['rsp_hex']}, score={best['score']}). "
            f"Secondary out-of-process crash handler activity (e.g. Crashpad helper command lines, upload endpoints, "
            "crash report file writes / process creation) and secondary logger trapping (0xC000001D STATUS_ILLEGAL_INSTRUCTION "
            "from `int3; ud2` fail-fast/logging close sequences) are often AFTER-EFFECTS of an earlier null-indirect transfer / "
            "unhandled faulting thread. Inspect the rip==0 thread(s)' GPRs and stack qwords AT [RSP] and above (never trust "
            "stack scratch below RSP that KiUserExceptionDispatcher / Crashpad frames overwrote) rather than threads showing "
            "FATAL logging. Run offline helper: tools/ReNativeLoopHookPlan.py --dump <midstall.dmp> --json."
        )
        warnings_out.append(warn_msg)
        if exc_info is not None and exc_info.get("thread_id") is not None and exc_info["thread_id"] not in zero_tids:
            warnings_out.append(
                f"MINIDUMP_EXCEPTION_STREAM cross-check: ExceptionStream ThreadId={exc_info['thread_id']} "
                f"(code {exc_info.get('exception_code_hex')}) differs from ThreadList RIP==0 candidate TID(s) {zero_tids}. "
                "A secondary fail-fast/abort worker thread or post-processor written exception record may not be the original "
                "null-jump thread whose user trap CONTEXT shows RIP==0."
            )
    else:
        warnings_out.append(
            "NO_THREADLIST_RIP_ZERO_MATCH found in ThreadList contexts. Do not infer 'no null jump' before checking "
            "MINIDUMP_EXCEPTION_STREAM context (`ReMinidumpInspect.py`), saved CONTEXT records on stacks from nested exceptions, "
            "and cold/guarded stack RIP-era candidates with Call-end verification."
        )

    return {
        "ok": True,
        "path": str(p_obj),
        "module_count": module_count,
        "thread_count": thr_count,
        "modules_sample": modules_short,
        "init_begin_tid_decimal": init_parsed,
        "init_begin_tid_hex": (f"0x{init_parsed:x}" if init_parsed is not None else None),
        "zero_rip_count": len(ranked),
        "zero_rip_tids": zero_tids,
        "zero_rip_candidates_ranked": ranked,
        "exception_stream": exc_info,
        "other_nonzero_rip_threads_sample": other_sample,
        "warnings": warnings_out,
        "has_crashhandler_misattribution_warning": any(CRASHHANDLER_WARNING_CODE in w for w in warnings_out),
        "recommended_cli_command": f"tools/ReNativeLoopHookPlan.py --dump {p_obj.name} --json",
        "rule_anchor": RULE_ANCHOR,
    }


def unpack_msvc_col_fields(col_bytes: bytes | bytearray | memoryview, image_base: int | None = None, require_x64_sig: bool = False) -> dict[str, Any]:
    """Unpack MSVC `_RTTICompleteObjectLocator` first 5 uint32 fields via `<5I` (first 20 bytes).

    Field order (MSVC/LLVM image-relative on x64):
        index 0 (+0x00): Signature   (1 = x64 image-relative COL; 0 allowed for non-image-relative/32-bit)
        index 1 (+0x04): Offset      (int32 offset of subobject from complete object start)
        index 2 (+0x08): CDOffset     (constructor displacement / CD offset)
        index 3 (+0x0C): pTypeDescriptor RVA  <-- field index 3 (NOT index 4!)
        index 4 (+0x10): pCHD (RTTIClassHierarchyDescriptor) RVA (index 5 would be pSelf at +0x14)
    TypeDescriptor layout on x64: void* vfptr @ +0 (8B), void* spare @ +8 (8B), `char name[]` at +0x10 (+16 decimal);
    ASCII bare type identifier string starts `.?AV` (class), `.?AU` (struct), `.?AW` (union).
    """
    if not isinstance(col_bytes, (bytes, bytearray, memoryview)):
        raise ValueError("col_bytes must be bytes-like data read from .rdata/dump memory")
    if len(col_bytes) < 20:
        raise ValueError(f"COL requires at least 20 bytes for <5I> unpack; got {len(col_bytes)}")
    sig, off_u32, cd_off, td_rva, chd_rva = struct.unpack_from(MSVC_COL_FORMAT, col_bytes, 0)
    off_s32 = struct.unpack("<i", struct.pack("<I", off_u32))[0]
    sig_ok = sig in (0, 1)
    if require_x64_sig and sig != 1:
        raise ValueError(f"x64 image-relative COL expects Signature == 1 at COL+0, observed {sig} ({sig:#x})")

    name_va = None
    td_va = None
    if image_base is not None:
        ib = _require_plain_int(image_base, "image_base")
        td_va = ib + td_rva
        name_va = ib + td_rva + MSVC_TD_NAME_OFFSET
        if not is_canonical_x64_va(name_va):
            raise ValueError("computed TypeDescriptor name VA is noncanonical")

    return {
        "signature_raw_u32": sig,  # first 5I field [0]
        "offset_u32": off_u32,
        "offset_signed_int32": off_s32,
        "cd_offset_u32": cd_off,
        "p_type_descriptor_rva": td_rva,       # fields[3]
        "p_class_hierarchy_descriptor_rva": chd_rva,  # fields[4]
        "p_type_descriptor_field_index": 3,
        "order_5_tuple": [sig, off_u32, cd_off, td_rva, chd_rva],  # (`fields` unpack 5I <5I> order)
        "signature_valid_col_range_0_or_1": bool(sig_ok),
        "is_x64_image_relative_signature": bool(sig == 1),
        "completer_this_from_subobject_this_formula": {
            "description": "complete_object_pointer = subobject_this_pointer - offset_signed_int32 (Offset field index 1 at COL+4; 0 for primary vftable)",
            "complete_vtable_pointer_check_hint": "[complete_object_ptr] consists of slot0 function ptr and [vptr - 8] must be COL address pointing here",
        },
"type_descriptor_name_offset_from_td_hex": hex(MSVC_TD_NAME_OFFSET),
        "type_descriptor_name_offset_from_td_decimal": MSVC_TD_NAME_OFFSET,  # 16 == 0x10
        "type_descriptor_va": td_va,
        "type_descriptor_name_string_va": f"{name_va:#x}" if name_va is not None else "image_base + p_type_descriptor_rva + 0x10",
        "type_descriptor_name_string_va_int": name_va,
        "expected_mangled_prefixes": [".?AV", ".?AU", ".?AW"],
        "col_contiguous_function_run_vtable_walk_rule": (
            "Locate qword == target_func_VA inside Memory64 ranges (never MemoryInfoRootRVase VMA base math on packed Memory64). "
            "If target pointer is an INTERIOR slot of a vftable rather than slot0, walk backward by steps of 8 (bounded max "
            "e.g. 64 slots) while qwords remain valid host code pointers into the owning image; at candidate slot0 `vt_start` "
            "(where object vptr = address point) check qword at `vt_start - 8` == possible COL. Slot `s` offsets from object "
            "vptr are exact VA `[vptr + 8*s]` (slot0 at +0, slot1 at +8, slot2 at +0x10); never mix physical COL-inclusive "
            "array indices (which count COL pointer as index 0 at vptr-8) with object-vptr slot indices (vptr+0 -> index 0)."
        ),
        "derived_override_rule": (
            "When target function is a shared base virtual method appearing in MANY derived vftables, calling virtual slot "
            "`off_v = 8 * slot_index` through a derived object's `[obj]` pointer executes `*(uint64_t*)(derived_vptr + off_v)` "
            "(the derived override) — disassemble that derived-specific slot rather than chasing the shared generic base "
            "method into thousands of helper leaves. Be aware MSVC vector-deleting-thunk / adjusting-thunk entries may prepend "
            "`mov [rsp+..], rbx` / `sub rcx, disp` before a jmp to the base body — recognize and account for thunk bodies before "
            "comparing two slots' raw callee RVAs."
        ),
    }




def _get_selftest_rip_rsp(idx: int, rsp1_v: int, rsp2_v: int, exb: int, dllb: int) -> tuple[int, int]:
    table = [(0, rsp1_v), (dllb + 0x2020, rsp2_v), (0, 0)]
    return table[idx]


def _build_selftest_minidump_file(path: Path) -> dict[str, int]:
    """Construct a tiny, generic offline minidump file purely for self-test / unit verification.

    Uses two non-contiguous Memory64List ranges (an image chunk and stack1) with discontinuous
    VA gaps plus one ThreadList-local stack (Rva != 0), three threads:
      - T1 TID=1756 (0x6dc): RIP=0, RSP valid in ST1 with module qwords `[RSP]` and `[RSP+8]`.
      - T2 TID=2004: RIP in HelperLog.dll (nonzero), ThreadList-stored stack, simulated secondary logger.
      - T3 TID=3333: RIP=0, RSP=0 (low-priority null-RSP zero-RIP candidate).
    Also includes a valid synthetic MINIDUMP_EXCEPTION_STREAM (type 6) naming ThreadId=2004 and code
    0xC000001D (secondary fail-fast thread whose ExceptionStream record differs from zero-RIP TIDs).
    """
    EXE_B = 0x140000000
    DLL_B = 0x180000000
    ST1 = 0x7FF700100000
    ST2 = 0x7FF700200000
    sp1_top_va = ST1 + 0x1000  # RSP for thread 1
    st1_len = 0x2000
    st2_len = 0x200

    stack1_blob = bytearray(st1_len)
    off1 = sp1_top_va - ST1
    struct.pack_into("<Q", stack1_blob, off1, EXE_B + 0x1234)      # `[RSP]` module code qword
    struct.pack_into("<Q", stack1_blob, off1 + 8, DLL_B + 0x42)     # `[RSP+8]` second module code qword

    st2_blob = bytearray(st2_len)
    struct.pack_into("<Q", st2_blob, 0x20, 0xC000001D)

    teb1 = 0x7FF800010000
    def align8(n: int) -> int:
        return (n + 7) & ~7

    ml_rva = 0x100
    ml_size = 4 + 2 * 108
    tl_rva = align8(ml_rva + ml_size)
    tl_size = 4 + 3 * 48
    m64_rva = align8(tl_rva + tl_size)

    exe_blob = bytearray(0x400)  # non-MZ filler so EAT parser skips quickly and module-list symbolizer handles range names
    m64_data_size = len(exe_blob) + len(stack1_blob)
    base_rva = m64_rva + 16 + 2 * 16
    m64_stream_size = 16 + 32 + m64_data_size

    trailing_rvas = align8(base_rva + m64_data_size)
    name_ex_bin = struct.pack("<I", len("TargetApp.exe") * 2) + "TargetApp.exe".encode("utf-16-le")
    name_ex_rva = trailing_rvas
    cursor = name_ex_rva + len(name_ex_bin)

    name_dll_bin = struct.pack("<I", len("HelperLog.dll") * 2) + "HelperLog.dll".encode("utf-16-le")
    name_dll_rva = align8(cursor)
    cursor = name_dll_rva + len(name_dll_bin)
    cursor = align8(cursor)

    ctx_size = 0x4D0
    ctx_rvas = []
    for _ in range(3):
        ctx_rvas.append(cursor)
        cursor = align8(cursor + ctx_size)

    st2_file_rva = cursor
    cursor = align8(cursor + len(st2_blob))

    es_rva = align8(cursor)
    es_size = 168  # full MINIDUMP_EXCEPTION_STREAM x64 size (8 + 152 + 8 = 168)
    cursor = align8(es_rva + es_size)

    img = bytearray(cursor)
    assert struct.calcsize("<IIIIQQIIII") == 48

    # Header (MINIDUMP_HEADER: Signature, Version, NumberOfStreams, StreamDirectoryRva, ...) and directory:
    struct.pack_into("<IIIIIQ", img, 0, 0x504D444D, 0x0000A793, 4, 0x20, 0, 0)
    dir_tuples = [
        (4, ml_size, ml_rva),
        (3, tl_size, tl_rva),
        (9, m64_stream_size, m64_rva),
        (6, es_size, es_rva),
    ]
    for i, (st_id, sz_b, off_b) in enumerate(dir_tuples):
        struct.pack_into("<III", img, 0x20 + i * 12, st_id, sz_b, off_b)

    # ModuleList: MINIDUMP_MODULE layout BaseOfImage(u64)+0, SizeOfImage(u32)+8, ModuleNameRva(u32)+20.
    struct.pack_into("<I", img, ml_rva, 2)
    for mi, (mb, msz, nr_name) in enumerate(((EXE_B, 0x20000, name_ex_rva), (DLL_B, 0x20000, name_dll_rva))):
        mod_off = ml_rva + 4 + mi * 108
        struct.pack_into("<Q", img, mod_off + 0, mb)
        struct.pack_into("<I", img, mod_off + 8, msz)
        struct.pack_into("<I", img, mod_off + 20, nr_name)

    img[name_ex_rva:name_ex_rva + len(name_ex_bin)] = name_ex_bin
    img[name_dll_rva:name_dll_rva + len(name_dll_bin)] = name_dll_bin

    # Memory64List header + packed contiguous payloads from base_rva:
    struct.pack_into("<QQ", img, m64_rva, 2, base_rva)
    struct.pack_into("<QQ", img, m64_rva + 16, EXE_B, len(exe_blob))
    struct.pack_into("<QQ", img, m64_rva + 32, ST1, len(stack1_blob))
    img[base_rva:base_rva + len(exe_blob)] = exe_blob
    img[base_rva + len(exe_blob):base_rva + len(exe_blob) + len(stack1_blob)] = stack1_blob

    # ThreadList (3 entries): stack 1 has Stack.Rva=0 (in Memory64List); stack 2 uses ThreadList Stack.Rva !=0; thread 3 has size 0 descriptor.
    struct.pack_into("<I", img, tl_rva, 3)
    thr_specs_bin = [
        (1756, teb1, ST1, len(stack1_blob), 0),
        (2004, 0x7FF800020000, ST2, len(st2_blob), st2_file_rva),
        (3333, 0x7FF800030000, 0, 0, 0),
    ]
    for i, (tid_v, teb_v, ss_v, ssz_v, srva_v) in enumerate(thr_specs_bin):
        t_off = tl_rva + 4 + i * 48
        struct.pack_into("<IIIIQQIIII", img, t_off, tid_v, 0, 0, 0, teb_v, ss_v, ssz_v, srva_v, ctx_size, ctx_rvas[i])
        cb = bytearray(ctx_size)
        struct.pack_into("<I", cb, CONTEXT_REQUIRED_OFFSETS["CtxFlags"], 0x10005F)
        struct.pack_into("<I", cb, CONTEXT_REQUIRED_OFFSETS["EFlags"], 0x202)
        rip_v, rsp_v = _get_selftest_rip_rsp(i, sp1_top_va, ST2 + 0x100, EXE_B, DLL_B)
        struct.pack_into("<Q", cb, CONTEXT_REQUIRED_OFFSETS["RSP"], rsp_v)
        struct.pack_into("<Q", cb, CONTEXT_REQUIRED_OFFSETS["RIP"], rip_v)
        img[ctx_rvas[i]:ctx_rvas[i] + ctx_size] = cb

    img[st2_file_rva:st2_file_rva + len(st2_blob)] = st2_blob

    # MINIDUMP_EXCEPTION_STREAM (type 6): ThreadId at +0, ExceptionCode at +8, ExceptionAddress at +24:
    struct.pack_into("<I", img, es_rva + 0, 2004)
    struct.pack_into("<I", img, es_rva + 8, 0xC000001D)
    struct.pack_into("<Q", img, es_rva + 24, DLL_B + 0x2020)
    struct.pack_into("<II", img, es_rva + 160, ctx_size, ctx_rvas[1])  # ThreadContext location descriptor -> thread2 context

    path.write_bytes(bytes(img))
    return {"EXE_B": EXE_B, "DLL_B": DLL_B, "T1_TID": 1756, "T2_TID": 2004, "T3_TID": 3333, "RSP1": sp1_top_va}


def _expect_raises(exc_cls: Any, fn: Any) -> bool:
    try:
        fn()
    except exc_cls:
        return True
    except Exception:
        return False
    return False


def run_self_test() -> dict[str, Any]:
    """Run deterministic stdlib self-tests (can run from any CWD without touching processes or cases)."""
    checks: list[tuple[str, Any]] = [

        ("context_offsets_exact_set", lambda: dr_exec_zero_plan()["context_offsets"] == CONTEXT_REQUIRED_OFFSETS and all(
            dr_exec_zero_plan()["context_offsets"][k] == v for k, v in (
                ("CtxFlags", 0x30), ("EFlags", 0x44), ("Dr0", 0x48), ("Dr1", 0x50), ("Dr2", 0x58),
                ("Dr3", 0x60), ("Dr6", 0x68), ("Dr7", 0x70), ("RSP", 0x98), ("RIP", 0xF8),
            )
        )),
        ("context_flags_0x00100011_no_xstate", lambda:
            dr_exec_zero_plan(1)["context_flags"] == 0x00100011
            and not bool(dr_exec_zero_plan(1)["context_flags"] & 0x40)
            and dr_exec_zero_plan(1)["context_flags_has_xstate"] is False),
        ("open_thread_access_exact_bitwise_or_0x5a", lambda:
            dr_exec_zero_plan(1)["open_thread_access"] == (0x0002 | 0x0008 | 0x0010 | 0x0040)
            and dr_exec_zero_plan(1)["open_thread_access"] == 0x005A),
        ("dr7_clear_and_rwlen_masks_per_slot", lambda: all(
            dr_exec_zero_plan(s)["clear_mask"] == ((0x3 << (2 * s)) | (0xF << (16 + 4 * s))) for s in range(4)
        )),
        ("dr7_dr1_0x400_input_yields_0x404", lambda: dr_exec_zero_plan(1)["dr7"] == 0x404 and dr_exec_zero_plan(1, dr7_in=0x400)["dr7_hex"] == "0x404"),
        ("dr6_match_mask_and_sticky_dr6_handling", lambda: all(
            dr_exec_zero_plan(s)["DR6"]["match_mask"] == (1 << s)
            and dr_exec_zero_plan(s)["dr6_match_mask"] == (1 << s)
            and dr6_slot_hit(0xFFFF0FF0 | (1 << s), s) is True
            and dr6_slot_hit(0xFFFF0FF0, s) is False
            for s in range(4)
        )),
        ("unrelated_dr7_slot_fields_never_altered", lambda: all(
            _other_slot_fields_preserved(s) for s in range(4)
        )),
        ("slot_validation_rejects_out_of_range_and_bool", lambda:
            _expect_raises(ValueError, lambda: dr_exec_zero_plan(4))
            and _expect_raises(ValueError, lambda: dr_exec_zero_plan(-1))
            and _expect_raises(ValueError, lambda: dr_exec_zero_plan(True))),
        ("noncanonical_target_va_rejected", lambda:
            _expect_raises(ValueError, lambda: dr_exec_zero_plan(1, target_va=(1 << 48)))
            and _expect_raises(ValueError, lambda: dr_exec_zero_plan(1, target_va=-1))),
        ("canonical_boundary_accepted", lambda:
            dr_exec_zero_plan(0, target_va=0x00007FFFFFFFFFFF)["target_canonical"] is True
            and dr_exec_zero_plan(3, target_va=0xFFFF800000000000)["target_canonical"] is True),

        ("hook_rejects_manual_push_below_rsp", lambda:
            _expect_raises(ValueError, lambda: plan_native_step_hook(5, push_below_rsp_emulation=True))
            and True),
        ("hook_orig_len_bounds_enforced", lambda: all(
            _expect_raises(ValueError, lambda v=v: plan_native_step_hook(v)) for v in (0, -1, 9, 100, True, "5", None)
        ) and all(plan_native_step_hook(ok_n)["ok"] for ok_n in range(1, 9))),
        ("hook_resume_exact_site_not_saved_minus_1_by_default", lambda:
            plan_native_step_hook(5, site_va=0x140010000, saved_rip=0x140010001)["resume_rip"] == 0x140010000
            and plan_native_step_hook(5, saved_rip=0x140010001)["resume_rip"] is None
            and plan_native_step_hook(5, saved_rip=0x140010001)["resume_rip_policy"] == "exact_site_address_formula"),
        ("hook_explicit_opt_in_saved_rip_minus_1", lambda:
            plan_native_step_hook(5, saved_rip=0x140010001, use_saved_rip_minus_1=True)["resume_rip"] == 0x140010000
            and _expect_raises(ValueError, lambda: plan_native_step_hook(5, use_saved_rip_minus_1=True))
            and _expect_raises(ValueError, lambda: plan_native_step_hook(5, site_va=0x1000, saved_rip=0x1001, use_saved_rip_minus_1=True))),
        ("hook_plan_cc_rearm_and_ring_constants", lambda:
            plan_native_step_hook(2)["site_patch"]["rearm_write_width_on_db_bytes"] == 1
            and plan_native_step_hook(2)["site_patch"]["rearm_byte_value_on_db"] == "0xcc"
            and plan_native_step_hook(2)["rehook_on_db_byte_count"] == 1
            and plan_native_step_hook(2)["restore_in_bp"]["length_bytes_to_restore"] == 2
            and plan_native_step_hook(2)["ring"]["total_bytes"] == 0x100040
            and plan_native_step_hook(2)["ring"]["total_bytes"] == 32768 * 32 + 64
            and plan_native_step_hook(2)["ring"]["total_bytes_hex"] == "0x100040"),

        ("ring_selection_nonwrap_and_zero_total", lambda:
            chronological_ring_selection(0, 4, ["a", "b", "c", "d"]) == []
            and chronological_ring_selection(3, 5, [0, 1, 2, 9, 9]) == [0, 1, 2]),
        ("ring_selection_wrap_boundaries", lambda:
            chronological_ring_selection(4, 4, ["a", "b", "c", "d"]) == ["a", "b", "c", "d"]
            and chronological_ring_selection(5, 4, ["e4", "e1", "e2", "e3"]) == ["e1", "e2", "e3", "e4"]
            and chronological_ring_selection(9, 4, ["s3", "s0", "s1", "s2"]) == ["s0", "s1", "s2", "s3"]
            and chronological_ring_selection(100, 4, ["x0", "x1", "x2", "x3"]) == ["x0", "x1", "x2", "x3"]
            and _verify_ring_against_cyclic_reference_writes()),
        ("ring_selection_bounds_rejections", lambda:
            _expect_raises(ValueError, lambda: chronological_ring_selection(-1, 4, [1, 2, 3, 4]))
            and _expect_raises(ValueError, lambda: chronological_ring_selection(1, 2, [1]))
            and _expect_raises(ValueError, lambda: chronological_ring_selection(1, 2, [1, 2, 3]))
            and _expect_raises(ValueError, lambda: chronological_ring_selection(True, 4, [1, 2, 3, 4]))
            and _expect_raises(ValueError, lambda: chronological_ring_selection(1, 0, []))),
        ("trace_ring_model_byte_array_wrap_clean", lambda:
            _check_trace_ring_model_wrap()),
        ("trace_ring_full_cap_sizes_and_consistency", lambda:
            TraceRingModel().size == 0x100040 and TraceRingModel().size == 32768 * 32 + 64
            and TraceRingModel().size_bytes == 0x100040 and TraceRingModel().total_bytes == 0x100040),

        ("simulate_below_rsp_manual_push_overridden_vs_control", lambda: (
            (sb := simulate_veh_below_rsp_push_overwrite(0x7FF800010000, 0x1401234, [(-0x20, 0)]))["fake_return_survived_to_cpu_ret"] is False
            and sb["cpu_ret_target_rip"] != 0x1401234 and sb["rsp_after_ret"] == sb["old_saved_rsp"]
            and simulate_veh_below_rsp_push_overwrite(0x7FF800010000, 0x1401234, [(-0x40, -0x10)])["fake_return_survived_to_cpu_ret"] is True
            and simulate_veh_below_rsp_push_overwrite(0x7FF800010000, 0x1401234, [(-0x10, 0)])["value_at_new_rsp_after_epilogues"] != 0x1401234
        )),

        ("simulate_native_restore_tf_30_straight_calls_exact_stack", lambda: (
            (r30 := simulate_native_passthrough_calls(trials=30))["child_call_event_count"] == 30
            and r30["all_observed_top_qwords_equal_site_plus_orig_len"] is True
            and r30["identical_post_rsp_across_all_child_events"] is True
            and r30["caller_return_qword_at_own_rsp_untouched"] is True
            and r30["all_child_ret_popped_to_next_rip_at_original_rsp"] is True
        )),
        ("simulate_native_bisect_failure_inside_kth_child_subtree", lambda: (
            (rf := simulate_native_passthrough_calls(trials=30, fail_at_call_1based=30))["child_call_event_count"] == 30
            and rf["known_next_unconditional_body_site_absent"] is True
            and rf["clean_prior_iterations_verified_returned_to_outer_loop"] == 29
            and rf["failure_payload"]["thread_parked_before_zero_page_fault"] is True
            and rf["failure_payload"]["bundle_non_null_and_matches_ring_tot_written_inline"] is True
        )),
        ("pure_ring_bisection_helper_entry_vs_return_interpretation", lambda:
            analyze_ring_bisection(
                [{"site_rva": 0x100, "post_rsp": 0x9000}] * 30 + [{"site_rva": 0x100, "post_rsp": 0x9000}] * 0,
                0x100, 0x200, expected_loop_calls=30,
            )["minimum_suspect_child_call_1based_when_entry_events"] == 30
            and analyze_ring_bisection(
                [{"site_rva": 0x100}] * 2 + [{"site_rva": 0x200}], 0x100, 0x200, expected_loop_calls=5,
            )["cleanly_completed_iterations_lower_bound_proven"] == 2),

        ("parse_tid_hex_vs_decimal_string_rules", lambda:
            parse_tid_value("0x6dc") == 1756 and parse_tid_value("1756") == 1756 and parse_tid_value(1756) == 1756
            and parse_tid_value("1756") != int("1756", 16) and parse_tid_value(None) is None
            and _expect_raises(ValueError, lambda: parse_tid_value("0x100000000"))),
        ("locate_zero_rip_threads_pure_ranking_filtering_immutability", lambda:
            _check_pure_thread_ranking()),
        ("msvc_col_5i_index3_type_desc_offset", lambda:
            _check_col_unpack()),
        ("minidump_offline_wrapper_found_and_absent_paths", lambda:
            _check_minidump_selftest()),
    ]

    passed_names: list[str] = []
    failures_list: list[dict[str, str]] = []
    for name, fn in checks:
        try:
            if bool(fn()):
                passed_names.append(name)
            else:
                failures_list.append({"name": name, "error": "assertion predicate returned false"})
        except Exception as exc:
            failures_list.append({"name": name, "error": f"{type(exc).__name__}: {exc}"})

    ok_total = not failures_list and len(passed_names) == len(checks)
    return {
        "status": "pass" if ok_total else "fail",
        "count": len(checks),
        "passed": len(passed_names),
        "failed": len(failures_list),
        "failures": failures_list,
        "tests": [c[0] for c in checks],
    }


def _verify_ring_against_cyclic_reference_writes() -> bool:
    pairs = ((0, 5), (1, 5), (4, 5), (5, 5), (6, 5), (14, 5), (15, 5), (16, 5), (57, 5), (0, 1), (40, 1), (0, 3), (21, 3))
    for tot_n, cap_n in pairs:
        phys: list[int | None] = [None] * cap_n
        for write_i in range(tot_n):
            phys[write_i % cap_n] = write_i
        chosen = chronological_ring_selection(tot_n, cap_n, phys)
        start_seq = 0 if tot_n < cap_n else (tot_n - cap_n)
        wanted_seq = list(range(start_seq, tot_n))
        if chosen != wanted_seq:
            return False
    return True


def _other_slot_fields_preserved(s: int) -> bool:
    old_in = (0xFEDCBA9876543210 | s) & 0xFFFFFFFFFFFFFFFF
    plan = dr_exec_zero_plan(s, dr7_in=old_in)
    new_dr7 = dr7_for_slot_local_exec(old_in, s)
    my_expected = ((old_in & ~plan["clear_mask"]) | (1 << (2 * s))) & 0xFFFFFFFFFFFFFFFF
    # Mask covering all OTHER 3 slots' enable pairs and RW/LEN fields:
    mutable_other_mask = 0
    for other_s in range(4):
        if other_s != s:
            mutable_other_mask |= (0x3 << (2 * other_s)) | (0xF << (16 + 4 * other_s))
    # Old_L: check also neither upper field touching nor target slot's OTHER bits below 16 remain changed except our L(s) and G(s):
    slot_s_clear_mask = (0x3 << (2 * s)) | (0xF << (16 + 4 * s))
    old_bits_kept_mask = (~(mutable_other_mask | slot_s_clear_mask)) & 0xFFFFFFFFFFFFFFFF
    return (
        plan["dr7"] == my_expected
        and (new_dr7 & mutable_other_mask) == (old_in & mutable_other_mask)
        and (new_dr7 & old_bits_kept_mask) == (old_in & old_bits_kept_mask)
        and (new_dr7 & (1 << (2 * s))) == (1 << (2 * s))
        and (new_dr7 & (0x2 << (2 * s))) == 0  # G(s) remains zero
        and (new_dr7 & (0xF << (16 + 4 * s))) == 0  # RWs/LENs zeroed (00 execute, 00 length 1)
    )


def _check_trace_ring_model_wrap() -> bool:
    m = TraceRingModel(capacity=8)
    if m.size != 64 + 8 * 32:
        return False
    snap0 = read_trace_ring(m.buf)
    if snap0["entries"] != [] or snap0["tot"] != 0:
        return False
    ref_items = []
    for i in range(23):  # 23 appends wrap 8-slot capacity nearly 3 times over
        m.append(1000 + i, KIND_CALL_DIRECT, 0x140000000 + i * 8, 0x7FF000000000 - i * 16, owner_tid32=1756 + (i % 3))
        ref_items.append((1000 + i, KIND_CALL_DIRECT, 0x140000000 + i * 8, 0x7FF000000000 - i * 16))
    out = read_trace_ring(m.buf)
    expected_tail = ref_items[-8:]
    return (
        out["tot"] == 23 and out["next_slot"] == 7 and out["count_live"] == 8
        and list(out["entries"]) == expected_tail
        and len(m.buf) == m.size_bytes
    )


def _check_pure_thread_ranking() -> bool:
    source = [
        {"tid": 4444, "rip": 0x180001234, "rsp": 0x7FF700100000, "symbol": "helper_log.dll+0x1234"},
        {"tid": 3000, "rip": 0, "rsp": 0, "symbol": "0"},
        {"tid": 1756, "rip": "0x0", "rsp": 0x7FF700001000, "symbol": "0"},
        {"tid": 2000, "rip": 0x140001000, "rsp": 0x7FF700200000, "symbol": "app.exe+0x1000"},
    ]
    snapshot_copy = [dict(r) for r in source]
    res = locate_zero_rip_threads(source, init_begin_tid="0x6dc")
    res_uninit = locate_zero_rip_threads(source)  # without init tid, candidate with non-null readable user RSP wins over null RSP
    return (
        source == snapshot_copy
        and [r["tid"] for r in res] == [1756, 3000]
        and all(r["rip"] == 0 for r in res)
        and res[0]["score"] > res[1]["score"]
        and "matches_init_begin_tid" in res[0]["reasons"]
        and [r["tid"] for r in res_uninit][0] == 1756
    )


def _check_col_unpack() -> bool:
    raw20 = struct.pack("<5I", 1, 0x20, 0, 0x7000, 0x9000)
    inf = unpack_msvc_col_fields(raw20, image_base=0x180000000)
    bad_sig = struct.pack("<5I", 99, 0, 0, 0x7000, 0)
    sig0 = struct.pack("<5I", 0, 0, 0, 0x7000, 0)
    ok_sig0 = unpack_msvc_col_fields(sig0)
    refused = (
        _expect_raises(ValueError, lambda: unpack_msvc_col_fields(raw20[:12]))
        and unpack_msvc_col_fields(raw20, image_base=0x180000000, require_x64_sig=True)["p_type_descriptor_rva"] == 0x7000
        and _expect_raises(ValueError, lambda: unpack_msvc_col_fields(sig0, require_x64_sig=True))
        and _expect_raises(ValueError, lambda: unpack_msvc_col_fields(bad_sig, require_x64_sig=True))
    )
    return (
        inf["p_type_descriptor_rva"] == 0x7000 and inf["p_type_descriptor_field_index"] == 3
        and inf["type_descriptor_name_string_va_int"] == 0x180000000 + 0x7000 + 0x10
        and inf["type_descriptor_name_offset_from_td_decimal"] == 16
        and inf["p_class_hierarchy_descriptor_rva"] == 0x9000
        and ok_sig0["signature_valid_col_range_0_or_1"] is True
        and unpack_msvc_col_fields(bad_sig)["signature_valid_col_range_0_or_1"] is False
        and refused
    )


def _check_minidump_selftest() -> bool:
    with tempfile.TemporaryDirectory(prefix="rnhk_selftest_") as td:
        p1 = Path(td) / "synthetic-midstall.dmp"
        info = _build_selftest_minidump_file(p1)
        d1 = diagnose_minidump_dump(p1, init_begin_tid="0x6dc")
        ok1 = (
            d1["ok"] is True and d1["module_count"] == 2 and d1["thread_count"] == 3
            and d1["zero_rip_count"] == 2 and d1["zero_rip_tids"][0] == 1756
            and d1["zero_rip_tids"] == [1756, 3333]
            and d1["has_crashhandler_misattribution_warning"] is True
            and any("0xC000001D" in w or "C000001D" in w.upper() or "int3" in w for w in d1["warnings"])
            and d1["zero_rip_candidates_ranked"][0]["top_qwords_at_rsp"][0]["value_hex"] == hex(info["EXE_B"] + 0x1234)
            and d1["exception_stream"]["thread_id"] == 2004
        )
        # Patch thread 1 CONTEXT RIP in a fresh fixture file from 0 to nonzero to prove zero-RIP filter true negative:
        p2 = Path(td) / "no-zero-rip.dmp"
        _build_selftest_minidump_file(p2)
        Mdr = _load_minidump_reader_class()
        with Mdr(str(p2)) as dr:
            t_first = dr.threads[0]
            crva_first = int(t_first["ctx_rva"])
        with p2.open("r+b") as fh:
            fh.seek(crva_first + CONTEXT_REQUIRED_OFFSETS["RIP"])
            fh.write(struct.pack("<Q", info["EXE_B"] + 0x500))
        d2 = diagnose_minidump_dump(p2)
        ok2 = (
            d2["zero_rip_count"] == 1 and d2["zero_rip_tids"] == [3333] and d2["has_crashhandler_misattribution_warning"] is True and d2["thread_count"] == 3
            and d2["zero_rip_count"] != 0  # thread 1 removal dropped init thread, leaves thread 3 (3333) as remaining zero-RIP
        )
        # Now patch ALL zero-RIP threads (t1) so remaining count check explicit -> create third file where all ThreadList RIPs nonzero:
        p3 = Path(td) / "all-nonzero.dmp"
        _build_selftest_minidump_file(p3)
        with Mdr(str(p3)) as dr:
            crvas_all = [(int(t["ctx_rva"])) for t in dr.threads]
        ctx_bytes_new = {}
        with p3.open("rb") as fh:
            for c_rva in crvas_all:
                fh.seek(c_rva)
                ctx_bytes_new[c_rva] = bytearray(fh.read(0x4D0))
        with p3.open("r+b") as fh:
            for c_rva, cb_buf in ctx_bytes_new.items():
                struct.pack_into("<Q", cb_buf, CONTEXT_REQUIRED_OFFSETS["RIP"], info["EXE_B"] + 0x333)
                fh.seek(c_rva)
                fh.write(cb_buf)
        d3 = diagnose_minidump_dump(p3)
        ok3 = (d3["zero_rip_count"] == 0 and d3["zero_rip_tids"] == [] and d3["has_crashhandler_misattribution_warning"] is False)
        return bool(ok1 and ok2 and ok3)


def _cli_parse_int(val: str) -> int:
    return int(val, 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="Run deterministic offline stdlib self-tests and exit 0/1")
    ap.add_argument("--dump", default=None, metavar="PATH", help="Offline minidump path diagnosis (ThreadList RIP==0 search; never touches live processes)")
    ap.add_argument("--json", action="store_true", help="JSON output (default for every non-self-test mode as well)")
    ap.add_argument("--init-tid", "--init-begin-tid", dest="init_tid", default=None, help="Initiator TID from loader/init log (decimal or 0x-hex; e.g. 0x6dc or 1756)")
    ap.add_argument("--plan-dr0-zero", action="store_true", help="Print dry-run DR0=VA (default VA=0) hardware exec bp plan JSON (default --slot 0)")
    ap.add_argument("--plan-zero", action="store_true", help="Print dry-run DRs=VA (default VA=0, DRn=Dr) hardware exec bp plan JSON (default --slot 1 = DR1)")
    ap.add_argument("--slot", type=_cli_parse_int, default=None, help="DR hardware breakpoint slot 0..3 (validates range)")
    ap.add_argument("--dr7", type=_cli_parse_int, default=None, help="Monotonic sample input DR7 integer (hex 0x... accepted; default 0x400 preserves bit 10 -> DR1 plan 0x404)")
    ap.add_argument("--target-va", type=_cli_parse_int, default=0, help="Target linear VA for hardware execute breakpoint (default 0)")
    ap.add_argument("--hook-spec", type=_cli_parse_int, default=None, metavar="ORIG_LEN", help="Validate orig_len in 1..8 and print native restore+TF hook plan")
    ap.add_argument("--push-below-rsp", "--push-below-rsp-emulation", dest="push_below_rsp", action="store_true", help="Request manual below-RSP emulation (expected: rejected with exit code 2 and JSON explanation)")
    ap.add_argument("--site-va", type=_cli_parse_int, default=None, help="Explicit instrumented instruction start VA for hook plan")
    ap.add_argument("--saved-rip", type=_cli_parse_int, default=None, help="Saved context RIP for optional calculation crossref")
    ap.add_argument("--rip-minus-1", dest="use_saved_rip_minus_1", action="store_true", help="Explicit opt-in site = saved_rip - 1 (not default)")
    args = ap.parse_args(argv)

    if args.self_test:
        res = run_self_test()
        # Single-line compact JSON so outer workflow test runners parse the line reliably.
        print(json.dumps(res, separators=(",", ":"), ensure_ascii=False))
        return 0 if res["status"] == "pass" else 1

    if args.plan_dr0_zero and args.plan_zero:
        out_both = {"ok": False, "error": "--plan-dr0-zero and --plan-zero are mutually exclusive; pass only one (or specify --slot with --plan-zero)"}
        print(json.dumps(out_both, indent=2))
        return 2

    modes_count = sum(1 for b in (args.dump is not None, args.plan_dr0_zero or args.plan_zero, args.hook_spec is not None) if b)
    if modes_count == 0:
        ap.print_help(sys.stderr)
        return 2

    try:
        if args.dump is not None:
            if modes_count != 1:
                return _print_error_json("--dump cannot be combined with --plan-* or --hook-spec modes")
            dout = diagnose_minidump_dump(args.dump, init_begin_tid=args.init_tid)
            print(json.dumps(dout, indent=2, ensure_ascii=False))
            return 0

        if modes_count == 2:
            slot_for_s = args.slot if args.slot is not None else (0 if args.plan_dr0_zero else 1)
            p_dr = dr_exec_zero_plan(slot=slot_for_s, dr7_in=(args.dr7 if args.dr7 is not None else 0x400), target_va=args.target_va)
            p_hk = plan_native_step_hook(
                args.hook_spec, push_below_rsp_emulation=args.push_below_rsp,
                site_va=args.site_va, saved_rip=args.saved_rip, use_saved_rip_minus_1=args.use_saved_rip_minus_1,
            )
            print(json.dumps({"ok": True, "dr_exec_zero_plan": p_dr, "native_step_hook_plan": p_hk}, indent=2, ensure_ascii=False))
            return 0

        if args.plan_dr0_zero or args.plan_zero:
            def_slot = 0 if args.plan_dr0_zero else 1
            use_slot = args.slot if args.slot is not None else def_slot
            dplan = dr_exec_zero_plan(slot=use_slot, dr7_in=(args.dr7 if args.dr7 is not None else 0x400), target_va=args.target_va)
            print(json.dumps(dplan, indent=2, ensure_ascii=False))
            return 0

        hplan = plan_native_step_hook(
            args.hook_spec, push_below_rsp_emulation=args.push_below_rsp,
            site_va=args.site_va, saved_rip=args.saved_rip, use_saved_rip_minus_1=args.use_saved_rip_minus_1,
        )
        print(json.dumps(hplan, indent=2, ensure_ascii=False))
        return 0
    except (ValueError, OSError, KeyError, IndexError, struct.error) as exc:
        return _print_error_json(str(exc), status_ok_false=True)


def _print_error_json(message: str, status_ok_false: bool = True) -> int:
    del status_ok_false
    print(json.dumps({"ok": False, "error": str(message), "rejected": True}, indent=2, ensure_ascii=False))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
