#!/usr/bin/env python3
"""Offline branch/Jcc target and RET epilogue safety auditor (read-only; stdlib core + optional Capstone).

Models raw-byte RET scanners such as Blood's `flag_ret` (first byte `0xC3` found in `[site+6, site+0x200)`),
computes skipped epilogue stack-unwind bytes when an emulator jumps context.RIP straight to a later `ret`
opcode without executing `add rsp`/`pop` epilogue unwinds, verifies Blood `branch_hook` explicit targets,
and models unknown-CC predictable-fallthrough Jcc and NULL-pointer guard risks plus JCC triangulation.

Coordinate discipline:
  - Public `byte0_rva`, `site_rva`, `target_rva`, `segment_start_rva` are RVAs (addresses relative to module image base).
  - Capstone decodes with virtual addresses set to `byte0_rva + off` so `ins.address` is an RVA and
    `ins_off = ins.address - byte0_rva` is the exact buffer byte index. Internal streams store `(off, ins)` pairs.

Never executes target code on host, launches target processes, touches VMs/leases/snapshots, or writes input files.
"""
from __future__ import annotations

import argparse
import json
import mmap
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_BYTE0_RVA = 0x1000
FLAG_RET_START_DELTA = 6
FLAG_RET_END_DELTA = 0x200
DEFAULT_EPILOGUE_WINDOW = 32
MAX_EPILOGUE_WINDOW = 32
MAX_SINGLE_STACK_DELTA_SANE = 0x100000
MAX_CLEAN_TEXT_FILE_BYTES = 1 << 30

SHORT_POP_REG_NAMES = {
    0x58: "rax", 0x59: "rcx", 0x5A: "rdx", 0x5B: "rbx",
    0x5D: "rbp", 0x5E: "rsi", 0x5F: "rdi",
}
REX_POP_REG_NAMES = {
    0x58: "r8", 0x59: "r9", 0x5A: "r10", 0x5B: "r11",
    0x5D: "r13", 0x5E: "r14", 0x5F: "r15",
}
R64_NAMES = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
JCC_NAMES = (
    "jo", "jno", "jb", "jnb", "je", "jne", "jbe", "jnbe",
    "js", "jns", "jp", "jnp", "jl", "jnl", "jle", "jnle",
)

# Tuple cache holding `(capstone_module_or_None, meta_dict)`. Tests can monkeypatch `_CAPSTONE_CACHE`.
_CAPSTONE_CACHE: list[tuple[Any | None, dict[str, Any]]] = []


class CapstoneUnavailableError(RuntimeError):
    """Raised when caller explicitly requests Capstone (`use_capstone=True`) and it is unavailable."""


# ---------------------------------------------------------------------------
# Scalar validation and read helpers
# ---------------------------------------------------------------------------

def _check_u_int(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer (got {value!r})")
    return value


def _view8(buffer: Any) -> memoryview:
    if isinstance(buffer, (bytes, bytearray)):
        return memoryview(buffer).cast("B")
    if isinstance(buffer, memoryview):
        return buffer.cast("B")
    if isinstance(buffer, mmap.mmap):
        return memoryview(buffer).cast("B")
    raise TypeError(f"buffer must be bytes, bytearray, memoryview, or mmap; got {type(buffer).__name__}")


def _read_clean_buffer_file(path: Path, label: str = "clean-text") -> bytes:
    size = path.stat().st_size
    if size > MAX_CLEAN_TEXT_FILE_BYTES:
        raise ValueError(f"{label} file too large ({size} bytes > {MAX_CLEAN_TEXT_FILE_BYTES}); pass a clean .text section slice, not a memory dump")
    with path.open("rb") as fh:
        return fh.read(size)


# ---------------------------------------------------------------------------
# Optional Capstone loader (tries stdlib import, then local `.venv` site-packages)
# ---------------------------------------------------------------------------

def load_capstone(*, use_venv_fallback: bool = True) -> tuple[Any | None, dict[str, Any]]:
    """Return `(capstone_module_or_None, meta_dict)`. Never raises raw ImportError to callers."""
    if _CAPSTONE_CACHE:
        return _CAPSTONE_CACHE[0]
    notes: list[str] = []

    def _attempt() -> tuple[Any | None, str]:
        try:
            import capstone as cs  # type: ignore

            ver = str(getattr(cs, "__version__", "unknown"))
            if not hasattr(cs, "CS_ARCH_X86"):
                msg = f"importable capstone lacks CS_ARCH_X86 (version {ver})"
                notes.append(msg)
                return None, msg
            return cs, f"capstone {ver}"
        except Exception as exc:  # ImportError / DLL load errors in unrelated envs
            msg = f"{type(exc).__name__}: {exc}"
            notes.append(msg)
            return None, msg

    cs_mod, reason = _attempt()
    fallback_added: str | None = None
    if cs_mod is None and use_venv_fallback:
        search_roots = [TOOLS_DIR.parent]
        for ancestor in TOOLS_DIR.parents[1:4]:
            if ancestor not in search_roots:
                search_roots.append(ancestor)
        candidates: list[Path] = []
        for base_root in search_roots:
            candidates.append(base_root / ".venv" / "Lib" / "site-packages")
            candidates.append(base_root / ".venv" / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages")
        for site_dir in candidates:
            if site_dir.is_dir() and str(site_dir) not in sys.path:
                sys.path.append(str(site_dir))
                fallback_added = str(site_dir)
                cs_mod, reason = _attempt()
                if cs_mod is not None:
                    break

    meta = {
        "capstone_available": cs_mod is not None,
        "capstone_note": reason,
        "site_packages_appended_local_venv": fallback_added,
    }
    _CAPSTONE_CACHE.append((cs_mod, meta))
    return cs_mod, meta


def capstone_available() -> bool:
    mod, _ = load_capstone()
    return mod is not None


def _cs_disasm_linear(cs: Any, chunk: bytes, start_va: int, count: int = 512) -> list[Any]:
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    return list(md.disasm(chunk, start_va, count=count))


def _cs_one(cs: Any, chunk: bytes, start_va: int) -> Any | None:
    if not chunk:
        return None
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    return next(md.disasm(chunk, start_va, count=1), None)


def _capstone_field_kind_at_rel_offset(ins: Any, rel_off: int) -> str:
    try:
        enc = ins.encoding
    except Exception:
        return "opcode_or_modrm"
    if enc is not None:
        try:
            imm_off = int(getattr(enc, "imm_offset", 0) or 0)
            imm_sz = int(getattr(enc, "imm_size", 0) or 0)
            disp_off = int(getattr(enc, "disp_offset", 0) or 0)
            disp_sz = int(getattr(enc, "disp_size", 0) or 0)
            if imm_sz > 0 and imm_off <= rel_off < imm_off + imm_sz:
                return "immediate"
            if disp_sz > 0 and disp_off <= rel_off < disp_off + disp_sz:
                return "displacement"
        except Exception:
            return "opcode_or_modrm"
    return "opcode_or_modrm"


def _simple_insn_info(ins: Any) -> dict[str, Any]:
    return {
        "mnemonic": str(ins.mnemonic),
        "op_str": str(ins.op_str),
        "size": int(ins.size),
        "bytes_hex": bytes(ins.bytes).hex(),
    }


# ---------------------------------------------------------------------------
# Supported epilogue token templates (pure deterministic byte-level matchers)
# ---------------------------------------------------------------------------

def _token(kind: str, size: int, rsp_delta: int, detail: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    if kind.startswith("add_rsp"):
        op_class = "add_rsp"
    elif kind.startswith("sub_rsp"):
        op_class = "sub_rsp"
    elif kind.startswith("pop"):
        op_class = "pop"
    else:
        op_class = "reg_restore_mov"
    out: dict[str, Any] = {
        "kind": kind,
        "size": int(size),
        "rsp_delta": int(rsp_delta),  # forward RSP change executing this instruction: add_rsp>0, sub_rsp<0, pop=+8, mov reload=0
        "op_class": op_class,
        "detail": detail,
    }
    if extra:
        out.update(extra)
    return out


def match_epilogue_token_at(view: memoryview, off: int) -> dict[str, Any] | None:
    """Match one supported epilogue token starting at exact byte index `off`.

    Supported templates:
      - `add rsp, imm8`   `48 83 C4 xx` (size 4, RSP delta = signed imm8)
      - `add rsp, imm32`  `48 81 C4 <u32le i32>` (size 7, RSP delta = imm32 >= 0 within sanity cap)
      - `sub rsp, imm8`   `48 83 EC xx` (size 4, RSP delta = -sub_allocation)
      - `sub rsp, imm32`  `48 81 EC <u32le i32>` (size 7, RSP delta = -allocation_size; allocation >= 0)
      - register POP without RSP: `58..5B`, `5D..5F` (size 1, RSP delta +8)
      - REX-pop without `41 5C` restriction confusion: `41 58..5B`, `41 5D..5F` supported canonical set
        plus safe `41 5C` (`pop r12`, REX.B extends opcode register code to r12, not RSP; pop RSP requires
        no REX.B on byte 5C). We ONLY accept `41 5C` when executed via REX-B extended pop path below.
      - `mov reg64, [rsp + disp8]` reload (no RSP move):
        REX `0x48` or `0x4C`, `8B`, `(ModRM & 0xC7) == 0x44`, SIB `0x24`, disp8 -> size 5, RSP delta 0.
      - `mov reg64, [rsp + disp32]` reload (no RSP move):
        REX `0x48` or `0x4C`, `8B`, `(ModRM & 0xC7) == 0x84`, SIB `0x24`, disp32 -> size 8, RSP delta 0.

    Bare ESP-relative `83 C4 xx` (`add esp, ...`) is deliberately NEVER matched (zero-extends RSP to low 32 bits).
    REX byte `0x4C` on `83 C4` is never matched (REX.R=1 changes ModRM.reg opcode extension from ADD `/0` to CMP `/7`).
    """
    n = len(view)
    if off < 0 or off >= n:
        return None
    b0 = view[off]
    if b0 == 0x48 and off + 4 <= n and view[off + 1] == 0x83:
        modrm = view[off + 2]
        if modrm == 0xC4:
            signed_imm = int.from_bytes(bytes(view[off + 3 : off + 4]), "little", signed=True)
            # ADD r/m64, imm8 sign-extends imm8 into 64-bit addition; only non-negative stack-reclaim transfers count
            if 0 <= signed_imm <= 0x7F:
                return _token("add_rsp_imm8", 4, signed_imm, f"add rsp, {signed_imm:#x}", {"imm": signed_imm})
        elif modrm == 0xEC:
            sub_alloc_amt = int.from_bytes(bytes(view[off + 3 : off + 4]), "little", signed=True)  # SUB rsp, imm8 immediate is allocation amount; forward RSP changes by -imm
            if 0 <= sub_alloc_amt <= MAX_SINGLE_STACK_DELTA_SANE:
                return _token("sub_rsp_imm8", 4, -sub_alloc_amt, f"sub rsp, {sub_alloc_amt:#x}", {"imm": sub_alloc_amt})
    if b0 == 0x48 and off + 7 <= n and view[off + 1] == 0x81:
        modrm = view[off + 2]
        if modrm in (0xC4, 0xEC):
            imm32 = struct.unpack_from("<i", bytes(view[off + 3 : off + 7]))[0]
            if modrm == 0xC4 and 0 <= imm32 <= MAX_SINGLE_STACK_DELTA_SANE:
                return _token("add_rsp_imm32", 7, imm32, f"add rsp, {imm32:#x}", {"imm": imm32})
            if modrm == 0xEC and 0 <= imm32 <= MAX_SINGLE_STACK_DELTA_SANE:
                return _token("sub_rsp_imm32", 7, -imm32, f"sub rsp, {imm32:#x}", {"imm": imm32})
    if b0 in SHORT_POP_REG_NAMES:
        reg = SHORT_POP_REG_NAMES[b0]
        return _token("pop_r64", 1, 8, f"pop {reg}", {"reg": reg})
    if b0 == 0x41 and off + 2 <= n:
        b1 = view[off + 1]
        if b1 in REX_POP_REG_NAMES:
            reg = REX_POP_REG_NAMES[b1]
            return _token("pop_r64_rex", 2, 8, f"pop {reg}", {"reg": reg})
        if b1 == 0x5C:  # 41 5C = pop r12 (REX.B=1 extends r/m index 4 to r12; RSP is NOT popped)
            return _token("pop_r64_rex_r12", 2, 8, "pop r12", {"reg": "r12"})
    if b0 in (0x48, 0x4C) and off + 5 <= n and view[off + 1] == 0x8B and (view[off + 2] & 0xC7) == 0x44 and view[off + 3] == 0x24:
        reg_idx = ((view[off + 2] >> 3) & 7) + (8 if b0 == 0x4C else 0)
        disp8 = int.from_bytes(bytes(view[off + 4 : off + 5]), "little", signed=True)
        reg = R64_NAMES[reg_idx]
        return _token("mov_reg_rsp_disp8", 5, 0, f"mov {reg}, [rsp + {disp8:#x}]", {"reg": reg, "disp": disp8})
    if b0 in (0x48, 0x4C) and off + 8 <= n and view[off + 1] == 0x8B and (view[off + 2] & 0xC7) == 0x84 and view[off + 3] == 0x24:
        reg_idx = ((view[off + 2] >> 3) & 7) + (8 if b0 == 0x4C else 0)
        disp32 = struct.unpack_from("<i", bytes(view[off + 4 : off + 8]))[0]
        reg = R64_NAMES[reg_idx]
        return _token("mov_reg_rsp_disp32", 8, 0, f"mov {reg}, [rsp + {disp32:#x}]", {"reg": reg, "disp": disp32})
    return None


def summarize_token_chain(tokens: list[dict[str, Any]]) -> dict[str, Any]:
    add_bytes = sum(int(t["rsp_delta"]) for t in tokens if t["op_class"] == "add_rsp" and int(t["rsp_delta"]) > 0)
    sub_bytes = sum(-int(t["rsp_delta"]) for t in tokens if t["op_class"] == "sub_rsp" and int(t["rsp_delta"]) < 0)
    pop_bytes = sum(int(t["rsp_delta"]) for t in tokens if t["op_class"] == "pop")
    net_skipped = sum(int(t["rsp_delta"]) for t in tokens)
    return {
        "skipped_add_rsp_bytes": add_bytes,
        "skipped_pop_bytes": pop_bytes,
        "skipped_add_rsp_and_pops_sum": add_bytes + pop_bytes,
        "skipped_sub_rsp_bytes": sub_bytes,
        "skipped_sub_rsp_allocation_bytes": sub_bytes,
        "skipped_epilogue_stack_bytes": net_skipped,  # net RSP delta skipped by jumping directly to `ret`
        "skipped_net_rsp_delta": net_skipped,
        "chain_has_add_or_pop": bool(add_bytes or pop_bytes),
        "chain_instruction_count": len(tokens),
        "chain_byte_length": sum(int(t["size"]) for t in tokens),
    }


def _chain_score(tokens: list[dict[str, Any]]) -> tuple[int, int, int]:
    s = summarize_token_chain(tokens)
    return (s["skipped_epilogue_stack_bytes"], s["skipped_add_rsp_and_pops_sum"], s["chain_instruction_count"])


def match_epilogue_chain_stdlib(view: memoryview, ret_off: int, max_window: int = DEFAULT_EPILOGUE_WINDOW) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Deterministic pure-stdlib DP token tiling ending at exact `ret_off`.

    Each candidate chain is a gap-free sequence of supported tokens whose start offsets equal the exact
    cumulative sum of token sizes and whose last token ends at `ret_off`
    (`start + sum(sizes) == ret_off`). Chosen chain maximizes `skipped_epilogue_stack_bytes`.
    """
    window = max(1, min(int(max_window), MAX_EPILOGUE_WINDOW))
    lo_off = max(0, ret_off - window)
    best: dict[int, list[dict[str, Any]]] = {}
    for p in range(ret_off - 1, lo_off - 1, -1):
        cands: list[list[dict[str, Any]]] = []
        tok = match_epilogue_token_at(view, p)
        if tok is not None:
            end = p + int(tok["size"])
            if end == ret_off:
                cands.append([tok])
            elif end < ret_off and end in best:
                cands.append([tok, *best[end]])
        if cands:
            best[p] = max(cands, key=_chain_score)
    candidates = list(best.values())
    if not candidates:
        return [], {"method": "stdlib_epilogue_token_dp", "window_bytes": window, "complete_chain_candidates": 0}
    frame_candidates = [c for c in candidates if summarize_token_chain(c)["chain_has_add_or_pop"] or summarize_token_chain(c)["skipped_sub_rsp_bytes"] > 0]
    pool = frame_candidates if frame_candidates else candidates
    chosen = list(max(pool, key=_chain_score))
    return chosen, {"method": "stdlib_epilogue_token_dp", "window_bytes": window, "complete_chain_candidates": len(candidates)}


def _classify_capstone_epilogue_ins(ins: Any) -> dict[str, Any] | None:
    mname = str(ins.mnemonic).lower()
    ops_txt = str(ins.op_str)
    raw = bytes(ins.bytes)
    raw_view = memoryview(raw).cast("B")
    tok = match_epilogue_token_at(raw_view, 0)
    if tok is not None and tok["size"] == int(ins.size):
        out = dict(tok)
        out.update({"mnemonic": mname, "op_str": ops_txt, "bytes_hex": raw.hex()})
        return out
    # Rare compiler `sub rsp` encodings outside `48 83 EC`/`48 81 EC` already handled or stop honestly on unknown forms:
    # Also accept `movabs` etc never; support non-`0x48` stack-neutral `mov reg, [rsp+disp]` encodings if Pop-style:
    if mname == "sub" and ops_txt.split(",", 1)[0].strip().lower() == "rsp":
        _, _, imm_txt = ops_txt.partition(",")
        clean_tok = imm_txt.strip().split(" ", 1)[0]
        try:
            amount = int(clean_tok, 16) if clean_tok.lower().startswith("0x") else int(clean_tok, 10)
        except ValueError:
            return None
        if 0 <= amount <= MAX_SINGLE_STACK_DELTA_SANE:
            base = _token("sub_rsp_immparsed", len(raw), -amount, f"sub rsp, {ops_txt}", {"imm": amount})
            base.update({"mnemonic": mname, "op_str": ops_txt, "bytes_hex": raw.hex()})
            return base
    # Handle exact REX.W add rsp with capstone text mnemonic (`48 83 c4` was token-matched; non-Rex.w skipped intentionally):
    return None


def match_epilogue_chain_capstone(pairs: list[tuple[int, Any]], ret_idx: int, max_window: int = DEFAULT_EPILOGUE_WINDOW) -> tuple[list[dict[str, Any]], list[int], dict[str, Any]]:
    """Walk exact existing `(buffer_off, capstone_insn)` pairs immediately before `pairs[ret_idx]` backwards.

    Pairs are already verified contiguous in address/byte-offset adjacency by `_linear_stream_pairs`.
    Returns `(tokens, offsets, meta)` where `offsets[i]` is the exact buffer index where `tokens[i]` starts.
    """
    window = max(1, min(int(max_window), MAX_EPILOGUE_WINDOW))
    rev_tokens: list[dict[str, Any]] = []
    rev_offsets: list[int] = []
    span = 0
    p = ret_idx - 1
    window_limited = False
    stop_reason = "stream_start"
    while p >= 0:
        off_i, ins = pairs[p]
        next_off_expected = pairs[p + 1][0]
        if off_i + int(ins.size) != next_off_expected:
            stop_reason = "linear_off_adjacency_violation"
            break
        raw = bytes(ins.bytes)
        if raw and raw[0] == 0xCC:
            stop_reason = "cc_byte_on_chain"
            break
        new_span = span + int(ins.size)
        if new_span > window:
            window_limited = True
            stop_reason = "epilogue_window_byte_limit_reached"
            break
        tok = _classify_capstone_epilogue_ins(ins)
        if tok is None:
            stop_reason = f"non_epilogue_instruction_{mname_safe(ins)}"
            break
        rev_tokens.append(tok)
        rev_offsets.append(int(off_i))
        span = new_span
        p -= 1
    tok_list = list(reversed(rev_tokens))
    offsets_list = list(reversed(rev_offsets))
    # Final exact adjacency & terminal alignment check:
    previous_end: int | None = None
    exact_ok = True
    for tok_off, tok_v in zip(offsets_list, tok_list):
        if previous_end is not None and tok_off != previous_end:
            exact_ok = False
            break
        previous_end = tok_off + int(tok_v["size"])
    ret_off_local = int(pairs[ret_idx][0])
    if previous_end is not None and previous_end != ret_off_local:
        exact_ok = False
    if not tok_list and ret_off_local is not None:
        exact_ok = True  # empty epilogue before ret is exact (ends directly at ret)
    if not exact_ok:
        return [], [], {
            "method": "capstone_linear_exact_adjacency_rejected",
            "window_bytes": window,
            "stop_reason": stop_reason,
            "exact_adjacency_verified": False,
        }
    return tok_list, offsets_list, {
        "method": "capstone_linear_exact_adjacency",
        "window_bytes": window,
        "matched_token_count": len(tok_list),
        "window_byte_limit_reached": window_limited,
        "epilogue_chain_stops_at_non_unwind_body": not window_limited,
        "stop_reason": stop_reason,
        "exact_adjacency_verified": True,
    }


def mname_safe(ins: Any) -> str:
    return str(getattr(ins, "mnemonic", "unknown")).lower()


# ---------------------------------------------------------------------------
# JCC decoding and truth evaluation (pure stdlib; cross-checked with ReBranchConsensus)
# ---------------------------------------------------------------------------

def jcc_truth(nib: int, eflags: int) -> bool:
    if not isinstance(nib, int) or isinstance(nib, bool) or not (0 <= nib <= 15):
        raise ValueError(f"Jcc nibble must be 0..15 integer (got {nib!r})")
    _check_u_int(eflags, "eflags")
    cf = bool(eflags & 0x1)
    pf = bool(eflags & 0x4)
    zf = bool(eflags & 0x40)
    sf = bool(eflags & 0x80)
    of = bool(eflags & 0x800)
    table = (
        of, not of, cf, not cf, zf, not zf, cf or zf, (not cf) and (not zf),
        sf, not sf, pf, not pf, sf != of, sf == of, zf or (sf != of), (not zf) and (sf == of),
    )
    return table[nib]


def decode_jcc_bytes(jcc_bytes: bytes | bytearray | memoryview, branch_rva: int) -> dict[str, Any] | None:
    b = bytes(jcc_bytes)
    if len(b) == 2 and 0x70 <= b[0] <= 0x7F:
        rel8 = int.from_bytes(b[1:2], "little", signed=True)
        nib = b[0] & 0x0F
        return {
            "mnemonic": JCC_NAMES[nib], "nibble": nib, "byte_length": 2, "rel_disp": rel8,
            "branch_start_rva": int(branch_rva), "target_rva": int(branch_rva) + 2 + rel8,
            "fallthrough_rva": int(branch_rva) + 2,
        }
    if len(b) >= 6 and b[0] == 0x0F and 0x80 <= b[1] <= 0x8F:
        rel32 = struct.unpack_from("<i", b, 2)[0]
        nib = b[1] & 0x0F
        return {
            "mnemonic": JCC_NAMES[nib], "nibble": nib, "byte_length": 6, "rel_disp": rel32,
            "branch_start_rva": int(branch_rva), "target_rva": int(branch_rva) + 6 + rel32,
            "fallthrough_rva": int(branch_rva) + 6,
        }
    return None


def find_cc_run_info(view: memoryview, byte0_rva: int, rva: int) -> dict[str, Any]:
    off = rva - byte0_rva
    n = len(view)
    if off < 0 or off >= n or view[off] != 0xCC:
        return {"is_cc": False, "cc_run_start_rva": None, "cc_run_end_rva": None, "cc_run_length": 0}
    s = off
    while s > 0 and view[s - 1] == 0xCC:
        s -= 1
    e = off
    while e < n and view[e] == 0xCC:
        e += 1
    return {
        "is_cc": True,
        "cc_run_start_rva": int(byte0_rva) + s,
        "cc_run_start_hex": hex(int(byte0_rva) + s),
        "cc_run_end_rva": int(byte0_rva) + e,
        "cc_run_length": e - s,
        "run_reaches_buffer_end": e >= n,
    }


# ---------------------------------------------------------------------------
# Linear stream helper (Capstone) with strict exact-adjacency verification
# ---------------------------------------------------------------------------

def _linear_stream_pairs(
    cs: Any, view: memoryview, byte0_rva: int, start_off: int, target_off: int,
) -> tuple[list[tuple[int, Any]], str]:
    """Disassemble linearly from exact `start_off` returning contiguous non-CC `(off, ins)` pairs.

    Stops once it has cleanly disassembled an instruction starting at `target_off` OR an instruction
    whose byte span strictly contains `target_off` (plus 0 bytes required) so target status is resolved.
    Never restarts disassembly after an interior gap — gaps end the linear chain immediately.
    """
    n = len(view)
    if start_off < 0 or start_off >= n:
        return [], "start_off_outside_buffer"
    slice_hi = min(n, target_off + 64, start_off + 8192)
    if slice_hi <= start_off:
        return [], "empty_slice_start_to_buffer_end"
    span_instructions_bound = max(512, min(16384, int(slice_hi) - int(start_off)))
    raw = _cs_disasm_linear(cs, bytes(view[start_off:slice_hi]), int(byte0_rva) + start_off, count=span_instructions_bound)
    pairs: list[tuple[int, Any]] = []
    cursor_off = start_off
    for ins in raw:
        ins_off = int(ins.address) - int(byte0_rva)
        b = bytes(ins.bytes) if ins.bytes is not None else b""
        if ins_off != cursor_off:
            return pairs, "gap_or_address_jump_in_linear_disassembly"
        if not b or b[0] == 0xCC:
            return pairs, "encountered_byte_0xCC_before_target_resolved"
        if str(ins.mnemonic).startswith("."):
            return pairs, "encountered_invalid_or_directive_mnemonic"
        pairs.append((ins_off, ins))
        ins_size = int(ins.size)
        cursor_off = ins_off + ins_size
        if ins_off == target_off or cursor_off > target_off:
            break
    if not pairs:
        return pairs, "capstone_decoded_no_instruction_from_start"
    if cursor_off >= target_off:
        entity_status = "covers_or_starts_at_target"
    else:
        entity_status = "stopped_before_target_offset"
    return pairs, entity_status


def _classify_pairs_against_target(
    pairs: list[tuple[int, Any]], target_off: int,
) -> tuple[str, int | None, str | None]:
    """Return `(mode, index, field_kind)`:
      - `("exact", idx, None)` when `pairs[idx]` instruction starts at exact `target_off`
      - `("inside", idx, field_kind)` when target_off lies strictly inside `[off_i, off_i + size_i)` with `field_kind` in {immediate, displacement, opcode_or_modrm}
      - `("unreached", None, None)` when linear stream stopped cleanly before target.
    """
    for idx, (ins_off, ins) in enumerate(pairs):
        end_off = ins_off + int(ins.size)
        if ins_off == target_off:
            return "exact", idx, None
        if ins_off < target_off < end_off:
            rel = target_off - ins_off
            fkind = _capstone_field_kind_at_rel_offset(ins, rel)
            return "inside", idx, fkind
    return "unreached", None, None


def find_common_imm_embedding_stdlib(view: memoryview, target_off: int) -> dict[str, Any] | None:
    """Pure stdlib fixed-layout immediate enclosure detector (`movabs r64,imm64`, `mov r32,imm32`).

    Only flags when `target_off` byte falls strictly in offset indices `[2, 10)` of the 10-byte `48..4F B8..BF`
    MOVABS template or indices `[1, 5)` of the 5-byte `B8..BF` MOV r32 template, mapped back to exact start offset.
    """
    n = len(view)
    best: dict[str, Any] | None = None
    for back in range(2, min(10, target_off + 1)):
        s = target_off - back
        if s < 0 or s + 10 > n:
            continue
        rel = target_off - s
        b0, b1 = view[s], view[s + 1]
        if 0x48 <= b0 <= 0x4F and 0xB8 <= b1 <= 0xBF and 2 <= rel <= 9:
            cand = {"start_off": s, "byte_length": 10, "field_offset": 2, "field_kind": "immediate", "template": "movabs_r64_imm64"}
            if best is None or s < int(best["start_off"]):
                best = cand
    if best is not None:
        return best
    for back in range(1, min(5, target_off + 1)):
        s = target_off - back
        if s < 0 or s + 5 > n:
            continue
        rel = target_off - s
        if 0xB8 <= view[s] <= 0xBF and 1 <= rel <= 4:
            return {"start_off": s, "byte_length": 5, "field_offset": 1, "field_kind": "immediate", "template": "mov_r32_imm32"}
    return None


# ---------------------------------------------------------------------------
# Core branch-hook destination verifier
# ---------------------------------------------------------------------------

def _make_error_issue(code: str, message: str, aliases: Iterable[str] = (), **extra: Any) -> dict[str, Any]:
    row = {
        "code": code,
        "code_aliases": list(aliases),
        "severity": "error",
        "message": message,
    }
    row.update(extra)
    return row


def _linear_anchor_classify(cs_mod: Any, view: memoryview, byte0_rva: int, anchor_off: int, target_off: int) -> dict[str, Any]:
    """Disassemble at exact start_off via non-restarting contiguous linear stream and classify target boundary."""
    pairs, reason = _linear_stream_pairs(cs_mod, view, int(byte0_rva), int(anchor_off), int(target_off))
    mode, idx, fkind = _classify_pairs_against_target(pairs, int(target_off))
    target_insn_info = None
    enclosing_info = None
    if mode == "exact" and idx is not None and 0 <= int(idx) < len(pairs):
        target_insn_info = _simple_insn_info(pairs[int(idx)][1])
    elif mode == "inside" and idx is not None and 0 <= int(idx) < len(pairs):
        ins_off_e, ins_e = pairs[int(idx)]
        enclosing_info = {
            "rva": int(byte0_rva) + int(ins_off_e),
            "rva_hex": hex(int(byte0_rva) + int(ins_off_e)),
            "size": int(ins_e.size),
            "mnemonic": str(ins_e.mnemonic),
            "op_str": str(ins_e.op_str),
            "bytes_hex": bytes(ins_e.bytes).hex() if ins_e.bytes is not None else "",
            "byte_offset_of_target_inside_instruction": int(target_off) - int(ins_off_e),
        }
    return {
        "mode": mode,
        "idx": idx,
        "field_kind": fkind,
        "pair_count": len(pairs),
        "stop_reason": reason,
        "target_insn": target_insn_info,
        "enclosing_instruction": enclosing_info,
    }


def _populate_nonret_chain_boundary(
    cs_mod: Any,
    view: memoryview,
    byte0_rva: int,
    target_rva: int,
    off: int,
    result: dict[str, Any],
    issues: list[dict[str, Any]],
    site_rva: int | None,
    segment_start_rva: int | None,
) -> None:
    """Verify non-RET target is an exact instruction start on a contiguous non-restarting Capstone linear chain.

    Never proves boundary_ok merely by disassembling a fresh slice starting AT target (which always re-aligns mid-instruction byte starts).
    """
    n = len(view)

    if segment_start_rva is not None:
        seg_off = int(segment_start_rva) - int(byte0_rva)
        if seg_off < 0 or seg_off >= n:
            result["boundary_ok"] = False
            result["boundary_method"] = "explicit_segment_start_out_of_bounds_for_normal_target"
            issues.append(_make_error_issue(
                "TARGET_CHAIN_GAP_OR_UNDECODABLE",
                f"section segment_start_rva 0x{segment_start_rva:x} is outside clean buffer RVAs to prove target linear boundary.",
                ("SEGMENT_START_OUT_OF_BOUNDS", "TARGET_NOT_INSN_BOUNDARY"),
                target_instruction_start_exact=False,
            ))
            return
        if view[seg_off] == 0xCC:
            result["boundary_ok"] = False
            result["boundary_method"] = "explicit_segment_start_is_cc_for_normal_target"
            issues.append(_make_error_issue(
                "TARGET_CHAIN_GAP_OR_UNDECODABLE",
                f"segment_start_rva 0x{segment_start_rva:x} points on 0xCC CC byte, invalid linear decoder anchor.",
                ("SEGMENT_START_ON_CC", "TARGET_NOT_INSN_BOUNDARY"),
                target_instruction_start_exact=False,
            ))
            return
        cls_s = _linear_anchor_classify(cs_mod, view, byte0_rva, seg_off, off)
        result["linear_stream_stop_reason"] = cls_s["stop_reason"]
        result["segment_start_used_rva"] = int(segment_start_rva)
        if cls_s["mode"] == "exact" and cls_s["target_insn"] is not None:
            result.update({
                "boundary_ok": True, "boundary_verified": True, "target_instruction_start_exact": True,
                "boundary_method": "capstone_linear_chain_exact_segment_start",
                "linear_chain_anchor_rva": int(byte0_rva) + int(seg_off),
                "linear_chain_instruction_count_to_target": int(cls_s["idx"] or 0),
                "target_instruction": cls_s["target_insn"],
            })
        elif cls_s["mode"] == "inside":
            result.update({
                "boundary_ok": False, "boundary_verified": False, "target_instruction_start_exact": False,
                "boundary_method": "capstone_linear_chain_enclosed_in_instruction_explicit_segment",
                "enclosing_instruction": cls_s["enclosing_instruction"],
            })
            issues.append(_make_error_issue(
                "TARGET_INSIDE_INSTRUCTION_CHAIN",
                f"Linear chain from explicit segment_start_rva 0x{segment_start_rva:x} crosses or stops inside instruction before/at target RVA 0x{target_rva:x} ({cls_s['enclosing_instruction']}); refusing re-decoded slice at target as boundary proof.",
                ("TARGET_INSIDE_INSTRUCTION_CHAIN", "TARGET_BYTES_IN_OPERAND", "TARGET_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY"),
                enclosing_instruction=cls_s["enclosing_instruction"],
            ))
        else:
            result.update({
                "boundary_ok": False, "boundary_verified": False, "target_instruction_start_exact": False,
                "boundary_method": "capstone_explicit_segment_did_not_reach_normal_target_exactly",
            })
            issues.append(_make_error_issue(
                "TARGET_CHAIN_GAP_OR_UNDECODABLE",
                f"Linear chain from segment_start_rva 0x{segment_start_rva:x} did not reach target RVA 0x{target_rva:x} as next exact instruction boundary (stop={cls_s['stop_reason']}; never restart decode at target to fake boundary).",
                ("TARGET_NOT_INSN_BOUNDARY",),
            ))
        return

    # Automatic mode:
    # 1) Primary direct locus: contiguous post-CC end immediately after site_rva's CC run for forward targets.
    if site_rva is not None:
        soff = int(site_rva) - int(byte0_rva)
        if 0 <= soff < n and view[soff] == 0xCC:
            ccl = 0
            while soff + ccl < n and view[soff + ccl] == 0xCC and ccl < 256:
                ccl += 1
            q_off = soff + ccl
            if ccl > 0 and q_off < off:
                cls_main = _linear_anchor_classify(cs_mod, view, byte0_rva, q_off, off)
                if cls_main["mode"] == "exact" and cls_main["target_insn"] is not None:
                    result.update({
                        "boundary_ok": True, "boundary_verified": True, "target_instruction_start_exact": True,
                        "boundary_method": "capstone_linear_chain_exact_site_postcc_end",
                        "linear_chain_anchor_rva": int(byte0_rva) + int(q_off),
                        "linear_chain_instruction_count_to_target": int(cls_main["idx"] or 0),
                        "target_instruction": cls_main["target_insn"],
                    })
                    return
                if cls_main["mode"] == "inside":
                    result.update({
                        "boundary_ok": False, "boundary_verified": False, "target_instruction_start_exact": False,
                        "boundary_method": "capstone_linear_chain_enclosed_in_instruction_postcc_site_end",
                        "linear_chain_anchor_rva": int(byte0_rva) + int(q_off),
                        "linear_chain_instruction_count_to_target": int(cls_main["idx"] or 0),
                        "enclosing_instruction": cls_main["enclosing_instruction"],
                    })
                    issues.append(_make_error_issue(
                        "TARGET_INSIDE_INSTRUCTION_CHAIN",
                        f"Target RVA 0x{target_rva:x} lies INSIDE a {cls_main['enclosing_instruction']['size']}-byte instruction (`{cls_main['enclosing_instruction']['mnemonic']} {cls_main['enclosing_instruction']['op_str']}` at 0x{cls_main['enclosing_instruction']['rva_hex']}) along exact contiguous linear Capstone chain starting at post-CC site RVA 0x{int(byte0_rva) + q_off:x}; single-instruction decode at target had re-aligned mid-instruction and gave false boundary_ok.",
                        ("TARGET_INSIDE_INSTRUCTION_CHAIN", "TARGET_IN_OPERAND", "TARGET_BYTES_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY"),
                        chain_anchor_rva_hex=hex(int(byte0_rva) + int(q_off)),
                        enclosing_instruction=cls_main["enclosing_instruction"],
                    ))
                    return
                result["primary_site_end_chain_unreached_reason"] = cls_main["stop_reason"]

    # 2) Fallback exact non-CC linear anchor candidates in current non-CC region:
    anchor_notes: list[str] = []
    exact_picked: tuple[str, int, dict[str, Any]] | None = None
    inside_candidates: list[tuple[str, int, dict[str, Any]]] = []
    seen_a: set[int] = set()
    for lbl, a_off in _auto_noncc_anchor_candidates(view, off):
        a_i = int(a_off)
        if a_i < 0 or a_i > off or a_i >= n or view[a_i] == 0xCC or a_i in seen_a:
            continue
        seen_a.add(a_i)
        cls_a = _linear_anchor_classify(cs_mod, view, byte0_rva, a_i, off)
        if cls_a["mode"] == "exact" and cls_a["target_insn"] is not None:
            exact_picked = (str(lbl), a_i, cls_a)
            break
        if cls_a["mode"] == "inside":
            inside_candidates.append((str(lbl), a_i, cls_a))
        else:
            anchor_notes.append(f"{lbl}:unreached({cls_a['stop_reason']},ins={cls_a['pair_count']})")

    if exact_picked is not None:
        lbl, a_i, cls_p = exact_picked
        result.update({
            "boundary_ok": True, "boundary_verified": True, "target_instruction_start_exact": True,
            "boundary_method": f"capstone_linear_exact_noncc_basic_block_anchor ({lbl})",
            "linear_chain_anchor_rva": int(byte0_rva) + int(a_i),
            "linear_chain_instruction_count_to_target": int(cls_p["idx"] or 0),
            "target_instruction": cls_p["target_insn"],
        })
        if result.get("primary_site_end_chain_unreached_reason"):
            result["site_end_anchor_unreached_note"] = str(result["primary_site_end_chain_unreached_reason"])
        return

    if inside_candidates:
        ilbl, ia_off, icls = inside_candidates[0]
        result.update({
            "boundary_ok": False, "boundary_verified": False, "target_instruction_start_exact": False,
            "boundary_method": "capstone_linear_chain_target_inside_instruction_auto_anchor",
            "linear_chain_anchor_rva": int(byte0_rva) + int(ia_off),
            "enclosing_instruction": icls["enclosing_instruction"],
        })
        issues.append(_make_error_issue(
            "TARGET_INSIDE_INSTRUCTION_CHAIN",
            f"Target RVA 0x{target_rva:x} lands inside linear instruction chain from non-CC anchor `{ilbl}` at 0x{int(byte0_rva) + ia_off:x} ({icls['enclosing_instruction']}); capsule single-instruction decode at target is not boundary proof.",
            ("TARGET_INSIDE_INSTRUCTION_CHAIN", "TARGET_NOT_INSN_BOUNDARY"),
            chain_anchor_rva_hex=hex(int(byte0_rva) + int(ia_off)),
            enclosing_instruction=icls["enclosing_instruction"],
        ))
        return

    one_probe = _cs_one(cs_mod, bytes(view[off : min(n, off + 15)]), int(target_rva))
    one_probe_valid = bool(
        one_probe is not None and int(one_probe.size) >= 1 and int(one_probe.address) == int(target_rva)
        and not str(one_probe.mnemonic).startswith(".") and bytes(one_probe.bytes)[0] != 0xCC
    )
    result.update({
        "boundary_ok": False, "boundary_verified": False, "target_instruction_start_exact": False,
        "boundary_method": "capstone_linear_chain_gap_or_non_cc_target_not_reached_exactly",
        "local_target_alone_decodes_without_linear_chain_proof": bool(one_probe_valid),
    })
    if one_probe_valid and one_probe is not None:
        result["target_instruction_local_only_unverified_boundary"] = _simple_insn_info(one_probe)
    primary_code = "TARGET_CHAIN_GAP_OR_UNDECODABLE" if one_probe_valid else "TARGET_INVALID_INSTRUCTION"
    issues.append(_make_error_issue(
        primary_code,
        (
            f"No contiguous non-CC linear Capstone chain from post-CC site or local non-CC region anchors reaches target RVA 0x{target_rva:x} "
            f"as an exact instruction start without gap/stop (local single-insn decode at target alone={'valid_but_unproven_boundary' if one_probe_valid else 'INVALID (bytes do not decode to one clean instruction here)'}; "
            "pass explicit verified function/segment --segment-start-rva if entering from another control-flow edge)."
        ),
        ("TARGET_NOT_INSN_BOUNDARY", "TARGET_INVALID_INSN", "TARGET_CHAIN_GAP_OR_UNDECODABLE"),
        anchor_unreached_notes=anchor_notes[:6],
    ))


def verify_branch_target(
    buffer: Any,
    byte0_rva: int,
    target_rva: int,
    *,
    site_rva: int | None = None,
    segment_start_rva: int | None = None,
    entry_local_rsp: int | None = None,
    use_capstone: bool | None = None,
    max_window: int = DEFAULT_EPILOGUE_WINDOW,
) -> dict[str, Any]:
    """Verify one explicit branch-hook/branch-steering destination `target_rva` in `buffer` (`byte0_rva` constant anchor).

    Canonical error issue codes (returned in `codes` and `issues[].code`):
      - `TARGET_BYTE_OUT_OF_BOUNDS`
      - `TARGET_IN_CC_RUN`
      - `TARGET_BYTES_IN_OPERAND` (when target byte lies inside immediate/displacement field; aliases include
        `TARGET_IN_OPERAND` and `TARGET_NOT_INSN_BOUNDARY`; `is_ret` is False)
      - `TARGET_NOT_INSN_BOUNDARY` (when target byte fails linear instruction-boundary proof or pop is trunc/illformed)
      - `TARGET_INVALID_INSTRUCTION` (for Capstone unable to decode clean non-RET target instruction)
      - `RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND` (for true verified RET target whose preceding supported epilogue
        chain moves RSP non-trivially: net skipped stack bytes != 0 or skipped sub-rsp allocation > 0).

    Non-RET normal targets landing on valid non-CC instructions (`jmp`, `lea`, `cmp`, `mov`, NOP, etc.) are NOT failed
    just because they are not RET.
    """
    _check_u_int(byte0_rva, "byte0_rva")
    _check_u_int(target_rva, "target_rva")
    if site_rva is not None:
        _check_u_int(site_rva, "site_rva")
    if segment_start_rva is not None:
        _check_u_int(segment_start_rva, "segment_start_rva")
    if entry_local_rsp is not None:
        _check_u_int(entry_local_rsp, "entry_local_rsp")
    if not isinstance(max_window, int) or isinstance(max_window, bool) or max_window < 1 or max_window > MAX_EPILOGUE_WINDOW:
        raise ValueError(f"max_window must be integer in 1..{MAX_EPILOGUE_WINDOW} (got {max_window!r})")

    window = int(max_window)
    view = _view8(buffer)
    n = len(view)
    off = int(target_rva) - int(byte0_rva)
    issues: list[dict[str, Any]] = []

    result: dict[str, Any] = {
        "byte0_rva": int(byte0_rva),
        "byte0_rva_hex": hex(int(byte0_rva)),
        "site_rva": site_rva,
        "site_rva_hex": hex(site_rva) if site_rva is not None else None,
        "target_rva": int(target_rva),
        "target_rva_hex": hex(int(target_rva)),
        "buffer_length": n,
        "target_in_bounds": (0 <= off < n),
        "target_byte": None,
        "target_is_cc": False,
        "is_ret_opcode_byte": False,
        "is_ret": False,
        "boundary_ok": True,
        "boundary_verified": False,
        "boundary_method": None,
        "capstone": {},
        "epilogue": None,
        "epilogue_summary": None,
        "skipped_epilogue_stack_bytes": 0,
        "skipped_add_rsp_bytes": 0,
        "skipped_pop_bytes": 0,
        "skipped_add_rsp_and_pops_sum": 0,
        "skipped_sub_rsp_bytes": 0,
        "actual_cpu_ret_rsp_delta": None,
        "expected_full_unwind_rsp_delta": None,
        "expected_full_unwind_delta_formula": None,
        "observed_post_ret_rsp_formula": None,
        "observed_post_ret_rsp": None,
        "emulated_post_ret_rsp": None,
        "true_full_unwind_post_ret_rsp": None,
        "rsp_after_ret_shortfall_bytes": None,
        "issues": issues,
        "codes": [],
        "all_codes": [],
        "error_count": 0,
        "warning_count": 0,
        "error_or_findings_count": 0,
        "ok": True,
        "status": "pass",
    }

    # A. Bounds checks (including 0xC2 2-byte immediate presence):
    if off < 0 or off >= n:
        result["boundary_ok"] = False
        issues.append(_make_error_issue(
            "TARGET_BYTE_OUT_OF_BOUNDS",
            f"Target RVA 0x{target_rva:x} is outside clean buffer RVA span [0x{byte0_rva:x}, 0x{byte0_rva + n:x}).",
            ("TARGET_OUT_OF_BOUNDS",),
            byte0_rva=int(byte0_rva), buffer_length=n, buffer_end_exclusive_rva=int(byte0_rva) + n,
        ))
        return _finalize_target_result(result)

    tgt_byte = int(view[off])
    result["target_byte"] = tgt_byte
    result["target_byte_hex"] = f"0x{tgt_byte:02x}"
    result["target_bytes_hex"] = bytes(view[off : min(n, off + 16)]).hex()
    result["is_ret_opcode_byte"] = tgt_byte in (0xC3, 0xC2)

    if tgt_byte == 0xC2 and off + 3 > n:
        result["boundary_ok"] = False
        result["boundary_method"] = "truncated_ret_imm16_bounds"
        issues.append(_make_error_issue(
            "TARGET_BYTE_OUT_OF_BOUNDS",
            f"`0xC2` far-size immediate RET at RVA 0x{target_rva:x} has only {n - off} bytes left in buffer; CSC real C2 imm16 needs 3 bytes.",
            ("TARGET_RET_IMM_TRUNCATED",),
            remaining_bytes_in_buffer=n - off,
        ))
        return _finalize_target_result(result)

    # B. CC-run explicit target check:
    if tgt_byte == 0xCC:
        cc_info = find_cc_run_info(view, byte0_rva, target_rva)
        result["target_is_cc"] = True
        result["boundary_ok"] = False
        result["cc_info"] = cc_info
        result["boundary_method"] = "direct_0xcc_target_byte"
        issues.append(_make_error_issue(
            "TARGET_IN_CC_RUN",
            f"Target RVA 0x{target_rva:x} lands on a 0xCC INT3 byte in CC run [{cc_info['cc_run_start_hex']}, {hex(cc_info['cc_run_end_rva'])}) (length {cc_info['cc_run_length']}).",
            ("TARGET_INSIDE_CC_RUN",),
            **cc_info,
        ))
        return _finalize_target_result(result)

    # Capstone resolution:
    cs_mod: Any | None = None
    if use_capstone is not False:
        cs_found, cs_meta = load_capstone()
        result["capstone"] = dict(cs_meta)
        if cs_found is not None:
            cs_mod = cs_found
        elif use_capstone is True:
            raise CapstoneUnavailableError(str(cs_meta.get("capstone_note") or "Capstone unavailable"))
    else:
        result["capstone"] = {"capstone_available": False, "capstone_note": "disabled explicitly with use_capstone=False"}

    epilogue_pairs_for_ret: list[tuple[int, Any]] | None = None
    ret_idx_for_ret: int | None = None

    if cs_mod is not None:
        if result["is_ret_opcode_byte"]:
            # RET-support target: check enclosing operand overlap independent of whether arbitrary byte slice re-aligns.
            mode_kind = "unreached"
            chosen_stream: list[tuple[int, Any]] = []
            chosen_target_idx: int | None = None
            enclosing_field_kind: str | None = None
            enclosing_ins_obj: Any | None = None
            segment_start_used_for_stream: int | None = None
            anchor_reason_label = None

            if segment_start_rva is not None:
                seg_off = int(segment_start_rva) - int(byte0_rva)
                if seg_off < 0 or seg_off >= n:
                    result["boundary_ok"] = False
                    result["boundary_method"] = "explicit_segment_start_out_of_bounds"
                    issues.append(_make_error_issue(
                        "TARGET_NOT_INSN_BOUNDARY",
                        f"segment_start_rva 0x{segment_start_rva:x} is outside clean buffer RVAs to prove target instruction boundary.",
                        ("SEGMENT_START_OUT_OF_BOUNDS",),
                    ))
                elif view[int(seg_off)] == 0xCC:
                    result["boundary_ok"] = False
                    result["boundary_method"] = "explicit_segment_start_is_cc"
                    issues.append(_make_error_issue(
                        "TARGET_NOT_INSN_BOUNDARY",
                        f"segment_start_rva 0x{segment_start_rva:x} points on a 0xCC INT3 byte, not a validated non-CC code start.",
                        ("SEGMENT_START_ON_CC",),
                    ))
                else:
                    stream, stop_reason = _linear_stream_pairs(cs_mod, view, byte0_rva, int(seg_off), off)
                    mode_kind, idx_val, fkind = _classify_pairs_against_target(stream, off)
                    result["linear_stream_stop_reason"] = stop_reason
                    result["segment_start_used_rva"] = int(segment_start_rva)
                    anchor_reason_label = "explicit_segment_start_rva"

                    if mode_kind == "exact":
                        ins_off, ins_obj = stream[int(idx_val)]  # type: ignore[arg-type]
                        expect_ret_size = 1 if tgt_byte == 0xC3 else 3
                        if ins_obj.mnemonic.lower() == "ret" and int(ins_obj.size) == expect_ret_size:
                            result["boundary_ok"] = True
                            result["is_ret"] = True
                            result["boundary_verified"] = True
                            result["boundary_method"] = "capstone_linear_from_explicit_segment"
                            result["target_instruction"] = _simple_insn_info(ins_obj)
                            chosen_stream = stream
                            chosen_target_idx = int(idx_val)
                            segment_start_used_for_stream = int(segment_start_rva)
                        else:
                            result["boundary_ok"] = False
                            result["target_instruction"] = _simple_insn_info(ins_obj)
                            result["boundary_method"] = "capstone_linear_exact_offset_but_not_ret_bytes"
                            issues.append(_make_error_issue(
                                "TARGET_NOT_INSN_BOUNDARY",
                                f"Target byte 0x{tgt_byte:02x} at linear boundary has mnemonic={ins_obj.mnemonic}, size={ins_obj.size} differing from near RET ({expect_ret_size} bytes).",
                                ("RET_MNEMONIC_SIZE_MISMATCH",),
                            ))
                    elif mode_kind == "inside":
                        en_ins = stream[int(idx_val)][1]  # type: ignore[index]
                        is_imm_or_disp = fkind in ("immediate", "displacement")
                        seg_field_label = "immediate/displacement" if is_imm_or_disp else "opcode_or_modrm_interior"
                        result["enclosing_instruction"] = {
                            **_simple_insn_info(en_ins),
                            "field_containing_target": fkind,
                            "start_rva": int(en_ins.address),
                        }
                        result["boundary_ok"] = False
                        result["boundary_method"] = f"capstone_explicit_segment_enclosed_in_{seg_field_label}"
                        result["segment_anchor_explicit"] = True
                        seg_issue_code = "TARGET_BYTES_IN_OPERAND" if is_imm_or_disp else "TARGET_NOT_INSN_BOUNDARY"
                        seg_issue_aliases = (
                            ("TARGET_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY", "TARGET_BYTES_IN_OPERAND")
                            if is_imm_or_disp else ("TARGET_IN_OPERAND", "TARGET_BYTES_IN_OPERAND")
                        )
                        issues.append(_make_error_issue(
                            seg_issue_code,
                            f"Byte 0x{tgt_byte:02x} at target RVA 0x{target_rva:x} lies inside `{en_ins.mnemonic} {en_ins.op_str}` ({fkind} field) from explicit segment start, NOT an instruction boundary.",
                            seg_issue_aliases,
                            field_kind=fkind,
                            enclosing_instruction=result["enclosing_instruction"],
                        ))
                    else:
                        result["boundary_ok"] = False
                        result["boundary_method"] = "capstone_explicit_segment_did_not_reach_target"
                        issues.append(_make_error_issue(
                            "TARGET_NOT_INSN_BOUNDARY",
                            f"Linear Capstone stream from explicit segment_start_rva 0x{segment_start_rva:x} stops before or passes over target RVA 0x{target_rva:x} without exact boundary hit ({stop_reason}).",
                            ("TARGET_NOT_IN_LINEAR_CHAIN",),
                            stop_reason=stop_reason,
                            segment_start_rva=segment_start_rva,
                        ))
            else:
                # Automatic mode: non-CC anchor candidates in deterministic order; prefer ANY anchor yielding exact boundary hit.
                anchor_candidates = _auto_noncc_anchor_candidates(view, off)
                exact_hits: list[tuple[str, int, list[tuple[int, Any]], int, Any]] = []
                inside_hits: list[tuple[str, int, list[tuple[int, Any]], int, Any, str]] = []
                unreached_candidates_diagnostics = []

                for label, a_off in anchor_candidates:
                    st, s_reason = _linear_stream_pairs(cs_mod, view, byte0_rva, a_off, off)
                    m, idx, fk = _classify_pairs_against_target(st, off)
                    if m == "exact":
                        exact_hits.append((label, a_off, st, int(idx), st[int(idx)][1]))  # type: ignore[arg-type]
                    elif m == "inside":
                        en_ins = st[int(idx)][1]  # type: ignore[index]
                        inside_hits.append((label, a_off, st, int(idx), en_ins, str(fk)))
                    else:
                        unreached_candidates_diagnostics.append({"anchor_rva": int(byte0_rva) + a_off, "label": label, "stream_instructions": len(st), "stop_reason": s_reason})

                if exact_hits:
                    # Prefer strongest anchor priority (clean start after CC, then region start, then bounded window):
                    pref = {
                        "start_after_preceding_cc_run": 0,
                        "start_of_noncc_containing_region": 1,
                        "bounded_64byte_window_noncc_start": 2,
                        "buffer_start_at_zero": 3,
                    }
                    exact_hits.sort(key=lambda t: (pref.get(t[0], 9), t[1]))
                    label, a_off, st, ridx, ins_obj = exact_hits[0]
                    expect_ret_size = 1 if tgt_byte == 0xC3 else 3
                    if ins_obj.mnemonic.lower() == "ret" and int(ins_obj.size) == expect_ret_size:
                        result["boundary_ok"] = True
                        result["is_ret"] = True
                        result["boundary_verified"] = True
                        result["boundary_method"] = f"capstone_linear_noncc_boundary ({label})"
                        result["auto_anchor_rva_used"] = int(byte0_rva) + a_off
                        proving_anchor_offsets = sorted({item[1] for item in exact_hits})
                        result["exact_boundary_anchors_proving_rva_count"] = len(proving_anchor_offsets)
                        result["exact_boundary_anchors_rvas"] = [int(byte0_rva) + o for o in proving_anchor_offsets]
                        result["target_instruction"] = _simple_insn_info(ins_obj)
                        chosen_stream = st
                        chosen_target_idx = ridx
                    else:
                        # Exotic multi-prefix collision making linear slice reach this byte under non-ret mnemonic?
                        result["boundary_ok"] = False
                        result["target_instruction"] = _simple_insn_info(ins_obj)
                        result["boundary_method"] = "capstone_linear_anchor_exact_instruction_not_expected_ret"
                        issues.append(_make_error_issue(
                            "TARGET_NOT_INSN_BOUNDARY",
                            f"Instruction at target RVA 0x{target_rva:x} on exact linear chain is `{ins_obj.mnemonic} {ins_obj.op_str}` (size {ins_obj.size}), not valid `ret` opcode/imm16 pair.",
                            ("TARGET_INVALID_RET_INSTRUCTION",),
                        ))
                elif inside_hits:
                    # Choose strongest enclosed-inside-instruction match with verified immediate/displacement range when available,
                    # then prefer stable non-CC region start anchor and longest enclosing instruction framing simplicity:
                    def _inside_rank(t: tuple[str, int, list[tuple[int, Any]], int, Any, str]) -> tuple[int, int, int, int]:
                        lbl, a_off, st, ridx, en_ins, fk = t
                        f_rank = 0 if fk in ("immediate", "displacement") else 1
                        a_rank = 1 if lbl.startswith("start_") else 0
                        size_rank = -int(en_ins.size)  # prefer wider complete instruction proof
                        return (f_rank, a_rank, size_rank, a_off)

                    inside_hits.sort(key=_inside_rank)
                    lbl, a_off, st, ridx, en_ins, fk = inside_hits[0]
                    code_is_operand = (fk in ("immediate", "displacement"))
                    result["enclosing_instruction"] = {
                        **_simple_insn_info(en_ins),
                        "field_containing_target": fk,
                        "start_rva": int(en_ins.address),
                    }
                    result["boundary_ok"] = False
                    result["boundary_method"] = f"capstone_noncc_linear_enclosed_in_instruction ({lbl})"
                    result["auto_anchor_rva_used"] = int(byte0_rva) + a_off
                    if code_is_operand:
                        issues.append(_make_error_issue(
                            "TARGET_BYTES_IN_OPERAND",
                            f"Byte 0x{tgt_byte:02x} at RVA 0x{target_rva:x} is byte {(off - (int(en_ins.address) - int(byte0_rva))):#x} inside {fk} field of `{en_ins.mnemonic} {en_ins.op_str}` (bytes {bytes(en_ins.bytes).hex()}), NOT a real `ret` instruction boundary.",
                            ("TARGET_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY"),
                            field_kind=fk,
                            enclosing_instruction=result["enclosing_instruction"],
                            unreached_anchor_diagnostics=reached_diagnostics_cap(unreached_candidates_diagnostics),
                        ))
                    else:
                        issues.append(_make_error_issue(
                            "TARGET_NOT_INSN_BOUNDARY",
                            f"Byte 0x{tgt_byte:02x} at RVA 0x{target_rva:x} lies mid-instruction inside `{en_ins.mnemonic} {en_ins.op_str}` (bytes {bytes(en_ins.bytes).hex()}), not on a verified instruction boundary.",
                            ("TARGET_IN_OPERAND", "TARGET_BYTES_IN_OPERAND"),
                            field_kind=fk,
                            enclosing_instruction=result["enclosing_instruction"],
                            unreached_anchor_diagnostics=reached_diagnostics_cap(unreached_candidates_diagnostics),
                        ))
                else:
                    # No clean linear anchor chain reached target offset — verify local single-instruction decode at offset:
                    one = _cs_one(cs_mod, bytes(view[off : min(n, off + 15)]), int(target_rva))
                    expect_ret_size = 1 if tgt_byte == 0xC3 else 3
                    if one is None or one.mnemonic.lower() != "ret" or int(one.size) != expect_ret_size:
                        result["boundary_ok"] = False
                        result["boundary_method"] = "capstone_no_linear_or_local_ret_decode"
                        issues.append(_make_error_issue(
                            "TARGET_NOT_INSN_BOUNDARY",
                            f"Target byte 0x{tgt_byte:02x} at RVA 0x{target_rva:x} neither forms a verified linear-chain RET boundary nor disassembles cleanly as local RET ({result['target_bytes_hex']}).",
                            ("TARGET_INVALID_RET_INSTRUCTION",),
                        ))
                    else:
                        # Check MOVABS immediate embedding fallback proof independent of anchor reach:
                        imm_std = find_common_imm_embedding_stdlib(view, off)
                        embedding_confirmed = False
                        en_info: dict[str, Any] | None = None
                        if imm_std is not None and imm_std["template"] == "movabs_r64_imm64":
                            s_off = int(imm_std["start_off"])
                            mf = _cs_one(cs_mod, bytes(view[s_off : min(n, s_off + 15)]), int(byte0_rva) + s_off)
                            rel_off_in_mf = off - s_off
                            if mf is not None and int(mf.size) == 10 and _capstone_field_kind_at_rel_offset(mf, rel_off_in_mf) == "immediate":
                                embedding_confirmed = True
                                en_info = {**_simple_insn_info(mf), "field_containing_target": "immediate", "start_rva": int(mf.address)}

                        if embedding_confirmed and en_info is not None:
                            result["boundary_ok"] = False
                            result["boundary_method"] = "capstone_movabs_immediate_fallback_proof"
                            result["enclosing_instruction"] = en_info
                            issues.append(_make_error_issue(
                                "TARGET_BYTES_IN_OPERAND",
                                f"Raw 0x{tgt_byte:02x} at RVA 0x{target_rva:x} lies inside 64-bit immediate operand of `{en_info['mnemonic']} {en_info['op_str']}` (bytes {en_info['bytes_hex']}), not an executable `ret` here.",
                                ("TARGET_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY"),
                                field_kind="immediate",
                                enclosing_instruction=en_info,
                            ))
                        else:
                            result["is_ret"] = True
                            result["boundary_ok"] = True
                            result["boundary_verified"] = False  # honest: local single-instruction check only, no linear chain anchor reached it
                            result["boundary_method"] = "capstone_local_ret_single_insn_plus_movabs_imm_guard"
                            result["target_instruction"] = _simple_insn_info(one)
                            if unreached_candidates_diagnostics:
                                result["unreached_auto_lint_diagnostics"] = reached_diagnostics_cap(unreached_candidates_diagnostics)

                # Keep ruff-clean explicit recorder:
                unrec_diag_if_any = reached_diagnostics_cap(unreached_candidates_diagnostics)
                if unrec_diag_if_any:
                    result["unreached_auto_anchor_diagnostics"] = unrec_diag_if_any

            result["is_ret"] = bool(result["is_ret_opcode_byte"] and result["boundary_ok"] and result["is_ret"] and not result["target_is_cc"])
            if result["is_ret"] and chosen_stream is not None and chosen_target_idx is not None:
                epilogue_pairs_for_ret = chosen_stream
                ret_idx_for_ret = chosen_target_idx
        else:
            # Normal non-RET explicit target: verify linear instruction-start equality on contiguous non-restarting chain
            # from explicit segment anchor or site+cc_len / local non-CC anchors (never just decode starting AT target).
            result["target_instruction_start_exact"] = False
            _populate_nonret_chain_boundary(
                cs_mod, view, int(byte0_rva), int(target_rva), int(off), result, issues,
                (int(site_rva) if site_rva is not None else None),
                (int(segment_start_rva) if segment_start_rva is not None else None),
            )
    else:
        # Pure stdlib mode (no Capstone used):
        result["capstone"] = result["capstone"] or {"capstone_available": False}
        result["boundary_verified"] = False
        epilogue_pairs_for_ret = None
        ret_idx_for_ret = None
        cs_one_fallback_none = 0
        if result["is_ret_opcode_byte"]:
            imm_std = find_common_imm_embedding_stdlib(view, off)
            if imm_std is not None:
                s_off = int(imm_std["start_off"])
                result["boundary_ok"] = False
                result["boundary_method"] = "stdlib_mov_common_immediate_field" if imm_std["template"] == "mov_r32_imm32" else "stdlib_movabs_immediate_field_template"
                result["enclosing_instruction"] = {
                    "template": imm_std["template"],
                    "start_rva": int(byte0_rva) + s_off,
                    "size": imm_std["byte_length"],
                    "field_kind": "immediate",
                    "bytes_hex": bytes(view[s_off : s_off + int(imm_std["byte_length"])]).hex(),
                }
                issues.append(_make_error_issue(
                    "TARGET_BYTES_IN_OPERAND",
                    f"Pure stdlib token matcher found 0x{tgt_byte:02x} byte inside {imm_std['template']} immediate field (bytes {result['enclosing_instruction']['bytes_hex']}), not a clean `ret` instruction.",
                    ("TARGET_IN_OPERAND", "TARGET_NOT_INSN_BOUNDARY"),
                    field_kind="immediate",
                    enclosing_instruction=result["enclosing_instruction"],
                ))
            else:
                result["is_ret"] = True
                result["boundary_ok"] = True
                result["boundary_method"] = "stdlib_c3_or_c2_token_plus_epilogue_tokens"
        else:
            result["is_ret"] = False
            result["boundary_ok"] = True
            result["boundary_method"] = "stdlib_non_cc_existing_nonret_byte_without_disassembly"

    if result["is_ret"]:
        if tgt_byte == 0xC3:
            ret_imm16_val = 0
            actual_cpu_ret_delta = 8
            ret_insn_size = 1
            ret_form_label = "ret (0xC3)"
        else:
            ret_imm16_val = struct.unpack_from("<H", bytes(view[off + 1 : off + 3]))[0]
            actual_cpu_ret_delta = 8 + ret_imm16_val
            ret_insn_size = 3
            ret_form_label = f"ret imm16 {ret_imm16_val:#x} (0xC2)"

        chain_tokens: list[dict[str, Any]] = []
        chain_offsets: list[int] = []
        chain_meta: dict[str, Any]
        used_capstone_chain = False
        if cs_mod is not None and epilogue_pairs_for_ret is not None and ret_idx_for_ret is not None:
            chain_tokens, chain_offsets, chain_meta = match_epilogue_chain_capstone(epilogue_pairs_for_ret, int(ret_idx_for_ret), window)
            used_capstone_chain = (chain_meta.get("method") == "capstone_linear_exact_adjacency")
        if not used_capstone_chain:
            chain_tokens, chain_meta = match_epilogue_chain_stdlib(memoryview(view[:off]), off, window)
            cursor_rev = off
            rev_offs: list[int] = []
            for tok in reversed(chain_tokens):
                cursor_rev -= int(tok["size"])
                rev_offs.append(cursor_rev)
            chain_offsets = list(reversed(rev_offs))

        chain_items: list[dict[str, Any]] = []
        for tok_off, tok in zip(chain_offsets, chain_tokens):
            row = dict(tok)
            row["rva"] = int(byte0_rva) + tok_off
            row["rva_hex"] = hex(int(byte0_rva) + tok_off)
            row["bytes_hex"] = bytes(view[tok_off : tok_off + int(tok["size"])]).hex()
            if "mnemonic" not in row:
                simple = row["detail"]
                parts = simple.split(" ", 1)
                row["mnemonic"] = parts[0]
                row["op_str"] = parts[1] if len(parts) > 1 else ""
            chain_items.append(row)

        chain_end_ok = (
            (not chain_offsets and not chain_tokens)
            or (
                len(chain_offsets) == len(chain_tokens)
                and all(chain_offsets[i] + int(chain_tokens[i]["size"]) == (chain_offsets[i + 1] if i + 1 < len(chain_offsets) else off) for i in range(len(chain_offsets)))
            )
        )
        ep_sum_fields = summarize_token_chain(chain_tokens)
        skipped_ep = int(ep_sum_fields["skipped_epilogue_stack_bytes"])
        expected_full_rsp_change = skipped_ep + actual_cpu_ret_delta
        post_ret_emul_rsp = (entry_local_rsp + actual_cpu_ret_delta) if entry_local_rsp is not None else None
        post_ret_full_rsp = (entry_local_rsp + expected_full_rsp_change) if entry_local_rsp is not None else None

        ep_dict: dict[str, Any] = {
            **ep_sum_fields,
            "max_epilogue_window_bytes": window,
            "chain_start_rva": int(byte0_rva) + (chain_offsets[0] if chain_offsets else off),
            "chain_start_rva_hex": hex(int(byte0_rva) + (chain_offsets[0] if chain_offsets else off)),
            "chain_ends_exactly_at_ret_boundary": bool(chain_end_ok and chain_offset_window_exact(chain_offsets, chain_tokens, off)),
            "chain_instructions": chain_items,
            "epilogue_analyzer_method": chain_meta.get("method"),
            "epilogue_chain_meta": chain_meta,
            "ret_form": ret_form_label,
            "ret_instruction_rva": int(target_rva),
            "ret_instruction_size": ret_insn_size,
            "ret_imm16": ret_imm16_val,
            "actual_cpu_ret_rsp_delta": actual_cpu_ret_delta,
            "actual_cpu_ret_delta_mechanism": "CPU RET pops RIP from qword at current [RSP] and advances RSP by exactly (8 + imm16 for 0xC2, 8 for 0xC3); it executes NO add rsp or POP.",
            "expected_full_unwind_rsp_delta": expected_full_rsp_change,
            "expected_full_unwind_delta_formula": "skipped_epilogue_stack_bytes + actual_cpu_ret_rsp_delta",
            "expected_full_unwind_pop_and_add_formula": "skipped_add_rsp_and_pops_sum + actual_cpu_ret_rsp_delta (equals expected_full_unwind_rsp_delta whenever skipped_sub_rsp_bytes == 0)",
            "observed_post_ret_rsp_formula": f"entry_local_rsp + {actual_cpu_ret_delta}",
            "entry_local_rsp": entry_local_rsp,
            "entry_local_rsp_hex": hex(entry_local_rsp) if entry_local_rsp is not None else None,
            "emulated_post_ret_rsp": post_ret_emul_rsp,
            "observed_post_ret_rsp": post_ret_emul_rsp,
            "true_full_unwind_post_ret_rsp": post_ret_full_rsp,
            "post_ret_rsp_shortfall_vs_full_unwind": actual_cpu_ret_delta - expected_full_rsp_change,
            "emulated_ret_popped_qword_address_offset_from_entry_local_rsp": 0,
            "full_unwind_ret_popped_qword_address_offset_from_entry_local_rsp": skipped_ep,
            "rva_delta_between_fake_and_real_return_slots_bytes": skipped_ep,
            "non_zero_skipped_epilogue_stack_change": (skipped_ep != 0 or int(ep_sum_fields["skipped_sub_rsp_bytes"]) > 0),
            "state_corruption_side_effects_on_direct_jump_to_ret": [
                f"RSP after ret = entry_local_rsp + {actual_cpu_ret_delta} (instead of entry_local_rsp + {expected_full_rsp_change} after full epilogue)",
                f"CPU RIP <- qword loaded from [entry_local_rsp + 0] (local body slot, often local zero) instead of [entry_local_rsp + {skipped_ep}]",
                "Callee-saved POP restores in skipped epilogue do NOT run -> registers (RBX/RBP/R12/R13/R14/R15 etc) keep prologue/caller-body clobbered values",
            ],
        }

        if ret_imm16_val >= 4096:
            issues.append({
                "code": "RET_IMM16_UNUSUALLY_LARGE",
                "code_aliases": [],
                "severity": "warning",
                "ret_imm16": ret_imm16_val,
                "message": f"Unusually large ret imm16 stack adjustment ({ret_imm16_val:#x}); CPU delta arithmetic 8+imm16={actual_cpu_ret_delta} included exactly.",
            })

        if skipped_ep != 0 or int(ep_sum_fields["skipped_sub_rsp_bytes"]) > 0:
            issue_payload = {
                "skipped_add_rsp_bytes": ep_sum_fields["skipped_add_rsp_bytes"],
                "skipped_pop_bytes": ep_sum_fields["skipped_pop_bytes"],
                "skipped_add_rsp_and_pops_sum": ep_sum_fields["skipped_add_rsp_and_pops_sum"],
                "skipped_sub_rsp_bytes": int(ep_sum_fields["skipped_sub_rsp_bytes"]),
                "skipped_epilogue_stack_bytes": skipped_ep,
                "skipped_net_rsp_delta": skipped_ep,
                "ret_imm16": ret_imm16_val,
                "actual_cpu_ret_rsp_delta": actual_cpu_ret_delta,
                "expected_full_unwind_rsp_delta": expected_full_rsp_change,
                "observed_post_ret_rsp_formula": ep_dict["observed_post_ret_rsp_formula"],
                "emulated_post_ret_rsp": post_ret_emul_rsp,
                "observed_post_ret_rsp": post_ret_emul_rsp,
                "entry_local_rsp": entry_local_rsp,
                "true_full_unwind_post_ret_rsp": post_ret_full_rsp,
                "post_ret_rsp_shortfall_vs_full_unwind": ep_dict["post_ret_rsp_shortfall_vs_full_unwind"],
                "emulated_ret_popped_qword_address_offset_from_entry_local_rsp": 0,
                "true_caller_retaddr_slot_offset_from_entry_local_rsp": skipped_ep,
                "chain_instructions": chain_items,
            }
            issues.append(_make_error_issue(
                "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND",
                (
                    f"Emulated branch jumps directly to `ret` at 0x{target_rva:x}, skipping {skipped_ep} bytes of epilogue stack adjustment "
                    f"(add_rsp {ep_sum_fields['skipped_add_rsp_bytes']} + pops {pop_restore_inline(ep_sum_fields)} - skipped_sub {ep_sum_fields['skipped_sub_rsp_bytes']}). "
                    f"CPU RET at unadjusted local RSP pops `[entry_local_rsp]` (inner local word, commonly 0 -> RIP=0) and advances RSP only to "
                    f"`entry_local_rsp + {actual_cpu_ret_delta}` instead of popping the caller return slot at offset +{skipped_ep} "
                    f"(cause: skipped `add rsp`/`pop` unwind instructions immediately preceding this RET)."
                ),
                ("BRANCH_HOOK_RET_SKIPS_EPILOGUE",),
                **issue_payload,
            ))

        result["epilogue"] = ep_dict
        result["epilogue_summary"] = ep_sum_fields
        result["skipped_epilogue_stack_bytes"] = skipped_ep
        result["skipped_add_rsp_bytes"] = int(ep_sum_fields["skipped_add_rsp_bytes"])
        result["skipped_pop_bytes"] = int(ep_sum_fields["skipped_pop_bytes"])
        result["skipped_add_rsp_and_pops_sum"] = int(ep_sum_fields["skipped_add_rsp_and_pops_sum"])
        result["skipped_sub_rsp_bytes"] = int(ep_sum_fields["skipped_sub_rsp_bytes"])
        result["actual_cpu_ret_rsp_delta"] = actual_cpu_ret_delta
        result["expected_full_unwind_rsp_delta"] = expected_full_rsp_change
        result["expected_full_unwind_delta_formula"] = ep_dict["expected_full_unwind_delta_formula"]
        result["observed_post_ret_rsp_formula"] = ep_dict["observed_post_ret_rsp_formula"]
        result["observed_post_ret_rsp"] = post_ret_emul_rsp
        result["emulated_post_ret_rsp"] = post_ret_emul_rsp
        result["true_full_unwind_post_ret_rsp"] = post_ret_full_rsp
        result["rsp_after_ret_shortfall_bytes"] = ep_dict["post_ret_rsp_shortfall_vs_full_unwind"]
        result["ret_imm16"] = ret_imm16_val
        result["ret_instruction_size"] = ret_insn_size
        result["ret_form"] = ret_form_label

    return _finalize_target_result(result)


def pop_restore_inline(fields: dict[str, Any]) -> str:
    return str(fields.get("skipped_pop_bytes", 0))


def chain_offset_window_exact(offsets: list[int], tokens: list[dict[str, Any]], ret_off: int) -> bool:
    if not offsets and not tokens:
        return True
    if len(offsets) != len(tokens):
        return False
    for i, (o, t) in enumerate(zip(offsets, tokens)):
        expected_next = offsets[i + 1] if i + 1 < len(offsets) else ret_off
        if o + int(t["size"]) != expected_next:
            return False
    return True


def _auto_noncc_anchor_candidates(view: memoryview, target_off: int) -> list[tuple[str, int]]:
    n = len(view)
    if target_off < 0 or target_off >= n:
        return []
    out: list[tuple[str, int]] = []

    # 1. Nearest non-CC byte after last preceding 0xCC run:
    s_after_cc: int | None = None
    lo_scan = max(0, target_off - 8192)
    for idx in range(target_off - 1, lo_scan - 1, -1):
        if view[idx] == 0xCC:
            k = idx + 1
            while k < target_off and view[k] == 0xCC:
                k += 1
            if k <= target_off and view[k] != 0xCC:
                s_after_cc = k
            break
    if s_after_cc is not None:
        out.append(("start_after_preceding_cc_run", s_after_cc))
    if target_off == 0:
        out.append(("buffer_start_at_zero", 0))

    # 2. Delving back contiguous non-CC run start (bounded <= 8192 bytes):
    pure_lo = target_off
    while pure_lo > 0 and pure_lo > target_off - 8192 and view[pure_lo - 1] != 0xCC:
        pure_lo -= 1
    out.append(("start_of_noncc_containing_region", pure_lo))

    # 3. Bounded 64-byte-lookback non-CC position:
    lo_w = max(pure_lo, target_off - 64)
    while lo_w < target_off and view[lo_w] == 0xCC:
        lo_w += 1
    out.append(("bounded_64byte_window_noncc_start", lo_w))

    result: list[tuple[str, int]] = []
    seen: set[int] = set()
    for lbl, off_v in out:
        if 0 <= off_v <= target_off and off_v not in seen and view[off_v] != 0xCC:
            seen.add(int(off_v))
            result.append((lbl, int(off_v)))
    return result


def reached_diagnostics_cap(diag_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return list(diag_list[:6])


def _finalize_target_result(result: dict[str, Any]) -> dict[str, Any]:
    result.pop("_internal_epilogue_stream", None)
    issues = result["issues"]
    result["error_count"] = sum(1 for f in issues if f.get("severity") == "error")
    result["warning_count"] = sum(1 for f in issues if f.get("severity") == "warning")
    result["error_or_findings_count"] = len(issues)
    codes: list[str] = []
    all_codes: list[str] = []
    for f in issues:
        c = str(f["code"])
        if c not in codes:
            codes.append(c)
        for ac in [c, *[str(x) for x in f.get("code_aliases", [])]]:
            if ac not in all_codes:
                all_codes.append(ac)
    result["codes"] = codes
    result["all_codes"] = all_codes
    result["ok"] = (result["error_count"] == 0)
    result["status"] = "pass" if result["ok"] else "fail"
    return result


# ---------------------------------------------------------------------------
# Blood flag_ret raw C3 scan model and site evaluation
# ---------------------------------------------------------------------------

def find_flag_ret_target(buffer: Any, byte0_rva: int, site_rva: int) -> dict[str, Any]:
    """Model Blood `flag_ret` byte scan exactly: first byte `0xC3` in `[site_rva + 6, site_rva + 0x200)`.

    Bounds-aware intersection with `buffer` (`byte0_rva + buffer[i]`): never searches outside buffer.
    Half-open interval span is `0x200 - 6 = 0x1FA` (506) bytes; jumps target just to the C3 byte itself.
    """
    _check_u_int(byte0_rva, "byte0_rva")
    _check_u_int(site_rva, "site_rva")
    view = _view8(buffer)
    n = len(view)
    lo_rva = site_rva + FLAG_RET_START_DELTA
    hi_rva = site_rva + FLAG_RET_END_DELTA
    lo_off = lo_rva - byte0_rva
    hi_off = hi_rva - byte0_rva
    eff_lo = max(0, lo_off)
    eff_hi = min(n, hi_off)
    window_complete = (lo_off >= 0 and hi_off <= n)
    intersects_buffer = (eff_lo < eff_hi)

    found_off: int | None = None
    if intersects_buffer:
        pos = bytes(view[eff_lo:eff_hi]).find(b"\xc3")
        if pos >= 0:
            found_off = eff_lo + pos
    target_rva = (int(byte0_rva) + found_off) if found_off is not None else None

    issues: list[dict[str, Any]] = []
    if not intersects_buffer:
        issues.append(_make_error_issue(
            "FLAG_RET_WINDOW_OUT_OF_BOUNDS",
            f"flag_ret scan interval [0x{lo_rva:x}, 0x{hi_rva:x}) does not intersect buffer [0x{byte0_rva:x}, 0x{byte0_rva + n:x}).",
        ))
    elif not window_complete:
        issues.append({
            "code": "FLAG_RET_WINDOW_PARTIAL_BUFFER",
            "code_aliases": [],
            "severity": "warning",
            "message": f"flag_ret interval [0x{lo_rva:x}, 0x{hi_rva:x}) extends outside buffer [0x{byte0_rva:x}, 0x{byte0_rva + n:x}); scanned intersected prefix/suffix only.",
        })
    elif target_rva is None:
        issues.append({
            "code": "FLAG_RET_NO_C3_IN_WINDOW",
            "code_aliases": [],
            "severity": "info",
            "message": f"No 0xC3 byte found in `[0x{lo_rva:x}, 0x{hi_rva:x})` (flag_ret fails to find fallthrough return target).",
        })
    err_n = sum(1 for f in issues if f["severity"] == "error")
    target_usable_ok = (target_rva is not None and err_n == 0)
    return {
        "byte0_rva": int(byte0_rva),
        "site_rva": site_rva,
        "site_rva_hex": hex(site_rva),
        "scan_start_rva": lo_rva,
        "scan_start_rva_hex": hex(lo_rva),
        "scan_end_exclusive_rva": hi_rva,
        "scan_end_exclusive_rva_hex": hex(hi_rva),
        "nominal_scan_span_bytes": FLAG_RET_END_DELTA - FLAG_RET_START_DELTA,
        "window_in_bounds": window_complete,
        "window_intersects_buffer": intersects_buffer,
        "found": (target_rva is not None),
        "found_buffer_offset": found_off,
        "target_rva": target_rva,
        "target_rva_hex": hex(target_rva) if target_rva is not None else None,
        "target_rva_raw_byte_hex": f"0x{view[found_off]:02x}" if found_off is not None else None,
        "offset_forward_from_site": (target_rva - site_rva) if target_rva is not None else None,
        "issues": issues,
        "codes": [f["code"] for f in issues],
        "window_bounds_ok": (err_n == 0),
        "ok": target_usable_ok,
        "status": "pass" if target_usable_ok else ("fail" if err_n else "not_found"),
    }


def evaluate_flag_ret_site(
    buffer: Any,
    byte0_rva: int,
    site_rva: int,
    *,
    segment_start_rva: int | None = None,
    entry_local_rsp: int | None = None,
    use_capstone: bool | None = None,
    max_window: int = DEFAULT_EPILOGUE_WINDOW,
) -> dict[str, Any]:
    """Run Blood-style `flag_ret` scan at `site_rva` and audit emulated jump of context.RIP to found 0xC3."""
    scan = find_flag_ret_target(buffer, byte0_rva, site_rva)
    out: dict[str, Any] = {
        "flag_ret_scan": scan,
        "byte0_rva": int(byte0_rva),
        "site_rva": site_rva,
        "site_rva_hex": hex(site_rva),
        "evaluation_completed": False,
        "jump_emulated_to_only_c3_byte_without_unmount_verify": None,
    }
    if not scan["found"] or scan["target_rva"] is None:
        out["ok"] = False
        out["status"] = "fail" if scan["status"] == "fail" else "no_target_found"
        out["issues"] = scan["issues"]
        out["codes"] = list(scan["codes"])
        return out

    tgt = verify_branch_target(
        buffer, byte0_rva, int(scan["target_rva"]),
        site_rva=site_rva, segment_start_rva=segment_start_rva,
        entry_local_rsp=entry_local_rsp, use_capstone=use_capstone, max_window=max_window,
    )
    out["target_report"] = tgt
    out["evaluation_completed"] = True
    out["ok"] = tgt["ok"]
    out["status"] = tgt["status"]
    out["issues"] = tgt["issues"]
    out["codes"] = list(tgt["codes"])
    out["all_codes"] = list(tgt["all_codes"])
    for key in (
        "is_ret", "is_ret_opcode_byte", "skipped_epilogue_stack_bytes", "skipped_add_rsp_and_pops_sum",
        "skipped_sub_rsp_bytes", "actual_cpu_ret_rsp_delta", "expected_full_unwind_rsp_delta",
        "observed_post_ret_rsp_formula", "observed_post_ret_rsp", "emulated_post_ret_rsp",
        "true_full_unwind_post_ret_rsp", "epilogue", "epilogue_summary",
    ):
        out[key] = tgt.get(key)
    out["jump_emulated_to_only_c3_byte_without_unmount_verify"] = not tgt["ok"]
    return out


# ---------------------------------------------------------------------------
# Blood `branch_hook` integration via existing `ReBloodHookAudit.py`
# ---------------------------------------------------------------------------

def audit_blood_branch_rules(
    blood_text: str,
    cbuff: Any,
    byte0: int = DEFAULT_BYTE0_RVA,
    *,
    byte0_rva: int | None = None,
    segment_start_rva: int | None = None,
    use_capstone: bool | None = None,
    include_rip_add: bool = False,
    max_window: int = DEFAULT_EPILOGUE_WINDOW,
    fn_name: str = "branch_hook",
) -> dict[str, Any]:
    """Audit explicit `branch_hook` return targets (`host + RVA`, optional `rip + delta`) with RET/CC safety.

    Uses `tools/ReBloodHookAudit.py` parser for brace/comment-aware rule extraction, duplicate/shadow and
    self-jump checks; emits unified per-rule-target CC checks under canonical `TARGET_IN_CC_RUN` plus
    `RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND` for bare-RET targets and `TARGET_BYTES_IN_OPERAND` for false-C3.
    Non-RET targets landing on valid non-CC instructions (`jmp`, `lea`, `mov`, `cmp`) pass without false failure.
    """
    if byte0_rva is not None:
        byte0 = byte0_rva
    _check_u_int(byte0, "byte0")
    view = _view8(cbuff)
    for item_dir in (str(TOOLS_DIR),):
        if item_dir not in sys.path:
            sys.path.insert(0, item_dir)
    import ReBloodHookAudit as rbha  # type: ignore

    base = rbha.audit_blood_hook(blood_text, clean_text=None, byte0_rva=int(byte0), fn_name=fn_name)
    findings: list[dict[str, Any]] = []

    # Preserve parser-level duplicate/shadow/unreachable/self-jump priority findings; replace base's own
    # CC-target finding with our unified `TARGET_IN_CC_RUN` record below so CC target is counted once.
    for f in base.get("findings", []):
        if f.get("code") == "TARGET_INSIDE_CC_RUN":
            continue
        row = dict(f)
        row["source_layer"] = "ReBloodHookAudit"
        findings.append(row)

    target_results: list[dict[str, Any]] = []
    targets_audited = 0
    if base.get("fn_found"):
        for r in base.get("rules", []):
            returned_keys: set[tuple[str, int]] = set()
            for ret_item in r.get("returns_values", []):
                kind = str(ret_item.get("kind"))
                if kind == "host_rva":
                    target_val = int(ret_item["target_rva"])
                    target_kind_label = "host_target"
                    delta_value = None
                elif kind == "rip_add" and include_rip_add:
                    target_val = int(r["rva"]) + int(ret_item["delta"])
                    target_kind_label = "branch_fallthrough"
                    delta_value = int(ret_item["delta"])
                else:
                    continue
                pair_key = (kind, target_val)
                if pair_key in returned_keys:
                    continue
                returned_keys.add(pair_key)
                targets_audited += 1
                t_res = verify_branch_target(
                    view, int(byte0), target_val,
                    site_rva=int(r["rva"]), segment_start_rva=segment_start_rva,
                    use_capstone=use_capstone, max_window=max_window,
                )
                target_results.append({
                    "rule_rva": int(r["rva"]),
                    "rule_rva_hex": r["rva_hex"],
                    "line": int(r["line"]),
                    "line_end": int(r["line_end"]),
                    "condition": r["condition"],
                    "unconditional_return": bool(r["outer_single_return"]),
                    "return_kind": kind,
                    "delta": delta_value,
                    "target_kind": target_kind_label,
                    "target_rva": target_val,
                    "target_rva_hex": hex(target_val),
                    "target_byte": t_res.get("target_byte"),
                    "is_ret": t_res.get("is_ret"),
                    "is_ret_opcode_byte": t_res.get("is_ret_opcode_byte"),
                    "skipped_epilogue_stack_bytes": t_res.get("skipped_epilogue_stack_bytes"),
                    "actual_cpu_ret_rsp_delta": t_res.get("actual_cpu_ret_rsp_delta"),
                    "expected_full_unwind_rsp_delta": t_res.get("expected_full_unwind_rsp_delta"),
                    "boundary_method": t_res.get("boundary_method"),
                    "codes": list(t_res.get("codes", [])),
                    "ok": t_res["ok"],
                    "status": t_res["status"],
                })
                for fobj in t_res.get("issues", []):
                    row_target = {
                        "source_layer": "ReJccBranchSafety",
                        "code": str(fobj["code"]),
                        "code_aliases": list(fobj.get("code_aliases", [])),
                        "severity": str(fobj["severity"]),
                        "rva": int(r["rva"]),
                        "rva_hex": str(r["rva_hex"]),
                        "rule_rva": int(r["rva"]),
                        "line": int(r["line"]),
                        "line_end": int(r["line_end"]),
                        "condition": str(r["condition"]),
                        "outer_single_return": bool(r["outer_single_return"]),
                        "return_kind": kind,
                        "target_kind": target_kind_label,
                        "target_rva": target_val,
                        "target_rva_hex": hex(target_val),
                        "message": str(fobj.get("message", fobj["code"])),
                    }
                    if delta_value is not None:
                        row_target["delta"] = delta_value
                    for k_copy in (
                        "cc_run_start_rva", "cc_run_end_rva", "cc_run_length",
                        "skipped_add_rsp_bytes", "skipped_pop_bytes", "skipped_add_rsp_and_pops_sum",
                        "skipped_sub_rsp_bytes", "skipped_epilogue_stack_bytes", "actual_cpu_ret_rsp_delta",
                        "expected_full_unwind_rsp_delta", "observed_post_ret_rsp_formula",
                        "emulated_post_ret_rsp", "true_full_unwind_post_ret_rsp", "enclosing_instruction",
                        "field_kind",
                    ):
                        if k_copy in fobj:
                            row_target[k_copy] = fobj[k_copy]
                    findings.append(row_target)
    elif not any(f.get("code") == "FN_NOT_FOUND" for f in findings):
        findings.append({
            "source_layer": "ReBloodHookAudit",
            "code": "FN_NOT_FOUND",
            "code_aliases": [],
            "severity": "error",
            "rva": None,
            "line": None,
            "message": f"Function `fn {fn_name}` not found in supplied Blood text.",
        })

    def _f_sort(item: dict[str, Any]) -> tuple[int, int, str, int]:
        line_v = item.get("line")
        if isinstance(line_v, int):
            lv = line_v
        elif item.get("lines"):
            lv = int(item["lines"][0])
        else:
            lv = 2**30
        return (lv, int(item.get("rva") or 0), str(item.get("code", "")), int(item.get("target_rva") or 0))

    findings.sort(key=_f_sort)
    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    infos = sum(1 for f in findings if f["severity"] == "info")
    ok_all = bool(base.get("fn_found")) and errors == 0
    _, cs_meta_now = load_capstone() if use_capstone is not False else (None, {"capstone_note": "disabled by caller", "capstone_available": False})
    cap_now = bool(cs_meta_now.get("capstone_available", False))

    return {
        "status": "pass" if ok_all else "fail",
        "ok": ok_all,
        "fn_name": fn_name,
        "fn_found": bool(base.get("fn_found")),
        "blood_fn_found": bool(base.get("fn_found")),
        "byte0_rva": int(byte0),
        "byte0_rva_hex": hex(int(byte0)),
        "rules_count": int(base.get("rules_count", 0)),
        "unique_rva_count": int(base.get("unique_rva_count", 0)),
        "targets_audited": targets_audited,
        "include_rip_add": include_rip_add,
        "capstone_available": cap_now,
        "duplicates": base.get("duplicates", []),
        "duplicate_groups": base.get("duplicate_groups", []),
        "unreachable_rules": base.get("unreachable_rules", []),
        "target_results": target_results,
        "findings": findings,
        "codes": sorted({str(f["code"]) for f in findings}),
        "error_count": errors,
        "warning_count": warnings,
        "info_count": infos,
    }


# ---------------------------------------------------------------------------
# Unknown-CC unconditional fallthrough, NULL guard and JCC triangulation models
# ---------------------------------------------------------------------------

def assess_unknown_cc_fallthrough(
    buffer: Any,
    byte0_rva: int,
    site_rva: int,
    eflags: int,
    orig_jcc_bytes: bytes | bytearray | memoryview | None = None,
    *,
    qx_start_rip_rva: int | None = None,
) -> dict[str, Any]:
    """Model VEH unknown-`CC` `qx` loop advancing RIP across `0xCC` bytes to next non-CC byte.

    That general handler behavior is an UNCONDITIONAL branch fallthrough: it is safe only when predicate
    is in fact not-taken AND skip consumes the same CC bytes as the original JCC byte length (`rip+cc_len`
    lands on the real next instruction). When predicate is taken, skip forces wrong fallthrough.
    """
    _check_u_int(byte0_rva, "byte0_rva")
    _check_u_int(site_rva, "site_rva")
    _check_u_int(eflags, "eflags")
    view = _view8(buffer)
    n = len(view)
    site_off = site_rva - byte0_rva
    start_rva = site_rva if qx_start_rip_rva is None else int(qx_start_rip_rva)
    start_off = start_rva - byte0_rva
    if start_off < 0 or start_off >= n:
        return {
            "ok": False, "status": "fail",
            "codes": ["UNKNOWN_CC_QX_START_RIP_OUT_OF_BOUNDS"],
            "issues": [{"code": "UNKNOWN_CC_QX_START_RIP_OUT_OF_BOUNDS", "severity": "error", "message": f"start RIP RVA 0x{start_rva:x} outside clean buffer"}],
        }

    cur_off = start_off
    while cur_off < n and view[cur_off] == 0xCC:
        cur_off += 1
    qx_rip_rva = int(byte0_rva) + cur_off
    cc_advance_bytes = cur_off - start_off
    site_outside_buffer_or_not_cc_message = None
    if not (0 <= site_off < n) or view[site_off] != 0xCC:
        site_outside_buffer_or_not_cc_message = f"note: site_rva 0x{site_rva:x} byte is not 0xCC (qx still advances while its start operand bytes are 0xCC)."

    jdec = decode_jcc_bytes(orig_jcc_bytes, site_rva) if orig_jcc_bytes is not None else None
    issues: list[dict[str, Any]] = []

    if jdec is None:
        issues.append({
            "code": "UNKNOWN_CC_SKIP_IS_UNCONDITIONAL_BRANCH_FALLTHROUGH",
            "code_aliases": ["UNKNOWN_CC_FORCES_FALLTHROUGH"],
            "severity": "warning",
            "qx_next_rip_rva": qx_rip_rva,
            "message": "General unknown-CC handler sets RIP to next non-CC byte = forced unconditional fallthrough through any erased Jcc.",
        })
        return {
            "ok": True, "status": "pass", "jcc_known": False,
            "qx_start_rip_rva": start_rva, "qx_next_rip_rva": qx_rip_rva, "qx_next_rip_rva_hex": hex(qx_rip_rva),
            "bytes_advanced_past_cc": cc_advance_bytes,
            "note": site_outside_buffer_or_not_cc_message or "Pure RIP advance preserves registers (RAX, RCX, flags) while unconditionally skipping branch selector.",
            "issues": issues, "codes": [i["code"] for i in issues], "all_codes": [i["code"] for i in issues],
        }

    would_take = jcc_truth(jdec["nibble"], eflags)
    target_if_unknown_skip = qx_rip_rva
    expected_at_rva = int(jdec["target_rva"]) if would_take else int(jdec["fallthrough_rva"])
    matches_unhooked_jcc = (target_if_unknown_skip == expected_at_rva)
    length_matches_cc = (int(jdec["byte_length"]) == cc_advance_bytes)
    cc_containment_note = None
    if length_matches_cc and qx_rip_rva != int(jdec["fallthrough_rva"]):
        cc_containment_note = f"advanced {cc_advance_bytes} CC bytes from 0x{start_rva:x}, landing at 0x{qx_rip_rva:x} != site+cc_len 0x{jdec['fallthrough_rva']:x}"

    if matches_unhooked_jcc:
        semantic = "fallthrough_matches_actual_not_taken_predicate"
    elif not would_take and not length_matches_cc:
        semantic = "not_taken_predicate_but_skip_consumed_wrong_noncc_padding_count"
        issues.append(_make_error_issue(
            "CC_APPEND_PAD_SKIP_OFF_TARGET",
            f"CC advance consumed {cc_advance_bytes} bytes landing at 0x{qx_rip_rva:x} while instruction fallthrough is at 0x{jdec['fallthrough_rva']:x}.",
        ))
    elif would_take and not matches_unhooked_jcc:
        semantic = "unconditional_skip_forces_fallthrough_through_taken_conditional_jump"
        issues.append(_make_error_issue(
            "UNKNOWN_CC_SKIP_FORCES_FALLTHROUGH_ON_TAKEN_JCC",
            f"Unknown-CC fallback forces RIP=0x{qx_rip_rva:x} (fallthrough), but `{jdec['mnemonic']}` under EFLAGS=0x{eflags:x} takes branch to 0x{int(jdec['target_rva']):x}. Unconditional fallthrough on taken branch steers execution into wrong block.",
            ("UNKNOWN_CC_SKIP_OVERRIDES_TAKEN_PREDICATE",),
            qx_forced_rip_rva=qx_rip_rva,
            qx_forced_rip_rva_hex=hex(qx_rip_rva),
            expected_true_rip_rva=expected_at_rva,
            expected_true_rip_hex=hex(expected_at_rva),
            jcc_mnemonic=jdec["mnemonic"],
            eflags=eflags,
            predicate_should_take=True,
            registers_preserved_by_qx_rip_only=True,
        ))
    else:
        semantic = "skip_encountered_non_fallthrough_destination_by_qx_offset"

    return {
        "ok": matches_unhooked_jcc,
        "status": "pass" if matches_unhooked_jcc else "fail",
        "jcc_known": True,
        "jcc": jdec,
        "qx_start_rip_rva": start_rva,
        "qx_next_rip_rva": qx_rip_rva,
        "qx_next_rip_rva_hex": hex(qx_rip_rva),
        "bytes_advanced_past_cc": cc_advance_bytes,
        "jcc_byte_length_matches_cc_advance": length_matches_cc,
        "jcc_length_matches_cc_advance": length_matches_cc,
        "original_fallthrough_rva": int(jdec["fallthrough_rva"]),
        "fallthrough_rva": int(jdec["fallthrough_rva"]),
        "predicates_taken_under_eflags": would_take,
        "jcc_would_take": would_take,
        "expected_unhooked_next_rip_rva": expected_at_rva,
        "expected_unhooked_next_rip_hex": hex(expected_at_rva),
        "matches_unhooked_jcc_next_rip": matches_unhooked_jcc,
        "path_semantic": semantic,
        "padding_note": cc_containment_note or site_outside_buffer_or_not_cc_message,
        "issues": issues,
        "codes": _unique_preserve_order([str(i["code"]) for i in issues]),
        "all_codes": _unique_preserve_order([str(c) for i in issues for c in ([i["code"], *i.get("code_aliases", [])])]),
    }


def assess_null_guard_fallthrough_risk(
    pointer_reg_value: int | None,
    field_deref_offset: int = 0x30,
    *,
    guard_is_null_escape: bool = True,
) -> dict[str, Any]:
    """Model pointer-guard body consequence when unknown-CC skip steers NULL `RCX` into `[rcx+offset]` read.

    For RB-tree / container root escape guard (`cmp ptr, 0` where 0 means "skip traversal loop") that must
    branch around dereference on ZF=1, executing body with pointer==0 reads `[0 + 0x30]` -> CPU AV read
    `C0000005` with `fault_va == deref_offset` (e.g. tiny `0x30`) and `ExceptionInformation[0] == 0` (data read).
    """
    _check_u_int(field_deref_offset, "field_deref_offset")
    if pointer_reg_value is not None and (not isinstance(pointer_reg_value, int) or isinstance(pointer_reg_value, bool) or pointer_reg_value < 0):
        raise ValueError("pointer_reg_value must be non-negative integer or None")
    is_null_here = (pointer_reg_value == 0)
    route_into_deref_body = bool(is_null_here and guard_is_null_escape)
    pred_fault_va = field_deref_offset if route_into_deref_body else None
    predicted_codes = ["NULL_GUARD_FORCED_FALLTHROUGH_DEREFERENCES_OFFSET_FROM_ZERO_PTR"] if route_into_deref_body else []
    return {
        "pointer_reg_rcx": pointer_reg_value,
        "pointer_reg_hex": hex(pointer_reg_value) if pointer_reg_value is not None else None,
        "pointer_is_null": is_null_here,
        "would_dereference_address_at_offset": field_deref_offset,
        "predicted_fault_va": pred_fault_va,
        "predicted_fault_va_hex": hex(pred_fault_va) if pred_fault_va is not None else None,
        "predicted_cpu_exception_code_hex": "0xc0000005" if route_into_deref_body else None,
        "predicted_exception_information0": 0 if route_into_deref_body else None,  # 0 = data read access violation
        "predicted_av_operation": "data_read" if route_into_deref_body else None,
        "null_pointer_guard_bypass_catastrophic": route_into_deref_body,
        "predicate_trust_note": "ZF=1 after cmp [ptr],0 requires JE/JZ taken around loop; unknown-CC fallthrough skips conditional protection and dereferences NULL.",
        "codes": predicted_codes,
        "status": "fail" if route_into_deref_body else "pass",
    }


def assess_rule_effect_vs_unknown_cc_skip(
    unconditional_skip_fallback_rip_rva: int,
    branch_rule_return_rip_rva: int,
    expected_intended_jcc_target_rva: int | None = None,
) -> dict[str, Any]:
    """E-085 lesson: new branch_hook rule whose `return` RIP equals unknown-CC skip has zero effect at that flags state."""
    _check_u_int(unconditional_skip_fallback_rip_rva, "unconditional_skip_fallback_rip_rva")
    _check_u_int(branch_rule_return_rip_rva, "branch_rule_return_rip_rva")
    same_as_fallback = (branch_rule_return_rip_rva == unconditional_skip_fallback_rip_rva)
    steers_from_default_path = not same_as_fallback
    codes = ["BRANCH_RULE_RETURNS_UNCHANGED_UNKNOWN_CC_FALLTHROUGH_PATH"] if same_as_fallback else []
    return {
        "unconditional_skip_fallback_rip_rva": unconditional_skip_fallback_rip_rva,
        "unconditional_skip_fallback_rip_hex": hex(unconditional_skip_fallback_rip_rva),
        "branch_rule_return_rip_rva": branch_rule_return_rip_rva,
        "branch_rule_return_rip_hex": hex(branch_rule_return_rip_rva),
        "equals_unknown_cc_default_skip_at_runtime_flags": same_as_fallback,
        "routing_differs_from_existing_skip_fallback": steers_from_default_path,
        "steering_caused_by_this_specific_rule": steers_from_default_path,
        "effect_at_observed_flags_state": "zero_steering_effect_identical_to_existing_fallback" if same_as_fallback else "rule_changes_landing_rip_away_from_default_skip",
        "matches_expected_true_jcc_taken_target_if_supplied": (
            (branch_rule_return_rip_rva == expected_intended_jcc_target_rva) if expected_intended_jcc_target_rva is not None else None
        ),
        "codes": codes,
        "status": "pass",
    }


def _as_short_jcc_dst(raw_val: bytes | bytearray | list[int] | str, expected_cc_len: int) -> dict[str, Any] | None:
    bb = bytes.fromhex(raw_val) if isinstance(raw_val, str) else (bytes(b for b in raw_val) if not isinstance(raw_val, bytes) else raw_val)
    dec = decode_jcc_bytes(bb, 0)
    if dec is not None and int(dec["byte_length"]) == int(expected_cc_len):
        return dec
    return None


def triangulate_two_byte_jcc(
    buffer: Any,
    byte0_rva: int,
    site_rva: int,
    *,
    original_jcc_length: int = 2,
    literal_crossref_jcc_bytes: Iterable[bytes | bytearray | list[int] | str] = (),
    homologous_branch_jcc_bytes: bytes | bytearray | str | None = None,
    homologous_post_vector_matches: bool = False,
    inner_already_initialized_jne_target_rva: int | None = None,
    cold_init_tail_jmp_target_rva: int | None = None,
) -> dict[str, Any]:
    """Recover an INT3(CC)-erased short Jcc (typically 2-byte `74 xx`/`75 xx`) using 3 non-coinciding methods.

    (a) Literal cross-reference sites (`cmp byte ptr [global],0` sibling sites with 100% literal identical
        opcode `0x74`/`0x75` etc): proves opcode nibble/polarity, NOT cross-site relative displacement.
    (b) Adjacent UNHOOKED homologous block's local branch bytes (`homologous_branch_jcc_bytes`) + verified
        identical post-branch instruction-size/mnemonic vector (`homologous_post_vector_matches=True`):
        byte-for-byte displacement/opcode equality valid only when blocks share instruction layout & length.
    (c) Compiler inner merge closure: inner `jne` ("already initialized" jump-over-initialization) and
        cold-init tail `jmp` reach the SAME shared continuation label.

    Asserts recovered target byte is inside clean buffer and `!= 0xCC` (`dirty != 0xCC` non-CC instruction invariant).
    """
    view = _view8(buffer)
    n = len(view)
    off = site_rva - byte0_rva
    issues: list[dict[str, Any]] = []

    if off < 0 or off >= n or view[off] != 0xCC:
        issues.append(_make_error_issue("SITE_NOT_ON_CC_BYTE", f"site RVA 0x{site_rva:x} is not a 0xCC byte in clean_text view; expected unhooked cc-form clean text."))
        return {"ok": False, "status": "fail", "site_rva": site_rva, "issues": issues, "codes": ["SITE_NOT_ON_CC_BYTE"]}

    fwd_cc_len = 0
    while off + fwd_cc_len < n and view[off + fwd_cc_len] == 0xCC:
        fwd_cc_len += 1
    run_info = find_cc_run_info(view, byte0_rva, site_rva)
    if int(original_jcc_length) != fwd_cc_len:
        issues.append(_make_error_issue(
            "CC_RUN_WIDTH_NOT_EQUAL_ORIGINAL_JCC_LENGTH",
            f"forward CC count from site 0x{site_rva:x} is {fwd_cc_len} but expected erased JCC length {int(original_jcc_length)} (adjacent CC padding may widen run or partial branch overwrite).",
            ("CC_RUN_LENGTH_MISMATCH",),
            forward_cc_length=fwd_cc_len, original_jcc_length=original_jcc_length,
        ))

    cc_len = int(original_jcc_length)

    # --- Method (a): literal cross-reference opcode nibble agreement ---
    xref_decoded: list[dict[str, Any]] = []
    for raw_src in literal_crossref_jcc_bytes:
        dec = _as_short_jcc_dst(raw_src, cc_len)
        if dec is not None:
            xref_decoded.append(dec)
        else:
            issues.append({
                "code": "XREF_JCC_BYTES_UNDECODED_OR_LENGTH_MISMATCH",
                "code_aliases": [],
                "severity": "warning",
                "raw": raw_src.hex() if isinstance(raw_src, (bytes, bytearray)) else str(raw_src),
                "message": f"Crossref sibling bytes `{raw_src}` could not decode as length-{cc_len} Jcc.",
            })

    nib_counts = Counter(int(d["nibble"]) for d in xref_decoded)
    xref_total = len(xref_decoded)
    xref_top_nib: int | None = nib_counts.most_common(1)[0][0] if nib_counts else None
    xref_top_ratio = (float(nib_counts[xref_top_nib]) / xref_total) if (nib_counts and xref_top_nib is not None) else None
    method_a = {
        "qualifying_literal_sibling_count": xref_total,
        "nibble_histogram": {JCC_NAMES[k]: v for k, v in sorted(nib_counts.items())},
        "opcode_nibble": xref_top_nib,
        "opcode_hex": hex(0x70 + xref_top_nib) if cc_len == 2 and xref_top_nib is not None else (hex(0x80 + xref_top_nib) if xref_top_nib is not None else None),
        "mnemonic": JCC_NAMES[xref_top_nib] if xref_top_nib is not None else None,
        "agreement_ratio": xref_top_ratio,
        "unanimous_opcode": (xref_top_ratio is not None and xref_top_ratio >= 1.0 and xref_total > 0),
    }
    if xref_total == 0:
        issues.append(_make_error_issue(
            "LITERAL_XREF_OPCODE_NOT_PROVEN",
            "No qualifying same-length literal crossref sibling JCC bytes supplied to establish JE(0x74) vs JNE(0x75) polarity.",
            ("XREF_OPCODE_MISSING",),
        ))
    elif not method_a["unanimous_opcode"]:
        issues.append(_make_error_issue(
            "LITERAL_XREF_OPCODE_DISAGREEMENT",
            f"Crossref literal sibling Jcc opcode nibbles are NOT 100% unanimous ({method_a['nibble_histogram']}); branch polarity not proven by literals.",
            ("JCC_OPCODE_MIXED",),
            nibble_histogram=method_a["nibble_histogram"],
        ))

    # --- Method (b): local unhooked homologous block branch bytes + exact post vector match ---
    hom_dec: dict[str, Any] | None = None
    method_b_disp_ok = False
    if homologous_branch_jcc_bytes is not None:
        hom_dec = _as_short_jcc_dst(homologous_branch_jcc_bytes, cc_len)
        if hom_dec is None:
            issues.append(_make_error_issue(
                "HOMOLOGOUS_BRANCH_BYTES_INVALID_LENGTH_OR_JCC",
                f"Homologous branch bytes {homologous_branch_jcc_bytes!r} are not a {cc_len}-byte JCC encoding.",
            ))
        elif method_a["unanimous_opcode"] and xref_top_nib is not None and int(hom_dec["nibble"]) != int(xref_top_nib):
            issues.append(_make_error_issue(
                "LITERAL_XREF_VS_HOMOLOGOUS_OPCODE_MISMATCH",
                f"Literal crossref opcode {method_a['mnemonic']} nibble disagrees with homologous local branch `{hom_dec['mnemonic']}`; branch polarity contradiction across methods, do not steer on either without reconciling.",
            ))

        if hom_dec is not None:
            if not homologous_post_vector_matches:
                issues.append(_make_error_issue(
                    "HOMOLOGOUS_POST_VECTOR_NOT_CONFIRMED_IDENTICAL",
                    f"Homologous branch displacement {hom_dec['rel_disp']} was supplied but post-branch instruction-size/mnemonic vector equality is not confirmed true (blocks with unequal instruction sizes shift target by delta bytes).",
                ))
            elif method_a["unanimous_opcode"] and xref_top_nib is not None and int(hom_dec["nibble"]) != int(xref_top_nib):
                issues.append(_make_error_issue(
                    "LITERAL_XREF_VS_HOMOLOGOUS_OPCODE_MISMATCH",
                    f"Literal crossref opcode {method_a['mnemonic']} nibble disagrees with homologous local branch `{hom_dec['mnemonic']}`; check branch polarity before hooking.",
                ))
            else:
                method_b_disp_ok = True

    method_b = {
        "homologous_branch_hex": hom_dec_bytes_hex(homologous_branch_jcc_bytes),
        "homologous_mnemonic": hom_dec["mnemonic"] if hom_dec else None,
        "homologous_rel_disp": hom_dec["rel_disp"] if hom_dec else None,
        "post_instruction_size_and_mnemonic_vector_identical": bool(homologous_post_vector_matches),
        "trusted_displacement_available": method_b_disp_ok,
    }

    # --- Method (c): inner already-init `jne` + cold-init tail `jmp` shared continuation label ---
    given_only_merge_targets: list[int] = []
    if inner_already_initialized_jne_target_rva is not None:
        given_only_merge_targets.append(int(inner_already_initialized_jne_target_rva))
    if cold_init_tail_jmp_target_rva is not None:
        given_only_merge_targets.append(int(cold_init_tail_jmp_target_rva))
    both_merge_labels_present = (
        inner_already_initialized_jne_target_rva is not None and cold_init_tail_jmp_target_rva is not None
    )
    merge_targets_agree = (
        both_merge_labels_present
        and int(inner_already_initialized_jne_target_rva) == int(cold_init_tail_jmp_target_rva)  # type: ignore[arg-type]
    )
    shared_merge_target_rva = (int(inner_already_initialized_jne_target_rva) if merge_targets_agree else None)
    if given_only_merge_targets and not merge_targets_agree:
        issues.append(_make_error_issue(
            "INNER_MERGE_TARGETS_DO_NOT_CLOSE",
            f"Inner `jne` already-initialized target ({int(inner_already_initialized_jne_target_rva):#x}) vs cold-init tail `jmp` target "
            f"({(hex(cold_init_tail_jmp_target_rva) if cold_init_tail_jmp_target_rva is not None else None)}) do not close on one shared continuation label.",
        ))

    method_c = {
        "inner_jne_already_init_target_rva": inner_already_initialized_jne_target_rva,
        "cold_init_tail_jmp_target_rva": cold_init_tail_jmp_target_rva,
        "both_shared_sources_present": both_merge_labels_present,
        "closure_verified_shared_label": merge_targets_agree,
        "shared_continuation_target_rva": shared_merge_target_rva,
        "shared_continuation_target_hex": hex(shared_merge_target_rva) if shared_merge_target_rva is not None else None,
    }

    # Combine proven opcode nibble + proven displacement -> branch instruction candidate:
    proven_nib: int | None = None
    if method_a["unanimous_opcode"] and xref_top_nib is not None:
        proven_nib = int(xref_top_nib)
    elif method_b_disp_ok and hom_dec is not None:
        proven_nib = int(hom_dec["nibble"])

    branch_instr_from_b: dict[str, Any] | None = None
    rec_disp: int | None = None
    rec_rel_source: str | None = None
    raw_bytes_hex: str | None = None

    if method_b_disp_ok and hom_dec is not None and _hom_disp_usable_for_nib(proven_nib, hom_dec, method_a) and proven_nib is not None:
        # Use homologous rel_disp, verified primitive short/near matching width:
        rel_disp_candidate = int(hom_dec["rel_disp"])
        if cc_len == 2 and not (-128 <= rel_disp_candidate <= 127):
            # Impossible range for 2-byte rel8 disp (struct decode already int8 ensures -128..127).
            rel_disp_candidate = max(-128, min(127, rel_disp_candidate))
        rec_disp = rel_disp_candidate
        rec_rel_source = "local_homologous_confirmed_post_vector_disp"
        # Rebuild direct bytes cleanly for short (cc_len==2) or near (cc_len==6):
        if cc_len == 2:
            b_enc = bytes([0x70 + proven_nib, rec_disp & 0xFF])
        else:
            b_enc = bytes([0x0F, 0x80 + proven_nib]) + struct.pack("<i", int(rec_disp))
        raw_bytes_hex = b_enc.hex()
        dec_full = decode_jcc_bytes(b_enc, site_rva)
        assert dec_full is not None
        candidate_target = int(dec_full["target_rva"])
        # Also assert method (c) merge closure if present agrees with method (b) local relative target:
        if shared_merge_target_rva is not None and candidate_target != int(shared_merge_target_rva):
            issues.append(_make_error_issue(
                "METHOD_B_TARGET_VS_MERGE_CLOSURE_TARGET_DISAGREE",
                f"Homologous-block local branch computes target 0x{candidate_target:x} while inner-merge closure converges on 0x{int(shared_merge_target_rva):x} (CC length/mapping mismatch or non-homologous block).",
                ("TRIANGULATION_TARGET_MISMATCH",),
                method_b_target_rva=candidate_target, method_c_merge_target_rva=int(shared_merge_target_rva),
            ))
    elif shared_merge_target_rva is not None:
        # Derive from merge target if homologous displacement wasn't supplied/trusted:
        resolved_disp = int(shared_merge_target_rva) - (int(site_rva) + cc_len)
        if cc_len == 2 and not (-128 <= resolved_disp <= 127):
            candidate_target = int(shared_merge_target_rva)
            rec_disp = resolved_disp
            rec_rel_source = "merge_closure_absolute_target_rel8_overflow_fallback"
        else:
            rec_disp = resolved_disp
            rec_rel_source = "inner_merge_closure_shared_label"
            if cc_len == 2 and proven_nib is not None and -128 <= rec_disp <= 127:
                b_enc = bytes([0x70 + int(proven_nib), int(rec_disp) & 0xFF])
                raw_bytes_hex = b_enc.hex()
            elif cc_len == 6 and proven_nib is not None:
                b_enc = bytes([0x0F, 0x80 + int(proven_nib)]) + struct.pack("<i", int(rec_disp))
                raw_bytes_hex = b_enc.hex()
        candidate_target = int(shared_merge_target_rva)
    else:
        raw_bytes_hex = None
        candidate_target = None

    t_byte: int | None = None
    t_non_cc: bool | None = None
    if candidate_target is not None:
        t_off = int(candidate_target) - int(byte0_rva)
        if 0 <= t_off < n:
            t_byte = int(view[t_off])
            t_non_cc = (t_byte != 0xCC)
            if t_byte == 0xCC:
                issues.append(_make_error_issue(
                    "RECOVERED_JCC_TARGET_LANDS_IN_CC",
                    f"Triangulated branch target 0x{candidate_target:x} lands on byte 0xCC (dirty != 0xCC invariant FAILED): never jump branch_hook destination onto CC padding.",
                    ("TARGET_IN_CC_RUN",),
                    target_rva=candidate_target, target_byte_hex="0xcc",
                ))
        else:
            t_non_cc = False
            issues.append(_make_error_issue(
                "RECOVERED_JCC_TARGET_OUT_OF_BOUNDS",
                f"Triangulated target RVA 0x{candidate_target:x} lies outside clean_text buffer span.",
            ))

    err_n = sum(1 for f in issues if f["severity"] == "error")
    ok_all = (err_n == 0 and candidate_target is not None and t_non_cc is True and proven_nib is not None and method_a["unanimous_opcode"])
    return {
        "ok": ok_all,
        "status": "pass" if ok_all else "fail",
        "site_rva": site_rva,
        "site_rva_hex": hex(site_rva),
        "forward_cc_bytes_from_site": fwd_cc_len,
        "cc_run_info_containing_site": run_info,
        "original_jcc_length_assumed": cc_len,
        "method_a_literal_sibling_xrefs": method_a,
        "method_b_local_homologous_layout": method_b,
        "method_c_compiler_inner_merge_closure": method_c,
        "recovered_mnemonic": JCC_NAMES[int(proven_nib)] if proven_nib is not None else None,
        "recovered_opcode_nibble": proven_nib,
        "recovered_rel_disp": rec_disp,
        "recovered_relative_disp_source": rec_rel_source,
        "recovered_jcc_bytes_hex": raw_bytes_hex,
        "recovered_target_rva": int(candidate_target) if candidate_target is not None else None,
        "recovered_target_rva_hex": hex(int(candidate_target)) if candidate_target is not None else None,
        "target_byte_value": t_byte,
        "target_byte_hex": f"0x{t_byte:02x}" if t_byte is not None else None,
        "dirty_ne_0xcc_asserted_ok": t_non_cc,
        "error_count": err_n,
        "warning_count": sum(1 for f in issues if f["severity"] == "warning"),
        "issues": issues,
        "codes": sorted({str(f["code"]) for f in issues}),
    }


def hom_dec_bytes_hex(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str) or isinstance(val, bytes):
        return val.hex() if isinstance(val, bytes) else str(val)
    return bytes(b for b in val).hex()


def _unique_preserve_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _hom_disp_usable_for_nib(proven_nib: int | None, hom_dec: dict[str, Any], method_a: dict[str, Any]) -> bool:
    if proven_nib is None:
        return False
    if method_a["unanimous_opcode"] and int(proven_nib) != int(hom_dec["nibble"]):
        return False
    return True


# ---------------------------------------------------------------------------
# In-memory synthetic self-test (pure stdlib callable; no files, VMs, or targets)
# ---------------------------------------------------------------------------

def _buf_with_hex(hex_text: str, prefix_size: int = 64, suffix_size: int = 512, fill: int = 0x90) -> tuple[bytes, int]:
    raw = bytes.fromhex(_strip_hex_ws(hex_text))
    return bytes([fill] * prefix_size) + raw + bytes([fill] * suffix_size), int(prefix_size)


def _strip_hex_ws(text: str) -> str:
    return "".join(ch for ch in text if ch not in " \t\r\n,")


def _jcc_chk(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def run_self_test() -> dict[str, Any]:
    """Run deterministic offline synthetic checks and return JSON-serializable summary dict."""
    byte0 = 0x100000
    cases: list[tuple[str, Any]] = []

    def add(name: str, fn) -> None:
        cases.append((name, fn))

    def c_flag_ret_exact_range() -> str:
        b = bytearray(0x400)
        site_off = 0x40
        b[site_off + 5] = 0xC3  # too early: outside [+6, +0x200)
        b[site_off + 6] = 0xC3  # first valid byte of half-open window
        b[site_off + 0x40] = 0xC3  # decoy later C3
        b[site_off + 0x1FF + 6] = 0  # last byte of interval (site + 0x1FF = site+511)
        r = find_flag_ret_target(bytes(b), byte0, byte0 + site_off)
        _jcc_chk(r["ok"] and r["found"], "flag_ret must find first C3 inside window")
        _jcc_chk(r["target_rva"] == byte0 + site_off + 6, "flag_ret must pick first C3 at exactly site+6")
        b[site_off + 6] = 0x90
        b[site_off + 0x40] = 0x90  # clear earlier decoy so next in-window C3 is tested at +0x100
        b[site_off + 0x200] = 0xC3  # endpoint `site_rva + 0x200` is EXCLUSIVE (excluded!)
        b[site_off + 0x100] = 0xC3  # only inner C3 now at +0x100
        r2 = find_flag_ret_target(bytes(b), byte0, byte0 + site_off)
        _jcc_chk(r2["target_rva"] == byte0 + site_off + 0x100, "exclusive endpoint boundary and first match check")
        return "first C3 in [site+6, site+0x200) respected half-open endpoints strictly"
    add("blood_flag_ret_exact_bounded_window_order", c_flag_ret_exact_range)

    def c_flag_ret_no_c3_and_oob() -> str:
        buf = b"\x90" * 0x1000
        r_noc3 = find_flag_ret_target(buf, byte0, byte0 + 0x800)
        _jcc_chk((not r_noc3["found"]) and r_noc3["target_rva"] is None and r_noc3["ok"] is False, "no C3 case expected")
        _jcc_chk("FLAG_RET_NO_C3_IN_WINDOW" in r_noc3["codes"], "no-C3 code expected")
        r_oob = find_flag_ret_target(buf, byte0, byte0 + 0x5000)
        _jcc_chk(not r_oob["ok"] and "FLAG_RET_WINDOW_OUT_OF_BOUNDS" in r_oob["codes"], "window oob error expected")
        r_partial = find_flag_ret_target(bytes.fromhex("90" * 16 + "c3") + b"\x90" * 100, byte0, byte0)
        _jcc_chk("FLAG_RET_WINDOW_PARTIAL_BUFFER" in r_partial["codes"] and r_partial["found"], "partial window warning expected")
        return "no-C3, complete OOB window and partial window cases handled cleanly"
    add("blood_flag_ret_bounds_empty_and_partial_windows", c_flag_ret_no_c3_and_oob)

    def c_ret_mid_frame_stdlib() -> str:
        buf, off = _buf_with_hex("48 83 c4 30 5b c3")
        ret_rva = byte0 + off + 5
        seg_start = byte0
        d = verify_branch_target(buf, byte0, ret_rva, segment_start_rva=seg_start, use_capstone=False)
        _jcc_chk(d["ok"] is False and d["status"] == "fail", "bare RET jumping without add30+pop must fail")
        _jcc_chk(d["is_ret"] is True, "target must be true ret")
        _jcc_chk(d["skipped_epilogue_stack_bytes"] == 56, f"skipped expected 56 got {d['skipped_epilogue_stack_bytes']}")
        _jcc_chk(d["actual_cpu_ret_rsp_delta"] == 8, f"ret CPU delta expected 8 got {d['actual_cpu_ret_rsp_delta']}")
        _jcc_chk(d["expected_full_unwind_rsp_delta"] == 64, f"full unwind delta expected 64 got {d['expected_full_unwind_rsp_delta']}")
        _jcc_chk("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND" in d["codes"], "missing exact error code")
        sev = next(f["severity"] for f in d["issues"] if f["code"] == "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND")
        _jcc_chk(sev == "error", "issue severity must be error")
        return "pure stdlib: 48 83 c4 30 5b c3 -> skipped 56, CPU ret delta 8, full delta 64, error code exact"
    add("midframe_ret_add30_pop_stdlib_56_8_64", c_ret_mid_frame_stdlib)

    def c_ret_mid_frame_capstone() -> str:
        buf, off = _buf_with_hex("48 83 c4 30 5b c3")
        ret_rva = byte0 + off + 5
        d = verify_branch_target(buf, byte0, ret_rva, segment_start_rva=byte0, use_capstone=None)
        _jcc_chk(d["is_ret"] and d["skipped_epilogue_stack_bytes"] == 56 and d["actual_cpu_ret_rsp_delta"] == 8, "capstone/auto path 56 and 8")
        _jcc_chk(d["expected_full_unwind_rsp_delta"] == 64 and "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND" in d["codes"], "expected 64 full delta")
        _jcc_chk(d["epilogue"]["chain_ends_exactly_at_ret_boundary"] is True, "chain end exact adjacency check")
        return f"auto/Capstone path agrees: method={d['epilogue']['epilogue_analyzer_method']}, skipped=56, expected=64"
    add("midframe_ret_auto_or_capstone_exact_chain_agrees", c_ret_mid_frame_capstone)

    def c_post_ret_rsp_math() -> str:
        buf, off = _buf_with_hex("48 83 c4 30 5b c3")
        local_rsp = 0x7FFFA000
        d = verify_branch_target(buf, byte0, byte0 + off + 5, entry_local_rsp=local_rsp, use_capstone=None)
        _jcc_chk(d["observed_post_ret_rsp"] == local_rsp + 8, "observed/emulated RSP after bare ret = entry local + 8")
        _jcc_chk(d["emulated_post_ret_rsp"] == local_rsp + 8, "emulated post ret rsp alias match")
        _jcc_chk(d["true_full_unwind_post_ret_rsp"] == local_rsp + 64, "true post ret after full unwind + ret = local + 64")
        _jcc_chk(d["observed_post_ret_rsp_formula"] == "entry_local_rsp + 8", "formula string exact")
        _jcc_chk(d["rsp_after_ret_shortfall_bytes"] == -56, "RSP shortfall = 8 - 64 = -56")
        _jcc_chk("RIP=0" in next(f["message"] for f in d["issues"] if f["code"] == "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND"), "message cites local-zero RIP=0 consequence")
        return "numeric RSP arithmetic proved on supplied local RSP plus symbol field present"
    add("midframe_ret_post_rsp_values_and_formula_fields", c_post_ret_rsp_math)

    def c_mov_restore_included() -> str:
        # mov r8, [rsp+0x28]; add rsp, 0x30; pop rbx; ret
        buf, off = _buf_with_hex("4c 8b 44 24 28 48 83 c4 30 5b c3")
        rva = byte0 + off + 11 - 1
        d = verify_branch_target(buf, byte0, rva, segment_start_rva=byte0, use_capstone=False)
        _jcc_chk(d["skipped_epilogue_stack_bytes"] == 56, f"epilogue mov reload must not count stack RSP delta, got {d['skipped_epilogue_stack_bytes']}")
        _jcc_chk(d["expected_full_unwind_rsp_delta"] == 64, "expected full delta 64 with mov restore in chain")
        _jcc_chk(d["epilogue"]["chain_instruction_count"] == 3, "three-token chain mov + add + pop expected")
        _jcc_chk(d["epilogue"]["chain_instructions"][0]["kind"] == "mov_reg_rsp_disp8", "first token mov reg,[rsp+imm8]")
        return "5-byte register reload token included in verified chain; RSP sum still 48+8=56 and full=64"
    add("epilogue_mov_reload_tokens_do_not_add_stack_delta", c_mov_restore_included)

    def c_add_rsp_zero_clean() -> str:
        for hx in ("48 83 c4 00 c3", "c3"):
            buf, off = _buf_with_hex(hx)
            rva = byte0 + off + len(bytes.fromhex(hx)) - 1
            for uc in (False, None):
                d = verify_branch_target(buf, byte0, rva, segment_start_rva=byte0, use_capstone=uc)
                _jcc_chk(d["is_ret"] is True and d["status"] == "pass" and d["error_count"] == 0, f"clean leaf ret after {'add rsp,0' if len(bytes.fromhex(hx)) > 1 else 'isolated'} must pass (uc={uc}): {d['codes']}")
                _jcc_chk(d["skipped_epilogue_stack_bytes"] == 0 and d["actual_cpu_ret_rsp_delta"] == 8, "zero skipped, CPU ret delta 8")
        return "bare ret and `add rsp,0; ret` cleanly pass with 0 skipped bytes"
    add("clean_zero_allocation_ret_and_add_rsp_0_pass", c_add_rsp_zero_clean)

    def c_c2_imm16() -> str:
        buf, off = _buf_with_hex("48 83 c4 20 c2 34 12")
        rva = byte0 + off + 4
        d = verify_branch_target(buf, byte0, rva, segment_start_rva=byte0, use_capstone=False)
        _jcc_chk(d["actual_cpu_ret_rsp_delta"] == 8 + 0x1234, f"C2 imm16 ret delta expected {8+0x1234} got {d['actual_cpu_ret_rsp_delta']}")
        _jcc_chk(d["skipped_epilogue_stack_bytes"] == 32, "expected skipped 32 for add rsp,0x20")
        _jcc_chk(d["expected_full_unwind_rsp_delta"] == 32 + 8 + 0x1234, "expected full delta formula")
        clean_buf, c_off = _buf_with_hex("c2 04 00")
        clean_ret_rva = byte0 + c_off
        cd = verify_branch_target(clean_buf, byte0, clean_ret_rva, use_capstone=False)
        _jcc_chk(cd["actual_cpu_ret_rsp_delta"] == 12 and cd["skipped_epilogue_stack_bytes"] == 0 and cd["status"] == "pass", "bare c2 04 00 ret skips 0 -> pass with CPU delta 12")
        return "0xC2 imm16 RET accounted exactly as 8 + imm16 on skipped and zero-skip cases"
    add("ret_near_imm16_c2_counter_exact_8_plus_imm16", c_c2_imm16)

    def c_sub_rsp_skipped() -> str:
        buf, off = _buf_with_hex("48 83 ec 20 c3")
        d = verify_branch_target(buf, byte0, byte0 + off + 4, segment_start_rva=byte0, use_capstone=False)
        _jcc_chk("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND" in d["codes"], "sub-rsp-skip must flag epilogue skip error")
        _jcc_chk(d["skipped_sub_rsp_bytes"] == 32 and d["skipped_epilogue_stack_bytes"] == -32, "sub_r rsp skipped fields non-zero recorded")
        _jcc_chk(d["skipped_epilogue_stack_bytes"] != 0, "non-zero net stack skip proven")
        _jcc_chk(d["expected_full_unwind_rsp_delta"] == -32 + 8, "expected -24 net full delta")
        return "sub rsp,0x20 before ret reported via skipped_sub_rsp_bytes=32 and net stack delta -32 non-zero"
    add("sub_rsp_before_ret_reports_skipped_allocation_nonzero", c_sub_rsp_skipped)

    def c_imm_token_0x5b_not_pop() -> str:
        # `48 83 c4 5b c3` contains byte 0x5B at end of add immediate; 0x5B standalone is pop rbx (8) but here is imm=91!
        buf, off = _buf_with_hex("48 83 c4 5b c3")
        r = verify_branch_target(buf, byte0, byte0 + off + 4, segment_start_rva=byte0, use_capstone=False)
        _jcc_chk(r["skipped_epilogue_stack_bytes"] == 0x5B, f"add rsp,0x5b skipped bytes must be 0x5B=91, got {r['skipped_epilogue_stack_bytes']}; self-sync overlap bias trap")
        _jcc_chk(len(r["epilogue"]["chain_instructions"]) == 1 and r["epilogue"]["chain_instructions"][0]["kind"] == "add_rsp_imm8", "chain must be single add_rsp_imm8, NOT forged pop byte mid-add")
        r_cs = verify_branch_target(buf, byte0, byte0 + off + 4, segment_start_rva=byte0, use_capstone=None)
        if r_cs.get("capstone", {}).get("capstone_available"):
            _jcc_chk(r_cs["skipped_epilogue_stack_bytes"] == 0x5B, "Capstone chain must also report exact 91")
        return "0x5B immediate byte inside add rsp not misparsed as 1-byte POP; chain DP handles overlap"
    add("epilogue_token_boundaries_not_overlapping_immediate_bytes", c_imm_token_0x5b_not_pop)

    def c_add_rsp_imm32_token() -> str:
        buf = bytes.fromhex("48 81 c4 00 12 00 00 5f c3" + "90" * 32)
        ret_off_i = 7 + 1
        d = verify_branch_target(buf, byte0, byte0 + ret_off_i, segment_start_rva=byte0, use_capstone=False)
        _jcc_chk(d["skipped_epilogue_stack_bytes"] == 0x1200 + 8 and d["actual_cpu_ret_rsp_delta"] == 8, "imm32 add 0x1200 (4,608) + pop 8 = 4616 skipped bytes")
        return "imm32 add rsp token size 7 + 1-byte pop rdi support verified"
    add("add_rsp_imm32_token_exact_size_and_delta", c_add_rsp_imm32_token)

    def c_cc_target_error() -> str:
        buf = bytes([0x90] * 64 + [0xCC] * 4 + [0x90] * 32)
        target_cc_rva = byte0 + 66  # inside 4-byte CC run of indices 64..67
        for uc in (False, None):
            d = verify_branch_target(buf, byte0, target_cc_rva, use_capstone=uc)
            _jcc_chk(d["status"] == "fail" and not d["is_ret"] and d["target_is_cc"] is True, "CC target must fail")
            _jcc_chk(d["codes"] == ["TARGET_IN_CC_RUN"], f"exact canonical CC code expected, got {d['codes']}")
            _jcc_chk(d["issues"][0]["severity"] == "error" and d["issues"][0]["cc_run_length"] == 4 and d["issues"][0]["cc_run_start_rva"] == byte0 + 64, "CC run extent fields exact")
        return "all 4 CC bytes target case checks canonical TARGET_IN_CC_RUN error once"
    add("cc_run_target_exact_issue_code_and_run_extent", c_cc_target_error)

    def c_immediate_embedding_capstone_off_and_on() -> str:
        # 48 B8 C3 ... = movabs rax (10 bytes with imm64 starting index+2). Put C3 inside imm (byte position 1 or 0).
        mov_buf = bytes.fromhex("48 b8 c3 11 22 33 44 55 66 77 5b c3")
        embedded_c3_off = 2
        real_ret_off = 11
        for uc in ([False] + ([True] if capstone_available() else [])):
            d_imm = verify_branch_target(mov_buf, byte0, byte0 + embedded_c3_off, segment_start_rva=byte0, use_capstone=uc)
            _jcc_chk(d_imm["status"] == "fail" and d_imm["is_ret"] is False and d_imm["is_ret_opcode_byte"] is True, f"imm C3 must not be true ret uc={uc}; is_ret={d_imm['is_ret']}")
            _jcc_chk("TARGET_BYTES_IN_OPERAND" in d_imm["all_codes"] and ("TARGET_IN_OPERAND" in d_imm["all_codes"] or "TARGET_NOT_INSN_BOUNDARY" in d_imm["all_codes"]), f"operand codes expected uc={uc}, got {d_imm['all_codes']}")
        d_real = verify_branch_target(mov_buf, byte0, byte0 + real_ret_off, segment_start_rva=byte0, use_capstone=None)
        _jcc_chk(d_real["is_ret"] is True, f"real 5b c3 ret after movabs must be verified ret: {d_real}")
        return f"embedded C3 inside movabs imm rejected across Capstone and pure stdlib modes; real ret at offset {real_ret_off} still recognized"
    add("embedded_0xc3_in_movabs_immediate_detected_not_treated_ret", c_immediate_embedding_capstone_off_and_on)

    def c_auto_no_segment_start_embedding() -> str:
        mov_cc = b"\xcc" * 4 + bytes.fromhex("48 b8 00 00 c3 22 33 44 55 66 77 00") + b"\x90" * 16
        t_rva = byte0 + 4 + 4  # C3 at 4-byte prefix CC + movabs bytes index 4 (hex `00 00 c3 22` -> byte index 4)
        _jcc_chk(mov_cc[4 + 4] == 0xC3 or [i for i, x in enumerate(mov_cc) if x == 0xC3] == [4 + 4], f"fixture C3 positions got {[i for i, x in enumerate(mov_cc) if x == 0xC3]}")
        host_off = [i for i, x in enumerate(mov_cc) if x == 0xC3][0]
        for uc in (None, False):
            d = verify_branch_target(mov_cc, byte0, byte0 + host_off, use_capstone=uc)
            _jcc_chk(d["is_ret"] is False and d["status"] == "fail" and ("TARGET_BYTES_IN_OPERAND" in d["all_codes"] or "TARGET_NOT_INSN_BOUNDARY" in d["all_codes"]), f"auto (no explicit segment start) must reject embedded C3 uc={uc}; got {d['codes']}")
        return "auto anchor path also rejects embedded C3 without needing segment_start_rva supplied"
    add("auto_mode_without_explicit_segment_also_rejects_embedded_c3", c_auto_no_segment_start_embedding)

    def c_mov_r32_imm_c3_stdlib() -> str:
        mov_buf = bytes.fromhex("b8 c3 22 33 44 90 90")
        d = verify_branch_target(mov_buf, byte0, byte0 + 1, use_capstone=False)
        _jcc_chk(d["status"] == "fail" and "TARGET_BYTES_IN_OPERAND" in d["all_codes"] and not d["is_ret"], "B8 imm32 embedded C3 caught in stdlib")
        # True `B8 11 22 33 44 C3` (5-byte mov ending right before real C3) must NOT false-flag real ret C3:
        clean_mov_then_ret = bytes.fromhex("b8 a1 a2 a3 a4 c3 90 90")
        rclean = verify_branch_target(clean_mov_then_ret, byte0, byte0 + 5, use_capstone=False)
        _jcc_chk(rclean["is_ret"] is True and rclean["status"] == "pass", f"B8 imm32 immediately before true C3 must not false-positive: {rclean['codes']}")
        return "mov r32,imm32 exact 5-byte interval excludes adjacent true C3 while catching embedded C3"
    add("mov_r32_imm32_embedded_vs_adjacent_true_ret_boundary", c_mov_r32_imm_c3_stdlib)

    def c_bounds_codes() -> str:
        buf = b"\x90" * 32
        for bad_rva in (byte0 - 1, byte0 - 1000, byte0 + 32, byte0 + 500):
            d = verify_branch_target(buf, byte0, bad_rva, use_capstone=None)
            _jcc_chk(d["codes"] == ["TARGET_BYTE_OUT_OF_BOUNDS"] and d["status"] == "fail" and d["target_byte"] is None, f"missing target byte exact code for rva {bad_rva:#x}")

    add("missing_target_byte_bounds_error_codes_below_and_above", c_bounds_codes)

    def c_c2_truncated() -> str:
        d = verify_branch_target(b"\x90\xc2\x10", 0x200, 0x201, use_capstone=False)
        _jcc_chk(d["status"] == "fail" and "TARGET_BYTE_OUT_OF_BOUNDS" in d["codes"], "truncated C2 missing imm16 byte reported cleanly")
        return "C2 imm16 truncation reported without out-of-bounds exception"
    add("ret_c2_imm16_missing_tail_bytes_clean_issue", c_c2_truncated)

    def c_normal_nonret_targets_pass() -> str:
        # Normal target vectors: jmp near, jmp short, lea, cmp global byte, 90 nop, 5-byte nop 0f1f, 66 90.
        vectors = [
            "e9 10 00 00 00", "eb 02 90 90", "48 8d 05 11 22 33 44", "80 3d 00 11 22 33 00",
            "90", "0f 1f 44 00 00", "66 90", "ff 15 20 30 40 50",
        ]
        for hx in vectors:
            raw = bytes.fromhex(hx)
            buf = b"\xcc" * 8 + raw + b"\x90" * 16
            rva = byte0 + 8
            for uc in (None, False):
                d = verify_branch_target(buf, byte0, rva, use_capstone=uc)
                _jcc_chk(d["status"] == "pass" and d["error_count"] == 0 and d["is_ret"] is False, f"normal non-RET target {hx} erroneously failed uc={uc}: {d['codes']}")
        return f"{len(vectors)} normal non-RET instruction targets (jmp/lea/cmp/nop/indirect-IAT-call) pass cleanly"
    add("normal_non_ret_jmp_lea_cmp_nop_targets_do_not_false_fail", c_normal_nonret_targets_pass)

    def c_unmapped_lead_target_synthetic() -> str:
        # Clean synthetic deep-prologue / inner-lead target pattern (byte sequence simulated in memory, not real RVA):
        # typical relocation lead target: `lea rsi, [rip+disp32]; call <helper>` or `movabs` indirect stub `ff 25 00 00 00 00`
        patterns = ["48 8d 0d 78 56 34 12 e8 aa bb cc dd", "48 83 ec 28 e8 00 00 00 00", "48 81 ec 00 04 00 00"]
        for h in patterns:
            b_p = bytes.fromhex(h) + b"\x90" * 8 + b"\xc3"
            dp = verify_branch_target(b_p, byte0, byte0, use_capstone=None)
            _jcc_chk(dp["status"] == "pass" and dp["is_ret"] is False and dp["target_byte"] == b_p[0], f"lead instruction start target must pass: {h} -> {dp['codes']}")
        return "synthetic branch_hook lead instruction patterns pass normal-target checks"
    add("synthetic_branch_lead_target_patterns_pass_as_non_ret", c_unmapped_lead_target_synthetic)

    def c_max_window() -> str:
        raised = False
        try:
            verify_branch_target(b"\xc3" + b"\x90" * 64, byte0, byte0, max_window=33)
        except ValueError:
            raised = True
        _jcc_chk(raised, "max_window=33 > EPILOGUE_WINDOW cap 32 must raise ValueError")
        # Long push-chain > 4 add tokens calculating max window sum:
        chain_h = "48 83 c4 10" * 10 + "c3"  # 10*4=40 bytes of add rsp,0x10 then ret; window 32 keeps <=32 bytes
        b_long = bytes.fromhex(chain_h) + b"\x90" * 8
        d = verify_branch_target(b_long, byte0, byte0 + 40, max_window=32, use_capstone=False)
        _jcc_chk(d["epilogue"]["chain_byte_length"] <= 32 and d["epilogue"]["chain_byte_length"] == 32, f"chain byte span must be <=32 (got {d['epilogue']['chain_byte_length']})")
        _jcc_chk(d["skipped_epilogue_stack_bytes"] == 8 * 0x10, "8 tokens within last 32 bytes sum to 8*0x10")
        return "max_window hard cap 32 enforced on CLI/function and chain span <= 32 verified"
    add("epilogue_window_limit_is_at_most_32_bytes", c_max_window)

    def c_pop_rsp_never_modded() -> str:
        v = memoryview(bytes.fromhex("5c c3"))
        t = match_epilogue_token_at(v, 0)
        _jcc_chk(t is None, "0x5C single-byte pop rsp must NOT be accepted as linear epilogue pop template")
        t_r = match_epilogue_token_at(memoryview(b"\x41\x5c"), 0)
        _jcc_chk(t_r is not None and t_r["rsp_delta"] == 8 and t_r["reg"] == "r12", "REX `41 5C` is pop r12 not pop rsp")
        return "bare `5C` excluded (changes RSP unpredictably); `41 5C` verified as pop r12 delta +8"
    add("pop_rsp_template_excluded_vs_rex_r12_pop", c_pop_rsp_never_modded)

    def c_missing_capstone_clean_raise_and_pure_stdlib_still_works() -> str:
        saved = list(_CAPSTONE_CACHE)
        try:
            _CAPSTONE_CACHE.clear()
            _CAPSTONE_CACHE.append((None, {"capstone_available": False, "capstone_note": "simulated offline no-Capstone environment"}))
            raised_typed = False
            try:
                verify_branch_target(b"\x48\x83\xc4\x30\x5b\xc3", byte0, byte0 + 5, use_capstone=True)
            except CapstoneUnavailableError:
                raised_typed = True
            _jcc_chk(raised_typed, "use_capstone=True with missing Capstone must raise CapstoneUnavailableError")
            d_std = verify_branch_target(b"\x48\x83\xc4\x30\x5b\xc3", byte0, byte0 + 5, use_capstone=False)
            _jcc_chk(d_std["is_ret"] and d_std["skipped_epilogue_stack_bytes"] == 56 and "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND" in d_std["codes"] and d_std["capstone"]["capstone_available"] is False, "stdlib fallback computes full arithmetic while honestly reporting capstone_available=False")
        finally:
            _CAPSTONE_CACHE.clear()
            _CAPSTONE_CACHE.extend(saved)
        return "Capstone-unavailableexplicit-require raises clean CapstoneUnavailableError; use_capstone=False core works without it"
    add("capstone_unavailable_clean_signal_and_working_stdlib_core", c_missing_capstone_clean_raise_and_pure_stdlib_still_works)

    def c_blood_rules_throw_ret_cc() -> str:
        # byte0 = 0x1000; target mid-RET at RVA byte0+0x200; clean jmp at RVA byte0+0x300; CC run at RVA byte0+0x400
        buf = bytearray([0x90] * 0x1000)
        patch = bytes.fromhex("48 83 c4 30 5b c3")
        buf[0x1F8:0x1F8 + len(patch)] = patch  # C3 at offset 0x1FD (site range chosen cleanly)
        ret_off_c = 0x1F8 + 5  # C3 index = 0x1FD
        buf[0x300] = 0xE9  # 5-byte E9 00000000 jmp at 0x300 (with imm zeros already 0x90? set exact 5 bytes)
        buf[0x300:0x305] = bytes.fromhex("e9 00 00 00 00")
        buf[0x400:0x406] = b"\xcc" * 6
        clean_buf = bytes(buf)

        ret_target_rva = byte0 + ret_off_c
        jmp_target_rva = byte0 + 0x300
        cc_target_rva = byte0 + 0x400
        blood_ok = (
            'fn branch_hook(rva: u64) -> u64 {\n'
            '  if rva == 0x1111 { return host + ' + hex(jmp_target_rva) + ' }\n'
            '  return 0\n'
            '}\n'
        )
        good = audit_blood_branch_rules(blood_ok, clean_buf, byte0=byte0, use_capstone=None)
        _jcc_chk(good["status"] == "pass" and good["error_count"] == 0 and good["fn_found"], f"clean normal target branch_hook rule must pass: {good['codes']}{good['findings']}")

        clean_bad_src = (
            'fn branch_hook(rva: u64) -> u64 {\n'
            f'  if rva == 0x1111 {{ return host + {hex(ret_target_rva)} }}\n'
            f'  if rva == 0x1112 {{ return host + {hex(cc_target_rva)} }}\n'
            '  return 0\n'
            '}\n'
        )
        bad = audit_blood_branch_rules(clean_bad_src, clean_buf, byte0=byte0, use_capstone=None)
        codes = [f["code"] for f in bad["findings"]]
        _jcc_chk(bad["fn_found"] is True and bad["blood_fn_found"] is True, "fn branch_hook parser must find function")
        _jcc_chk(bad["status"] == "fail" and bad["error_count"] >= 2, f"expected at least 2 errors (RET skip + CC target), got {bad['error_count']} from {codes}")
        _jcc_chk(codes.count("TARGET_IN_CC_RUN") == 1, f"CC target should produce unified one TARGET_IN_CC_RUN entry (no ReBlood overlap), got {codes}")
        _jcc_chk(codes.count("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND") == 1, f"expected one RET skip finding, got {codes}")
        ret_f = next(f for f in bad["findings"] if f["code"] == "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND")
        cc_f = next(f for f in bad["findings"] if f["code"] == "TARGET_IN_CC_RUN")
        _jcc_chk(ret_f["line"] == 2 and ret_f["severity"] == "error" and ret_f["skipped_epilogue_stack_bytes"] == 56, "rule line mapping and unwind numbers must match")
        _jcc_chk(cc_f["line"] == 3 and cc_f["cc_run_length"] == 6, "CC rule line and CC run length mapping match")
        return "audit_blood_branch_rules reuses ReBloodHookAudit parser, flags exact RET skip and CC line targets, allows jmp target"
    add("audit_blood_branch_rules_realistic_multi_rule_severities_and_lines", c_blood_rules_throw_ret_cc)

    def c_blood_duplicate_preserved_from_base() -> str:
        clean_text_buf = bytearray([0x90] * 0x1000)
        clean_text_buf[0x201:0x209] = bytes.fromhex("e9 00 00 00 00 90 90 90")
        clean_text_buf[0x202:0x207] = bytes.fromhex("48 89 11 90 90")
        b2 = (
            "fn branch_hook(rva: u64) -> u64 {\n"
            f"  if rva == 0x2000 {{ return host + {hex(byte0 + 0x202)} }} // comment host + 1\n"
            f'  if rva == 0x2000 {{ let s = "if rva == 0x4444 {{ return host + 1 }}"; return host + {hex(byte0 + 0x201)} }}\n'
            "  if rva == 0x2006 { return host + 1 }\n"
            "  return 0\n"
            "}\n"
        )
        r = audit_blood_branch_rules(b2, bytes(clean_text_buf), byte0=byte0, use_capstone=False)
        _jcc_chk("DUPLICATE_RVA_RULES" in r["codes"] and "SHADOWED_LATER_RULE" in r["codes"], f"base parser duplicates/shadow preserved: {r['codes']}")
        return "ReBloodHookAudit duplicate/comment-shielded extraction and prior findings preserved"
    add("blood_audit_preserves_reblood_parser_duplicates_and_comment_masking", c_blood_duplicate_preserved_from_base)

    def c_blood_fn_missing() -> str:
        r = audit_blood_branch_rules("fn other(x: u64) -> u64 { return 0 }\n", b"\x90" * 64, byte0=byte0)
        _jcc_chk(r["status"] == "fail" and r["fn_found"] is False and r["error_count"] >= 1 and "FN_NOT_FOUND" in r["codes"], "missing function must fail cleanly with FN_NOT_FOUND")
        return "missing branch_hook function reported as status=fail, fn_found=False without crash"
    add("blood_audit_missing_branch_hook_fn_returned_cleanly", c_blood_fn_missing)

    def c_unknown_cc_fallthrough_zf0_je_ok() -> str:
        # Site 2-byte CC at offset 8, next byte NOT CC, original JE `74 17` (0x74 nib=4: ZF=1 taken).
        # Value live 1 vs cmp 0 -> ZF=0 (eflags 0x00): JE not taken -> native is fallthrough = site+2. qx advances to site+2.
        buf = b"\x90" * 8 + b"\xcc\xcc" + b"\x90" * 64
        r = assess_unknown_cc_fallthrough(buf, byte0, byte0 + 8, 0x00, bytes.fromhex("74 17"), qx_start_rip_rva=byte0 + 8)
        _jcc_chk(r["jcc_would_take"] is False and r["bytes_advanced_past_cc"] == 2 and r["qx_next_rip_rva"] == byte0 + 10, "ZF=0 qx advances exact 2 CC bytes to site+10 fallthrough")
        _jcc_chk(r["status"] == "pass" and r["ok"] is True and r["path_semantic"] == "fallthrough_matches_actual_not_taken_predicate", f"expected pass semantic got {r['path_semantic']}")
        return "live value!=compare ZF=0 JE(0x74) is not taken: unknown-CC skip fallthrough is mathematically equivalent"
    add("unknown_cc_fallback_when_je_not_taken_zf0_safe_and_exact", c_unknown_cc_fallthrough_zf0_je_ok)

    def c_unknown_cc_taken_fails() -> str:
        buf = b"\x90" * 8 + b"\xcc" * 2 + b"\x90" * 64
        # ZF=1 -> `74 17` JE IS taken -> must jump `site+2+0x17`, unknown skip forces `site+2` wrong!
        r = assess_unknown_cc_fallthrough(buf, byte0, byte0 + 8, 0x40, bytes.fromhex("74 17"))
        _jcc_chk(r["jcc_would_take"] is True and r["ok"] is False and r["status"] == "fail", "taken JE forced to fallthrough must fail")
        _jcc_chk("UNKNOWN_CC_SKIP_FORCES_FALLTHROUGH_ON_TAKEN_JCC" in r["codes"], "missing forced-fallthrough error code")
        _jcc_chk(r["codes"] == ["UNKNOWN_CC_SKIP_FORCES_FALLTHROUGH_ON_TAKEN_JCC"], f"single clean error code expected, got {r['codes']}")
        return "taken predicate (`ZF=1` for `JE`) under unknown-CC skip detected as forced wrong fallthrough"
    add("unknown_cc_fallback_on_taken_jcc_is_forced_unconditional_fallthrough", c_unknown_cc_taken_fails)

    def c_null_guard_fallthrough_predicted_av() -> str:
        bad = assess_null_guard_fallthrough_risk(0x0, 0x30)
        _jcc_chk(bad["predicted_fault_va"] == 0x30 and bad["predicted_fault_va_hex"] == "0x30", "NULL guarded pointer deref offset 0x30: fault_va=0x30")
        _jcc_chk(bad["predicted_cpu_exception_code_hex"] == "0xc0000005" and bad["predicted_exception_information0"] == 0, "AV read info0=0 code C0000005 prediction")
        _jcc_chk(bad["null_pointer_guard_bypass_catastrophic"] is True and bad["status"] == "fail", "NULL guard bypass flagged catastrophic")
        valid = assess_null_guard_fallthrough_risk(0x20001000, 0x30)
        _jcc_chk(valid["null_pointer_guard_bypass_catastrophic"] is False and valid["status"] == "pass", "non-NULL pointer does not predict small NULL offset fault")
        return "NULL RB-tree/structure pointer guard forced into work predicts fault_va=0x30 code C0000005 info0=0 read AV"
    add("null_struct_pointer_guard_unknown_cc_fallthrough_fault_va_0x30", c_null_guard_fallthrough_predicted_av)

    def c_rule_null_effect_e085() -> str:
        r_same = assess_rule_effect_vs_unknown_cc_skip(0x50010, 0x50010, 0x50700)
        _jcc_chk(r_same["equals_unknown_cc_default_skip_at_runtime_flags"] is True and r_same["steering_caused_by_this_specific_rule"] is False, "rule returning incumbent skip destination has no steering effect")
        r_diff = assess_rule_effect_vs_unknown_cc_skip(0x50010, 0x50700, 0x50700)
        _jcc_chk(r_diff["steering_caused_by_this_specific_rule"] is True and r_diff["matches_expected_true_jcc_taken_target_if_supplied"] is True, "rule steering away to true JCC target changes state and hits intended target")
        return "E-085 rule delta vs default skip distinguished from steering caused by rule"
    add("e085_branch_rule_already_following_skip_has_zero_steering_effect", c_rule_null_effect_e085)

    def c_jcc_crosscheck_with_consensus_lib() -> str:
        tools_s = str(TOOLS_DIR)
        if tools_s not in sys.path:
            sys.path.insert(0, tools_s)
        import ReBranchConsensus as rbc  # type: ignore

        for nib in range(16):
            for f in (0x0, 0x1, 0x4, 0x40, 0x80, 0x800, 0x45, 0x841, 0xc41):
                _jcc_chk(jcc_truth(nib, f) == rbc.jcc_truth(nib, f), f"jcc truth mismatch nib={nib} f={f:#x}")
                dec_u = decode_jcc_bytes(bytes([0x70 + nib, 0x21]), 0x1000)
                _jcc_chk(dec_u is not None and dec_u["target_rva"] == 0x1000 + 2 + 0x21, "short jcc target decode")
        return "jcc_truth identical to ReBranchConsensus.jcc_truth across 16 nibbles x 9 flag vectors and short target flg"
    add("jcc_truth_identical_to_rebranch_consensus_all_nibbles", c_jcc_crosscheck_with_consensus_lib)

    def _build_jcc_triang_fixture(bad_target_cc: bool = False) -> tuple[bytes, int, int, int]:
        base_r = 0x200000
        b_arr = bytearray([0x90] * 0x5000)
        site_off = 0x2000
        b_arr[site_off:site_off + 2] = b"\xcc\xcc"
        target_off_dest = site_off + 2 + 0x17  # 0x2019
        code_target = bytes.fromhex("48 8d 05 10 20 00 00")  # lea rax, [rip+0x2010] (7-byte clean instruction head)
        b_arr[target_off_dest:target_off_dest + len(code_target)] = code_target
        if bad_target_cc:
            b_arr[target_off_dest] = 0xCC
        return bytes(b_arr), base_r, site_off, target_off_dest

    def c_triangulate_three_way_ok() -> str:
        b_fx, base_r, s_off, t_off = _build_jcc_triang_fixture(False)
        site_rva = base_r + s_off
        dest_rva = base_r + t_off
        # xref literals `74 rel` prove 0x74 (JE) opcode across 3 sibling global cmp sites with UNRELATED displacements:
        xrefs = [bytes.fromhex("74 21"), bytes.fromhex("74 3f"), bytes.fromhex("74 d2")]
        hom = bytes.fromhex("74 17")  # unhooked homologous block's same-length local block JCC, identical post vector
        t = triangulate_two_byte_jcc(
            b_fx, base_r, site_rva,
            original_jcc_length=2,
            literal_crossref_jcc_bytes=xrefs,
            homologous_branch_jcc_bytes=hom,
            homologous_post_vector_matches=True,
            inner_already_initialized_jne_target_rva=dest_rva,
            cold_init_tail_jmp_target_rva=dest_rva,
        )
        _jcc_chk(t["status"] == "pass" and t["ok"] is True, f"three-way triangulation failed: {t['codes']} / {t['issues']}")
        _jcc_chk(t["recovered_jcc_bytes_hex"] == "7417 "[:-1], "recovered exact JE bytes `74 17`")
        _jcc_chk(t["recovered_mnemonic"] == "je" and t["recovered_rel_disp"] == 0x17, "verified JE mnemonic and rel 0x17")
        _jcc_chk(t["recovered_target_rva"] == dest_rva and t["dirty_ne_0xcc_asserted_ok"] is True and t["target_byte_value"] == 0x48, f"exact target 0x{dest_rva:x} with first byte 0x48 (`lea`) non-CC: got {t['recovered_target_rva']}, byte={t['target_byte_value']}")
        _jcc_chk(t["method_c_compiler_inner_merge_closure"]["closure_verified_shared_label"] is True, "method c merge closure boolean true")
        return "three-way triangulation recovered exact literal 74 17 via xref opcode + homological disp + merge label, target 0x48 non-CC"
    add("jcc_triangulation_xref_opcode_homologous_disp_and_merge_agree_exact_74_17", c_triangulate_three_way_ok)

    def c_triangulate_three_negative_modes() -> str:
        b_fx, base_r, s_off, t_off = _build_jcc_triang_fixture(True)  # target byte deliberately CC!
        t_cc = triangulate_two_byte_jcc(
            b_fx, base_r, base_r + s_off, original_jcc_length=2,
            literal_crossref_jcc_bytes=[b"\x74\x01", b"\x74\x02"],
            homologous_branch_jcc_bytes=b"\x74\x17", homologous_post_vector_matches=True,
            inner_already_initialized_jne_target_rva=base_r + t_off, cold_init_tail_jmp_target_rva=base_r + t_off,
        )
        _jcc_chk(t_cc["status"] == "fail" and not t_cc["dirty_ne_0xcc_asserted_ok"] and "RECOVERED_JCC_TARGET_LANDS_IN_CC" in t_cc["codes"], f"CC target must reject: {t_cc['codes']}")

        b_clean, base_r, s_off, _ = _build_jcc_triang_fixture(False)
        t_mixed = triangulate_two_byte_jcc(
            b_clean, base_r, base_r + s_off, original_jcc_length=2,
            literal_crossref_jcc_bytes=[b"\x74\x01", b"\x75\x02"],
            homologous_branch_jcc_bytes=b"\x74\x17", homologous_post_vector_matches=True,
        )
        _jcc_chk(t_mixed["status"] == "fail" and "LITERAL_XREF_OPCODE_DISAGREEMENT" in t_mixed["codes"], "mixed 74/75 literal crossrefs must fail nibble consensus")

        t_novec = triangulate_two_byte_jcc(
            b_clean, base_r, base_r + s_off, original_jcc_length=2,
            literal_crossref_jcc_bytes=[b"\x74\x01"],
            homologous_branch_jcc_bytes=b"\x74\x17", homologous_post_vector_matches=False,
            inner_already_initialized_jne_target_rva=base_r + (s_off + 2 + 0x17), cold_init_tail_jmp_target_rva=base_r + (s_off + 2 + 0x17),
        )
        _jcc_chk(t_novec["status"] == "fail" and "HOMOLOGOUS_POST_VECTOR_NOT_CONFIRMED_IDENTICAL" in t_novec["codes"], "homologous bytes without vector match must flag homologous issue")
        return "3 negative triangulation modes correctly rejected into error findings"
    add("jcc_triangulation_negative_target_cc_mixed_opcode_and_unverified_vector", c_triangulate_three_negative_modes)

    def c_imm_mutability_and_validation() -> str:
        raw_b = bytearray(b"\x90" * 16 + bytes.fromhex("48 83 c4 30 5b c3") + b"\x90" * 32)
        snap = bytes(raw_b)
        verify_branch_target(raw_b, byte0, byte0 + 21)
        verify_branch_target(bytes(raw_b), byte0, byte0 + 21, use_capstone=False)
        find_flag_ret_target(raw_b, byte0, byte0)
        _jcc_chk(bytes(raw_b) == snap, "input bytearray must remain byte-identical (never mutate caller buffer)")
        for bad_args in (("bad", 1), (-1, 0), (True, 5)):
            threw = False
            try:
                verify_branch_target(raw_b, bad_args[0], bad_args[1])  # type: ignore[arg-type]
            except ValueError:
                threw = True
            _jcc_chk(threw, f"invalid byte0_rva {bad_args!r} must raise ValueError (strongly typed non-bool)")
        return "caller buffers never mutated and boolean/negative/str RVA arguments raise ValueError cleanly"
    add("read_only_purity_input_unmutated_and_typed_validation", c_imm_mutability_and_validation)

    results_list: list[dict[str, Any]] = []
    results_map: dict[str, dict[str, Any]] = {}
    for name, fn in cases:
        try:
            detail = fn()
            if not isinstance(detail, str) or not detail.strip():
                detail = "ok (assertions satisfied)"
            row = {"name": name, "pass": True, "ok": True, "detail": detail}
        except Exception as exc:  # deterministic report per check, never uncaught stack up stdout
            row = {"name": name, "pass": False, "ok": False, "detail": f"{type(exc).__name__}: {exc}"}
        results_list.append(row)
        results_map[name] = row

    pas_count = sum(1 for r in results_list if r["pass"])
    fail_count = len(results_list) - pas_count
    passed_bool = fail_count == 0
    return {
        "status": "pass" if passed_bool else "fail",
        "ok": passed_bool,
        "count": len(results_list),
        "passed": pas_count,
        "failed": fail_count,
        "total_checks": len(results_list),
        "passed_checks": pas_count,
        "failed_checks": fail_count,
        "all_checks_passed": passed_bool,
        "failures": [r["name"] for r in results_list if not r["pass"]],
        "checks": results_list,
        "named_results": {name: bool(r["pass"]) for name, r in results_map.items()},
        "details": {name: r["detail"] for name, r in results_map.items()},
    }


# ---------------------------------------------------------------------------
# Read-only CLI
# ---------------------------------------------------------------------------

def parse_int_auto(text: str | int) -> int:
    if isinstance(text, bool):
        raise argparse.ArgumentTypeError(f"integer expected, got bool {text!r}")
    if isinstance(text, int):
        return text
    s = str(text).strip()
    if not s:
        raise argparse.ArgumentTypeError("empty integer string")
    base = 16 if s.lower().startswith("0x") or s.lower().startswith("-0x") else 10
    try:
        return int(s, base)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected hex (`0x...`) or decimal integer, got {text!r}")


class _CleanArgParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ValueError(f"argument error: {message}")


def build_arg_parser() -> argparse.ArgumentParser:
    p = _CleanArgParser(
        prog="ReJccBranchSafety.py",
        description="Offline RET epilogue skip, branch_hook CC/boundary, JCC triangulation and flag_ret safety linter (read-only).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--self-test", action="store_true", help="Run deterministic in-memory synthetic self-test and emit single-line JSON")
    p.add_argument("--blood", type=Path, default=None, help="Blood source file path (e.g. replica.blood) to audit `fn branch_hook`")
    p.add_argument("--clean-text", "--clean-buffer", dest="clean_text", type=Path, default=None, help="Clean decrypted .text byte buffer file (mapped RVA = byte0 + index)")
    p.add_argument("--byte0", "--byte0-rva", dest="byte0_rva", type=parse_int_auto, default=DEFAULT_BYTE0_RVA, help="RVA corresponding to byte 0 of --clean-text buffer (default 0x1000)")
    p.add_argument("--flag-ret-site", type=parse_int_auto, action="append", default=[], metavar="HEX_RVA", help="Blood branch_hook hook RVA to model raw `flag_ret` [rva+6, rva+0x200) C3 scan (repeatable)")
    p.add_argument("--site", type=parse_int_auto, default=None, help="Site RVA paired with explicit --target audit (diagnostic context only)")
    p.add_argument("--target", "--target-rva", dest="target_rva", type=parse_int_auto, default=None, help="Audit one explicit branch_hook destination RVA from --clean-text")
    p.add_argument("--segment-start", "--segment-start-rva", dest="segment_start_rva", type=parse_int_auto, default=None, help="Optional validated non-CC linear code segment-start RVA used for Capstone chain proof")
    p.add_argument("--entry-local-rsp", type=parse_int_auto, default=None, help="Optional entry-local body RSP value to compute numeric post-RET RSP fields")
    p.add_argument("--max-window", type=int, default=DEFAULT_EPILOGUE_WINDOW, help="Backward epilogue window byte limit, in 1..32")
    p.add_argument("--fn-name", default="branch_hook", help="Blood hook function name to audit (default branch_hook)")
    p.add_argument("--include-rip-add", action="store_true", help="Also check `return rip + K` (1<=K<=32 from base parser) targets inside branch_hook")
    cap_group = p.add_mutually_exclusive_group()
    cap_group.add_argument("--no-capstone", action="store_true", help="Force pure stdlib mode (never load Capstone; piecewise instruction boundaries not claimed by disassembly)")
    cap_group.add_argument("--require-capstone", action="store_true", help="Require Capstone instruction boundary verification; exit code 2 with clean JSON error if Capstone unavailable")
    p.add_argument("--json", action="store_true", help="Request JSON summary output (all CLI runs emit single-line JSON regardless)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except ValueError as exc:
        print(json.dumps({"status": "error", "ok": False, "error_type": "ValueError", "error_message": str(exc)}, separators=(",", ":"), ensure_ascii=False))
        return 2

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, separators=(",", ":"), ensure_ascii=False))
        return 0 if res["status"] == "pass" else 1

    has_mode = (args.blood is not None) or bool(args.flag_ret_site) or (args.target_rva is not None)
    try:
        if not has_mode:
            raise ValueError("select --self-test or combine --clean-text PATH with --blood, --flag-ret-site (repeatable), --target; see --help")
        if args.byte0_rva is None or args.byte0_rva < 0:
            raise ValueError("--byte0 must be non-negative")
        for s_r in list(args.flag_ret_site) + ([args.site] if args.site is not None else []) + ([args.target_rva] if args.target_rva is not None else []):
            if s_r < 0:
                raise ValueError("all RVA parameters must be non-negative")
        if args.site is not None and args.target_rva is None:
            raise ValueError("--site requires --target")
        if (args.blood is not None or args.flag_ret_site or args.target_rva is not None) and args.clean_text is None:
            raise ValueError("--clean-text PATH is required when supplying --blood, --flag-ret-site, or --target")

        buf: bytes | None = None
        if args.clean_text is not None:
            if not args.clean_text.is_file():
                raise FileNotFoundError(f"--clean-text file not found: {args.clean_text}")
            buf = _read_clean_buffer_file(args.clean_text, "--clean-text")
        blood_text: str | None = None
        if args.blood is not None:
            if not args.blood.is_file():
                raise FileNotFoundError(f"--blood file not found: {args.blood}")
            blood_text = args.blood.read_text(encoding="utf-8")

        use_capstone_arg: bool | None
        if args.no_capstone:
            use_capstone_arg = False
        elif args.require_capstone:
            use_capstone_arg = True
        else:
            use_capstone_arg = None

        parts: dict[str, Any] = {"mode": "jcc-branch-safety-audit", "byte0_rva": args.byte0_rva, "byte0_rva_hex": hex(args.byte0_rva)}
        all_ok = True
        clean_size = len(buf) if buf is not None else 0
        parts["clean_text_length"] = clean_size

        if blood_text is not None and buf is not None:
            b_res = audit_blood_branch_rules(
                blood_text, buf, byte0=args.byte0_rva,
                segment_start_rva=args.segment_start_rva,
                use_capstone=use_capstone_arg,
                include_rip_add=args.include_rip_add,
                max_window=args.max_window,
                fn_name=args.fn_name,
            )
            parts["blood_audit"] = b_res
            all_ok = all_ok and b_res["ok"]

        if args.flag_ret_site and buf is not None:
            fr_res = [
                evaluate_flag_ret_site(
                    buf, args.byte0_rva, s_rva,
                    segment_start_rva=args.segment_start_rva,
                    entry_local_rsp=args.entry_local_rsp,
                    use_capstone=use_capstone_arg,
                    max_window=args.max_window,
                )
                for s_rva in args.flag_ret_site
            ]
            parts["flag_ret_results"] = fr_res
            if len(fr_res) == 1:
                parts["flag_ret"] = fr_res[0]
            for fr in fr_res:
                all_ok = all_ok and fr["ok"]

        if args.target_rva is not None and buf is not None:
            t_res = verify_branch_target(
                buf, args.byte0_rva, args.target_rva,
                site_rva=args.site,
                segment_start_rva=args.segment_start_rva,
                entry_local_rsp=args.entry_local_rsp,
                use_capstone=use_capstone_arg,
                max_window=args.max_window,
            )
            parts["target_report"] = t_res
            parts["target"] = t_res
            all_ok = all_ok and t_res["ok"]

        parts["ok"] = bool(all_ok)
        parts["status"] = "pass" if all_ok else "fail"
        print(json.dumps(parts, separators=(",", ":"), ensure_ascii=False))
        return 0 if all_ok else 1
    except CapstoneUnavailableError as exc:
        print(json.dumps({"status": "error", "ok": False, "error_code": "CAPSTONE_UNAVAILABLE", "error_type": type(exc).__name__, "error_message": str(exc)}, separators=(",", ":"), ensure_ascii=False))
        return 2
    except Exception as exc:
        print(json.dumps({"status": "error", "ok": False, "error_type": type(exc).__name__, "error_message": str(exc)}, separators=(",", ":"), ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
