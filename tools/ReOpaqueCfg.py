#!/usr/bin/env python3
"""Opaque-predicate-aware CFG disassembler for protected Windows x64 code.

Uses known-bits (value + known_mask) abstract interpretation over registers and
`[rsp +/- imm]` stack slots, tracks EFLAGS bits (`pushfq`/`popfq`/`and [rsp]`), and folds
ONLY provable conditional branches. Enforces non-overlapping instruction ownership
(each byte address belongs to at most one emitted instruction).

Targets VM/anti-tamper loaders (e.g. commercial protectors) using arithmetic opaque predicates,
stack-spill constant obfuscation, EFLAGS bit manipulation, and overlapping instructions.

Usage:
  python ReOpaqueCfg.py <pe> --rvas 0x10bf1b0,0xbdf2e0 --out <dir>
      [--max-insns 20000] [--max-bytes 0x80000] [--init-reg r15d=0x1b7045d5,r12d=0xd4897903]
`--init-reg` seeds known full-width register constants (e.g. recovered VM frame constants)
for the initial state of every seed; dependent branches fold only if still provably constant.
Tracks RIP-relative `lea` (exact target VA) and 1-operand `mul` (RDX:RAX product) without
clobbering multiplier operands.
"""
from __future__ import annotations

import argparse
import json
import struct
from collections import deque
from pathlib import Path

CODE_CHARS = 0x20000000 | 0x00000020
MASK64 = 0xFFFFFFFFFFFFFFFF

_REG_TABLE = {}
for _base, _r32, _r16, _r8 in (
    ("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"),
    ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
    ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
    ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl"),
):
    _REG_TABLE[_base] = (_base, 64, 0)
    _REG_TABLE[_r32] = (_base, 32, 0)
    _REG_TABLE[_r16] = (_base, 16, 0)
    _REG_TABLE[_r8] = (_base, 8, 0)
for _hi, _b in (("ah", "rax"), ("bh", "rbx"), ("ch", "rcx"), ("dh", "rdx")):
    _REG_TABLE[_hi] = (_b, 8, 8)
for _n in range(8, 16):
    _r = f"r{_n}"
    _REG_TABLE[_r] = (_r, 64, 0)
    _REG_TABLE[f"r{_n}d"] = (_r, 32, 0)
    _REG_TABLE[f"r{_n}w"] = (_r, 16, 0)
    _REG_TABLE[f"r{_n}b"] = (_r, 8, 0)

# EFLAGS bit positions
_FLAG_BITS = {"CF": 0, "TF": 8, "ZF": 6, "SF": 7, "OF": 11}


def _get_cs():
    try:
        import capstone  # type: ignore
        return capstone
    except ImportError:
        import sys
        local_sp = Path(__file__).resolve().parent.parent / ".venv" / "Lib" / "site-packages"
        if local_sp.is_dir():
            sys.path.insert(0, str(local_sp))
        import capstone  # type: ignore
        return capstone


def _load_pe_image(path: Path, seed_rvas: list[int] | None = None) -> tuple[dict, list[tuple[int, int, bytes]]]:
    data = path.read_bytes()
    seed_rvas = seed_rvas or []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + optsz
    image_base = struct.unpack_from("<Q", data, e_lfanew + 24 + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, e_lfanew + 24 + 28)[0]
    regions: list[tuple[int, int, bytes]] = []
    for i in range(nsec):
        vs, va, rs, rp = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
        chars = struct.unpack_from("<I", data, sec_off + i * 40 + 36)[0]
        has_seed = any(va <= sr < va + max(vs, rs) for sr in seed_rvas)
        if (chars & CODE_CHARS or has_seed) and rs > 0 and rp + rs <= len(data):
            chunk = data[rp:rp + rs]
            if vs and vs < len(chunk):
                chunk = chunk[:vs]
            regions.append((va, len(chunk), chunk))
    return {"image_base": image_base, "format": "pe"}, regions


def _load_raw(path: Path, base_rva: int, image_base: int):
    chunk = path.read_bytes()
    return {"image_base": image_base, "format": "raw"}, [(base_rva, len(chunk), chunk)]


def _reader(regions: list[tuple[int, int, bytes]]):
    regions = sorted(regions, key=lambda r: r[0])

    def read(rva: int, n: int) -> bytes:
        for va, size, chunk in regions:
            if va <= rva < va + size:
                off = rva - va
                return chunk[off:off + min(n, size - off)]
        return b""
    return read


class State:
    __slots__ = ("val", "km", "mem", "rsp_off", "flags")

    def __init__(self):
        self.val: dict[str, int] = {}          # base64 reg -> value bits (masked to km)
        self.km: dict[str, int] = {}           # base64 reg -> known-bit mask
        self.mem: dict[int, tuple[int, int, int]] = {}  # offset_rel_entry_rsp -> (val, width_bytes, known_mask)
        self.rsp_off = 0
        self.flags: dict[str, bool] = {}

    def clone(self) -> "State":
        s = State()
        s.val = dict(self.val)
        s.km = dict(self.km)
        s.mem = dict(self.mem)
        s.rsp_off = self.rsp_off
        s.flags = dict(self.flags)
        return s


def _wb(op_size: int) -> int:
    # Capstone Python `op.size` is already in BYTES.
    return max(1, op_size or 8)


def _read_reg64(st: State, rname: str) -> tuple[int, int, int]:
    """Returns (value_masked, known_mask_in_field_bits, field_bit_width)."""
    ent = _REG_TABLE.get(rname)
    if not ent:
        return 0, 0, 64
    base, width, shift = ent
    v = st.val.get(base, 0)
    k = st.km.get(base, 0)
    fmask = (1 << width) - 1
    if width == 32:
        # x86-64 32-bit register writes zero upper 32 bits of 64-bit reg, so low 32 always accurate from st.val if stored by 32-bit write;
        # we store 32-bit writes as exact 32-bit values in st.val with km=full 64 after clearing upper bits. Handle in _set_reg64.
        pass
    fmask_shifted = fmask << shift
    return ((v & fmask_shifted) >> shift), ((k & fmask_shifted) >> shift), width


def _set_reg64(st: State, rname: str, v: int | None, k: int = MASK64):
    ent = _REG_TABLE.get(rname)
    if not ent:
        return
    base, width, shift = ent
    if v is None:
        k = 0
        v = 0
    if width in (32, 64):
        m = (1 << width) - 1
        st.val[base] = v & m
        st.km[base] = k & m  # upper 32 known zero for 32-bit writes since bits 32..63 are known-0 via mask semantics below
        if width == 32:
            # Known mask on underlying 64-bit register includes known-0 upper 32 bits
            st.val[base] = v & 0xFFFFFFFF
            st.km[base] = (k & 0xFFFFFFFF) | 0xFFFFFFFF00000000
            st.val[base] &= st.km[base]
        else:
            st.val[base] &= st.km[base]
    else:
        mask = ((1 << width) - 1) << shift
        cur_v = st.val.get(base, 0) & ~mask
        cur_k = st.km.get(base, 0) & ~mask
        st.val[base] = (cur_v | ((v << shift) & mask)) & (cur_k | (k << shift & mask))
        st.km[base] = cur_k | ((k << shift) & mask)
        st.val[base] &= st.km[base]


def _read_op(cs, ins, op, st: State) -> tuple[int, int, int]:
    """Returns (val, known_mask, bit_width) for value operands."""
    wb = _wb(op.size)
    wbits = wb * 8
    fmask = (1 << wbits) - 1
    if op.type == cs.CS_OP_IMM:
        other = ins.operands[0] if (len(ins.operands) > 0 and ins.operands[0].type != cs.CS_OP_IMM) else None
        eff_wb = _wb(other.size) if (other is not None and other.size) else max(4, wb)
        ew = eff_wb * 8
        ef = (1 << ew) - 1
        return int(op.imm) & ef, ef, ew
    if op.type == cs.CS_OP_REG:
        v, k, rw = _read_reg64(st, ins.reg_name(op.reg))
        if rw == wbits:
            return v & fmask, k & fmask, wbits
        # 16-bit sub-register of 32-bit result from _read_reg64 already matches op.size normally
        return v & fmask, k & fmask, wbits
    if op.type == cs.CS_OP_MEM:
        m = op.mem
        rb = ins.reg_name(m.base) if m.base else ""
        ri = ins.reg_name(m.index) if m.index else ""
        if rb == "rsp" and not ri and m.segment == 0:
            addr_key = st.rsp_off + int(m.disp)
            # exact slot match OR slice of a wider slot
            hit = st.mem.get(addr_key)
            if hit and hit[1] == wb:
                return hit[0] & fmask, hit[2] & fmask, wbits
            # try sub-slice inside a wider stored qword
            for k0, (v0, w0, km0) in st.mem.items():
                if k0 <= addr_key and addr_key + wb <= k0 + w0:
                    off_bits = (addr_key - k0) * 8
                    sv = (v0 >> off_bits) & fmask
                    sk = (km0 >> off_bits) & fmask
                    return sv, sk, wbits
            return 0, 0, wbits
    return 0, 0, wbits


def _write_op(cs, ins, op, st: State, v: int, k: int, wbits: int):
    wb = wbits // 8
    fmask = (1 << wbits) - 1
    v, k = v & fmask, k & fmask
    if op.type == cs.CS_OP_REG:
        _set_reg64(st, ins.reg_name(op.reg), v, k)
        return
    if op.type == cs.CS_OP_MEM:
        m = op.mem
        rb = ins.reg_name(m.base) if m.base else ""
        ri = ins.reg_name(m.index) if m.index else ""
        if rb == "rsp" and not ri and m.segment == 0:
            addr_key = st.rsp_off + int(m.disp)
            for key in list(st.mem.keys()):
                v0, w0, _ = st.mem[key]
                if key < addr_key + wb and addr_key < key + w0:
                    # Overlapping or partial write -> drop overlapping slot conservatively unless exact
                    st.mem.pop(key, None)
            st.mem[addr_key] = (v, wb, k)
            return
        # Non-stack unknown memory write: conservatively clear flags only if caller does; leave stack slots


def _set_zf_from(z_known_ones: int, z_known_bits: int, wbits: int):
    """Set st-level flag tuple into flags dict: returns (known_zf_bool_or_None)."""
    if z_known_ones != 0:
        return False
    if (z_known_bits & ((1 << wbits) - 1)) == ((1 << wbits) - 1):
        return True
    return None


def _zf_of(flags: dict, z_known_ones: int, z_known_bits: int, wbits: int):
    res = _set_zf_from(z_known_ones, z_known_bits, wbits)
    if res is None:
        flags.pop("ZF", None)
    else:
        flags["ZF"] = res


def _sf_of(flags: dict, r_known_ones: int, r_known_bits: int, wbits: int):
    msb = 1 << (wbits - 1)
    if r_known_bits & msb:
        flags["SF"] = bool(r_known_ones & msb)
    else:
        flags.pop("SF", None)


def _eval_jcc(mn: str, f: dict[str, bool]) -> bool | None:
    zf, sf, cf = f.get("ZF"), f.get("SF"), f.get("CF")
    if mn in ("je", "jz") and zf is not None:
        return zf
    if mn in ("jne", "jnz") and zf is not None:
        return not zf
    if mn in ("ja", "jnbe") and cf is not None and zf is not None:
        return (not cf) and (not zf)
    if mn in ("jae", "jnb", "jnc") and cf is not None:
        return not cf
    if mn in ("jb", "jc", "jnae") and cf is not None:
        return cf
    if mn in ("jbe", "jna") and cf is not None and zf is not None:
        return cf or zf
    if mn == "js" and sf is not None:
        return sf
    if mn == "jns" and sf is not None:
        return not sf
    of = f.get("OF")
    if mn == "jo" and of is not None:
        return of
    if mn == "jno" and of is not None:
        return not of
    if of is not None and sf is not None:
        if mn == "jl":
            return sf != of
        if mn == "jge":
            return sf == of
        if zf is not None:
            if mn == "jle":
                return zf or (sf != of)
            if mn == "jg":
                return (not zf) and (sf == of)
    return None


def _cc_bool(mn_suffix: str, f: dict[str, bool]) -> bool | None:
    return _eval_jcc("j" + mn_suffix if not mn_suffix.startswith("j") else mn_suffix, f)


def _exec_step(cs, ins, st: State) -> dict:
    mn = ins.mnemonic
    ops = ins.operands
    out = {"kind": "normal", "targets": [], "taken": None, "pruned_reason": None}

    if mn == "jmp":
        out["kind"] = "jmp"
        if ops and ops[0].type == cs.CS_OP_IMM:
            out["targets"].append(int(ops[0].imm) & MASK64)
        return out

    if mn.startswith("j") and mn not in ("jrcxz", "jecxz"):
        out["kind"] = "jcc"
        if ops and ops[0].type == cs.CS_OP_IMM:
            out["targets"].append(int(ops[0].imm) & MASK64)
        cond = _eval_jcc(mn, st.flags)
        out["taken"] = cond
        if cond is not None:
            out["pruned_reason"] = f"opaque {mn} {'TAKEN' if cond else 'NOT-TAKEN'} (flags={dict(st.flags)})"
        return out

    if mn in ("ret", "retf"):
        out["kind"] = "ret"
        return out
    if mn in ("int3", "ud2", "hlt"):
        out["kind"] = "stop"
        return out
    if mn in ("nop", "endbr64", "endbr32", "fnop") or mn.startswith("prefetch"):
        return out

    if mn == "call":
        out["kind"] = "call"
        if ops and ops[0].type == cs.CS_OP_IMM:
            out["targets"].append(int(ops[0].imm) & MASK64)
        st.val.pop("rax", None)
        st.km.pop("rax", None)
        st.flags.clear()
        for k in list(st.mem.keys()):
            if k < 0x28:
                st.mem.pop(k, None)
        return out

    # push / pop / pushfq / popfq
    if mn in ("push", "pushfq"):
        st.rsp_off -= 8
        if mn == "pushfq":
            # EFLAGS word: known flags bits from st.flags; TF (bit 8) conservatively unknown unless tracked
            v, k = 0, 0
            for fn, bit in _FLAG_BITS.items():
                if fn in st.flags:
                    k |= (1 << bit)
                    if st.flags[fn]:
                        v |= (1 << bit)
            st.mem[st.rsp_off] = (v, 8, k)
        elif ops:
            v, k, wb = _read_op(cs, ins, ops[0], st)
            st.mem[st.rsp_off] = (v & MASK64, 8, k & MASK64)
        else:
            st.mem.pop(st.rsp_off, None)
        return out

    if mn in ("pop", "popfq"):
        addr_key = st.rsp_off
        if mn == "popfq":
            if addr_key in st.mem:
                v, w, k = st.mem[addr_key]
                for fn, bit in _FLAG_BITS.items():
                    if k & (1 << bit):
                        st.flags[fn] = bool(v & (1 << bit))
                    else:
                        st.flags.pop(fn, None)
            else:
                st.flags.clear()
        elif ops and ops[0].type == cs.CS_OP_REG:
            if addr_key in st.mem:
                v, w, k = st.mem[addr_key]
                _set_reg64(st, ins.reg_name(ops[0].reg), v, k)
            else:
                _set_reg64(st, ins.reg_name(ops[0].reg), None, 0)
        st.rsp_off += 8
        st.mem.pop(addr_key, None)
        return out

    # RSP arithmetic
    if mn in ("sub", "add") and ops and ops[0].type == cs.CS_OP_REG and ins.reg_name(ops[0].reg) == "rsp":
        if len(ops) > 1 and ops[1].type == cs.CS_OP_IMM:
            imm = int(ops[1].imm)
            st.rsp_off += -imm if mn == "sub" else imm
            st.flags.clear()
            return out
        st.flags.clear()
        st.mem.clear()
        st.rsp_off = 0
        return out

    # LEA
    if mn == "lea" and len(ops) == 2 and ops[0].type == cs.CS_OP_REG:
        m = ops[1].mem
        rb = ins.reg_name(m.base) if m.base else ""
        ri = ins.reg_name(m.index) if m.index else ""
        vb = kb = vi = ki = 0
        have_b = have_i = False
        if rb == "rip" and not ri:
            # RIP-relative LEA: target = next instruction VA + disp (ins.address is VA in caller space)
            tgt = (int(ins.address) + int(ins.size) + int(m.disp)) & MASK64
            _write_op(cs, ins, ops[0], st, tgt, MASK64, 64)
            return out
        if rb and rb != "rsp":
            vb, kb, _ = _read_reg64(st, rb)
            have_b = True
        if ri:
            vi, ki, _ = _read_reg64(st, ri)
            have_i = True
        scale = int(m.scale)
        disp = int(m.disp) & MASK64
        if rb == "rsp" and not ri:
            # Only know if rsp_off+disp is a small constant? Don't treat stack address as small int (could fold comparisons wrongly with absolute addresses); return unknown pointer
            _write_op(cs, ins, ops[0], st, 0, 0, 64)
            return out
        if not have_b and not have_i:
            _write_op(cs, ins, ops[0], st, 0, 0, 0)
            return out
        v = (disp + (vb if have_b else 0) + ((vi * scale) if have_i else 0)) & MASK64
        k = 0
        # Only mark exact value known if all inputs known
        if (not have_b or kb == MASK64) and (not have_i or ki == MASK64):
            k = MASK64
        _write_op(cs, ins, ops[0], st, v, k, 64)
        return out

    # MOV family (src_bits from _read_op is already in BITS)
    if mn.startswith("mov") and mn not in ("movs", "movsb", "movsq", "movsw") and len(ops) == 2:
        v, k, src_bits = _read_op(cs, ins, ops[1], st)
        wbits = _wb(ops[0].size) * 8
        if mn in ("movsx", "movsxd"):
            sbits = src_bits
            smask = (1 << sbits) - 1
            if k & (1 << (sbits - 1)):
                sign = 1 if (v & (1 << (sbits - 1))) else 0
                upper_mask = (1 << wbits) - 1 ^ smask if wbits < 64 else MASK64 ^ smask
                upper_known = upper_mask
                if sign:
                    v = v | upper_mask
            _write_op(cs, ins, ops[0], st, v, k | upper_known if (k & (1 << (sbits - 1))) else k, wbits)
        elif mn == "movzx":
            zmask = (1 << src_bits) - 1 if src_bits < wbits else 0
            upper_known = ((1 << wbits) - 1) ^ zmask if src_bits < wbits else 0
            _write_op(cs, ins, ops[0], st, v & zmask, (k & zmask) | upper_known, wbits)
        else:
            _write_op(cs, ins, ops[0], st, v, k, wbits)
        if ops[0].type == cs.CS_OP_REG and ins.reg_name(ops[0].reg) == "rsp":
            st.mem.clear()
            st.rsp_off = 0
        return out

    if mn == "xchg" and len(ops) == 2:
        v1, k1, w1 = _read_op(cs, ins, ops[0], st)
        v2, k2, w2 = _read_op(cs, ins, ops[1], st)
        _write_op(cs, ins, ops[0], st, v2, k2, w1)
        _write_op(cs, ins, ops[1], st, v1, k1, w2)
        return out

    # ALU ops
    if mn in ("add", "sub", "xor", "and", "or", "imul", "adc", "sbb"):
        if mn == "imul" and len(ops) == 3:
            v1, k1, wb1 = _read_op(cs, ins, ops[1], st)
            v2, k2, wb2 = _read_op(cs, ins, ops[2], st)
            wbits = _wb(ops[0].size) * 8
            a_v, a_k, b_v, b_k = v1, k1, v2, k2
            dst_write = ops[0]
        else:
            v1, k1, wb1 = _read_op(cs, ins, ops[0], st)
            v2, k2, wb2 = _read_op(cs, ins, ops[1], st) if len(ops) > 1 else (1, 1, wb1)
            wbits = wb1
            a_v, a_k, b_v, b_k = v1, k1, v2, k2
            dst_write = ops[0]

        fmask = (1 << wbits) - 1
        a_v &= fmask
        b_v &= fmask
        a_k &= fmask
        b_k &= fmask

        if mn == "and":
            ones = (a_v & a_k) & (b_v & b_k)
            zeros = ((~a_v & a_k) | (~b_v & b_k)) & fmask
            r, kr = ones, (ones | zeros) & fmask
            flags_cf = False
            flags_of = False
        elif mn == "or":
            ones = (a_v & a_k) | (b_v & b_k)
            zeros = (~a_v & a_k & ~b_v & b_k) & fmask
            r, kr = ones, (ones | zeros) & fmask
            flags_cf = False
            flags_of = False
        elif mn == "xor":
            kr = a_k & b_k
            r = (a_v ^ b_v) & kr
            flags_cf = False
            flags_of = False
        elif mn in ("add", "sub"):
            combined_k = a_k & b_k
            lbits = 0
            for bit_i in range(wbits):
                if combined_k & (1 << bit_i):
                    lbits += 1
                else:
                    break
            kr = (1 << lbits) - 1
            raw = (a_v + b_v) if mn == "add" else (a_v - b_v)
            r = raw & kr
            st.flags.pop("CF", None)
            st.flags.pop("OF", None)
            if kr == fmask:
                st.flags["CF"] = bool(raw > fmask) if mn == "add" else bool(a_v < b_v)
                sign = 1 << (wbits - 1)
                if mn == "add":
                    st.flags["OF"] = bool(((~(a_v ^ b_v)) & (a_v ^ r) & sign) != 0)
                else:
                    st.flags["OF"] = bool(((a_v ^ b_v) & (a_v ^ r) & sign) != 0)
            flags_cf = "handled"
            flags_of = None
        elif mn == "imul":
            combined_k = a_k & b_k
            lbits = 0
            for bit_i in range(wbits):
                if combined_k & (1 << bit_i):
                    lbits += 1
                else:
                    break
            kr = (1 << lbits) - 1
            r = (a_v * b_v) & kr
            flags_cf = None
            flags_of = None
        elif mn in ("adc", "sbb"):
            r, kr = 0, 0
            flags_cf = None
            flags_of = None

        _write_op(cs, ins, dst_write, st, r, kr, wbits)
        _zf_of(st.flags, r, kr, wbits)
        _sf_of(st.flags, r, kr, wbits)
        if flags_cf is not None and flags_cf != "handled":
            st.flags["CF"] = bool(flags_cf) if flags_cf is not None else False
        return out

    if mn in ("test", "cmp") and len(ops) == 2:
        a_v, a_k, wb = _read_op(cs, ins, ops[0], st)
        b_v, b_k, _ = _read_op(cs, ins, ops[1], st)
        wbits = wb
        fmask = (1 << wbits) - 1
        a_v &= fmask
        b_v &= fmask
        a_k &= fmask
        b_k &= fmask
        if mn == "test":
            r = (a_v & b_v)
            kr = ((~a_v & a_k) | (~b_v & b_k) | ((a_v & a_k) & (b_v & b_k))) & fmask
            r_known_ones = ((a_v & a_k) & (b_v & b_k)) & fmask
            _zf_of(st.flags, r_known_ones, kr, wbits)
            _sf_of(st.flags, (a_v & a_k) & (b_v & b_k), kr, wbits)
            st.flags["CF"] = False
            st.flags["OF"] = False
            return out
        msb = 1 << (wbits - 1)
        full_k = (a_k == fmask and b_k == fmask)
        # Bits where known in both and values differ -> ZF definitely False
        diff_known = ((a_v ^ b_v) & a_k & b_k) != 0
        if full_k:
            eq = (a_v == b_v)
            st.flags["ZF"] = eq
            st.flags["CF"] = a_v < b_v
            r_cmp = (a_v - b_v) & fmask
            st.flags["SF"] = bool(r_cmp & msb)
            st.flags["OF"] = bool(((a_v ^ b_v) & (a_v ^ r_cmp) & msb) != 0)
        elif diff_known:
            st.flags["ZF"] = False
            st.flags.pop("CF", None)
            st.flags.pop("SF", None)
            st.flags.pop("OF", None)
        else:
            st.flags.pop("ZF", None)
            st.flags.pop("CF", None)
            st.flags.pop("SF", None)
            st.flags.pop("OF", None)
        return out

    if mn in ("not", "neg") and len(ops) == 1:
        v, k, wb = _read_op(cs, ins, ops[0], st)
        wbits = wb
        fmask = (1 << wbits) - 1
        if mn == "not":
            _write_op(cs, ins, ops[0], st, (~v) & fmask, k, wbits)
        else:
            if k == fmask:
                r = (-v) & fmask
                _write_op(cs, ins, ops[0], st, r, fmask, wbits)
                _zf_of(st.flags, r, fmask, wbits)
                st.flags["CF"] = (v & fmask) != 0
            else:
                _write_op(cs, ins, ops[0], st, 0, 0, wbits)
                st.flags.clear()
        return out

    if mn in ("rol", "ror", "shl", "sal", "shr", "sar") and len(ops) >= 1:
        v, k, wb = _read_op(cs, ins, ops[0], st)
        cnt_v, cnt_k, _ = _read_op(cs, ins, ops[1], st) if len(ops) > 1 else (1, 1, 8)
        wbits = wb
        fmask = (1 << wbits) - 1
        if cnt_k == 0xFF or (len(ops) == 1):
            c = cnt_v
            if 0 < c <= 64:
                if mn in ("shl", "sal") and c < wbits:
                    # A bit at position i in result comes from i-c (known if known there)
                    r = (v << c) & fmask
                    kr = ((k << c) | (~0 << wbits)) & fmask  # shifted-in low bits are known 0
                    kr = ((k << c) | ((1 << c) - 1)) & fmask
                    _write_op(cs, ins, ops[0], st, r, kr, wbits)
                    _zf_of(st.flags, r, kr, wbits)
                    _sf_of(st.flags, r, kr, wbits)
                    return out
                elif mn == "shr" and c < wbits:
                    r = (v >> c) & fmask
                    kr = (k >> c) | (((1 << c) - 1) << (wbits - c))
                    kr &= fmask
                    _write_op(cs, ins, ops[0], st, r, kr, wbits)
                    _zf_of(st.flags, r, kr, wbits)
                    _sf_of(st.flags, r, kr, wbits)
                    return out
                elif mn in ("rol", "ror"):
                    cr = c % wbits
                    if cr == 0:
                        _write_op(cs, ins, ops[0], st, v, k, wbits)
                    else:
                        if mn == "rol":
                            r = ((v << cr) | (v >> (wbits - cr))) & fmask
                            kr = ((k << cr) | (k >> (wbits - cr))) & fmask
                        else:
                            r = ((v >> cr) | (v << (wbits - cr))) & fmask
                            kr = ((k >> cr) | (k << (wbits - cr))) & fmask
                        _write_op(cs, ins, ops[0], st, r, kr, wbits)
                    _zf_of(st.flags, st.val.get(_REG_TABLE.get(ins.reg_name(ops[0].reg), ("",))[0], 0), kr, wbits) if ops[0].type == cs.CS_OP_REG else None
                    return out
        # Unknown shift
        _write_op(cs, ins, ops[0], st, 0, 0, wbits)
        st.flags.clear()
        return out

    # setcc / cmovcc
    if mn.startswith("set") and mn != "set" and len(ops) == 1:
        cond = _eval_jcc("j" + mn[3:], st.flags)
        wb = _wb(ops[0].size) * 8
        if cond is not None:
            _write_op(cs, ins, ops[0], st, 1 if cond else 0, (1 << wb) - 1, wb)
        else:
            _write_op(cs, ins, ops[0], st, 0, 0, wb)
        return out

    if mn.startswith("cmov") and len(ops) == 2 and ops[0].type == cs.CS_OP_REG:
        cond = _eval_jcc("j" + mn[4:], st.flags)
        v2, k2, wb = _read_op(cs, ins, ops[1], st)
        wbits = _wb(ops[0].size) * 8
        fmask = (1 << wbits) - 1
        if cond is True:
            _write_op(cs, ins, ops[0], st, v2, k2, wbits)
        elif cond is False:
            pass  # dst unchanged, flags unchanged
        else:
            # Unknown condition: merge known bits where src and dst agree on a known bit
            v1, k1, _ = _read_op(cs, ins, ops[0], st)
            both = k1 & k2
            agree_ones = v1 & v2 & both
            agree_zeros = (~v1 & ~v2) & both
            _write_op(cs, ins, ops[0], st, agree_ones & fmask, (agree_ones | agree_zeros) & fmask, wbits)
        return out

    # movzx/movsx handled in mov above; inc/dec
    if mn in ("inc", "dec") and len(ops) == 1:
        v, k, wb = _read_op(cs, ins, ops[0], st)
        wbits = wb
        fmask = (1 << wbits) - 1
        if k == fmask:
            r = (v + (1 if mn == "inc" else -1)) & fmask
            _write_op(cs, ins, ops[0], st, r, fmask, wbits)
            _zf_of(st.flags, r, fmask, wbits)
            _sf_of(st.flags, r, fmask, wbits)
        else:
            _write_op(cs, ins, ops[0], st, 0, 0, wbits)
            st.flags.pop("ZF", None)
            st.flags.pop("SF", None)
        return out

    # 1-operand MUL (unsigned): RDX:RAX = RAX * operand; never clobber ops[0]!
    if mn == "mul" and len(ops) == 1:
        v, k, wb = _read_op(cs, ins, ops[0], st)
        fmask = (1 << wb) - 1
        ra = st.val.get("rax", 0) & fmask
        rka = st.km.get("rax", 0) & fmask
        full_k = (k & fmask) == fmask and rka == fmask
        if full_k:
            prod = ra * (v & fmask)
            if wb == 64:
                rlow, rhigh = prod & MASK64, (prod >> 64) & MASK64
            else:
                # For 8/16/32-bit mul: 16->DX:AX, 32->EDX:EAX (32-bit zero-extends into rdx/rax)
                rlow, rhigh = prod & fmask, (prod >> wb) & fmask
            _set_reg64(st, "rax", rlow, MASK64)
            _set_reg64(st, "rdx", rhigh, MASK64)
        else:
            _set_reg64(st, "rax", 0, 0)
            _set_reg64(st, "rdx", 0, 0)
        st.flags.clear()
        return out

    # Unknown instruction: invalidate register dst0 and clear flags conservatively (except flag-preserving nop-like)
    if ops and ops[0].type == cs.CS_OP_REG and mn not in ("cmp", "test", "bt", "mul", "div", "idiv"):
        _write_op(cs, ins, ops[0], st, 0, 0, _wb(ops[0].size) * 8)
    st.flags.clear()
    return out


def disassemble_seed(read_fn, base_va: int, seed_rva: int, max_insns: int = 20000, max_bytes: int = 0x80000, init_regs: dict | None = None):
    cs = _get_cs()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    seed_va = base_va + seed_rva
    lo = seed_va
    hi = seed_va + max_bytes

    emitted: dict[int, dict] = {}
    owned_bytes: set[int] = set()
    labels: set[int] = {seed_va}
    st_init = State()
    for _rn, (_rv, _rk) in (init_regs or {}).items():
        _set_reg64(st_init, _rn, _rv, _rk)
    work: deque[tuple[int, State]] = deque([(seed_va, st_init)])
    queued: set[int] = {seed_va}
    folded = 0
    skipped_overlaps = 0

    while work and len(emitted) < max_insns:
        start_va, st0 = work.popleft()
        cur = start_va
        st = st0.clone()
        while lo <= cur < hi and cur not in emitted and len(emitted) < max_insns:
            if cur in owned_bytes:
                skipped_overlaps += 1
                break
            raw = read_fn(cur - base_va, 16)
            if len(raw) < 1:
                break
            il = list(md.disasm(raw, cur, count=1))
            if not il:
                break
            ins = il[0]
            if any((cur + b) in owned_bytes for b in range(ins.size)):
                skipped_overlaps += 1
                break

            outcome = _exec_step(cs, ins, st)
            sz = ins.size
            kind = outcome["kind"]
            note = None
            branch_taken = None

            if kind == "jcc" and outcome["taken"] is not None:
                folded += 1
                tgt = outcome["targets"][0] if outcome["targets"] else None
                taken = bool(outcome["taken"])
                branch_taken = taken
                if taken and tgt is not None:
                    note = outcome["pruned_reason"] + f" -> follow {hex(tgt - base_va)}"
                else:
                    note = outcome["pruned_reason"] + " -> follow fallthrough"
                rec = {
                    "addr": cur, "rva": cur - base_va, "size": sz, "bytes": bytes(ins.bytes).hex(),
                    "mnemonic": ins.mnemonic, "op_str": ins.op_str, "note": note, "kind": kind,
                    "folded": True, "foldTaken": taken,
                    "branchTargetRva": (tgt - base_va) if tgt is not None else None,
                }
                emitted[cur] = rec
                for b in range(sz):
                    owned_bytes.add(cur + b)
                next_cur = tgt if (taken and tgt is not None) else (cur + sz)
                if next_cur is not None and lo <= next_cur < hi and next_cur not in emitted:
                    labels.add(next_cur)
                    if next_cur not in queued:
                        queued.add(next_cur)
                        work.append((next_cur, st.clone()))
                continue

            if kind == "jcc":
                tgt = outcome["targets"][0] if outcome["targets"] else None
                if tgt is not None:
                    labels.add(tgt)
                    if lo <= tgt < hi and tgt not in emitted and tgt not in queued:
                        queued.add(tgt)
                        work.append((tgt, st.clone()))
                rec = {
                    "addr": cur, "rva": cur - base_va, "size": sz, "bytes": bytes(ins.bytes).hex(),
                    "mnemonic": ins.mnemonic, "op_str": ins.op_str, "note": None, "kind": kind, "folded": False,
                    "branchTargetRva": (tgt - base_va) if tgt is not None else None,
                }
            elif kind == "jmp":
                tgt = outcome["targets"][0] if outcome["targets"] else None
                note = None
                if tgt is not None:
                    if lo <= tgt < hi and tgt not in emitted and tgt not in queued:
                        labels.add(tgt)
                        queued.add(tgt)
                        work.append((tgt, st.clone()))
                    elif tgt < lo or tgt >= hi:
                        note = f"tail jump out of window -> {hex(tgt - base_va)}" if tgt >= base_va else f"tail jump -> {hex(tgt)}"
                else:
                    note = "indirect jmp"
                rec = {
                    "addr": cur, "rva": cur - base_va, "size": sz, "bytes": bytes(ins.bytes).hex(),
                    "mnemonic": ins.mnemonic, "op_str": ins.op_str, "note": note, "kind": kind, "folded": False,
                    "branchTargetRva": (tgt - base_va) if (tgt is not None and tgt >= base_va) else None,
                }
            elif kind in ("ret", "stop"):
                rec = {
                    "addr": cur, "rva": cur - base_va, "size": sz, "bytes": bytes(ins.bytes).hex(),
                    "mnemonic": ins.mnemonic, "op_str": ins.op_str, "note": None, "kind": kind, "folded": False,
                }
            else:
                rec = {
                    "addr": cur, "rva": cur - base_va, "size": sz, "bytes": bytes(ins.bytes).hex(),
                    "mnemonic": ins.mnemonic, "op_str": ins.op_str, "note": None, "kind": kind, "folded": False,
                }
                if kind == "call" and outcome["targets"]:
                    rec["callTargetRva"] = outcome["targets"][0] - base_va

            emitted[cur] = rec
            for b in range(sz):
                owned_bytes.add(cur + b)

            if kind in ("jmp", "ret", "stop"):
                break
            cur += sz

    ordered = sorted(emitted.values(), key=lambda r: r["addr"])
    lines = [
        f"# Opaque-aware CFG disassembly seed RVA {hex(seed_rva)} (base {hex(base_va)}); "
        f"emitted={len(ordered)} foldedBranches={folded} overlapSkipped={skipped_overlaps}"
    ]
    for r in ordered:
        a = r["addr"]
        if a in labels or r is ordered[0]:
            lines.append(f"loc_{a - base_va:x}:")
        note_s = f"  ; {r['note']}" if r.get("note") else ""
        lines.append(f"  {r['rva']:08x}  {r['bytes']:<24} {r['mnemonic']:<8} {r['op_str']}{note_s}")

    summary = {
        "seedRva": hex(seed_rva),
        "instructions": len(ordered),
        "foldedBranches": folded,
        "overlapTargetsSkipped": skipped_overlaps,
        "ownedByteCount": len(owned_bytes),
        "lastRva": hex(ordered[-1]["rva"]) if ordered else None,
    }
    return "\n".join(lines) + "\n", summary


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path, help="PE file or raw code binary (--raw)")
    p.add_argument("--raw", action="store_true", help="treat input as raw code bytes rather than PE")
    p.add_argument("--base-rva", type=lambda s: int(s, 0), default=0x1000, help="RVA of byte 0 in --raw mode")
    p.add_argument("--image-base", type=lambda s: int(s, 0), default=None)
    p.add_argument("--rvas", required=True, help="comma-separated seed RVAs (hex with 0x or decimal)")
    p.add_argument("--max-insns", type=int, default=20000)
    p.add_argument("--max-bytes", type=lambda s: int(s, 0), default=0x80000)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--init-reg", default="", help="comma-separated register seed values, e.g. r15d=0x1b70,r12d=0xd489 (assumes full operand-width bits known)")
    args = p.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    if args.raw:
        layout, regions = _load_raw(args.input, args.base_rva, args.image_base or 0)
    else:
        seed_list = [int(x.strip(), 16) if x.strip().lower().startswith("0x") else int(x.strip()) for x in args.rvas.split(",") if x.strip()]
        layout, regions = _load_pe_image(args.input, seed_list)
    if not regions:
        raise SystemExit("No code sections found in input")
    base_va = layout["image_base"]
    read_rva = _reader(regions)

    parsed_init = {}
    if args.init_reg:
        for item in args.init_reg.split(","):
            item = item.strip()
            if not item:
                continue
            rn, vs = item.split("=", 1)
            rn = rn.strip().lower()
            ent = _REG_TABLE.get(rn)
            if not ent:
                raise SystemExit(f"Unknown register in --init-reg: {rn}")
            vv = int(vs.strip(), 0)
            km = ((1 << ent[1]) - 1) << ent[2]
            parsed_init[rn] = (vv, km)

    summaries = []
    for part in args.rvas.split(","):
        s = part.strip()
        if not s:
            continue
        rva = int(s, 16) if s.lower().startswith("0x") else int(s)
        txt, summ = disassemble_seed(lambda off, n: read_rva(off, n), base_va, rva, args.max_insns, args.max_bytes, init_regs=parsed_init)
        (args.out / f"cfg_{rva:x}.s").write_text(txt, encoding="utf-8")
        summaries.append(summ)

    (args.out / "summary.json").write_text(json.dumps({"baseVa": hex(base_va), "seeds": summaries}, indent=2), encoding="utf-8")
    print(json.dumps({"status": "pass", "out": str(args.out), "seeds": summaries}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
