#!/usr/bin/env python3
"""ReBranchConsensus — recover conditional Jcc targets at `0xCC` branch erasure sites from unhooked sibling consensus.

Target pattern:
Protectors/anti-tamper engines overwrite individual conditional jump instructions with runs of `0xCC` bytes
(`int3`) of length `cc_len`. A user-mode emulation layer (e.g. a Vectored Exception Handler hooking
EXCEPTION_BREAKPOINT `0x80000003` with a `branch_hook(rip, flags, host)` callback) intercepts them before execution
of the original instruction bytes and must return either the taken target address (`host + target_rva`) or the
post-instruction fallthrough address (`rip + cc_len`).

Recovery model implemented here:
  1. Explicit RVA coordinate invariant: byte `i` in `--clean-text` corresponds to RVA `byte0_rva + i`
     (`--byte0-rva` defaults to `0x1000`, so non-`0x1000` offsets are explicitly supported and tested). All
     Capstone disassembly calls pass virtual start address in that exact same coordinate space, and all returned
     targets are RVA values in that space.
  2. Prologue-consensus reference boundaries: collect linear Capstone sweeps starting at standard x64 prologue
     byte prefixes within `--back` bytes before `r` that reach instruction boundaries exactly at BOTH `r` (start
     of erased instruction) and `r + cc_len` (first post-erasure byte). Choose the modal post-mnemonic instruction
     signature; among matching chains choose the latest prologue (most local enclosing context), yielding exact
     `pre_ins` (instructions right before `r`) and `post_ins` (instructions starting right at `r + cc_len`).
  3. Masked structural sibling pattern: build MULTIPLE widths `(pre_n, post_n)` from widest to narrower. For each
     instruction mask ONLY RIP-relative displacements, relative `call` / `j*` immediates, and stack frame
     `[rbp/rsp]` displacements; keep every non-address byte exact (struct offsets on object registers, `test` and
     `cmp` immediates like `0x7f` or `6`, opcode and ModRM register selections). Wrap pre-masked bytes + explicit
     regex JCC group + post-masked bytes:
         (?P<br>[\x70-\x7f].|\x0f[\x80-\x8f].{4})
     Only real short (2-byte rel8) or near (6-byte rel32) Jcc encodings match — never `0xCC` and never partial
     instructions.
  4. Strict same-size rule: use only unhooked match candidates whose Jcc instruction length equals `cc_len`.
     For them branch start, byte length, and jump encoding match the erased instruction, so exact branch target
     RVA at the CC site is `target_rva_here = r_cc + (target_rva_twin - twin_branch_start_rva)`.
  5. Multi-width, instruction-boundary, and JCC-nibble agreement gate: a rule is `PROVEN_UNANIMOUS_SAME_SIZE`
     only when:
       a. At least `--min-agree-widths` context widths each have >= `--min-count` same-size unhooked matches and
          100% unanimous `(mnemonic, displacement offset)` result within that width;
       b. Every one of those qualifying widths maps `r_cc` to the SAME target RVA and same JCC nibble; and
       c. That target RVA is an exact instruction start in the locally verified Capstone chain starting at
          this site's post-CC boundary (`r + cc_len`) (or pre-branch chain for backward targets).
     Ambiguous or conflicting sites are reported with non-proven verdict labels and never emitted in `--emit-blood`.

Capstone is imported lazily (only required for linear disassembly / `--self-test` integration steps). Pure decoder,
EFlags truth table, Blood helper emitter, and regex assembly work without Capstone.

Examples:
  python tools/ReBranchConsensus.py --clean-text analysis/clean_text.bin --byte0-rva 0x1000 \
      --sites 0x3915a84:2,0x394c4fc:2 --min-count 3 --emit-blood
  python tools/ReBranchConsensus.py --self-test
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import itertools
import json
import mmap
import re
import struct
import sys
from pathlib import Path

JCC_NAMES = (
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
)

BLOOD_JCC_EXPRS = (
    "(flags & 2048) != 0",                                                    # 0: OF
    "(flags & 2048) == 0",                                                    # 1: !OF
    "(flags & 1) != 0",                                                       # 2: CF
    "(flags & 1) == 0",                                                       # 3: !CF
    "(flags & 64) != 0",                                                      # 4: ZF
    "(flags & 64) == 0",                                                      # 5: !ZF
    "((flags & 1) != 0) || ((flags & 64) != 0)",                              # 6: CF || ZF (jbe)
    "((flags & 1) == 0) && ((flags & 64) == 0)",                              # 7: !CF && !ZF (ja)
    "(flags & 128) != 0",                                                     # 8: SF
    "(flags & 128) == 0",                                                     # 9: !SF
    "(flags & 4) != 0",                                                       # 10: PF
    "(flags & 4) == 0",                                                       # 11: !PF
    "(((flags >> 7) & 1) != ((flags >> 11) & 1))",                            # 12: SF != OF (jl)
    "(((flags >> 7) & 1) == ((flags >> 11) & 1))",                            # 13: SF == OF (jge)
    "(((flags & 64) != 0) || (((flags >> 7) & 1) != ((flags >> 11) & 1)))",   # 14: ZF || (SF != OF) (jle)
    "(((flags & 64) == 0) && (((flags >> 7) & 1) == ((flags >> 11) & 1)))",   # 15: !ZF && (SF == OF) (jg)
)

PROLOGUE_PREFIXES = (
    bytes.fromhex("48895c24"), bytes.fromhex("48897424"), bytes.fromhex("48897c24"),
    b"\x40\x53", b"\x40\x55", b"\x40\x56", b"\x40\x57",
    b"\x48\x83\xec", b"\x48\x81\xec", b"\x4c\x8b\xdc", b"\x48\x8b\xc4",
    b"\x56\x57", b"\x41\x54", b"\x41\x55", b"\x41\x56", b"\x41\x57",
    bytes.fromhex("534883ec"), bytes.fromhex("554883ec"), bytes.fromhex("554881ec"),
)


# ---------------------------------------------------------------------------
# Pure stdlib core (no Capstone import)
# ---------------------------------------------------------------------------

def decode_jcc(br: bytes, branch_start: int) -> tuple | None:
    """Decode exact Jcc bytes -> (mnemonic, nibble_index, byte_length, target_in_same_coordinate_space), else None."""
    if len(br) == 2 and 0x70 <= br[0] <= 0x7F:
        rel = int.from_bytes(br[1:2], "little", signed=True)
        return JCC_NAMES[br[0] & 0x0F], (br[0] & 0x0F), 2, branch_start + 2 + rel
    if len(br) == 6 and br[0] == 0x0F and 0x80 <= br[1] <= 0x8F:
        rel = int.from_bytes(br[2:6], "little", signed=True)
        return JCC_NAMES[br[1] & 0x0F], (br[1] & 0x0F), 6, branch_start + 6 + rel
    return None


def jcc_truth(nib: int, flags: int) -> bool:
    if nib < 0 or nib > 15:
        raise ValueError(f"Jcc nibble out of range: {nib}")
    cf = (flags & 0x1) != 0
    pf = (flags & 0x4) != 0
    zf = (flags & 0x40) != 0
    sf = (flags & 0x80) != 0
    of = (flags & 0x800) != 0
    table = (
        of, not of, cf, not cf, zf, not zf, cf or zf, (not cf) and (not zf),
        sf, not sf, pf, not pf, sf != of, sf == of, zf or (sf != of), (not zf) and (sf == of),
    )
    return table[nib]


def blood_helper_lines() -> list[str]:
    """Emit Blood `fn jcc_take(nib: u64, flags: u64) -> u64` returning integer 1/0.

    Blood separates statements with newline or `;`, not bare space after `}`. Each nibble block writes
    `{ return 1 }` on its own newline followed by `return 0` on the next line so Blood parser accepts it cleanly.
    """
    lines = ["fn jcc_take(nib: u64, flags: u64) -> u64 {"]
    for nib, expr in enumerate(BLOOD_JCC_EXPRS):
        lines.append(f"  if nib == {nib} {{")
        lines.append(f"    if {expr} {{ return 1 }}")
        lines.append("    return 0")
        lines.append("  }")
    lines.append("  0")
    lines.append("}")
    return lines


def format_blood_rule(rva: int, cc_len: int, nib: int, target_rva: int) -> str:
    return (
        f"  if rva == {rva:#x} {{ if jcc_take({nib}, flags) != 0 "
        f"{{ return host + {target_rva:#x} }} else {{ return rip + {cc_len} }} }}"
    )


def assemble_masked_regex(parts: list[tuple[bytes, set]]) -> bytes:
    """Compile regex bytes where `idx in wildcard_set` byte positions match `.` and all other positions must be exact."""
    chunks = []
    literal_run = bytearray()
    for byte_seq, wildcards in parts:
        for idx, byte_val in enumerate(byte_seq):
            if idx in wildcards:
                if literal_run:
                    chunks.append(re.escape(bytes(literal_run)))
                    literal_run.clear()
                chunks.append(b".")
            else:
                literal_run.append(byte_val)
    if literal_run:
        chunks.append(re.escape(bytes(literal_run)))
    return b"".join(chunks)


def build_sibling_pattern(pre_parts: list, post_parts: list) -> bytes:
    if not pre_parts or not post_parts:
        raise ValueError("both pre and post pattern slices must contain at least one instruction")
    return (
        assemble_masked_regex(pre_parts)
        + rb"(?P<br>[\x70-\x7f].|\x0f[\x80-\x8f].{4})"
        + assemble_masked_regex(post_parts)
    )


def eval_bool_expr_on_flags(expr: str, flags: int) -> bool:
    """Offline restricted AST evaluator of emitted Blood expressions (rejects arbitrary names/calls/operators)."""
    tree = ast.parse(expr.replace("&&", " and ").replace("||", " or "), mode="eval")

    class Interpreter(ast.NodeVisitor):
        def visit_Expression(self, node):
            return self.visit(node.body)

        def visit_BinOp(self, node):
            left = self.visit(node.left)
            right = self.visit(node.right)
            if isinstance(node.op, ast.BitAnd):
                return left & right
            if isinstance(node.op, ast.RShift):
                return left >> right
            raise AssertionError(f"disallowed BinOp: {type(node.op).__name__}")

        def visit_BoolOp(self, node):
            vals = [bool(self.visit(v)) for v in node.values]
            if isinstance(node.op, ast.And):
                return all(vals)
            if isinstance(node.op, ast.Or):
                return any(vals)
            raise AssertionError(f"disallowed BoolOp: {type(node.op).__name__}")

        def visit_Compare(self, node):
            left = self.visit(node.left)
            out = []
            for op, comp in zip(node.ops, node.comparators):
                right = self.visit(comp)
                if isinstance(op, ast.Eq):
                    out.append(left == right)
                elif isinstance(op, ast.NotEq):
                    out.append(left != right)
                else:
                    raise AssertionError(f"disallowed Compare: {type(op).__name__}")
                left = right
            return all(out)

        def visit_Name(self, node):
            if node.id == "flags":
                return flags
            raise AssertionError(f"disallowed name {node.id}")

        def visit_Constant(self, node):
            if type(node.value) is int:
                return node.value
            raise AssertionError(f"disallowed constant {node.value!r}")

        def generic_visit(self, node):
            raise AssertionError(f"disallowed AST node {type(node).__name__}")

    return bool(Interpreter().visit(tree))


# ---------------------------------------------------------------------------
# Capstone-backed linear reference stream and consensus search
# ---------------------------------------------------------------------------

def _cs_deps():
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        from capstone.x86_const import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP, X86_REG_RBP
    except ImportError as exc:
        raise RuntimeError("ReBranchConsensus linear analysis requires Python package `capstone`") from exc
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    return cs, (X86_OP_MEM, X86_REG_RIP, X86_REG_RSP, X86_REG_RBP)


def instruction_mask_info(ins, consts) -> tuple[bytes, set]:
    m_const, rip_r, rsp_r, rbp_r = consts
    raw = bytes(ins.bytes)
    wild = set()
    for operand in ins.operands:
        if operand.type == m_const and ins.disp_size > 0 and operand.mem.base in (rip_r, rsp_r, rbp_r):
            off = int(ins.disp_offset)
            for k in range(off, min(len(raw), off + int(ins.disp_size))):
                if 0 <= k < len(raw):
                    wild.add(k)
    enc = getattr(ins, "encoding", None)
    imm_off = int(getattr(enc, "imm_offset", 0)) if enc is not None else 0
    imm_size = int(getattr(enc, "imm_size", 0)) if enc is not None else 0
    if imm_size and (ins.mnemonic.startswith("j") or ins.mnemonic == "call"):
        for k in range(imm_off, min(len(raw), imm_off + imm_size)):
            if 0 <= k < len(raw):
                wild.add(k)
    return raw, wild


def ins_to_parts(ins_list: list, consts) -> list[tuple[bytes, set]]:
    return [instruction_mask_info(ins, consts) for ins in ins_list]


def linear_chain_rva(buf, byte0_rva: int, start_rva: int, stop_limit_rva: int) -> list:
    cs, _ = _cs_deps()
    start_idx = start_rva - byte0_rva
    if start_idx < 0 or start_idx >= len(buf) or stop_limit_rva <= start_rva:
        return []
    stop_idx = min(len(buf), start_idx + (stop_limit_rva - start_rva) + 32)
    chunk = bytes(buf[start_idx:stop_idx])
    out = []
    expected = start_rva
    for ins in cs.disasm(chunk, start_rva):
        if ins.address != expected or ins.size == 0:
            break
        out.append(ins)
        expected += ins.size
        if expected >= stop_limit_rva:
            break
    return out


def reference_context_rva(buf, byte0_rva: int, rva: int, cc_len: int, back: int = 2500, fwd: int = 256):
    lo_rva = max(byte0_rva, rva - back)
    search_end_rva = max(lo_rva, rva - 16)
    seed_starts = set()
    for prefix in PROLOGUE_PREFIXES:
        pos = buf.find(prefix, lo_rva - byte0_rva, max(0, search_end_rva - byte0_rva))
        while pos != -1:
            start_rva = byte0_rva + pos
            if lo_rva <= start_rva <= rva - 8:
                seed_starts.add(start_rva)
            pos = buf.find(prefix, pos + 1, max(0, search_end_rva - byte0_rva))

    post_groups: dict = {}
    post_counts: Counter = Counter()
    for s in sorted(seed_starts):
        chain = linear_chain_rva(buf, byte0_rva, s, rva + cc_len + fwd)
        by_addr = {ins.address: idx for idx, ins in enumerate(chain)}
        if rva not in by_addr or (rva + cc_len) not in by_addr:
            continue
        ir = by_addr[rva]
        ipost = by_addr[rva + cc_len]
        if ipost <= ir:
            continue
        pre = chain[:ir]
        post = chain[ipost:]
        post_key = tuple(ins.mnemonic for ins in post[:12])
        post_counts[post_key] += 1
        post_groups.setdefault(post_key, []).append((s, pre, post))

    if not post_counts:
        return [], []

    modal_post_key = post_counts.most_common(1)[0][0]
    _, pre_best, post_best = max(post_groups[modal_post_key], key=lambda item: item[0])
    return pre_best, post_best


def target_on_verified_chain(pre_ins: list, rva_cc: int, cc_len: int, target_rva: int, buf, byte0_rva: int) -> bool:
    if target_rva >= rva_cc + cc_len:
        chain = linear_chain_rva(buf, byte0_rva, rva_cc + cc_len, target_rva + 64)
        expected = rva_cc + cc_len
        for ins in chain:
            if ins.address != expected:
                return False
            if ins.address == target_rva:
                return True
            expected += ins.size
        return False
    pre_addrs = {ins.address for ins in pre_ins}
    return target_rva in pre_addrs


def _pre_literal_runs(parts: list[tuple[bytes, set]]) -> tuple[int, list[tuple[int, int, int, bytes]]]:
    """Return `(total_byte_len, runs)` of contiguous non-wildcard bytes in concatenated `parts`.

    Each run tuple is `(start_in_flat, length, rel_to_end, run_bytes)`, where `rel_to_end = start_in_flat - total_byte_len`
    is the signed distance from the run's first byte to the end of the parts slice (`0` = start of `br` for pre slices).
    """
    total = sum(len(seq) for seq, _ in parts)
    nonwild = bytearray(b"\x01") * total
    off = 0
    for seq, wild in parts:
        if wild:
            for idx in wild:
                if 0 <= idx < len(seq):
                    nonwild[off + idx] = 0
        off += len(seq)
    flat = b"".join(seq for seq, _ in parts)
    runs = []
    i = 0
    while i < total:
        if nonwild[i]:
            j = i + 1
            while j < total and nonwild[j]:
                j += 1
            runs.append((i, j - i, i - total, flat[i:j]))
            i = j
        else:
            i += 1
    return total, runs


def _pre_literal_anchor(parts: list[tuple[bytes, set]]) -> tuple[bytes | None, int]:
    """Choose `(anchor_bytes, rel_to_br)` from uncompressed literal pre bytes.

    Picks the longest non-wildcard run, breaking ties toward the run closest to `br` (largest start offset) so
    nested context windows share anchor byte strings and offsets and reuse cached branch-start positions.
    Returns `(None, 0)` if every pre position is wildcarded.
    """
    _total, runs = _pre_literal_runs(parts)
    if not runs:
        return None, 0
    best = max(runs, key=lambda r: (r[1], r[0]))
    return best[3], best[2]


def _candidate_branch_starts(buf, anchor_bytes: bytes, anchor_rel_to_br: int,
                             cache: dict | None = None) -> list[int]:
    """Return ascending candidate `br` start offsets implied by all (including overlapping) literal anchor hits.

    Every occurrence of non-wildcard `anchor_bytes` in `buf` at `mpos` gives candidate branch start
    `bpos = mpos - anchor_rel_to_br` (from `mpos = bpos + anchor_rel_to_br`), searched via `buf.find` advancing
    by `mpos + 1` so self-overlapping / periodic anchor occurrences are never skipped. Scans run in C without
    copying `buf`. Only integer offsets of candidate starts are retained (cache is per-call / per-site).
    """
    key = (anchor_bytes, anchor_rel_to_br)
    if cache is not None and key in cache:
        return cache[key]
    bpos_list = []
    mpos = buf.find(anchor_bytes, 0)
    while mpos != -1:
        bpos = mpos - anchor_rel_to_br
        if bpos >= 0:
            bpos_list.append(bpos)
        mpos = buf.find(anchor_bytes, mpos + 1)
    if cache is not None:
        cache[key] = bpos_list
    return bpos_list


def _iter_sibling_br_spans(buf, pre_parts: list, post_parts: list, cc_len: int,
                           cache: dict | None = None, anchor_spec: tuple[bytes, int] | None = None,
                           branch_starts: list[int] | None = None):
    """Yield `br` spans equal in sequence to legacy filtered `re.finditer` of `build_sibling_pattern`.

    Reference sequence: `[m.span("br") for m in re.finditer(build_sibling_pattern(pre_parts, post_parts), buf,
    flags=re.DOTALL) if (m.end("br") - m.start("br")) == cc_len]`.

    Exactness derives from simulating left-to-right non-overlapping `re.finditer` with a pre literal anchor:
    - Because the anchor lies inside `pre` at fixed relative offset `anchor_rel_to_br` from `br` start, EVERY start
      offset `win_start` that could match the full pattern contains `anchor_bytes` at `win_start + i_rel_to_start`,
      so `bpos = (win_start + pre_raw_len)` is one of the enumerated `branch_starts` in strictly ascending order
      (`mpos` from `buf.find(..., mpos + 1)` is strictly increasing). Windows with all-wildcard pre (`anchor_bytes=None`)
      use direct compiled-pattern search fallback.
    - For each candidate `win_start` (visit positions where `orig_re.match(buf, win_start)` implements exact match at
      that fixed start with identical flags and default `endpos=len(buf)`): skip if `win_start < re_pos` (already inside
      or before the prior unconsumed match end, plus `win_start >= 0` when `re_pos` is 0). When `orig_re` matches at
      `win_start`, it IS the leftmost match >= previous `re_pos`: original `re.finditer` consumes through `m.end()`,
      advancing `re_pos = m.end()` regardless of branch width, while only `blen == cc_len` matches are yielded.
    """
    if cc_len not in (2, 6):
        return
    orig_re = re.compile(build_sibling_pattern(pre_parts, post_parts), re.DOTALL)
    if anchor_spec is None:
        anchor_bytes, anchor_rel_to_br = _pre_literal_anchor(pre_parts)
    else:
        anchor_bytes, anchor_rel_to_br = anchor_spec
    if anchor_bytes is None:
        pos_s = 0
        while True:
            m = orig_re.search(buf, pos_s)
            if m is None:
                return
            ms, me = m.span("br")
            if (me - ms) == cc_len:
                yield (ms, me)
            pos_s = m.end()
        return
    if branch_starts is None:
        branch_starts = _candidate_branch_starts(buf, anchor_bytes, anchor_rel_to_br, cache)
    pre_raw_len = sum(len(seq) for seq, _ in pre_parts)
    re_pos = 0
    match_at = orig_re.match
    for bpos in branch_starts:
        win_start = bpos - pre_raw_len
        if win_start < re_pos:
            continue
        m = match_at(buf, win_start)
        if m is not None:
            re_pos = m.end()
            ms, me = m.span("br")
            if (me - ms) == cc_len:
                yield (ms, me)


def _analyze_site_strict(buf, byte0_rva: int, rva: int, cc_len: int, min_count: int = 3, min_agree_widths: int = 2,
                         max_pre: int = 8, max_post: int = 10) -> dict:
    consts = _cs_deps()[1]
    pre_full, post_full = reference_context_rva(buf, byte0_rva, rva, cc_len)
    if not pre_full or not post_full:
        return {"rva": hex(rva), "cc_len": cc_len, "byte0_rva": hex(byte0_rva), "verdict": "NO_PROLOGUE_CONTEXT",
                "branch_rule": None}

    pre_widths = sorted(range(2, min(max_pre, len(pre_full)) + 1), reverse=True)
    post_widths = sorted(range(2, min(max_post, len(post_full)) + 1), reverse=True)
    combos = [(pn, qn) for pn in pre_widths for qn in post_widths]
    combos.sort(key=lambda pair: (-(pair[0] + pair[1]), -pair[0]))

    code_hi_rva = byte0_rva + len(buf)
    candidates = []
    anchor_cache = {}
    shared_anchor = None
    if len(pre_full) >= 2 and pre_widths:
        tail_anchor, tail_rel = _pre_literal_anchor(ins_to_parts(pre_full[-2:], consts))
        if tail_anchor is not None and len(tail_anchor) >= 6:
            shared_anchor = (tail_anchor, tail_rel)

    for pn, qn in combos:
        pre_parts = ins_to_parts(pre_full[-pn:], consts)
        post_parts = ins_to_parts(post_full[:qn], consts)
        strict_unh: Counter = Counter()
        strict_total = 0
        for ms, me in _iter_sibling_br_spans(buf, pre_parts, post_parts, cc_len, cache=anchor_cache,
                                            anchor_spec=shared_anchor):
            ps_rva = byte0_rva + ms
            dec = decode_jcc(bytes(buf[ms:me]), ps_rva)
            if dec is None:
                continue
            mn, nib, blen, twin_target_rva = dec
            if blen != cc_len:
                continue
            if not (byte0_rva <= twin_target_rva < code_hi_rva):
                continue
            strict_unh[(nib, mn, twin_target_rva - ps_rva)] += 1
            strict_total += 1

        if strict_total == 0:
            continue
        (nib, mn, d_ps), top_count = strict_unh.most_common(1)[0]
        qualifies = (top_count >= min_count and top_count == strict_total)
        target_here = rva + d_ps
        on_chain = target_on_verified_chain(pre_full, rva, cc_len, target_here, buf, byte0_rva)
        candidates.append({
            "pn": pn,
            "qn": qn,
            "qualifies": qualifies,
            "target_on_chain": on_chain,
            "nib": nib,
            "mn": mn,
            "target": target_here,
            "count": top_count,
            "top_dist": [
                {"mnemonic": rec_m, "jcc_nib": rec_n, "delta_ps": rec_d, "count": cnt}
                for (rec_n, rec_m, rec_d), cnt in strict_unh.most_common(5)
            ],
        })

    if not candidates:
        return {"rva": hex(rva), "cc_len": cc_len, "byte0_rva": hex(byte0_rva), "verdict": "NO_UNHOOKED_SAME_SIZE",
                "branch_rule": None}

    good_widths = [c for c in candidates if c["qualifies"] and c["target_on_chain"]]
    support_by_target: dict = {}
    for c in good_widths:
        support_by_target[c["target"]] = support_by_target.get(c["target"], 0) + 1

    agreed_target = None
    verdict = "WEAK_PARTIAL_SAME_SIZE"
    if support_by_target:
        ranked = sorted(support_by_target.items(), key=lambda pair: (-pair[1], pair[0]))
        best_t, best_support_widths = ranked[0]
        if len(ranked) == 1 and best_support_widths >= min_agree_widths:
            agreed_target = best_t
            verdict = "PROVEN_UNANIMOUS_SAME_SIZE"
        elif best_support_widths >= min_agree_widths:
            verdict = "QUALIFY_WIDTHS_DISAGREE_TARGET"
        else:
            verdict = "TOO_FEW_AGREED_WIDTHS"

    rule_obj = None
    agreeing_window_records = [c for c in good_widths if c["target"] == agreed_target] if agreed_target is not None else []
    if agreed_target is not None:
        agreed_nibs = {c["nib"] for c in agreeing_window_records}
        if len(agreed_nibs) == 1:
            nib_use = next(iter(agreed_nibs))
            rule_obj = {
                "mnemonic": JCC_NAMES[nib_use],
                "jcc_nib": nib_use,
                "taken_target_rva": hex(agreed_target),
                "agreeing_width_count": len(agreeing_window_records),
                "min_same_size_twin_count": min(c["count"] for c in agreeing_window_records),
                "blood_rule": format_blood_rule(rva, cc_len, nib_use, agreed_target),
            }
        else:
            rule_obj = None
            verdict = "QUALIFY_WIDTHS_DISAGREE_NIBBLE"

    display_options = agreeing_window_records if agreeing_window_records else candidates
    display_chosen = max(display_options, key=lambda c: (c["count"], c["pn"] + c["qn"]))

    return {
        "rva": hex(rva),
        "cc_len": cc_len,
        "byte0_rva": hex(byte0_rva),
        "verdict": verdict,
        "branch_rule": rule_obj,
        "qualifying_agreed_widths": len(agreeing_window_records),
        "distinct_qual_targets_rva": sorted({hex(c["target"]) for c in good_widths})[:8],
        "representative_context_window": {
            "pre_ins": display_chosen["pn"],
            "post_ins": display_chosen["qn"],
        },
        "representative_same_size_dist": display_chosen["top_dist"],
    }


DEFAULT_INDEX_LANDMARK_WINDOWS = tuple(
    (pn, qn) for pn in (3, 4, 5, 6) for qn in (1, 2, 3)
)


def _first_direct_call_rva(ins) -> int | None:
    if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
        try:
            return int(ins.op_str, 16)
        except ValueError:
            return None
    return None


def _common_post_prefix_len(post_a: list, post_b: list, max_compare: int = 48) -> int:
    matched = 0
    for xa, xb in zip(post_a[:max_compare], post_b[:max_compare]):
        if (xa.mnemonic, xa.size) == (xb.mnemonic, xb.size):
            matched += 1
        else:
            break
    return matched


def analyze_post_layout_index(buf, byte0_rva: int, rva: int, cc_len: int, min_count: int = 2,
                              min_agree_widths: int = 2, windows=None) -> dict:
    """Recover Jcc target via instruction-position landmarks inside verified identical post-branch code sequences.

    When bodies inline differently across clones, two siblings can both use `je` of identical size `cc_len` and implement
    the exact same branch decision on different branches to labels whose *byte distance* from branch end differs slightly,
    while target labels sit at the **same instruction index** inside a shared `post` instruction sequence `(mnemonic, size)`.

    Sound transfer criterion for each candidate sibling (same-size branch gate `blen == cc_len` still enforced):
      1. Sibling's branch target address `tgt` must correspond to an exact instruction start at position `t_idx` in the sibling's
         contiguous linear Capstone stream starting right after its actual Jcc instruction (`b_end_sib`).
      2. Longest common `(mnemonic, instruction_byte_size)` prefix `L_match` between this CC site's own post chain and sibling's
         post chain must reach at least two instructions past the target (`t_idx + 1 < L_match`), proving both the label's
         incoming sequence and post-label instruction match structurally (not a loose divergent-tail coincidence).
      3. For all candidate twins at the given context window `(pre_n, post_n)` the map `(site_post[t_idx].address, mnemonic, nib)`
         must be 100% unanimous with count >= `min_count`. At least `min_agree_widths` qualifying windows must map to the
         exact same site target RVA and same JCC nibble. If direct-call helper starts the post sequence, siblings must also
         call the exact same direct callee address (`post_site[0].op_str`) to suppress accidental other helper families.
    """
    if min_count < 1 or min_agree_widths < 1:
        raise ValueError("min_count and min_agree_widths must be >= 1")
    consts = _cs_deps()[1]
    pre_full, post_full = reference_context_rva(buf, byte0_rva, rva, cc_len)
    bend_site = rva + cc_len
    post_site = linear_chain_rva(buf, byte0_rva, bend_site, bend_site + 0x240)
    if not pre_full or not post_site:
        return {"rva": hex(rva), "cc_len": cc_len, "byte0_rva": hex(byte0_rva),
                "verdict": "NO_PROLOGUE_CONTEXT", "branch_rule": None}

    target_direct_review = _first_direct_call_rva(post_site[0]) if post_site[0].mnemonic == "call" else None
    use_windows = list(windows) if windows is not None else list(DEFAULT_INDEX_LANDMARK_WINDOWS)
    good_windows = []
    site_post_instruction_addrs = {x.address for x in post_site}
    anchor_cache = {}
    shared_anchor = None
    shared_bpos = None
    ok_pns = [pn for pn, _qn in use_windows if 1 <= pn <= len(pre_full)]
    if ok_pns:
        min_pn_tail = min(ok_pns)
        tail_anchor, tail_rel = _pre_literal_anchor(ins_to_parts(pre_full[-min_pn_tail:], consts))
        if tail_anchor is not None and len(tail_anchor) >= 6:
            shared_anchor = (tail_anchor, tail_rel)

    for pn, qn in use_windows:
        if pn < 1 or qn < 1 or pn > len(pre_full):
            continue
        qn_use = min(qn, len(post_full))
        if shared_anchor is not None and shared_bpos is None:
            shared_bpos = _candidate_branch_starts(buf, shared_anchor[0], shared_anchor[1], anchor_cache)
        pre_parts = ins_to_parts(pre_full[-pn:], consts)
        post_parts = ins_to_parts(post_full[:qn_use], consts)
        mapped = Counter()
        for ms, me in _iter_sibling_br_spans(buf, pre_parts, post_parts, cc_len, cache=anchor_cache,
                                            anchor_spec=shared_anchor, branch_starts=shared_bpos):
            ps = byte0_rva + ms
            if (me - ms) != cc_len:
                continue
            dec = decode_jcc(bytes(buf[ms:me]), ps)
            if dec is None:
                continue
            mn, nib, _, twin_target_rva = dec
            sibling_end = ps + cc_len
            post_sib = linear_chain_rva(buf, byte0_rva, sibling_end, sibling_end + 0x240)
            if not post_sib:
                continue
            if target_direct_review is not None:
                direct_sib = _first_direct_call_rva(post_sib[0]) if post_sib[0].mnemonic == "call" else None
                if direct_sib != target_direct_review:
                    continue
            target_idx = None
            for idx_i, ins_i in enumerate(post_sib[:96]):
                if ins_i.address == twin_target_rva:
                    target_idx = idx_i
                    break
            if target_idx is None or target_idx >= len(post_site):
                continue
            l_prefix = _common_post_prefix_len(post_site, post_sib, max_compare=48)
            if (target_idx + 1) < l_prefix:
                mapped_site_target = post_site[target_idx].address
                if mapped_site_target not in site_post_instruction_addrs:
                    continue
                mapped[(mapped_site_target, mn, nib)] += 1

        if not mapped:
            continue
        top_key, top_count = mapped.most_common(1)[0]
        if top_count >= min_count and top_count == sum(mapped.values()):
            good_windows.append((top_key, top_count))

    support_by_target: dict = {}
    for key_item, count_item in good_windows:
        support_by_target.setdefault(key_item, []).append(count_item)

    rule_obj = None
    verdict = "WEAK_PARTIAL_OR_NO_INDEX_ANCHOR"
    if len(support_by_target) == 1:
        (only_target_rva, only_mn, only_nib), supporting_counts = next(iter(support_by_target.items()))
        if len(supporting_counts) >= min_agree_widths:
            verdict = "PROVEN_POST_LAYOUT_INDEX"
            rule_obj = {
                "mnemonic": only_mn,
                "jcc_nib": only_nib,
                "taken_target_rva": hex(only_target_rva),
                "agreeing_width_count": len(supporting_counts),
                "min_index_twin_count": min(supporting_counts),
                "recovery_mode": "post_layout_index_instruction_anchor",
                "blood_rule": format_blood_rule(rva, cc_len, only_nib, only_target_rva),
            }

    return {
        "rva": hex(rva),
        "cc_len": cc_len,
        "byte0_rva": hex(byte0_rva),
        "verdict": verdict,
        "branch_rule": rule_obj,
        "agreeing_qualifier_windows": len(good_windows),
        "distinct_qual_targets": len(support_by_target),
        "distinct_qual_target_shapes": [f"{k[1]}->{k[0]:#x}/nib={k[2]}({v} widths)" for k, v in list(support_by_target.items())[:8]],
    }


def analyze_site(buf, byte0_rva: int, rva: int, cc_len: int, min_count: int = 3, min_agree_widths: int = 2,
                 max_pre: int = 8, max_post: int = 10) -> dict:
    """Public solver: strict same-size delta consensus first, then post-layout instruction-index anchor fallback."""
    strict_result = _analyze_site_strict(buf, byte0_rva, rva, cc_len, min_count=min_count,
                                         min_agree_widths=min_agree_widths, max_pre=max_pre, max_post=max_post)
    if strict_result.get("branch_rule") is not None:
        return strict_result
    index_result = analyze_post_layout_index(buf, byte0_rva, rva, cc_len, min_count=2,
                                             min_agree_widths=max(2, min(min_agree_widths, 2)))
    if index_result.get("branch_rule") is not None:
        index_result["strict_fallback_verdict"] = strict_result.get("verdict")
    return index_result


def build_synthetic_family_fixture(byte0_rva: int = 0x5000, cc_len: int = 2, mixed_decoys: int = 0) -> tuple[bytes, int, int]:
    """Construct an in-memory x86-64 code byte buffer for unit/end-to-end tests.

    16 unhooked sibling template instances each start at exact standard prologue bytes and match on:
      pre: `sub rsp,0x28; mov r8,[rcx-8]; mov rdx,[rax+DROP32]; movzx eax,byte [rip+RIP32]; test rcx,rcx`
      body after branch end: `mov rax,[rcx]; mov rax,[rax+8]; call REL32TARGET; nop` (13 fixed bytes),
      then target block starting at exact branch_target = (branch_end + 13) with `xor edx,edx; mov rcx,rdx; ret`.
    Every sibling sets distinct RIP disp32 and call rel32 displacements so exact unmasked byte matching would fail,
    while masked structural template matches all. The last instance has `cc_len` `0xCC` bytes at the branch position.

    `mixed_decoys` appends `jne` (different mnemonic branches) on matching pre+post contexts (same relative target)
    to test that ambiguous mixed consensus is refused rather than emitted.

    Returns `(blob_bytes, hooked_site_rva, expected_target_rva_at_hook)`.
    """
    if cc_len not in (2, 6):
        raise ValueError("synthetic fixture supports cc_len 2 (short Jcc) or 6 (near Jcc)")
    total_instances = 16 + mixed_decoys + 1
    stride = 0x200
    starting_offset = 0x100
    blob = bytearray(b"\x90" * (starting_offset + total_instances * stride + 0x200))

    for idx in range(total_instances):
        s_off = starting_offset + idx * stride
        is_hook_target = idx == (total_instances - 1)
        is_decoy = (16 <= idx < 16 + mixed_decoys)

        # Fixed 19-byte pre-sequence ending at `test ecx,ecx`; RIP-relative displacement varies per clone.
        pre = (
            b"\x48\x83\xec\x28"
            + b"\x8b\x90\x18\x00\x00\x00"
            + b"\x0f\xb6\x05" + struct.pack("<i", 0x12340 + idx * 0x921 - 0x1000)
            + b"\x85\xc9"
        )
        # Count exact lengths: pre 4 + 6 + 7 + 2 = 19 bytes ending exactly at branch.
        branch_start_off = s_off + len(pre)
        bend_after_post_start = branch_start_off + cc_len + 13  # offset inside buffer where E-target `xor edx,edx` begins
        if is_hook_target:
            branch = b"\xcc" * cc_len
        elif is_decoy:
            if cc_len == 2:
                rel8 = bend_after_post_start - (branch_start_off + 2)
                assert -128 <= rel8 <= 127
                branch = b"\x75" + bytes([rel8 & 0xFF])
            else:
                rel32 = bend_after_post_start - (branch_start_off + 6)
                branch = b"\x0f\x85" + struct.pack("<i", rel32)
        else:
            if cc_len == 2:
                rel8 = bend_after_post_start - (branch_start_off + 2)
                branch = b"\x74" + bytes([rel8 & 0xFF])
            else:
                rel32 = bend_after_post_start - (branch_start_off + 6)
                branch = b"\x0f\x84" + struct.pack("<i", rel32)

        post = (
            b"\x48\x8b\x01"                          # 3: mov rax,[rcx]
            b"\x48\x8b\x40\x08"                      # 4: mov rax,[rax+8]
        )
        call_pos_off = branch_start_off + cc_len + len(post)
        rel_call = (0x40 + idx * 0x60) - (call_pos_off + 5)  # distinct call rel32 targets per instance (forward rel32)
        post = post + b"\xe8" + struct.pack("<i", rel_call) + b"\x90"  # 5B call + 1B nop = 6 bytes; post total = 3+4+6 = 13 bytes!

        target_block = b"\x33\xd2" + b"\x48\x89\xd1" + b"\xc3"  # xor edx,edx; mov rcx,rdx; ret (6 bytes)
        whole_function_prefix_and_post = pre + branch + post + target_block
        for j, bval in enumerate(whole_function_prefix_and_post):
            blob[s_off + j] = bval

        # Put target `.text` anchor library functions at tiny addresses for call destination valid instructions?
        # Call relative targets map to byte0_rva + tiny offset (~0x12.. ~0x600); write benign `ret` at call target positions:
        call_target_off = 0x40 + idx * 0x60
        if call_target_off < len(blob):
            blob[call_target_off] = 0xC3

    hooked_offset = starting_offset + (total_instances - 1) * stride + len(pre)
    hooked_site_rva = byte0_rva + hooked_offset
    expected_target_rva = byte0_rva + (hooked_offset + cc_len + 13)
    return bytes(blob), hooked_site_rva, expected_target_rva


def self_test() -> int:
    assert decode_jcc(b"\x74\x05", 0x1000) == ("je", 4, 2, 0x1007)
    assert decode_jcc(bytes.fromhex("0f84e0000000"), 0x1000) == ("je", 4, 6, 0x10E6)
    assert decode_jcc(b"\x72\x08", 0x2000) == ("jb", 2, 2, 0x200A)
    assert decode_jcc(b"\x75\xf9", 0x2007) == ("jne", 5, 2, 0x2002)
    assert decode_jcc(b"\xcc\xcc", 0x1000) is None
    assert decode_jcc(b"\xb8\x01\x00", 0x1000) is None

    known_flag_bits = 0x1 | 0x4 | 0x40 | 0x80 | 0x800
    checked = 0
    for cf, pf, zf, sf, of in itertools.product([False, True], repeat=5):
        base = int(cf) * 1 + int(pf) * 4 + int(zf) * 64 + int(sf) * 128 + int(of) * 2048
        for noise in (0, 0x100, 0x4000, 0xDEAD0000):
            flagged = base | (noise & ~known_flag_bits)
            for nib in range(16):
                expected = jcc_truth(nib, flagged)
                got_expr = eval_bool_expr_on_flags(BLOOD_JCC_EXPRS[nib], flagged)
                assert got_expr == expected, f"nib={nib} flags={flagged:#x} expected={expected} got={got_expr}"
                checked += 1

    helper = blood_helper_lines()
    for line in helper:
        assert "} return " not in line, f"unseparated Blood statement line: {line}"
    assert sum(line.count("{") for line in helper) == sum(line.count("}") for line in helper)

    pre_pat = bytes.fromhex("0fb605") + b"\x01\x02\x03\x04"
    post1 = b"\x33\xd2"
    post2 = b"\x48\x8b\x05\xd0\x00\x00\x00"
    re_bytes = build_sibling_pattern(
        [(pre_pat, {3, 4, 5, 6})],
        [(post1, set()), (post2, {3, 4, 5, 6})],
    )
    m_good = bytes.fromhex("0fb605") + b"\xfe\xff\xff\xff" + b"\x74\x17" + post1 + b"\x48\x8b\x05" + b"\x44\x33\x22\x11"
    assert re.search(re_bytes, m_good, flags=re.DOTALL) is not None
    bad_post_opcode = m_good[:len(m_good) - len(post1) - len(post2)] + b"\x31\xd2" + b"\x48\x8b\x05" + b"\x44\x33\x22\x11"
    assert re.search(re_bytes, bad_post_opcode, flags=re.DOTALL) is None

    jpat = build_sibling_pattern([(b"\x85\xc9", set())], [(b"\x89\x00", set())])
    assert re.search(jpat, b"\x85\xc9\x75\x10\x89\x00", flags=re.DOTALL) is not None
    assert re.search(jpat, b"\x85\xc9\x0f\x84\x11\x00\x00\x00\x89\x00", flags=re.DOTALL) is not None
    assert re.search(jpat, b"\x85\xc9\xcc\xcc\x89\x00", flags=re.DOTALL) is None

    pure_count = checked
    integration_note = "skipped_no_capstone"
    try:
        _cs_deps()
        has_capstone = True
    except RuntimeError:
        has_capstone = False

    if has_capstone:
        for cc_len in (2, 6):
            for byte0_rva in (0x1000, 0x5000, 0x72A000):
                blob, s_rva, expected_t = build_synthetic_family_fixture(
                    byte0_rva=byte0_rva, cc_len=cc_len, mixed_decoys=0)
                res = analyze_site(blob, byte0_rva, s_rva, cc_len, min_count=5, min_agree_widths=2)
                assert res["verdict"] == "PROVEN_UNANIMOUS_SAME_SIZE", res
                assert res["branch_rule"]["mnemonic"] == "je", res
                assert int(res["branch_rule"]["taken_target_rva"], 16) == expected_t, res

            m_blob, ms_rva, _ = build_synthetic_family_fixture(byte0_rva=0x31000, cc_len=cc_len, mixed_decoys=2)
            m_res = analyze_site(m_blob, 0x31000, ms_rva, cc_len, min_count=2, min_agree_widths=2)
            assert m_res["verdict"] != "PROVEN_UNANIMOUS_SAME_SIZE", m_res
            assert m_res["branch_rule"] is None, m_res
        integration_note = "synthetic_E2E_JCC2_JCC6_unbalanced_offset_and_mixed_rejection_pass"
    print(f"SELF_TEST_PASS pure_cases={pure_count} integration={integration_note}")
    return 0


def parse_int_auto(text: str) -> int:
    return int(str(text).strip(), 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--clean-text", type=Path, help="decrypted linear code byte buffer file")
    parser.add_argument("--byte0-rva", type=parse_int_auto, default=0x1000,
                        help="RVA corresponding to byte index 0 in --clean-text (decimal or 0x hex, default 0x1000)")
    parser.add_argument("--sites", default="", help="comma-separated hex_rva:cc_len integers (e.g. 0x3915a84:2,0x39486f1:6)")
    parser.add_argument("--min-count", type=int, default=3, help="min unhooked same-size twins per qualifying window")
    parser.add_argument("--min-agree-widths", type=int, default=2, help="min qualifying context widths agreeing on target")
    parser.add_argument("--max-pre", type=int, default=8)
    parser.add_argument("--max-post", type=int, default=10)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--emit-blood", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.clean_text or not args.sites:
        parser.error("--clean-text and --sites are required (or pass --self-test)")

    results = []
    with open(args.clean_text, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            for token in args.sites.split(","):
                token = token.strip()
                if not token:
                    continue
                rv_text, len_text = token.split(":")
                rva = int(rv_text, 16)
                cc_len = int(len_text, 0)
                res = analyze_site(mm, args.byte0_rva, rva, cc_len, args.min_count, args.min_agree_widths,
                                   args.max_pre, args.max_post)
                results.append(res)
                compact = {k: v for k, v in res.items() if k != "branch_rule"}
                compact["branch_rule_summary"] = (
                    {k: v for k, v in res["branch_rule"].items() if k != "blood_rule"}
                    if res.get("branch_rule") else None
                )
                print(json.dumps(compact))
        finally:
            mm.close()

    if args.emit_blood:
        print("<<BLOOD_HELPER_BEGIN>>")
        for line in blood_helper_lines():
            print(line)
        print("<<BLOOD_HELPER_END>>")
        print("<<BLOOD_RULES_BEGIN>>")
        for r in results:
            br = r.get("branch_rule")
            if br:
                print(br["blood_rule"])
        print("<<BLOOD_RULES_END>>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
