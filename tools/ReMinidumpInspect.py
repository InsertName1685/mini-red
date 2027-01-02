#!/usr/bin/env python3
"""Stdlib-only minidump reader and silent-fail-fast / exception context inspector.

Handles the layout traps that break naive minidump scripts:
- MINIDUMP_DIRECTORY entries are (StreamType, DataSize, Rva): Rva is tuple index 2.
- Memory64List (stream 9) data blocks are PACKED CONTIGUOUSLY from BaseRva (running cumulative
  DataSize sum), not each at BaseRva + (va - sa).
- MINIDUMP_MODULE is 108 bytes; ModuleNameRva (RVA to length-prefixed UTF-16LE) is at offset +20.
- Thread stacks: with MiniDumpWithFullMemory (0x2), ThreadList Stack.Rva is often 0 and stacks live
  in Memory64List; in smaller dumps stacks live only in ThreadList (Stack.DataSize at +32, Rva at +36).
  Readers must support both and bound reads to exact DataSize (never request past stack_size).
- AMD64 CONTEXT GPRs start at +0x78 (rax 0x78, rcx 0x80, rdx 0x88, rbx 0x90, rsp 0x98, rbp 0xA0,
  rsi 0xA8, rdi 0xB0, r8 0xB8..r15 0xF0, rip 0xF8); EFlags at +0x44, ContextFlags at +0x30.

CLI:
  python tools/ReMinidumpInspect.py dump.dmp [--summary] [--stack-max 65536] [--min-refs 1]
Outputs JSON with modules, thread RIPs (EAT-symbolized when available), candidate saved contexts,
and exception records ranked by stack-pointer reference counts (to filter stale stack residue).
"""
from __future__ import annotations

import argparse
import bisect
import json
import struct
import sys
from pathlib import Path
from typing import Iterable

STREAM_THREAD_LIST = 3
STREAM_MODULE_LIST = 4
STREAM_MEMORY64_LIST = 9

AMD64_GPR_NAMES = [
    'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
    'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip',
]


def select_smallest_containing_range(
    ranges: Iterable[tuple[int, int, int]], va: int, size: int,
) -> tuple[int, int, int] | None:
    """Pick smallest containing range for `[va, va + size)` from `(StartVA, Size, FileOffset)` descriptors.

    Predicate: `start <= va and va + size <= start + msz` and `msz > 0` (for `size == 0`, `start <= va <= start + msz`
    with `start < start + msz` via `msz > 0`).
    Minimum ordering key is EXPLICIT `(msz, start, file_offset)` — never sorted array index or plain bisect on non-uniform/overlapping starts.
    Returns the selected `(start, msz, file_offset)` descriptor tuple unchanged or `None` if none contains the span.
    """
    if not isinstance(va, int) or isinstance(va, bool) or va < 0:
        raise ValueError(f"va must be non-negative integer, got {va!r}")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError(f"size must be non-negative integer, got {size!r}")
    best: tuple[int, int, int] | None = None
    best_key: tuple[int, int, int] | None = None
    for r in ranges:
        sa, msz, roff = int(r[0]), int(r[1]), int(r[2])
        if msz <= 0:
            continue
        end_va = sa + msz
        ok_span = (sa <= va and va + size <= end_va) if size > 0 else (sa <= va <= end_va and sa < end_va)
        if ok_span:
            k = (msz, sa, roff)
            if best_key is None or k < best_key:
                best_key = k
                best = (sa, msz, roff)
    return best


def format_msvc_raw_type_name(raw: str) -> tuple[str | None, str]:
    """Return (simple_qualified_name_or_None, kind_label) for a verified MSVC `.?A<V/U/W>...@@` string.

    Only synthesizes a clean namespace string when EVERY segment is a plain ASCII C++ identifier
    (no `$`/`?` template mangled segments). Template types are preserved verbatim in raw_type_name
    with simple_name=None rather than pseudo-demangled or hallucinated.
    """
    kind_map = {'U': 'struct', 'V': 'class', 'W': 'union'}
    if not (raw.startswith('.?A') and len(raw) >= 6 and raw.endswith('@@') and raw[3] in kind_map):
        return None, 'unknown'
    kind_label = kind_map[raw[3]]
    segs = [s for s in raw[4:-2].split('@') if s]
    if not segs:
        return None, kind_label
    for s in segs:
        if (
            not s.isascii() or s[0].isdigit() or '$' in s or '?' in s
            or not all(ch.isalnum() or ch == '_' for ch in s)
        ):
            return None, kind_label
    return '::'.join(reversed(segs)), kind_label


class MinidumpReadError(KeyError):
    """Raised by read(strict=True) when requested bytes are not all present in minidump memory streams.

    Public attributes: `.va`, `.size`, `.first_unmapped_range` (`(lo, hi)` int pair), `.first_missing_byte_range_hex`
    (hex string `hex(first_missing_range_start)`), `.first_missing_byte_range_hex_pair` (both hex endpoints),
    `.missing_byte_ranges` (list containing the first missing hex range pair), `.message` and `.error_message`.
    `str(e)` returns the clean deterministic message text (KeyError otherwise repr-quotes `args[0]`).
    """

    def __init__(self, va: int, size: int, first_unmapped_range: tuple[int, int]):
        self.va = int(va)
        self.size = int(size)
        self.first_unmapped_range = (int(first_unmapped_range[0]), int(first_unmapped_range[1]))
        self.first_missing_byte_range_hex = hex(self.first_unmapped_range[0])
        self.first_missing_byte_range_hex_pair = (hex(self.first_unmapped_range[0]), hex(self.first_unmapped_range[1]))
        self.missing_byte_ranges = [self.first_missing_byte_range_hex_pair]
        lo, hi = self.first_unmapped_range
        msg = f"requested span [0x{self.va:x}, 0x{self.va + self.size:x}) missing; first missing sub-range [{hex(lo)}, {hex(hi)})"
        super().__init__(msg)
        self.message = msg
        self.error_message = msg

    def __str__(self) -> str:
        return self.message


def _merge_present_ranges(ranges_in: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted((r for r in ranges_in if r[1] > r[0]), key=lambda t: (t[0], t[1])):
        if merged and lo <= merged[-1][1]:
            if hi > merged[-1][1]:
                merged[-1] = (merged[-1][0], hi)
        else:
            merged.append((lo, hi))
    return merged


class MinidumpReader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.f = self.path.open('rb')
        hdr = self.f.read(32)
        if len(hdr) < 32:
            raise ValueError('file smaller than MINIDUMP_HEADER')
        sig, ver, nstreams, sdir_rva = struct.unpack_from('<IIII', hdr, 0)
        if sig != 0x504D444D:
            raise ValueError(f'bad minidump signature {sig:#x}')
        self.streams: dict[int, tuple[int, int]] = {}
        self.f.seek(sdir_rva)
        for _ in range(nstreams):
            st, sz, rva = struct.unpack('<III', self.f.read(12))
            if st:
                self.streams[st] = (sz, rva)

        # Memory64List: packed contiguously from BaseRva
        self.ranges: list[tuple[int, int, int]] = []
        self._m64_starts: list[int] = []
        self._m64_pmax_end: list[int] = []
        m64 = self.streams.get(STREAM_MEMORY64_LIST)
        if m64:
            self.f.seek(m64[1])
            nmem, base_rva = struct.unpack('<QQ', self.f.read(16))
            if base_rva + nmem * 16 > self.path.stat().st_size:
                raise ValueError('corrupt Memory64List header')
            off = base_rva
            for _ in range(nmem):
                sa, sz = struct.unpack('<QQ', self.f.read(16))
                self.ranges.append((sa, sz, off))
                off += sz
            self.ranges.sort(key=lambda r: (r[0], r[1], r[2]))
            self._m64_starts = [r[0] for r in self.ranges]
            running_max_end = 0
            for _sa, _msz, _fpos in self.ranges:
                if _msz > 0:
                    r_end = _sa + _msz
                    if r_end > running_max_end:
                        running_max_end = r_end
                self._m64_pmax_end.append(running_max_end)

        # ModuleList
        self.modules: list[tuple[int, int, str]] = []
        ml = self.streams.get(STREAM_MODULE_LIST)
        if ml:
            self.f.seek(ml[1])
            hdr4 = self.f.read(4)
            if len(hdr4) == 4:
                nmod = struct.unpack('<I', hdr4)[0]
                for _ in range(min(nmod, 65536)):
                    b = self.f.read(108)
                    if len(b) < 108:
                        break
                    base, sz = struct.unpack_from('<QI', b, 0)
                    nr = struct.unpack_from('<I', b, 20)[0]
                    self.modules.append((base, sz, self._read_minidump_string(nr)))

        # ThreadList (keep raw stack descriptor fields; Rva may be 0)
        self.threads: list[dict] = []
        tl = self.streams.get(STREAM_THREAD_LIST)
        if tl:
            self.f.seek(tl[1])
            b4 = self.f.read(4)
            if len(b4) == 4:
                nt = struct.unpack('<I', b4)[0]
                for _ in range(min(nt, 65536)):
                    tb = self.f.read(48)
                    if len(tb) < 48:
                        break
                    tid = struct.unpack_from('<I', tb, 0)[0]
                    teb = struct.unpack_from('<Q', tb, 16)[0]
                    ss = struct.unpack_from('<Q', tb, 24)[0]
                    sdsz, srva = struct.unpack_from('<II', tb, 32)
                    cdsz, crva = struct.unpack_from('<II', tb, 40)
                    self.threads.append({
                        'tid': tid, 'teb': teb, 'stack_start': ss, 'stack_size': sdsz,
                        'stack_rva': srva, 'ctx_size': cdsz, 'ctx_rva': crva,
                    })

        self._eat_map: dict[int, str] | None = None
        self._eat_keys: list[int] = []

    def close(self) -> None:
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _read_minidump_string(self, rva: int) -> str:
        pos = self.f.tell()
        try:
            self.f.seek(rva)
            b4 = self.f.read(4)
            if len(b4) != 4:
                return ''
            ln = struct.unpack('<I', b4)[0]
            if ln > 65536:
                return ''
            return self.f.read(ln).decode('utf-16-le', errors='replace')
        finally:
            self.f.seek(pos)

    def _candidate_m64_indices_at_or_before_va(self, va: int) -> range:
        """Exact O(log N) overlap index window using prefix-max-end bounding.

        Returns `range(lo, hi)` such that for every index `i` in `[lo, hi)` we have `start[i] <= va`,
        and every index `i < lo` has `prefix_max_end[i] <= va` (hence no range before `lo` can extend strictly past `va`,
        i.e. cannot contain non-zero byte `va`). Contrasts naive single binary search on starts which lands inside one large
        earlier-start range and silently ignores smaller overlapping ranges starting closer to `va`.
        """
        if not self.ranges:
            return range(0)
        lo = bisect.bisect_right(self._m64_pmax_end, va)
        hi = bisect.bisect_right(self._m64_starts, va)
        if lo > hi:
            lo = hi
        return range(lo, hi)

    def _read_span_bytes_or_none(self, file_off: int, n: int) -> bytes | None:
        pos = self.f.tell()
        try:
            self.f.seek(file_off)
            raw_b = self.f.read(n)
            return raw_b if len(raw_b) == n else None
        finally:
            self.f.seek(pos)

    def _read_mem64(self, va: int, sz: int) -> bytes | None:
        """Read Memory64List virtual span respecting overlapping/non-uniform ranges.

        1) If any single range contains all `[va, va+sz)` (`start <= va` and `va+sz <= start+msz`), choose the smallest one
           by `(msz, start, file_offset)` and read from that range's exact packed file offset `file_offset + (va - start)`.
        2) Otherwise stitch adjacent/overlapping ranges piecewise at cursor `cur`, always selecting the smallest covering
           descriptor containing `cur`. Every step advances strictly (`msz > 0` and `sa + msz > cur`), guaranteeing termination.
        File seek position is restored on exit (`_read_span_bytes_or_none`) so readers do not perturb caller stream offset.
        """
        if sz < 0:
            raise ValueError('negative read size')
        if sz == 0:
            return b''
        if va < 0 or not self.ranges:
            return None

        # Step 1: exact smallest single containing range among all overlapping candidates reaching cur:
        win = [self.ranges[i] for i in self._candidate_m64_indices_at_or_before_va(va)]
        best_single = select_smallest_containing_range(win, va, sz)
        if best_single is not None:
            bsa, _bmsz, broff = best_single
            raw_bytes = self._read_span_bytes_or_none(broff + (va - bsa), sz)
            if raw_bytes is not None:
                return raw_bytes
            # If shortest containing range's file extent is unexpectedly truncated, still try other containers/fallback below.

        # Step 2: piecewise stitch across adjacent/overlapping non-uniform ranges (or fallback single candidates ordered by specificity):
        out = bytearray()
        cur, rem = va, sz
        guard_steps = 0
        max_steps = max(256, len(self.ranges) + 16)
        while rem > 0 and guard_steps < max_steps:
            guard_steps += 1
            cov: list[tuple[int, int, int]] = []
            for i in self._candidate_m64_indices_at_or_before_va(cur):
                rsa, rmsz, rroff = self.ranges[i]
                if rmsz > 0 and rsa <= cur < rsa + rmsz:
                    cov.append((rsa, rmsz, rroff))
            if not cov:
                break
            # Prefer smallest containing range covering `cur` (smallest msz, smallest start), trying any alternative
            # covering ranges for the chunk before giving up if file extent is truncated:
            cov.sort(key=lambda t: (-min(rem, t[0] + t[1] - cur), t[1], t[0], t[2]))
            progressed = False
            for rsa, rmsz, rroff in cov:
                avail = rsa + rmsz - cur
                take = min(rem, avail)
                part = self._read_span_bytes_or_none(rroff + (cur - rsa), take)
                if part is not None:
                    out.extend(part)
                    cur += take
                    rem -= take
                    progressed = True
                    break
            if not progressed:
                return None
        return bytes(out) if rem == 0 else None

    def _virtual_source_segments(self) -> list[tuple[int, int, int]]:
        """Return flat list of (start_va, end_va, file_offset_for_start_va) for m64 and ThreadList stack streams."""
        fsize = self.path.stat().st_size
        out: list[tuple[int, int, int]] = []
        for rsa, rmsz, rroff in self.ranges:
            if rmsz > 0 and 0 <= rroff and rroff + rmsz <= fsize:
                out.append((int(rsa), int(rsa + rmsz), int(rroff)))
        for t in self.threads:
            srva = int(t['stack_rva'])
            sa, msz = int(t['stack_start']), int(t['stack_size'])
            if srva and msz > 0 and 0 <= srva and srva + msz <= fsize:
                out.append((sa, sa + msz, srva))
        return out

    def _next_segment_start_after(self, segs: list[tuple[int, int, int]], cur: int, end_va: int) -> int:
        starts = [lo for lo, hi, _roff in segs if lo > cur and lo < end_va]
        return min(starts) if starts else end_va

    def _collect_fragments_exact(self, va: int, sz: int, *, skip_gaps: bool) -> tuple[list[tuple[int, bytes]], list[tuple[int, int]]]:
        """Collect disjoint in-order virtual fragments and exact missing gaps across Memory64 and ThreadList streams."""
        if sz <= 0 or va < 0:
            return [], []
        end_va = va + sz
        segs = self._virtual_source_segments()
        present: list[tuple[int, bytes]] = []
        missing: list[tuple[int, int]] = []
        cur = va
        guard = 0
        max_guard = max(512, len(segs) + 512)
        while cur < end_va and guard < max_guard:
            guard += 1
            cands: list[tuple[int, int, int, int]] = []  # (hi_va, take_bytes, file_offset_at_cur, start_va_for_file_math)
            for lo_s, hi_s, fo_s in segs:
                if lo_s <= cur < hi_s:
                    hi_c = min(hi_s, end_va)
                    take_c = hi_c - cur
                    fo_c = fo_s + (cur - lo_s)
                    cands.append((hi_c, take_c, fo_c, lo_s))
            grabbed = False
            if cands:
                cands.sort(key=lambda q: (-q[1], q[2]))
                for hc, take_c, fo_c, _lo_c in cands:
                    if take_c > 0:
                        part = self._read_span_bytes_or_none(fo_c, take_c)
                        if part is not None and len(part) == take_c:
                            present.append((cur, part))
                            cur = hc
                            grabbed = True
                            break
            if not grabbed:
                nxt = self._next_segment_start_after(segs, cur, end_va)
                gap_end = nxt if nxt > cur else end_va
                missing.append((cur, gap_end))
                cur = gap_end
                if not skip_gaps:
                    break
        return present, missing

    def read(self, va: int, sz: int, *, strict: bool = False) -> bytes | None:
        """All-or-nothing exact byte span read; preserves `bytes | None` contract (no silent zero filling).

        Fast path uses Memory64List then native ThreadList stack descriptor when Rva != 0; cross-source boundary
        spans also stitch via exact cursor walker. With `strict=True`, raises `MinidumpReadError` carrying exact
        `.first_missing_byte_range_hex` rather than returning None (stops `mr.read(...) or b''` silent data loss).
        """
        if sz < 0:
            raise ValueError('negative read size')
        if sz == 0:
            return b''
        if va >= 0:
            b = self._read_mem64(va, sz)
            if b is not None:
                return b
            for t in self.threads:
                srva = t['stack_rva']
                if srva == 0:
                    continue
                sa, msz = t['stack_start'], t['stack_size']
                if sa <= va and va + sz <= sa + msz:
                    raw_b = self._read_span_bytes_or_none(srva + (va - sa), sz)
                    if raw_b is not None:
                        return raw_b
        if va >= 0:
            present, missing = self._collect_fragments_exact(va, sz, skip_gaps=False)
            got_b = sum(len(p) for _lo, p in present)
            if got_b == sz and not missing:
                return b''.join(p for _lo, p in present)
            first_gap = missing[0] if missing else (va + got_b, va + max(got_b, sz))
            if strict:
                raise MinidumpReadError(va, sz, first_gap)
            return None
        if strict:
            raise MinidumpReadError(va, sz, (max(0, va), max(0, va) + sz))
        return None

    def read_span(self, va: int, sz: int, *, skip_gaps: bool = True) -> dict:
        """Structured read never inventing memory and never hiding partial coverage behind plain None.

        Returns `data` ONLY when full requested span is present (`fully_present=True`); otherwise `data=None` and
        `present_fragments` list holds exact [start_va, bytes] fragments actually read from real file ranges while
        `missing_byte_ranges` lists exact hex `[lo, hi)` intervals not present in the dump. `data` never contains fabricated zeros.
        """
        if sz < 0:
            raise ValueError('negative read size')
        if sz == 0:
            return {'va': int(va), 'size': 0, 'bytes_covered': 0, 'byte_count': 0, 'fully_present': True, 'data': b'', 'present_fragments': [], 'missing_byte_ranges': []}
        safe_va = max(0, int(va))
        present, missing = self._collect_fragments_exact(safe_va, int(sz), skip_gaps=bool(skip_gaps))
        merged = _merge_present_ranges([(l, l + len(b)) for l, b in present])
        covered_count = sum(h - l for l, h in merged)
        if int(va) < 0:
            missing = list(missing) + [(0, safe_va)]
            missing = sorted(set(missing))
            covered_count = max(0, covered_count)
        full_now = (covered_count == int(sz) and int(va) >= 0 and len(missing) == 0)
        return {
            'va': int(va),
            'size': int(sz),
            'bytes_covered': int(covered_count),
            'byte_count': int(sz),
            'fully_present': bool(full_now),
            'data': b''.join(p for _l, p in present) if full_now else None,
            'present_fragments': [{'va_hex': hex(l), 'length': len(p), 'data': p} for l, p in present],
            'missing_byte_ranges': [(hex(l), hex(h)) for l, h in missing],
        }

    def u64(self, va: int) -> int | None:
        b = self.read(va, 8)
        return struct.unpack('<Q', b)[0] if b and len(b) == 8 else None

    def module_base(self, suffix: str) -> int | None:
        s = suffix.lower()
        for b, _, nm in self.modules:
            if nm.lower().endswith(s):
                return b
        return None

    def eat_map(self) -> dict[int, str]:
        if self._eat_map is not None:
            return self._eat_map
        amap: dict[int, str] = {}
        for mb, msz, mname in self.modules:
            b = self.read(mb, 0x400)
            if not b or len(b) < 0x40 or b[:2] != b'MZ':
                continue
            peoff = struct.unpack_from('<I', b, 0x3c)[0]
            ehdr = self.read(mb + peoff, 0x120)
            if not ehdr or len(ehdr) < 0x108 or ehdr[:4] != b'PE\0\0':
                continue
            exp_rva, exp_sz = struct.unpack_from('<II', ehdr, 0x18 + 0x70)
            if not exp_rva or exp_sz == 0:
                continue
            ed = self.read(mb + exp_rva, 40)
            if not ed or len(ed) < 40:
                continue
            (_, _, _, _, _, _, _nfunc, nname, aof, aon, aoo) = struct.unpack('<IIHHIIIIIII', ed)
            if nname == 0 or nname > 200000:
                continue
            fb, nb_, ob = self.read(mb + aof, nname * 4), self.read(mb + aon, nname * 4), self.read(mb + aoo, nname * 2)
            if not fb or not nb_ or not ob:
                continue
            short = mname.replace('/', '\\').split('\\')[-1]
            for i in range(nname):
                oi = struct.unpack_from('<H', ob, i * 2)[0]
                if oi * 4 + 4 > len(fb):
                    continue
                fi = struct.unpack_from('<I', fb, oi * 4)[0]
                if fi == 0:
                    continue
                nr = struct.unpack_from('<I', nb_, i * 4)[0]
                if not nr:
                    continue
                nb = self.read(mb + nr, 64)
                if not nb:
                    continue
                pname = nb.split(b'\0')[0].decode('ascii', errors='replace')
                amap[mb + fi] = f'{short}!{pname}'
        self._eat_map = amap
        self._eat_keys = sorted(amap.keys())
        return amap

    def symbolize(self, addr: int, max_disp: int = 0x2000) -> str:
        self.eat_map()
        i = bisect.bisect_right(self._eat_keys, addr) - 1
        if i >= 0 and addr - self._eat_keys[i] < max_disp:
            nm = self._eat_map[self._eat_keys[i]]
            d = addr - self._eat_keys[i]
            return f'{nm}+{d:#x}' if d else nm
        for b, sz, nm in self.modules:
            if b <= addr < b + sz:
                short = nm.replace('/', '\\').split('\\')[-1]
                return f'{short}+0x{addr - b:x}'
        return hex(addr)

    def thread_context(self, t: dict) -> dict:
        pos = self.f.tell()
        try:
            self.f.seek(t['ctx_rva'])
            ctx = self.f.read(t['ctx_size'])
        finally:
            self.f.seek(pos)
        d = {'tid': t['tid'], 'teb': t['teb'], 'stack_start': t['stack_start'], 'stack_size': t['stack_size']}
        if len(ctx) >= 0x100:
            cf = struct.unpack_from('<I', ctx, 0x30)[0]
            fl = struct.unpack_from('<I', ctx, 0x44)[0]
            vals = struct.unpack_from('<17Q', ctx, 0x78)
            d['context_flags'] = cf
            d['eflags'] = fl
            d.update(dict(zip(AMD64_GPR_NAMES, vals)))
        return d

    def read_thread_stack(self, t: dict, max_bytes: int = 65536, *, strict: bool = False) -> tuple[int, bytes]:
        """Return (base_va_of_first_byte, stack_bytes) reading stack from stack_start bounded by declared stack_size.

        For interior windows near RSP prefer these bounded committed-stack boundaries over a blind 32 KB span
        starting mid-stack, which can exceed committed stack top into unmapped pages. `strict=True` raises
        MinidumpReadError on partial/missing pages instead of returning a short slice.
        """
        size = min(t['stack_size'], max_bytes)
        if size == 0:
            return (t['stack_start'], b'')
        b = self.read(t['stack_start'], size, strict=strict)
        if b is not None:
            return (t['stack_start'], b)
        out = bytearray()
        cur = t['stack_start']
        while len(out) < size:
            take = min(0x1000, size - len(out))
            chunk = self.read(cur, take, strict=strict)
            if chunk is None:
                break
            out.extend(chunk)
            cur += take
        if strict and len(out) != size:
            raise MinidumpReadError(cur, size - len(out), (cur, t['stack_start'] + size))
        return (t['stack_start'], bytes(out))

    def inspect(self, stack_max: int = 65536) -> dict:
        self.eat_map()
        mods_out = [
            {'base': hex(b), 'size': hex(sz), 'name': nm} for (b, sz, nm) in self.modules
        ]
        threads_out = []
        all_ctxs = []
        all_recs = []
        names = AMD64_GPR_NAMES
        for t in self.threads:
            tc = self.thread_context(t)
            ss, sb = self.read_thread_stack(t, stack_max)
            t_info = {
                'tid': t['tid'],
                'rip': hex(tc.get('rip', 0)),
                'rip_symbol': self.symbolize(tc.get('rip', 0)) if tc.get('rip') else None,
                'rsp': hex(tc.get('rsp', 0)),
            }
            threads_out.append(t_info)

            # Saved CONTEXTs on stack (find by ContextFlags signature; accept Rip in any module or stack region)
            valid_rips_lo = min([b for b, _, _ in self.modules] + [1])
            valid_rips_hi = max([b + sz for b, sz, _ in self.modules] + [0])
            for off in range(0, max(0, len(sb) - 0xff), 8):
                cf = struct.unpack_from('<I', sb, off + 0x30)[0]
                if (cf & 0xffff0000) != 0x100000 or (cf & 0xff) == 0:
                    continue
                rip_c = struct.unpack_from('<Q', sb, off + 0xF8)[0]
                rsp_c = struct.unpack_from('<Q', sb, off + 0x98)[0]
                if not ((valid_rips_lo <= rip_c < valid_rips_hi) or (ss <= rsp_c < ss + t['stack_size'])):
                    continue
                vals = struct.unpack_from('<17Q', sb, off + 0x78)
                rd = dict(zip(names, vals))
                all_ctxs.append({
                    'tid': t['tid'],
                    'stack_va': hex(ss + off),
                    'context_flags': hex(cf),
                    'rip': hex(rd['rip']),
                    'rip_symbol': self.symbolize(rd['rip']),
                    'rsp': hex(rd['rsp']),
                    'rbp': hex(rd['rbp']),
                    'rbx': hex(rd['rbx']),
                    'rsi': hex(rd['rsi']),
                    'rdi': hex(rd['rdi']),
                    'rcx': hex(rd['rcx']),
                    'rdx': hex(rd['rdx']),
                })

            # Candidate EXCEPTION_RECORDs on stack (any plausible Win32/NTSTATUS code range, npar <= 15)
            for off in range(0, max(0, len(sb) - 80), 8):
                code, flags = struct.unpack_from('<II', sb, off)
                npar = struct.unpack_from('<I', sb, off + 24)[0]
                if not (code >= 0x80000000 and code < 0xf0000000 and npar <= 15):
                    continue
                exaddr = struct.unpack_from('<Q', sb, off + 16)[0]
                # ExceptionAddress must be plausible code pointer (inside a module or heap/executable range > 0x10000)
                in_mod = any(b <= exaddr < b + sz for b, sz, _ in self.modules)
                if not in_mod:
                    continue
                sva = ss + off
                info = struct.unpack_from('<4Q', sb, off + 32)
                ptr_refs = sb.count(struct.pack('<Q', sva))
                all_recs.append({
                    'tid': t['tid'],
                    'stack_va': hex(sva),
                    'code': hex(code),
                    'flags': hex(flags),
                    'exception_address': hex(exaddr),
                    'exception_address_symbol': self.symbolize(exaddr),
                    'number_parameters': npar,
                    'info0_3': [hex(x) for x in info],
                    'stack_ptr_refs': ptr_refs,
                })

        # Deduplicate exception records and sort by live pointer references descending then offset
        seen_rec = set()
        recs_dedup = []
        for r in sorted(all_recs, key=lambda r: (-r['stack_ptr_refs'], r['stack_va'])):
            k = (r['stack_va'], r['code'])
            if k in seen_rec:
                continue
            seen_rec.add(k)
            recs_dedup.append(r)

        return {
            'path': str(self.path),
            'module_count': len(self.modules),
            'modules': mods_out,
            'threads': threads_out,
            'saved_contexts': all_ctxs[:200],
            'exception_records_ranked': recs_dedup[:100],
        }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('dump', help='Path to .dmp minidump file')
    ap.add_argument('--stack-max', type=int, default=65536, help='Max stack bytes scanned per thread')
    ap.add_argument('--threads-only', action='store_true', help='Only print modules/threads summary')
    args = ap.parse_args()
    with MinidumpReader(args.dump) as dr:
        if args.threads_only:
            out = {
                'module_count': len(dr.modules),
                'threads': [
                    {
                        'tid': t['tid'],
                        'rip_symbol': dr.symbolize(dr.thread_context(t).get('rip', 0)),
                        'stack_size': t['stack_size'],
                        'stack_rva': t['stack_rva'],
                    }
                    for t in dr.threads
                ],
            }
        else:
            out = dr.inspect(stack_max=args.stack_max)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
