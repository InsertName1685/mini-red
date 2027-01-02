#!/usr/bin/env python3
"""Deterministic synthetic-minidump unit tests for ReMinidumpInspect (stdlib only, no target files)."""
from __future__ import annotations

import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import importlib

mod = importlib.import_module('ReMinidumpInspect')
MinidumpReader = mod.MinidumpReader


def build_fixture(path: Path) -> dict:
    EXE_B, EXE_SZ = 0x7FF600000000, 0x20000
    DLL_B, DLL_SZ = 0x7FF700000000, 0x10000
    NT_B = 0x7FFC80000000
    ST1, ST2 = 0x200000, 0x300000  # two stack ranges in Memory64List separated by a huge VA gap

    def str_at(buf: bytearray, pos: int, s: str, encoding='utf-16-le') -> int:
        b = s.encode(encoding)
        buf[pos:pos + 4] = struct.pack('<I', len(b))
        buf[pos + 4:pos + 4 + len(b)] = b
        return pos

    # Build image range data blobs (independent VA regions packed contiguously in Memory64List file area)
    exe_blob = bytearray(EXE_SZ)
    exe_blob[0:2] = b'MZ'
    struct.pack_into('<I', exe_blob, 0x3C, 0x80)
    exe_blob[0x80:0x84] = b'PE\0\0'
    exp_rva, exp_sz = 0x1000, 0x300
    struct.pack_into('<II', exe_blob, 0x80 + 0x18 + 0x70, exp_rva, exp_sz)
    # Export directory at exe off 0x1000 (IMAGE_EXPORT_DIRECTORY 40B)
    # Base=1, nfunc=2, nname=2, aof=0x1040, aon=0x1048, aoo=0x1050
    struct.pack_into('<IIHHIIIIIII', exe_blob, 0x1000, 0, 0, 0, 0, 0x1080, 1, 2, 2, 0x1040, 0x1048, 0x1050)
    struct.pack_into('<II', exe_blob, 0x1040, 0x500, 0x600)
    struct.pack_into('<II', exe_blob, 0x1048, 0x10A0, 0x10B0)
    struct.pack_into('<HH', exe_blob, 0x1050, 0, 1)
    exe_blob[0x10A0:0x10A0 + 6] = b'FuncA\0'
    exe_blob[0x10B0:0x10B0 + 6] = b'FuncB\0'

    # Stack 1 (thread 0: Rva==0 in ThreadList -> lives in Memory64List)
    st1_blob = bytearray(0x400)
    rec_off = 0x100
    rec_va = ST1 + rec_off
    ctx_off = 0x200
    ctx_va = ST1 + ctx_off
    # CONTEXT: ContextFlags at +0x30, GPRs at +0x78
    struct.pack_into('<I', st1_blob, ctx_off + 0x30, 0x10005F)
    regs = [0xAA] * 17
    # indices: 0 rax, 1 rcx, 2 rdx, 3 rbx, 4 rsp, 5 rbp, ..., 16 rip
    regs[0] = 0x1234          # rax
    regs[1] = 0xDEADBEEF      # rcx
    regs[4] = ST1 + 0x300     # rsp (on stack)
    regs[16] = EXE_B + 0x500  # rip = EXE!FuncA
    struct.pack_into('<17Q', st1_blob, ctx_off + 0x78, *regs)
    # EXCEPTION_RECORD at rec_off: code=0xC0000409 flags=1, ExceptionAddress=EXE_B+0x500, npar=2, info[0]=7, info[1]=0x80070006
    struct.pack_into('<IIQQII', st1_blob, rec_off, 0xC0000409, 1, 0, EXE_B + 0x500, 2, 0)
    struct.pack_into('<4Q', st1_blob, rec_off + 32, 7, 0x80070006, 0, 0)
    # Place 3 stack pointers referencing rec_va elsewhere on stack (stale record elsewhere with 0 refs to compare)
    for i, off in enumerate((0x20, 0x28, 0x30)):
        struct.pack_into('<Q', st1_blob, off, rec_va)
    # Also place stale record at off 0x80 (code 0xC0000005, valid exaddr EXE_B+0x500, npar=0, 0 stack refs)
    struct.pack_into('<IIQQII', st1_blob, 0x80, 0xC0000005, 0, 0, EXE_B + 0x500, 0, 0)

    # Stack 2 (thread 1: stored ONLY in ThreadList, Rva != 0, not in Memory64List)
    st2_bytes = b'\xef\xbe\xad\xde' * 64

    # ModuleList strings & names placed into a directory/header blob (not in Memory64List, addressed via raw RVA!)
    # Simplify: place string data at known file offsets appended at end of file AFTER Memory64List payloads,
    # and set stream RVAs there too. We'll assemble whole file sequentially and record RVAs.

    # Directory region placeholder (compute RVAs after assembly plan):
    # Layout:
    # [0x0000..0x0020] header (32B)
    # [0x0020..0x0068] stream directory (6 entries * 12 = 72B) -> sdir_rva = 0x20
    # [0x0100..] module list stream (4 + 3*108 = 328B)
    # [0x0300..] thread list stream (4 + 2*48 = 100B)
    # [0x0400..] Memory64List header (16B) + 2 descriptors (32B) -> base_rva = 0x420
    # [0x420..0x420+len(exe_blob)] exe_blob
    # [0x420+len(exe_blob) .. +len(st1_blob)] st1_blob  (STACK packed immediately after EXE_BLOB — tests cumulative off!)
    # [tail] strings & thread2 stack blob & thread contexts

    ml_rva = 0x100
    ml_size = 4 + 2 * 108
    tl_rva = 0x300
    tl_size = 4 + 2 * 48
    m64_rva = 0x400
    base_rva = m64_rva + 16 + 2 * 16

    exe_file_off = base_rva
    st1_file_off = exe_file_off + len(exe_blob)
    tail_rva = st1_file_off + len(st1_blob)

    # Allocate tail area for strings, thread contexts, and thread2 stack data
    tail = bytearray(0x1000)
    cursor = 0

    def alloc_str(s: str) -> int:
        nonlocal cursor
        off = tail_rva + cursor
        p = cursor
        str_at(tail, p, s)
        cursor = (p + 4 + len(s.encode('utf-16-le')) + 7) & ~7
        return off

    exe_name_rva = alloc_str('C:\\fixtures\\SampleTestApp.exe')
    dll_name_rva = alloc_str('C:\\fixtures\\SampleTestLib.dll')

    # Thread 1 context (ctx_rva points to raw context blob in tail)
    t1_ctx_off = cursor
    t1_ctx_rva = tail_rva + t1_ctx_off
    t1_ctx = bytearray(0x4D0)
    struct.pack_into('<I', t1_ctx, 0x30, 0x10005F)
    t1_regs = [0] * 17
    t1_regs[16] = EXE_B + 0x600  # rip = EXE!FuncB
    struct.pack_into('<17Q', t1_ctx, 0x78, *t1_regs)
    tail[t1_ctx_off:t1_ctx_off + len(t1_ctx)] = t1_ctx
    cursor += len(t1_ctx)

    t0_ctx_off = cursor
    t0_ctx_rva = tail_rva + t0_ctx_off
    t0_ctx = bytearray(0x4D0)
    struct.pack_into('<I', t0_ctx, 0x30, 0x10005F)
    t0_regs = [0] * 17
    t0_regs[16] = EXE_B + 0x500
    t0_regs[4] = ST1 + 0x100
    struct.pack_into('<17Q', t0_ctx, 0x78, *t0_regs)
    tail[t0_ctx_off:t0_ctx_off + len(t0_ctx)] = t0_ctx
    cursor += len(t0_ctx)

    st2_rva = tail_rva + cursor
    tail[cursor:cursor + len(st2_bytes)] = st2_bytes
    cursor += len(st2_bytes)

    total = tail_rva + cursor
    img = bytearray(total)
    struct.pack_into('<IIII', img, 0, 0x504D444D, 0xA793, 4, 0x20)
    # Streams: 4 ModuleList, 3 ThreadList, 9 Memory64List (and stream 0 terminator optional -> use 3 streams)
    struct.pack_into('<IIII', img, 0, 0x504D444D, 0xA793, 3, 0x20)
    struct.pack_into('<III', img, 0x20, 4, ml_size, ml_rva)
    struct.pack_into('<III', img, 0x2C, 3, tl_size, tl_rva)
    struct.pack_into('<III', img, 0x38, 9, 16 + 32 + len(exe_blob) + len(st1_blob), m64_rva)

    # ModuleList: 2 modules
    struct.pack_into('<I', img, ml_rva, 2)
    for i, (base, sz, nr) in enumerate(((EXE_B, EXE_SZ, exe_name_rva), (DLL_B, DLL_SZ, dll_name_rva))):
        off = ml_rva + 4 + i * 108
        struct.pack_into('<QI', img, off, base, sz)
        struct.pack_into('<I', img, off + 20, nr)

    # ThreadList: t0 (srva=0 -> mem64), t1 (srva=st2_rva -> ThreadList only, ss=ST2 not in mem64)
    struct.pack_into('<I', img, tl_rva, 2)
    t0_off = tl_rva + 4
    struct.pack_into('<I', img, t0_off, 1000)
    struct.pack_into('<Q', img, t0_off + 16, 0x70000)
    struct.pack_into('<Q', img, t0_off + 24, ST1)
    struct.pack_into('<II', img, t0_off + 32, len(st1_blob), 0)
    struct.pack_into('<II', img, t0_off + 40, len(t0_ctx), t0_ctx_rva)

    t1_off = tl_rva + 4 + 48
    struct.pack_into('<I', img, t1_off, 2000)
    struct.pack_into('<Q', img, t1_off + 16, 0x71000)
    struct.pack_into('<Q', img, t1_off + 24, ST2)
    struct.pack_into('<II', img, t1_off + 32, len(st2_bytes), st2_rva)
    struct.pack_into('<II', img, t1_off + 40, len(t1_ctx), t1_ctx_rva)

    # Memory64List header + descriptors (packed data immediately after descriptor table!)
    struct.pack_into('<QQ', img, m64_rva, 2, base_rva)
    struct.pack_into('<QQ', img, m64_rva + 16, EXE_B, len(exe_blob))
    struct.pack_into('<QQ', img, m64_rva + 32, ST1, len(st1_blob))
    img[exe_file_off:exe_file_off + len(exe_blob)] = exe_blob
    img[st1_file_off:st1_file_off + len(st1_blob)] = st1_blob
    img[tail_rva:tail_rva + cursor] = tail

    path.write_bytes(img)
    return {
        'EXE_B': EXE_B, 'DLL_B': DLL_B, 'ST1': ST1, 'ST2': ST2,
        'st1_blob': bytes(st1_blob), 'st2_bytes': st2_bytes,
    }


def _run_original_inline_regressions(seen_labels: list) -> None:
    with tempfile.TemporaryDirectory(prefix='remd_') as td:
        p = Path(td) / 'fixture.dmp'
        fx = build_fixture(p)
        with MinidumpReader(p) as dr:
            # 1. Module identity
            assert dr.module_base('sampletestapp.exe') == fx['EXE_B'], 'EXE module base wrong'
            assert dr.module_base('sampletestlib.dll') == fx['DLL_B'], 'DLL module base wrong'
            assert len(dr.modules) == 2
            seen_labels.append('module_identity')

            # 2. Memory64List packed data & cross-region non-BaseRva+va-sa behavior
            assert dr.read(fx['EXE_B'] + 0x10A0, 6) == b'FuncA\0', 'EXE EAT string read wrong'
            s1 = dr.read(fx['ST1'] + 0x100, 0x80)
            assert s1 == fx['st1_blob'][0x100:0x180], 'ST1 stack bytes mismatch (packed offset bug)'
            seen_labels.append('memory64_packed_layout')

            # 3. ThreadList stack fallback with Rva != 0 (and srva==0 not misread as file offset 0)
            s2 = dr.read(fx['ST2'], len(fx['st2_bytes']))
            assert s2 == fx['st2_bytes'], 'ThreadList-only stack fallback failed'
            t0s, t0sb = dr.read_thread_stack(dr.threads[0], 0x400)
            assert t0s == fx['ST1'] and t0sb == fx['st1_blob'], 'read_thread_stack mismatch for Rva=0 thread'
            t1s, t1sb = dr.read_thread_stack(dr.threads[1], 0x1000)
            assert t1s == fx['ST2'] and t1sb == fx['st2_bytes'], 'read_thread_stack mismatch for ThreadList thread'
            seen_labels.append('threadlist_fallback_and_srva0_guard')

            # 4. Thread context GPR offsets and symbolization via EAT
            tc1 = dr.thread_context(dr.threads[1])
            assert tc1['rip'] == fx['EXE_B'] + 0x600, 'thread context rip offset wrong'
            seen_labels.append('context_gpr_offsets')
            assert dr.symbolize(tc1['rip']) == 'SampleTestApp.exe!FuncB', f'EAT symbol wrong: {dr.symbolize(tc1["rip"])}'
            seen_labels.append('eat_symbolization')

            # 5. Full inspect: saved context and reference-ranked exception records
            rep = dr.inspect(stack_max=0x1000)
            assert len(rep['saved_contexts']) == 1, f'expected 1 saved context, got {len(rep["saved_contexts"])}'
            sc = rep['saved_contexts'][0]
            assert sc['rip'] == hex(fx['EXE_B'] + 0x500) and sc['rcx'] == hex(0xDEADBEEF), f'saved context fields wrong: {sc}'
            assert sc['rsp'] == hex(fx['ST1'] + 0x300)
            recs = rep['exception_records_ranked']
            assert len(recs) == 2, f'expected 2 exception records, got {len(recs)}'
            assert recs[0]['code'] == '0xc0000409' and recs[0]['stack_ptr_refs'] == 3, f'record ranking failed: {recs}'
            assert recs[0]['exception_address_symbol'] == 'SampleTestApp.exe!FuncA', 'record exception address symbol wrong'
            assert recs[0]['info0_3'][1] == hex(0x80070006)
            assert recs[1]['code'] == '0xc0000005' and recs[1]['stack_ptr_refs'] == 0
            seen_labels.append('context_and_ref_ranked_records')

    # Additive synthetic overlapping non-uniform Memory64List regression:
    # Naive bisect on sorted starts ({0x100000 size 0x1000}, {0x100010 size 0x400}, {0x100040 size 0x80}) lands on an
    # earlier-start big range and silently reads its data instead of smallest containing specific range.
    import json as _json
    import ReMinidumpInspect as _rmi

    ranges_direct = [(0x200000, 0x1000, 1000), (0x200000, 0x2000, 2000), (0x200040, 0x80, 3000), (0x200020, 0x300, 4000)]
    assert _rmi.select_smallest_containing_range(ranges_direct, 0x200050, 0x10) == (0x200040, 0x80, 3000)
    assert _rmi.select_smallest_containing_range(ranges_direct, 0x200090, 0x10) == (0x200040, 0x80, 3000)  # 0x40+0x80=0xC0 >= 0xA0 so (0x200040, 0x80) contains and is smallest
    assert _rmi.select_smallest_containing_range(ranges_direct, 0x200140, 0x10) == (0x200020, 0x300, 4000)  # 0x200020+0x300 = 0x200320 >= 0x200150; smallest msz=0x300 containing
    assert _rmi.select_smallest_containing_range(ranges_direct, 0x2FFFFF00, 4) is None
    assert _rmi.select_smallest_containing_range(ranges_direct, 0x200050, 0x320) == (0x200000, 0x1000, 1000)  # outer 0x1000 vs 0x2000 both contain full 0x320 span; smaller msz 0x1000 wins

    def _write_mem64_dump(out_path: Path, segs_in_stored_order: list[tuple[int, int, bytes]]) -> None:
        mem_stream_off_local = 32 + 12
        base_rva_local = mem_stream_off_local + 16 + 16 * len(segs_in_stored_order)
        descs_local = b''.join(struct.pack('<QQ', sa, sz) for sa, sz, _ in segs_in_stored_order)
        packed_data_local = b''.join(d[2] for d in segs_in_stored_order)
        mem_stream_local = struct.pack('<QQ', len(segs_in_stored_order), base_rva_local) + descs_local + packed_data_local
        hdr_local = struct.pack('<IIIIIIQ', 0x504D444D, 0x0000A793, 1, 32, 0, 0, 0)
        dirent_local = struct.pack('<III', 9, len(mem_stream_local), mem_stream_off_local)
        out_path.write_bytes(hdr_local + dirent_local + mem_stream_local)

    with tempfile.TemporaryDirectory(prefix='re-mem64-overlap-') as ovd:
        ovp = Path(ovd) / 'overlap.dmp'
        inner_mark = b'INNER_0X30_MARKER_PAYLOAD_3B'
        inner_arr = bytearray((0x33 + i) & 0xFF for i in range(0x100))
        inner_arr[0x18:0x18 + len(inner_mark)] = inner_mark
        # Stored descriptors in NON-UNIFORM virtual start order on disk (packing offsets still strictly sequential):
        segs_stored = [
            (0x100020, 0x100, bytes(inner_arr)),  # smallest specific range [0x100020..0x100120) size 0x100 stored FIRST on disk
            (0x100000, 0x1000, b'P' * 0x1000),    # big outer [0x100000..0x101000) stored SECOND on disk
            (0x100200, 0x600, b'Q' * 0x600),      # later-start overlapping [0x100200..0x100800) size 0x600 stored THIRD
        ]
        _write_mem64_dump(ovp, segs_stored)
        with MinidumpReader(ovp) as dr_ov:
            assert dr_ov.read(0x100038, len(inner_mark)) == inner_mark, 'expected smallest containing inner range bytes at packed file offset'
            assert dr_ov.read(0x100010, 8) == b'P' * 8
            assert dr_ov.read(0x100210, 4) == b'Q' * 4  # inside Q and inside P? 0x100210 > 0x101000 -> only Q
            assert dr_ov.read(0x100300, 4) == b'Q' * 4  # inside Q only (outside P end 0x101000)
            # Span [0x100108 .. 0x100308) IS wholly contained in outer P [0x100000 .. 0x101000), so exact single-range rule
            # picks minimal single full-span range P (msz 0x1000) for the whole read rather than unrequested cursor switching:
            span_over = dr_ov.read(0x100108, 0x200)
            expected_over = b'P' * 0x200
            assert span_over == expected_over, f'full-span smallest containing range must supply whole span ({len(span_over) if span_over else None} bytes)'
            assert dr_ov.read(0x100180, 0x40) == b'P' * 0x40  # completely inside outer P only -> clean direct P read
            pos_before = dr_ov.f.tell()
            assert dr_ov.read(0x100038, len(inner_mark)) == inner_mark
            assert dr_ov.f.tell() == pos_before, 'read must not leave underlying file cursor moved'

        # Adjacent non-overlapping ranges: no single range contains crossing request, piecewise fallback stitches exact bytes:
        adj_path = Path(ovd) / 'adjacent.dmp'
        adj_segs = [
            (0x200000, 0x10, b'A' * 8 + bytes.fromhex('0102030405060708')),
            (0x200010, 0x10, bytes.fromhex('090a0b0c0d0e0f10') + b'B' * 8),
        ]
        _write_mem64_dump(adj_path, adj_segs)
        assert _rmi.select_smallest_containing_range([(0x200000, 0x10, 0), (0x200010, 0x10, 16)], 0x200008, 16) is None
        with MinidumpReader(adj_path) as dr_adj:
            assert dr_adj.read(0x200008, 16) == bytes.fromhex('0102030405060708090a0b0c0d0e0f10')
            assert dr_adj.read(0x200004, 20) == b'A' * 4 + bytes.fromhex('0102030405060708090a0b0c0d0e0f10')  # exactly 4+16 = 20 bytes

    assert len(seen_labels) == 6, (len(seen_labels), seen_labels)
    seen_labels.append('overlapping_memory64_smallest_containing_and_packing')
    assert len(seen_labels) == 7, seen_labels


def _pat(n: int, seed: int) -> bytes:
    return bytes(((i * 37 + int(seed)) % 255) + 1 for i in range(int(n)))


def _merge_iv(ivs: list) -> list:
    out: list = []
    for a, b in sorted((int(a), int(b)) for a, b in ivs if int(b) > int(a)):
        if out and a <= out[-1][1]:
            if b > out[-1][1]:
                out[-1] = (out[-1][0], b)
        else:
            out.append((a, b))
    return out


def _complement_iv(va: int, sz: int, merged_p: list) -> list:
    end_va = int(va) + int(sz)
    out = []
    cur = int(va)
    for a, b in merged_p:
        lo, hi = max(a, cur), min(b, end_va)
        if hi > lo:
            if lo > cur:
                out.append((cur, lo))
            cur = hi
    if cur < end_va:
        out.append((cur, end_va))
    return out


def _expected_ivs_for_span(true_ranges: list, va: int, sz: int) -> tuple:
    mp = _merge_iv([(max(a, va), min(b, va + int(sz))) for a, b in true_ranges if min(b, va + int(sz)) > max(a, int(va))])
    mm = _complement_iv(int(va), int(sz), mp)
    cov = sum(b - a for a, b in mp)
    return mp, mm, cov


def _pack_real_minidump(path: Path, m64_segs: list, thread_specs: list) -> bytes:
    """Encode genuine MINIDUMP bytes (32B header, directory entries, ThreadList stream 3, Memory64List stream 9).

    m64_segs: list of (start_va, data_bytes) stored in exact list order at BaseRva cumulative offsets.
    thread_specs: list of dicts {'tid', 'stack_start', 'stack_bytes' (bytes|None), optional 'stack_size_decl', 'teb'}.
    `stack_bytes=None` writes ThreadList MemoryDescriptor with Rva == 0 (`DataSize = stack_size_decl`).
    """
    st_types = []
    if thread_specs:
        st_types.append(3)
    if m64_segs:
        st_types.append(9)
    nstreams = len(st_types)
    sdir_rva = 32
    pos = (32 + 12 * nstreams + 7) & ~7
    stream_infos = {}
    for st in st_types:
        dsize = (4 + 48 * len(thread_specs)) if st == 3 else (16 + 16 * len(m64_segs) + sum(len(d) for _, d in m64_segs))
        stream_infos[st] = (pos, int(dsize))
        pos = (pos + int(dsize) + 7) & ~7
    img = bytearray(pos)
    tail_len = pos

    def append_tail(blob: bytes) -> int:
        nonlocal tail_len
        off = (tail_len + 7) & ~7
        if off > len(img):
            img.extend(b'\x00' * (off - len(img)))
        img.extend(blob)
        tail_len = len(img)
        return off

    thread_records = []
    for idx, spec in enumerate(thread_specs):
        sb = spec.get('stack_bytes')
        decl_sz = int(spec['stack_size_decl']) if spec.get('stack_size_decl') is not None else (len(sb) if sb is not None else 0)
        srva = append_tail(bytes(sb)) if (sb is not None and len(sb) > 0) else 0
        ss = int(spec['stack_start'])
        teb = int(spec.get('teb', 0x80000 + idx * 0x1000))
        ctx = bytearray(0x4D0)
        struct.pack_into('<I', ctx, 0x30, 0x10003F)
        struct.pack_into('<I', ctx, 0x44, 0x202)
        regs = [0] * 17
        regs[4] = ss
        regs[16] = ss + 0x8
        struct.pack_into('<17Q', ctx, 0x78, *regs)
        crva = append_tail(bytes(ctx))
        thread_records.append(struct.pack(
            '<IIIIQQIIII', int(spec['tid']), 0, 0x20, 8, teb, ss,
            decl_sz, srva, 0x4D0, crva,
        ))

    if thread_specs:
        tl_rva, tl_sz = stream_infos[3]
        tl_blob = struct.pack('<I', len(thread_records)) + b''.join(thread_records)
        assert len(tl_blob) == tl_sz
        img[tl_rva:tl_rva + tl_sz] = tl_blob
    if m64_segs:
        m64_rva, m64_sz = stream_infos[9]
        nmem = len(m64_segs)
        base_rva = m64_rva + 16 + 16 * nmem
        descs = b''.join(struct.pack('<QQ', int(sa), int(len(data))) for sa, data in m64_segs)
        payload = b''.join(bytes(data) for _, data in m64_segs)
        m64_blob = struct.pack('<QQ', nmem, base_rva) + descs + payload
        assert len(m64_blob) == m64_sz
        img[m64_rva:m64_rva + m64_sz] = m64_blob

    img[0:32] = struct.pack('<IIIIIIQ', 0x504D444D, 0x0000A793, nstreams, sdir_rva, 0, 0, 2)
    entries_b = b''.join(struct.pack('<III', st, stream_infos[st][1], stream_infos[st][0]) for st in sorted(stream_infos.keys()))
    img[sdir_rva:sdir_rva + 12 * nstreams] = entries_b
    final_bytes = bytes(img[:tail_len])
    path.write_bytes(final_bytes)
    return final_bytes


def _assert_interval_partition_contract(va: int, sz: int, sp: dict, expected_p: list, expected_m: list, expected_cov: int, truth_va: int, truth_bytes: bytes) -> None:
    assert sp['fully_present'] is False, 'partial span must not claim fully_present'
    assert sp['data'] is None and sp['bytes_covered'] == expected_cov and expected_cov < int(sz)
    assert set(sp.keys()).issuperset({'va', 'size', 'bytes_covered', 'fully_present', 'data', 'present_fragments', 'missing_byte_ranges'})
    assert isinstance(sp['missing_byte_ranges'], list)
    assert sp['missing_byte_ranges'] == [(hex(a), hex(b)) for a, b in expected_m], (sp['missing_byte_ranges'], expected_m)

    present_raw_iv = []
    for frag in sp['present_fragments']:
        assert isinstance(frag, dict) and set(frag.keys()) == {'va_hex', 'length', 'data'}, sorted(frag.keys())
        lo = int(frag['va_hex'], 16)
        ln = int(frag['length'])
        assert lo >= int(va) and ln > 0 and isinstance(frag['data'], bytes) and len(frag['data']) == ln
        expect_sub = truth_bytes[lo - int(truth_va):lo - int(truth_va) + ln]
        assert frag['data'] == expect_sub, f'fragment at {hex(lo)} data bytes not ground-truth VA slice'
        present_raw_iv.append((lo, lo + ln))

    missing_iv = [(int(hp[0], 16), int(hp[1], 16)) for hp in sp['missing_byte_ranges']]
    for tag_name, rlist in (('present', present_raw_iv), ('missing', missing_iv)):
        sr = sorted(rlist)
        for i in range(len(sr) - 1):
            assert sr[i][1] <= sr[i + 1][0], (tag_name, 'overlap found', sr)
    for pa, pb in present_raw_iv:
        for ma, mb in missing_iv:
            assert pb <= ma or mb <= pa, ('present/missing overlap', (pa, pb), (ma, mb))
    all_iv_sorted = sorted(present_raw_iv + missing_iv)
    assert all_iv_sorted and all_iv_sorted[0][0] == int(va) and all_iv_sorted[-1][1] == int(va) + int(sz), (all_iv_sorted, va, sz)
    for i in range(len(all_iv_sorted) - 1):
        assert all_iv_sorted[i][1] == all_iv_sorted[i + 1][0], ('strict adjacency violation', i, all_iv_sorted)
    assert _merge_iv(present_raw_iv) == expected_p
    assert sum(b - a for a, b in missing_iv) == int(sz) - int(sp['bytes_covered'])


def _build_overlap_and_hole_fixture(dump_dir: Path) -> dict:
    va_base = 0x900000
    truth = _pat(0x4000, seed=17)

    def tl_slice(sva: int, length: int) -> bytes:
        off = int(sva) - va_base
        return truth[off:off + int(length)]

    s0 = (0x900000, tl_slice(0x900000, 0x900))
    s1 = (0x900400, tl_slice(0x900400, 0xC00))
    dup = (0x900800, s1[1][0x400:0x800])
    s3 = (0x901900, tl_slice(0x901900, 0x900))
    m64_stored = [dup, s3, s1, s0]
    tlist_ss = 0x901400
    tlist_bytes = tl_slice(tlist_ss, 0x400)
    threads = [{'tid': 0x3210, 'teb': 0xAB000, 'stack_start': tlist_ss, 'stack_bytes': tlist_bytes}]
    fp = dump_dir / 'overlap_holes_real.dmp'
    _pack_real_minidump(fp, m64_stored, threads)
    true_ranges = [(sa, sa + len(d)) for sa, d in m64_stored] + [(tlist_ss, tlist_ss + len(tlist_bytes))]
    return {'path': fp, 'truth_va': va_base, 'truth': truth, 'true_ranges': true_ranges}


def new_check_m64_two_segments_stitch() -> None:
    s1b = _pat(0x1000, 11)
    s2b = _pat(0x1000, 211)
    with tempfile.TemporaryDirectory(prefix='md_n2_') as td:
        p = Path(td) / 'seg_two_real.dmp'
        _pack_real_minidump(p, [(0x400000, s1b), (0x401000, s2b)], [])
        with MinidumpReader(p) as dr:
            combined = s1b + s2b
            pos0 = dr.f.tell()
            got = dr.read(0x400800, 0x1100, strict=True)
            assert type(got) is bytes and len(got) == 0x1100 and got == combined[0x800:0x800 + 0x1100], 'two distinct m64 strict stitch wrong'
            assert dr.read(0x400800, 0x1100, strict=False) == got
            assert dr.f.tell() == pos0, 'reader file cursor must stay unchanged across read calls'


def new_check_overlapping_duplicate_descriptors_stitch_and_object_hook() -> None:
    base = 0x510000
    vp = _pat(0x2400, 53)
    m64_ov = [
        (base + 0x0800, vp[0x0800:0x1300]),
        (base + 0x1000, vp[0x1000:0x2000]),
        (base + 0x0000, vp[0x0000:0x1000]),
        (base + 0x0400, vp[0x0400:0x0900]),
    ]
    with tempfile.TemporaryDirectory(prefix='md_n2b_') as td:
        p2 = Path(td) / 'ovlap_dup_real.dmp'
        _pack_real_minidump(p2, m64_ov, [])
        with MinidumpReader(p2) as dr2:
            qva, qsz = base + 0x0300, 0x17C0
            expected_b = vp[0x0300:0x0300 + qsz]
            r_st = dr2.read(qva, qsz, strict=True)
            assert type(r_st) is bytes and len(r_st) == qsz and r_st == expected_b, 'overlapping duplicate descriptors must never concatenate overlap twice'
            sp = dr2.read_span(qva, qsz)
            assert sp['fully_present'] is True and sp['bytes_covered'] == qsz and sp['data'] == expected_b and sp['missing_byte_ranges'] == []

            pres_list, miss_list = dr2._collect_fragments_exact(qva, qsz, skip_gaps=True)
            assert miss_list == [], ('unexpected gaps on fully covered overlap span', miss_list)
            joined = b''.join(blob for _va, blob in pres_list)
            assert joined == expected_b and sum(len(blob) for _va, blob in pres_list) == qsz, 'walker must stitch overlapping ranges once'
            for idx in range(len(pres_list) - 1):
                assert pres_list[idx][0] + len(pres_list[idx][1]) == pres_list[idx + 1][0], 'fragments must advance contiguously'

            # Direct object hook: append a real-file-backed duplicate overlap range tuple directly into reader.ranges:
            pick = mod.select_smallest_containing_range(dr2.ranges, base + 0x0500, 8)
            assert pick is not None
            foff_for_b500 = int(pick[2]) + (base + 0x0500 - int(pick[0]))
            dr2.ranges.append((base + 0x0500, 0x0400, foff_for_b500))
            dp, dm = dr2._collect_fragments_exact(qva, qsz, skip_gaps=True)
            assert dm == [] and b''.join(b for _va, b in dp) == expected_b and sum(len(b) for _va, b in dp) == qsz, 'direct-object duplicate range must not double-count overlap bytes'

            hole_path = Path(td) / 'two_noncontig.dmp'
            mid1 = _pat(0x800, 31)
            mid2 = _pat(0x800, 99)
            _pack_real_minidump(hole_path, [(0x420000, mid1), (0x420A00, mid2)], [])  # hole [0x420800, 0x420A00) between them
            with MinidumpReader(hole_path) as drh:
                assert drh.read(0x420600, 0x600, strict=False) is None, 'must NOT stitch across non-present hole in default mode'
                cross_err = []
                try:
                    drh.read(0x420600, 0x600, strict=True)
                except mod.MinidumpReadError as exc_h:
                    cross_err.append(exc_h)
                assert len(cross_err) == 1 and cross_err[0].first_unmapped_range == (0x420800, 0x420A00)


def new_check_cross_stream_threadlist_stacks_bridge_m64_spans() -> None:
    lead = _pat(0x1000, 41)
    m_a = _pat(0x600, 73)
    tbridge = _pat(0x300, 99)
    m_b = _pat(0x300, 157)
    tend = _pat(0x400, 201)
    m64_segs = [(0x700000, m_a), (0x700900, m_b)]
    tlist = [
        {'tid': 0x1111, 'stack_start': 0x6FF000, 'stack_bytes': lead},
        {'tid': 0x2222, 'stack_start': 0x700600, 'stack_bytes': tbridge},
        {'tid': 0x3333, 'stack_start': 0x700C00, 'stack_bytes': tend},
    ]
    with tempfile.TemporaryDirectory(prefix='md_n3_') as td:
        p = Path(td) / 'cross_stream.dmp'
        raw_bytes = _pack_real_minidump(p, m64_segs, tlist)
        with MinidumpReader(p) as dr:
            assert mod.STREAM_THREAD_LIST in dr.streams and mod.STREAM_MEMORY64_LIST in dr.streams
            n_streams_hdr = struct.unpack_from('<I', raw_bytes, 8)[0]
            assert n_streams_hdr == 2, n_streams_hdr
            assert len(dr.threads) == 3 and len(dr.ranges) == 2
            tc_mid = dr.thread_context(dr.threads[1])
            assert tc_mid['tid'] == 0x2222 and tc_mid['stack_start'] == 0x700600 and tc_mid['rsp'] == 0x700600, f'ThreadList CONTEXT wrong: {tc_mid}'

            vsegs = dr._virtual_source_segments()
            assert len(vsegs) == 5, f'expected 2 M64 + 3 TLIST virtual source segments, got {len(vsegs)}'

            want_va = 0x6FFE00
            want_sz = 0x1000
            expected_bytes = lead[0xE00:] + m_a + tbridge + m_b + tend[:0x200]
            assert len(expected_bytes) == want_sz, len(expected_bytes)
            b_def = dr.read(want_va, want_sz)
            assert type(b_def) is bytes and b_def == expected_bytes and len(b_def) == want_sz, 'default cross-stream stitch failed'
            b_strict = dr.read(want_va, want_sz, strict=True)
            assert b_strict == expected_bytes and len(b_strict) == want_sz, 'strict cross-stream stitch failed'
            sp = dr.read_span(want_va, want_sz)
            assert sp['fully_present'] is True and sp['bytes_covered'] == want_sz and sp['missing_byte_ranges'] == [] and sp['data'] == expected_bytes

            past_end_va, past_end_sz = want_va, want_sz + 0x300
            assert past_end_va + past_end_sz > 0x701000, (hex(past_end_va), hex(want_va + past_end_sz))
            assert dr.read(past_end_va, past_end_sz, strict=False) is None
            missing_err = []
            try:
                dr.read(past_end_va, past_end_sz, strict=True)
            except mod.MinidumpReadError as exc_m:
                missing_err.append(exc_m)
            assert len(missing_err) == 1 and missing_err[0].first_unmapped_range[0] == 0x701000 and missing_err[0].size == past_end_sz


def new_check_interior_holes_read_span_intervals_and_default_none() -> None:
    with tempfile.TemporaryDirectory(prefix='md_n4_') as td:
        fx = _build_overlap_and_hole_fixture(Path(td))
        va, sz = 0x900300, 0x1900
        expected_p, expected_m, expected_cov = _expected_ivs_for_span(fx['true_ranges'], va, sz)
        assert len(expected_m) == 2 and expected_cov < sz, (expected_p, expected_m)
        with MinidumpReader(fx['path']) as dr:
            assert dr.read(va, sz, strict=False) is None and dr.read(va, sz) is None, 'partial span must return None, never padded zero bytes'
            h0_lo, h0_hi = expected_m[0]
            assert dr.read(h0_lo, h0_hi - h0_lo) is None, 'hole-only span must return None rather than zeros'

            sp = dr.read_span(va, sz)
            _assert_interval_partition_contract(va, sz, sp, expected_p, expected_m, expected_cov, fx['truth_va'], fx['truth'])
            assert sp['va'] == va and sp['size'] == sz and sp['byte_count'] == sz

            walk_p, walk_m = dr._collect_fragments_exact(va, sz, skip_gaps=False)
            assert walk_m and walk_m[0] == expected_m[0], (walk_m, expected_m)
            assert sum(len(b) for _va, b in walk_p) == expected_m[0][0] - va, 'non-skip walker must stop at first hole prefix'
def new_check_strict_two_holes_exception_and_str_contract() -> None:
    assert issubclass(mod.MinidumpReadError, KeyError) and issubclass(mod.MinidumpReadError, Exception), 'MinidumpReadError must subclass KeyError (and Exception)'
    with tempfile.TemporaryDirectory(prefix='md_n5_') as td:
        fx = _build_overlap_and_hole_fixture(Path(td))
        va, sz = 0x900300, 0x1900
        _exp_p, mm, _cov = _expected_ivs_for_span(fx['true_ranges'], va, sz)
        assert len(mm) == 2, f'requested span must contain TWO deliberate holes: {mm}'
        exp_first_va = int(mm[0][0])
        with MinidumpReader(fx['path']) as dr:
            sp = dr.read_span(va, sz)
            assert len(sp['missing_byte_ranges']) == 2

            caught = []
            try:
                dr.read(va, sz, strict=True)
            except mod.MinidumpReadError as err:
                caught.append(err)
            assert len(caught) == 1, 'strict read spanning two holes must raise MinidumpReadError'
            e = caught[0]
            assert isinstance(e, mod.MinidumpReadError) and isinstance(e, KeyError)

            caught_by_base = []
            try:
                dr.read(va, sz, strict=True)
            except KeyError as kerr:
                caught_by_base.append(kerr)
            assert len(caught_by_base) == 1 and str(caught_by_base[0]) == str(e), 'KeyError super handler must catch MinidumpReadError with same text'

            assert isinstance(e.first_unmapped_range, tuple) and len(e.first_unmapped_range) == 2
            assert e.first_unmapped_range == mm[0], (e.first_unmapped_range, mm[0])
            assert e.first_unmapped_range[0] == exp_first_va, e.first_unmapped_range
            assert isinstance(e.first_missing_byte_range_hex, str), type(e.first_missing_byte_range_hex)
            assert e.first_missing_byte_range_hex == hex(exp_first_va), (e.first_missing_byte_range_hex, hex(exp_first_va))
            assert e.first_missing_byte_range_hex == hex(e.first_unmapped_range[0])
            assert e.missing_byte_ranges[0] == (hex(mm[0][0]), hex(mm[0][1])), e.missing_byte_ranges

            assert hasattr(e, 'message') and ('message' in dir(e)), 'MinidumpReadError must expose .message'
            assert isinstance(e.message, str) and e.message == str(e) and e.error_message == e.message
            s = str(e)
            assert not s.startswith("b'") and not s.startswith('b"') and not s.startswith("'"), s
            assert "'" not in s and '\\' not in s, f'KeyError repr quoting artifacts remain in str(e): {s!r}'
            exp_s = f'requested span [0x{va:x}, 0x{va + sz:x}) missing; first missing sub-range [{hex(mm[0][0])}, {hex(mm[0][1])})'
            assert s == exp_s and str(e) == exp_s and s.startswith('requested span [') and s.endswith(f'{hex(mm[0][1])})'), (s, exp_s)


def new_check_boundary_zero_and_negative_size() -> None:
    s_base, s_len = 0x444000, 0x1000
    s_data = _pat(s_len, 29)
    with tempfile.TemporaryDirectory(prefix='md_n6a_') as td:
        p = Path(td) / 'bounds_zn.dmp'
        _pack_real_minidump(p, [(s_base, s_data)], [])
        with MinidumpReader(p) as dr:
            z1 = dr.read(s_base + 0x25, 0, strict=True)
            z2 = dr.read(0, 0)
            assert type(z1) is bytes and z1 == b'' and z2 == b''
            zsp = dr.read_span(s_base + 0x7, 0)
            assert zsp['fully_present'] is True and zsp['missing_byte_ranges'] == [] and zsp['bytes_covered'] == 0
            assert zsp['data'] == b'' and zsp['size'] == 0 and zsp['present_fragments'] == [] and (zsp['va'], zsp['byte_count']) == (s_base + 0x7, 0)

            neg_calls = [
                lambda: dr.read_span(s_base, -1),
                lambda: dr.read_span(s_base, -4096),
                lambda: dr.read(s_base + 5, -1, strict=True),
                lambda: dr.read(s_base + 5, -3, strict=False),
            ]
            for fn_neg in neg_calls:
                verr = None
                try:
                    fn_neg()
                except ValueError as exc_v:
                    verr = exc_v
                assert verr is not None, 'negative size must explicitly raise ValueError on read/read_span'
                assert 'negative' in str(verr).lower(), str(verr)


def new_check_boundary_exact_segment_end_and_pre_start_byte() -> None:
    seg_start, seg_len = 0x560000, 0x100
    seg_data = _pat(seg_len, 77)
    with tempfile.TemporaryDirectory(prefix='md_n6b_') as td:
        p = Path(td) / 'bounds_end.dmp'
        _pack_real_minidump(p, [(seg_start, seg_data)], [])
        with MinidumpReader(p) as dr:
            assert dr.read(seg_start, seg_len, strict=True) == seg_data
            end4 = dr.read(seg_start + seg_len - 4, 4, strict=True)
            assert end4 == seg_data[-4:] and len(end4) == 4 and (seg_start + seg_len - 4) + len(end4) == seg_start + seg_len
            assert dr.read(seg_start, 3, strict=True) == seg_data[:3] and dr.read_span(seg_start, 3)['fully_present'] is True

            start_at = seg_start - 1
            errs = []
            try:
                dr.read(start_at, 3, strict=True)
            except mod.MinidumpReadError as exc_o:
                errs.append(exc_o)
            assert len(errs) == 1, 'strict read with first byte missing must raise MinidumpReadError'
            e = errs[0]
            assert e.va == seg_start - 1 and e.size == 3
            assert e.first_unmapped_range == (seg_start - 1, seg_start), e.first_unmapped_range
            assert e.missing_byte_ranges == [(hex(seg_start - 1), hex(seg_start))], e.missing_byte_ranges
            assert e.first_missing_byte_range_hex == hex(seg_start - 1)

            sp = dr.read_span(start_at, 3)
            assert sp['fully_present'] is False and sp['bytes_covered'] == 2
            assert sp['missing_byte_ranges'] == [(hex(seg_start - 1), hex(seg_start))], sp['missing_byte_ranges']
            assert sum(int(f['length']) for f in sp['present_fragments']) == 2 and sp['data'] is None
            p_lo = int(sp['present_fragments'][0]['va_hex'], 16)
            assert p_lo == seg_start and sp['present_fragments'][0]['data'] == seg_data[:2]

            over_va = seg_start + seg_len - 2
            e2 = []
            try:
                dr.read(over_va, 3, strict=True)
            except mod.MinidumpReadError as exc_e:
                e2.append(exc_e)
            assert len(e2) == 1 and e2[0].first_unmapped_range == (seg_start + seg_len, seg_start + seg_len + 1)
            assert dr.read(over_va, 3) is None


def _write_partial_threads_fixture(dump_dir: Path) -> tuple:
    st0 = 0x310000
    pg0 = _pat(0x1000, 180)
    pg2 = _pat(0x1000, 240)
    full_pg = _pat(0x1000, 120)
    st1 = st0 + 0x10000
    st2 = st0 + 0x20000
    m64_segs = [
        (st0, pg0),
        (st0 + 0x2000, pg2),
        (st1 + 0x1000, _pat(0x1000, 91)),
        (st2, full_pg),
    ]
    tlist = [
        {'tid': 0x5001, 'stack_start': st0, 'stack_bytes': None, 'stack_size_decl': 0x3000},
        {'tid': 0x5002, 'stack_start': st1, 'stack_bytes': None, 'stack_size_decl': 0x2000},
        {'tid': 0x5003, 'stack_start': st2, 'stack_bytes': None, 'stack_size_decl': 0x1000},
    ]
    fp = dump_dir / 'partial_stacks_real.dmp'
    _pack_real_minidump(fp, m64_segs, tlist)
    return fp, {'st0': st0, 'st1': st1, 'st2': st2, 'pg0': pg0, 'full_pg': full_pg}


def new_check_read_thread_stack_partial_pages_default_bounded_tuple() -> None:
    with tempfile.TemporaryDirectory(prefix='md_n7a_') as td:
        fp, meta = _write_partial_threads_fixture(Path(td))
        with MinidumpReader(fp) as dr:
            assert len(dr.threads) == 3
            t0, t1, _t2 = dr.threads[0], dr.threads[1], dr.threads[2]
            assert (t0['stack_rva'], t0['stack_size'], t0['stack_start']) == (0, 0x3000, meta['st0']), t0

            ret = dr.read_thread_stack(t0)
            assert type(ret) is tuple and len(ret) == 2, f'read_thread_stack must return (base_va, bytes) tuple, got {type(ret)}'
            base_va, stack_b = ret
            assert base_va == meta['st0'] and type(stack_b) is bytes
            assert stack_b == meta['pg0'] and len(stack_b) == 0x1000, f'returned stack bytes must equal captured page-0 prefix without fabricated hole zeros or appended page-2 bytes: len={len(stack_b)}'

            assert dr.read_thread_stack(t0, 0x2800) == (meta['st0'], meta['pg0'])
            assert dr.read_thread_stack(t0, 0x0700) == (meta['st0'], meta['pg0'][:0x700])
            assert dr.read_thread_stack(t0, 0) == (meta['st0'], b'')
            ret1 = dr.read_thread_stack(t1)
            assert ret1 == (meta['st1'], b''), (ret1, 'missing stack-start page must not pull non-contiguous later stack page')


def new_check_read_thread_stack_strict_true_documented_behavior() -> None:
    doc = (mod.MinidumpReader.read_thread_stack.__doc__ or '')
    assert 'MinidumpReadError' in doc, f'read_thread_stack docstring must document MinidumpReadError: {doc!r}'
    with tempfile.TemporaryDirectory(prefix='md_n7b_') as td:
        fp, meta = _write_partial_threads_fixture(Path(td))
        with MinidumpReader(fp) as dr:
            t0, t1, t2 = dr.threads[0], dr.threads[1], dr.threads[2]
            for tvj in (t0, t1):
                errs: list = []
                try:
                    dr.read_thread_stack(tvj, strict=True)
                except mod.MinidumpReadError as exc_s:
                    errs.append(exc_s)
                assert len(errs) == 1 and isinstance(errs[0], mod.MinidumpReadError) and isinstance(errs[0], KeyError), 'strict=True partial stack must raise MinidumpReadError per docstring'
            s_base = meta['st2']
            full_want = meta['full_pg']
            full_ret = dr.read_thread_stack(t2, 0x1000, strict=True)
            assert full_ret == (s_base, full_want) and type(full_ret[1]) is bytes and len(full_ret[1]) == 0x1000
            assert dr.read_thread_stack(t2, 0x180, strict=True) == (s_base, full_want[:0x180])
ORIGINAL_CHECK_LABELS = [
    'module_identity',
    'memory64_packed_layout',
    'threadlist_fallback_and_srva0_guard',
    'context_gpr_offsets',
    'eat_symbolization',
    'context_and_ref_ranked_records',
    'overlapping_memory64_smallest_containing_and_packing',
]


def main() -> int:
    import json as _json
    import traceback as _traceback

    records: list = []
    done_orig: list = []
    orig_error = None
    orig_trace_tail = ''
    try:
        _run_original_inline_regressions(done_orig)
        assert set(done_orig) == set(ORIGINAL_CHECK_LABELS), (done_orig, ORIGINAL_CHECK_LABELS)
    except Exception as exc_o:
        orig_error = f'{type(exc_o).__name__}: {exc_o}'
        orig_trace_tail = _traceback.format_exc(limit=4)[-500:]

    when_fail_explain = (orig_error + ' | trace_tail=' + orig_trace_tail.strip()).replace('\n', ' ') if orig_error else ''
    for olbl in ORIGINAL_CHECK_LABELS:
        if olbl in done_orig and orig_error is None:
            records.append((olbl, True, ''))
        elif orig_error is None:
            records.append((olbl, False, 'original regression label not recorded in sequence'))
        elif olbl in done_orig:
            records.append((olbl, True, ''))
        else:
            records.append((olbl, False, when_fail_explain))

    new_checks = [
        ('two_distinct_m64_segments_cross_stitch_strict', new_check_m64_two_segments_stitch),
        ('overlapping_duplicate_ranges_stitch_once_and_nonstitch_hole', new_check_overlapping_duplicate_descriptors_stitch_and_object_hook),
        ('cross_stream_threadlist_stacks_bridge_m64_holes_and_edges_real_bytes', new_check_cross_stream_threadlist_stacks_bridge_m64_spans),
        ('partial_span_default_none_and_read_span_exact_interval_invariants', new_check_interior_holes_read_span_intervals_and_default_none),
        ('strict_two_holes_raises_keyerror_subclass_clean_attrs_and_clean_str', new_check_strict_two_holes_exception_and_str_contract),
        ('zero_size_and_negative_size_explicit_value_error_edges', new_check_boundary_zero_and_negative_size),
        ('exact_segment_end_and_one_byte_before_missing_range_meta', new_check_boundary_exact_segment_end_and_pre_start_byte),
        ('read_thread_stack_partial_pages_default_bounded_tuple_no_invented_zeros', new_check_read_thread_stack_partial_pages_default_bounded_tuple),
        ('read_thread_stack_strict_true_docstring_minidumpreaderror_behavior', new_check_read_thread_stack_strict_true_documented_behavior),
    ]
    for name, fn_check in new_checks:
        try:
            fn_check()
        except Exception as exc_n:
            et = _traceback.format_exc(limit=4)
            records.append((name, False, (f'{type(exc_n).__name__}: {exc_n} | ' + et[-500:]).replace('\n', ' ')))
        else:
            records.append((name, True, ''))

    tests = [n for (n, _ok_flag, _e) in records]
    failures = [{'test': n, 'error': msg} for (n, ok_flag, msg) in records if not ok_flag]
    failed = len(failures)
    count = len(tests)
    passed = count - failed
    has_all_original_names = all(n in tests for n in ORIGINAL_CHECK_LABELS)
    enough_new = (count - len(ORIGINAL_CHECK_LABELS)) >= 7
    assert len(set(tests)) == len(tests), 'test label list must not contain duplicates'
    all_ok = (failed == 0 and passed == count and count == len(records) and has_all_original_names and enough_new)
    summary = {
        'status': 'pass' if all_ok else 'fail',
        'count': count,
        'passed': passed,
        'failed': failed,
        'failures': failures,
        'tests': tests,
    }
    # Default separators preserve `"status": "pass"` substring expected by Test-ReWorkflow hardware/exit harness while staying one line.
    sys.stdout.write(_json.dumps(summary, ensure_ascii=False) + '\n')
    return 0 if all_ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
