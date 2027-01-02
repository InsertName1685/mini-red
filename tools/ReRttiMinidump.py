#!/usr/bin/env python3
"""Verified MSVC x64 RTTI class identity and vtable scanning for minidumps (stdlib + MinidumpReader).

Separates real polymorphic MSVC C++ objects from custom non-RTTI functor/ops pointer tables using a strict
_RTTICompleteObjectLocator oracle:
- Object value at `[obj]` (or direct candidate table start `vptr_va`) is the virtual method slot array base.
- Qword at `vptr_va - 8` (`vftable[-1]`) points to an in-module `_RTTICompleteObjectLocator` (COL).
- COL DWORD Signature at +0 equals 1 (x64 image-relative COL); TypeDescriptor RVA at COL+0x0C maps inside image.
- TypeDescriptor `char name[]` at `TypeDescriptor + 16` is printable ASCII `.?A[UVW]...@@`.

Simple namespace `::` names are emitted ONLY when every segment is a plain C++ ASCII identifier;
template types containing `?`/`$` preserve exact `raw_type_name` with `simple_name: null`.

Usage:
  python tools/ReRttiMinidump.py dump.dmp --module target.exe --vptr-rva 0x768a798
  python tools/ReRttiMinidump.py dump.dmp --module target.exe --scan
  python tools/ReRttiMinidump.py dump.dmp --module target.exe --scan --range 0x7680000:0x7695000
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ReMinidumpInspect import MinidumpReader, format_msvc_raw_type_name  # noqa: E402

EXEC_SECTION_FLAG = 0x20000000  # IMAGE_SCN_MEM_EXECUTE
CODE_SECTION_FLAG = 0x20  # IMAGE_SCN_CNT_CODE — protected loaders often omit EXECUTE and VirtualProtect RX at load time

# Standard Microsoft Visual C++ C++ exception (`_CxxThrowException` -> `RaiseException`) public constants:
CPP_EXCEPTION_STATUS_CODE = 0xE06D7363
CPP_EXCEPTION_MAGIC_NUMBER = 0x19930520
CPP_EXCEPTION_PARAMETER_COUNT_X64 = 4

# Explicit byte offsets in MSVC x64 IMAGE-RELATIVE `_ThrowInfo` metadata (verified against LLVM MicrosoftCXXABI layout:
# all 4 header fields are 32-bit `i32` on x64 -> natural alignment 4, pack4 field layout `{u32 attrs, u32 unwind, u32 fwdcompat, u32 cta}`).
THROW_INFO_SCHEMA = {
    'abi_tag': 'msvc-x64-pack4-image-relative-throwinfo',
    'field_storage_width_bytes': 4,
    'pointers_stored_as_u32_rvas_from_module_image_base': True,
    'throw_info_attributes_offset': 0,
    'throw_info_cleanup_unwind_rva_offset': 4,
    'throw_info_forward_compat_rva_offset': 8,
    'throw_info_catchable_type_array_rva_offset': 12,
    'throw_info_header_size_bytes': 16,
    'cta_num_entries_u32_offset': 0,
    'cta_catchable_type_rva_array_offset': 4,
    'cta_rva_element_width_bytes': 4,
    'catchable_type_properties_u32_offset': 0,
    'catchable_type_p_type_rva_offset': 4,  # field +4, NOT a 64-bit pointer qword
    'type_descriptor_name_offset_from_td': 0x10,  # 16 decimal: pVFTable (8B) + spare (8B), char name[] at +0x10
}


def identifier_segments(msvc_raw: str) -> tuple[str | None, str]:
    """Return (clean namespace string or None, kind label). Uses ReMinidumpInspect's shared formatter."""
    return format_msvc_raw_type_name(msvc_raw)


def find_module_triplet(reader: MinidumpReader, suffix: str) -> tuple[int, int, str] | None:
    s = suffix.lower()
    for mb, msz, mname in reader.modules:
        if mname.lower().endswith(s):
            return (mb, msz, mname)
    return None


def module_triplet_containing(reader: MinidumpReader, va: int) -> tuple[int, int, str] | None:
    for mb, msz, mname in reader.modules:
        if mb <= va < mb + msz:
            return (mb, msz, mname)
    return None


def _u32_at(reader: MinidumpReader, va: int) -> int | None:
    b = reader.read(va, 4)
    return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None


def _read_via_read_source(read_source: Any, va: int, size: int) -> bytes | None:
    """Read virtual bytes from either a `MinidumpReader` (`.read(va, size)`) or a plain callable `fn(va, size)`."""
    raw = read_source(va, size) if callable(read_source) else read_source.read(va, size)
    if raw is None:
        return None
    b = bytes(raw)
    return b if len(b) == size else None


def is_cpp_throw_exception_record(
    exception_code: int,
    number_of_parameters: int,
    exception_information: list[int] | tuple[int, ...] | None,
    image_base_va: int | None = None,
) -> dict:
    """Validate MS C++ exception header triplet/4-tuple (`0xE06D7363`, nparams=4, magic `0x19930520`, `[obj, ThrowInfo, base]`).

    `image_base_va=None` skips info[3] exact module-base match (only checks `[:3]` signature) and reports module_base_known=False.
    """
    info = list(exception_information or [])
    header_ok = (int(exception_code) == CPP_EXCEPTION_STATUS_CODE)
    nparam_ok = (int(number_of_parameters) == CPP_EXCEPTION_PARAMETER_COUNT_X64)
    magic_ok = (len(info) >= 1 and int(info[0]) == CPP_EXCEPTION_MAGIC_NUMBER)
    enough_4_args = (len(info) >= CPP_EXCEPTION_PARAMETER_COUNT_X64)
    base_match = (
        (int(info[3]) == int(image_base_va)) if (image_base_va is not None and enough_4_args and info[3] is not None)
        else None
    )
    reasons: list[str] = []
    if not header_ok:
        reasons.append('exception_code_is_not_0xE06D7363')
    if not nparam_ok:
        reasons.append('number_of_parameters_is_not_4')
    if not magic_ok:
        reasons.append('info0_magic_is_not_0x19930520')
    if not enough_4_args:
        reasons.append('exception_information_has_fewer_than_4_entries')
    if image_base_va is not None and base_match is not True:
        reasons.append('info3_module_image_base_mismatch_or_unreadable')

    valid = bool(header_ok and nparam_ok and magic_ok and enough_4_args and (image_base_va is None or base_match is True))
    return {
        'valid': valid,
        'ok': valid,
        'exception_code_hex': hex(int(exception_code)),
        'number_of_parameters': int(number_of_parameters),
        'info0_magic_hex': hex(int(info[0])) if info and info[0] is not None else None,
        'info1_thrown_object_va_hex': hex(int(info[1])) if len(info) > 1 and info[1] is not None else None,
        'info2_throw_info_va_hex': hex(int(info[2])) if len(info) > 2 and info[2] is not None else None,
        'info3_module_image_base_hex': hex(int(info[3])) if len(info) > 3 and info[3] is not None else None,
        'info1_thrown_object_va': int(info[1]) if len(info) > 1 and info[1] is not None else None,
        'info2_throw_info_va': int(info[2]) if len(info) > 2 and info[2] is not None else None,
        'module_base_checked': image_base_va is not None,
        'module_base_matches': base_match,
        'expected_code_hex': hex(CPP_EXCEPTION_STATUS_CODE),
        'expected_magic_hex': hex(CPP_EXCEPTION_MAGIC_NUMBER),
        'reasons': reasons,
    }


def decode_ms_type_descriptor_name(
    read_source: Any,
    image_base_va: int,
    td_rva: int,
    *,
    max_name_bytes: int = 176,
    expected_kind_prefixes: tuple[str, ...] = ('.?AV', '.?AU', '.?AW'),
) -> dict:
    """Decode TypeDescriptor decorated ASCII `name` at `image_base + td_rva + 0x10` and self-validate `.?A[UVW]..@@`."""
    out: dict = {
        'valid': False,
        'td_rva': int(td_rva) if isinstance(td_rva, int) else None,
        'td_rva_hex': (hex(int(td_rva)) if isinstance(td_rva, int) and not isinstance(td_rva, bool) else None),
        'name_offset_from_td_hex': hex(THROW_INFO_SCHEMA['type_descriptor_name_offset_from_td']),
    }
    if not isinstance(td_rva, int) or isinstance(td_rva, bool) or td_rva <= 0:
        out['reason'] = 'td_rva must be a positive module-relative integer RVA (not 0, not a VA pointer)'
        return out
    offset_name = THROW_INFO_SCHEMA['type_descriptor_name_offset_from_td']
    td_va = int(image_base_va) + int(td_rva)
    header16 = _read_via_read_source(read_source, td_va, 16)
    if header16 is None or len(header16) != 16:
        out['reason'] = 'TypeDescriptor 16-byte pVFTable/spare header unreadable'
        return out
    name_off = td_va + offset_name
    raw_name_area = _read_via_read_source(read_source, name_off, int(max_name_bytes))
    if not raw_name_area or len(raw_name_area) < 8:
        out['reason'] = 'TypeDescriptor name bytes at +0x10 unreadable or shorter than 8 bytes'
        return out
    nul_idx = raw_name_area.find(b'\x00')
    out['td_va_hex'] = hex(td_va)
    out['name_va_hex'] = hex(name_off)
    out['nul_terminated_length'] = nul_idx if nul_idx >= 0 else None
    if nul_idx < 6 or nul_idx > max(0, len(raw_name_area) - 1):
        out['reason'] = f'TypeDescriptor name lacks plausible NUL termination within {len(raw_name_area)} bytes (nul at {nul_idx})'
        return out
    name_bytes = raw_name_area[:nul_idx]
    if not all(32 <= byte_v <= 0x7E for byte_v in name_bytes):
        out['reason'] = 'TypeDescriptor name contains non-printable or non-ASCII bytes'
        return out
    raw_s = name_bytes.decode('ascii')
    if not any(raw_s.startswith(pfx) for pfx in expected_kind_prefixes) or not raw_s.endswith('@@'):
        out['reason'] = f'TypeDescriptor name {raw_s!r} fails expected kind prefix {expected_kind_prefixes} and `@@` suffix validation (could decode wrong struct field as ASCII)'
        return out
    simple_name, kind_label = format_msvc_raw_type_name(raw_s)
    out.update({
        'valid': True,
        'raw_type_name': raw_s,
        'simple_name': simple_name,
        'class_kind': kind_label,
        'kind_prefix': raw_s[:4],
        'mangled_length_ascii_bytes': nul_idx,
    })
    return out


def decode_ms_throw_info(
    read_source: Any,
    image_base_va: int,
    throw_info_va: int,
    *,
    image_size: int | None = None,
    max_catch_types: int = 64,
) -> dict:
    """Decode `_ThrowInfo` via its exact pack4 CatchableType schema (NO blind pointer-graph walk to sibling types).

    Exact chain (`image-relative u32 RVAs` resolved as `va = image_base + rva`):
      1. `_ThrowInfo` at `throw_info_va` (caller-grade exception `info[2]` absolute VA):
         `<4I` = (attributes@+0, cleanup_unwind RVA@+4, forward_compat RVA@+8, CatchableTypeArray RVA@+12).
      2. `CatchableTypeArray` at `image_base + cta_rva`: `<I` count@+0 followed by `count` u32 `CatchableType` RVAs at `+4`.
         Count bounded to `1 <= count <= min(max_catch_types, 4096)` before allocating/reading array -> refuses corrupt pointers.
      3. Each `CatchableType` at `image_base + ct_rva`: 32-bit field `pType` RVA lives at byte offset `+4` (u32 RVA, NOT 8-byte pointer).
         TypeDescriptor ASCII decorated name lives at `image_base + p_type_rva + 0x10` and must self-validate `.?A[UVW]..@@`.

    Every memory read is tracked in `read_budget` (read call count, single largest byte request) to prove bounded execution.
    """
    max_types = int(max_catch_types)
    out: dict = {
        'valid': False,
        'ok': False,
        'image_base_va_hex': hex(int(image_base_va)),
        'throw_info_va_hex': hex(int(throw_info_va)) if isinstance(throw_info_va, int) else None,
        'layout': dict(THROW_INFO_SCHEMA),
        'max_catch_types': max_types,
        'read_budget': {'calls': 0, 'max_single_read_bytes': 0, 'bytes_requested_total': 0},
        'types': [],
    }

    def _tracked_read(va: int, size: int) -> bytes | None:
        rb = out['read_budget']
        rb['calls'] += 1
        if int(size) > rb['max_single_read_bytes']:
            rb['max_single_read_bytes'] = int(size)
        rb['bytes_requested_total'] += int(size)
        return _read_via_read_source(read_source, va, size)

    if not isinstance(throw_info_va, int) or isinstance(throw_info_va, bool) or throw_info_va < int(image_base_va):
        out['reason'] = 'throw_info_va is not a canonical integer VA >= image_base_va'
        return out
    if image_size is not None:
        img_end = int(image_base_va) + int(image_size)
        if throw_info_va + 16 > img_end:
            out['reason'] = 'throw_info_va + 16 exceeds module image range'
            return out
    if max_types < 1 or max_types > 4096:
        out['reason'] = f'max_catch_types must be in 1..4096 (got {max_types})'
        return out

    hdr16 = _tracked_read(int(throw_info_va), 16)
    if hdr16 is None:
        out['reason'] = '16-byte pack4 _ThrowInfo header unreadable at info2 pointer VA'
        return out
    attrs, unwind_rva, fwdcompat_rva, cta_rva = struct.unpack_from('<IIII', hdr16, 0)
    out.update({
        'attributes': attrs, 'attributes_hex': hex(attrs),
        'cleanup_unwind_rva': unwind_rva, 'unwind_rva_hex': hex(unwind_rva),
        'forward_compat_rva': fwdcompat_rva, 'forward_compat_rva_hex': hex(fwdcompat_rva),
        'catchable_type_array_rva': cta_rva, 'catchable_type_array_rva_hex': hex(cta_rva),
    })
    if cta_rva == 0 or (image_size is not None and cta_rva + 4 > int(image_size)):
        out['reason'] = 'CatchableTypeArray RVA at ThrowInfo+12 is zero or outside module image'
        return out
    cta_va = int(image_base_va) + cta_rva
    count_raw = _tracked_read(cta_va, 4)
    if count_raw is None:
        out['reason'] = 'CatchableTypeArray count u32 at +0 unreadable'
        return out
    count = struct.unpack_from('<I', count_raw, 0)[0]
    out['declared_cta_count'] = count
    if count < 1 or count > max_types:
        out['reason'] = f'CTA NumEntries {count} implausible: must be in [1, {max_types}] (refusing wide sibling/noisy graph walk)'
        return out
    cta_bytes = _tracked_read(cta_va + 4, count * 4)
    if cta_bytes is None or len(cta_bytes) != count * 4:
        out['reason'] = f'CTA u32 RVA array of {count} entries ({count * 4} bytes) unreadable'
        return out
    ct_rvas = list(struct.unpack_from(f'<{count}I', cta_bytes, 0))
    if image_size is not None:
        for ct_r in ct_rvas:
            if ct_r < 4 or ct_r + 8 > int(image_size) or ct_r == cta_rva:
                out['reason'] = f'CatchableType RVA {ct_r:#x} overlaps CTA header itself or falls outside module image range'
                return out

    types_out: list[dict] = []
    for idx, ct_rva in enumerate(ct_rvas):
        ct_va = int(image_base_va) + int(ct_rva)
        ct_head8 = _tracked_read(ct_va, 8)  # properties u32 @+0 + pType RVA u32 @+4 (reads ONLY bytes needed to pType)
        t_entry: dict = {
            'index': idx, 'catchable_type_rva': ct_rva, 'catchable_type_va_hex': hex(ct_va), 'valid': False,
        }
        if ct_head8 is None:
            t_entry['reason'] = 'CatchableType first 8 bytes (+0 props and +4 pType RVA) unreadable'
            types_out.append(t_entry)
            out['types'] = types_out
            out['reason'] = f'CatchableType[{idx}] unreadable at {hex(ct_va)}'
            return out
        ct_props, p_type_rva = struct.unpack_from('<II', ct_head8, 0)
        td_res = decode_ms_type_descriptor_name(
            lambda _va, _sz: _tracked_read(_va, _sz),
            int(image_base_va),
            int(p_type_rva),
        )
        t_real: dict[str, Any] = {
            'index': idx,
            'catchable_type_rva': ct_rva,
            'catchable_type_va_hex': hex(ct_va),
            'properties_u32': ct_props,
            'p_type_field_offset': THROW_INFO_SCHEMA['catchable_type_p_type_rva_offset'],
            'p_type_field_bytes_hex': ct_head8[4:8].hex(),
            'p_type_rva': p_type_rva,
            'p_type_rva_hex': hex(int(p_type_rva)),
            'td_rva_hex': td_res.get('td_rva_hex'),
            'td_name_offset_from_td_hex': td_res.get('name_offset_from_td_hex'),
            'td_name_va_hex': td_res.get('name_va_hex'),
            'type_name_mangled_nul_length': td_res.get('nul_terminated_length'),
            'kind_prefix': td_res.get('kind_prefix'),
            'valid': bool(td_res.get('valid', False)),
            'raw_type_name': td_res.get('raw_type_name'),
            'simple_name': td_res.get('simple_name'),
            'class_kind': td_res.get('class_kind'),
        }
        if not t_real['valid'] and td_res.get('reason'):
            t_real['reason'] = td_res['reason']
        types_out.append(t_real)
        if td_res.get('valid') is not True:
            out['types'] = types_out
            out['reason'] = f"CatchableType[{idx}] TypeDescriptor validation failed: {td_res.get('reason')}"
            return out

    out['types'] = types_out
    out['catchable_types_raw'] = [t['raw_type_name'] for t in types_out]
    out['catchable_types_simple'] = [(t['simple_name'] if t.get('simple_name') else t['raw_type_name']) for t in types_out]
    out['catchable_type_count'] = len(types_out)
    out['blind_sibling_graph_walk_performed'] = False
    out['follows_exact_catchable_type_schema_only'] = True
    out['valid'] = True
    out['ok'] = True
    return out


def resolve_vtable(reader: MinidumpReader, vptr_va: int) -> dict:
    out: dict = {'valid': False, 'vptr_va_hex': hex(vptr_va)}
    mt = module_triplet_containing(reader, vptr_va)
    if mt is None:
        out['reason'] = 'candidate vptr is outside every module range in dump ModuleList'
        return out
    mb, msz, mname = mt
    out['module_base_hex'] = hex(mb)
    out['module_name'] = mname

    slot0 = reader.u64(vptr_va)
    out['slot0_hex'] = hex(slot0) if slot0 is not None else None
    out['slot0_in_module'] = bool(slot0 is not None and mb <= slot0 < mb + msz)

    col_ptr = reader.u64(vptr_va - 8)
    if col_ptr is None:
        out['reason'] = 'vptr-8 (vftable[-1]) is not readable'
        return out
    out['col_pointer_field_hex'] = hex(col_ptr)
    if not (mb <= col_ptr < mb + msz):
        out['reason'] = 'vptr-8 slot value is outside owning image (data/op-pointer table rather than MSVC vftable COL link)'
        return out

    col_fields = reader.read(col_ptr, 16)
    if col_fields is None or len(col_fields) != 16:
        out['reason'] = 'COL header 16 bytes unreadable at vptr-8 target'
        return out
    sig_val, ofs_val, cdofs_val, td_rva = struct.unpack('<IIII', col_fields)
    out['col_signature'] = sig_val
    if sig_val != 1:
        out['reason'] = f'COL signature {sig_val:#x} != 1 (expected x64 image-relative _RTTICompleteObjectLocator)'
        return out
    if not (0x1000 <= td_rva < msz):
        out['reason'] = f'COL TypeDescriptor RVA {td_rva:#x} outside image bounds 0x1000..{msz:#x}'
        return out

    td_va = mb + td_rva
    td_bytes = reader.read(td_va + 16, 176)
    if not td_bytes:
        out['reason'] = 'TypeDescriptor name bytes unreadable at td+16'
        return out
    end_nul = td_bytes.find(b'\x00')
    if not (6 <= end_nul <= 170):
        out['reason'] = f'TypeDescriptor string lacks plausible NUL-terminated length (nul at {end_nul})'
        return out
    name_bytes = td_bytes[:end_nul]
    if not all(32 <= x <= 0x7E for x in name_bytes):
        out['reason'] = 'TypeDescriptor bytes are non-ASCII/non-printable'
        return out
    if (
        not name_bytes.startswith(b'.?A')
        or name_bytes[3:4] not in (b'U', b'V', b'W')
        or not name_bytes.endswith(b'@@')
    ):
        out['reason'] = 'TypeDescriptor text lacks exact MSVC `.?A[UVW]...@@` form'
        return out

    raw_s = name_bytes.decode('ascii')
    simple_q, kind_label = format_msvc_raw_type_name(raw_s)
    out.update({
        'valid': True,
        'vptr_rva_hex': hex(vptr_va - mb),
        'col_va_hex': hex(col_ptr),
        'col_rva_hex': hex(col_ptr - mb),
        'td_rva_hex': hex(td_rva),
        'offset_in_holder': ofs_val,
        'cd_offset': cdofs_val,
        'class_kind': kind_label,
        'simple_name': simple_q,
        'raw_type_name': raw_s,
        # Helper divider for callers needing complete-object this from subobject vtable pointer placement:
        'complete_object_offset_formula': 'subobject_this_va - offset_in_holder',
    })
    return out


def _read_pe_ranges(reader: MinidumpReader, mb: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]], int]:
    """Return (exec_ranges_rva, preferred_rdata_ranges_rva, module_size_of_image_from_directory_if_readable)."""
    h64 = reader.read(mb, 64)
    if not h64 or len(h64) < 64:
        return [], [], 0
    pe_off = struct.unpack_from('<I', h64, 0x3C)[0]
    if pe_off == 0 or pe_off > 0x1000:
        return [], [], 0
    coff_small = reader.read(mb + pe_off + 4, 20)
    if not coff_small or len(coff_small) < 20:
        return [], [], 0
    n_sec = struct.unpack_from('<H', coff_small, 2)[0]
    sz_opt = struct.unpack_from('<H', coff_small, 16)[0]
    sec_tab_off = pe_off + 4 + 20 + sz_opt  # == pe_off + 24 + SizeOfOptionalHeader (SizeOfOpt already includes DataDirectory!)
    n_cap = min(max(n_sec, 0), 2048)
    need_hdr = sec_tab_off + n_cap * 40
    if need_hdr < sec_tab_off or need_hdr > 0x200000:
        return [], [], 0
    all_h = reader.read(mb, need_hdr)
    if not all_h or len(all_h) < sec_tab_off:
        all_h_small = reader.read(mb, min(0x10000, max(0x1000, sec_tab_off)))
        all_h = all_h_small
    if not all_h or len(all_h) < sec_tab_off:
        return [], [], 0

    exec_rs: list[tuple[int, int]] = []
    rdata_rs: list[tuple[int, int]] = []
    for si in range(min(n_sec, 2048)):
        off_s = sec_tab_off + si * 40
        if off_s + 40 > len(all_h):
            break
        chunk_s = all_h[off_s:off_s + 40]
        nm_s = chunk_s[:8].split(b'\x00')[0].decode('ascii', 'replace')
        vsz, vaddr, rawsz = struct.unpack_from('<III', chunk_s, 8)
        chars = struct.unpack_from('<I', chunk_s, 36)[0]
        span = max(vsz, raw_sz if False else rawsz)
        if span == 0 or vaddr >= 0x40000000:
            continue
        end_r = min(vaddr + span, 0x7FFFFFFF)
        if (chars & EXEC_SECTION_FLAG) or (chars & CODE_SECTION_FLAG) or nm_s.lower() in ('.text', '.textbss', 'code'):
            exec_rs.append((vaddr, end_r))
        elif nm_s.lower() in ('.rdata', '.rodata'):
            rdata_rs.append((vaddr, end_r))
    return exec_rs, rdata_rs, 0


def _parse_int(text_or_int: str | int) -> int:
    return int(text_or_int, 0) if isinstance(text_or_int, str) else int(text_or_int)


def scan_vtables(
    reader: MinidumpReader,
    module_suffix: str = '.exe',
    start_rva: int | str | None = None,
    end_rva: int | str | None = None,
    max_results: int = 512,
    max_probes: int = 250000,
) -> list[dict]:
    mt = find_module_triplet(reader, module_suffix)
    if mt is None:
        raise ValueError(f'module matching suffix {module_suffix!r} not found in ModuleList')
    mb, _msz_placeholder, mname = mt
    msz = mt[1]
    exec_rs, rdata_rs, _ = _read_pe_ranges(reader, mb)

    if (start_rva is None) != (end_rva is None):
        raise ValueError('must supply both start_rva and end_rva together (or neither)')

    if start_rva is not None and end_rva is not None:
        a = max(0, _parse_int(start_rva))
        b = min(msz, _parse_int(end_rva))
        ranges_scan = [(a, b)] if 0 <= a < b <= msz else []
    else:
        ranges_scan = rdata_rs

    results: list[dict] = []
    seen_ptrs: set[int] = set()
    probes = 0

    def slot_points_to_exec_code(slot_val: int) -> bool:
        if slot_val < mb:
            return False
        rel_v = slot_val - mb
        for ea_s, eb_s in exec_rs:
            if ea_s <= rel_v < eb_s:
                return True
        return False

    for sr_lo, sr_hi in ranges_scan:
        cur = sr_lo
        while cur < sr_hi and len(results) < max_results and probes < max_probes:
            # Ensure 8-byte alignment of absolute virtual address relative to opaque pointer slots:
            align_fix = (mb + cur) % 8
            if align_fix:
                cur += 8 - align_fix
                if cur >= sr_hi:
                    break
            chunk_sz = min(0x10000, sr_hi - cur)
            chunk_raw = reader.read(mb + cur, chunk_sz)
            if chunk_raw is None or len(chunk_raw) < chunk_sz:
                cur += 0x1000
                continue
            for pos8 in range(0, chunk_sz - 7, 8):
                cand_slot0 = struct.unpack_from('<Q', chunk_raw, pos8)[0]
                if not slot_points_to_exec_code(cand_slot0):
                    continue
                probes += 1
                if probes > max_probes:
                    break
                cand_va = mb + cur + pos8
                if cand_va in seen_ptrs:
                    continue
                info = resolve_vtable(reader, cand_va)
                if info.get('valid'):
                    seen_ptrs.add(cand_va)
                    results.append(info)
                    if len(results) >= max_results:
                        break

            # advance whole full 8-byte groups so aligned and guaranteed-progress:
            adv = (chunk_sz // 8) * 8
            cur += max(8, adv)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('dump', help='Path to Windows .dmp minidump')
    ap.add_argument('--module', default='.exe', help='Module name suffix (default: .exe selects main executable)')
    mode_g = ap.add_mutually_exclusive_group(required=True)
    mode_g.add_argument('--vptr-rva', default=None, help='Candidate vtable address as image RVA (hex like 0x768a798 or decimal)')
    mode_g.add_argument('--vptr-va', default=None, help='Candidate vtable address as absolute virtual address (hex or decimal)')
    mode_g.add_argument('--scan', action='store_true', help='Scan module .rdata/.rodata sections for verified RTTI vtable bases')
    ap.add_argument('--range', default='', help='Optional explicit RVA range LO:HI (hex or decimal) to restrict --scan')
    ap.add_argument('--max-results', type=int, default=512, help='Maximum verified vtables to return from scan')
    args = ap.parse_args()

    try:
        with MinidumpReader(args.dump) as dr:
            if args.vptr_rva is not None:
                mb = dr.module_base(args.module)
                if mb is None:
                    return print_result(False, f'module matching {args.module!r} not found')
                wanted_va = mb + int(args.vptr_rva, 0)
            elif args.vptr_va is not None:
                wanted_va = int(args.vptr_va, 0)
            else:
                wanted_va = 0

            if wanted_va:
                out = {
                    'mode': 'single_vtable',
                    'module_suffix': args.module,
                    'queried_vptr_va_hex': hex(wanted_va),
                    'rtti': resolve_vtable(dr, wanted_va),
                }
            else:
                r_lo, r_hi = None, None
                if args.range:
                    bits = args.range.split(':', 1)
                    if len(bits) != 2 or not bits[0] or not bits[1]:
                        ap.error('--range must have form LO:HI (e.g. 0x7680000:0x7695000)')
                    r_lo, r_hi = int(bits[0], 0), int(bits[1], 0)
                vt_rows = scan_vtables(dr, module_suffix=args.module, start_rva=r_lo, end_rva=r_hi, max_results=args.max_results)
                out = {
                    'mode': 'scan',
                    'module_suffix': args.module,
                    'count': len(vt_rows),
                    'tables': vt_rows,
                }
            print(json.dumps(out, indent=2))
            return 0
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
        return 2


def print_result(ok: bool, msg: str) -> int:
    print(json.dumps({'ok': ok, 'error': msg}))
    return 2 if not ok else 0


if __name__ == '__main__':
    raise SystemExit(main())
