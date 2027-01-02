#!/usr/bin/env python3
"""Deterministic unit + CLI regression tests for ReRttiMinidump and MSVC RTTI formatter.

Builds a minimal valid Windows minidump (MINIDUMP_HEADER = 32B `<IIIIIIQ`, 2 streams:
ModuleList with real 108B module record + UTF-16LE MINIDUMP_STRING, and 1-segment Memory64List).
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ReMinidumpInspect import MinidumpReader
from ReRttiMinidump import (
    format_msvc_raw_type_name, resolve_vtable, scan_vtables,
    decode_ms_throw_info, decode_ms_type_descriptor_name, is_cpp_throw_exception_record,
    THROW_INFO_SCHEMA, CPP_EXCEPTION_STATUS_CODE, CPP_EXCEPTION_MAGIC_NUMBER,
)

EXE_STR = 'C:\\fixtures\\app.exe'


def build_minidump_fixture(path: Path) -> dict:
    mb = 0x140000000
    image_len = 0x40000
    image_mem = bytearray(image_len)

    def wr32(rva_s: int, val: int):
        struct.pack_into('<I', image_mem, rva_s, val)

    def wr64(rva_s: int, val: int):
        struct.pack_into('<Q', image_mem, rva_s, val)

    # PE24 OptionalHeaderSize = 0xF0 -> section table off = 0x80 + 24 + 0xF0 = 0x188:
    image_mem[0:2] = b'MZ'
    e_lfanew = 0x80
    struct.pack_into('<I', image_mem, 0x3C, e_lfanew)
    image_mem[e_lfanew:e_lfanew + 4] = b'PE\x00\x00'
    coff_pos = e_lfanew + 4
    struct.pack_into('<H', image_mem, coff_pos + 2, 2)        # NumberOfSections = 2
    struct.pack_into('<H', image_mem, coff_pos + 16, 0xF0)    # SizeOfOptionalHeader = 0xF0
    opt_pos = coff_pos + 20
    struct.pack_into('<H', image_mem, opt_pos + 0, 0x20B)     # Magic PE32+
    s_tab = e_lfanew + 24 + 0xF0

    s_text = s_tab
    image_mem[s_text:s_text + 8] = b'.text\x00\x00\x00'
    struct.pack_into('<III', image_mem, s_text + 8, 0x8000, 0x4000, 0x8000)  # vsz 0x8000, VA 0x4000, raw 0x8000
    struct.pack_into('<I', image_mem, s_text + 36, 0x00000020)               # ONLY IMAGE_SCN_CNT_CODE (no EXECUTE) — protected-target characteristic flag regression case

    s_data = s_text + 40
    image_mem[s_data:s_data + 8] = b'.rdata\x00\x00'
    struct.pack_into('<III', image_mem, s_data + 8, 0x10000, 0x10000, 0x10000)
    struct.pack_into('<I', image_mem, s_data + 36, 0x40000040)

    def make_td_and_col(td_rva: int, col_rva: int, raw_deco: bytes, sig: int = 1):
        # TypeDescriptor layout on x64: pVFTable QWORD @+0, spare uintptr_t @+8, string char[] @+16:
        wr64(td_rva, 0)
        wr64(td_rva + 8, 0)
        s_enc = raw_deco + b'\x00'
        image_mem[td_rva + 16:td_rva + 16 + len(s_enc)] = s_enc
        # COL layout (6 uint32 = 24 bytes) Signature, Offset, CDOffset, TypeDescriptor RVA, ClassDesc RVA, Self RVA:
        struct.pack_into('<IIIIII', image_mem, col_rva, sig, 0, 0, td_rva, 0, col_rva)

    def write_slots(vt_rva: int, n_slots: int = 6):
        for si in range(n_slots):
            wr64(vt_rva + si * 8, mb + 0x4100 + si * 0x20)  # all slot function ptrs point into executable `.text` [0x4000..0xC000)

    # Real RTTI Base Class vtable (`?AVBrowserTrackerIdRequest@AppBridge@RBX@@`):
    raw_class = b'.?AVBrowserTrackerIdRequest@AppBridge@RBX@@'
    vt1_rva, col1_rva, td1_rva = 0x11000, 0x13000, 0x12200
    write_slots(vt1_rva)
    make_td_and_col(td1_rva, col1_rva, raw_class, sig=1)
    wr64(vt1_rva - 8, mb + col1_rva)  # vftable[-1] absolute 64-bit COL pointer

    # Real RTTI struct vtable (.?AUConfigData@Core@@):
    raw_struct = b'.?AUConfigData@Core@@'
    vt2_rva, col2_rva, td2_rva = 0x11100, 0x13100, 0x12260
    write_slots(vt2_rva)
    make_td_and_col(td2_rva, col2_rva, raw_struct, sig=1)
    wr64(vt2_rva - 8, mb + col2_rva)

    # Real RTTI template class vtable with complex mangled `$`/`?` (`....?$_Ref_count@...`): must set valid=True, simple_name=None:
    raw_tmpl = b'.?AV?$_Ref_count@Func@Core@@@std@@'
    vt3_rva, col3_rva, td3_rva = 0x11200, 0x13200, 0x122C0
    write_slots(vt3_rva)
    make_td_and_col(td3_rva, col3_rva, raw_tmpl, sig=1)
    wr64(vt3_rva - 8, mb + col3_rva)

    # Non-RTTI four-qword functor ops table `{invoke, clone, 0, destroy}` right next to others (`0x11300`):
    # Its `-8` memory contains a data pointer to nonzero non-COL data, must be rejected cleanly!
    ops_slice_rva = 0x11300
    wr64(ops_slice_rva - 8, mb + 0x12500)  # data pointer to bytes [0xDEADBEEF...] inside `.rdata` NOT a Signature=1 COL
    wr32(0x12500, 0xDEADBEEF)
    wr64(ops_slice_rva + 0, mb + 0x4200)
    wr64(ops_slice_rva + 8, mb + 0x4210)
    wr64(ops_slice_rva + 16, 0)
    wr64(ops_slice_rva + 24, mb + 0x4220)

    # A decoy slot-like layout where `vptr-8` COL pointer points to a signature=0 COL (`x86-style`), while slot0 is a valid code pointer:
    decoy_x86_rva, decoy_col_rva, decoy_td_rva = 0x11400, 0x13300, 0x12320
    write_slots(decoy_x86_rva)
    make_td_and_col(decoy_td_rva, decoy_col_rva, raw_class, sig=0)  # signature == 0 -> must return valid=False!
    wr64(decoy_x86_rva - 8, mb + decoy_col_rva)

    # Another decoy with Signature=1 and plausible RVA to a string that is NOT `.?A...` (random ASCII string decoy):
    bad_name_rva, bad_name_col, bad_name_td = 0x11500, 0x13400, 0x12380
    write_slots(bad_name_rva)
    image_mem[bad_name_td + 16:bad_name_td + 24] = b'PENDING\x00'
    make_td_and_col(bad_name_td, bad_name_col, b'OK', sig=1)  # write helper overwrote with raw b'OK' -> re-overwrite non-.?A bytes after helper:
    image_mem[bad_name_td + 16:bad_name_td + 24] = b'PENDING\x00'
    wr64(bad_name_rva - 8, mb + bad_name_col)

    # Pack minimal MDMP in memory with zero stream overlap verified by assertions before write:
    dirstart_off = 32
    dirend_off = dirstart_off + 2 * 12                   # = 56
    ml_off = 0x100                                       # fixed separate aligned module list offset
    ml_fixed_size = 4 + 108                              # = 112 (within ml_off..ml_off+112)
    m64_meta_off = 0x200                                 # Memory64List header+descriptor block starts at 0x200 (512)
    m64_data_rva_in_file = m64_meta_off + 32              # = 0x220 right after (16B nmem/base_rva + 16B descriptor)
    assert ml_off > dirend_off and ml_off + ml_fixed_size <= m64_meta_off, 'fixture internal overlap streams'

    name_utf16 = EXE_STR.encode('utf-16-le')
    module_name_str_off = m64_data_rva_in_file + image_len  # file offset AFTER image memory block (globally addressable RVA)
    total_file_bytes = module_name_str_off + 4 + len(name_utf16)
    blob_out = bytearray(total_file_bytes)

    # MINIDUMP_HEADER: 6 x uint32 (24 bytes) + 1 x uint64 Flags (8) = 32 bytes exact `<IIIIIIQ`:
    hdr_pack = struct.pack('<IIIIIIQ', 0x504D444D, 0xA793, 2, dirstart_off, 0, 0, 0)
    assert len(hdr_pack) == 32
    blob_out[0:32] = hdr_pack

    # Directory entries (StreamType, DataSize, Rva): put Memory64List first intentionally to prove reader map fixes order:
    struct.pack_into('<III', blob_out, dirstart_off + 0, 9, 32 + image_len, m64_meta_off)
    struct.pack_into('<III', blob_out, dirstart_off + 12, 4, ml_fixed_size, ml_off)

    # ModuleList: NumberOfModules=1 + one 108BU module record (fields image base/+size/checksum/ts, ModuleNameRva at rec+20):
    mod_list_rec_off = ml_off + 4
    struct.pack_into('<I', blob_out, ml_off, 1)
    struct.pack_into('<QIII', blob_out, mod_list_rec_off, mb, image_len, 0, 0)
    struct.pack_into('<I', blob_out, mod_list_rec_off + 20, module_name_str_off)

    # Memory64List: NumberOfMemoryRanges=1, BaseRva=m64_data_rva_in_file; descriptor (StartVA, DataSize); packed content at `m64_data_rva_in_file`:
    struct.pack_into('<QQ', blob_out, m64_meta_off, 1, m64_data_rva_in_file)
    struct.pack_into('<QQ', blob_out, m64_meta_off + 16, mb, image_len)
    blob_out[m64_data_rva_in_file:m64_data_rva_in_file + image_len] = image_mem

    # MINIDUMP_STRING: u32 Length in BYTES (UTF-16LE) + payload:
    struct.pack_into('<I', blob_out, module_name_str_off, len(name_utf16))
    blob_out[module_name_str_off + 4:module_name_str_off + 4 + len(name_utf16)] = name_utf16

    path.write_bytes(bytes(blob_out))
    return {
        'MODULE_BASE': mb, 'IMAGE_LEN': image_len,
        'VT1_RVA': vt1_rva, 'VT1_SIMPLE': 'RBX::AppBridge::BrowserTrackerIdRequest',
        'VT2_RVA': vt2_rva, 'VT2_SIMPLE': 'Core::ConfigData',
        'VT3_RVA': vt3_rva, 'VT3_RAW': raw_tmpl.decode('ascii'),
        'OPS_SLICE_RVA': ops_slice_rva,
        'DECOY_X86_RVA': decoy_x86_rva,
        'BAD_NAME_RVA': bad_name_rva,
    }


def run_all_tests() -> list[str]:
    labels: list[str] = []
    # Pure name formatter unit cases:
    assert format_msvc_raw_type_name('.?AVFoo@Bar@NS@@') == ('NS::Bar::Foo', 'class')
    assert format_msvc_raw_type_name('.?AUStructPair@Net@@') == ('Net::StructPair', 'struct')
    tmpl_s, tmpl_k = format_msvc_raw_type_name('.?AV?$_Ref_count_obj@Foo@@std@@')
    assert tmpl_s is None and tmpl_k == 'class', (tmpl_s, tmpl_k)
    for bad_s in ('', 'plain text', '.?AZBadKind@@', '.?AFoo@RBX'):
        bm_s, bm_k = format_msvc_raw_type_name(bad_s)
        assert bm_s is None, (bad_s, bm_s, bm_k)
    labels.append('formatter_plain_and_template_and_rejection')

    with tempfile.TemporaryDirectory(prefix='rertti_') as td:
        fix_p = Path(td) / 'mini_rtti.dmp'
        fx = build_minidump_fixture(fix_p)
        mb = fx['MODULE_BASE']

        with MinidumpReader(fix_p) as dr:
            assert dr.module_base('app.exe') == mb, 'minidump module name suffix lookup failed'
            assert dr.module_base('missing.exe') is None

            r1 = resolve_vtable(dr, mb + fx['VT1_RVA'])
            assert r1['valid'] is True and r1['simple_name'] == fx['VT1_SIMPLE'], r1
            assert r1['class_kind'] == 'class' and r1['signature' if 'signature' in r1 else 'col_signature'] == 1
            assert r1['slot0_in_module'] is True

            r2 = resolve_vtable(dr, mb + fx['VT2_RVA'])
            assert r2['valid'] is True and r2['simple_name'] == fx['VT2_SIMPLE'] and r2['class_kind'] == 'struct', r2

            r3 = resolve_vtable(dr, mb + fx['VT3_RVA'])
            assert r3['valid'] is True and r3['simple_name'] is None and r3['raw_type_name'] == fx['VT3_RAW'], r3

            nops = resolve_vtable(dr, mb + fx['OPS_SLICE_RVA'])
            assert nops['valid'] is False and isinstance(nops.get('reason'), str) and len(nops['reason']) > 0, nops

            nx86 = resolve_vtable(dr, mb + fx['DECOY_X86_RVA'])
            assert nx86['valid'] is False and nx86.get('col_signature') == 0, nx86

            nbn = resolve_vtable(dr, mb + fx['BAD_NAME_RVA'])
            assert nbn['valid'] is False and 'nm' not in nbn.get('raw_type_name', ''), nbn

            # Outside all ModuleList modules:
            mux = resolve_vtable(dr, 0x7770000000)
            assert mux['valid'] is False and 'module' in mux['reason'].lower(), mux

            # Default `.rdata` section scan using PE section headers + executable stub filter:
            scan_def = scan_vtables(dr, module_suffix='app.exe')
            found_rvas = {int(item['vptr_rva_hex'], 16) for item in scan_def}
            expected_exact = {fx['VT1_RVA'], fx['VT2_RVA'], fx['VT3_RVA']}
            assert found_rvas == expected_exact, (found_rvas, expected_exact)

            # Explicit range scan (inverted bounds returns clean [] without hanging; half-specified rejects with ValueError):
            scan_sub = scan_vtables(dr, module_suffix='app.exe', start_rva=fx['VT2_RVA'], end_rva=fx['VT2_RVA'] + 0x60)
            assert len(scan_sub) == 1 and scan_sub[0]['vptr_rva_hex'] == hex(fx['VT2_RVA']), scan_sub
            assert scan_vtables(dr, module_suffix='app.exe', start_rva=0x12000, end_rva=0x10000) == []
            try:
                scan_vtables(dr, module_suffix='app.exe', start_rva=0x10000)
                raise AssertionError('expected ValueError on lone half-range parameter')
            except ValueError:
                pass

            # Missing module suffix raises clean ValueError:
            try:
                scan_vtables(dr, module_suffix='dllnotexist.dll')
                raise AssertionError('expected ValueError for absent module suffix')
            except ValueError:
                pass
        labels.append('minidump_oracle_valid_invalid_and_scan_and_bounds')

        # Real CLI subprocess tests for both single-query and scan modes:
        tool_s = str(Path(__file__).resolve().with_name('ReRttiMinidump.py'))
        c1 = subprocess.run([sys.executable, '-B', tool_s, str(fix_p), '--module', 'app.exe', '--vptr-rva', hex(fx['VT1_RVA'])], capture_output=True, text=True, timeout=15)
        assert c1.returncode == 0, (c1.returncode, c1.stdout, c1.stderr)
        j1 = json.loads(c1.stdout)
        assert j1['rtti']['valid'] is True and j1['rtti']['simple_name'] == fx['VT1_SIMPLE'], j1

        c2 = subprocess.run([sys.executable, '-B', tool_s, str(fix_p), '--module', 'app.exe', '--scan', '--range', '0x10000:0x12000'], capture_output=True, text=True, timeout=15)
        assert c2.returncode == 0, (c2.returncode, c2.stdout, c2.stderr)
        j2 = json.loads(c2.stdout)
        assert j2['count'] == 3, j2

        # Invalid argument combinations fail with clean nonzero argparse exit 2:
        c3 = subprocess.run([sys.executable, '-B', tool_s, str(fix_p), '--module', 'app.exe', '--scan', '--range', 'badformat'], capture_output=True, text=True, timeout=15)
        assert c3.returncode == 2, (c3.returncode, c3.stdout, c3.stderr)
        labels.append('cli_subprocess_vtable_and_scan_and_exit2')
    labels.extend(test_throw_info_pack4_schema_and_guard_regressions())
    return labels


def test_throw_info_pack4_schema_and_guard_regressions() -> list[str]:
    labels_out: list[str] = []
    # 1. Exact schema constants pinned (field +4 byte pType RVA at CatchableType, NOT qword; name +0x10; pack4 header fields):
    assert THROW_INFO_SCHEMA['field_storage_width_bytes'] == 4
    assert [THROW_INFO_SCHEMA[k] for k in ('throw_info_attributes_offset', 'throw_info_cleanup_unwind_rva_offset', 'throw_info_forward_compat_rva_offset', 'throw_info_catchable_type_array_rva_offset')] == [0, 4, 8, 12]
    assert THROW_INFO_SCHEMA['catchable_type_p_type_rva_offset'] == 4
    assert THROW_INFO_SCHEMA['cta_catchable_type_rva_array_offset'] == 4
    assert THROW_INFO_SCHEMA['cta_rva_element_width_bytes'] == 4
    assert THROW_INFO_SCHEMA['type_descriptor_name_offset_from_td'] == 0x10

    img_base = 0x140000000
    img_size = 0x20000
    mem = bytearray(img_size)

    def put_u32(va_off: int, val: int) -> None:
        struct.pack_into('<I', mem, int(va_off), int(val))

    def put_td(td_off: int, raw_deco: bytes) -> None:
        # 16 bytes: pVFTable ptr @+0 and spare @+8 just filled plausible distinct bytes so misoffset +0x08/+0x0C would NOT produce clean `.?AV...@@` string:
        struct.pack_into('<QQ', mem, td_off, 0xDEAD00000001, 0xBEEF00000002)
        sbytes = raw_deco + b'\x00'
        mem[td_off + 0x10: td_off + 0x10 + len(sbytes)] = sbytes

    put_td(0x002000, b'.?AVruntime_error@std@@')
    put_td(0x002100, b'.?AVexception@std@@')
    put_td(0x003000, b'.?AVDecoySiblingClass@UnrelatedNamespace@@')  # must NEVER be visited

    ct1_off = 0x005000
    ct2_off = 0x005040
    struct.pack_into('<I', mem, ct1_off, 0)          # properties flags u32 @+0
    put_u32(ct1_off + 4, 0x002000)                   # pType RVA u32 @+4
    struct.pack_into('<IIIIII', mem, ct1_off + 8, 0, 1, 1, 16, 0x009200, 0x0)  # tail ABI fields (adj off, vbptr, etc) not followed
    struct.pack_into('<I', mem, ct2_off, 0)
    put_u32(ct2_off + 4, 0x002100)
    struct.pack_into('<IIIIII', mem, ct2_off + 8, 0, 1, 1, 16, 0x009200, 0x0)

    cta_off = 0x006000
    put_u32(cta_off, 2)                              # NumEntries u32 @+0
    put_u32(cta_off + 4, ct1_off)                    # u32 RVA[0] at +4 (NOT 8-byte aligned pointer slots!)
    put_u32(cta_off + 8, ct2_off)                    # u32 RVA[1] at +8 (total CTA size 12 bytes!)
    # Poison adjacent bytes immediately past exact count with decoy pointers/qwords to catch walkers reading past count:
    struct.pack_into('<QQQQ', mem, cta_off + 12, img_base + 0x003000, img_base + 0x005000, img_base + 0x003000, 0x9999999999999999)
    # Poison bytes at cta_off+4 if misread as 8-byte pointers (first qword combines ct1_off | (ct2_off << 32) -> bogus huge pointer):

    ti_rva = 0x008000
    ti_off = ti_rva
    struct.pack_into('<IIII', mem, ti_off, 0x0000000F, 0x009000, 0x009100, cta_off)  # pack4 `<4I` = attrs @0, unwind @4, fwdcompat @8, CTA RVA @12
    put_u32(0x009200, 0)
    mem[0x010000:0x010080] = b'NOT_A_DECORATED_TYPE_NAME_AT_ALL\x00'.ljust(0x80, b'!')
    put_td(0x00A000, b'.?AUValidStructPayload@@')

    read_addr_log: list[tuple[int, int]] = []

    def tracked_mem_read(va: int, size: int) -> bytes | None:
        off_rel = int(va) - img_base
        read_addr_log.append((int(va), int(size)))
        if off_rel < 0 or size < 0 or off_rel + size > img_size:
            return None
        return bytes(mem[off_rel:off_rel + size])

    ti_va = img_base + ti_rva
    res = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size, max_catch_types=64)
    assert res['valid'] is True and res['ok'] is True, res
    assert res['catchable_types_raw'] == ['.?AVruntime_error@std@@', '.?AVexception@std@@'], res['catchable_types_raw']
    assert res['catchable_types_simple'] == ['std::runtime_error', 'std::exception'], res['catchable_types_simple']
    assert res['catchable_type_count'] == 2 and res['declared_cta_count'] == 2
    assert res['attributes'] == 0xF and res['unwind_rva_hex'] == hex(0x009000) and res['catchable_type_array_rva_hex'] == hex(cta_off)
    assert [t['p_type_rva'] for t in res['types']] == [0x002000, 0x002100]
    assert [t['p_type_field_offset'] for t in res['types']] == [4, 4]
    assert [t['class_kind'] for t in res['types']] == ['class', 'class']
    assert res['follows_exact_catchable_type_schema_only'] is True and res['blind_sibling_graph_walk_performed'] is False

    # Non-sibling proof: no read ever touched decoy TypeDescriptor at 0x003000 or decoy data area or any VA beyond authorized exact regions:
    allowed_visits = {
        ti_va, cta_off + img_base, cta_off + img_base + 4, ct1_off + img_base, ct2_off + img_base,
        img_base + 0x002000, img_base + 0x002000 + 0x10, img_base + 0x002100, img_base + 0x002100 + 0x10,
    }
    assert all(v in allowed_visits for v, _ in read_addr_log), f'unexpected read addresses (sibling graph walk?) {read_addr_log}'
    max_req_size = max(sz for _, sz in read_addr_log)
    assert max_req_size <= 176 and res['read_budget']['max_single_read_bytes'] <= 176
    assert res['read_budget']['calls'] <= (1 + 1 + 1 + 3 * 2) + 2
    labels_out.append('throw_info_exact_two_catch_types_no_sibling_walk_verified_addresses')

    # Pure `.?AV` and `.?AU` TypeDescriptor standalone self-validation including stdlib image_base offset identity (td_rva + 0x10):
    td_ok = decode_ms_type_descriptor_name(tracked_mem_read, img_base, 0x00A000, expected_kind_prefixes=('.?AU',))
    assert td_ok['valid'] is True and td_ok['simple_name'] == 'ValidStructPayload' and td_ok['class_kind'] == 'struct'
    td_bad_same_data_wrong_expected_kind = decode_ms_type_descriptor_name(tracked_mem_read, img_base, 0x00A000, expected_kind_prefixes=('.?AV',))
    assert td_bad_same_data_wrong_expected_kind['valid'] is False
    td_bad_non_ascii_or_non_decoded = decode_ms_type_descriptor_name(tracked_mem_read, img_base, 0x010000 - 0x10, expected_kind_prefixes=('.?AV',))  # name at 0x010000 not `.?AV`:
    assert td_bad_non_ascii_or_non_decoded['valid'] is False
    labels_out.append('throw_info_type_descriptor_plus_0x10_prefix_self_validation')

    # Exception header triplet/4-tuple `0xE06D7363` + `0x19930520` validator:
    obj_ptr = 0x1000012345
    rec_ok = is_cpp_throw_exception_record(CPP_EXCEPTION_STATUS_CODE, 4, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va, img_base], img_base)
    assert rec_ok['valid'] is True and rec_ok['info2_throw_info_va'] == ti_va and rec_ok['info1_thrown_object_va'] == obj_ptr and rec_ok['module_base_matches'] is True
    assert is_cpp_throw_exception_record(CPP_EXCEPTION_STATUS_CODE, 4, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va], None)['module_base_checked'] is False
    bad_variants = [
        (0xC0000005, 4, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va, img_base], img_base),
        (CPP_EXCEPTION_STATUS_CODE, 3, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va, img_base], img_base),
        (CPP_EXCEPTION_STATUS_CODE, 4, [0x12345678, obj_ptr, ti_va, img_base], img_base),
        (CPP_EXCEPTION_STATUS_CODE, 3, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va], img_base),
        (CPP_EXCEPTION_STATUS_CODE, 4, [CPP_EXCEPTION_MAGIC_NUMBER, obj_ptr, ti_va, img_base + 0x10000], img_base),
    ]
    for bc, bn, bi, bbase in bad_variants:
        bad_rec = is_cpp_throw_exception_record(bc, bn, bi, bbase)
        assert bad_rec['valid'] is False and bad_rec['reasons'], bad_rec

        # End-to-end integration of header record -> decode_ms_throw_info(info2, info3):
    end_to_end_res = decode_ms_throw_info(tracked_mem_read, int(rec_ok['info3_module_image_base_hex'], 16), int(rec_ok['info2_throw_info_va_hex'], 16), image_size=img_size)
    assert end_to_end_res['valid'] is True and end_to_end_res['catchable_type_count'] == 2
    labels_out.append('cpp_throw_exception_0xE06D7363_magic_0x19930520_info_fields_trichotomy_validated')

    # Bounded guard rejections proving no huge count or unvalidated pointers ever cause broad memory reads:
    # (a) count too large (16M fake count) -> rejected before CTA array read (`max_catch_types=64`):
    orig_count_bytes = bytes(struct.pack('<I', 2))
    read_addr_log.clear()
    struct.pack_into('<I', mem, cta_off, 0x01000000)
    too_big = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size, max_catch_types=64)
    assert too_big['valid'] is False and 'CTA NumEntries' in too_big['reason']
    assert all(v in (ti_va, cta_off + img_base) for v, _ in read_addr_log), f'must not read array or follow children on rejected count: {read_addr_log}'
    assert too_big['read_budget']['max_single_read_bytes'] <= 16

    # (b) count zero -> rejected before array walk:
    struct.pack_into('<I', mem, cta_off, 0)
    zero_c = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size)
    assert zero_c['valid'] is False
    mem[cta_off:cta_off + 4] = orig_count_bytes

    # (c) corrupt pType RVA at CatchableType +4 pointing to non-RTTI `.?AV`-lacking bytes -> exact schema rejects cleanly:
    put_u32(ct2_off + 4, 0x00FFFF)  # near/outside memory (bytes non-zero not `.?AV`): set to 0x0100000 or mapped non-.?AV at 0x00FFF0 -> use mapped 0x010000-0x10:
    put_u32(ct2_off + 4, 0x010000 - 0x10)
    bad_ptype_res = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size)
    assert bad_ptype_res['valid'] is False and "CatchableType[1]" in bad_ptype_res['reason'], bad_ptype_res.get('reason')
    put_u32(ct2_off + 4, 0x002100)  # restore valid

    # (d) pType encoded as qword where little-endian low 32 is VA low bits not RVA -> strict pType must be valid module RVA; unreadable fld fails:
    put_u32(ct1_off + 4, 0x00000005)
    low_rva_res = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size)
    assert low_rva_res['valid'] is False
    put_u32(ct1_off + 4, 0x002000)

    # (e) CTA RVA pointing such that CatchableType RVA equals CTA RVA itself (alias overlap) -> anti-self reject when image_size supplied:
    put_u32(cta_off + 4, cta_off)  # ct_rvas[0] == cta_off self-alias forbidden and overlaps CTA header
    self_overlap_res = decode_ms_throw_info(tracked_mem_read, img_base, ti_va, image_size=img_size)
    assert self_overlap_res['valid'] is False
    put_u32(cta_off + 4, ct1_off)
    labels_out.append('throw_info_bounded_counts_pType_offset4_and_corrupt_pointer_rejections')
    return labels_out


def main() -> int:
    tests = run_all_tests()
    print(json.dumps({'status': 'pass', 'tests': tests}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
