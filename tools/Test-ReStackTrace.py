#!/usr/bin/env python3
"""Deterministic stdlib unit + minidump integration + CLI tests for ReStackTrace."""
from __future__ import annotations

import importlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

st = importlib.import_module('ReStackTrace')
rt = importlib.import_module('ReMinidumpInspect')


def load_fixture_builder():
    spec = importlib.util.spec_from_file_location('test_reminidump_fixture_src', TOOLS / 'Test-ReMinidumpInspect.py')
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build_fixture



def test_encoding_resolver() -> str:
    base = 0x10000
    arr = bytearray(0x2000)

    def rd(va: int, n: int):
        off = va - base
        if off < 0 or off + n > len(arr):
            return None
        return bytes(arr[off:off + n])

    # E8 rel32 at 0x200..0x205, return 0x205, target 0x20F
    arr[0x200:0x205] = b'\xe8' + struct.pack('<i', 10)
    ret_e8 = base + 0x205
    cs = st.find_calls_ending_at(ret_e8, rd)
    assert any(c['kind'] == 'call_rel32' and c['call_start_va'] == base + 0x200 and c['call_size'] == 5
               and c['target_va'] == base + 0x20F for c in cs), f'E8 not resolved: {cs}'
    # Middle-of-instruction control (ret 0x204, 0x203, 0x202) must not match that call.
    for bad_ret in (base + 0x201, base + 0x202, base + 0x203, base + 0x204):
        hits = [c for c in st.find_calls_ending_at(bad_ret, rd) if c['kind'] == 'call_rel32']
        assert hits == [], f'mid-instruction false positive at bad ret {bad_ret:#x}: {hits}'

    # FF 15 disp32 at 0x230..0x236, return 0x236, slot RVA address base+0x600
    disp = (base + 0x600) - (base + 0x236)
    arr[0x230:0x236] = b'\xff\x15' + struct.pack('<i', disp)
    ret_ff = base + 0x236
    canon = st.find_calls_ending_at(ret_ff, rd, ((base + 0x500), (base + 0x700)))
    assert len(canon) == 1 and canon[0]['kind'] == 'call_rip_indirect' and canon[0]['iat_slot_va'] == base + 0x600, canon
    # Wrong IAT range excludes the exact same slot
    narrow = st.find_calls_ending_at(ret_ff, rd, ((base + 0x500), (base + 0x5F0)))
    assert narrow == [], f'out-of-range IAT slot accepted: {narrow}'

    # REX.W 48 FF 15 disp32 at 0x250..0x257 (size 7), return 0x257, slot base+0x650
    disp_r = (base + 0x650) - (base + 0x257)
    arr[0x250:0x257] = b'\x48\xff\x15' + struct.pack('<i', disp_r)
    r_ex = st.find_calls_ending_at(base + 0x257, rd, ((base + 0x500), (base + 0x700)))
    assert len(r_ex) == 1 and r_ex[0]['call_size'] == 7 and r_ex[0]['call_start_va'] == base + 0x250, r_ex

    # Register calls FF D1 (call rcx) size 2 and 41 FF D1 (call r9 via REX.B) size 3
    arr[0x270:0x272] = b'\xff\xd1'
    cre = st.find_calls_ending_at(base + 0x272, rd)
    assert [h['reg'] for h in cre] == ['rcx'], cre
    arr[0x280:0x283] = b'\x41\xff\xd1'
    cr9 = st.find_calls_ending_at(base + 0x283, rd)
    assert [h['reg'] for h in cr9] == ['r9'], cr9

    assert st.fastfail_reason_label(7) == 'FAST_FAIL_FATAL_APP_EXIT (0x7)'
    assert st.fastfail_reason_label(0x999) == 'FAST_FAIL_UNKNOWN (0x999)'
    assert fastfail_7_his_match()
    return 'encoding_resolver_exact_endings_iat_and_rex'


def fastfail_7_his_match() -> bool:
    # Guard against accidental wrong decimal fastfail ids in table against known winnt.h values.
    known = {
        0: 'FAST_FAIL_LEGACY_GS_VIOLATION', 2: 'FAST_FAIL_STACK_COOKIE_CHECK_FAILURE',
        7: 'FAST_FAIL_FATAL_APP_EXIT', 10: 'FAST_FAIL_GUARD_ICALL_CHECK_FAILURE',
        37: 'FAST_FAIL_GUARD_JUMPTABLE', 51: 'FAST_FAIL_PAYLOAD_RESTRICTION_VIOLATION',
    }
    return all(st.FAST_FAIL_REASONS.get(k) == v for k, v in known.items()) and st.FAST_FAIL_REASONS.get(7) == 'FAST_FAIL_FATAL_APP_EXIT'


def test_ff_log_order_and_reason() -> str:
    hb = 0x7FF700000000
    blob = bytearray(0x12000)
    # Call #1 E8 at module RVA 0x500 ending at ret RVA 0x505
    blob[0x500:0x505] = b'\xe8' + struct.pack('<i', 0x50)  # target RVA 0x555
    # Call #2 FF 15 at module RVA 0x600 (size 6) ending at RVA 0x606, slot RVA 0x7000
    disp2 = 0x7000 - 0x606
    blob[0x600:0x606] = b'\xff\x15' + struct.pack('<i', disp2)
    # Decoy FF 15 at module RVA 0x610 (size 6) ending at RVA 0x616, slot RVA 0x9000 (outside IAT [0x7000,0x7100))
    disp3 = 0x9000 - 0x616
    blob[0x610:0x616] = b'\xff\x15' + struct.pack('<i', disp3)

    def rd_rva(rva, n):
        if rva < 0 or rva + n > len(blob):
            return None
        return bytes(blob[rva:rva + n])

    f_args = f'FF-ARGS(site_rcx_rdx_r8_r9_rsp_rbp) {0x6523435:016x} {7:016x} {0x7ffffffffffffffc:016x} {0:016x} {0xabc000:016x} {0x100000:016x} {0x100100:016x} {0:016x}\n'
    f_rs = f'FF-RS(r10_r11) {10:016x} {11:016x} {12:016x} {13:016x} {14:016x} {15:016x} {16:016x} {0x202:016x}\n'
    # S1 placed BEFORE S0 intentionally (checks index sorting rather than dict/file line order)
    f_s1 = f'FF-S1 a b c d e f g h {hb + 0x505:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x}\n'
    f_s0 = (f'FF-S0 {7:016x} {hb + 0x606:016x} {hb + 0x502:016x} {0:016x} '
            f'{0:016x} {0:016x} {0:016x} {0:016x}\n')
    f_s2 = f'FF-S2 {hb + 0x616:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x} {0:016x}\n'
    text = f'replica log path: C:\\x\\replica.log\nhost base= {hb:016x}\ndata\n' + f_args + f_s1 + f_rs + f_s2 + f_s0

    viz = st.parse_ff_log(text)
    assert viz['event_count'] == 1 and viz['host_base'] == hex(hb)
    ev = viz['events'][0]
    assert ev['site_rva'] == 0x6523435 and ev['reason_label'] == 'FAST_FAIL_FATAL_APP_EXIT (0x7)', ev
    assert ev['extra_regs']['r10'] == hex(10) and ev['extra_regs']['eflags'] == hex(0x202)

    rep = st.analyze_log(text, rd_rva, iat_lo_rva=0x7000, iat_hi_rva=0x7100)
    fr = rep['events'][0]['verified_frame_candidates']
    by_off = {int(x['stack_offset_from_trap_rsp'], 16): x for x in fr}
    assert 0x8 in by_off and by_off[0x8]['call']['kind'] == 'call_rip_indirect', f'missed S0 slot1 IAT frame: {fr}'
    assert 0x40 in by_off and by_off[0x40]['call']['kind'] == 'call_rel32', f'missed S1 slot0 frame (index sort): {fr}'
    assert 0x00 not in by_off, f'integer 7 incorrectly treated as pointer: {fr}'
    assert 0x10 not in by_off, f'mid-E8 code pointer not filtered: {fr}'
    assert 0x80 not in by_off, f'outside-IAT decoy FF15 accepted: {fr}'

    with tempfile.TemporaryDirectory(prefix='rwst_cli_') as td:
        td_p = Path(td)
        imgp = td_p / 'text.bin'
        imgp.write_bytes(bytes(blob))
        lp = td_p / 'replica.log'
        lp.write_text(text, encoding='utf-8')
        cmd = [sys.executable, '-B', str(TOOLS / 'ReStackTrace.py'), str(lp), '--module-image', str(imgp),
               '--module-image-rva', '0x0', '--iat-lo-rva', '0x7000', '--iat-hi-rva', '0x7100', '--summary']
        env = dict(__import__('os').environ)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)
        last = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
        assert r.returncode == 0 and last.get('status') == 'ok' and last.get('event_count') == 1, (r.returncode, r.stdout, r.stderr)
        assert not Path(str(lp) + '.companion').exists()
        saved_log_json = lp.with_suffix('.ffstack.json')
        assert saved_log_json.is_file(), f'sidecar JSON missing at {saved_log_json}'
        side = json.loads(saved_log_json.read_text(encoding='utf-8'))
        assert side['events'][0]['reason_label'] == 'FAST_FAIL_FATAL_APP_EXIT (0x7)'

        # Negative CLI test: nonexistent log exits 2 cleanly with error JSON and creates nothing at target path
        missing = td_p / 'does_not_exist.log'
        rm = subprocess.run([sys.executable, '-B', str(TOOLS / 'ReStackTrace.py'), str(missing)],
                            capture_output=True, text=True, timeout=20, env=env)
        assert rm.returncode == 2, (rm.returncode, rm.stdout, rm.stderr)
        em = json.loads(rm.stdout.strip().splitlines()[-1])
        assert em['status'] == 'error' and not missing.exists() and not missing.with_suffix('.ffstack.json').exists()

    return 'ff_log_Sindex_sort_reason_labels_cli_sidecar_and_missing_file_exit2'


def test_minidump_integration() -> str:
    builder = load_fixture_builder()
    with tempfile.TemporaryDirectory(prefix='rwst_dmp_') as td:
        dmp = Path(td) / 'fixture_stack.dmp'
        fx = builder(dmp)
        exe_b = fx['EXE_B']
        st1 = fx['ST1']

        # Create extended EXE image data preserving existing builder EAT bytes by reading original raw span into local memory
        with rt.MinidumpReader(dmp) as dr:
            exe_rng = next(r for r in dr.ranges if r[0] == exe_b)
            st_rng = next(r for r in dr.ranges if r[0] == st1)
            br = dr.open_read_either() if hasattr(dr, 'open_read_either') else None
            pos_save = dr.f.tell()
            dr.f.seek(exe_rng[2])
            exe_bytes = bytearray(dr.f.read(exe_rng[1]))
            dr.f.seek(st_rng[2])
            st_bytes = bytearray(dr.f.read(st_rng[1]))
            dr.f.seek(pos_save)

        # Layout in EXE_B image offsets (RVA):
        # 0xE00..0xE05: E8 direct call (end -> RVA 0xE05)
        exe_bytes[0xE00:0xE05] = b'\xe8\x10\x00\x00\x00'
        # 0xE10..0xE16: FF 15 RIP call ending at RVA 0xE16; slot target RVA = 0x3100 (inside [0x3000,0x3200))
        d_in = 0x3100 - 0xE16
        assert 0 < d_in < 0x10000
        exe_bytes[0xE10:0xE16] = b'\xff\x15' + struct.pack('<i', d_in)
        # 0xE20..0xE26: FF 15 RIP call ending at RVA 0xE26; slot target RVA = 0x3200 (at IAT upper bound, must be excluded)
        d_out = 0x3200 - 0xE26
        exe_bytes[0xE20:0xE26] = b'\xff\x15' + struct.pack('<i', d_out)

        # Stack in Memory64 packed file block st_bytes starting at st_rng[0]: builder put thread 0 rsp at ST1+0x300.
        rsp_rel = 0x300
        def putq(stack_rel_off: int, val: int):
            st_bytes[stack_rel_off:stack_rel_off + 8] = struct.pack('<Q', val)

        putq(rsp_rel + 0x00, exe_b + 0xE05)       # valid direct call return
        putq(rsp_rel + 0x08, 0x1234567890ABCDEF)  # outside any module
        putq(rsp_rel + 0x10, exe_b + 0xE02)       # in-module but mid-instruction non-return
        putq(rsp_rel + 0x18, exe_b + 0xE16)       # valid IAT call return
        putq(rsp_rel + 0x20, exe_b + 0xE26)       # valid FF15 form whose slot is outside specified IAT filter
        putq(rsp_rel + 0x28, 0)                   # padding

        with open(dmp, 'r+b') as f:
            f.seek(exe_rng[2])
            f.write(exe_bytes)
            f.seek(st_rng[2])
            f.write(st_bytes)
            # Pin thread 0 ThreadList CONTEXT's RSP (offset 0x98 in AMD64 CONTEXT) so test is independent of builder layout.
            with rt.MinidumpReader(dmp) as dr2:
                ctx_off_file = int(dr2.threads[0]['ctx_rva'])
            f.seek(ctx_off_file + 0x98)
            f.write(struct.pack('<Q', st1 + rsp_rel))

        rep = st.analyze_dump(dmp, only_module_suffix='.exe', iat_lo_rva=0x3000, iat_hi_rva=0x3200, stack_max=0x1000)
        assert rep['thread_count'] == 2
        t0 = next(t for t in rep['threads'] if t['rsp'] == hex(st1 + rsp_rel))
        ofs = {int(f['byte_offset_from_frame_rsp'], 16): f for f in t0['verified_frames']}
        assert set(ofs.keys()) == {0x0, 0x18}, f'unexpected frame offsets: {sorted(ofs.keys())} -> {t0["verified_frames"]}'
        assert ofs[0]['best_call']['kind'] == 'call_rel32'
        assert ofs[0x18]['best_call']['kind'] == 'call_rip_indirect' and ofs[0x18]['best_call']['slot_va'] == hex(exe_b + 0x3100)

        # Without IAT range filter the FF15 form at 0x20 can also be reported (proves --iat-lo/hi filter does real work)
        rep_no_iat = st.analyze_dump(dmp, only_module_suffix='.exe', iat_lo_rva=None, iat_hi_rva=None, stack_max=0x1000)
        t0_ni = next(t for t in rep_no_iat['threads'] if t['rsp'] == hex(st1 + rsp_rel))
        assert 0x20 in {int(f['byte_offset_from_frame_rsp'], 16) for f in t0_ni['verified_frames']}

        # CLI positive dump with JSON sidecar and negative missing dump -> exit 2, zero sidecar creation
        env = dict(__import__('os').environ)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        r = subprocess.run([sys.executable, '-B', str(TOOLS / 'ReStackTrace.py'), '--dump', str(dmp),
                            '--only-module-suffix', '.exe', '--iat-lo-rva', '0x3000', '--iat-hi-rva', '0x3200',
                            '--stack-max', '4096', '--summary'],
                           capture_output=True, text=True, timeout=20, env=env)
        last = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
        assert r.returncode == 0 and last.get('status') == 'ok' and last.get('mode') == 'dump', (r.returncode, r.stdout, r.stderr)
        assert (dmp.with_suffix('.restack.json')).is_file()

        missing_dmp = Path(td) / 'absent.dmp'
        rm = subprocess.run([sys.executable, '-B', str(TOOLS / 'ReStackTrace.py'), '--dump', str(missing_dmp)],
                            capture_output=True, text=True, timeout=20, env=env)
        assert rm.returncode == 2 and not missing_dmp.exists()

    return 'minidump_ThreadList_Memory64_context_IAT_filter_boundaries_cli_negative'


def main() -> int:
    tests_run = [test_encoding_resolver(), test_ff_log_order_and_reason(), test_minidump_integration()]
    print(json.dumps({'status': 'pass', 'count': len(tests_run), 'tests': tests_run}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
