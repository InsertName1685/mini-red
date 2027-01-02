#!/usr/bin/env python3
'Deterministic offline unit tests for ReDumpRebuild.py (no network or real target processes).'; import sys
sys.dont_write_bytecode = True
import contextlib, ctypes, hashlib, importlib.util, io, json, os, re, struct, subprocess, tempfile, time, unittest
from pathlib import Path
try:
    import pefile
except ImportError:
    pefile = None
SCRIPT_DIR = Path(__file__).resolve().parent; TOOL_PATH = SCRIPT_DIR / 'ReDumpRebuild.py'
_spec = importlib.util.spec_from_file_location('redump_under_test', TOOL_PATH); M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)
DLL_SPECS = [(b'KERNEL32.dll', [('name', b'ExitProcess'), ('ord', 53), ('name', b'GetTickCount')]),
             (b'ntdll.dll', [('name', b'RtlGetVersion'), ('ord', 19), ('name', b'memcpy')])]
def synth_pe(machine=0x8664, magic=0x20B, layout='file', oep_rva=0x1000, zero_imp=False, many_nonzero=0) -> bytes:
    is_plus = magic == 523; width = 8 if is_plus else 4
    ord_flag = 9223372036854775808 if is_plus else 2147483648; rdata_rva, rdata_off = (8192, 8192 if layout == 'virtual' else 1024)
    region, cursor = bytearray(0x400), 0x400
    def alloc(payload):
        nonlocal cursor, region
        cursor = cursor + 7 & ~7; start, end = (cursor, cursor + len(payload))
        if end > len(region):
            region.extend(b'\x00' * (end - len(region)))
        region[start:end] = payload; cursor = end
        return rdata_rva + start
    specs = [] if zero_imp else DLL_SPECS; descs = []
    for idx, (dll_bytes, thunks) in enumerate(specs):
        nm_rva = alloc(bytes(dll_bytes) + b'\x00'); vals = []
        for kind, val in thunks:
            vals.append((ord_flag | int(val)) if kind == 'ord' else alloc(struct.pack('<H', idx) + bytes(val) + b'\x00'))
        vals.append(0); raw_th = b''.join((v.to_bytes(width, 'little') for v in vals))
        oft, ft = (alloc(raw_th), alloc(raw_th)); descs.append(struct.pack('<IIIII', oft, 0, 0, nm_rva, ft))
    if many_nonzero and descs:
        big_rva = alloc((ord_flag | 4660).to_bytes(width, 'little') * int(many_nonzero))
        _of, _ts, _fw, nm_ref0, old_ft = struct.unpack('<IIIII', descs[0])
        descs[0] = struct.pack('<IIIII', big_rva, 0, 0, nm_ref0, old_ft)
    packed = b''.join(descs) + b'\x00' * 20; region[256:256 + len(packed)] = packed
    sec_bytes = max(4096, len(region) + 511 & ~511); region.extend(b'\x00' * (sec_bytes - len(region)))
    imp_rva, imp_size = 0x2100, max(60, len(packed))
    if zero_imp:
        imp_size = 40
    rptr = 0 if layout == 'virtual' else 1024; buf = bytearray(rdata_off + sec_bytes)
    struct.pack_into('<2s', buf, 0, b'MZ'); struct.pack_into('<I', buf, 60, 128)
    buf[128:132] = b'PE\x00\x00'; optsz = 240 if is_plus else 224
    struct.pack_into('<HHIIIHH', buf, 132, machine, 2, 0, 0, 0, optsz, 271 if machine == 332 else 546); opt = 152
    struct.pack_into('<H', buf, opt, magic); struct.pack_into('<I', buf, opt + 16, oep_rva)
    struct.pack_into('<Q' if is_plus else '<I', buf, opt + (24 if is_plus else 28), 5368709120 if is_plus else 4194304)
    struct.pack_into('<II', buf, opt + 32, 4096, 512); struct.pack_into('<II', buf, opt + 56, 8192 + sec_bytes, 512)
    struct.pack_into('<H', buf, opt + 68, 3); struct.pack_into('<I', buf, opt + (108 if is_plus else 92), 16)
    struct.pack_into('<II', buf, opt + (112 if is_plus else 96) + 8, imp_rva, imp_size); sec_off = opt + optsz
    rows = [(b'.text\x00\x00\x00', 0x200, 0x1000, 0x200, (0x1000 if layout == 'virtual' else 0x200), 0x60000020),
            (b'.rdata\x00\x00', sec_bytes, 0x2000, sec_bytes, rptr, 0x40000040)]
    for i, (sn, vs, va, rs, rp, ch) in enumerate(rows):
        struct.pack_into('<8sIIIIIIHHI', buf, sec_off + i * 40, sn, vs, va, rs, rp, 0, 0, 0, 0, ch)
    tloc = 4096 if layout == 'virtual' else 512; buf[tloc:tloc + 512] = b'\x90' * 512
    struct.pack_into('<B', buf, tloc + 1, 195); buf[rdata_off:rdata_off + sec_bytes] = region[:sec_bytes]
    return bytes(buf)
def sha256_of(path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()
def compute_external_receipt_hash(doc) -> str:
    clean = {k: v for k, v in doc.items() if k != 'receipt_hash'}
    return hashlib.sha256(json.dumps(clean, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
def pid_present_via_kernel32(pid: int) -> bool:
    if os.name != 'nt' or int(pid) <= 0:
        return False
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.OpenProcess.argtypes, k.OpenProcess.restype = ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p)
    k.CloseHandle.argtypes, k.CloseHandle.restype = ([ctypes.c_void_p], ctypes.c_int)
    k.WaitForSingleObject.argtypes, k.WaitForSingleObject.restype = ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32)
    h = k.OpenProcess(0x100000, 0, int(pid))
    if not h:
        return False
    try:
        return int(k.WaitForSingleObject(h, 0)) != 0
    finally:
        k.CloseHandle(h)
def current_process_working_set_peak() -> int:
    class PMC(ctypes.Structure):
        _fields_ = [('cb', ctypes.c_uint32), ('PageFaultCount', ctypes.c_uint32), ('PeakWorkingSetSize', ctypes.c_size_t),
                    ('WorkingSetSize', ctypes.c_size_t), ('QPPP', ctypes.c_size_t), ('QPP', ctypes.c_size_t), ('QNP', ctypes.c_size_t),
                    ('QPN', ctypes.c_size_t), ('PU', ctypes.c_size_t), ('PUP', ctypes.c_size_t)]
    psapi = ctypes.WinDLL('psapi', use_last_error=True); kern = ctypes.WinDLL('kernel32', use_last_error=True)
    kern.GetCurrentProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes, psapi.GetProcessMemoryInfo.restype = ([ctypes.c_void_p, ctypes.POINTER(PMC), ctypes.c_uint32], ctypes.c_int)
    st = PMC(); st.cb = ctypes.sizeof(PMC)
    ok = psapi.GetProcessMemoryInfo(kern.GetCurrentProcess(), ctypes.byref(st), st.cb)
    return int(st.PeakWorkingSetSize or st.WorkingSetSize) if ok else 0
FAKE_DUMPER_SCRIPT = r'''
import json, os, subprocess, sys, time
from pathlib import Path
args = sys.argv[1:]
marker = os.environ.get('REDUMP_START_MARKER')
if marker:
    Path(marker).write_bytes(b'dumper started')
mode = os.environ.get('REDUMP_FAKE_MODE', 'ok')
out_dir = Path.cwd()
for tok in ('/outdir', '/out', '/output', '--outdir', '--out', '--output'):
    if tok in args and args.index(tok) + 1 < len(args):
        out_dir = Path(args[args.index(tok) + 1])
        break
out_dir = out_dir.resolve()
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / 'captured_arg_list.json').write_text(json.dumps(args, sort_keys=False), encoding='utf-8')
pid_args = [p for p in ('/pid', '-pid', '--pid') if p in args]
if not pid_args:
    sys.stderr.write('fake tool missing expected pid switch\n')
    sys.exit(9)
if mode == 'nothing':
    sys.exit(int(os.environ.get('REDUMP_FAKE_RC', '0')))
if mode == 'corrupt_mz':
    (out_dir / 'bad_dump.exe').write_bytes(b'MZ' + b'\x00' * 64)
elif mode == 'raw_bin_only':
    (out_dir / 'memory_chunk.bin').write_bytes(b'SHELLBYTES' * 16)
elif mode == 'ok':
    (out_dir / 'dumped_module.exe').write_bytes(Path(os.environ['FIXTURE_PE_PATH']).read_bytes())
elif mode == 'mutate_input':
    Path(os.environ['REDUMP_MUTATE_FILE']).open('ab').write(b'fooled')
    (out_dir / 'dumped_module.exe').write_bytes(Path(os.environ['FIXTURE_PE_PATH']).read_bytes())
if mode in ('tree_sleep', 'hang_plain'):
    if mode == 'tree_sleep':
        base = Path(os.environ['TREE_BASE_DIR'])
        child_code = (
            'import time, sys, os\nfrom pathlib import Path\n'
            'Path(sys.argv[1]).write_text(str(os.getpid()), encoding="ascii")\n'
            'time.sleep(4.0)\n'
            'Path(sys.argv[2]).write_text("survived", encoding="ascii")\n'
            'time.sleep(3.0)\n'
        )
        sp = base / 'grandchild_sleep.py'
        sp.write_text(child_code, encoding='utf-8')
        (base / 'parent_pid.txt').write_text(str(os.getpid()), encoding='ascii')
        subprocess.Popen([sys.executable, '-B', str(sp), str(base / 'grandchild_pid.txt'), str(base / 'grandchild_survived.txt')],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    time.sleep(30.0)
sys.exit(int(os.environ.get('REDUMP_FAKE_RC', '3')))
'''
@contextlib.contextmanager
def with_fake_identity(image_name='benign_probe.exe', full_image=None, tasklist_found=True):
    saved = M.probe_target_identity
    def fake_probe(pid, work_dir):
        wd = Path(work_dir); wd.mkdir(parents=True, exist_ok=True)
        lf = wd / 'mock_tasklist_rows.csv'
        lf.write_text('"benign_probe.exe","' + str(int(pid)) + '","Console","1","8,000 K"\n', encoding='utf-8')
        return {'tasklist_found': tasklist_found and image_name is not None, 'tasklist_image_name': image_name,
                'image_full_path': str(full_image) if full_image else None, 'probe_logs': [str(lf)], 'probe_returncode': 0}
    M.probe_target_identity = fake_probe
    try:
        yield
    finally:
        M.probe_target_identity = saved
def capture_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = M.main(argv)
    txt = buf.getvalue(); lines = [ln for ln in txt.splitlines() if ln.strip()]
    assert len(lines) == 1, ('expected one stdout JSON line, got', lines); return (int(code), json.loads(lines[0]))
class BaseRedDumpCase(unittest.TestCase):
    def setUp(self):
        self.ctx = tempfile.TemporaryDirectory(); self.addCleanup(self.ctx.cleanup)
        self.root = Path(self.ctx.name); self.good_pe = self.root / 'good_fixture.exe'
        self.good_pe.write_bytes(synth_pe()); self.fake_py = self.root / 'fake_pe_sieve.py'
        self.fake_py.write_text(FAKE_DUMPER_SCRIPT, encoding='utf-8'); self._env_saved = dict(os.environ)
    def tearDown(self):
        os.environ.clear(); os.environ.update(self._env_saved)
    def make_out(self, name='out'):
        return str(self.root / name)
    def fake_run_argv(self, out_param, help_text='/pid N /imp /outdir OUT', expect_name='benign_probe.exe', target_pid=3210, extras=()):
        out = ['sieve-run', '--pe-sieve-exe', str(self.fake_py), '--interpreter', sys.executable,
               '--help-text', help_text, '--target-pid', str(target_pid), '--expect-image-name', expect_name, '--out', out_param]
        if extras:
            out.extend(['--extra-options'] + list(extras))
        return out
    def pefile_import_map(self, path_obj):
        self.assertIsNotNone(pefile, 'pefile is required in .venv for cross-checks'); pe = pefile.PE(str(path_obj), fast_load=False)
        try:
            return {entry.dll.decode('ascii'): len(entry.imports) for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])}
        finally:
            pe.close()
class PEVerificationCase(BaseRedDumpCase):
    def write_case(self, name, kwargs):
        p = self.root / name; p.write_bytes(synth_pe(**kwargs))
        return p
    def test_pe64_imports_match_pefile_exact_dicts_and_counts(self):
        before_sha = sha256_of(self.good_pe); info = M.verify_pe_iat(self.good_pe)
        self.assertEqual(info['dlls'], self.pefile_import_map(self.good_pe))
        self.assertEqual(info['dlls'], {'KERNEL32.dll': 3, 'ntdll.dll': 3})
        self.assertTrue(info['pe_struct_ok'] and info['imports_verified_bool'])
        self.assertEqual((info['dll_count'], info['total_thunk_slots'], info['named_imports'], info['ordinal_imports']), (2, 6, 4, 2))
        self.assertTrue(info['oep_in_exec_section'] and info['layout_used'] == 'file' and (not info['errors']))
        self.assertEqual(sha256_of(self.good_pe), before_sha)
    def test_pe32_x86_pefile_cross_check_and_counts(self):
        p = self.write_case('pe32_sample.dll', {'machine': 332, 'magic': 267}); info = M.verify_pe_iat(p, layout='file')
        self.assertEqual(info['pe_kind'], 'PE32'); self.assertEqual(info['dlls'], self.pefile_import_map(p))
        self.assertEqual((info['dll_count'], info['total_thunk_slots'], info['named_imports'], info['ordinal_imports']), (2, 6, 4, 2))
        self.assertTrue(info['imports_verified_bool'] and info['oep_in_exec_section'])
    def test_virtual_layout_pointer_zero_uses_direct_rva(self):
        p = self.write_case('mapped_virtual.bin', {'layout': 'virtual'}); info = M.verify_pe_iat(p, 'auto')
        inf_v = M.verify_pe_iat(p, 'virtual'); self.assertEqual(info['layout_used'], 'virtual')
        self.assertTrue(info['imports_verified_bool'] and inf_v['imports_verified_bool'])
        self.assertEqual(info['dlls'], {'KERNEL32.dll': 3, 'ntdll.dll': 3}); self.assertEqual(inf_v['dlls'], info['dlls'])
    def test_explicit_empty_import_table_distinguished_vs_require_imports_populated(self):
        p = self.write_case('explicit_empty_import.exe', {'zero_imp': True}); info = M.verify_pe_iat(p)
        self.assertTrue(info['pe_struct_ok'] and info['imports_verified_bool'])
        self.assertEqual(info['import_table_state'], 'explicit_empty'); self.assertEqual(info['dll_count'], 0)
        rc_fail, body_f = capture_main(['verify-dumps', '--path', str(p), '--out', self.make_out('ozempty'), '--require-imports'])
        self.assertEqual(rc_fail, 1); self.assertEqual(body_f['status'], 'fail')
        rc_req_clean, body_c = capture_main(['sieve-check', '--path', str(p), '--require-clean-imports'])
        self.assertEqual((rc_req_clean, body_c['status']), (0, 'pass'))
    def test_oep_zero_and_require_oep_nonzero_policy(self):
        p0 = self.write_case('zero_oep.exe', {'oep_rva': 0}); info0 = M.verify_pe_iat(p0)
        self.assertEqual(info0['oep_rva'], 0); self.assertFalse(info0['oep_in_exec_section'])
        self.assertTrue(info0['pe_struct_ok']); code0, _ = capture_main(['verify-dumps', '--path', str(p0), '--require-oep-nonzero'])
        self.assertEqual(code0, 1); pr = self.write_case('rdata_nonexec_oep.exe', {'oep_rva': 10240})
        info_r = M.verify_pe_iat(pr); self.assertFalse(info_r['oep_in_exec_section'])
        self.assertNotEqual(info_r['oep_rva'], 0)
        self.assertEqual(capture_main(['verify-dumps', '--path', str(pr), '--require-oep-nonzero'])[0], 0)
    def test_truncated_headers_at_eleven_boundaries(self):
        raw = synth_pe()
        for n in (0, 1, 2, 20, 40, 64, 100, 128, 165, 240, 600):
            with self.subTest(n=n):
                p = self.root / ('trunc_' + str(n) + '.exe'); p.write_bytes(raw[:n])
                info = M.verify_pe_iat(p); self.assertFalse(info['pe_struct_ok'] and info['imports_verified_bool'])
                self.assertIsInstance(info['errors'], list)
    def test_corrupt_raw_bounds_and_section_counts_invalidate_struct(self):
        raw = bytearray(synth_pe()); opt = struct.unpack_from('<I', raw, 60)[0] + 24
        sec_off = opt + struct.unpack_from('<H', raw, opt - 4)[0]
        for index, (pos, value, fmt) in enumerate([
            (sec_off + 40 + 16, 0x7FFFFF00, '<I'), (opt - 18, 0, '<H'), (opt - 18, 300, '<H'),
        ]):
            bad = bytearray(raw); struct.pack_into(fmt, bad, pos, value)
            p = self.root / ('hdr_bad_' + str(index) + '.exe'); p.write_bytes(bad)
            info = M.verify_pe_iat(p); self.assertFalse(info['pe_struct_ok'])
    def test_bad_pe_magic_machine_and_optional_magic(self):
        raw = bytearray(synth_pe()); e = struct.unpack_from('<I', raw, 60)[0]
        positions = [(e, b'ZZ\x00\x00'), (e + 4, struct.pack('<H', 0x1234)), (e + 24, struct.pack('<H', 0x3333))]
        for i, (at, payload) in enumerate(positions):
            bad = bytearray(raw); bad[at:at + len(payload)] = payload
            p = self.root / ('bad_sig_' + str(i) + '.exe'); p.write_bytes(bad)
            self.assertFalse(M.verify_pe_iat(p)['pe_struct_ok'])
    def test_bad_thunk_and_name_rvas_fail_cleanly_fast(self):
        raw_orig = bytearray(synth_pe()); lfanew = struct.unpack_from('<I', raw_orig, 60)[0]
        imp_rva = struct.unpack_from('<I', raw_orig, lfanew + 4 + 20 + 112 + 8)[0]; desc_off = 1024 + (imp_rva - 8192)
        offsets_values = [(desc_off, imp_rva), (desc_off + 12, 0x7FFFF000), (desc_off, 0xFFFFFFF4), (desc_off, 0xFFFFFF80)]
        for i, (field_off, bad_rva) in enumerate(offsets_values):
            with self.subTest(case=i):
                bad = bytearray(raw_orig); struct.pack_into('<I', bad, field_off, bad_rva)
                p = self.root / ('corrupt_ptr_' + str(i) + '.exe'); p.write_bytes(bad)
                t0 = time.monotonic(); res = M.verify_pe_iat(p)
                self.assertLess(time.monotonic() - t0, 3.0); self.assertTrue(res['pe_struct_ok'])
                self.assertFalse(res['imports_verified_bool']); self.assertTrue(res['errors'])
    def test_ft_fallback_when_oft_zero_and_absent_import_directory(self):
        raw = bytearray(synth_pe()); e = struct.unpack_from('<I', raw, 60)[0]
        imp_rva = struct.unpack_from('<I', raw, e + 4 + 20 + 112 + 8)[0]; desc_off = 1024 + (imp_rva - 8192)
        struct.pack_into('<I', raw, desc_off, 0); struct.pack_into('<I', raw, desc_off + 20, 0)
        p = self.root / 'only_ft_tables_active.exe'; p.write_bytes(raw)
        info = M.verify_pe_iat(p); self.assertTrue(info['imports_verified_bool'])
        self.assertEqual(info['dlls'], {'KERNEL32.dll': 3, 'ntdll.dll': 3}); raw2 = bytearray(synth_pe())
        struct.pack_into('<I', raw2, e + 4 + 20 + 112 + 8, 0); p2 = self.root / 'zero_import_dir_rva.exe'
        p2.write_bytes(raw2); info2 = M.verify_pe_iat(p2)
        self.assertEqual(info2['import_table_state'], 'absent_directory'); self.assertFalse(info2['imports_verified_bool'])
        self.assertTrue(info2['pe_struct_ok'])
    def test_200k_nonzero_thunks_requirement_bounded_rejection(self):
        p = self.root / 'hundred_mill_thunks.exe'; p.write_bytes(synth_pe(many_nonzero=200000))
        t0 = time.monotonic(); info = M.verify_pe_iat(p)
        elapsed = time.monotonic() - t0; self.assertLess(elapsed, 3.0)
        self.assertFalse(info['imports_verified_bool']); self.assertTrue(info['errors'])
        self.assertLess(len(info['errors']), 50)
    def test_file_above_128mib_refused_cleanly_structured_exit2(self):
        big = self.root / 'oversize_129mib.sparse.bin'
        with open(big, 'wb') as fh:
            fh.truncate(128 * 1024 * 1024 + 8192)
        with self.assertRaises(M.ToolInputError):
            M.verify_pe_iat(big)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        done = subprocess.run([sys.executable, '-B', str(TOOL_PATH), 'sieve-check', '--path', str(big)], shell=False, cwd=str(self.root), env=env, capture_output=True, timeout=15)
        self.assertEqual(done.returncode, 2); self.assertNotIn(b'Traceback', done.stderr)
        lines = done.stdout.decode('utf-8').splitlines(); self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])['status'], 'error')
class PureSafetyAndArchiveCase(BaseRedDumpCase):
    def test_validate_archive_names_rejects_traversal_drive_abs_and_control(self):
        self.assertTrue(M.validate_archive_names(['Scylla_v0.9.8/Scylla_x64.exe', 'Scylla_v0.9.8/Drivers/']))
        unsafe = ['../outside.dll', 'dir/../../x', '..\\backslash.exe', 'C:evil.exe', 'C:/windows/evil', '/etc/passwd',
                  '\\\\network\\share\\a.dll', 'file.dll:stream', 'ok\x00bad.dll', 'bad\nline.dll']
        for bad in unsafe:
            with self.subTest(member=bad):
                with self.assertRaises(M.ToolInputError):
                    M.validate_archive_names([bad])
        for bad_type in ('single_string', [], ['']):
            with self.assertRaises(M.ToolInputError):
                M.validate_archive_names(bad_type)
    def test_build_sieve_args_switches_imp_adaptation_and_extra_allowlist(self):
        args = M.build_sieve_args('/pid <p> /imp /data /shell', 500, True, ['/shell', '/stat'])
        self.assertEqual(args, ['/pid', '500', '/imp', '/shell'])
        args_dash = M.build_sieve_args('help --pid x --imp --pe', 501, True, ['/pe'])
        self.assertEqual(args_dash, ['--pid', '501', '--imp', '--pe'])
        self.assertEqual(M.build_sieve_args('text -pid only /pe', 502, False, ['/pe']), ['-pid', '502', '/pe'])
    def test_build_sieve_args_destructive_tokens_and_bad_pid_raise_before_spawn(self):
        for bad_opt in ('/kill', '/unhook', '--kill', '/outdir', '/pid', '--pid', '/wat'):
            with self.assertRaises(M.ToolInputError) as ctx:
                M.build_sieve_args('/pid /kill /unhook', 700, True, [bad_opt])
            self.assertEqual(ctx.exception.code, 'disallowed_sieve_option')
        for bad_pid in (0, 4, -10, True, 1.5, '90'):
            with self.assertRaises(M.ToolInputError):
                M.build_sieve_args('/pid', bad_pid)
        with self.assertRaises(M.ToolInputError):
            M.build_sieve_args('help text with no pid token', 800)
    def test_decode_child_text_utf16_bom_null_ratio_and_utf8(self):
        self.assertIn('dll', M.decode_child_text('kernel.dll'.encode('utf-16-le')))
        self.assertIn('utf8', M.decode_child_text('utf8 text'.encode('utf-8')))
        self.assertEqual(M.decode_child_text(b'A\x00B\x00'), 'AB')
    def test_dump_audit_flags_populated_imports_vs_default_structure(self):
        p = self.root / 'populated_sample.dll'; p.write_bytes(synth_pe())
        self.assertEqual(capture_main(['sieve-check', '--path', str(p)])[0], 0)
        self.assertEqual(capture_main(['verify-dumps', '--path', str(p), '--require-imports'])[0], 0)
        bad_non_pe = self.root / 'explicit_bad.bin'; bad_non_pe.write_bytes(b'NOT AN MZ IMAGE AT ALL')
        code_bad, info_bad = capture_main(['sieve-check', '--path', str(bad_non_pe)]); self.assertEqual(code_bad, 1)
        self.assertEqual(info_bad['status'], 'fail')
class SieveRunProcessCase(BaseRedDumpCase):
    def run_fake(self, out_part, help_text='/pid N /imp /outdir OUT', expect='benign_probe.exe', extras=(), image_name='benign_probe.exe', full_image=None):
        argv = self.fake_run_argv(out_part, help_text, expect, extras=extras)
        if full_image is not None:
            argv.extend(['--allowed-image-root', str(full_image)])
        with with_fake_identity(image_name=image_name, full_image=str(self.good_pe), tasklist_found=True):
            return capture_main(argv)
    def test_normal_fake_dumper_with_nonzero_exit_creates_verified_dump_and_input_unchanged(self):
        os.environ['FIXTURE_PE_PATH'] = str(self.good_pe); os.environ['REDUMP_FAKE_RC'] = '4'
        binary_sha_before = sha256_of(self.good_pe); tool_sha_before = sha256_of(self.fake_py)
        rc, body = self.run_fake(self.make_out('clean_fake')); self.assertEqual(rc, 0, body)
        self.assertEqual(body['status'], 'pass'); self.assertEqual(body['sieve_exitcode'], 4)
        self.assertEqual(body['new_files_count'], 1); self.assertEqual(body['pe_files_valid_count'], 1)
        self.assertTrue(body['input_unchanged']); self.assertLess(len(json.dumps(body).encode('utf-8')), 16000)
        self.assertEqual(sha256_of(self.good_pe), binary_sha_before); self.assertEqual(sha256_of(self.fake_py), tool_sha_before)
        vrc, vres = capture_main(['verify', '--receipt', body['receipt_path']])
        self.assertEqual((vrc, vres['status'], vres['ok']), (0, 'pass', True))
        rec = json.loads(Path(body['receipt_path']).read_text(encoding='utf-8')); self.assertIsInstance(rec['argv'], list)
        self.assertTrue(bool(rec['logs']) and all('name' in e for e in rec['logs']))
    def test_double_dash_pid_and_imp_and_private_cwd_without_out_switch(self):
        os.environ['FIXTURE_PE_PATH'] = str(self.good_pe); os.environ['REDUMP_FAKE_RC'] = '2'
        rc, body = self.run_fake(self.make_out('nodashout'), help_text='Fake helper --pid N --imp mode'); self.assertEqual(rc, 0, body)
        self.assertIsNone(body['out_switch_used']); self.assertEqual((body['new_files_count'], body['pe_files_valid_count']), (1, 1))
        rec = json.loads(Path(body['receipt_path']).read_text(encoding='utf-8')); argv = rec['argv']
        self.assertIn('--pid', argv); self.assertIn('--imp', argv)
        self.assertEqual(argv[argv.index('--pid') + 2], '--imp')
    def test_rc_zero_with_zero_dumps_fails_despite_returncode_zero(self):
        os.environ['REDUMP_FAKE_MODE'] = 'nothing'; os.environ['REDUMP_FAKE_RC'] = '0'
        rc, body = self.run_fake(self.make_out('empty_rczero'))
        self.assertEqual((rc, body['status'], body['sieve_exitcode'], body['new_files_count']), (1, 'fail', 0, 0))
        self.assertIn('no_new_non_empty_pe_or_bin_dumps_created', body['reasons'])
    def test_non_empty_mz_file_with_bad_pe_structure_fails_run(self):
        os.environ['REDUMP_FAKE_MODE'] = 'corrupt_mz'; os.environ['REDUMP_FAKE_RC'] = '0'
        rc, body = self.run_fake(self.make_out('bad_mz_out')); self.assertEqual(rc, 1)
        self.assertFalse(body['ok']); self.assertTrue(any((s.startswith('pe_struct_ok_false:') for s in body['reasons'])))
    def test_forbidden_unhook_and_kill_refused_exit2_without_running_fake(self):
        for bad_switch in ('/unhook', '/kill'):
            marker_file = self.root / ('start_marker_' + bad_switch[1:] + '.txt'); os.environ['REDUMP_START_MARKER'] = str(marker_file)
            rc, body = self.run_fake(str(self.root / ('pre_veto_' + bad_switch[1:])), extras=[bad_switch]); self.assertEqual(rc, 2)
            self.assertEqual(body['status'], 'error')
            self.assertFalse(marker_file.exists(), 'fake dumper must never start for forbidden switch')
    def test_identity_mismatch_and_allowed_root_refuse_before_child_start(self):
        bad_start = self.root / 'must_not_start.txt'; os.environ['REDUMP_START_MARKER'] = str(bad_start)
        os.environ['FIXTURE_PE_PATH'] = str(self.good_pe)
        with with_fake_identity(image_name='different_image.exe'):
            rc, body = capture_main(self.fake_run_argv(self.make_out('block1')))
        self.assertEqual(rc, 1); self.assertIn('target_image_name_mismatch', body['reasons'])
        self.assertFalse(bad_start.exists())
class SieveRunExtendedCase(BaseRedDumpCase):
    def run_identity_argv(self, argv, image_name='benign_probe.exe', full_image=None, found=True):
        actual_full = full_image if full_image is not None else str(self.good_pe)
        with with_fake_identity(image_name=image_name, full_image=actual_full, tasklist_found=found):
            return capture_main(argv)
    def test_allowed_root_inside_passes_and_outside_blocks(self):
        allowed = self.root / 'allowed_procs'; allowed.mkdir()
        inside_img = allowed / 'inside_proc.exe'; inside_img.write_bytes(synth_pe())
        os.environ['FIXTURE_PE_PATH'] = str(self.good_pe)
        args_ok = self.fake_run_argv(self.make_out('root_ok')) + ['--allowed-image-root', str(allowed)]
        rc, body = self.run_identity_argv(args_ok, full_image=str(inside_img)); self.assertEqual(rc, 0, body)
        args_bad = self.fake_run_argv(self.make_out('root_bad')) + ['--allowed-image-root', str(allowed)]
        rc_bad, body_bad = self.run_identity_argv(args_bad, full_image=str(self.good_pe)); self.assertEqual(rc_bad, 1)
        self.assertIn('process_image_outside_allowed_root', body_bad['reasons'])
        rc_p4, body_p4 = capture_main(self.fake_run_argv(self.make_out('pid4'), target_pid=4)); self.assertEqual(rc_p4, 2)
        self.assertEqual(body_p4['status'], 'error')
    def test_missing_pid_in_tasklist_fails_before_spawning_fake(self):
        sm = self.root / 'should_never_exist_sieve.txt'; os.environ['REDUMP_START_MARKER'] = str(sm)
        rc, body = self.run_identity_argv(self.fake_run_argv(self.make_out('no_pid_target')), found=False); self.assertEqual(rc, 1)
        self.assertIn('pid_not_confirmed_by_tasklist', body['reasons']); self.assertFalse(sm.exists())
    def test_input_file_modified_by_fake_is_caught_and_status_fail(self):
        in_file = self.root / 'read_only_extra_input.bin'; in_file.write_bytes(b'SENSITIVE_INPUT_BYTES_DO_NOT_CHANGE')
        os.environ['REDUMP_MUTATE_FILE'] = str(in_file); os.environ['FIXTURE_PE_PATH'] = str(self.good_pe)
        os.environ['REDUMP_FAKE_MODE'] = 'mutate_input'
        argv = self.fake_run_argv(self.make_out('mutate_test')) + ['--input-file', str(in_file)]; rc, body = self.run_identity_argv(argv)
        self.assertEqual(rc, 1); self.assertEqual(body['status'], 'fail')
        self.assertFalse(body['input_unchanged']); self.assertIn('input_unchanged_false_hash_mismatch_before_after', body['reasons'])
    def test_raw_bin_payload_and_require_clean_imports_scope(self):
        os.environ['REDUMP_FAKE_MODE'] = 'raw_bin_only'
        rc, body = self.run_identity_argv(self.fake_run_argv(self.make_out('bin_payload'))); self.assertEqual(rc, 0, body)
        self.assertEqual((body['new_files_count'], body['pe_files_valid_count']), (1, 0))
        self.assertEqual(body['real_IAT_rebuild_fidelity'], 'observed_output_files_not_rebuilt_iat')
        os.environ['REDUMP_FAKE_MODE'] = 'ok'; os.environ['FIXTURE_PE_PATH'] = str(self.good_pe)
        rc_clean, body_clean = self.run_identity_argv(self.fake_run_argv(self.make_out('req_clean')) + ['--require-clean-imports'])
        self.assertEqual(rc_clean, 0, body_clean)
        self.assertIn('imports_verified_bool_required', body_clean['import_verification_scope'])
    def test_timeout_kills_spawned_parent_and_child_pid_tree_only(self):
        os.environ['REDUMP_FAKE_MODE'] = 'tree_sleep'; tree_base = self.root / 'tree_scope'
        tree_base.mkdir(); os.environ['TREE_BASE_DIR'] = str(tree_base)
        argv = self.fake_run_argv(self.make_out('tree_kill_out')) + ['--timeout-s', '2.7']; t0 = time.monotonic()
        rc, body = self.run_identity_argv(argv); elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1, body); self.assertTrue(body['timed_out'])
        self.assertLess(elapsed, 18.0)
        pfile, cfile, smark = (tree_base / 'parent_pid.txt', tree_base / 'grandchild_pid.txt', tree_base / 'grandchild_survived.txt')
        self.assertTrue(pfile.exists() and cfile.exists(), 'fake parent and grandchild recorded their exact PIDs before timeout')
        parent_pid, child_pid = int(pfile.read_text()), int(cfile.read_text())
        try:
            self.assertFalse(pid_present_via_kernel32(parent_pid), 'spawned fake parent process must be dead after timeout kill')
            self.assertFalse(pid_present_via_kernel32(child_pid), 'spawned fake grandchild process must also be killed by /T')
            self.assertLess(5.2 - (time.monotonic() - t0), 5.0); wait_s = max(0.0, 5.2 - (time.monotonic() - t0))
            time.sleep(wait_s); self.assertFalse(smark.exists(), 'grandchild must not wake and write survival marker after tree kill')
        finally:
            self.terminate_specific_test_pid_only(parent_pid); self.terminate_specific_test_pid_only(child_pid)
    def terminate_specific_test_pid_only(self, pid):
        if os.name != 'nt' or not pid_present_via_kernel32(int(pid)):
            return
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.OpenProcess.argtypes, k.OpenProcess.restype = ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p)
        k.TerminateProcess.argtypes, k.TerminateProcess.restype = ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int)
        k.CloseHandle.argtypes = [ctypes.c_void_p]; h = k.OpenProcess(1, 0, int(pid))
        if h:
            try:
                k.TerminateProcess(h, 1)
            finally:
                k.CloseHandle(h)
class ReceiptAndScyllaIntakeTests(BaseRedDumpCase):
    def clean_receipt_path(self):
        os.environ['REDUMP_FAKE_MODE'] = 'ok'; os.environ['FIXTURE_PE_PATH'] = str(self.good_pe)
        os.environ.pop('REDUMP_START_MARKER', None)
        with with_fake_identity():
            rc, body = capture_main(self.fake_run_argv(self.make_out('rec_create')))
        self.assertEqual(rc, 0, body); return Path(body['receipt_path'])
    def test_clean_receipt_verify_then_corrupt_and_missing_artifact_fail(self):
        rp = self.clean_receipt_path(); self.assertEqual(capture_main(['verify', '--receipt', str(rp)])[0], 0)
        doc = json.loads(rp.read_text(encoding='utf-8')); target_artifact = doc['artifacts'][0]['path'].replace('/', os.sep)
        fpath = rp.resolve().parent / target_artifact; pristine = fpath.read_bytes()
        fpath.write_bytes(pristine + b'TAMPER_APPEND'); rc1, b1 = capture_main(['verify', '--receipt', str(rp)])
        self.assertEqual(rc1, 1); self.assertEqual(b1['status'], 'fail')
        self.assertTrue(b1['reasons']); fpath.write_bytes(pristine)
        fpath.unlink(); rc2, b2 = capture_main(['verify', '--receipt', str(rp)])
        self.assertEqual(rc2, 1); self.assertIn('missing', ' '.join(b2['reasons']).lower())
        fpath.write_bytes(pristine); self.assertEqual(capture_main(['verify', '--receipt', str(rp)])[0], 0)
    def test_edited_receipt_status_or_self_hash_fails_exit1(self):
        rp = self.clean_receipt_path(); original_text = rp.read_text(encoding='utf-8')
        doc = json.loads(original_text); doc['status'] = 'attacker_claimed_pass'
        rp.write_text(json.dumps(doc), encoding='utf-8'); code1, body1 = capture_main(['verify', '--receipt', str(rp)])
        self.assertEqual(code1, 1); self.assertTrue(body1['reasons'])
        doc['receipt_hash'] = compute_external_receipt_hash(doc); doc['timed_out'] = True
        doc['receipt_hash'] = compute_external_receipt_hash(doc); rp.write_text(json.dumps(doc), encoding='utf-8')
        code2, _ = capture_main(['verify', '--receipt', str(rp)]); self.assertEqual(code2, 0)
        doc['timed_out'] = False; rp.write_text(json.dumps(doc), encoding='utf-8')
        self.assertEqual(capture_main(['verify', '--receipt', str(rp)])[0], 1); rp.write_text(original_text, encoding='utf-8')
    def test_attacker_rehashed_escape_relative_dotdot_and_absolute_blocked(self):
        rp = self.clean_receipt_path(); orig = rp.read_text(encoding='utf-8')
        parent = rp.resolve().parent; outside_secret = parent.parent / 'outside_secret_for_audit_test.json'
        outside_secret.write_text('important external content not inside receipt dir', encoding='utf-8')
        for rel_variant in ('../outside_secret_for_audit_test.json', str(outside_secret)):
            doc = json.loads(orig)
            doc['artifacts'] = [{'path': rel_variant, 'size': outside_secret.stat().st_size, 'sha256': sha256_of(outside_secret)}]
            doc['logs'] = []; doc['receipt_hash'] = compute_external_receipt_hash(doc)
            rp.write_text(json.dumps(doc), encoding='utf-8'); rc, body = capture_main(['verify', '--receipt', str(rp)])
            self.assertEqual(rc, 1, 'attacker escaped path still failed only at self-hash would be wrong')
            joined = ' '.join(body['reasons']).lower(); self.assertIn('escape', joined)
        rp.write_text(orig, encoding='utf-8')
    def test_malformed_receipt_returns_exit2_single_json_no_traceback_stderr(self):
        rdir = self.root / 'malformed_rec_dir'; rdir.mkdir()
        rp = rdir / 'receipt.json'; rp.write_text('{"receipt_hash": "unterminated', encoding='utf-8')
        rc_local, body_local = capture_main(['verify', '--receipt', str(rp)]); self.assertEqual(rc_local, 2)
        self.assertEqual(body_local['status'], 'error')
        self.assertEqual(set(('status', 'ok', 'error_code', 'message', 'error_type')), set(body_local.keys()))
        done = subprocess.run([sys.executable, '-B', str(TOOL_PATH), 'verify', '--receipt', str(rp)], shell=False, cwd=str(self.root), env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), capture_output=True, timeout=15)
        self.assertEqual(done.returncode, 2); self.assertEqual(len(done.stdout.decode('utf-8').splitlines()), 1)
        self.assertNotIn(b'Traceback', done.stderr); self.assertEqual(json.loads(done.stdout.decode('utf-8'))['status'], 'error')
    def test_scylla_intake_marks_untrusted_external_and_never_claims_capture(self):
        folder = self.root / 'operator_dumped_files'; folder.mkdir()
        (folder / 'external_scylla_dump.exe').write_bytes(synth_pe()); before = sha256_of(folder / 'external_scylla_dump.exe')
        rc, body = capture_main(['scylla-intake', '--path', str(folder), '--out', self.make_out('intake_r'), '--require-imports'])
        self.assertEqual(rc, 0, body); self.assertFalse(body['capture_initiated_by_this_wrapper'])
        self.assertEqual(body['provenance'], 'untrusted_external_dump_files'); self.assertTrue(body['input_unchanged'])
        self.assertEqual(sha256_of(folder / 'external_scylla_dump.exe'), before)
        self.assertEqual(capture_main(['verify', '--receipt', body['receipt_path']])[0], 0)
class HeavyAndPolicySafetyCase(BaseRedDumpCase):
    def test_heavy_lock_contention_private_dir_raises_and_owner_lock_remains(self):
        ldir = self.root / 'my_contended.lock'
        with M.acquire_heavy_tool_lock(str(ldir), 'outer_owner', timeout_s=2.0, poll_interval_s=0.05) as state:
            self.assertTrue(ldir.is_dir() and Path(state['lock_dir']).resolve() == ldir.resolve())
            body_owner = json.loads((ldir / 'owner.json').read_text(encoding='utf-8')); self.assertEqual(body_owner['pid'], os.getpid())
            elapsed_t0 = time.monotonic()
            with self.assertRaises(M.HeavyStepLockTimeout):
                with M.acquire_heavy_tool_lock(str(ldir), 'inner_contender', timeout_s=0.45, poll_interval_s=0.05):
                    self.fail('inner contender must never acquire while alive owner holds lock')
            self.assertLess(time.monotonic() - elapsed_t0, 3.0)
            self.assertTrue(ldir.exists(), 'inner timeout must not delete outer live owner lock'); self.assertTrue(state['released'] is False)
        self.assertFalse(ldir.exists(), 'owner exiting context cleanly removes empty lock folder')
    def test_heavy_lock_stale_dead_pid_and_old_mtime_rules(self):
        proc_dead = subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.exit(0)'], shell=False); proc_dead.wait(timeout=10)
        ldir = self.root / 'stale_pid.lock'; ldir.mkdir()
        (ldir / 'owner.json').write_text(json.dumps({'pid': int(proc_dead.pid), 'started': time.time() - 10, 'label': 'stale', 'token': 'stale1'}), encoding='utf-8')
        t0 = time.monotonic()
        with M.acquire_heavy_tool_lock(str(ldir), 'after_dead_owner', timeout_s=2.0, poll_interval_s=0.05):
            self.assertLess(time.monotonic() - t0, 2.0)
        self.assertFalse(ldir.exists()); ldir.mkdir()
        (ldir / 'owner.json').write_text(json.dumps({'pid': os.getpid(), 'started': time.time() - 500, 'label': 'aged', 'token': 'agedtoken'}), encoding='utf-8')
        old_stamp = time.time() - 280.0; os.utime(ldir, (old_stamp, old_stamp))
        with M.acquire_heavy_tool_lock(str(ldir), 'after_mtime_stale', timeout_s=2.0, poll_interval_s=0.05) as info:
            self.assertEqual(info['lock_dir'], str(ldir))
        self.assertFalse(ldir.exists())
    def test_wrong_token_cannot_release_or_remove_peer_or_foreign_lock(self):
        ldir = self.root / 'token_guard.lock'
        try:
            with M.acquire_heavy_tool_lock(str(ldir), 'original_token_holder', timeout_s=2.0) as state:
                (ldir / 'owner.json').write_text(json.dumps({'pid': os.getpid(), 'started': time.time(), 'label': 'other', 'token': 'foreign_token_value'}), encoding='utf-8')
                saved_state = state
            self.assertTrue(saved_state['token_mismatch_on_release'], 'token mismatch must be recorded on non-release')
            self.assertFalse(saved_state['released']); self.assertTrue(ldir.exists(), 'wrong/missing token must block lock removal')
            self.assertTrue((ldir / 'owner.json').exists())
        finally:
            if (ldir / 'owner.json').exists():
                os.unlink(ldir / 'owner.json')
            if ldir.exists():
                os.rmdir(ldir)
        self.assertFalse(ldir.exists(), 'private temporary lock cleaned by test finally')
    def test_requires_heavy_predicate_and_host_pressure_helpers_in_memory(self):
        self.assertTrue(M.requires_heavy_lock('pe-sieve64.exe')); self.assertFalse(M.requires_heavy_lock('fake_dumper.py'))
        self.assertFalse(M.requires_heavy_lock('pe-sieve64.exe', False)); self.assertTrue(M.requires_heavy_lock('fake_dumper.py', True))
        gib = 1024 ** 3; self.assertTrue(M.memory_capacity_ok(int(2 * gib), int(3 * gib)))
        self.assertFalse(M.memory_capacity_ok(int(1 * gib), int(3 * gib)))
    def test_host_memory_pressure_defers_heavy_run_inside_private_lock_without_child(self):
        lpath = self.root / 'private_simulated_pressure.lock'
        saved_lock_dir, saved_wait_fn = (M.HEAVY_LOCK_DIR, M.wait_for_host_commit_ready)
        marker = self.root / 'pressure_child_never_started.marker'; os.environ['REDUMP_START_MARKER'] = str(marker)
        try:
            M.HEAVY_LOCK_DIR = str(lpath); M.wait_for_host_commit_ready = lambda timeout_s=0, interval_s=0: False
            arguments = self.fake_run_argv(self.make_out('pressure_exp')) + ['--heavy']
            with with_fake_identity():
                rc, body = capture_main(arguments)
        finally:
            M.HEAVY_LOCK_DIR, M.wait_for_host_commit_ready = saved_lock_dir, saved_wait_fn
        self.assertEqual(rc, 1); self.assertEqual(body['status'], 'fail')
        self.assertIn('host_commit_pressure_deferred_run', body['reasons']); self.assertFalse(marker.exists())
        self.assertFalse(lpath.exists(), 'pressure deferral exits and releases private heavy lock cleanly')
    def test_protected_writable_paths_return_exit2_exact_error_schema(self):
        mod_parent = str(Path(__file__).resolve().parent)
        protected_list = [mod_parent, mod_parent + os.sep + 'child_reject', 'C:/Windows/mred_reject_dir_p/text', 'C:/Program Files/mred_reject_dir/text', str(self.root / '.git' / 'content'), str(Path(mod_parent).resolve() / 'rejected_temp_output')]
        expected_keys = {'status', 'ok', 'error_code', 'message', 'error_type'}
        for pwrite in protected_list:
            with self.subTest(writable=pwrite):
                rc, body = capture_main(self.fake_run_argv(pwrite)); self.assertEqual(rc, 2)
                self.assertEqual(set(body.keys()), expected_keys); self.assertEqual((body['status'], body['ok']), ('error', False))
    def test_install_refuses_wrong_preexisting_binary_without_touching_or_network(self):
        cache = self.root / 'cache_pre_existing_check'; bindir = cache / 'bin'
        bindir.mkdir(parents=True); exe = bindir / 'pe-sieve64.exe'
        original_payload = b'CUSTOM_UNRELATED_PREEXISTING_BYTES_NOT_PESIEVE'; exe.write_bytes(original_payload)
        sha_before = sha256_of(exe); rc, body = capture_main(['install', '--tool', 'pe-sieve', '--cache-dir', str(cache)])
        self.assertEqual(rc, 2); self.assertEqual(body['status'], 'error')
        self.assertEqual(sha256_of(exe), sha_before); self.assertEqual(exe.read_bytes(), original_payload)
        self.assertFalse((cache / 'probe' / 'sieve_help.txt').exists())
    def test_stream_digests_enforced_publisher_digest_and_cap_without_network(self):
        body_bytes = b'OFFICIAL_VERIFIED_STREAM_CONTENT' * 32; good_sha = hashlib.sha256(body_bytes).hexdigest()
        last_url = []
        class FakeResp:
            def __init__(self, data):
                self.buf, self.headers = io.BytesIO(data), {'Content-Length': str(len(data))}
            def geturl(self):
                return 'https://github.com/hasherezade/pe-sieve/releases/download/v0.4.1.1/pe-sieve64.exe'
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc, tb):
                self.buf.close(); return False
            def read(self, n):
                return self.buf.read(n)
        def fake_open(request, timeout=None):
            last_url.append(str(getattr(request, 'full_url', request))); return FakeResp(body_bytes)
        target_part = self.root / 'verified_dl.part'; saved_open = M.urllib.request.urlopen
        M.urllib.request.urlopen = fake_open
        try:
            meta = M.download_to_part('https://github.com/hasherezade/pe-sieve/releases/download/v0.4.1.1/pe-sieve64.exe', target_part, 4096, len(body_bytes), good_sha, 'sha256:' + good_sha.upper())
            self.assertEqual(meta['bytes'], len(body_bytes)); self.assertTrue(target_part.is_file())
            target_part.unlink(); mismatch_part = self.root / 'bad_digest_refused.part'
            with self.assertRaises(M.ToolInputError):
                M.download_to_part('https://github.com/hasherezade/pe-sieve/releases/download/v0.4.1.1/pe-sieve64.exe', mismatch_part,
                                   4096, None, publisher_digest='0' * 64)
            self.assertFalse(mismatch_part.exists(), '.part file must be cleaned when digest verification fails')
            with self.assertRaises(M.ToolInputError):
                M.download_to_part('https://mallory.example.invalid/bad.exe', self.root / 'mallory.part', 1024)
            self.assertEqual(len(last_url), 2, 'disallowed host must fail before network opener invocation')
        finally:
            M.urllib.request.urlopen = saved_open
    def test_real_subprocess_selftest_help_and_bad_flags_leave_temp_cwd_empty(self):
        cwd_dir = self.root / 'truly_empty_working_directory'; cwd_dir.mkdir()
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1'); t0 = time.monotonic()
        r_self = subprocess.run([sys.executable, '-B', str(TOOL_PATH), '--self-test'], shell=False, cwd=str(cwd_dir), env=env, capture_output=True, timeout=10)
        elapsed_st = time.monotonic() - t0; self.assertEqual(r_self.returncode, 0)
        self.assertLess(elapsed_st, 2.0); body_self = json.loads(r_self.stdout.decode('utf-8'))
        self.assertEqual(set(body_self.keys()), {'status', 'ok', 'count', 'passed', 'failed', 'checks'})
        self.assertTrue(body_self['status'] == 'pass' and body_self['ok'] is True and (body_self['failed'] == 0))
        self.assertEqual(body_self['count'], body_self['passed']); self.assertEqual(body_self['count'], len(body_self['checks']))
        self.assertGreaterEqual(body_self['count'], 10)
        r_help = subprocess.run([sys.executable, '-B', str(TOOL_PATH), '--help'], shell=False, cwd=str(cwd_dir), env=env, capture_output=True, timeout=10)
        self.assertEqual(r_help.returncode, 0)
        r_bad = subprocess.run([sys.executable, '-B', str(TOOL_PATH), '--nonexistent_bogus_switch'], shell=False, cwd=str(cwd_dir), env=env, capture_output=True, timeout=10)
        self.assertEqual(r_bad.returncode, 2); self.assertNotIn(b'Traceback', r_bad.stderr)
        self.assertEqual(len(r_bad.stdout.decode('utf-8').splitlines()), 1)
        self.assertEqual(list(cwd_dir.iterdir()), [], 'self-test and argument errors must leave working directory completely empty')
class MemoryHygieneGuards(unittest.TestCase):
    def test_current_process_peak_working_set_below_500_mb(self):
        self.assertLess(current_process_working_set_peak(), 500 * 1024 * 1024)
    def test_no_hardcoded_lane_root_path_literals_in_any_packaged_scripts(self):
        marker = 'user' + 'cap_' + 'lane3'; self.assertNotIn(marker, TOOL_PATH.read_text(encoding='utf-8'))
        self.assertNotIn(marker, Path(__file__).read_text(encoding='utf-8'))
class RecordingTestResult(unittest.TestResult):
    def __init__(self):
        super().__init__(); self.names, self.issues = ([], [])
        self.sub_failed_ids = set()
    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None and test.id() not in self.sub_failed_ids:
            self.sub_failed_ids.add(test.id()); self.names.append(test.id())
            self.issues.append({'test': test.id(), 'trace': 'subTest assertion failed: ' + self._exc_info_to_string(err, test)[-2000:]})
    def addSuccess(self, test):
        super().addSuccess(test); self.names.append(test.id())
    def addFailure(self, test, err):
        super().addFailure(test, err); self.names.append(test.id())
        self.issues.append({'test': test.id(), 'trace': self._exc_info_to_string(err, test)[-2200:]})
    def addError(self, test, err):
        super().addError(test, err); self.names.append(test.id())
        self.issues.append({'test': test.id(), 'trace': self._exc_info_to_string(err, test)[-2200:]})
    def addSkip(self, test, reason):
        super().addSkip(test, reason); self.names.append(test.id())
        self.issues.append({'test': test.id(), 'trace': 'FORBIDDEN_SKIP_IN_OFFLINE_SUITE: ' + str(reason)[:200]})
        self.failures.append((test, 'skip_forbidden'))
def run_suite_and_print_json():
    module_self = sys.modules[__name__]; suite = unittest.defaultTestLoader.loadTestsFromModule(module_self)
    result = RecordingTestResult(); start_t = time.monotonic()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        suite.run(result)
    elapsed_ms = int((time.monotonic() - start_t) * 1000); count_run = len(result.names)
    failed_count = len(result.issues)
    ok_flag = bool(failed_count == 0 and count_run == result.testsRun and (len(set(result.names)) == count_run))
    payload = {'status': 'pass' if ok_flag else 'fail', 'ok': ok_flag, 'count': count_run, 'passed': count_run - failed_count, 'failed': int(failed_count), 'failures': result.issues, 'tests': result.names}
    sys.stdout.write(json.dumps(payload, separators=(',', ':'), ensure_ascii=True) + '\n'); sys.stdout.flush()
    return 0 if ok_flag else 1
if __name__ == '__main__':
    sys.exit(run_suite_and_print_json())
