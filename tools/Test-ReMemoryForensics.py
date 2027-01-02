#!/usr/bin/env python3
'Offline deterministic tests for ReMemoryForensics.py.'; import sys
sys.dont_write_bytecode = True
import contextlib, ctypes, gc, hashlib, importlib.util, io, json, os, re, stat, subprocess, tempfile, time, tracemalloc, unittest, zipfile
from pathlib import Path; HERE = Path(__file__).resolve().parent
TOOL_SCRIPT = HERE / 'ReMemoryForensics.py'
_loader_spec = importlib.util.spec_from_file_location('vol_forensics_under_test', TOOL_SCRIPT)
MF = importlib.util.module_from_spec(_loader_spec); _loader_spec.loader.exec_module(MF)
def sha_hex(path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            blk = fh.read(1024 * 1024)
            if not blk:
                return h.hexdigest()
            h.update(blk)
def ext_receipt_hash(doc) -> str:
    payload = {k: v for k, v in doc.items() if k != 'receipt_hash'}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
def pid_still_alive(pid: int) -> bool:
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
def peak_working_set_bytes() -> int:
    class Pmc(ctypes.Structure):
        _fields_ = [('cb', ctypes.c_uint32), ('pf', ctypes.c_uint32), ('peak', ctypes.c_size_t), ('ws', ctypes.c_size_t),
                    ('a', ctypes.c_size_t), ('b', ctypes.c_size_t), ('c', ctypes.c_size_t), ('d', ctypes.c_size_t), ('e', ctypes.c_size_t), ('f', ctypes.c_size_t)]
    p = ctypes.WinDLL('psapi', use_last_error=True); k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.GetCurrentProcess.restype = ctypes.c_void_p
    p.GetProcessMemoryInfo.argtypes, p.GetProcessMemoryInfo.restype = ([ctypes.c_void_p, ctypes.POINTER(Pmc), ctypes.c_uint32], ctypes.c_int)
    st = Pmc(); st.cb = ctypes.sizeof(Pmc)
    return int(st.peak or st.ws) if p.GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(st), st.cb) else 0
FAKE_VOL_CODE = r'''
import json, os, sys, time
from pathlib import Path
argv = sys.argv[1:]
start_mark = os.environ.get('FV_START_MARKER')
if start_mark and argv != ['-h']:
    Path(start_mark).write_bytes(b'fake vol started')
def stream_obj(obj):
    raw = json.dumps(obj, separators=(',', ':')).encode('utf-8')
    for pos in range(0, len(raw), 113):
        sys.stdout.buffer.write(raw[pos:pos + 113])
    sys.stdout.buffer.flush()
mode = os.environ.get('FV_MODE', 'normal')
if argv == ['-h']:
    if mode == 'missing_dep':
        sys.stderr.buffer.write(b'Traceback (most recent call last):\nModuleNotFoundError: No module named missing_test_pkg\n')
        sys.stderr.buffer.flush()
        sys.exit(2)
    line = 'Usage: fake_vol.py [-h] -f FILE [-r json] windows.pslist windows.info\nOptional windows plugins windows.malware.malfind\n'
    if os.environ.get('FV_HELP_WITH_O') == '1':
        line += '  -o DIR, --output DIR directory for outputs OUTPUT\n'
    sys.stdout.buffer.write(line.encode('utf-8'))
    sys.stdout.buffer.flush()
    sys.exit(1 if os.environ.get('FV_HELP_FAIL') == '1' else 0)
record_path = Path.cwd() / 'received_vol_argv.json'
record_path.write_text(json.dumps({'argv': argv, 'ppath': os.environ.get('PYTHONPATH', ''), 'dont_write': os.environ.get('PYTHONDONTWRITEBYTECODE')}), encoding='utf-8')
rows = int(os.environ.get('FV_ROWS', '100'))
def normal_row(i):
    return {'PID': 1000 + i, 'ImageFileName': 'proc_%d.exe' % i, 'Offset': hex(0x8000000 + i * 0x1000), 'Threads': (i % 9) + 1}
if mode == 'normal':
    arr = [normal_row(i) for i in range(rows)]
    raw = b'[' + b','.join(json.dumps(r).encode('utf-8') for r in arr) + b']\n'
    for s in range(0, len(raw), 127):
        sys.stdout.buffer.write(raw[s:s + 127])
    sys.stdout.buffer.flush()
elif mode == 'zero':
    sys.stdout.buffer.write(b'[\n')
    sys.stdout.buffer.write(b']\n')
    sys.stdout.buffer.flush()
elif mode == 'trailing':
    sys.stdout.buffer.write(b'[{"PID":4,"ImageFileName":"a.exe"}]THIS_IS_TRAILING_GARBAGE')
elif mode == 'missing_comma':
    sys.stdout.buffer.write(b'[{"PID":4,"ImageFileName":"a"}{"PID":5,"ImageFileName":"b"}]')
elif mode == 'bad_string_inside':
    sys.stdout.buffer.write(b'[{"PID":4,"ImageFileName":"unterminated value text ]}"')
elif mode == 'strangest_valid':
    stream_obj([{'PID': 4 + i, 'ImageFileName': 'str]ught.exe', 'Payload': 'literal ]}] and " quote inside payload -o -f -r text', 'Field2': i} for i in range(6)])
elif mode == 'truncated':
    raw = json.dumps([normal_row(i) for i in range(10)]).encode('utf-8')
    sys.stdout.buffer.write(raw[:len(raw) // 2])
elif mode == 'stderr_trace':
    sys.stdout.buffer.write(b'[{"PID":4,"ImageFileName":"a.exe"}]')
    sys.stderr.buffer.write(b'Fake noise before\nTraceback (most recent call last):\n  File "volatility3/fake.py", line 1\nRendererError: late boom\n')
elif mode == 'ps_missing':
    stream_obj([{'ProcessIdentifier': 100, 'OnlyTextProduct': 'calc.exe'}, {'ProcessIdentifier': 101, 'OnlyTextProduct': 'cmd.exe'}])
elif mode == 'ps_lower':
    stream_obj([{'pid': i, 'imagefilename': 'lower.exe'} for i in range(5)])
elif mode == 'mutate_input':
    fx = argv.index('-f')
    with open(argv[fx + 1], 'ab') as mh:
        mh.write(b'MUTATION_BY_CHILD')
    stream_obj([normal_row(1)])
elif mode == 'sleep_kill':
    pid_file = os.environ.get('FV_SLEEPS_PID_FILE')
    if pid_file:
        Path(pid_file).write_text(str(os.getpid()), encoding='ascii')
    sys.stdout.buffer.write(b'[{"PID":')
    sys.stdout.buffer.flush()
    time.sleep(30)
elif mode == 'exit_nonzero':
    sys.stderr.buffer.write(b'exiting fake plugin failure\n')
    sys.exit(9)
else:
    stream_obj([])
sys.stdout.buffer.flush()
sys.exit(0)
'''
def capture_mod_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = MF.main(argv)
    lines = [x for x in buf.getvalue().splitlines() if x.strip()]; assert len(lines) == 1, (lines, code)
    return int(code), json.loads(lines[0])
class VolBaseCase(unittest.TestCase):
    def setUp(self):
        self.ctx = tempfile.TemporaryDirectory(); self.addCleanup(self.ctx.cleanup)
        self.base_dir = Path(self.ctx.name); self.fake_vol = self.base_dir / 'fake_vol.py'
        self.fake_vol.write_text(FAKE_VOL_CODE, encoding='utf-8'); self.input_mem = self.base_dir / 'unstructured_memory_like_blob.bin'
        self.input_mem.write_bytes(b'CRAP_MEMORY_IMAGE_BYTES_PLAINTEXT_NOT_REALLY_PHYSMEM' * 340); self.old_environ = dict(os.environ)
    def tearDown(self):
        os.environ.clear(); os.environ.update(self.old_environ)
    def call_run(self, mode='normal', plugin='windows.pslist', out_tag='vr_out', run_flags=None, extra_env=None, timeout_s='60'):
        for key in ('FV_MODE', 'FV_START_MARKER', 'FV_ROWS', 'FV_HELP_WITH_O', 'FV_SLEEPS_PID_FILE'):
            os.environ.pop(key, None)
        os.environ['FV_MODE'] = mode
        if extra_env:
            os.environ.update(extra_env)
        args = ['run', '--vol-root', str(self.fake_vol), '--input-memory', str(self.input_mem), '--plugin', plugin, '--out', self.make_root_child(out_tag), '--timeout-s', str(timeout_s)] + list(run_flags or [])
        return capture_mod_main(args)
    def make_root_child(self, name):
        return str(self.base_dir / name)
class StreamingJsonSystemTests(VolBaseCase):
    def test_stream_records_100_dict_rows_and_128_field_cap(self):
        p = self.base_dir / 'rows100.json'
        p.write_text(json.dumps([{'PID': i, 'ImageFileName': 'x.exe'} for i in range(100)]), encoding='utf-8')
        res = MF.stream_json_records(p); self.assertEqual((res['row_count'], res['dict_rows'], res['other_value_rows']), (100, 100, 0))
        self.assertEqual(set(res['field_names']), {'PID', 'ImageFileName'}); big_field_obj = {'field_' + str(k): k for k in range(150)}
        p.write_text(json.dumps([big_field_obj, 'plain_other']), encoding='utf-8'); r2 = MF.stream_json_records(p, on_item_callback=None)
        self.assertEqual((r2['row_count'], r2['dict_rows'], r2['other_value_rows']), (2, 1, 1))
        self.assertEqual(len(r2['field_names']), 128); self.assertTrue(r2['field_count_capped_at_128'])
    def test_stream_non_dict_values_empty_array_and_crlf_whitespace(self):
        for raw, expected_count, expected_other in [(b'[ \r\n\t ]', 0, 0), (b'[1,"str",null,false,[3],{"#":2}]', 6, 5)]:
            p = self.base_dir / 'raw_sequence.json'; p.write_bytes(raw)
            r = MF.stream_json_records(p); self.assertEqual((r['row_count'], r['other_value_rows']), (expected_count, expected_other))
    def test_stream_invalid_strings_missing_commas_truncated_eof_codes(self):
        offensive = [b'[{"s":"broken\\xzz escape?"}]', b'[{"s":"unterminated string', b'[{"a":1}{"b":2}]', b'[1 2]', b'[1,]', b'{"not":"array"}', b'[{"a":"\\u12"}]']
        for index, payload in enumerate(offensive):
            with self.subTest(payload=payload[:24]):
                p = self.base_dir / ('invalid_stream_' + str(index) + '.json'); p.write_bytes(payload)
                with self.assertRaises(MF.ToolInputError) as caught:
                    MF.stream_json_records(p)
                self.assertIn(caught.exception.code, ('invalid_json_stream', 'trailing_json_garbage'))
                self.assertIsInstance(caught.exception.code, str)
    def test_stream_missing_comma_exact_code_and_trailing_garbage_exact_code(self):
        p = self.base_dir / 'comma_bad.json'; p.write_bytes(b'[{"PID":4}{"PID":5}]')
        with self.assertRaises(MF.ToolInputError) as c1:
            MF.stream_json_records(p)
        self.assertEqual(c1.exception.code, 'invalid_json_stream'); p.write_bytes(b'[{"PID":4}]TRAILING_GARBAGE_FOLLOWS')
        with self.assertRaises(MF.ToolInputError) as c2:
            MF.stream_json_records(p)
        self.assertEqual(c2.exception.code, 'trailing_json_garbage')
        self.assertEqual(MF.stream_json_records(p, strict_suffix=False)['row_count'], 1)
    def test_single_json_item_exceeds_limit_typed_error(self):
        p = self.base_dir / 'big_single_item.json'; p.write_bytes(b'[{"Blob":"' + b'Z' * (300 * 1024) + b'"}]')
        with self.assertRaises(MF.ToolInputError) as c:
            MF.stream_json_records(p, max_item_bytes=200 * 1024)
        self.assertEqual(c.exception.code, 'single_json_item_exceeds_limit')
    def test_utf8_bom_and_multibyte_codepoint_split_across_chunks(self):
        payload = b'\xef\xbb\xbf' + json.dumps([{'UserNote': 'café pricing €'}], ensure_ascii=False).encode('utf-8')
        chunks = [payload[k:k + 1] for k in range(len(payload))]; r = MF.stream_json_chunks(chunks)
        self.assertEqual((r['row_count'], r['dict_rows']), (1, 1))
    def test_90_mib_disk_streaming_12000_rows_tracemalloc_under_48mib(self):
        big_file = self.base_dir / 'huge_stream_test_rows.json'; filler = 'Q' * 8000
        delimiter_for_n = (',', 0)
        with open(big_file, 'wb') as fh:
            fh.write(b'[\n')
            for row_index in range(12000):
                prefix_b = b'\n' if row_index == 0 else b',\n'; rec_line = '{"Payload":"' + filler + '","Ordinal":' + str(row_index) + '}'
                fh.write(prefix_b); fh.write(rec_line.encode('utf-8'))
            fh.write(b'\n]\n')
        del delimiter_for_n
        gc.collect(); file_size_bytes = big_file.stat().st_size
        self.assertGreaterEqual(file_size_bytes, 90 * 1024 * 1024, file_size_bytes); peak_observed = 0
        result_summary = None; tracemalloc.start()
        try:
            result_summary = MF.stream_json_records(big_file, on_item_callback=None); _, peak_observed = tracemalloc.get_traced_memory()
        finally:
            if tracemalloc.is_tracing():
                tracemalloc.stop()
        self.assertIsNotNone(result_summary); self.assertEqual(result_summary['row_count'], 12000)
        self.assertEqual(result_summary['dict_rows'], 12000)
        self.assertLess(peak_observed, 48 * 1024 * 1024, 'peak traced allocator usage bytes: ' + str(peak_observed))
        self.assertLess(peak_working_set_bytes(), 500 * 1024 * 1024)
    def test_stderr_traceback_chunk_overlap_and_scan_cap(self):
        scan_file = self.base_dir / 'large_stderr_test.log'; marker = b'Traceback (most recent call last)'
        crossed_at = 1024 * 1024 - 4
        with open(scan_file, 'wb') as fh:
            fh.write(b'x' * crossed_at); fh.write(marker)
            fh.write(b':\nrest of traceback\n')
        self.assertTrue(MF.check_stderr_traceback(scan_file)); self.assertFalse(MF.check_stderr_traceback(scan_file, max_bytes=100))
        clean_file = self.base_dir / 'clean_stderr_large.log'
        with open(clean_file, 'wb') as fh:
            fh.write((b'A' * (1024 * 1024)) * 17)
        self.assertFalse(MF.check_stderr_traceback(clean_file))
class PluginAndArchivePureTests(VolBaseCase):
    def test_plugin_regex_exact_lower_and_max_length_contract(self):
        self.assertEqual(MF.sanitize_plugin_name('windows.pslist'), 'windows.pslist')
        for invalid in ['Windows.pslist', 'windows.pslist ', 'windows.pslist;', 'windows.pslist|x', '"windows.pslist"', 'windows.pslist/x',
                        'windows\\pslist', 'windows..pslist', 'windows.ps-list', '-windows.pslist', '--help', 'windows.', 'windows.', '',
                        '.' * 3, 'windows.' + 'a' * 75, None, 123]:
            with self.subTest(plugin=invalid):
                with self.assertRaises(MF.ToolInputError):
                    MF.sanitize_plugin_name(invalid)
    def test_plugin_args_valid_allow_set_and_standalone_values(self):
        self.assertEqual(MF.sanitize_plugin_args('["--pid", "4"]'), ['--pid', '4'])
        allowed = ['--offset', '0x148', '--pattern', 'cmd.exe', '--physical']
        self.assertEqual(MF.sanitize_plugin_args(json.dumps(allowed)), allowed)
        self.assertEqual(len(MF.sanitize_plugin_args(['v'] * 32)), 32)
        self.assertEqual(len(MF.sanitize_plugin_args(['q' * 200])[0]), 200)
    def test_plugin_args_global_override_flags_rejected_exit2_before_fake_spawn(self):
        injected_flags = sorted(MF.PLUGIN_FLAG_DENY)
        for flag in injected_flags:
            with self.subTest(flag=flag):
                script_arg_list = ['run', '--vol-root', str(self.fake_vol), '--input-memory', str(self.input_mem), '--plugin', 'windows.pslist', '--out', str(self.base_dir / ('ov_out_' + flag.replace('-', 'x'))), '--plugin-args-json', json.dumps(['--pid', '4', flag, 'injected_value'])]
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
                marker = self.base_dir / ('injection_started_' + flag.replace('-', '_') + '.mark'); env['FV_START_MARKER'] = str(marker)
                done = subprocess.run([sys.executable, '-B', str(TOOL_SCRIPT)] + script_arg_list, shell=False, env=env, cwd=str(self.base_dir), capture_output=True, timeout=15)
                self.assertEqual(done.returncode, 2); self.assertEqual(len(done.stdout.decode('utf-8').splitlines()), 1)
                self.assertEqual(json.loads(done.stdout.decode('utf-8'))['status'], 'error'); self.assertNotIn(b'Traceback', done.stderr)
                self.assertFalse(marker.exists(), 'fake server must not execute when plugin args contain global override flags')
    def test_plugin_args_unknown_flags_equals_forms_and_size_caps_rejected(self):
        bad_cases = [[['--not-allowed-flag', 'x']], [['-x']], [['--pid=4']], [['a\x00b']], [['a\rb']], [['a\nb']], [['q' * 201]], [['v'] * 33]]
        for payload in bad_cases:
            with self.assertRaises(MF.ToolInputError):
                MF.sanitize_plugin_args(payload)
        with self.assertRaises(MF.ToolInputError):
            MF.sanitize_plugin_args('{not-json')
    def test_valid_plugin_args_and_global_argv_order_verified(self):
        rc, body = self.call_run(run_flags=['--plugin-args-json', json.dumps(['--pid', '4'])]); self.assertEqual(rc, 0, body)
        run_path = Path(body['run_dir']); argv_rec = json.loads((run_path / 'received_vol_argv.json').read_text(encoding='utf-8'))['argv']
        plugin_idx = argv_rec.index('windows.pslist'); self.assertEqual(argv_rec[plugin_idx + 1:], ['--pid', '4'])
        self.assertEqual(argv_rec[plugin_idx - 4:plugin_idx], ['-f', str(self.input_mem.resolve()), '-r', 'json'])
    def test_pythonpath_env_order_precedence_and_basics_retained(self):
        env = MF.build_plugin_child_env(['SITE_A', 'SITE_B'], {'PYTHONPATH': 'OLD_SITE', 'PATH': 'KEEP_PATH_VALUE', 'SystemRoot': 'KEEP_SYSROOT'})
        self.assertEqual(env['PYTHONPATH'].split(os.pathsep), ['SITE_A', 'SITE_B', 'OLD_SITE'])
        self.assertEqual(env['PYTHONDONTWRITEBYTECODE'], '1')
        self.assertEqual((env['PATH'], env['SystemRoot']), ('KEEP_PATH_VALUE', 'KEEP_SYSROOT'))
    def test_make_source_layout_clean_pure_and_filesystem_nested(self):
        raw_list = ['top_bundle/vol.py', 'top_bundle/requirements.txt', 'top_bundle/volatility/__init__.py']
        layout = MF.make_source_layout_clean(raw_list); self.assertEqual(layout['strip_top'], 'top_bundle')
        self.assertEqual(layout['stripped_relative_paths'], ['vol.py', 'requirements.txt', 'volatility/__init__.py'])
        self.assertTrue(layout['vol_py_present_at_root_after_strip']); src = self.base_dir / 'extracted_fixture_for_layout'
        nested = src / 'volatility-9'; (nested / 'volatility').mkdir(parents=True)
        (nested / 'vol.py').write_text('# vol entry', encoding='utf-8')
        (nested / 'requirements.txt').write_text('pefile\n', encoding='utf-8'); target_dest = self.base_dir / 'clean_source_target_dir'
        mf_result = MF.make_source_layout_clean(src, target_dest); self.assertEqual(mf_result['removed_top_dir'], 'volatility-9')
        self.assertTrue((target_dest / 'vol.py').is_file())
    def test_requirements_sanitizer_skips_comments_options_and_editable_dots(self):
        block = '# heading\n\n-r other_reqs.txt\n--find-links stuff\n.\npefile>=1.0 # inline note\nrequests==2.31\n./local_pkg\n'
        clean = MF.parse_requirement_lines(block); self.assertEqual(clean, ['pefile>=1.0', 'requests==2.31'])
        cored = MF.requirements_with_core_packages(clean, ('pefile', 'capstone'))
        self.assertEqual(cored, ['pefile>=1.0', 'requests==2.31', 'capstone'])
        self.assertFalse(any(line.startswith(('-', '#')) for line in cored))
    def test_safe_zip_extract_and_traversal_and_symlink_rejections(self):
        safe_zip = self.base_dir / 'good_layout.zip'
        with zipfile.ZipFile(safe_zip, 'w') as zf:
            zi = zipfile.ZipInfo('pkgvol/vol.py'); zi.external_attr = (33188 & 65535) << 16
            zf.writestr(zi, 'print("hi")\n')
        dest = self.base_dir / 'safe_zip_dest'; stats = MF.extract_zip_safely(safe_zip, dest)
        self.assertEqual(stats['files_extracted'], 1); self.assertTrue((dest / 'pkgvol' / 'vol.py').is_file())
        slip_zip = self.base_dir / 'slip_traversal.zip'
        with zipfile.ZipFile(slip_zip, 'w') as zf:
            zf.writestr('../escaped_zip_file_never_created_marker.txt', 'escape')
        with self.assertRaises(MF.ToolInputError):
            MF.extract_zip_safely(slip_zip, self.base_dir / 'slip_dest_directory')
        self.assertFalse((self.base_dir / 'escaped_zip_file_never_created_marker.txt').exists())
        link_zip = self.base_dir / 'symlink_member.zip'
        with zipfile.ZipFile(link_zip, 'w') as zf:
            zi_l = zipfile.ZipInfo('sym_member.txt'); zi_l.external_attr = (stat.S_IFLNK | 511) << 16
            zf.writestr(zi_l, 'target')
        with self.assertRaises(MF.ToolInputError) as lerrat:
            MF.extract_zip_safely(link_zip, self.base_dir / 'sym_dest_directory')
        self.assertEqual(lerrat.exception.code, 'zip_symlink_refused')
    def test_output_dir_global_switch_and_pslist_strict_schema_pure(self):
        self.assertTrue(MF.should_pass_output_directory(True, False, 'Usage options -o DIR'))
        self.assertFalse(MF.should_pass_output_directory(False, False, 'Usage options -o DIR'))
        self.assertFalse(MF.should_pass_output_directory(False, True, 'plain help with no switch words'))
        self.assertTrue(MF.should_pass_output_directory(False, True, 'Supported global switch OUTPUT directory'))
        ok_default, fail_default = MF.evaluate_pslist_strict_schema('windows.pslist', 0, set(), True); self.assertFalse(fail_default)
        self.assertEqual(MF.evaluate_pslist_strict_schema('windows.pslist', 2, {'pid', 'imagefilename'}, True), (True, False))
        self.assertEqual(MF.evaluate_pslist_strict_schema('windows.pslist', 2, {'pid'}, True), (False, True))
class VolRunHarnessSemanticsTests(VolBaseCase):
    def test_normal_100_rows_pass_receipt_and_input_hash_honesty(self):
        before_sha, base_size = (sha_hex(self.input_mem), self.input_mem.stat().st_size); rc, body = self.call_run(mode='normal')
        self.assertEqual(rc, 0, body); self.assertEqual(json.dumps(body).__len__() < 16000, True)
        self.assertEqual((body['status'], body['wrapper_run_status'], body['ok']), ('pass', 'pass', True))
        self.assertTrue(body['json_render_valid'] and body['input_unchanged'])
        self.assertEqual((body['row_count'], body['dict_rows'], body['other_value_rows']), (100, 100, 0))
        self.assertFalse(body['input_memory_image_identity_verified'])
        self.assertEqual(body['forensic_interpretation_label'], 'unproven_for_absence_of_evidence')
        self.assertIn('zero rows never proves process or system free of intrusion and plugin needs a verified physical memory image identity', body['forensic_interpretation_warning'])
        self.assertEqual((self.input_mem.stat().st_size, sha_hex(self.input_mem)), (base_size, before_sha))
        render_path = Path(body['render_json_file']); self.assertTrue(render_path.is_file() and render_path.name == 'render.json')
        self.assertIsNone(body['partial_render_file']); self.assertEqual(sha_hex(render_path), body['rendered_file_sha256'])
        sample_list = json.loads(Path(body['sample_rows_file']).read_text(encoding='utf-8')); self.assertIsInstance(sample_list, list)
        self.assertEqual(len(sample_list), 3); self.assertLess(Path(body['sample_rows_file']).stat().st_size, 65536)
        rc_v, body_v = capture_mod_main(['verify', '--receipt', body['receipt_path']])
        self.assertEqual((rc_v, body_v['status'], body_v['ok']), (0, 'pass', True))
    def test_zero_rows_clean_valid_json_passes_default_malfind_and_carries_caveat(self):
        rc, body = self.call_run(mode='zero', plugin='windows.malfind', out_tag='zero_malfind'); self.assertEqual(rc, 0, body)
        self.assertTrue(body['json_render_valid'] and body['wrapper_run_status'] == 'pass')
        self.assertEqual((body['row_count'], body['dict_rows'], body['other_value_rows']), (0, 0, 0))
        self.assertIn('unproven_for_absence_of_evidence', body['forensic_interpretation_label'])
        self.assertIn('zero rows never proves', body['forensic_interpretation_warning'])
        self.assertFalse(body['input_memory_image_identity_verified'])
    def test_zero_rows_fail_when_require_min_rows_1_exact_reason(self):
        rc, body = self.call_run(mode='zero', run_flags=['--require-min-rows', '1'], out_tag='zero_req_min1'); self.assertEqual(rc, 1)
        self.assertEqual((body['status'], body['wrapper_run_status']), ('fail', 'fail')); self.assertEqual(body['row_count'], 0)
        self.assertIn('row_count_below_requested_min', body['reasons'])
        self.assertEqual(body['reason_code'], 'row_count_below_requested_min'); self.assertEqual(body['returncode'], 0)
        self.assertTrue(body['json_render_valid'])
    def test_run_trailing_garbage_fails_structured_and_keeps_partial_not_render_json(self):
        rc, body = self.call_run(mode='trailing', out_tag='trail_g'); self.assertEqual(rc, 1)
        self.assertIn('trailing_json_garbage', body['reasons']); self.assertFalse(body['json_render_valid'])
        self.assertIsNone(body['render_json_file']); partial_p = Path(body['partial_render_file'])
        self.assertTrue(partial_p.is_file() and partial_p.name.endswith('.partial'))
        self.assertFalse((Path(body['run_dir']) / 'render.json').exists())
    def test_run_missing_comma_concatenation_fails_invalid_json_stream(self):
        rc, body = self.call_run(mode='missing_comma', out_tag='missing_c'); self.assertEqual(rc, 1)
        self.assertIn('invalid_json_stream', body['reasons']); self.assertFalse(body['json_render_valid'])
        self.assertIsNone(body['render_json_file']); self.assertTrue(Path(body['partial_render_file']).is_file())
    def test_inner_string_containing_quotes_and_bracket_sequences_parses_valid(self):
        rc, body = self.call_run(mode='strangest_valid', out_tag='inner_str_brackets'); self.assertEqual(rc, 0, body)
        self.assertEqual(body['row_count'], 6); self.assertTrue(body['json_render_valid'])
        sample = json.loads(Path(body['sample_rows_file']).read_text(encoding='utf-8'))
        self.assertEqual(sample[0]['Payload'], 'literal ]}] and " quote inside payload -o -f -r text')
    def test_actual_broken_string_and_truncated_eof_fail_cleanly_without_render_json(self):
        rc_s, body_s = self.call_run(mode='bad_string_inside', out_tag='bad_str_content'); self.assertEqual(rc_s, 1)
        self.assertIn('invalid_json_stream', body_s['reasons']); self.assertIsNone(body_s['render_json_file'])
        self.assertTrue(Path(body_s['partial_render_file']).is_file())
        rc_t, body_t = self.call_run(mode='truncated', out_tag='trunc_eof'); self.assertEqual(rc_t, 1)
        self.assertIn('invalid_json_stream', body_t['reasons']); self.assertIsNone(body_t['render_json_file'])
        self.assertTrue(Path(body_t['partial_render_file']).exists())
    def test_stderr_traceback_evens_with_rc_zero_fails_and_separates_json_valid_flag(self):
        rc, body = self.call_run(mode='stderr_trace', out_tag='stderr_trace_case'); self.assertEqual(rc, 1)
        self.assertEqual(body['returncode'], 0); self.assertTrue(body['stderr_traceback_present'])
        self.assertIn('renderer_stderr_traceback_detected', body['reasons']); self.assertTrue(body['json_render_valid'])
        self.assertEqual(body['wrapper_run_status'], 'fail'); self.assertIsNone(body['render_json_file'])
        self.assertFalse((Path(body['run_dir']) / 'render.json').exists())
    def test_timeout_on_sleeping_fake_kills_exact_spawned_pid_and_names_partial(self):
        pid_file = self.base_dir / 'sleep_runner_own_pid.txt'
        rc, body = self.call_run(mode='sleep_kill', out_tag='timeout_kill', run_flags=[], timeout_s='1.4', extra_env={'FV_SLEEPS_PID_FILE': str(pid_file)})
        self.assertEqual(rc, 1, body); self.assertTrue(body['timed_out'])
        self.assertEqual(body['status'], 'fail'); self.assertTrue(pid_file.is_file())
        exact_child_pid = int(pid_file.read_text(encoding='ascii').strip())
        assert exact_child_pid != os.getpid(), 'wrapper test must only have spawned child, never wrapper itself'
        self.assertFalse(pid_still_alive(exact_child_pid), 'exact spawned sleeping runner PID must be dead after timeout tree taskkill')
        partial_actual = Path(body['partial_render_file']); self.assertTrue(partial_actual.is_file())
        self.assertFalse((Path(body['run_dir']) / 'render.json').exists())
    def test_pslist_strict_schema_fails_missing_fields_and_respects_case_and_zero_rows(self):
        rc_default, body_default = self.call_run(mode='ps_missing', out_tag='ps_def_missing', plugin='windows.pslist')
        self.assertEqual(rc_default, 0); self.assertEqual(body_default['pslist_expected_keys_present'], False)
        rc_strict, body_strict = self.call_run(mode='ps_missing', out_tag='ps_strict_missing', run_flags=['--strict-schema'])
        self.assertEqual(rc_strict, 1); self.assertIn('pslist_schema_fields_missing', body_strict['reasons'])
        self.assertEqual(body_strict['reason_code'], 'pslist_schema_fields_missing')
        rc_case, body_case = self.call_run(mode='ps_lower', out_tag='ps_case_lower', run_flags=['--strict-schema'])
        self.assertEqual(rc_case, 0, body_case); self.assertTrue(body_case['pslist_expected_keys_present'])
        rc_zero_strict, body_zero_strict = self.call_run(mode='zero', out_tag='ps_zero_strict', run_flags=['--strict-schema'])
        self.assertEqual(rc_zero_strict, 0); self.assertEqual(body_zero_strict['row_count'], 0)
    def test_child_mutating_input_memory_is_caught_and_input_unchanged_false_fails_receipt(self):
        before_target = self.input_mem.read_bytes(); rc, body = self.call_run(mode='mutate_input', out_tag='mut_input_case')
        self.assertEqual(rc, 1); self.assertEqual(body['status'], 'fail')
        self.assertFalse(body['input_unchanged']); self.assertIn('input_memory_image_file_changed_during_run', body['reasons'])
        self.assertNotEqual(self.input_mem.read_bytes(), before_target)
        rc_v, body_v = capture_mod_main(['verify', '--receipt', body['receipt_path']]); self.assertEqual(rc_v, 1)
        self.assertEqual(body_v['status'], 'fail')
class StatusInstallReceiptLockTests(VolBaseCase):
    def test_status_probe_ready_true_missing_dependency_exit0_and_bad_paths_exit2(self):
        vdir = self.base_dir / 'dir_vol_entry_mode'; vdir.mkdir()
        (vdir / 'vol.py').write_text(FAKE_VOL_CODE, encoding='utf-8'); env_save = os.environ.get('FV_MODE')
        os.environ['FV_MODE'] = 'normal'
        rc, body = capture_mod_main(['status', '--vol-root', str(vdir), '--python-exe', sys.executable, '--out', self.make_root_child('status_out_ready'), '--timeout-s', '15'])
        self.assertEqual(rc, 0, body); self.assertTrue(body['ready'] and body['windows_pslist_token_found'])
        self.assertEqual(capture_mod_main(['verify', '--receipt', body['receipt_path']])[0], 0); os.environ['FV_MODE'] = 'missing_dep'
        rc2, body2 = capture_mod_main(['status', '--vol-root', str(vdir), '--python-exe', sys.executable]); self.assertEqual(rc2, 0)
        self.assertFalse(body2['ready']); os.environ.pop('FV_MODE', None)
        rc3, body3 = capture_mod_main(['status', '--vol-root', str(self.base_dir / 'missing_vol_root_path_xyz')])
        self.assertEqual((rc3, body3['status']), (2, 'error'))
        if env_save is not None:
            os.environ['FV_MODE'] = env_save
    def test_site_packages_propagated_in_child_pythonpath_exact_order(self):
        dir_a = self.base_dir / 'site_custom_a'; dir_b = self.base_dir / 'site_custom_b'
        dir_a.mkdir(); dir_b.mkdir()
        prior_marker = 'PREEXISTING_PYTHONPATH_TOKEN_SITE'; os.environ['PYTHONPATH'] = prior_marker
        rc, body = self.call_run(run_flags=['--site-packages', str(dir_a), '--site-packages', str(dir_b)]); self.assertEqual(rc, 0, body)
        record = json.loads((Path(body['run_dir']) / 'received_vol_argv.json').read_text(encoding='utf-8'))
        env_parts = record['ppath'].split(os.pathsep); self.assertEqual(env_parts[:2], [str(dir_a.resolve()), str(dir_b.resolve())])
        self.assertIn(prior_marker, env_parts[2:]); self.assertEqual(record['dont_write'], '1')
    def clean_receipt_for_tamper(self):
        rc, body = self.call_run(mode='normal', out_tag='receipt_base_clean'); self.assertEqual(rc, 0, body)
        return Path(body['receipt_path'])
    def test_receipt_clean_corrupted_artifact_and_missing_file_fail_then_repair(self):
        rp = self.clean_receipt_for_tamper(); self.assertEqual(capture_mod_main(['verify', '--receipt', str(rp)])[0], 0)
        doc = json.loads(rp.read_text(encoding='utf-8'))
        art_rel = next((a['path'] for a in doc['artifacts'] if a['path'].endswith('render.json')))
        target = rp.resolve().parent / art_rel.replace('/', os.sep); saved_bytes = target.read_bytes()
        target.write_bytes(saved_bytes + b'CORRUPTION_SUFFIX_BYTE_APPEND'); code1, b1 = capture_mod_main(['verify', '--receipt', str(rp)])
        self.assertEqual((code1, b1['status']), (1, 'fail')); target.write_bytes(saved_bytes)
        target.unlink(); code2, b2 = capture_mod_main(['verify', '--receipt', str(rp)])
        self.assertEqual(code2, 1); self.assertIn('missing', ' '.join(b2['reasons']).lower())
        target.write_bytes(saved_bytes); self.assertEqual(capture_mod_main(['verify', '--receipt', str(rp)])[0], 0)
    def test_edited_receipt_status_without_hash_recompute_and_resized_art_fail(self):
        rp = self.clean_receipt_for_tamper(); orig_text = rp.read_text(encoding='utf-8')
        doc = json.loads(orig_text); doc['status'] = 'edited_by_test_attacker'
        rp.write_text(json.dumps(doc), encoding='utf-8'); rc, body = capture_mod_main(['verify', '--receipt', str(rp)])
        self.assertEqual(rc, 1); self.assertEqual(body['status'], 'fail')
        doc['receipt_hash'] = ext_receipt_hash(doc); rp.write_text(json.dumps(doc), encoding='utf-8')
        self.assertEqual(capture_mod_main(['verify', '--receipt', str(rp)])[0], 0); doc2 = json.loads(orig_text)
        doc2['artifacts'][0]['size'] += 999; doc2['receipt_hash'] = ext_receipt_hash(doc2)
        rp.write_text(json.dumps(doc2), encoding='utf-8'); rc_sz, body_sz = capture_mod_main(['verify', '--receipt', str(rp)])
        self.assertEqual(rc_sz, 1); self.assertIn('size_mismatch', ' '.join(body_sz['reasons']))
        rp.write_text(orig_text, encoding='utf-8'); self.assertEqual(capture_mod_main(['verify', '--receipt', str(rp)])[0], 0)
    def test_receipt_attacker_rehashed_parent_escape_rejected_and_malformed_exit2(self):
        rp = self.clean_receipt_for_tamper(); orig_text = rp.read_text(encoding='utf-8')
        parent_folder = rp.resolve().parent; external_bait = parent_folder.parent / ('external_bait_' + str(time.time_ns()) + '.txt')
        external_bait.write_bytes(b'SECRET_BYTES_OUTSIDE_RUN_ROOT'); doc = json.loads(orig_text)
        doc['artifacts'] = [{'path': '../' + external_bait.name, 'size': len(b'SECRET_BYTES_OUTSIDE_RUN_ROOT'), 'sha256': sha_hex(external_bait)}]
        doc['logs'] = []; doc['receipt_hash'] = ext_receipt_hash(doc)
        rp.write_text(json.dumps(doc), encoding='utf-8'); code, body = capture_mod_main(['verify', '--receipt', str(rp)])
        self.assertEqual(code, 1); self.assertEqual(body['status'], 'fail')
        self.assertIn('escape', ' '.join(body['reasons']).lower()); rp.write_text(orig_text, encoding='utf-8')
        malformed = self.base_dir / 'bad_malformed_receipt.json'; malformed.write_text('{"receipt_hash": broken', encoding='utf-8')
        done = subprocess.run([sys.executable, '-B', str(TOOL_SCRIPT), 'verify', '--receipt', str(malformed)], shell=False, cwd=str(self.base_dir), env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), capture_output=True, timeout=15)
        clean_out = done.stdout.decode('utf-8'); self.assertEqual(done.returncode, 2)
        self.assertEqual(len(clean_out.splitlines()), 1); self.assertEqual(json.loads(clean_out)['status'], 'error')
        self.assertNotIn('Traceback', done.stderr.decode('utf-8', errors='replace'))
    def test_install_offline_zip_flatten_core_deps_and_full_receipt_verify(self):
        zip_fixture = self.base_dir / 'simulated_source_release.zip'; req_block = '# comment\n-r extra.txt\n.\npefile\npdbparse>=2\n'
        with zipfile.ZipFile(zip_fixture, 'w') as zf:
            entries_data = [('repo_src_root/vol.py', '# simulated wrapper entry script\n'),
                            ('repo_src_root/requirements-minimal.txt', req_block),
                            ('repo_src_root/requirements.txt', 'requests==99\n'),
                            ('repo_src_root/volatility/__init__.py', 'VINIT = 1\n')]
            for arc_name, text_data in entries_data:
                zi = zipfile.ZipInfo(arc_name); zi.external_attr = (33188 & 65535) << 16
                zf.writestr(zi, text_data.encode('utf-8'))
        def fake_download(url, dest_file, max_bytes, publisher_digest=None, expected_sha256=None, timeout=180):
            dest = Path(dest_file); dest.parent.mkdir(parents=True, exist_ok=True)
            if str(url) == MF.VOL_RELEASE_API:
                doc_meta = {'tag_name': 'v2.99-test-build', 'zipball_url': 'https://api.github.com/repos/volatilityfoundation/volatility3/zipball/v2.99-test-build', 'assets': []}
                dest.write_bytes(json.dumps(doc_meta).encode('utf-8'))
            else:
                with open(zip_fixture, 'rb') as sf, open(dest, 'wb') as wf:
                    for blk in iter(lambda: sf.read(65536), b''):
                        wf.write(blk)
            return {'dest_path': str(dest), 'final_url': str(url), 'bytes': dest.stat().st_size, 'sha256': sha_hex(dest)}
        def fake_pip_install(py_bin, req_list, site_dir, log_dir, timeout_s=480.0):
            self.assertLessEqual(timeout_s, 480.0); self.assertIn('pefile', req_list)
            for pkg in ('pefile', 'capstone'):
                pkg_p = Path(site_dir) / pkg; pkg_p.mkdir(parents=True, exist_ok=True)
                (pkg_p / '__init__.py').write_text('# simulated site package\n', encoding='utf-8')
            (Path(log_dir).parent / 'pip_install_stdout.log').write_bytes(b'local fake pip completed\n')
            (Path(log_dir).parent / 'pip_install_stderr.log').write_bytes(b'')
            return {'ran': True, 'returncode': 0, 'timed_out': False, 'deferred_reason': None}
        def fake_pip_list(py_bin, site_dir, text_out):
            Path(text_out).write_text('Package Version\npefile 2024.8.26\ncapstone 5.0.4\n', encoding='utf-8')
            return {'pip_list_bytes': Path(text_out).stat().st_size, 'pip_list_sha256': sha_hex(text_out), 'pefile_present': True, 'capstone_present': True}
        saved_tuple = (MF.download_stream_to_file, MF.pip_install_into_site, MF.pip_list_into_text)
        MF.download_stream_to_file, MF.pip_install_into_site, MF.pip_list_into_text = (fake_download, fake_pip_install, fake_pip_list)
        cache_target = self.base_dir / 'vol_cache_offline_harness'
        try:
            rc, body = capture_mod_main(['install', '--cache-dir', str(cache_target), '--python-exe', sys.executable])
        finally:
            MF.download_stream_to_file, MF.pip_install_into_site, MF.pip_list_into_text = saved_tuple
        self.assertEqual(rc, 0, body); self.assertEqual(body['status'], 'pass')
        self.assertEqual(body['release_tag_name'], 'v2.99-test-build')
        zip_archives = [p for p in (cache_target / 'downloads').iterdir() if p.suffix == '.zip']; self.assertEqual(len(zip_archives), 1)
        self.assertEqual(body['source_zip_sha256'], sha_hex(zip_archives[0]))
        self.assertTrue((cache_target / 'source' / 'vol.py').is_file())
        self.assertTrue((cache_target / 'site' / 'capstone' / '__init__.py').is_file())
        req_saved = json.loads((cache_target / 'pip' / 'used_requirements.json').read_text(encoding='utf-8'))
        self.assertEqual(req_saved['chosen_file'], 'requirements-minimal.txt')
        self.assertEqual(req_saved['requirements'], ['pefile', 'pdbparse>=2', 'capstone'])
        self.assertEqual(sha_hex(Path(body['pip_list_inventory_metadata_file'])), body['pip_list_sha256'])
        self.assertEqual(capture_mod_main(['verify', '--receipt', body['receipt_path']])[0], 0)
    def test_install_network_failure_clean_exit1_and_bad_sha_hex_rejected_pre_network(self):
        calls_made = []
        def fail_download(*args, **kwargs):
            calls_made.append(args); raise OSError('SIMULATED_NETWORK_DOWN_IN_OFFLINE_TEST')
        saved_dl = MF.download_stream_to_file; MF.download_stream_to_file = fail_download
        try:
            rc, body = capture_mod_main(['install-vol', '--cache-dir', self.make_root_child('net_fail_cache'), '--python-exe', sys.executable])
            rc_hex, body_hex = capture_mod_main(['install', '--cache-dir', self.make_root_child('bad_sha_cache'), '--publisher-sha256', 'not-hex-at-all'])
        finally:
            MF.download_stream_to_file = saved_dl
        self.assertEqual(calls_made.__len__(), 1); self.assertEqual(rc, 1)
        self.assertEqual((body['status'], body['ok']), ('fail', False))
        self.assertIn('SIMULATED_NETWORK_DOWN_IN_OFFLINE_TEST', ' '.join(body['reasons']))
        self.assertEqual((rc_hex, body_hex['status']), (2, 'error'))
        self.assertTrue((Path(body['cache_dir']) / 'receipt.json').is_file())
class ArchiveAndLockHelpersTests(VolBaseCase):
    def test_archive_names_helpers_reject_unsafe_member_forms(self):
        self.assertTrue(MF.validate_archive_names(['vol_root/vol.py', 'vol_root/requirements.txt']))
        for name in ('../x/vol.py', 'C:drive/vol.py', '/root/abs.py', '\\\\unc\\\\srv\\\\x', 'name:stream.dll', 'x\x00y'):
            with self.assertRaises(MF.ToolInputError):
                MF.validate_archive_names([name])
    def test_private_heavy_lock_contention_raises_then_outer_releases_cleanly(self):
        lock_path = self.base_dir / 'private_heavy_contest.lock'
        with MF.acquire_heavy_tool_lock(lock_path, 'test_owner_outer', timeout_s=2.0, poll_interval_s=0.05) as info:
            self.assertTrue(lock_path.is_dir())
            with self.assertRaises(MF.HeavyToolLockTimeout):
                with MF.acquire_heavy_tool_lock(lock_path, 'test_contender_inner', timeout_s=0.45, poll_interval_s=0.05):
                    self.fail('nested second caller must not get exclusive lock while outer is live')
            self.assertTrue(lock_path.is_dir()); self.assertFalse(info['released'])
        self.assertFalse(lock_path.exists())
    def test_wrong_token_release_guard_and_stale_dead_pid_recovery(self):
        lock_path = self.base_dir / 'private_heavy_token.lock'
        with MF.acquire_heavy_tool_lock(lock_path, 'owner_token_a', timeout_s=2.0, poll_interval_s=0.05) as holder_state:
            good_token = holder_state['token']; self.assertFalse(MF.release_heavy_tool_lock(lock_path, good_token + 'WRONG_SUFFIX'))
            self.assertTrue((lock_path / 'owner.json').is_file())
        self.assertFalse(lock_path.exists()); proc = subprocess.Popen([sys.executable, '-B', '-c', 'pass'], shell=False)
        proc.wait(timeout=10); lock_path.mkdir()
        (lock_path / 'owner.json').write_text(json.dumps({'pid': int(proc.pid), 'started': time.time() - 5, 'label': 'old', 'token': 'deadowner'}), encoding='utf-8')
        with MF.acquire_heavy_tool_lock(lock_path, 'post_stale_owner_test', timeout_s=2.0, poll_interval_s=0.05):
            self.assertTrue((lock_path / 'owner.json').is_file())
        self.assertFalse(lock_path.exists())
    def test_vol_ownership_marker_detection_and_heavy_predicate(self):
        dirs_c = self.base_dir / 'fake_owned_cache_tree'; src_dir = dirs_c / 'source'
        src_dir.mkdir(parents=True); entry_script = src_dir / 'vol.py'
        entry_script.write_text('print(0)\n', encoding='utf-8')
        self.assertFalse(MF.requires_heavy_lock(str(entry_script), None, MF.is_real_volatility_file(entry_script)))
        (dirs_c / 'vol_install_ownership.json').write_text(json.dumps({'owner': 'ReMemoryForensics.install'}), encoding='utf-8')
        self.assertTrue(MF.is_real_volatility_file(entry_script))
        self.assertTrue(MF.requires_heavy_lock(str(entry_script), None, MF.is_real_volatility_file(entry_script)))
    def test_host_memory_pressure_defer_fails_cleanly_without_running_plugin(self):
        lpath = self.base_dir / 'pressure_isolated_lock.lock'; marker_file = self.base_dir / 'pressure_never_started_plugin.marker'
        saved_ls, saved_fn = MF.HEAVY_LOCK_DIR, MF.wait_for_host_memory_ready
        try:
            MF.HEAVY_LOCK_DIR = str(lpath); MF.wait_for_host_memory_ready = lambda timeout_s=45.0, interval_s=3.0: False
            rc, body = self.call_run(out_tag='pressure_run_out', run_flags=['--heavy'], extra_env={'FV_START_MARKER': str(marker_file)})
        finally:
            MF.HEAVY_LOCK_DIR, MF.wait_for_host_memory_ready = saved_ls, saved_fn
        self.assertEqual(rc, 1); self.assertEqual(body['status'], 'fail')
        self.assertIn('host_commit_pressure_deferred_run', body['reasons'])
        self.assertEqual(body['reason_code'], 'host_commit_pressure_deferred_run'); self.assertFalse(marker_file.exists())
        self.assertFalse((Path(body['run_dir']) / 'received_vol_argv.json').exists()); self.assertFalse(lpath.exists())
    def test_output_directory_global_o_switch_requires_help_token_and_stays_in_run(self):
        os.environ['FV_HELP_WITH_O'] = '1'
        argv_no_flag = ['run', '--vol-root', str(self.fake_vol), '--input-memory', str(self.input_mem), '--plugin', 'windows.pslist', '--out', self.make_root_child('o_flag_from_cache_help')]
        rc1, body1 = capture_mod_main(argv_no_flag); self.assertEqual(rc1, 0, body1)
        rec1 = json.loads((Path(body1['run_dir']) / 'received_vol_argv.json').read_text(encoding='utf-8'))['argv']
        plugin_pos1 = rec1.index('windows.pslist'); self.assertEqual('-o' in rec1[:plugin_pos1], True)
        if '-o' in rec1[:plugin_pos1]:
            o_val = rec1[rec1.index('-o', 0, plugin_pos1) + 1]
            self.assertTrue(Path(o_val).resolve().is_relative_to(Path(body1['run_dir']).resolve()))
        rec2_run = self.call_run(out_tag='o_flag_without_help_o'); self.assertEqual(rec2_run[0], 0)
        rec2_vals = json.loads((Path(rec2_run[1]['run_dir']) / 'received_vol_argv.json').read_text(encoding='utf-8'))['argv']
        self.assertNotIn('-o', rec2_vals[:rec2_vals.index('windows.pslist')])
class ProcessCliContractGuards(unittest.TestCase):
    def test_selftest_help_and_invalid_options_clean_temp_cwd_exit_codes_no_pycache(self):
        tmp_root = Path(tempfile.mkdtemp()); empty_cwd = tmp_root / 'isolated_empty_workdir'
        empty_cwd.mkdir(); env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        try:
            t0 = time.monotonic()
            rs = subprocess.run([sys.executable, '-B', str(TOOL_SCRIPT), '--self-test'], shell=False, cwd=str(empty_cwd), env=env, capture_output=True, timeout=10)
            dt_s = time.monotonic() - t0; self.assertEqual(rs.returncode, 0)
            self.assertEqual(rs.stderr, b''); self.assertLess(dt_s, 2.5)
            one_st = rs.stdout.decode('utf-8'); self.assertEqual(len(one_st.splitlines()), 1)
            dj = json.loads(one_st); self.assertEqual(set(dj.keys()), {'status', 'ok', 'count', 'passed', 'failed', 'checks'})
            self.assertEqual((dj['status'], dj['ok'], dj['failed']), ('pass', True, 0))
            self.assertEqual((dj['count'], dj['passed'], len(dj['checks'])), (dj['count'], dj['count'], len(dj['checks'])))
            self.assertGreaterEqual(dj['count'], 10)
            rh = subprocess.run([sys.executable, '-B', str(TOOL_SCRIPT), '--help'], shell=False, cwd=str(empty_cwd), env=env, capture_output=True, timeout=10)
            self.assertEqual(rh.returncode, 0)
            rb = subprocess.run([sys.executable, '-B', str(TOOL_SCRIPT), '--invalid_global_test_flag_xyz'], shell=False, cwd=str(empty_cwd), env=env, capture_output=True, timeout=10)
            self.assertEqual(rb.returncode, 2); err_doc = json.loads(rb.stdout.decode('utf-8'))
            self.assertEqual(set(err_doc.keys()), {'status', 'ok', 'error_code', 'message', 'error_type'})
            self.assertEqual(err_doc['status'], 'error'); self.assertEqual(rb.stderr, b'')
            self.assertEqual(list(empty_cwd.iterdir()), [])
        finally:
            for pth in sorted(tmp_root.rglob('*'), reverse=True):
                if pth.is_file():
                    pth.unlink()
            for pth in sorted(tmp_root.rglob('*'), reverse=True):
                if pth.is_dir():
                    pth.rmdir()
            tmp_root.rmdir()
    def test_source_files_free_of_stubs_pycache_and_forbidden_path_literals(self):
        marker = 'user' + 'cap' + '_lane3'
        for path in (TOOL_SCRIPT, Path(__file__).resolve()):
            text = path.read_text(encoding='utf-8'); self.assertNotIn('if ' + 'False', text)
            self.assertNotIn(marker, text); self.assertNotIn('NotImplemented' + 'Error', text)
        self.assertFalse((HERE / '__pycache__').exists(), 'scripts imported and loaded with PYTHONDONTWRITEBYTECODE must create zero __pycache__')
class VolTestResult(unittest.TestResult):
    def __init__(self):
        super().__init__(); self.names, self.issues, self._recorded_set = ([], [], set())
    def _record(self, test, trace_text):
        key = test.id()
        if key not in self._recorded_set:
            self._recorded_set.add(key); self.names.append(key)
            self.issues.append({'test': key, 'trace': trace_text})
    def addSuccess(self, test):
        super().addSuccess(test)
        if test.id() not in self._recorded_set:
            self._recorded_set.add(test.id()); self.names.append(test.id())
    def addFailure(self, test, err):
        super().addFailure(test, err); self._record(test, self._exc_info_to_string(err, test)[-2200:])
    def addError(self, test, err):
        super().addError(test, err); self._record(test, self._exc_info_to_string(err, test)[-2200:])
    def addSubTest(self, test, subtest, err):
        if err is not None:
            self._record(test, self._exc_info_to_string(err, test)[-2200:]); self.failures.append((test, self._exc_info_to_string(err, test)))
    def addSkip(self, test, reason):
        super().addSkip(test, reason); self._record(test, 'SKIP_IS_NOT_ALLOWED_IN_FULL_OFFLINE_SUITE: ' + str(reason)[:200])
def execute_all_vol_unit_tests():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]); expected_cases = suite.countTestCases()
    result = VolTestResult()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        suite.run(result)
    ran_all_once = len(result.names) == expected_cases and len(set(result.names)) == len(result.names) and (result.testsRun == expected_cases)
    ok = bool(ran_all_once and (not result.issues) and (not result.failures)); failed_n = int(0 if ok else max(1, len(result.issues)))
    passed_n = int(len(result.names) - failed_n) if failed_n else int(len(result.names))
    payload = {'status': 'pass' if ok else 'fail', 'ok': bool(ok), 'count': int(len(result.names)), 'passed': int(len(result.names)) if ok else passed_n, 'failed': failed_n, 'failures': result.issues, 'tests': result.names}
    sys.stdout.write(json.dumps(payload, separators=(',', ':'), ensure_ascii=True) + '\n'); sys.stdout.flush()
    return 0 if ok else 1
if __name__ == '__main__':
    sys.exit(execute_all_vol_unit_tests())
