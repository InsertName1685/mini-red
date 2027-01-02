#!/usr/bin/env python3
"""Offline deterministic tests for ReGuestTtdBridge.py.

No Hyper-V cmdlets, no real Invoke-ReGuest VM calls, no network, no host C:\\lab touches. Integration tests run
the bridge's REAL subprocess runner against a fake Invoke-ReGuest Python script that emits pretty multi-line
JSON and maps guest paths onto an isolated temporary directory.
"""
from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile
import base64

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
TOOL_PATH = HERE / "ReGuestTtdBridge.py"
RE_MEMORY_PATH = HERE / "re_memory.py"

spec = importlib.util.spec_from_file_location("mred_guest_ttd_unit_mod", str(TOOL_PATH))
assert spec and spec.loader
gt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gt)

FAKE_RUNTIME_FILES = (
    "TTD.exe", "TTDAnalyze.dll", "TTDInject.exe", "TTDLoader.dll", "TTDRecord.dll",
    "TTDRecordCPU.dll", "TTDReplay.dll", "TTDReplayCPU.dll", "TtdExt.dll",
)


FAKE_RUNNER_SOURCE = r'''import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

# Compile-time checked test-only fake transport server; never invokes any Hyper-V cmdlet.
assert '--no-lock' not in sys.argv, 'bridge passed forbidden --no-lock to runner'

argv = sys.argv[1:]
def pop_opt(flag, count=1):
    vals = []
    rest = []
    i = 0
    while i < len(argv):
        if argv[i] == flag:
            vals.extend(argv[i+1:i+1+count])
            if len(argv[i+1:i+1+count]) < count:
                raise SystemExit('missing value for ' + flag)
            i += 1 + count
        else:
            rest.append(argv[i])
            i += 1
    argv[:] = rest
    return vals[0] if count == 1 and vals else vals

vm = pop_opt('--vm')
timeout_val = pop_opt('--timeout') if '--timeout' in argv else 60
put_vals = pop_opt('--put', 2) if '--put' in argv else None
get_vals = pop_opt('--get', 2) if '--get' in argv else None
exec_file = pop_opt('--exec-file') if '--exec-file' in argv else None
if argv:
    raise SystemExit('unexpected runner args: ' + repr(argv))

root = Path(os.environ['MRED_FAKE_GUEST_ROOT']).resolve()
scen_file = os.environ.get('MRED_FAKE_SCENARIO_FILE')
scen = json.loads(Path(scen_file).read_text(encoding='utf-8')) if scen_file and Path(scen_file).is_file() else {}

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

def gmap(gpath):
    s = str(gpath).replace('/', '\\')
    drive = s[0].upper()
    rest = s[3:].strip('\\') if len(s) >= 3 else ''
    local = (root / drive / Path(rest)).resolve()
    if not str(local).startswith(str(root) + os.sep) and local != root:
        raise RuntimeError('gmap escaped fake root: ' + str(local))
    return local

def guest_dir_from_script(text):
    # All guest directories in bridge scripts match C:\lab\mred_ttd_... literal in single quotes.
    m = re.search(r"([A-Za-z]:\\lab\\mred_ttd_[A-Za-z0-9_.-]+)", text)
    if m:
        return m.group(1)
    raise RuntimeError('guest dir not found in script text')

def emit(payload, rc=0):
    sys.stdout.write(json.dumps(payload, indent=2) + '\n')
    sys.stdout.flush()
    raise SystemExit(rc)

def exec_ok(output_text, exit_code=0, extra=None):
    d = {
        'vm': vm, 'status': ('pass' if exit_code == 0 else 'fail'),
        'exitCode': exit_code, 'output': output_text, 'hadErrors': False,
        'errorRecords': [], 'outputTruncated': bool(scen.get('force_truncate', False)),
    }
    if extra:
        d.update(extra)
    emit(d, 0 if exit_code == 0 else 1)

if put_vals is not None:
    local_src, guest_dst = put_vals
    dst = gmap(guest_dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(local_src, dst)
    if scen.get('fail_put_name') and os.path.basename(guest_dst).lower() == str(scen['fail_put_name']).lower():
        with open(dst, 'wb') as wf:
            wf.write(b'truncated')
        emit({'status': 'fail', 'getError': 'simulated hash failure on put'}, 1)
    if scen.get('tamper_after_put') and os.path.basename(guest_dst).lower() == 'ttdrecord.dll':
        raw = bytearray(dst.read_bytes())
        raw[0] = (raw[0] + 1) % 256
        dst.write_bytes(bytes(raw))
    emit({'status': 'pass', 'exitCode': 0, 'hadErrors': False, 'putLocalBytes': Path(local_src).stat().st_size}, 0)

if get_vals is not None:
    guest_src, local_dst = get_vals
    src = gmap(guest_src)
    if scen.get('get_fails') or not src.is_file():
        emit({'status': 'fail', 'exitCode': None, 'getError': 'simulated guest_get_file failure'}, 1)
    Path(local_dst).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, local_dst)
    emit({'status': 'pass', 'exitCode': 0, 'hadErrors': False, 'getLocalPath': str(local_dst), 'getLocalBytes': Path(local_dst).stat().st_size}, 0)

if exec_file:
    text = Path(exec_file).read_text(encoding='utf-8')
    mode = scen.get('mode', 'normal')
    if '__MRED_MKDIRS_OK__' in text:
        gd_s = guest_dir_from_script(text)
        gd_local = gmap(gd_s)
        (gd_local / 'rt').mkdir(parents=True, exist_ok=True)
        (gd_local / 'out').mkdir(parents=True, exist_ok=True)
        stale = gd_local / 'out' / 'stale_preexisting.run'
        if not stale.exists():
            stale.write_bytes(b'STALE_PREEXISTING_TRACE_BYTES_DO_NOT_USE' * 50)
        exec_ok('__MRED_MKDIRS_OK__\n', 0)
    if '__MRED_RTVERIFY_BEGIN__' in text:
        gd_s = guest_dir_from_script(text)
        rt_local = gmap(gd_s) / 'rt'
        pairs = re.findall(r"rel = '([^']+)'; sha = '([0-9a-f]{64})'", text)
        bad = []
        for rel, expected in pairs:
            fp = rt_local / rel
            if not fp.is_file():
                bad.append('missing:' + rel)
            elif sha_file(fp) != expected:
                bad.append('mismatch:' + rel)
        obj = {'ok': len(bad) == 0, 'checked_count': len(pairs), 'bad_items': bad, 'guest_hostname': scen.get('guest_hostname', 'SIM-HYPERV-GUEST')}
        out = '__MRED_RTVERIFY_BEGIN__\n' + json.dumps(obj, separators=(',', ':')) + '\n__MRED_RTVERIFY_END__\n'
        exec_ok(out, 0 if obj['ok'] else 92)
    if '__MRED_TTD_BEGIN__' in text:
        gd_s = guest_dir_from_script(text)
        gd_local = gmap(gd_s)
        ttd_path = gd_local / 'rt' / 'TTD.exe'
        actual_ttd_sha = sha_file(ttd_path) if ttd_path.is_file() else ''
        exp_sha_m = re.search(r"\$ExpectedSha = '([0-9a-f]{64})'", text)
        exp_sha = exp_sha_m.group(1) if exp_sha_m else ''
        if mode == 'hash_mismatch' or actual_ttd_sha != exp_sha:
            obj = {'ok': False, 'stage': 'ttd_sha_mismatch', 'actual_ttd_sha256': actual_ttd_sha, 'expected_ttd_sha256': exp_sha}
            exec_ok('__MRED_TTD_BEGIN__\n' + json.dumps(obj) + '\n__MRED_TTD_END__\n', 91)
        if mode == 'hang_timeout':
            pid_file = os.environ.get('MRED_FAKE_GRANDCHILD_PIDFILE')
            child = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(120)'], creationflags=0x08000000)
            if pid_file:
                Path(pid_file).write_text(str(child.pid), encoding='utf-8')
            time.sleep(120)
        if mode == 'stale_only':
            out_dir = gd_local / 'out'
            stale_cnt = len(list(out_dir.glob('*.run')))
            obj = {'ok': False, 'trace_found': False, 'stage': 'no_new_run_file_created', 'old_stale_run_files_ignored': stale_cnt, 'guest_hostname': 'SIM-HYPERV-GUEST'}
            exec_ok('__MRED_TTD_BEGIN__\n' + json.dumps(obj) + '\n__MRED_TTD_END__\n', 90)

        # Build deterministic fresh synthetic trace bytes (never touches pre-existing stale .run file).
        target_m = re.search(r"\$TargetExe = '((?:[^']|'')*)'", text)
        target_raw = (target_m.group(1).replace("''", "'") if target_m else r'C:\Windows\System32\hostname.exe')
        stem = target_raw.replace('/', '\\').split('\\')[-1].rsplit('.', 1)[0]
        run_name = stem + '01.run'
        run_local = gd_local / 'out' / run_name
        blob = b'TTD\x00SYNTHETIC_TRACE_' + bytes((i % 251) for i in range(8192))
        run_local.write_bytes(blob)
        trace_sha = hashlib.sha256(blob).hexdigest()
        trace_first16 = blob[:16].hex()
        zip_local = gd_local / 'trace_package.zip'
        payload_for_zip = blob
        if mode == 'corrupt_zip_payload':
            # Same byte length, different content -> zip size matches, uncompressed SHA must fail.
            payload_for_zip = blob[:-16] + b'X' * 16
        with zipfile.ZipFile(str(zip_local), 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(run_name, payload_for_zip)
        if mode == 'corrupt_zip_transport':
            zb = bytearray(zip_local.read_bytes())
            zb[-5] = (zb[-5] + 17) % 256
            zip_local.write_bytes(bytes(zb))
        zip_sha = sha_file(zip_local)
        zip_bytes = zip_local.stat().st_size
        guest_run_win = gd_s + '\\out\\' + run_name
        guest_zip_win = gd_s + '\\trace_package.zip'
        obj = {
            'ok': True, 'guest_hostname': scen.get('guest_hostname', 'SIM-HYPERV-GUEST'),
            'trace_found': True, 'trace_guest_path': guest_run_win, 'zip_guest_path': guest_zip_win,
            'trace_bytes': len(blob), 'trace_sha256': trace_sha, 'trace_first16_hex': trace_first16,
            'zip_bytes': zip_bytes, 'zip_sha256': zip_sha, 'ttd_pid': 4242, 'ttd_process_exit_code': 0,
            'timed_out': False, 'old_stale_run_files_ignored': 1,
            'ttd_args': ['-acceptEula', '-noUI', '-out', gd_s + '\\out', '-maxFile', '128', '-launch', target_raw],
        }
        exec_ok('__MRED_TTD_BEGIN__\n' + json.dumps(obj) + '\n__MRED_TTD_END__\n', 0)
    if '__MRED_GUEST_DIR_STILL_PRESENT__' in text:
        gd_s = guest_dir_from_script(text)
        gd_local = gmap(gd_s)
        still = False
        if gd_local.is_dir():
            shutil.rmtree(gd_local)
        still = gd_local.exists()
        exec_ok('__MRED_GUEST_DIR_STILL_PRESENT__=' + ('1' if still else '0') + '\n', 0)

emit({'status': 'fail', 'message': 'unrecognized fake script shape'}, 2)
'''


def pid_is_dead(pid: int) -> bool:
    if pid <= 0:
        return True
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x00100000, False, int(pid))
    if not h:
        return True
    try:
        return int(k32.WaitForSingleObject(h, 0)) == 0
    finally:
        k32.CloseHandle(h)


class MredGuestTtdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compile(FAKE_RUNNER_SOURCE, "fake_invoke_re_guest.py", "exec")

    def setUp(self) -> None:
        self._ctx = tempfile.TemporaryDirectory(prefix="mred_gttd_test_")
        self.tmp = Path(self._ctx.name)
        self.addCleanup(self._ctx.cleanup)
        self.fake_runner = self.tmp / "fake_invoke_re_guest.py"
        self.fake_runner.write_text(FAKE_RUNNER_SOURCE, encoding="utf-8")
        self.groot = self.tmp / "sim_guest_disk"
        self.groot.mkdir()
        self.scen_file = self.tmp / "scenario.json"
        self.set_scen({})
        self.runtime_dir = self.make_runtime_dir()

    def set_scen(self, doc: dict) -> None:
        self.scen_file.write_text(json.dumps(doc), encoding="utf-8")

    def make_runtime_dir(self) -> Path:
        d = self.tmp / "ttd_runtime"
        d.mkdir(exist_ok=True)
        for i, name in enumerate(FAKE_RUNTIME_FILES):
            (d / name).write_bytes((f"FAKE_PORTABLE_TTD_BINARY_{name}_v1\n".encode("ascii")) * (i + 3))
        return d

    def base_cfg(self, tag: str = "e01") -> dict:
        return {
            "vm": "SimHyperVGuest01",
            "experiment_id": f"exp_{tag}_{os.getpid()}",
            "guest_dir": gt.default_guest_dir(f"exp_{tag}_{os.getpid()}"),
            "runtime_dir": str(self.runtime_dir),
            "target_executable": r"C:\Windows\System32\hostname.exe",
            "target_args": ["--sim-flag", "arg with space"],
            "duration_s": 12, "max_file_mb": 64, "out_parent": str(self.tmp / f"host_out_{tag}"),
            "keep_guest_files": False, "min_trace_bytes": 4096,
        }

    def run_sim(self, cfg: dict, scenario: dict | None = None, lease_mgr=None, lm_explicit=None):
        if scenario is not None:
            self.set_scen(scenario)
        lm = lm_explicit if lm_explicit is not None else (lease_mgr if lease_mgr is not None else gt.FakeLeaseManager())
        env_over = {
            "MRED_FAKE_GUEST_ROOT": str(self.groot),
            "MRED_FAKE_SCENARIO_FILE": str(self.scen_file),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        with mock.patch.dict(os.environ, env_over):
            rc, doc = gt.run_guest_ttd(
                cfg, invoke_runner=self.fake_runner, lease_mgr=lm,
                python_exe=sys.executable,
            )
        return rc, doc, lm

    def cli(self, args: list[str]) -> tuple[int, dict]:
        r = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH), *args], cwd=str(self.tmp),
            capture_output=True, text=True, encoding="utf-8", timeout=45,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        self.assertNotIn("Traceback", r.stderr)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        self.assertTrue(lines and lines[-1].strip().startswith("{"))
        return r.returncode, json.loads(lines[-1])

    # 1..10 Pure CLI, escaping, command line and script contracts.
    def test_01_self_test_zero_disk_writes(self) -> None:
        d = self.tmp / "empty_cwd"
        d.mkdir()
        r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"], cwd=str(d), capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0)
        j = json.loads(r.stdout.strip())
        self.assertEqual(j["status"], "pass")
        self.assertEqual(j["failed"], 0)
        self.assertEqual(j["count"], j["passed"])
        self.assertEqual(os.listdir(d), [])

    def test_02_help_routes_exit_zero(self) -> None:
        r0 = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r0.returncode, 0)
        for sub in gt.SUBCOMMANDS:
            r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), sub, "--help"], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, msg=r.stderr)

    def test_03_bad_cli_exit_2_json_no_traceback(self) -> None:
        rc1, j1 = self.cli(["unknown-sub"])
        self.assertEqual(rc1, 2)
        self.assertEqual(j1["status"], "error")
        rc2, j2 = self.cli(["plan", "--vm"])
        self.assertEqual(rc2, 2)
        self.assertEqual(j2["status"], "error")

    def test_04_plan_is_pure_and_writes_zero_files(self) -> None:
        cfg = self.base_cfg("pure_plan")
        out_parent = Path(cfg["out_parent"])
        self.assertFalse(out_parent.exists())
        doc = gt.build_guest_ttd_plan(cfg)
        self.assertEqual(doc["status"], "pass")
        self.assertFalse(out_parent.exists())
        self.assertEqual(len(doc["runtime_files_to_push_individually_hash_verified"]), 9)
        self.assertIn("guest_self_stop_budget_s", doc["deadline_math_invariant"])
        self.assertTrue(all("--no-lock" not in " ".join(argv) for argv in doc["invoke_re_guest_argv_sequence_template"]))

    def test_05_plan_cli_write_scripts_verified_and_no_overwrite(self) -> None:
        w_parent = self.tmp / "script_parent"
        rc, j = self.cli([
            "plan", "--vm", "SimHyperVGuest01", "--experiment-id", "expw1", "--ttd-runtime-dir", str(self.runtime_dir),
            "--target-executable", r"C:\Windows\System32\hostname.exe", "--out", str(self.tmp / "unused_out"),
            "--write-scripts", str(w_parent),
        ])
        self.assertEqual(rc, 0, msg=str(j))
        written = j["written_host_scripts"]
        self.assertEqual(len(written), 4)
        for item in written:
            p = Path(item["path"])
            self.assertTrue(p.is_file())
            self.assertEqual(gt.stream_sha256(p), item["sha256"])
        # Second run to same explicit folder refuses rather than overwriting.
        rc2, j2 = self.cli([
            "plan", "--vm", "SimHyperVGuest01", "--experiment-id", "expw1", "--ttd-runtime-dir", str(self.runtime_dir),
            "--target-executable", r"C:\Windows\System32\hostname.exe", "--out", str(self.tmp / "unused_out"),
            "--write-scripts", str(w_parent),
        ])
        self.assertEqual(rc2, 2)
        self.assertEqual(j2["status"], "error")

    def test_06_plan_refuses_re_win11_lab_without_override(self) -> None:
        cfg = self.base_cfg("prot")
        cfg["vm"] = "RE-Win11-Lab"
        with self.assertRaises(gt.ToolInputError):
            gt.build_guest_ttd_plan(cfg)
        rc, j = self.cli([
            "plan", "--vm", "RE-Win11-Lab", "--experiment-id", "x99", "--ttd-runtime-dir", str(self.runtime_dir),
            "--target-executable", r"C:\Windows\System32\hostname.exe", "--out", str(self.tmp / "should_not_exist"),
        ])
        self.assertEqual(rc, 2)
        self.assertEqual(j["error_code"], "protected_vm_name_refused")
        self.assertFalse((self.tmp / "should_not_exist").exists())

    def test_07_guest_lab_dir_validator_boundaries(self) -> None:
        self.assertEqual(gt.validate_guest_lab_dir(r"D:\lab\mred_ttd_exp42"), r"D:\lab\mred_ttd_exp42")
        for bad in (r"C:\lab\other", r"C:\lab\mred_ttd_..", r"C:\lab\mred_ttd_a\b", r"C:\lab\mred_ttd_has space", r"C:\lab\mred_ttd_'q", "lab\\mred_ttd_x"):
            with self.subTest(bad=bad):
                with self.assertRaises(gt.ToolInputError):
                    gt.validate_guest_lab_dir(bad)

    def test_08_ps_sq_metacharacter_injection_roundtrip_via_real_powershell(self) -> None:
        bad = "start'; Write-Output 'INJECTED_LINE'; $x = '$(whoami) | calc'"
        code = f"$val = {gt.ps_sq(bad)}; Write-Output $val"
        enc = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), bad, "single-quote escaping failed to prevent code injection")

    def test_09_ps_sq_control_chars_and_newlines_refused(self) -> None:
        for bad in ("a\nb", "a\rb", "a\tb", "a\x00b"):
            with self.assertRaises(gt.ToolInputError):
                gt.ps_sq(bad)

    def test_10_ttd_argv_launch_position_and_windows_quoting_roundtrip(self) -> None:
        args = ["arg one", 'q"uote', "trailing\\slash\\", ""]
        argv = gt.build_ttd_record_argv(r"C:\lab\mred_ttd_a\rt\TTD.exe", r"C:\Program Files\App\app.exe", args, r"C:\lab\mred_ttd_a\out", 128)
        idx = argv.index("-launch")
        self.assertEqual(argv[idx + 1:], [r"C:\Program Files\App\app.exe"] + args)
        tail = gt.command_line_from_tail(argv)
        k32 = ctypes.windll.shell32
        k32.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.c_wchar_p)
        k32.CommandLineToArgvW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
        cnt = ctypes.c_int(0)
        ptr = k32.CommandLineToArgvW(tail, ctypes.byref(cnt))
        got = [ptr[i] for i in range(cnt.value)]
        self.assertEqual(got, argv[1:])

    # 11..20 Script AST, replay sanitization, zip verifier, JSON parsing, lock/lease adapters.
    def test_11_guest_scripts_ast_parse_and_never_stop_all(self) -> None:
        gd = gt.default_guest_dir("ast1")
        rec = gt.render_guest_record_ps1(gd, r"C:\Program Files (x86)\A\app.exe", ["x&y", "a;b"], expected_ttd_sha256="a" * 64, duration_s=20, max_file_mb=64)
        self.assertIn("([string]$ttdPid)", rec)
        self.assertNotIn("-stop all", rec)
        ps1 = self.tmp / "rec.ps1"
        ps1.write_bytes(rec.encode("ascii"))
        code = ("$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile("
                + json.dumps(str(ps1)) + ",[ref]$t,[ref]$e)|Out-Null; $e.Count")
        enc = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], capture_output=True, text=True, timeout=25)
        self.assertEqual(r.stdout.strip(), "0")

    def test_12_discover_runtime_missing_required_files_refused(self) -> None:
        incomplete = self.tmp / "incomplete_rt"
        incomplete.mkdir()
        (incomplete / "TTD.exe").write_bytes(b"only exe no dlls")
        with self.assertRaises(gt.ToolInputError):
            gt.discover_portable_ttd_runtime(incomplete)
        ok = gt.discover_portable_ttd_runtime(self.runtime_dir)
        self.assertEqual(ok["file_count"], 9)
        self.assertEqual(len(ok["ttd_exe_sha256"]), 64)

    def test_13_readonly_windbg_command_sanitizer_blocks_writes_shell_and_chaining(self) -> None:
        for bad in (".shell cmd", ".writemem x", "k; .shell", "ed 0x1234 1", "r rax=5", "bp 0x1000", "k\nq", "grep"):
            with self.subTest(bad=bad):
                with self.assertRaises(gt.ToolInputError):
                    gt.validate_readonly_windbg_command(bad)
        self.assertEqual(gt.validate_readonly_windbg_command("!positions"), "!positions")
        self.assertEqual(gt.validate_readonly_windbg_command("!tt ba e 0x7ff000001000 0x100"), "!tt ba e 0x7ff000001000 0x100")
        with self.assertRaises(gt.ToolInputError):
            gt.validate_readonly_windbg_command("!tt ba e nt!SomeSymbol 0x100")

    def test_14_replay_plan_output_fields_and_small_trace_refusal(self) -> None:
        tr = self.tmp / "sample_trace.run"
        tr.write_bytes(b"TTD\x00TRACE_CONTENT_" + b"A" * 4096)
        doc = gt.build_host_ttd_replay_plan(tr, command_text="!positions")
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["windbg_donor_argv_plan"][1], "-z")
        self.assertEqual(doc["windbg_tool_mcp_sequence"][0]["tool_name"], "ttd_open")
        self.assertEqual(doc["windbg_tool_mcp_sequence"][1]["tool_name"], "debug_snapshot")
        tiny = self.tmp / "tiny.run"
        tiny.write_bytes(b"small")
        with self.assertRaises(gt.ToolInputError):
            gt.build_host_ttd_replay_plan(tiny)

    def test_15_zip_extract_verify_positive_binary_and_wrong_zip_sha(self) -> None:
        d = self.tmp / "ztest"
        d.mkdir()
        blob = bytes(i % 256 for i in range(20000))  # non-UTF8 binary
        run_file = d / "app01.run"
        run_file.write_bytes(blob)
        zp = d / "trace_package.zip"
        with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(run_file, arcname="app01.run")
        rep = {
            "trace_guest_path": r"C:\lab\mred_ttd_x\out\app01.run",
            "trace_bytes": len(blob), "trace_sha256": hashlib.sha256(blob).hexdigest(),
            "trace_first16_hex": blob[:16].hex(),
            "zip_sha256": gt.stream_sha256(zp), "guest_hostname": "SIM-GUEST",
        }
        out1 = gt.extract_and_verify_trace_zip(zp, self.tmp / "zout_ok", rep, expected_guest_hostname="sim-guest")
        self.assertTrue(out1["ok"], msg=str(out1["reasons"]))
        self.assertEqual(out1["trace_sha256"], rep["trace_sha256"])
        bad_rep = dict(rep, zip_sha256="0" * 64)
        out2 = gt.extract_and_verify_trace_zip(zp, self.tmp / "zout_bad", bad_rep)
        self.assertFalse(out2["ok"])

    def test_16_zip_same_size_corrupt_inner_payload_caught_by_uncompressed_sha(self) -> None:
        d = self.tmp / "zcorrupt"
        d.mkdir()
        orig = b"A" * 5000
        wrong = b"B" * 5000  # identical length, different SHA
        zp = d / "trace_package.zip"
        with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("app01.run", wrong)
        rep = {
            "trace_guest_path": r"C:\lab\mred_ttd_x\out\app01.run",
            "trace_bytes": len(orig), "trace_sha256": hashlib.sha256(orig).hexdigest(),
            "trace_first16_hex": orig[:16].hex(), "zip_sha256": gt.stream_sha256(zp), "guest_hostname": "G",
        }
        res = gt.extract_and_verify_trace_zip(zp, self.tmp / "zout_c", rep)
        self.assertFalse(res["ok"])
        self.assertTrue(any("SHA-256" in r for r in res["reasons"]))

    def test_17_zip_multiple_members_and_traversal_member_refused_without_outside_writes(self) -> None:
        d = self.tmp / "zmulti"
        d.mkdir()
        zp = d / "m.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("app01.run", b"A" * 1000)
            zf.writestr("extra.run", b"B" * 100)
        rep = {
            "trace_guest_path": r"C:\lab\mred_ttd_x\out\app01.run", "trace_bytes": 1000,
            "trace_sha256": hashlib.sha256(b"A" * 1000).hexdigest(), "trace_first16_hex": (b"A" * 16).hex(),
            "zip_sha256": gt.stream_sha256(zp),
        }
        res1 = gt.extract_and_verify_trace_zip(zp, self.tmp / "zm_out", rep)
        self.assertFalse(res1["ok"])

        zp2 = d / "trav.zip"
        with zipfile.ZipFile(zp2, "w") as zf:
            zf.writestr("../evil.run", b"Z" * 1000)
        rep2 = dict(rep, zip_sha256=gt.stream_sha256(zp2))
        dest2 = self.tmp / "ztrav_dest"
        res2 = gt.extract_and_verify_trace_zip(zp2, dest2, rep2)
        self.assertFalse(res2["ok"])
        self.assertFalse((self.tmp / "evil.run").exists())

    def test_18_marker_parser_and_invoke_envelope_strictness(self) -> None:
        text = "some PS log\n" + gt.TTD_MARK_BEGIN + "\n{\"a\": {\"b\": [1,2,3]}}\n" + gt.TTD_MARK_END + "\nafter\n"
        obj = gt.extract_between_markers(text, gt.TTD_MARK_BEGIN, gt.TTD_MARK_END)
        self.assertEqual(obj["a"]["b"], [1, 2, 3])
        with self.assertRaises(gt.GuestStageFailure):
            gt.extract_between_markers("no markers", gt.TTD_MARK_BEGIN, gt.TTD_MARK_END)
        with self.assertRaises(gt.GuestBridgeTimeoutError):
            gt.parse_invoke_guest_json_envelope({"timed_out": True, "returncode": -98}, "x")
        with self.assertRaises(gt.GuestStageFailure):
            gt.parse_invoke_guest_json_envelope({"returncode": 1, "json": {"status": "fail", "exitCode": 1, "hadErrors": False}}, "x")

    def test_19_runner_forbids_no_lock_and_lease_manager_guards(self) -> None:
        with self.assertRaises(gt.ToolInputError) as cm:
            gt.run_invoke_re_guest_subprocess(
                self.tmp / "nonexistent_runner.py", ["--no-lock"], cwd_dir=self.tmp,
                log_dir=self.tmp / "rlog", tag="t", timeout_s=5,
            )
        self.assertEqual(cm.exception.error_code, "no_lock_forbidden")
        with self.assertRaises(gt.ToolInputError):
            gt.CaseMemoryLeaseManager(self.tmp / "not-coordination-case")

    def test_20_real_case_memory_lease_adapter_roundtrip_temp_db(self) -> None:
        # Instantiate by temporarily placing re_memory.py path override on instance for isolated temp test script.
        case_dir = self.tmp / "mini-red-coordination"
        case_dir.mkdir()
        lm = gt.CaseMemoryLeaseManager(case_dir, python_exe=sys.executable, allowed_case_root=self.tmp)
        lm.script = RE_MEMORY_PATH
        tok = lm.acquire("MredDisp-TtdBridgeLease", "unit-owner", 600)
        self.assertTrue(len(tok) >= 16)
        self.assertTrue(lm.release("MredDisp-TtdBridgeLease", "unit-owner", tok))

    # 21..36 Full end-to-end simulated guest transport integration and failure scenarios.
    def test_21_integration_normal_full_pull_sha_and_guest_cleanup_pass(self) -> None:
        cfg = self.base_cfg("int_ok")
        lm = gt.FakeLeaseManager()
        rc, doc, lm = self.run_sim(cfg, {"mode": "normal"}, lm_explicit=lm)
        self.assertEqual(rc, 0, msg=str(doc.get("primary_error")))
        self.assertEqual(doc["status"], "pass")
        self.assertTrue(doc["trace_verified"])
        self.assertTrue(doc["lease_released"])
        self.assertFalse(doc["guest_artifacts_retained"])
        self.assertEqual(lm.leases, {})
        tp = Path(doc["trace_verify"]["trace_host_path"])
        self.assertTrue(tp.is_file())
        self.assertEqual(gt.stream_sha256(tp), doc["trace_verify"]["trace_sha256"])
        self.assertEqual(doc["guest_report"]["old_stale_run_files_ignored"], 1)
        self.assertTrue(doc["replay_plan"]["windbg_tool_mcp_sequence"][0]["tool_name"] == "ttd_open")
        # Verify remote fake guest staging dir was cleaned (mapped under self.groot).
        drive_part = self.groot / "C"
        leftovers = [p for p in drive_part.rglob("mred_ttd_*") if p.is_dir()] if drive_part.is_dir() else []
        self.assertEqual(leftovers, [])
        vr_rc, vr_doc = self.cli(["verify-receipt", doc["receipt_path"]])
        self.assertEqual(vr_rc, 0, msg=str(vr_doc))

    def test_22_integration_keep_guest_files_flag_retains_remote_dir_but_cleans_lease(self) -> None:
        cfg = self.base_cfg("keep")
        cfg["keep_guest_files"] = True
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal"})
        self.assertEqual(rc, 0)
        self.assertEqual(doc["status"], "pass")
        self.assertTrue(doc["guest_artifacts_retained"])
        remote_dir = self.groot / "C" / "lab" / Path(cfg["guest_dir"]).name
        self.assertTrue(remote_dir.is_dir())
        self.assertTrue(doc["lease_released"])

    def test_23_integration_wrong_guest_hostname_refused_before_recording_and_cleans(self) -> None:
        cfg = self.base_cfg("wrong_guest")
        cfg["expect_guest_hostname"] = "EXPECTED_GUEST_NAME"
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal", "guest_hostname": "WRONG_MACHINE"})
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertFalse(doc["trace_verified"])
        labels_run = [s["label"] for s in doc["steps"]]
        self.assertNotIn("record_ttd_in_guest", labels_run)
        self.assertTrue(doc["lease_released"])

    def test_24_integration_tamper_after_put_caught_by_guest_sha_recheck(self) -> None:
        cfg = self.base_cfg("tamper")
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal", "tamper_after_put": True})
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertFalse(doc["trace_verified"])
        labels_run = [s["label"] for s in doc["steps"]]
        self.assertIn("verify_runtime_hashes_in_guest", labels_run)
        self.assertNotIn("record_ttd_in_guest", labels_run)
        self.assertTrue(doc["lease_released"])

    def test_25_integration_stale_only_run_refused_never_counts_preexisting_run(self) -> None:
        cfg = self.base_cfg("stale")
        rc, doc, _ = self.run_sim(cfg, {"mode": "stale_only"})
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertFalse(doc["trace_verified"])
        self.assertIsNotNone(doc["guest_report"])
        self.assertEqual(doc["guest_report"]["stage"], "no_new_run_file_created")
        # Recording was attempted so remote dir retained conservatively to avoid deleting open handles.
        self.assertTrue(doc["guest_artifacts_retained"])
        self.assertTrue(doc["lease_released"])

    def test_26_integration_ttd_hash_mismatch_report_captured_even_when_invoke_exit_nonzero(self) -> None:
        cfg = self.base_cfg("hashmis")
        rc, doc, _ = self.run_sim(cfg, {"mode": "hash_mismatch"})
        self.assertEqual(rc, 1)
        self.assertFalse(doc["trace_verified"])
        self.assertEqual(doc["guest_report"].get("stage"), "ttd_sha_mismatch")
        self.assertTrue(doc["lease_released"])

    def test_27_integration_corrupted_inner_zip_or_transport_zip_fails_verification(self) -> None:
        for mode in ("corrupt_zip_payload", "corrupt_zip_transport"):
            with self.subTest(mode=mode):
                cfg = self.base_cfg(mode)
                rc, doc, _ = self.run_sim(cfg, {"mode": mode})
                self.assertEqual(rc, 1)
                self.assertEqual(doc["status"], "fail")
                self.assertFalse(doc["trace_verified"])
                self.assertIsNone(doc["replay_plan"])
                self.assertTrue(doc["lease_released"])

    def test_28_integration_output_truncated_flag_refused(self) -> None:
        cfg = self.base_cfg("trunc")
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal", "force_truncate": True})
        self.assertEqual(rc, 1)
        self.assertFalse(doc["trace_verified"])
        self.assertIn("truncated", doc["primary_error"]["message"].lower())
        self.assertTrue(doc["lease_released"])

    def test_29_integration_pull_failure_retains_remote_trace_for_recovery_and_releases_lease(self) -> None:
        cfg = self.base_cfg("pullfail")
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal", "get_fails": True})
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertFalse(doc["trace_verified"])
        # Pull failed after successful record: preserve guest trace zip for operator recovery rather than deleting only copy!
        remote_zip = self.groot / "C" / "lab" / Path(cfg["guest_dir"]).name / "trace_package.zip"
        self.assertTrue(remote_zip.is_file(), "guest trace zip must be retained when host pull failed")
        self.assertTrue(doc["guest_artifacts_retained"])
        self.assertTrue(doc["lease_released"])

    def test_30_integration_timeout_kills_runner_and_grandchild_and_releases_lease(self) -> None:
        cfg = self.base_cfg("hang")
        cfg["runner_timeout_s"] = 6  # outer host runner kill ceiling at 6s while guest fake sleeps 120s
        pidfile = self.tmp / "grandchild_pid.txt"
        lm = gt.FakeLeaseManager()
        t0 = time.monotonic()
        with mock.patch.dict(os.environ, {
            "MRED_FAKE_GUEST_ROOT": str(self.groot),
            "MRED_FAKE_SCENARIO_FILE": str(self.scen_file),
            "MRED_FAKE_GRANDCHILD_PIDFILE": str(pidfile),
        }):
            self.set_scen({"mode": "hang_timeout"})
            rc, doc = gt.run_guest_ttd(cfg, invoke_runner=self.fake_runner, lease_mgr=lm, python_exe=sys.executable)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 30.0, msg=f"timeout kill took too long: {elapsed}s")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertFalse(doc["trace_verified"])
        self.assertTrue(doc["guest_artifacts_retained"], "timed-out guest dir must be retained rather than deleted with open handles")
        self.assertTrue(doc["lease_released"])
        self.assertEqual(lm.leases, {})
        self.assertTrue(pidfile.is_file(), "grandchild PID file should have been written before timeout")
        gpid = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not pid_is_dead(gpid):
            time.sleep(0.3)
        self.assertTrue(pid_is_dead(gpid), f"grandchild sleep PID {gpid} still alive after taskkill /T tree kill")

    def test_31_runner_never_passes_no_lock_or_retry_timeouts_in_any_integration_case(self) -> None:
        cfg_ok = self.base_cfg("nolock_ok")
        _, doc_ok, _ = self.run_sim(cfg_ok, {"mode": "normal"})
        cfg_t = self.base_cfg("nolock_hang")
        cfg_t["runner_timeout_s"] = 5
        _, doc_t, _ = self.run_sim(cfg_t, {"mode": "hang_timeout"})
        for doc in (doc_ok, doc_t):
            for st in doc["steps"]:
                joined = " ".join(st["extra_args"])
                self.assertNotIn("--no-lock", joined)
                self.assertNotIn("--retry-timeouts", joined)

    def test_32_verify_receipt_cli_detects_tampered_trace_or_manifest(self) -> None:
        cfg = self.base_cfg("verif")
        rc, doc, _ = self.run_sim(cfg, {"mode": "normal"})
        self.assertEqual(rc, 0)
        self.assertEqual(self.cli(["verify-receipt", doc["receipt_path"]])[0], 0)
        tp = Path(doc["trace_verify"]["trace_host_path"])
        orig = tp.read_bytes()
        tp.write_bytes(orig[:-1] + bytes([orig[-1] ^ 0xFF]))
        rc_v, obj_v = self.cli(["verify-receipt", doc["receipt_path"]])
        self.assertEqual(rc_v, 1)
        self.assertEqual(obj_v["status"], "fail")

    def test_33_run_guest_cli_requires_explicit_execute_and_lease_case_flags_before_work(self) -> None:
        out_parent = self.tmp / "run_cli_no_out"
        common = [
            "--vm", "SimGuestX", "--experiment-id", "cli1", "--ttd-runtime-dir", str(self.runtime_dir),
            "--target-executable", r"C:\Windows\System32\hostname.exe", "--out", str(out_parent),
        ]
        rc1, j1 = self.cli(["run-guest"] + common)
        self.assertEqual(rc1, 2)
        self.assertEqual(j1["error_code"], "execute_guest_flag_required")
        rc2, j2 = self.cli(["run-guest"] + common + ["--execute-guest"])
        self.assertEqual(rc2, 2)
        self.assertEqual(j2["error_code"], "lease_case_dir_required")
        self.assertFalse(out_parent.exists())

    def test_34_pure_plan_never_creates_host_c_lab_or_out_dirs(self) -> None:
        cfg = self.base_cfg("no_host_c_lab")
        out_p = Path(cfg["out_parent"])
        doc = gt.build_guest_ttd_plan(cfg)
        self.assertEqual(doc["status"], "pass")
        self.assertFalse(out_p.exists())
        # Remote guest dir string present in plan strings only:
        self.assertEqual(cfg["guest_dir"], doc["guest_dir_remote_only_never_host_c_lab"])

    def test_35_duration_and_max_file_bounds_enforced(self) -> None:
        cfg1 = self.base_cfg("dur")
        cfg1["duration_s"] = 2
        with self.assertRaises(gt.ToolInputError):
            gt.build_guest_ttd_plan(cfg1)
        cfg2 = self.base_cfg("mf")
        cfg2["max_file_mb"] = 0
        with self.assertRaises(gt.ToolInputError):
            gt.build_guest_ttd_plan(cfg2)
        cfg3 = self.base_cfg("dur_bool")
        cfg3["duration_s"] = True
        with self.assertRaises(gt.ToolInputError):
            gt.build_guest_ttd_plan(cfg3)

    def test_36_target_arguments_preserving_metacharacters_in_script_without_breaking_grammar(self) -> None:
        args = ["plain", "with space", 'quote"dbl', "single'apos", "semi;pipe|amp&", "$dollar_backtick`"]
        ps = gt.render_guest_record_ps1(gt.default_guest_dir("argtest"), r"C:\tools\my app.exe", args, expected_ttd_sha256="c" * 64)
        self.assertTrue(all(ord(c) < 128 for c in ps))
        # Extract rendered $TargetArgs array by evaluating it inside pure PowerShell variable print (never running TTD).
        arr_line = next(ln for ln in ps.splitlines() if ln.startswith("$TargetArgs = "))
        code = arr_line + "\n" + "foreach ($a in $TargetArgs) { Write-Output ('<ARG>' + $a) }"
        enc = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], capture_output=True, text=True, timeout=20)
        got = [ln[len("<ARG>"):] for ln in r.stdout.splitlines() if ln.startswith("<ARG>")]
        self.assertEqual(got, args)


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed: list[str] = []

    def startTest(self, test):  # noqa: N802
        self.executed.append(test.id())
        super().startTest(test)


class RecordingRunner(unittest.TextTestRunner):
    resultclass = RecordingResult


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredGuestTtdTests)
    runner = RecordingRunner(stream=__import__("io").StringIO(), verbosity=1)
    result = runner.run(suite)
    failures = []
    for test, tb in list(result.failures) + list(result.errors):
        last = tb.strip().splitlines()[-1][:340] if tb.strip() else "failure"
        failures.append({"test": test.id(), "summary": last})
    count = len(result.executed)
    failed_n = len(failures) + len(result.skipped)
    passed_n = count - failed_n
    ok = result.wasSuccessful() and failed_n == 0 and len(result.skipped) == 0 and count >= 36 and passed_n == count
    summary = {
        "status": "pass" if ok else "fail", "ok": bool(ok),
        "count": count, "passed": passed_n, "failed": int(failed_n), "skipped": len(result.skipped),
        "failures": failures, "tests": result.executed,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
