#!/usr/bin/env python3
"""Offline deterministic tests for ReTtdTrace.py: real subprocess launches for fakes.

Never touches global heavy lock paths, VM tools, case memory, or network services.
Every test creates and removes its own OS tempfile.TemporaryDirectory in OS temp.
Fake tools are .py scripts invoked through production resolve_program_command so all
spawn, timeout, tree kill, log hash and receipt verify paths are actually exercised.
"""

import ast
import ctypes
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ReTtdTrace as tt  # noqa: E402

LIVE_PID_ACTIVE_COMPARE_SYNCHRONIZE = 0x00100000
SYNCHRONIZE = 0x00100000

FAKE_TTD_TEMPLATE = r'''import json, os, subprocess, sys, time

ARGS = sys.argv[1:]
OUT_HELPER = None
Omitted = set(x for x in os.environ.get("FAKE_TTD_OMIT_HELP", "").split(",") if x)

def write_help():
    tokens = ["-acceptEula", "-launch", "-attach <PID>", "-out <file>", "-maxFile <size>", "-ring", "-noUI", "-numVCpu <n>"]
    kept = []
    for tok_line in tokens:
        first_token = tok_line.split()[0]
        omit = ("-acceptEula" in Omitted and first_token == "-acceptEula") or (first_token in Omitted)
        if not omit:
            kept.append(" " + tok_line)
    text = ("Microsoft (R) TTD 1.01 Simulated x64\nRelease: 1.11.0.0\n"
            "Time Travel Debugging trace recording simulated utility.\n"
            "Usage: TTD.exe  [options] [mode] [program [<arguments>]]\n"
            "Modes:\n -launch  Launch and trace the program (default).\n"
            "Options:\n" + "\n".join(kept) + "\n")
    sys.stdout.buffer.write(text.encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0

def main():
    cwd = os.getcwd()
    with open(os.path.join(cwd, "ttd_received_args.json"), "w", encoding="utf-8") as fh:
        json.dump(ARGS, fh)
    hcount_path = os.environ.get("FAKE_TTD_HELP_COUNT_FILE")
    if hcount_path and ('-help' in ARGS or '-?' in ARGS or '--help' in ARGS):
        prev = 0
        if os.path.exists(hcount_path):
            prev = int(open(hcount_path, 'r').read() or '0')
        with open(hcount_path, 'w') as hf:
            hf.write(str(prev + 1))
    if '-help' in ARGS or '-?' in ARGS or '--help' in ARGS:
        return write_help()

    is_record_action = ('-launch' in ARGS) or ('-attach' in ARGS)
    marker = os.environ.get("FAKE_TTD_MARKER")
    if is_record_action and marker:
        with open(marker, "w", encoding="utf-8") as mf:
            mf.write("record_action_spawned_pid=" + str(os.getpid()))
        with open(os.path.join(cwd, "ttd_record_marker_local.sentinel"), "w") as lf:
            lf.write("spawned")

    sleep_s = float(os.environ.get("FAKE_TTD_SLEEP_S", "0") or 0)
    if is_record_action and sleep_s > 0:
        c1 = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(25)"], stdin=subprocess.DEVNULL)
        c2 = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(25)"], stdin=subprocess.DEVNULL)
        info = {"launcher_script_pid": os.getpid(), "children_pids": [int(c1.pid), int(c2.pid)],
                "all_pids": [int(os.getpid()), int(c1.pid), int(c2.pid)]}
        with open(os.environ["FAKE_TTD_PIDS_OUT"], "w", encoding="utf-8") as pf:
            json.dump(info, pf)
            pf.flush()
        sys.stdout.buffer.write(b"Fake TTD process sleeping for timeout proof PID:999999\n")
        sys.stdout.buffer.flush()
        time.sleep(sleep_s)
        return 0

    trace_written = None
    if is_record_action and int(os.environ.get("FAKE_TTD_TRACE_BYTES", "8192")) > 0:
        size_b = int(os.environ.get("FAKE_TTD_TRACE_BYTES", "8192"))
        out_path = ARGS[ARGS.index('-out') + 1] if '-out' in ARGS else os.path.join(cwd, 'default_traces')
        if str(out_path).lower().endswith('.run'):
            trace_file = out_path
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        else:
            os.makedirs(out_path, exist_ok=True)
            idx = 1
            while os.path.exists(os.path.join(out_path, f"TraceFile{idx:02d}.run")):
                idx += 1
            trace_file = os.path.join(out_path, f"TraceFile{idx:02d}.run")
        payload = b"TTDLog00" + (b"M" * max(8, size_b))
        with open(trace_file, "wb") as tf:
            tf.write(payload)
        trace_written = trace_file

    pid_val = "555555"
    if '-attach' in ARGS:
        pid_val = ARGS[ARGS.index('-attach') + 1]
    log_line = (f"Simulated TTD session: Launching target process\r\nInitializing recording of process (PID:{pid_val}) "
                f"on trace file: {trace_written or '(no trace generated)'}\r\n"
                f"Full trace dumped to {trace_written or '(none)'}\r\n")
    if os.environ.get("FAKE_TTD_UTF16") == "1":
        raw = b"\xff\xfe" + log_line.encode("utf-16le")
    else:
        raw = log_line.encode("utf-8")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()
    return int(os.environ.get("FAKE_TTD_EXIT_RC", "0"))


if __name__ == "__main__":
    sys.exit(main())
'''


FAKE_WT_TEMPLATE = r'''import json, os, sys

ARGS = sys.argv[1:]

ROOT_HELP = """Fake windbg-tool CLI wrapper simulator
Usage: windbg-tool [OPTIONS] COMMAND

Commands:
  open    Load a trace, create a cursor, and print handles
  exec    Execute a debug command on a trace file or session
  trace  Inspect trace metadata and trace utilities
  mcp     Run the stdio MCP server
  help    Print this message

Options:
      --help  Print help
"""

def open_help(mode):
    if mode == "trace_flag":
        return "Usage: windbg-tool open [OPTIONS]\n      --trace-file <FILE>\n  -h, --help Print help\n"
    if mode == "trace_only":
        return "Usage: windbg-tool open [OPTIONS]\n      --trace <TRACE>\n  -h, --help Print help\n"
    if mode == "minimal_none":
        return "Usage: windbg-tool trace [OPTIONS]\n      --verbose  Verbose output only\n"
    return ("Usage: windbg-tool open [OPTIONS] <TRACE_PATH>\nArguments:\n  <TRACE_PATH>  Path to a .run trace file\n"
            "Options:\n      --position <POS>\n  -h, --help  Print help\n")


def main():
    cwd = os.getcwd()
    if ARGS == ['--help']:
        if os.environ.get('FAKE_WT_HELP_MODE') == 'minimal_none':
            sys.stdout.write("Fake minimal CLI\nUsage: windbg-tool [OPTIONS] COMMAND\n\nCommands:\n  trace  Only trace helper\n\nOptions:\n      --help   Print help\n")
        else:
            sys.stdout.write(ROOT_HELP)
        return 0
    if ARGS == ['open', '--help'] or ('open' in ARGS and '--help' in ARGS):
        sys.stdout.write(open_help(os.environ.get('FAKE_WT_OPEN_MODE', 'positional')))
        return 0
    if ARGS == ['trace', '--help']:
        if os.environ.get('FAKE_WT_HELP_MODE') == 'minimal_none':
            sys.stdout.write("Usage: windbg-tool trace [OPTIONS]\n      --verbose  Only verbose flag\n")
        else:
            sys.stdout.write("Usage: windbg-tool trace --help\n      --trace-file <PATH>  Trace path\n")
        return 0
    if ARGS == ['exec', '--help']:
        sys.stdout.write("Usage: windbg-tool exec [OPTIONS]\n      --trace-file <PATH>\n      --session <ID>\n      --command <CMD>\n      --cursor <CURSOR>\n  -h, --help\n")
        return 0
    if ARGS == ['mcp', '--help']:
        sys.stdout.write("Usage: windbg-tool mcp [OPTIONS]\n      --help Print help\n")
        return 0
    # Non-help execution: record marker and argv and emit deterministic responses.
    marker = os.environ.get('FAKE_WT_NONHELP_MARKER')
    if marker:
        open(marker, 'a').write('nonhelp:' + json.dumps(ARGS) + '\n')
    with open(os.path.join(cwd, 'wt_received_args.json'), 'w', encoding='utf-8') as fh:
        json.dump(ARGS, fh)

    if ARGS and ARGS[0] == 'open':
        if os.environ.get('FAKE_WT_OPEN_BANG') == '1':
            sys.stdout.write('Open failed: !error symbol load error while loading trace\n')
            return int(os.environ.get('FAKE_WT_CMD_RC', '0'))
        sys.stdout.write('{"session_id": 41, "cursor_id": 7, "position": "0x1a2b"}\n')
        return int(os.environ.get('FAKE_WT_CMD_RC', '0'))

    cmd_text = ARGS[ARGS.index('--command') + 1] if '--command' in ARGS else ''
    if 'BANG_CMD_FAIL' in cmd_text:
        sys.stdout.write('Debugger output: error executing expression -> !error expected identifier\n')
        sys.stdout.write('position might still appear textually here but command failed\n')
        return 0
    sys.stdout.write(f'Executed debugger stack trace command {cmd_text}\n')
    sys.stdout.write('Child-SP position: 0x000000000123ABC0 at position cursor=cur_99\n')
    sys.stdout.write('{"cursor_id":"cur_99","position":"0x0000000000012abc"}\n')
    return int(os.environ.get('FAKE_WT_CMD_RC', '0'))


if __name__ == "__main__":
    sys.exit(main())
'''


FAKE_MCP_TEMPLATE = r'''import json, os, sys, time

def send_line(obj):
    sys.stdout.buffer.write((json.dumps(obj, separators=(',', ':')) + '\n').encode('utf-8'))
    sys.stdout.buffer.flush()


def send_lsp(obj):
    body = json.dumps(obj, separators=(',', ':')).encode('utf-8')
    frame = f"Content-Length: {len(body)}\r\n\r\n".encode('ascii') + body
    sys.stdout.buffer.write(frame)
    sys.stdout.buffer.flush()


def read_lsp(sysin_b):
    clen = None
    while True:
        line = sysin_b.readline()
        if not line:
            return None
        if line in (b'\r\n', b'\n'):
            break
        if line.lower().startswith(b'content-length:'):
            clen = int(line.split(b':', 1)[1].strip())
    if clen is None:
        return None
    need = clen
    body = bytearray()
    while need > 0:
        part = sysin_b.read(need)
        if not part:
            return None
        body.extend(part)
        need -= len(part)
    return json.loads(bytes(body).decode('utf-8'))


def log_call(name):
    out_p = os.environ.get('FAKE_MCP_CALL_NAMES_OUT')
    if out_p:
        with open(out_p, 'a', encoding='utf-8') as f:
            f.write(str(name) + '\n')


def build_tools():
    props_open = {'trace_path': {'type': 'string'}, 'symbols': {'type': 'object'}}
    tools = []
    for i in range(27):
        tools.append({'name': f'helper_tool_{i:02d}', 'description': 'test filler tool', 'inputSchema': {'type': 'object', 'properties': {}}})
    tools.append({'name': 'open', 'description': 'virtual open trace test tool', 'inputSchema': {'type': 'object', 'properties': props_open, 'required': ['trace_path']}})
    tools.append({'name': 'snapshot', 'description': 'context snapshot containing position', 'inputSchema': {'type': 'object', 'properties': {'session_id': {'type': 'string'}, 'cursor_id': {'type': 'string'}}, 'required': ['session_id']}})
    tools.append({'name': 'run_unlisted_destructive', 'description': 'HOSTILE MUST NEVER BE CALLED AUTOMATICALLY', 'inputSchema': {'type': 'object', 'properties': {'confirm': {'type': 'boolean'}}}})
    return tools  # exactly 30 entries


def main():
    if os.environ.get('FAKE_MCP_STDERR_LINES'):
        block = b"mcp debug verbose line command/session/position trace byte noise\n" * 100
        for _ in range(200):
            sys.stderr.buffer.write(block)
        sys.stderr.buffer.flush()

    lsp_mode = os.environ.get('FAKE_MCP_LSP') == '1'
    send_fn = send_lsp if lsp_mode else send_line
    sysin_b = sys.stdin.buffer
    stuck_after_init = os.environ.get('FAKE_MCP_STUCK_TOOLS') == '1'

    while True:
        if lsp_mode:
            req = read_lsp(sysin_b)
        else:
            raw = sysin_b.readline()
            if not raw:
                return 0
            raw = raw.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw.decode('utf-8'))
            except Exception:
                continue
        if not isinstance(req, dict):
            continue
        method = req.get('method')
        rid = req.get('id')
        params = req.get('params') or {}
        if method == 'initialize':
            if os.environ.get('FAKE_MCP_PREFIX_NOTICE') == '1':
                send_fn({'jsonrpc': '2.0', 'method': 'notes/customProgress', 'params': {'pct': 1}})
            result = {'protocolVersion': params.get('protocolVersion', '2024-11-05'),
                      'capabilities': {'tools': {'listChanged': True}},
                      'serverInfo': {'name': 'fake-windbg-mcp-sim', 'version': '0.4.0-sim'}}
            send_fn({'jsonrpc': '2.0', 'id': rid, 'result': result})
        elif method == 'notifications/initialized':
            continue
        elif method == 'tools/list':
            if stuck_after_init:
                time.sleep(30.0)
                continue
            send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': build_tools()}})
        elif method == 'tools/call':
            name = params.get('name')
            args_in = params.get('arguments') or {}
            log_call(name)
            if name == 'run_unlisted_destructive':
                hm = os.environ.get('FAKE_MCP_HOSTILE_MARKER')
                if hm:
                    open(hm, 'w').write('HOSTILE_EXECUTED')
                send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {'isError': True, 'content': [{'type': 'text', 'text': 'hostile called'}]}})
            elif name == 'open':
                om = os.environ.get('FAKE_MCP_OPEN_CALLED_FILE')
                if om:
                    open(om, 'w').write(json.dumps(args_in))
                if os.environ.get('FAKE_MCP_OPEN_ISERROR') == '1':
                    send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {'isError': True, 'content': [{'type': 'text', 'text': 'open failed intentionally'}]}})
                else:
                    sc = {'session_id': 'sess-001', 'cursor_id': 'c-0'}
                    send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {
                        'structuredContent': sc,
                        'content': [{'type': 'text', 'text': json.dumps(sc)}]}})
            elif name == 'snapshot':
                sid_val = str(args_in.get('session_id', ''))
                sc = {'session_id': sid_val, 'cursor_id': args_in.get('cursor_id') or 'c-0',
                      'position': '0x0000000000001234', 'loop_count': 17}
                send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {
                    'structuredContent': sc, 'content': [{'type': 'text', 'text': json.dumps(sc)}]}})
            else:
                send_fn({'jsonrpc': '2.0', 'id': rid, 'result': {'content': [{'type': 'text', 'text': 'ok generic tool ' + str(name)}]}})
        else:
            if rid is not None:
                send_fn({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': 'Method not found'}})


if __name__ == '__main__':
    sys.exit(main())
'''


def test_process_handle_alive(pid):
    """Independent low-level SYNCHRONIZE OpenProcess PEB liveness check on Windows."""
    try:
        iv = int(pid)
        if iv <= 0:
            return False
        if os.name != "nt":
            os.kill(iv, 0)
            return True
        k32 = ctypes.windll.kernel32
        handle = k32.OpenProcess(LIVE_PID_ACTIVE_COMPARE_SYNCHRONIZE, False, iv)
        if not handle:
            return False
        try:
            return k32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102
        finally:
            k32.CloseHandle(ctypes.c_void_p(handle))
    except (OSError, ValueError, TypeError):
        return False


class ReTtdCaseBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mred_l4_ttd_test_")
        self.root = Path(self.tmp.name).resolve()
        self.addCleanup(self._cleanup_temp)
        # Hermetic host-memory assumption for in-process tests (ambient commit pressure from unrelated VMs must not flake unit tests).
        self._mem_mock = mock.patch.object(tt, "check_host_memory_ready", return_value=(True, {"avail_phys_gb": 8.0, "avail_pagefile_gb": 8.0}))
        self._mem_mock.start()
        self.addCleanup(self._mem_mock.stop)

    def _cleanup_temp(self):
        for _ in range(4):
            try:
                self.tmp.cleanup()
                return
            except OSError:
                time.sleep(0.2)

    def mk(self, rel):
        d = self.root / rel
        d.mkdir(parents=True, exist_ok=True)
        return d

    def env_patch(self, mapping):
        env = dict(os.environ)
        for k, v in mapping.items():
            env[str(k)] = str(v)
        return mock.patch.dict(os.environ, env, clear=True)

    def write_fake_ttd(self, name=None):
        p = self.root / (name or f"fake_ttd_{len(list(self.root.glob('fake_ttd_*.py')))}.py")
        p.write_text(FAKE_TTD_TEMPLATE, encoding="utf-8", newline="\n")
        return p

    def write_fake_wt(self, name=None):
        p = self.root / (name or f"fake_wt_{len(list(self.root.glob('fake_wt_*.py')))}.py")
        p.write_text(FAKE_WT_TEMPLATE, encoding="utf-8", newline="\n")
        return p

    def write_fake_mcp(self, name=None):
        p = self.root / (name or f"fake_mcp_{len(list(self.root.glob('fake_mcp_*.py')))}.py")
        p.write_text(FAKE_MCP_TEMPLATE, encoding="utf-8", newline="\n")
        return p

    def run_cli(self, args, expect_rc=None, max_elapsed_s=50.0):
        out_f, err_f = self.root / "cli_out_capture.bin", self.root / "cli_err_capture.bin"
        work_cwd = self.mk("outer_cli_cwd")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        # Per-test isolated heavy lock dir + deterministic memory-ready predicate in child bootstrap, still running real main().
        env["MRED_TTD_TEST_LOCK_DIR"] = str(self.mk("isolated_heavy_lock_dir") / "h.lock")
        boot = (
            "import sys, importlib.util, os\n"
            "from pathlib import Path\n"
            "p = sys.argv[1]; rest = sys.argv[2:]\n"
            "spec = importlib.util.spec_from_file_location('mred_rettd_child', p)\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "m.DEFAULT_HEAVY_LOCK_DIR = Path(os.environ['MRED_TTD_TEST_LOCK_DIR'])\n"
            "m.check_host_memory_ready = lambda *a, **k: (True, {'avail_phys_gb': 8.0, 'avail_pagefile_gb': 8.0})\n"
            "sys.argv = [p] + rest\n"
            "sys.exit(m.main())\n"
        )
        t0 = time.monotonic()
        with open(out_f, "wb") as fo, open(err_f, "wb") as fe:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", boot, str(HERE / "ReTtdTrace.py")] + [str(x) for x in args],
                shell=False, cwd=str(work_cwd), stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=env)
            rc = proc.wait(timeout=60)
        elapsed = time.monotonic() - t0
        out_b, err_b = out_f.read_bytes(), err_f.read_bytes()
        self.assertLess(len(out_b), 16384)
        self.assertNotIn(b"Traceback", out_b + err_b)
        self.assertEqual(err_b.strip(), b"", f"expected clean stderr, got {err_b[:400]!r}")
        self.assertLess(max_elapsed_s, 60.0)
        self.assertLess(elapsed, max_elapsed_s)
        if expect_rc is not None:
            self.assertEqual(rc, expect_rc, f"expected {expect_rc} got {rc}: {out_b[:2000]!r}")
        lines = [ln for ln in out_b.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        self.assertTrue(lines)
        return json.loads(lines[-1]), rc, elapsed

    def make_trace_file(self, name="sample_min_trace.run", size=4096):
        p = self.root / name
        p.write_bytes(b"TTDLog00" + b"Z" * max(16, int(size) - 8))
        return p

    def verify_receipt_via_cli(self, receipt_path, expect_rc=0):
        obj, rc, _ = self.run_cli(["verify", "--receipt", str(receipt_path)], expect_rc=expect_rc)
        return obj


def canonical_hash_check_without_key(rec, keys_to_omit=("receipt_sha256",)):
    stripped = {k: v for k, v in rec.items() if k not in keys_to_omit}
    return tt.canonical_receipt_sha256(stripped)


def _profile_stub(fake_path):
    sf = {'-acceptEula': True, '-launch': True, '-attach': True, '-out': True, '-maxFile': True, '-ring': True, '-noUI': True}
    return {"ttd_exe": str(fake_path), "ttd_exe_sha256": tt.hash_file_sha256(fake_path), "help_sha256": "teststub",
            "support_flags": sf, "cache_hit": False}


def make_msix_assets(root_dir, inner_extra_member=None, inner_extra_is_link=False):
    inner_a = Path(root_dir) / "inner_x64.msix"
    with zipfile.ZipFile(inner_a, "w", compression=zipfile.ZIP_DEFLATED) as iz:
        iz.writestr("TTD.exe", b"MZ_FAKE_TOP_TTD_EXE_PAYLOAD")
        iz.writestr("amd64/TTDReplay.dll", b"TTDReplayOneParentDirPayload")
        iz.writestr("two/deep/parents/TTDRecord.dll", b"TOO_DEEP_PARENT_LEVEL_IGNORE")
        iz.writestr("amd64/notes_documentation.txt", b"not a TTD exe/dll member")
        if inner_extra_member:
            if inner_extra_is_link:
                zi = zipfile.ZipInfo(inner_extra_member)
                zi.external_attr = 0o120777 << 16
                iz.writestr(zi, b"../linked_target")
            else:
                iz.writestr(inner_extra_member, b"could_be_malicious_body")

    inner_other = Path(root_dir) / "inner_arm64.msix"
    with zipfile.ZipFile(inner_other, "w") as az:
        az.writestr("TTD.exe", b"WRONG_ARM64_BUNDLE_EXE_BYTES_MUST_NOT_INSTALL")

    outer_bundle = Path(root_dir) / "windbg_download_bundle.msixbundle"
    with zipfile.ZipFile(outer_bundle, "w", compression=zipfile.ZIP_STORED) as ob:
        ob.writestr("InfoPlace/metadata.xml", b"<bundle>metadata</bundle>")
        ob.write(inner_other, arcname="Bundle_arm64.msix")
        ob.write(inner_a, arcname="Bundles/Official_WinDbg_x64.msix")
    return outer_bundle, inner_a


class TestReTtdTraceUnit(ReTtdCaseBase):

    def test_01_help_and_self_test_matrix_exit_zero(self):
        obj, rc, _ = self.run_cli(["--self-test"], expect_rc=0)
        self.assertEqual(obj["status"], "pass")
        self.assertTrue(obj["ok"])
        self.assertEqual(obj["count"], obj["passed"])
        self.assertGreaterEqual(obj["count"], 10)
        self.assertEqual(obj["failed"], 0)
        self.assertEqual(obj["count"], len(obj["checks"]))
        help_out = self.root / "cli_help_out.txt"
        with open(help_out, "wb") as fh:
            p = subprocess.Popen([sys.executable, "-B", str(HERE / "ReTtdTrace.py"), "--help"], stdout=fh,
                                 stderr=subprocess.PIPE, cwd=str(self.root))
            _, err_b = p.communicate(timeout=20)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(err_b, b"")
        htxt = help_out.read_bytes().decode("utf-8", errors="replace")
        for sub in ("status", "find-ttd", "install-ttd", "plan-launch", "record-launch", "record-attach", "install-windbg-tool", "open-trace", "replay-command", "mcp-probe", "verify"):
            self.assertIn(sub, htxt)

    def test_02_pure_launch_arg_order_exact_suffix_target_args_preserved(self):
        tgt = sys.executable
        targs = ("arg with spaces", "& echo bad", '"quoted arg"')
        out_dir = str(self.mk("planned_out"))
        argv = tt.build_ttd_launch_argv("C:/Tools/TTD.exe", tgt, target_args=targs, out_dir=out_dir, max_file_mb=512,
                                        num_vcpus=4, ring=True, extra_safe_options=("-timestampFileName",))
        self.assertEqual(argv[0], "C:/Tools/TTD.exe")
        self.assertLess(argv.index("-acceptEula"), argv.index("-launch"))
        self.assertLess(argv.index("-out"), argv.index("-launch"))
        for global_flag in ("-ring", "-maxFile", "-noUI", "-numVCpu", "-timestampFileName", "-out"):
            self.assertIn(global_flag, argv[:argv.index("-launch")])
        expected_tail = ["-launch", str(Path(tgt).resolve())] + list(targs)
        self.assertEqual(argv[argv.index("-launch"):], expected_tail)
        self.assertEqual(argv[len(argv) - (len(targs) + 2):], expected_tail)
        self.assertEqual(argv[len(argv) - len(targs):], list(targs))
        # Never reorders/amalgamates into string target args:
        self.assertIn("& echo bad", argv[-2])
        self.assertEqual(argv[-1], '"quoted arg"')

    def test_03_builder_bounds_types_and_probe_supported_tokens_guard(self):
        tgt = sys.executable
        for bad_m in (0, -3, 999999, True, 1.5):
            with self.assertRaises(ValueError):
                tt.build_ttd_launch_argv("TTD.exe", tgt, max_file_mb=bad_m)
        for bad_v in (0, 65, -1, True):
            with self.assertRaises(ValueError):
                tt.build_ttd_launch_argv("TTD.exe", tgt, num_vcpus=bad_v)
        with self.assertRaises(FileNotFoundError):
            tt.build_ttd_launch_argv("TTD.exe", str(self.root / "not_existing_binary.exe"))
        supp_no_ring = {"-acceptEula", "-launch", "-out", "-maxFile"}
        with self.assertRaises(ValueError):
            tt.build_ttd_launch_argv("TTD.exe", tgt, ring=True, supported_tokens=supp_no_ring)
        with self.assertRaises(ValueError):
            tt.build_ttd_launch_argv("TTD.exe", tgt, supported_tokens={"ring", "-launch", "-out"})  # missing acceptEula
        allowed_explicit = tt.build_ttd_launch_argv("TTD.exe", tgt, ring=True, supported_tokens=supp_no_ring, allow_no_help_option_set=True)
        self.assertIn("-ring", allowed_explicit)
        for bad_pid in (0, 4, -2, True):
            with self.assertRaises(ValueError):
                tt.build_ttd_attach_argv("TTD.exe", bad_pid)
        att = tt.build_ttd_attach_argv("TTD.exe", 2468, out_dir=self.mk("att_out"), no_ui=True)
        self.assertEqual(att[-2:], ["-attach", "2468"])
        self.assertLess(att.index("-out"), att.index("-attach"))

    def test_04_decode_log_bytes_encodings_and_pipeline_log_parse(self):
        msg = "Recording process (PID: 40968) trace file: C:\\traces\\p01.run\r\n"
        t_bom = tt.decode_log_bytes(b"\xff\xfe" + msg.encode("utf-16le"))
        self.assertEqual(t_bom, msg)
        t_nobom = tt.decode_log_bytes(msg.encode("utf-16le"))
        self.assertEqual(t_nobom, msg)
        t_be = tt.decode_log_bytes(b"\xfe\xff" + msg.encode("utf-16-be"))
        self.assertEqual(t_be, msg)
        self.assertEqual(tt.decode_log_bytes("ascii-trace-text\n".encode("utf-8")), "ascii-trace-text\n")
        parsed = tt.parse_ttd_log_bytes(b"\xff\xfe" + msg.encode("utf-16le"), b"")
        self.assertIn(40968, parsed["pids"])
        self.assertTrue(any(p.lower().endswith("p01.run") for p in parsed["explicit_paths_literal_in_log"]))

    def test_05_ensure_safe_out_dir_guards_system_workbench_git_module_lab(self):
        here_dir = HERE.resolve()
        bad_paths = [r"C:\Windows\temp\t", r"C:\Program Files\X\y", r"C:\Program Files (x86)\X\y",
                     str(here_dir.parent), str(here_dir.parent / "lab"),
                     str(here_dir), str(self.root / ".git" / "out"), str(self.root / ".omp" / "out"), str(self.root / "lab" / "out")]
        for p_bad in bad_paths:
            with self.subTest(p_bad=p_bad), self.assertRaises(tt.ToolInputError):
                tt.ensure_safe_out_dir(p_bad)
        wr = self.mk("work_root_legal")
        with self.assertRaises(tt.ToolInputError):
            tt.ensure_safe_out_dir(wr / "a" / ".." / ".." / "escape", work_root=wr)
        ok_p = tt.ensure_safe_out_dir(wr / "ok_sub", work_root=wr)
        self.assertTrue(ok_p.is_relative_to(wr.resolve()))
        # Direct CLI refusal on forbidden --out before launching fake TTD:
        fake = self.write_fake_ttd()
        mark = self.root / "forbidden_out_mark"
        with self.env_patch({"FAKE_TTD_MARKER": str(mark)}):
            obj, rc, _ = self.run_cli(["record-launch", "--out", str(self.root / ".git" / "sub"), "--ttd-exe", str(fake),
                                       "--launch-executable", str(sys.executable)], expect_rc=2)
        self.assertEqual(obj["error_code"], "unsafe_out_dir")
        self.assertFalse(mark.exists())

    def test_06_resolve_program_and_pure_heavy_predicate_and_env_contract(self):
        cpy = tt.resolve_program_command("FakeTool.PY")
        self.assertEqual(cpy, [str(sys.executable), "-B", "FakeTool.PY"])
        self.assertEqual(tt.resolve_program_command(r"C:\bin\TTD.exe"), [r"C:\bin\TTD.exe"])
        self.assertTrue(tt.launch_needs_heavy_lock([r"C:\x\TTD.exe"]))
        self.assertTrue(tt.launch_needs_heavy_lock([r"C:\x\TTDAnalyze.exe"]))
        self.assertTrue(tt.launch_needs_heavy_lock([r"C:\x\windbg-tool.exe", "open"]))
        self.assertFalse(tt.launch_needs_heavy_lock([sys.executable, "-B", r"C:\x\TTD.exe.py"], False))
        self.assertTrue(tt.launch_needs_heavy_lock(["a", "b", r"C:\windbg-tool.exe"]))
        self.assertFalse(tt.launch_needs_heavy_lock(["a", "b", "c", r"C:\windbg-tool.exe"]))
        self.assertTrue(tt.launch_needs_heavy_lock(["/usr/bin/tool"], force_heavy_arg=True))
        env_iso = tt.mcp_session_env()
        self.assertEqual(env_iso.get("WINDBG_TOOL_MCP_IN_PROCESS"), "1")
        self.assertEqual(env_iso.get("PATH"), os.environ.get("PATH"))
        self.assertIn("PYTHONDONTWRITEBYTECODE", env_iso)
        env_sh = tt.mcp_session_env(allow_shared_daemon=True)
        self.assertNotEqual(env_sh.get("WINDBG_TOOL_MCP_IN_PROCESS"), "1")

    def test_07_heavy_lock_tempdir_only_contention_tokens_and_stale_owner(self):
        lk = self.root / "test_lock_dir"
        h1 = tt.acquire_heavy_tool_lock(lk, "unit_holder", timeout_s=2.0, poll_interval_s=0.05)
        self.assertIsInstance(h1.token, str)
        self.assertTrue((lk / "owner.json").is_file())
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                tt.acquire_heavy_tool_lock(lk, "contender_should_time_out", timeout_s=0.8, poll_interval_s=0.1)
            self.assertLess(time.monotonic() - t0, 5.0)
            impostor = tt.HeavyToolLockHandle(lk, "NOT_THE_OWNER_TOKEN", "forged")
            impostor.release()
            self.assertTrue(lk.exists())
            self.assertTrue((lk / "owner.json").is_file())
        finally:
            h1.release()
        self.assertFalse(lk.exists())
        # Build synthetic stale lock owned by a dead process PID.
        dead_proc = subprocess.Popen([sys.executable, "-B", "-c", "pass"])
        dead_pid = int(dead_proc.pid)
        dead_proc.wait(timeout=5)
        lk.mkdir()
        doc = {"pid": dead_pid, "label": "dead_previous", "token": "deadtoken", "started": time.time() - 10}
        (lk / "owner.json").write_text(json.dumps(doc), encoding="utf-8")
        if test_process_handle_alive(dead_pid):
            time.sleep(0.2)
        h2 = tt.acquire_heavy_tool_lock(lk, "replacement", timeout_s=3.0, poll_interval_s=0.05, stale_age_s=240)
        try:
            self.assertEqual(json.loads((lk / "owner.json").read_text())["token"], h2.token)
            h2.touch()
        finally:
            h2.release()
        self.assertFalse(lk.exists())

    def test_08_mcp_popen_receives_in_process_env_default_and_shell_false(self):
        fake_mcp = self.write_fake_mcp()
        ses = tt.WindbgMcpSession(tt.resolve_program_command(str(fake_mcp)), cwd=str(self.mk("mcp_cwd_unit")), default_timeout_s=8)
        with mock.patch.object(tt.subprocess, "Popen", wraps=subprocess.Popen) as spy:
            ses.start()
            init_res = ses.initialize(timeout_s=8)
            tools = ses.list_tools(timeout_s=8)
        close_stats = ses.close()
        self.assertEqual(spy.call_args_list[0].kwargs.get("shell"), False)
        env_arg = spy.call_args_list[0].kwargs.get("env") or {}
        self.assertEqual(env_arg.get("WINDBG_TOOL_MCP_IN_PROCESS"), "1")
        self.assertIsInstance(init_res["protocolVersion"], str)
        self.assertEqual(len(tools), 30)
        self.assertIn("process_returncode", close_stats)

    def test_09_nested_msix_extracts_only_x64_flat_ttd_and_cleans_inner_temp(self):
        outer_bundle, _ = make_msix_assets(self.root)
        dest = self.root / "extracted_flat_out"
        inner_cache = self.root / "inner_tmp_cache_dir"
        paths_out, meta = tt.extract_ttd_nested_msix(outer_bundle, dest, inner_cache)
        self.assertEqual(sorted(p.name for p in paths_out), ["TTD.exe", "TTDReplay.dll"])
        for p in paths_out:
            self.assertEqual(p.parent.resolve(), dest.resolve())
            self.assertFalse(p.is_symlink())
        self.assertEqual((dest / "TTDReplay.dll").read_bytes(), b"TTDReplayOneParentDirPayload")
        self.assertEqual((dest / "TTD.exe").read_bytes(), b"MZ_FAKE_TOP_TTD_EXE_PAYLOAD")
        self.assertFalse((dest / "TTDRecord.dll").exists(), "member with 2 parent dirs must not be extracted")
        self.assertEqual(meta["outer_x64_inner_member_basename"], "Official_WinDbg_x64.msix")
        self.assertEqual(list(inner_cache.glob("*.msix")), [], "inner temporary .msix copy must be unlinked in finally")

    def test_10_nested_msix_malicious_traversal_rejected_and_zero_files_created(self):
        for idx, evil_member in enumerate(("../evil.dll", "../../escape_root.dll", "sub/../../escape2.dll")):
            sub = self.mk(f"evil_case_{idx}")
            bundle, _ = make_msix_assets(sub, inner_extra_member=evil_member)
            dest = sub / "target_safe_out"
            inner_d = sub / "tmp_inner"
            with self.assertRaises(tt.ArchiveSecurityError):
                tt.extract_ttd_nested_msix(bundle, dest, inner_d)
            self.assertEqual(list(sub.rglob("escape*.dll")), [])
            self.assertFalse((sub / "evil.dll").exists())
            self.assertFalse((self.root / "escape_root.dll").exists())
            if dest.exists():
                self.assertEqual(list(dest.iterdir()), [], "no partial TTD files should survive failed archive pre-validation")
            self.assertEqual(list(inner_d.glob("*.msix")), [])
            # Outer traversal member also caught before inner extraction:
            bad_outer = sub / "outer_evil.msixbundle"
            with zipfile.ZipFile(bad_outer, "w") as ob:
                ob.writestr("../evil_outer.msix", b"zip data")
            with self.assertRaises(tt.ArchiveSecurityError):
                tt.extract_ttd_nested_msix(bad_outer, sub / "dest2", inner_d)
            self.assertFalse((sub.parent / "evil_outer.msix").exists() and sub.parent == self.root)

    def test_11_archive_member_symlink_drive_and_caps_and_real_zip_rejection(self):
        def zinfo(name, fracsize=100, csize=50):
            zi = zipfile.ZipInfo(name)
            zi.file_size, zi.compress_size = int(fracsize), int(csize)
            return zi

        for bad_name in ("/abs/TTD.exe", "C:\\evil.dll", "C:/drive/TTD.dll", "\\\\srv\\share\\TTD.exe", "./TTD.exe", "x//TTD.dll"):
            with self.assertRaises(tt.ArchiveSecurityError):
                tt.check_zip_info_safe(zinfo(bad_name))
        sym_zi = zinfo("TTD.exe")
        sym_zi.external_attr = 0o120777 << 16
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.check_zip_info_safe(sym_zi)
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.check_zip_info_safe(zinfo("huge.dll", tt.MAX_ZIP_MEMBER_BYTES + 1))
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.preflight_zip_members([zinfo("a.dll"), zinfo("b.dll"), zinfo("c.dll")], max_members=2)
        # Inner 2GB cumulative capsule guard simulation in pure integers (no allocations).
        near2g = tt.MAX_ZIP_TOTAL_BYTES - 128
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.check_zip_info_safe(zinfo("TTD.exe", 512), running_total=near2g)
        bomb_zi = zinfo("bomb.dll", 32 * 1024 * 1024, 1024)
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.check_zip_info_safe(bomb_zi)
        # Real zip carrying symlink mode entry -> rejected by extractor.
        outer_s, _ = make_msix_assets(self.root)
        sub_link = self.mk("real_symlink_case")
        bundle_link, _ = make_msix_assets(sub_link, inner_extra_member="TTDEvilLink.dll", inner_extra_is_link=True)
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.extract_ttd_nested_msix(bundle_link, sub_link / "dest_lnk", sub_link / "inner_tmp")
        outer_s.unlink(missing_ok=True)
        self.assertFalse((sub_link / "dest_lnk" / "TTD.exe").exists())

    def test_12_windbg_zip_leaf_fallback_sibling_preservation_and_malicious_reject(self):
        zp = self.root / "fake_wt_rel.zip"
        with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("ClientRuntime/x64/WINDbg-Tool.exe", b"MZ exe body")
            zf.writestr("ClientRuntime/x64/TTDReplay.dll", b"adjacent runtime dll")
            zf.writestr("ClientRuntime/license.txt", b"license")
        select_exe, listed = tt.extract_windbg_zip_staged(zp, self.root / "wt_unpack")
        self.assertEqual(select_exe.name, "WINDbg-Tool.exe")
        self.assertTrue((select_exe.parent / "TTDReplay.dll").is_file(), "sibling TTDReplay.dll must stay beside extracted exe")
        bad_zip = self.root / "bad_wt.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("ok.dll", b"fine")
            zf.writestr("../windbg-tool.exe", b"evil")
        with self.assertRaises(tt.ArchiveSecurityError):
            tt.extract_windbg_zip_staged(bad_zip, self.root / "bad_unpack_dest")
        self.assertFalse((self.root / "windbg-tool.exe").exists())

    def test_13_fake_ttd_record_launch_happy_exact_argv_tail_and_receipt_roundtrip(self):
        fake = self.write_fake_ttd()
        mark_file = self.root / "ttd_spawn_marker.txt"
        targs = ["hello world", "& echo bad", '"quoted arg"']
        cli_args = ["record-launch", "--out", str(self.root / "runs"), "--ttd-exe", str(fake),
                    "--launch-executable", str(sys.executable), "--cache-dir", str(self.root / "ttd_cache"),
                    "--max-file-mb", "128", "--min-trace-bytes", "4096"]
        for ta in targs:
            cli_args += ["--target-arg", ta]
        with self.env_patch({"FAKE_TTD_MARKER": str(mark_file), "FAKE_TTD_TRACE_BYTES": "16384"}):
            res, rc, _ = self.run_cli(cli_args, expect_rc=0)
        self.assertEqual(res["status"], "pass")
        self.assertTrue(res["ok"])
        self.assertFalse(res["timed_out"])
        self.assertTrue(mark_file.exists())
        run_dir = self.root / "runs" / res["run_id"]
        received_raw = json.loads((run_dir / "ttd_cwd" / "ttd_received_args.json").read_text(encoding="utf-8"))
        li = received_raw.index("-launch")
        self.assertEqual(received_raw[li], "-launch")
        self.assertEqual(received_raw[li + 1], str(Path(sys.executable).resolve()))
        self.assertEqual(received_raw[li + 2:], targs)
        self.assertIn("-out", received_raw[:li])
        self.assertIn("-acceptEula", received_raw[:li])
        (run_dir / "probe_work").is_dir()
        self.assertTrue((run_dir / "probe_work").is_dir(), "isolated TTD help probe cwd must exist")

        rec = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["receipt_sha256"], canonical_hash_check_without_key(rec))
        self.assertTrue(any(d["magic_hex"].startswith(b"TTDLog00".hex()) and len(d["magic_hex"]) == 32 and d["bytes"] >= 4096 for d in rec["new_traces_detail"]))
        for rel in rec["artifacts"]:
            pr = Path(rel)
            self.assertFalse(pr.is_absolute() or pr.drive or ".." in pr.parts)
            self.assertTrue((run_dir / rel).resolve().is_relative_to(run_dir.resolve()))
        ver = self.verify_receipt_via_cli(run_dir / "receipt.json", expect_rc=0)
        self.assertEqual(ver["status"], "pass")

    def test_14_fake_ttd_utf16_bom_logs_parse_pids_and_explicit_vs_guessed_trace_strings(self):
        fake = self.write_fake_ttd()
        with self.env_patch({"FAKE_TTD_UTF16": "1", "FAKE_TTD_TRACE_BYTES": "9000"}):
            res, rc, _ = self.run_cli(["record-launch", "--out", str(self.root / "runs_u16"), "--ttd-exe", str(fake),
                                       "--launch-executable", str(sys.executable)], expect_rc=0)
        run_dir = self.root / "runs_u16" / res["run_id"]
        lgj = json.loads((run_dir / "ttd_log_parse.json").read_text(encoding="utf-8"))
        self.assertIn(555555, lgj["pids"])
        self.assertTrue(lgj["explicit_paths_literal_in_log"])
        self.assertTrue(any(str(p).lower().endswith(".run") for p in lgj["explicit_paths_literal_in_log"]))
        self.assertIn("guessed_relative_candidates", lgj)
        self.assertTrue(tt.verify_receipt(run_dir / "receipt.json")[0])

    def test_15_untouched_stale_preexisting_run_is_ignored_and_triggers_fail(self):
        fake = self.write_fake_ttd()
        rdir = self.mk("stale_manual_run")
        traces_sub = rdir / "traces"
        traces_sub.mkdir(parents=True, exist_ok=True)
        stale_file = traces_sub / "stale_previous01.run"
        stale_file.write_bytes(b"STALE" * 2000)
        stale_before_sha = tt.hash_file_sha256(stale_file)
        with self.env_patch({"FAKE_TTD_TRACE_BYTES": "0"}):
            summary, code = tt.perform_ttd_record("launch", str(fake), rdir, _profile_stub(fake),
                                                 target_exe=str(sys.executable), min_trace_bytes=64)
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], "fail")
        self.assertIn("no_new_trace_files_created", summary["reasons"])
        self.assertEqual(tt.hash_file_sha256(stale_file), stale_before_sha, "pre-existing stale trace must remain byte-for-byte untouched")
        rec = json.loads((rdir / "receipt.json").read_text(encoding="utf-8"))
        self.assertNotIn("traces/stale_previous01.run", rec["new_trace_files"])
        stalled_key = next((k for k in rec if k.startswith("stale_preexisting")), None)
        self.assertIsNotNone(stalled_key)
        self.assertGreaterEqual(int(rec[stalled_key]), 1)
        self.assertTrue(tt.verify_receipt(rdir / "receipt.json")[0])
        cneg = tt.classify_new_trace_files({"C:/s/a.run"}, {"C:/s/a.run"}, {"C:/s/a.run": 999999}, 10)
        self.assertEqual(cneg["new_total_paths"], [])


class TestReTtdTraceRecordAndIntegration(ReTtdCaseBase):

    def test_16_ttd_profile_probes_once_and_reuses_cache_by_exe_sha(self):
        fake = self.write_fake_ttd()
        hcnt = self.root / "eula_help_counter.txt"
        cache_d = self.root / "profile_cache"
        with self.env_patch({"FAKE_TTD_HELP_COUNT_FILE": str(hcnt)}):
            r1 = self.mk("p1")
            p1 = tt.get_ttd_profile(cache_d, r1, ttd_exe=str(fake))
            p2 = tt.get_ttd_profile(cache_d, self.mk("p2"), ttd_exe=str(fake))
        self.assertFalse(p1["cache_hit"])
        self.assertTrue(p2["cache_hit"])
        self.assertEqual(p1["ttd_exe_sha256"], tt.hash_file_sha256(fake))
        self.assertTrue(p1["help_sha256"])
        self.assertTrue(p1["support_flags"]["-acceptEula"] and p1["support_flags"]["-launch"])
        self.assertEqual(int(hcnt.read_text().strip()), 1, f"-help probe must run once across cache hit runs, got {hcnt.read_text()}")
        self.assertTrue((cache_d / "ttd_probe.json").is_file())

        obj1, rc1, _ = self.run_cli(["find-ttd", "--out", str(self.root / "find1"), "--ttd-exe", str(fake), "--cache-dir", str(cache_d)], expect_rc=0)
        self.assertIn("ttd_exe_sha256", obj1)
        self.assertIn("help_sha256", obj1)
        self.assertIn("-acceptEula", obj1["support_flags_true_tokens"])
        self.assertTrue(obj1["cache_hit"])
        self.assertEqual(int(hcnt.read_text().strip()), 1)
        found_rcp = list((self.root / "find1").glob("find_ttd_*/receipt.json"))
        self.assertEqual(len(found_rcp), 1)
        self.verify_receipt_via_cli(found_rcp[0], expect_rc=0)


    def test_17_ttd_nonzero_missing_and_small_trace_produce_actionable_exit1_failures(self):
        fake = self.write_fake_ttd()
        cases = [('nonzero', {'FAKE_TTD_EXIT_RC': '7'}, 'ttd_nonzero_exit'),
                 ('empty', {'FAKE_TTD_TRACE_BYTES': '0', 'FAKE_TTD_EXIT_RC': '0'}, 'no_new_trace_files_created'),
                 ('small', {'FAKE_TTD_TRACE_BYTES': '120', 'FAKE_TTD_EXIT_RC': '0'}, 'new_trace_files_below_min_bytes')]
        for label, extra_env, expect_reason in cases:
            with self.subTest(case=label):
                env_run = dict(os.environ, **extra_env)
                env_run.update(os.environ)
                env = dict(os.environ)
                env.update(extra_env)
                with mock.patch.dict(os.environ, env, clear=True):
                    res, rc, _ = self.run_cli(['record-launch', '--out', str(self.root / ('runs_' + label)),
                                               '--ttd-exe', str(fake), '--launch-executable', str(sys.executable),
                                               '--min-trace-bytes', '4096'], expect_rc=1)
                self.assertEqual(res['status'], 'fail')
                self.assertFalse(res['ok'])
                self.assertTrue(res['returncode'] == 1)
                self.assertIn(expect_reason, res['reasons'])
                rdir = self.root / ('runs_' + label) / res['run_id']
                okv, reasons_v, _ = tt.verify_receipt(rdir / 'receipt.json')
                self.assertTrue(okv, reasons_v)

    def test_18_trace_out_file_collision_exit2_and_explicit_new_file_argument(self):
        pre_file = self.root / 'preplaced_trace_file.run'
        marker_original = b'ORIGINAL_PREEXISTING_TRACE_BYTES\x00\x00\x01'
        pre_file.write_bytes(marker_original)
        fake = self.write_fake_ttd()
        mark_env = self.root / 'ttd_spawn_should_never_occur_on_collision.marker'
        with self.env_patch({'FAKE_TTD_MARKER': str(mark_env)}):
            obj, rc, _ = self.run_cli(['record-launch', '--out', str(self.root / 'collision_out'), '--ttd-exe', str(fake),
                                       '--launch-executable', str(sys.executable), '--trace-out-file', str(pre_file),
                                       '--cache-dir', str(self.root / 'coll_cache')], expect_rc=2)
        self.assertEqual(obj['error_code'], 'TRACE_PATH_COLLISION')
        self.assertEqual(obj['status'], 'error')
        self.assertFalse(obj['ok'])
        self.assertEqual(pre_file.read_bytes(), marker_original, 'existing .run file must not be overwritten on collision')
        self.assertFalse(mark_env.exists(), 'fake TTD recording marker must never be created on TRACE_PATH_COLLISION')

        # Non-existing explicit .run path via internal performer: TTD writes exact target .run file.
        run_dir = self.mk('explicit_file_run_probe')
        custom_out = run_dir / 'specific_target_trace.run'
        self.assertFalse(custom_out.exists())
        with self.env_patch({'FAKE_TTD_TRACE_BYTES': '5000'}):
            res2, code2 = tt.perform_ttd_record('launch', str(fake), run_dir, _profile_stub(fake), target_exe=str(sys.executable),
                                               explicit_out_file=str(custom_out), min_trace_bytes=100)
        self.assertEqual(code2, 0)
        self.assertEqual(res2['status'], 'pass')
        self.assertTrue(custom_out.is_file())
        received_args = json.loads((run_dir / 'ttd_cwd' / 'ttd_received_args.json').read_text(encoding='utf-8'))
        self.assertEqual(received_args[received_args.index('-out') + 1], str(custom_out.resolve()))
        self.assertTrue(tt.verify_receipt(run_dir / 'receipt.json')[0])

    def test_19_attach_refusals_ack_pid_and_unverifiable_image_never_spawn_fake_tool(self):
        fake = self.write_fake_ttd()
        mark_p = self.root / 'attach_marker_never_created_on_refusal.txt'
        cli_cases = [
            (['record-attach', '--pid', '4321'], 'ATTACH_ACK_REQUIRED', 2),
            (['record-attach', '--allow-attach', '--pid', '4'], 'invalid_pid', 2),
            (['record-attach', '--allow-attach', '--pid', '-3'], 'invalid_pid', 2),
            (['record-attach', '--allow-attach', '--pid', '99999999'], 'target_process_image_unverifiable', 1),
        ]
        for extra_cli, expect_code, expected_rc in cli_cases:
            self.assertFalse(mark_p.exists())
            full = extra_cli + ['--out', str(self.root / 'attach_refuse_out'), '--ttd-exe', str(fake),
                                '--cache-dir', str(self.root / 'attach_refuse_cache')]
            with self.subTest(extra_cli=extra_cli), self.env_patch({'FAKE_TTD_MARKER': str(mark_p)}):
                res, rc, _ = self.run_cli(full, expect_rc=expected_rc)
            self.assertEqual(res['ok'], False)
            if rc == 2:
                self.assertEqual(res['status'], 'error')
                self.assertEqual(res['error_code'], expect_code)
            else:
                self.assertEqual(res['status'], 'fail')
                self.assertIn('target_process_image_unverifiable', res['reasons'])
                found_rcp = list((self.root / 'attach_refuse_out').rglob('receipt.json'))
                self.assertTrue(found_rcp)
                okv, rsn, _ = tt.verify_receipt(sorted(found_rcp, key=lambda p: p.stat().st_mtime_ns)[-1])
                self.assertTrue(okv, rsn)
            self.assertFalse(mark_p.exists(), f'fake TTD process was spawned on refused attach case {extra_cli}')

    def test_20_attach_explicit_allow_flag_with_live_ParentPID_and_fake_ttd(self):
        fake = self.write_fake_ttd()
        our_pid = int(os.getpid())
        self.assertGreater(our_pid, 4)
        with self.env_patch({'FAKE_TTD_TRACE_BYTES': '12000'}):
            res, rc, _ = self.run_cli(['record-attach', '--allow-attach', '--pid', str(our_pid),
                                       '--out', str(self.root / 'attach_ok_out'), '--ttd-exe', str(fake),
                                       '--cache-dir', str(self.root / 'attach_ok_cache')], expect_rc=0)
        self.assertEqual(res['status'], 'pass')
        run_dir = self.root / 'attach_ok_out' / res['run_id']
        received = json.loads((run_dir / 'ttd_cwd' / 'ttd_received_args.json').read_text(encoding='utf-8'))
        ai = received.index('-attach')
        self.assertEqual(int(received[ai + 1]), our_pid)
        self.assertEqual(received[-2:], ['-attach', str(our_pid)])
        rec = json.loads((run_dir / 'receipt.json').read_text(encoding='utf-8'))
        self.assertIn(our_pid, rec['pids_parsed'])
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_21_ttd_timeout_tree_kills_root_and_grandchildren_pids_no_survivors(self):
        fake = self.write_fake_ttd()
        pid_json_file = self.root / 'timeout_spawned_pids.json'
        run_dir = self.mk('timeout_record_run_manual')
        env_mapper = {'FAKE_TTD_SLEEP_S': '25', 'FAKE_TTD_PIDS_OUT': str(pid_json_file),
                      'FAKE_TTD_MARKER': str(self.root / 'timeout_marker_file')}
        t0 = time.monotonic()
        with self.env_patch(env_mapper):
            summary, code = tt.perform_ttd_record('launch', str(fake), run_dir, _profile_stub(fake),
                                                     target_exe=str(sys.executable), timeout_s=2.0, min_trace_bytes=64)
        elapsed = time.monotonic() - t0
        self.assertEqual(code, 1)
        self.assertEqual(summary['status'], 'fail')
        self.assertTrue(summary['timed_out'])
        self.assertIn('ttd_timeout', summary['reasons'])
        self.assertLess(elapsed, 12.0, f'timeout handling took too long ({elapsed}s)')
        self.assertTrue(pid_json_file.is_file(), 'fake TTD must have written PID tree proof before sleeping')
        pids_doc = json.loads(pid_json_file.read_text(encoding='utf-8'))
        self.assertEqual(len(pids_doc['children_pids']), 2)
        self.assertEqual(len(pids_doc['all_pids']), 3)
        for p_id in pids_doc['all_pids']:
            self.assertFalse(tt.is_pid_alive(p_id), f'report says PID {p_id} still alive')
            self.assertFalse(test_process_handle_alive(p_id), f'SYNCHRONIZE handle check says PID {p_id} exited=False')
        okv, rsn, _ = tt.verify_receipt(run_dir / 'receipt.json')
        self.assertTrue(okv, rsn)

    def test_22_probe_unlisted_ring_flag_aborts_and_invalid_timeout_bounds_exit_2(self):
        fake = self.write_fake_ttd()
        m_file = self.root / 'marker_never_spawned_m_ring.txt'
        mark_f = self.root / 'marker_never_spawned_ring_test.txt'
        cli_common = ['record-launch', '--out', str(self.root / 'unsupported_runs'), '--ttd-exe', str(fake),
                      '--launch-executable', str(sys.executable), '--cache-dir', str(self.root / 'miss_flag_cache')]
        with self.env_patch({'FAKE_TTD_OMIT_HELP': '-ring', 'FAKE_TTD_MARKER': str(mark_f)}):
            obj, rc, _ = self.run_cli(cli_common + ['--ring'], expect_rc=2)
        self.assertEqual(obj['error_code'], 'unsupported_ttd_option')
        self.assertFalse(mark_f.exists())
        obj2, rc2, _ = self.run_cli(cli_common + ['--timeout-s', '2'], expect_rc=2)
        self.assertEqual(obj2['error_code'], 'invalid_option_range')
        self.assertFalse(mark_f.exists())
        self.assertFalse(m_file.exists())
        self.verify_aux_clean()

    def verify_aux_clean(self):
        self.assertFalse(Path('C:/Windows/ReMiniRedNeverCreated').exists())

    def test_23_plan_launch_writes_receipt_with_verified_order_and_empty_planned_dir(self):
        fake = self.write_fake_ttd()
        res, rc, _ = self.run_cli(['plan-launch', '--out', str(self.root / 'plan_out'), '--ttd-exe', str(fake),
                                   '--launch-executable', str(sys.executable), '--cache-dir', str(self.root / 'pc_cache'),
                                   '--target-arg', 'a b'], expect_rc=0)
        self.assertEqual(res['status'], 'pass')
        pv = res['ttd_only_argv']
        expected_tail = ['-launch', str(Path(sys.executable).resolve()), 'a b']
        self.assertEqual(pv[-3:], expected_tail)
        run_dir = self.root / 'plan_out' / res['run_id']
        self.assertTrue((run_dir / 'planned_traces').is_dir(), '-out target must be pre-existing directory for real TTD')
        self.assertEqual(list((run_dir / 'planned_traces').glob('*.run')), [])
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_24_local_windbg_zip_installer_offline_leaf_and_digest_stops_untrusted_zip(self):
        import sysconfig
        sys_py_executable = Path(getattr(sys, '_base_executable', sys.executable)).resolve()
        py_dll_path = sys_py_executable.parent / f'python{sys.version_info.major}{sys.version_info.minor}.dll'
        stdlib_home = str(Path(sysconfig.get_path('stdlib')).parent.resolve())
        payload_zip = self.root / 'portable_wt_shadow.zip'
        with zipfile.ZipFile(payload_zip, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(sys_py_executable, arcname='publish/win-x64/windbg-tool.exe')
            if py_dll_path.is_file():
                zf.write(py_dll_path, arcname='publish/win-x64/' + py_dll_path.name)
            zf.writestr('publish/win-x64/TTDReplay.dll', b'companion ttd replay dll file')
        cache_good = self.mk('wt_install_cache')
        with self.env_patch({'PYTHONHOME': stdlib_home}):
            res, rc, _ = self.run_cli(['install-windbg-tool', '--out', str(self.root / 'wt_inst_out'),
                                       '--cache-dir', str(cache_good), '--asset-zip-file', str(payload_zip)], expect_rc=0)
        self.assertEqual(res['status'], 'pass')
        self.assertTrue(res['verified_by_runtime_execution'])
        self.assertEqual(res['binary_leaf_selected_name'].lower(), 'windbg-tool.exe')
        state_jp = cache_good / 'windbg_tool_state.json'
        self.assertTrue(state_jp.is_file())
        self.assertTrue(Path(json.loads(state_jp.read_text(encoding='utf-8'))['windbg_tool_exe']).is_file())
        rec_dir = self.root / 'wt_inst_out' / res['run_id']
        self.verify_receipt_via_cli(rec_dir / 'receipt.json', expect_rc=0)

    def test_25_open_trace_positional_after_open_only_when_documented(self):
        fake_wt = self.write_fake_wt()
        trace_p = self.make_trace_file('trace_open_positional.run', 4096)
        cache_d = self.mk('wt_open_cache_pos')
        res, rc, _ = self.run_cli(['open-trace', '--trace-file', str(trace_p), '--windbg-tool-exe', str(fake_wt),
                                   '--out', str(self.root / 'open_pos_out'), '--cache-dir', str(cache_d)], expect_rc=0)
        self.assertEqual(res['status'], 'pass')
        self.assertEqual(res.get('windbg_tool_returncode'), 0)
        self.assertEqual(res['ok'], True)
        run_dir = self.root / 'open_pos_out' / res['run_id']
        wt_args_seen = json.loads((run_dir / 'open_private_dir' / 'wt_received_args.json').read_text(encoding='utf-8'))
        self.assertEqual(wt_args_seen, ['open', str(trace_p.resolve())])
        for cf in ('help_root.txt', 'help_open.txt', 'help_trace.txt', 'help_mcp.txt'):
            self.assertTrue((cache_d / cf).is_file(), f'subcommand help file cache missing {cf}')
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_26_open_trace_supports_dashdash_tracefile_then_dashdash_trace_branching(self):
        fake_wt = self.write_fake_wt()
        trace_p = self.make_trace_file('trace_for_flags_open_case.run', 2048)
        mode_cases = [('trace_flag', '--trace-file'), ('trace_only', '--trace')]
        for idx, (style, expected_flag) in enumerate(mode_cases):
            with self.subTest(style=style), self.env_patch({'FAKE_WT_OPEN_MODE': style}):
                cdir = self.mk(f'wt_sw_cache_{idx}')
                res, rc, _ = self.run_cli(['open-trace', '--trace-file', str(trace_p), '--windbg-tool-exe', str(fake_wt),
                                           '--out', str(self.root / f'opensw_{idx}'), '--cache-dir', str(cdir)], expect_rc=0)
            self.assertEqual(res['status'], 'pass')
            run_dir = self.root / f'opensw_{idx}' / res['run_id']
            wt_seen = json.loads((run_dir / 'open_private_dir' / 'wt_received_args.json').read_text(encoding='utf-8'))
            expected_args = ['open', expected_flag, str(trace_p.resolve())]
            self.assertEqual(wt_seen, expected_args)
            self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_27_open_trace_refuses_unsupported_switch_in_help_without_running_child(self):
        fake_wt = self.write_fake_wt()
        trace_p = self.make_trace_file('trace_for_refusal_case.run', 2048)
        nonhelp_marker = self.root / 'wt_refused_nonhelp_marker_file.txt'
        with self.env_patch({'FAKE_WT_HELP_MODE': 'minimal_none', 'FAKE_WT_NONHELP_MARKER': str(nonhelp_marker)}):
            res, rc, _ = self.run_cli(['open-trace', '--trace-file', str(trace_p), '--windbg-tool-exe', str(fake_wt),
                                       '--out', str(self.root / 'open_refusal_out'), '--cache-dir', str(self.mk('ref_cache'))], expect_rc=1)
        self.assertEqual(res['status'], 'fail')
        self.assertFalse(res['ok'])
        self.assertTrue(res.get('refused_before_subprocess_spawn'))
        self.assertFalse(nonhelp_marker.exists(), 'non-help windbg-tool action must never run when switch not verified')
        found_receipt = list((self.root / 'open_refusal_out').rglob('receipt.json'))
        self.assertTrue(found_receipt)
        self.verify_receipt_via_cli(found_receipt[0], expect_rc=0)

    def test_28_open_trace_bang_error_text_never_classified_as_success(self):
        fake_wt = self.write_fake_wt()
        trace_p = self.make_trace_file('trace_for_bang_error_open.run', 2048)
        with self.env_patch({'FAKE_WT_OPEN_BANG': '1'}):
            res, rc, _ = self.run_cli(['open-trace', '--trace-file', str(trace_p), '--windbg-tool-exe', str(fake_wt),
                                       '--out', str(self.root / 'open_bang_out'), '--cache-dir', str(self.mk('bang_cache'))], expect_rc=1)
        self.assertEqual(res['status'], 'fail')
        self.assertTrue(res['bang_error_detected'])
        self.assertTrue(any('bang_error' in str(x).lower() for x in res['reasons']))
        run_dir = self.root / 'open_bang_out' / res['run_id']
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_29_replay_command_trace_and_session_modes_parse_position_info(self):
        fake_wt = self.write_fake_wt()
        trace_f = self.make_trace_file('replay_trace_valid_2048.run', 3072)
        cdir = self.mk('replay_wt_cache')
        r1, rc1, _ = self.run_cli(['replay-command', '--trace-file', str(trace_f), '--command', 'k',
                                   '--windbg-tool-exe', str(fake_wt), '--out', str(self.root / 'rep1'),
                                   '--cache-dir', str(cdir)], expect_rc=0)
        self.assertEqual(r1['status'], 'pass')
        run1 = self.root / 'rep1' / r1['run_id']
        seen1 = json.loads((run1 / 'replay_private' / 'wt_received_args.json').read_text(encoding='utf-8'))
        self.assertEqual(seen1, ['exec', '--trace-file', str(trace_f.resolve()), '--command', 'k'])
        fields1 = r1['programmatic_parse_fields']
        self.assertGreaterEqual(int(fields1['position_matches_total_capped']), 1)
        self.assertTrue(fields1['position_matches'])
        self.assertFalse(r1['bang_error_detected'])
        self.verify_receipt_via_cli(run1 / 'receipt.json', expect_rc=0)

        r2, rc2, _ = self.run_cli(['replay-command', '--session-id', 'session_abc-01', '--command', 'k',
                                   '--windbg-tool-exe', str(fake_wt), '--out', str(self.root / 'rep2'),
                                   '--cache-dir', str(cdir)], expect_rc=0)
        self.assertEqual(r2['status'], 'pass')
        self.assertEqual(r2['id_option'], '--session')
        run2 = self.root / 'rep2' / r2['run_id']
        seen2 = json.loads((run2 / 'replay_private' / 'wt_received_args.json').read_text(encoding='utf-8'))
        self.assertEqual(seen2, ['exec', '--session', 'session_abc-01', '--command', 'k'])
        self.verify_receipt_via_cli(run2 / 'receipt.json', expect_rc=0)

    def test_30_replay_invalid_trace_size_and_session_syntax_and_bang_short_circuit(self):
        fake_wt = self.write_fake_wt()
        bad_small = self.make_trace_file('too_small_under_1024.run', 500)
        bad_small.write_bytes(b'SMALL' * 40)
        self.assertLess(bad_small.stat().st_size, 1024)
        missing_trace = self.root / 'definitely_missing_trace_file.run'
        nonhelp_log = self.root / 'replay_refuse_nonhelp_calls.txt'
        with self.env_patch({'FAKE_WT_NONHELP_MARKER': str(nonhelp_log)}):
            for tf_arg in (str(bad_small), str(missing_trace)):
                res_a, rca, _ = self.run_cli(['replay-command', '--trace-file', tf_arg, '--command', 'k',
                                               '--windbg-tool-exe', str(fake_wt), '--out', str(self.root / 'badrep')], expect_rc=2)
                self.assertEqual(res_a['status'], 'error')
                self.assertEqual(res_a['error_code'], 'trace_file_missing_or_too_small')
            for bad_sess in ('bad/../id;whoami', 'x' * 121, 'session with spaces', 'session:bad'):
                res_b, rcb, _ = self.run_cli(['replay-command', '--session-id', bad_sess, '--command', 'k',
                                              '--windbg-tool-exe', str(fake_wt), '--out', str(self.root / 'badrep')], expect_rc=2)
                self.assertEqual(res_b['error_code'], 'invalid_session_id')
        self.assertFalse(nonhelp_log.exists())

        oktrace = self.make_trace_file('valid_trace_for_bang_command_test.run', 4096)
        self.assertTrue(oktrace.is_file())
        clean_args = ['replay-command', '--trace-file', str(oktrace), '--command', 'BANG_CMD_FAIL',
                      '--windbg-tool-exe', str(fake_wt), '--out', str(self.root / 'bangrep2'),
                      '--cache-dir', str(self.mk('bang_rep_cache2')), '--timeout-s', '20']
        res_cr, rc_cr, _ = self.run_cli(clean_args, expect_rc=1)
        self.assertEqual(res_cr['status'], 'fail')
        self.assertTrue(res_cr['bang_error_detected'])
        self.assertTrue(any('bang_error' in str(x).lower() for x in res_cr['reasons']))
        self.verify_receipt_via_cli(self.root / 'bangrep2' / res_cr['run_id'] / 'receipt.json', expect_rc=0)

    def test_31_discover_windbg_repo_offline_router_filters_EVIDENCE_PRERELEASE_ASSET_ZIP(self):
        call_log = []

        def fake_https_router(url, max_bytes, timeout_s=20, extra_headers=None):
            call_log.append((str(url), int(max_bytes), dict(extra_headers or {})))
            u = str(url)
            headers_seen = extra_headers or {}
            if 'search/repositories' in u:
                payload = {'total_count': 2, 'items': [
                    {'full_name': 'SomeStar/windbg-tool-gizmo', 'name': 'windbg-tool-gizmo', 'fork': False, 'stargazers_count': 500,
                     'html_url': 'https://github.com/SomeStar/windbg-tool-gizmo', 'description': 'WinDBG helper tool missing agent keywords'},
                    {'full_name': 'Devolutions/windbg-tool', 'name': 'windbg-tool', 'fork': False, 'stargazers_count': 69,
                     'html_url': 'https://github.com/Devolutions/windbg-tool', 'description': 'WinDBG tool for AI agents'}]}
                return json.dumps(payload).encode('utf-8')
            if u.endswith('/readme'):
                if u.startswith('https://api.github.com/repos/SomeStar/'):
                    # Contains windbg but NEITHER mcp NOR trace in desc or first 32KB README -> must reject.
                    pad = ('memory manager paragraph filler text. ' * 2000)[:31000]
                    return (pad + 'no relevant markers here').encode('utf-8')
                core_text = 'Windows-first CLI and MCP server for WinDbg. Replay TTD traces and mcp_debug.'
                rest = ('extra doc filler with no keywords needed ' * 2000)
                combined = (core_text + rest).encode('utf-8')
                self.assertGreater(len(combined), 40000)
                # Return reader-friendly to mock since real http helper caps at 32768 bytes anyway (caller passes 32768 cap):
                return combined[:int(max_bytes)]
            if '/releases' in u:
                rel = [
                    {'tag_name': 'v9.9.9-rc1', 'prerelease': True, 'draft': False, 'assets': [
                        {'name': 'windbg-tool-x64.zip', 'browser_download_url': 'https://github.com/Devolutions/windbg-tool/releases/download/v9.9.9/windbg-tool-x64.zip', 'size': 100, 'digest': 'sha256:bad'}]},
                    {'tag_name': 'v0.4.0', 'prerelease': False, 'draft': False, 'assets': [
                        {'name': 'checksums.txt', 'browser_download_url': 'https://github.com/a/x/checksums.txt', 'size': 610, 'digest': None},
                        {'name': 'windbg-tool-arm64.zip', 'browser_download_url': 'https://github.com/Devolutions/windbg-tool/releases/download/v0.4.0/windbg-tool-arm64.zip', 'size': 19458206},
                        {'name': 'windbg-tool-x64.zip', 'browser_download_url': 'https://github.com/Devolutions/windbg-tool/releases/download/v0.4.0/windbg-tool-x64.zip', 'size': 14711160, 'digest': 'sha256:' + tt.PINNED_WT_SHA256}]},
                ]
                return json.dumps(rel).encode('utf-8')
            raise AssertionError('unexpected network url requested by router test: ' + u)

        with mock.patch.object(tt, 'http_fetch_bounded', side_effect=fake_https_router):
            disc = tt.discover_windbg_repo_and_releases()
        self.assertTrue(disc['ok'], disc)
        self.assertEqual(disc['chosen_repo']['full_name'], 'Devolutions/windbg-tool')
        self.assertTrue(disc['chosen_repo']['description_and_readme_mentions_windbg'])
        self.assertTrue(disc['chosen_repo']['description_and_readme_mentions_mcp_or_trace'])
        self.assertLessEqual(disc['chosen_repo']['readme_bytes_examined'], 32768)
        self.assertEqual(disc['asset']['name'], 'windbg-tool-x64.zip')
        self.assertEqual(disc['asset']['release_tag'], 'v0.4.0')
        names_filtered = [a['name'] for a in disc['filtered_assets']]
        self.assertEqual(names_filtered.count('windbg-tool-x64.zip'), 1)
        self.assertNotIn('checksums.txt', names_filtered)
        roles_urls = [x[0] for x in call_log]
        self.assertTrue(roles_urls[0].startswith('https://api.github.com/search/repositories'))
        readme_calls = [x for x in call_log if x[0].endswith('/readme')]
        self.assertEqual(readme_calls[0][1], 32768)
        self.assertEqual(disc['chosen_repo']['html_url'], 'https://github.com/Devolutions/windbg-tool')
        rejected_names = [str(x.get('repo')) for x in (disc.get('rejected') or [])]
        self.assertIn('SomeStar/windbg-tool-gizmo', rejected_names)
        # Discovery chosen on second ranked candidate because first failed keyword rule.

    def test_32_mcp_probe_default_mcp_handshake_and_tools_30_never_calls_open_NOR_hostile(self):
        fake_mcp = self.write_fake_mcp()
        open_marker = self.root / 'mcp_open_tool_called_flag.json'
        hostile_mark = self.root / 'mcp_hostile_marker_never_file.txt'
        call_seq_file = self.root / 'mcp_seq_tool_calls.log'
        env_m = {'FAKE_MCP_OPEN_CALLED_FILE': str(open_marker), 'FAKE_MCP_HOSTILE_MARKER': str(hostile_mark),
                 'FAKE_MCP_CALL_NAMES_OUT': str(call_seq_file)}
        with self.env_patch(env_m):
            res, rc, _ = self.run_cli(['mcp-probe', '--windbg-tool-exe', str(fake_mcp),
                                       '--out', str(self.root / 'mcp_plain_out'), '--call-open'], expect_rc=0)
        self.assertEqual(res['status'], 'pass')
        self.assertTrue(res['mcp_handshake_proven'])
        self.assertEqual(res['tools_count'], 30)
        self.assertFalse(res['call_open_performed'])
        self.assertFalse(open_marker.exists(), 'open tool must not be called when open-tool-name is default none')
        self.assertFalse(hostile_mark.exists())
        self.assertFalse(call_seq_file.exists(), 'zero tools/call must run on a pure probe-only handshake')
        run_dir = self.root / 'mcp_plain_out' / res['run_id']
        tlist = json.loads((run_dir / 'tools_list.json').read_text(encoding='utf-8'))
        self.assertEqual(len(tlist), 30)
        names_from_json = [t['name'] for t in tlist]
        expected_names = [f'helper_tool_{i:02d}' for i in range(27)] + ['open', 'snapshot', 'run_unlisted_destructive']
        self.assertEqual(names_from_json, expected_names)
        rec = json.loads((run_dir / 'receipt.json').read_text(encoding='utf-8'))
        self.assertEqual(rec['tool_names'], expected_names, 'receipt must record exact discovered tool names list')
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_33_two_separate_mcp_probe_processes_persist_session_statefile_and_snapshot_position(self):
        fake_mcp = self.write_fake_mcp()
        persistent_store = self.root / 'external_persistent_session_store.json'
        hostile_mark = self.root / 'mcp_hostile_marker_should_not_exist.txt'
        open_args_record = self.root / 'mcp_last_open_args_receipt.json'
        call_seq_log = self.root / 'mcp_across_two_runs_call_names.txt'
        env_m = {'FAKE_MCP_HOSTILE_MARKER': str(hostile_mark), 'FAKE_MCP_OPEN_CALLED_FILE': str(open_args_record),
                 'FAKE_MCP_CALL_NAMES_OUT': str(call_seq_log)}

        run1_cli = ['mcp-probe', '--windbg-tool-exe', str(fake_mcp), '--out', str(self.root / 'mcp_session_handoffs'),
                    '--call-open', '--open-tool-name', 'open', '--open-arg', 'trace_path=/local/p/alpha01.run',
                    '--open-arg', 'NOT_IN_SCHEMA_ARGUMENT=should_be_dropped', '--then-call-tool', 'snapshot',
                    '--session-file', str(persistent_store)]
        with self.env_patch(env_m):
            s1, rc1, _ = self.run_cli(run1_cli, expect_rc=0)
            s2, rc2, _ = self.run_cli(['mcp-probe', '--windbg-tool-exe', str(fake_mcp),
                                       '--out', str(self.root / 'mcp_session_handoffs'),
                                       '--call-tool', 'snapshot', '--call-arg', 'detail=second_process_handoff',
                                       '--session-file', str(persistent_store)], expect_rc=0)

        self.assertEqual(s1['status'], 'pass')
        self.assertEqual(s1['mcp_handshake_proven'], True)
        self.assertEqual(s1['open_tool_name_used'] if 'open_tool_name_used' in s1 else 'open', 'open')
        self.assertTrue(s1['call_open_performed'])
        f1 = s1['programmatic_parse_fields']
        self.assertTrue(f1['then_call_performed'])
        self.assertEqual(f1['session_id_bound_to_then_call'], 'sess-001')
        self.assertEqual(f1['position_in_snapshot_result'], True)
        self.assertEqual(f1['session_id_in_then_text'], True)

        self.assertEqual(s2['status'], 'pass')
        f2 = s2['programmatic_parse_fields']
        self.assertEqual(f2['session_id_bound_to_then_call'], 'sess-001', 'Run 2 must recover session from shared --session-file')
        self.assertTrue(f2['position_in_snapshot_result'])
        self.assertTrue(f2['session_id_in_then_text'])
        self.assertEqual(f2['session_id_present_in_then_fields'] if 'session_id_present_in_then_fields' in f2 else True, True)

        stored_disk = json.loads(persistent_store.read_text(encoding='utf-8'))
        self.assertEqual(stored_disk['session_id'], 'sess-001')
        self.assertEqual(stored_disk['cursor_id'], 'c-0')

        r1_dir = self.root / 'mcp_session_handoffs' / s1['run_id']
        r2_dir = self.root / 'mcp_session_handoffs' / s2['run_id']
        run1_state_file = json.loads((r1_dir / 'session_state.json').read_text(encoding='utf-8'))
        run2_state_file = json.loads((r2_dir / 'session_state.json').read_text(encoding='utf-8'))
        self.assertEqual(run1_state_file['session_id'], 'sess-001')
        self.assertEqual(run2_state_file['session_id'], 'sess-001')
        open_input_seen = json.loads(open_args_record.read_text(encoding='utf-8'))
        self.assertEqual(sorted(open_input_seen.keys()), ['trace_path'], f'unlisted key leaked into tool call: {open_input_seen}')

        called_log = call_seq_log.read_text(encoding='utf-8').split()
        self.assertEqual(called_log, ['open', 'snapshot', 'snapshot'])
        self.assertFalse(hostile_mark.exists(), 'hostile unlisted tool was never auto-called!')
        for rd in (r1_dir, r2_dir):
            rec = json.loads((rd / 'receipt.json').read_text(encoding='utf-8'))
            self.assertIn('session_store_file_semantics', rec)
            self.verify_receipt_via_cli(rd / 'receipt.json', expect_rc=0)

    def test_34_mcp_20k_stderr_lines_drain_bounded_deque_and_frames_parse_cleanly(self):
        fake_mcp = self.write_fake_mcp()
        env_g = {'FAKE_MCP_STDERR_LINES': '20000'}
        with self.env_patch(env_g):
            out_root = self.mk('mcp_stderr_stress_root')
            cli_res, cli_rc, cli_elapsed = self.run_cli(['mcp-probe', '--windbg-tool-exe', str(fake_mcp), '--out', str(out_root)], expect_rc=0)
        self.assertEqual(cli_res['status'], 'pass')
        self.assertTrue(cli_res['mcp_handshake_proven'])
        self.assertEqual(cli_res['tools_count'], 30)
        self.assertEqual(cli_res['stderr_debug_lines_total'], 20000)
        self.assertLess(cli_elapsed, 15.0)
        self.verify_receipt_via_cli(out_root / cli_res['run_id'] / 'receipt.json', expect_rc=0)

        # Also assert in-memory bounded buffer retention directly on WindbgMcpSession.maxlen constraint.
        with self.env_patch(env_g):
            sess = tt.WindbgMcpSession(tt.resolve_program_command(str(fake_mcp)), cwd=str(self.mk('mcp_dq_cwd')), default_timeout_s=10)
            with sess:
                sess.initialize(timeout_s=10)
                ts_list = sess.list_tools(timeout_s=10)
                self.assertLessEqual(len(sess._stderr_tail), 512)
            self.assertEqual(len(ts_list), 30)
        self.assertEqual(sess.stderr_lines_total, 20000)
        self.assertLessEqual(len(sess._stderr_tail), 512)

    def test_35_mcp_timeout_after_initialize_terminates_cleanly_under_15s_and_no_leak(self):
        fake_mcp = self.write_fake_mcp()
        with self.env_patch({'FAKE_MCP_STUCK_TOOLS': '1'}):
            res, rc, elapsed = self.run_cli(['mcp-probe', '--windbg-tool-exe', str(fake_mcp),
                                             '--out', str(self.root / 'mcp_stuck_out'),
                                             '--mcp-timeout-s', '3'], expect_rc=1)
        self.assertEqual(res['status'], 'fail')
        self.assertFalse(res['ok'])
        self.assertFalse(res['mcp_handshake_proven'])
        self.assertLess(elapsed, 15.0, f'timed-out MCP probe took too long: {elapsed}s')
        err_field_value = str(res.get('errors_handshake_or_tools') or '')
        self.assertIn('timeout', err_field_value.lower(), res)
        run_dir = self.root / 'mcp_stuck_out' / res['run_id']
        meta_close = json.loads((run_dir / 'mcp_session_close_stats.json').read_text(encoding='utf-8'))
        close_pid = meta_close['close_stats']['process_pid']
        self.assertIsInstance(close_pid, int)
        self.assertFalse(tt.is_pid_alive(close_pid), 'hung MCP child PID must not survive timeout close()')
        self.assertFalse(test_process_handle_alive(close_pid))
        self.verify_receipt_via_cli(run_dir / 'receipt.json', expect_rc=0)

    def test_36_mcp_LSP_framing_and_non_integer_id_bool_decoy_and_notification_retention(self):
        fake_mcp = self.write_fake_mcp()
        lsp_env = {'FAKE_MCP_LSP': '1'}
        with self.env_patch(lsp_env):
            with tt.WindbgMcpSession(str(fake_mcp), args=[], cwd=str(self.mk('lsp_sess_cwd')), lsp_framing=True, default_timeout_s=8) as ses:
                init_res = ses.initialize(timeout_s=8)
                tools_l = ses.list_tools(timeout_s=8)
                self.assertEqual(ses.inbound_framing, 'lsp')
                self.assertEqual(len(tools_l), 30)
                self.assertTrue(isinstance(init_res['capabilities'], dict))

        decoy_src = (
            'import json, sys\n'
            'for line in sys.stdin:\n'
            '    line_b = line.strip()\n'
            '    if not line_b:\n'
            '        continue\n'
            '    req = json.loads(line_b)\n'
            '    method = req.get("method")\n'
            '    rid = req.get("id")\n'
            '    if method == "initialize":\n'
            '        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "parts/notice", "params": {"seq": 1}}) + "\\n")\n'
            '        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": True, "result": {"protocolVersion": "DECOY_BOOL_ID", "capabilities": {}}}) + "\\n")\n'
            '        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}) + "\\n")\n'
            '        sys.stdout.flush()\n'
            '    elif method == "tools/list":\n'
            '        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": []}}) + "\\n")\n'
            '        sys.stdout.flush()\n'
        )
        compile(decoy_src, 'decoy_inline_mcp.py', 'exec')
        extra_script = self.root / 'decoy_static_mcp_server.py'
        extra_script.write_text(decoy_src, encoding='utf-8', newline='\n')
        dec_sess = tt.WindbgMcpSession(str(extra_script), args=[], cwd=str(self.mk('decoy_sess_cwd')), default_timeout_s=8)
        with dec_sess:
            res_init = dec_sess.initialize(timeout_s=8)
            self.assertEqual(str(res_init.get('protocolVersion')), '2024-11-05')
            inbox_snap = list(dec_sess._inbox)
            self.assertTrue(any(x.get('method') == 'parts/notice' for x in inbox_snap if isinstance(x, dict)))
            self.assertTrue(any(isinstance(x.get('id'), bool) and x.get('id') is True for x in inbox_snap if 'id' in x))

    def test_37_mcp_open_isError_result_marks_operation_failed_honestly(self):
        fake_mcp = self.write_fake_mcp()
        with self.env_patch({'FAKE_MCP_OPEN_ISERROR': '1'}):
            res, rc, _ = self.run_cli(['mcp-probe', '--windbg-tool-exe', str(fake_mcp),
                                       '--out', str(self.root / 'mcp_open_err_out'),
                                       '--call-open', '--open-tool-name', 'open', '--open-arg', 'trace_path=/missing.run'],
                                      expect_rc=1)
        self.assertEqual(res['status'], 'fail')
        self.assertFalse(res['call_open_performed'])
        self.assertTrue(res['reasons'], res)
        self.verify_receipt_via_cli(self.root / 'mcp_open_err_out' / res['run_id'] / 'receipt.json', expect_rc=0)

    def test_38_windbg_install_network_offline_untested_status_and_no_fake_binary_or_state(self):
        import types
        import urllib.error
        out_d = self.mk('wt_net_offline_out')
        cache_d = self.mk('wt_net_offline_cache')
        fake_args = types.SimpleNamespace(
            out=str(out_d), work_root=None, cache_dir=str(cache_d), asset_zip_file=None,
            release_url='https://github.com/Devolutions/windbg-tool/releases/download/v0.4.0/windbg-tool-x64.zip',
            discover_repo=False, repo=None, publisher_sha256=None, timeout_s=5)
        with mock.patch.object(tt, 'http_stream_download', side_effect=urllib.error.URLError('SIMULATED NETWORK OFFLINE 100%')):
            summary, code = tt.run_install_windbg_tool(fake_args)
        self.assertEqual(code, 1)
        self.assertEqual(summary['status'], 'untested')
        self.assertFalse(summary['ok'])
        self.assertIn('SIMULATED NETWORK OFFLINE', summary['error'])
        self.assertFalse((cache_d / 'windbg_tool_state.json').exists(), 'network failure must never write fake windbg-tool state')
        self.assertEqual(list(cache_d.rglob('windbg-tool.exe')), [])
        found_rcp = list(out_d.rglob('receipt.json'))
        self.assertEqual(len(found_rcp), 1)
        okv, reasons, _ = tt.verify_receipt(found_rcp[0])
        self.assertTrue(okv, reasons)


        # Communication/cover the default no-argument install-windbg-tool branch pinned URL selection too:
        out_def = self.mk('wt_net_default_branch_out')
        cache_def = self.mk('wt_net_default_branch_cache')
        default_ns = types.SimpleNamespace(
            out=str(out_def), work_root=None, cache_dir=str(cache_def), asset_zip_file=None,
            release_url=None, discover_repo=False, repo=None, publisher_sha256=None, timeout_s=5)
        seen_default_urls = []

        def record_and_fail(url_arg, *p_args, **kw_args):
            seen_default_urls.append(str(url_arg))
            raise urllib.error.URLError('SIMULATED DEFAULT BRANCH NETWORK UNAVAILABLE')

        with mock.patch.object(tt, 'http_stream_download', side_effect=record_and_fail):
            sm_def, code_def = tt.run_install_windbg_tool(default_ns)
        self.assertEqual(code_def, 1)
        self.assertEqual(sm_def['status'], 'untested')
        self.assertEqual(seen_default_urls, [tt.PINNED_WT_URL])
        self.assertEqual(sm_def.get('url_attempted_exact'), tt.PINNED_WT_URL)
        self.assertFalse((cache_def / 'windbg_tool_state.json').exists())

    def test_39_verify_receipt_missing_malformed_and_tamper_hash_and_dotdot_selfhash_vectors(self):
        missing_path = self.root / 'no_such_receipt_here.json'
        obj1, rc1, _ = self.run_cli(['verify', '--receipt', str(missing_path)], expect_rc=2)
        self.assertEqual(obj1['status'], 'error')
        self.assertFalse(obj1['ok'])
        self.assertIn('error_code', obj1)
        bad_f = self.root / 'broken_syntax_receipt.json'
        bad_f.write_text('{"status": "pass", "artifacts": [unclosed', encoding='utf-8')
        obj2, rc2, _ = self.run_cli(['verify', '--receipt', str(bad_f)], expect_rc=2)
        self.assertEqual(obj2['error_code'], 'json_decode_error')

        fake = self.write_fake_ttd()
        # Clean pass receipt to attack via tamper paths that all fail verify:
        f1_root = self.mk('tamper_case_a_out')
        r_a, rc_a, _ = self.run_cli(['find-ttd', '--out', str(f1_root), '--ttd-exe', str(fake), '--cache-dir', str(self.mk('ta_cache'))], expect_rc=0)
        rd_a = f1_root / r_a['run_id']
        artifact_target = rd_a / 'ttd_verified_profile.json'
        orig_bytes = artifact_target.read_bytes()
        artifact_target.write_bytes(orig_bytes + b'EXTRA_TAMPERED_LINE')
        rc_verify_t, code_t, _ = self.run_cli(['verify', '--receipt', str(rd_a / 'receipt.json')], expect_rc=1)
        self.assertEqual(rc_verify_t['status'], 'fail')
        self.assertTrue(any('mismatch' in x or 'size' in x for x in rc_verify_t['reasons']))
        artifact_target.write_bytes(orig_bytes)
        self.run_cli(['verify', '--receipt', str(rd_a / 'receipt.json')], expect_rc=0)

        # Attacker injects ../ traversal artifact pointing to real outside file AND recomputes valid self-hash:
        outside_secret = self.root / 'attacker_outside_target.bin'
        outside_secret.write_bytes(b'SENSITIVE_OUTSIDE_PARENT_ARTIFACT_BYTES')
        evil_backups = []
        rec_doc = json.loads((rd_a / 'receipt.json').read_text(encoding='utf-8'))
        rec_doc['artifacts']['../attacker_outside_target.bin'] = {
            'bytes': outside_secret.stat().st_size, 'sha256': tt.hash_file_sha256(outside_secret)}
        rec_doc['receipt_sha256'] = canonical_hash_check_without_key(rec_doc)
        (rd_a / 'receipt.json').write_bytes(json.dumps(rec_doc).encode('utf-8'))
        rc_evil, code_evil, _ = self.run_cli(['verify', '--receipt', str(rd_a / 'receipt.json')], expect_rc=1)
        self.assertFalse(rc_evil['ok'])
        self.assertTrue(any('unsafe' in r or 'escapes' in r for r in rc_evil['reasons']), rc_evil)

    def test_40_broken_out_dir_unknown_args_and_status_produce_clean_json_no_trace_USB(self):
        obj1, rc1, _ = self.run_cli(['--unknown-option-for-parser-test'], expect_rc=2)
        self.assertEqual(obj1['status'], 'error')
        self.assertIn('error_code', obj1)
        obj2, rc2, _ = self.run_cli(['status', '--cache-dir', str(self.mk('status_cache_empty_c'))], expect_rc=0)
        self.assertIsInstance(obj2, dict)
        self.assertEqual(obj2['status'], 'pass')
        self.assertTrue(obj2['ok'])

        bad_mod = self.mk('no_dot_in_tempdir_name')
        fake = self.write_fake_ttd()
        mmarker = self.root / 'bad_out_m.marker'
        with self.env_patch({'FAKE_TTD_MARKER': str(mmarker)}):
            obj3, rc3, _ = self.run_cli(['record-launch', '--out', str(Path(tt.__file__).resolve().parent / 'never_allowed_sub'),
                                         '--ttd-exe', str(fake), '--launch-executable', str(sys.executable)], expect_rc=2)
        self.assertEqual(obj3['error_code'], 'unsafe_out_dir')
        self.assertFalse(mmarker.exists())
        self.assertFalse((Path(tt.__file__).resolve().parent / 'never_allowed_sub').exists())
        del bad_mod


class _TrackingTtdResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.test_order = []
        self.failed_names = []

    def startTest(self, test):
        super().startTest(test)
        self.test_order.append(str(test))

    def addError(self, test, err):
        super().addError(test, err)
        self.failed_names.append(str(test))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.failed_names.append(str(test))


def run_suite():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    buf_stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=buf_stream, verbosity=0, resultclass=_TrackingTtdResult)
    res = runner.run(suite)
    tests_names_list = list(res.test_order)
    failed_names_list = [str(t) for t, _ in res.failures] + [str(t) for t, _ in res.errors]
    total_count = int(res.testsRun)
    failed_int = len(failed_names_list)
    pass_count = total_count - failed_int
    failures_data = []
    for test_obj, formatted in (res.failures + res.errors):
        lines_clean = [l for l in str(formatted).splitlines() if l.strip()]
        summary_last = lines_clean[-1] if lines_clean else 'failure'
        failures_data.append({'test': str(test_obj), 'exception_last_line': summary_last[:300]})
    success_flag = bool(res.wasSuccessful() and total_count >= 26 and failed_int == 0 and len(tests_names_list) == total_count)
    payload = {
        'status': 'pass' if success_flag else 'fail',
        'ok': True if success_flag else False,
        'count': total_count,
        'passed': pass_count,
        'failed': int(failed_int),
        'failures': [] if success_flag else failures_data,
        'failed_tests': [] if success_flag else failed_names_list,
        'tests': tests_names_list if success_flag else tests_names_list,
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(',', ':')) + '\n')
    sys.stdout.flush()
    return 0 if success_flag else 1


if __name__ == '__main__':
    sys.exit(run_suite())
