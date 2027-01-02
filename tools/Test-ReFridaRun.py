#!/usr/bin/env python3
"""Offline deterministic tests for ReFridaRun.py with a real-OS-process fake Frida."""
import atexit
import collections
import csv
import ctypes
from ctypes import wintypes
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

sys.dont_write_bytecode = True

TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "ReFridaRun.py"
SUITE_TOKEN = secrets.token_hex(8)
SUITE_MARKER = "mred_tasklst_" + SUITE_TOKEN
PYTHON_IMAGE = Path(sys.executable).name
TRACKED_KNOWN_PIDS = set()
TRACKED_MANUAL_PROCS = []
SITES_FOR_ATEXIT = []


def load_tool_module():
    spec = importlib.util.spec_from_file_location("refridarun_under_test", str(TOOL_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load_tool_module()


def decode_bytes(raw) -> str:
    b = bytes(raw or b"")
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return b.decode("utf-16", errors="replace")
    sample = b[:200]
    if len(sample) >= 8 and sample.count(0) > len(sample) * 0.2:
        return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


def creation_flags() -> int:
    if os.name != "nt":
        return 0
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))


def k32_handle_api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k.TerminateProcess.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def pid_running_sync(pid: int) -> bool:
    """Check process running using OpenProcess(SYNCHRONIZE) and zero-timeout wait, not any getch/active-by-default trick."""
    pid = int(pid)
    if pid <= 4:
        return False
    if os.name == "nt":
        k = k32_handle_api()
        h = k.OpenProcess(0x00100000, False, pid)
        if not h:
            return False
        try:
            return int(k.WaitForSingleObject(h, 0)) == 0x102  # WAIT_TIMEOUT == still running
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def tasklist_image_for(pid: int) -> str | None:
    cp = subprocess.run(["tasklist", "/FI", "PID eq %d" % int(pid), "/FO", "CSV", "/NH"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        timeout=10, creationflags=creation_flags())
    for row in csv.reader(io.StringIO(decode_bytes(cp.stdout))):
        if len(row) >= 2 and row[1].strip().isdigit() and int(row[1].strip()) == int(pid):
            return row[0].strip() or None
    return None


def close_popen_handle_safe(p) -> bool:
    fn = getattr(p, "close", None)
    if callable(fn):
        try:
            fn()
            return True
        except (OSError, AttributeError):
            return False
    return True


def terminate_marker_verified_cim_instances() -> None:
    if os.name != "nt":
        return
    ps_cmd = (
        "Get-CimInstance Win32_Process -Filter \"Name='" + PYTHON_IMAGE.replace("'", "") +
        "'\" | Where-Object { $_.CommandLine -like '*" + SUITE_MARKER +
        "*' } | ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null }"
    )
    try:
        subprocess.run(["powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=25, creationflags=creation_flags())
    except (OSError, subprocess.TimeoutExpired):
        pass


def global_reap_atexit() -> None:
    for p in list(TRACKED_MANUAL_PROCS):
        try:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=5)
            close_popen_handle_safe(p)
        except (OSError, subprocess.TimeoutExpired):
            pass


atexit.register(global_reap_atexit)


FAKE_FRIDA_PY = r'''"""Controlled Frida test double: every spawn is a real OS Python sleeper process."""
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import types

__version__ = "16.99.0-fake-frida"
_BASE = Path(__file__).resolve().parent
_SCEN = _BASE / "scenario.txt"
_LIVE = {}
_TRACE_LOCK_NAME = "bridge_trace.jsonl"


def scenario():
    try:
        return _SCEN.read_text(encoding="utf-8").strip() or "normal"
    except OSError:
        return "normal"


def append_line(name, line):
    with open(str(_BASE / name), "a", encoding="utf-8", newline="\n") as fh:
        fh.write(str(line) + "\n")
    return True


def trace(event_name, **kw):
    row = {"event": event_name, "t": time.time()}
    row.update(kw)
    append_line(_TRACE_LOCK_NAME, json.dumps(row, sort_keys=True, separators=(",", ":")))
    return True


def dump_sleeper_launch_args(argv):
    with open(str(_BASE / "last_spawn_argv.json"), "w", encoding="utf-8") as fh:
        json.dump(list(argv), fh)


def real_dummy_process():
    marker_path = _BASE / "marker.txt"
    marker = marker_path.read_text(encoding="ascii").strip() if marker_path.exists() else "default_mark"
    code = "import time\n# " + marker + "\ntime.sleep(60)\n"
    flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)) if os.name == "nt" else 0
    return subprocess.Popen([sys.executable, "-B", "-c", code], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)


def make_rpc_namespace():
    local_scene = scenario()

    def add(a, b):
        if local_scene == "rpc_error":
            raise RuntimeError("InjectedFridaRpcFailure: simulated add RPC failure under scenario rpc_error")
        return a + b

    def ping(tag="pong"):
        append_line("ping_executed.txt", str(tag))
        return "PONG_" + str(tag)

    def explode():
        raise ValueError("ExplodeRPCCalled: deliberate RPC exception")

    def echo(arg):
        return arg

    def read_status(v=1):
        return {"code": int(v) * 3, "source": "read_status_method"}

    def fetchItems():
        return ["itemA", "itemB", 99]

    def make_long_string(n=90000):
        return "M" * int(n)

    return types.SimpleNamespace(add=add, ping=ping, explode=explode, echo=echo,
                                 read_status=read_status, fetchItems=fetchItems, make_long_string=make_long_string)


class FakeScript:
    def __init__(self, pid, source):
        self.pid = int(pid)
        self.source = str(source)
        self.callback = None
        self.unloaded = False
        ns = make_rpc_namespace()
        self.exports_sync = None if (_BASE / "force_exports_only.flag").exists() else ns
        self.exports = ns

    def on(self, event_name, cb):
        if event_name != "message":
            raise ValueError("Only message event supported in test double")
        parameter_list = list(inspect.signature(cb).parameters.values())
        if len(parameter_list) != 2:
            raise TypeError("Frida message callback must accept exactly 2 positional arguments (message, data), got %d" % len(parameter_list))
        self.callback = cb
        trace("register_callback_two_args", count=len(parameter_list))

    def _emit(self, mtype, payload):
        if self.callback is not None:
            self.callback({"type": mtype, "payload": payload}, None)

    def load(self):
        scene = scenario()
        trace("script_load_begin", pid=self.pid)
        if scene == "hang_forever":
            self._emit("send", {"msg": "partial_before_hang_marker"})
            time.sleep(60)
            return
        if scene == "many_messages_4000":
            for k in range(4000):
                self._emit("send", {"key_marker": "MSG_%04d" % k, "bulk": "BULK_DATA_PAD__" + ("Z" * 1200)})
            trace("script_load_end", pid=self.pid, emitted=4000)
            return
        self._emit("send", {"hello": "mred-fake-hello", "token": "NORMAL_FIRST_TAGETTE"})
        marker_bare = next((word[9:] for word in self.source.split() if word.startswith("FAKE_TAG=")), None)
        if marker_bare:
            self._emit("send", {"custom_tag": marker_bare})
        self._emit("log", {"message_text": "fake log text for type counter"})
        if scene == "error_message":
            self.callback({"type": "error", "description": "IntentionalFridaScriptRuntimeException: scenario error_message", "stack": "line 1"}, None)
        trace("script_load_end", pid=self.pid)

    def unload(self):
        trace("script_unload_call", pid=self.pid)
        if self.unloaded:
            raise RuntimeError("Bridge called unload more than once on the same script")
        self.unloaded = True
        append_line("unload_calls.txt", str(self.pid))
        if "UNLOAD_THROW" in self.source:
            raise RuntimeError("SimulatedFridaNativeUnloadException: simulated script unload failure")


class FakeSession:
    def __init__(self, pid):
        self.pid = int(pid)
        self.detached = False

    def create_script(self, source):
        scene = scenario()
        trace("create_script", pid=self.pid, length=len(source))
        if scene == "syntax_fail" or "SYNTAXFAIL" in source:
            raise RuntimeError("Compilation failed on line 1: Invalid token marker / syntax parse probe failure")
        return FakeScript(self.pid, source)

    def detach(self):
        trace("session_detach", pid=self.pid)
        if self.detached:
            raise RuntimeError("Bridge called session.detach twice")
        self.detached = True
        append_line("detach_calls.txt", str(self.pid))
        return None


class _DeviceCommon:
    def _spawn_real_child(self, argv_items):
        trace("device_spawn_call", argv_type=type(argv_items).__name__)
        if not isinstance(argv_items, list) or not argv_items or not all(isinstance(x, str) for x in argv_items):
            raise TypeError("Frida spawn expects list[str] argv as list")
        dump_sleeper_launch_args(argv_items)
        proc = real_dummy_process()
        _LIVE[int(proc.pid)] = proc
        append_line("spawned_pids.txt", str(int(proc.pid)))
        trace("process_spawned_os_pid", pid=int(proc.pid))
        return int(proc.pid)

    def resume(self, pid):
        trace("device_resume", pid=int(pid))
        append_line("resumed_pids.txt", str(int(pid)))
        return None

    def kill(self, pid):
        trace("device_kill", pid=int(pid))
        proc = _LIVE.get(int(pid))
        if proc is None:
            return False
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        try:
            proc.close()
        except Exception:
            pass
        return True

    def attach(self, pid):
        ipid = int(pid)
        if ipid <= 0:
            raise ValueError("Cannot attach nonpositive PID")
        trace("device_attach", pid=ipid)
        append_line("attach_calls.txt", str(ipid))
        return FakeSession(ipid)

    def enumerate_processes(self):
        handles = []
        for pid, proc in list(_LIVE.items()):
            if proc.poll() is None:
                handles.append(types.SimpleNamespace(pid=int(pid), name=Path(sys.executable).name))
        return handles


class Device(_DeviceCommon):
    def spawn(self, argv):
        return self._spawn_real_child(argv)


class PosSignatureDevice(_DeviceCommon):
    def spawn(self, argv_list_holder):
        return self._spawn_real_child(argv_list_holder)


def get_local_device():
    if (_BASE / "positional_spawn.flag").exists():
        return PosSignatureDevice()
    return Device()


def attach(pid):
    return get_local_device().attach(pid)
'''


class ReFridaRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="mred_frida_tests_")
        self.addCleanup(self.tmp_obj.cleanup)
        self.own_manual_popens = []
        self.root = Path(self.tmp_obj.name)
        self.work = self.root / "work_root"
        self.work.mkdir(parents=True, exist_ok=True)
        self.site = self.root / "fake_site"
        self.site.mkdir(parents=True, exist_ok=True)
        (self.site / "frida.py").write_text(FAKE_FRIDA_PY, encoding="utf-8", newline="\n")
        (self.site / "scenario.txt").write_text("normal\n", encoding="utf-8")
        (self.site / "marker.txt").write_text(SUITE_MARKER, encoding="ascii")
        self.site_entry_env = None
        SITES_FOR_ATEXIT.append(str(self.site))
        self.own_pids = []

    def tearDown(self):
        for p in self.own_manual_popens:
            try:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def set_scenario(self, name: str) -> None:
        (self.site / "scenario.txt").write_text(name + "\n", encoding="utf-8", newline="\n")

    def spawn_manual_sleeper(self) -> subprocess.Popen:
        code = "import time\n# " + SUITE_MARKER + "\ntime.sleep(60)\n"
        p = subprocess.Popen([sys.executable, "-B", "-c", code], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=creation_flags())
        TRACKED_KNOWN_PIDS.add(int(p.pid))
        TRACKED_MANUAL_PROCS.append(p)
        self.own_pids.append(int(p.pid))
        self.own_manual_popens.append(p)
        self.addCleanup(self._cleanup_manual_proc, p)
        return p

    def _cleanup_manual_proc(self, p) -> None:
        try:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return

    def spawn_args(self, extra=None) -> list:
        base = ["--spawn-exe", sys.executable, "--spawn-arg", "-B", "--spawn-arg", "probe arg with spaces"]
        return base + list(extra or [])

    def fake_bridge_argv(self, out_name="run_default", extra=None, script_text='send({t:"hello"});', spawn=True) -> list:
        out_dir = self.work / out_name
        out_dir.mkdir(parents=True, exist_ok=True)
        js_file = out_dir / "case_script.js"
        js_file.write_text(script_text, encoding="utf-8")
        argv = ["run", "--script-file", str(js_file), "--runtime-python", sys.executable,
                "--out", str(out_dir), "--duration-s", "0.25", "--base-dir", str(self.work)]
        if spawn:
            argv += self.spawn_args()
        argv += list(extra or [])
        return argv

    def run_cli_env(self, argv_tail: list, cwd: Path | None = None, use_fake: bool = True) -> tuple:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        if use_fake:
            env["PYTHONPATH"] = str(self.site) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        else:
            env.pop("PYTHONPATH", None)
        cp = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH)] + [str(x) for x in argv_tail],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=45, shell=False, cwd=str(cwd or self.work), env=env, creationflags=creation_flags(),
        )
        raw_lines = [x for x in cp.stdout.splitlines() if x.strip()]
        parsed = json.loads(raw_lines[-1].decode("utf-8")) if raw_lines else None
        return int(cp.returncode), parsed, cp.stderr, cp.stdout

    def run_fake_bridge(self, flags_tail=None, script_text='send({t:"mred-fake-hello"});', name_cue="r",
                        use_scenario=None, via_cli: bool = False) -> dict:
        if use_scenario is not None:
            self.set_scenario(use_scenario)
        out_dir = self.work / (name_cue + "_" + secrets.token_hex(5))
        if via_cli:
            raw_args = self.fake_bridge_argv_for_distinct_out(out_dir, extra=flags_tail, script_text=script_text)
            rc, out, err, raw = self.run_cli_env(raw_args, use_fake=True)
            rec_path = out_dir / "run_receipt.json"
            rec = json.loads(rec_path.read_text(encoding="utf-8")) if rec_path.exists() else None
            return {"rc": rc, "stdout_obj": out, "stderr": err, "stdout_raw": raw,
                    "out_dir": out_dir, "receipt": rec, "owned_pid": (rec or {}).get("owned_spawn_pid")}
        tail_args = ["--script-text", script_text, "--spawn-exe", sys.executable,
                     "--spawn-arg=-B", "--spawn-arg=probe arg with spaces",
                     "--runtime-python", sys.executable, "--out", str(out_dir),
                     "--duration-s", "0.25", "--base-dir", str(self.work)] + list(flags_tail or [])
        ns = MOD.build_parser().parse_args(["run"] + tail_args)
        rc, payload = MOD.run_core(ns, extra_env={"PYTHONPATH": str(self.site)})
        rec_path = out_dir / "run_receipt.json"
        rec = payload if (isinstance(payload, dict) and "receipt_payload_sha256" in payload) else ({
            json.loads(rec_path.read_bytes().decode("utf-8")) if rec_path.is_file() else payload
        })
        err = (out_dir / "bridge_stderr.log").read_bytes() if (out_dir / "bridge_stderr.log").exists() else b""
        own = int((out_dir / "owned_spawn_pid.txt").read_text(encoding="ascii").strip()) if (out_dir / "owned_spawn_pid.txt").exists() else None
        return {"rc": rc, "stdout_obj": payload if isinstance(payload, dict) and payload.get("status") == "error" else MOD.compact_cli_run_summary(rec),
                "stderr": err, "stdout_raw": json.dumps(MOD.compact_cli_run_summary(rec) if rec else payload).encode("utf-8") if isinstance(rec, dict) else b"",
                "out_dir": out_dir, "receipt": rec, "owned_pid": own}

    def fake_bridge_argv_for_distinct_out(self, out_dir: Path, extra=None, script_text='send(1);') -> list:
        out_dir = out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        js_file = out_dir / "case_script.js"
        js_file.write_text(script_text, encoding="utf-8")
        return ["run", "--script-file", str(js_file), "--runtime-python", sys.executable, "--out", str(out_dir),
                "--duration-s", "0.25", "--base-dir", str(self.work)] + self.spawn_args() + list(extra or [])

    def verify_cli(self, rec_path: Path) -> tuple:
        rc, obj, err, _ = self.run_cli_env(["verify", "--receipt", str(rec_path)], use_fake=False)
        return rc, obj, err


class PartOneTests(ReFridaRunTests):
    def test_01_self_test_pure_and_clean_temp_cwd(self):
        with tempfile.TemporaryDirectory() as empty_wd:
            cp = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"],
                                cwd=empty_wd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            self.assertEqual(cp.returncode, 0, decode_bytes(cp.stdout))
            body = json.loads(cp.stdout.decode("utf-8"))
            self.assertEqual(body["status"], "pass")
            self.assertEqual(body["failed"], 0)
            self.assertEqual(body["count"], body["passed"])
            self.assertGreaterEqual(body["count"], 8)
            self.assertEqual(os.listdir(empty_wd), [])
            self.assertNotIn(b"Traceback", cp.stderr)

    def test_02_help_and_malformed_cli_exit2_clean_stderr(self):
        cp = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, timeout=10)
        self.assertEqual(cp.returncode, 0)
        self.assertIn(b"install-runtime", cp.stdout)
        for tail in ([], ["run"], ["run", "--bogus-unknown-flag"], ["no_such_subcommand"], ["run", "--script-text", "x"]):
            rc, obj, err, raw = self.run_cli_env(tail, use_fake=False)
            self.assertEqual(rc, 2, msg=repr(raw)[:200])
            self.assertEqual(err, b"", msg=decode_bytes(err))
            self.assertEqual(len(raw.strip().splitlines()), 1)
            self.assertEqual(obj["status"], "error")
            self.assertFalse(obj["ok"])
            for field in ("error_code", "message", "error_type"):
                self.assertIn(field, obj)

    def test_03_status_missing_runtime_and_environment_variable_status(self):
        missing_py = str(self.root / "definitely_missing_interpreter.exe")
        rc, obj, err, _ = self.run_cli_env(["status", "--runtime-python", missing_py], use_fake=False)
        self.assertEqual(rc, 0)
        self.assertEqual(err, b"")
        self.assertIsNotNone(obj.get("install_reminder_without_executing") or obj.get("install_argv_template"))
        candidate_rows = obj.get("candidates") or obj.get("candidate_interpreters") or []
        self.assertTrue(any(not row.get("can_import_frida", row.get("available", False)) for row in candidate_rows))
        with mock.patch.dict(os.environ, {"MRED_FRIDA_PYTHON": sys.executable}):
            env_args = ["runtime-status", "--runtime-python", str(self.site)]
            rp_env = dict(os.environ, PYTHONPATH=str(self.site), PYTHONDONTWRITEBYTECODE="1")
            cp = subprocess.run([sys.executable, "-B", str(TOOL_PATH)] + env_args, capture_output=True, timeout=20, env=rp_env)
            b = json.loads(decode_bytes(cp.stdout).splitlines()[-1])
            self.assertTrue(any(r["version"] for r in (b.get("found_interpreters") or b.get("candidates") or []) if r.get("version")))

    def test_04_install_runtime_pure_argv_and_refusals_without_running_pip(self):
        bundle = MOD.build_install_argv_bundle(self.root / "reserve_v", 480)
        expect_pip = [bundle["pip_argv"][0], "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--retries", "2", "--no-cache-dir", "frida", "frida-tools"]
        self.assertEqual(bundle["pip_argv"], expect_pip)
        self.assertEqual(bundle["timeout_s"], 480)
        cache = self.work / "venv_cache"
        cache.mkdir(exist_ok=True)
        foreign_dir = self.root / "outside_cache" / "venv_here"
        weird_target = cache / "non_venv_foreign"
        weird_target.mkdir(parents=True)
        sentinel = weird_target / "precious_keep_me.bin"
        sentinel.write_bytes(b"KEEP_ORIGINAL_BYTES")
        cases = [
            ["install-runtime", "--cache-root", str(cache), "--runtime-venv-dir", str(foreign_dir)],
            ["install-runtime", "--cache-root", r"C:\Windows", "--runtime-venv-dir", r"C:\Windows\non_venv_x"],
            ["install-runtime", "--cache-root", str(cache), "--runtime-venv-dir", str(weird_target)],
        ]
        for tail in cases:
            rc, obj, err, _ = self.run_cli_env(tail, use_fake=False)
            self.assertEqual(rc, 2, msg=str(obj))
            self.assertEqual(err, b"")
            self.assertEqual(obj.get("status"), "error")
        self.assertEqual(sentinel.read_bytes(), b"KEEP_ORIGINAL_BYTES")
        self.assertFalse(foreign_dir.exists())

    def test_05_plan_offline_pure_zero_subprocess_and_zero_writes(self):
        expected_out = self.work / "plan_only_out_never_created"
        def forbidden_spawn(*args, **kwargs):
            raise AssertionError("plan_core attempted to spawn subprocess")
        with mock.patch.object(MOD.subprocess, "Popen", side_effect=forbidden_spawn), mock.patch.object(MOD.subprocess, "run", side_effect=forbidden_spawn):
            plan = MOD.plan_core(script_text="rpc.exports_fn = function(){};", spawn_exe=sys.executable,
                                 spawn_arg=["-n", "literal with spaces"], out=str(expected_out),
                                 duration_s=0.25, runtime_python=sys.executable)
        self.assertEqual(plan["validation_level"], "offline_planner_unit_tested_only")
        self.assertEqual(plan["local_subprocesses_spawned_for_plan"], 0)
        self.assertFalse(expected_out.exists())
        lmap = plan["paths"]
        exact = [sys.executable, "-B", lmap["bridge_py"], "--config", lmap["config_json"], "--result-json", lmap["result_json"]]
        self.assertEqual(plan["bridge_argv"], exact)
        self.assertTrue(all(isinstance(x, str) and x for x in plan["bridge_argv"]))
        self.assertIn("--no-input", plan["validation_level"] + str(MOD.build_install_argv_bundle(self.root / "b")["pip_argv"]))

    def test_06_safe_output_paths_refusals_and_symlink_escape_policy(self):
        for tail_out in (str(self.work / ".git" / "run1"), r"C:/Windows/mred_never_test_out", r"C:/Program Files/mred_never_test_out",
                         str(self.work / ".." / "escapes_root"), str(Path(MOD.__file__).resolve().parents[1] / "lab" / "never_here")):
            with self.assertRaises(MOD.ToolInputError):
                MOD.ensure_safe_out_dir(tail_out, base_dir=str(self.work))
        link_target = self.root / "outside_link_destination"
        link_target.mkdir(exist_ok=True)
        link_path = self.work / "symlink_escape_link"
        made_link = False
        try:
            os.symlink(str(link_target), str(link_path), target_is_directory=True)
            made_link = True
        except OSError:
            made_link = False
        if made_link:
            with self.assertRaises(MOD.ToolInputError):
                MOD.ensure_safe_out_dir(str(link_path), base_dir=str(self.work))
        fake_canonical_outside = Path(os.path.abspath(str(link_target)))
        fake_lexical_inside = Path(os.path.abspath(str(link_path)))
        base_real = Path(os.path.abspath(str(self.work)))
        self.assertFalse(MOD.path_pair_is_inside_bases(fake_canonical_outside, fake_lexical_inside, base_real, base_real))
        self.assertTrue(MOD.path_pair_is_inside_bases(Path(os.path.abspath(str(self.work / "inside_ok"))),
                                                    Path(os.path.abspath(str(self.work / "inside_ok"))), base_real, base_real))

    def test_07_target_and_script_input_validation_and_nt_command_limits(self):
        p_script = self.root / "big_source.js"
        p_script.write_bytes(b"A" * (2 * 1024 * 1024 + 1))
        empty_script = self.root / "empty.js"
        empty_script.write_bytes(b"")
        with self.assertRaises(MOD.ToolInputError):
            MOD.load_script_source(str(p_script), None)
        with self.assertRaises(MOD.ToolInputError):
            MOD.load_script_source(str(empty_script), None)
        with self.assertRaises(MOD.ToolInputError):
            MOD.load_script_source(None, "A" * (2 * 1024 * 1024 + 10))
        bad_variants = [
            ["run", "--script-text", "a=1", "--spawn-exe", sys.executable, "--attach-pid", "312345", "--expect-image-name", PYTHON_IMAGE, "--out", str(self.work / "o4")],
            ["run", "--script-text", "a=1", "--attach-pid", "9999999", "--expect-image-name", PYTHON_IMAGE, "--out", str(self.work / "o5")],
            ["run", "--script-text", "a=1", "--spawn-exe", sys.executable],
            ["run", "--script-file", str(empty_script), "--spawn-exe", sys.executable, "--out", str(self.work / "o6")],
        ]
        with self.assertRaises(MOD.ToolInputError):
            MOD.load_script_source(None, "a\x00b")
        with_serialized_context_marker = ["run", "--script-text", "x", "--attach-pid", "0", "--out", str(self.work / "o_zero")]
        bad_variants.append(with_serialized_context_marker)
        both_context = ["run", "--script-text", "a=1", "--script-file", str(self.site / "scenario.txt"), "--spawn-exe", sys.executable, "--out", str(self.work / "o8")]
        bad_variants.append(both_context)
        for tail in bad_variants:
            rc, obj, err, _ = self.run_cli_env(tail, use_fake=True)
            self.assertEqual(rc, 2, msg=str(obj))
            self.assertEqual(err, b"")
            self.assertEqual(obj.get("status"), "error")

    def test_08_normal_spawn_lifecycle_order_owned_cleanup_and_jsonl_shape(self):
        r = self.run_fake_bridge(
            ["--expect-message-substring", "NORMAL_FIRST_TAGETTE"],
            script_text='// FAKE_TAG=CUSTOM_BRIDGE_PROOF_001\nsend({hello:"mred-fake-hello"});', name_cue="normal", via_cli=True,
        )
        self.assertEqual(r["rc"], 0, msg=str(r["stdout_obj"])[:400])
        self.assertEqual(r["receipt"]["status"], "pass")
        self.assertEqual(r["receipt"]["exit_code"], 0)
        self.assertEqual(r["receipt"]["result_kind"], "execution_verified")
        rec = r["receipt"]
        self.assertTrue(rec["session_detach_ok"])
        self.assertTrue(rec["script_unload_attempted"])
        self.assertTrue(rec["script_unload_ok"])
        self.assertEqual(rec["script_error_count"], 0)
        self.assertTrue(rec["expect_results"][0]["satisfied"])
        owned = rec["owned_spawn_pid"]
        self.assertIsInstance(owned, int)
        self.assertFalse(pid_running_sync(owned), "Owned spawned dummy sleeper survived normal completion cleanup")
        self.assertIsNone(tasklist_image_for(owned))
        events_file = r["out_dir"] / "events.jsonl"
        rows = [json.loads(line) for line in events_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), rec["messages_written_lines"])
        for row in rows:
            self.assertIn("index", row)
            self.assertIn("type", row)
            self.assertIn("message", row)
        trace_ev = [json.loads(x)["event"] for x in (self.site / "bridge_trace.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        life_events = [ev for ev in trace_ev if ev in ("process_spawned_os_pid", "script_load_end", "device_resume", "script_unload_call", "session_detach", "device_kill")]
        sorted_life = ["process_spawned_os_pid", "script_load_end", "device_resume", "script_unload_call", "session_detach", "device_kill"]
        self.assertEqual(life_events[:6], sorted_life)

    def test_09_rpc_positional_17_25_returns_42_and_nonlist_single_arg_echo(self):
        r = self.run_fake_bridge(["--rpc-only", "--rpc-call", "add:[17,25]", "--rpc-call", 'echo:"hello one arg"'], name_cue="rpc", via_cli=True)
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        calls = r["receipt"]["rpc_results"]
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0]["ok"])
        self.assertEqual(calls[0]["result"], 42)
        self.assertEqual(json.loads(calls[0]["result_preview_json"]), 42)
        self.assertEqual(calls[0]["preview_or_capped_sha256"], hashlib.sha256(b"42").hexdigest())
        self.assertEqual(calls[1]["result"], "hello one arg")
        self.assertFalse(calls[0]["preview_truncated"])


class PartTwoTests(ReFridaRunTests):
    def test_10_rpc_camel_and_snake_alias_fallback_on_attributeerror(self):
        r = self.run_fake_bridge(["--rpc-only", "--rpc-call", "readStatus:[7]", "--rpc-call", "fetch_items:[]"], name_cue="alias")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        calls = r["receipt"]["rpc_results"]
        self.assertEqual(calls[0]["result"], {"code": 21, "source": "read_status_method"})
        self.assertEqual([c["ok"] for c in calls], [True, True])
        self.assertEqual(calls[1]["result"], ["itemA", "itemB", 99])

    def test_11_independent_rpc_error_continues_vs_rpc_fail_fast_stops(self):
        self.set_scenario("rpc_error")
        cont = self.run_fake_bridge(["--rpc-only", "--rpc-call", "add:[3,5]", "--rpc-call", 'ping:"continue"'], name_cue="nofailfast")
        cshow = cont["receipt"]["rpc_results"]
        self.assertEqual(cont["rc"], 0, msg=str(cont["receipt"]["abort_conditions"]))
        self.assertFalse(cshow[0]["ok"])
        self.assertIn("error", cshow[0])
        self.assertTrue(cshow[1]["ok"])
        self.assertEqual((self.site / "ping_executed.txt").read_text(encoding="utf-8").strip(), "continue")
        (self.site / "ping_executed.txt").unlink()
        with_ff = self.run_fake_bridge(["--rpc-only", "--rpc-fail-fast", "--rpc-call", "add:[3,5]", "--rpc-call", 'ping:"never"'], name_cue="failfast")
        self.assertEqual(with_ff["rc"], 1)
        self.assertEqual(with_ff["receipt"]["status"], "fail")
        self.assertFalse(with_ff["receipt"]["rpc_fail_fast_did_not_abort"])
        self.assertEqual(with_ff["receipt"]["rpc_results"][1]["ok"], False)
        self.assertFalse((self.site / "ping_executed.txt").exists(), "fail-fast abort still executed skipped RPC function!")

    def test_12_syntax_compile_errors_clean_fail_exit1_no_unload_calls_and_no_traceback_stderr(self):
        scenarios_seen = [("syntax_fail", "send({ok:1});"), ("normal", 'var bad="SYNTAXFAIL"; send(bad);')]
        for scene, src in scenarios_seen:
            r = self.run_fake_bridge(script_text=src, use_scenario=scene, name_cue="syn_" + scene, via_cli=(scene == "syntax_fail"))
            self.assertEqual(r["rc"], 1)
            self.assertEqual(r["receipt"]["status"], "fail")
            self.assertEqual(r["receipt"]["exit_code"], 1)
            self.assertIn("Compilation failed", str(r["receipt"].get("compile_error")))
            self.assertTrue(r["receipt"]["session_detach_ok"])
            self.assertFalse(pid_running_sync(r["owned_pid"]))
            stderr_text = (r["out_dir"] / "bridge_stderr.log").read_bytes().decode("utf-8", errors="replace")
            self.assertNotIn("Traceback", stderr_text)
            unload_recording = self.site / "unload_calls.txt"
            self.assertFalse(unload_recording.exists(), "Syntax compile failure must not call script.unload")
        self.assertEqual((self.site / "unload_calls.txt").read_text(encoding="utf-8").splitlines() if (self.site / "unload_calls.txt").exists() else [], [])
        self.assertGreaterEqual(len((self.site / "detach_calls.txt").read_text(encoding="utf-8").splitlines()), 2)

    def test_13_unload_exception_caught_recorded_and_session_still_detaches(self):
        r = self.run_fake_bridge(script_text="// UNLOAD_THROW trigger\nsend(1);", name_cue="unload_err")
        self.assertEqual(r["rc"], 1)
        rec = r["receipt"]
        self.assertTrue(rec["script_unload_attempted"])
        self.assertFalse(rec["script_unload_ok"])
        self.assertTrue(rec["session_detach_ok"])
        self.assertFalse(pid_running_sync(r["owned_pid"]))
        self.assertEqual(len((self.site / "unload_calls.txt").read_text(encoding="utf-8").splitlines()), 1)

    def test_14_frida_runtime_error_messages_fail_by_default_or_pass_with_allowance(self):
        self.set_scenario("error_message")
        r1 = self.run_fake_bridge(["--expect-message-substring", "mred-fake-hello"], name_cue="err", via_cli=True)
        self.assertEqual(r1["rc"], 1)
        self.assertEqual(r1["receipt"]["status"], "fail")
        self.assertEqual(r1["receipt"]["script_error_count"], 1)
        self.assertTrue(r1["receipt"]["session_detach_ok"])
        self.assertFalse(pid_running_sync(r1["owned_pid"]))
        r2 = self.run_fake_bridge(["--allow-frida-script-errors", "1", "--expect-message-substring", "mred-fake-hello"], name_cue="err_allow")
        self.assertEqual(r2["rc"], 0, msg=r2["receipt"]["reason"])
        self.assertEqual(r2["receipt"]["script_error_count"], 1)
        self.assertEqual(r2["receipt"]["messages_dropped_after_cap"], 0)

    def test_15_attach_refuses_missing_expect_image_wrong_image_pid0_pid4_before_bridge(self):
        p = self.spawn_manual_sleeper()
        cases = [
            ["--attach-pid", str(p.pid)],
            ["--attach-pid", str(p.pid), "--expect-image-name", "definitely_wrong_image.exe"],
            ["--attach-pid", "0", "--expect-image-name", PYTHON_IMAGE],
            ["--attach-pid", "4", "--expect-image-name", PYTHON_IMAGE],
            ["--attach-pid", "5", "--expect-image-name", PYTHON_IMAGE],
        ]
        for flags in cases:
            out_dir = self.work / ("attach_ref_" + secrets.token_hex(3))
            rc, obj, err, raw = self.run_cli_env(["run", "--script-text", "send(1)", "--runtime-python", sys.executable,
                                                   "--out", str(out_dir), "--duration-s", "0.25"] + flags, use_fake=True)
            self.assertEqual(rc, 2, msg="case %s returned rc=%s body=%s" % (flags, rc, raw[:300]))
            self.assertEqual(err, b"")
            self.assertEqual(obj.get("status"), "error")
            self.assertIsNone(p.poll())
            self.assertTrue(pid_running_sync(p.pid))
            self.assertFalse((self.site / "attach_calls.txt").exists(), "refused attach still contacted device.attach!")
            self.assertFalse((out_dir / "frida_bridge.py").exists(), "attach refusal wrote bridge after guard failure")

    def test_16_attach_positive_discards_never_kills_manual_target_after_detach(self):
        p = self.spawn_manual_sleeper()
        actual_image = tasklist_image_for(p.pid)
        self.assertIsNotNone(actual_image)
        image_lower = actual_image.lower()
        out_dir = self.work / "attach_ok"
        env = dict(os.environ, PYTHONPATH=str(self.site), PYTHONDONTWRITEBYTECODE="1")
        tail = ["run", "--script-text", 'send({mode:"attach good"});', "--attach-pid", str(p.pid),
                "--expect-image-name", image_lower, "--runtime-python", sys.executable, "--out", str(out_dir), "--duration-s", "0.25"]
        rc, out, err, _ = self.run_cli_env(tail, use_fake=True)
        rec = json.loads((out_dir / "run_receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(rc, 0, msg=rec["reason"])
        self.assertEqual(rec["mode"], "attach")
        self.assertTrue(rec["load_ok"] and rec["session_detach_ok"])
        self.assertIsNone(p.poll())
        self.assertTrue(pid_running_sync(p.pid))
        self.assertEqual((self.site / "attach_calls.txt").read_text(encoding="utf-8").splitlines(), [str(p.pid)])
        self.assertEqual(len((self.site / "detach_calls.txt").read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(rec["target_details_extra"]["preflight_image_name"], actual_image)
        self.assertEqual(self.verify_cli(out_dir / "run_receipt.json")[0], 0)

    def test_17_many_messages_4000_uncapped_exact_stream_and_bounded_verify_memory(self):
        self.set_scenario("many_messages_4000")
        script_tag = '{"tag":"many4000"}'
        marker_for_script = '\n'
        r = self.run_fake_bridge(script_text='// ' + str(marker_for_script).strip() + '\n',
                                 flags_tail=["--expect-message-substring", "MSG_3999"], name_cue="many4000")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        rec = r["receipt"]
        self.assertEqual(rec["messages_received"], 4000)
        self.assertEqual(rec["messages_dropped_after_cap"], 0)
        self.assertEqual(rec["messages_written_lines"], 4000)
        self.assertEqual(rec["type_counts"].get("send"), 4000)
        with open(r["out_dir"] / "events.jsonl", "rb") as f:
            actual_lines = sum(1 for _line in f)
        self.assertEqual(actual_lines, 4000)
        tracemalloc.start()
        try:
            vrc, vobj = MOD.verify_receipt_file(r["out_dir"] / "run_receipt.json")
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(vrc, 0, msg=str(vobj)[:300])
        self.assertLess(peak_bytes, 32 * 1024 * 1024)
        vrc_c, vobj_c, err_v = self.verify_cli(r["out_dir"] / "run_receipt.json")
        self.assertEqual((vrc_c, vobj_c["status"]), (0, "pass"))
        self.assertEqual(err_v, b"")

    def test_18_max_messages_mb_1_cap_drops_remaining_and_bounds_disk(self):
        self.set_scenario("many_messages_4000")
        r = self.run_fake_bridge(["--max-messages-mb", "1", "--expect-message-substring", "MSG_0000"], name_cue="cap1mb")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        rec = r["receipt"]
        self.assertEqual(rec["messages_received"], 4000)
        self.assertGreater(rec["messages_dropped_after_cap"], 0)
        size_disk = (r["out_dir"] / "events.jsonl").stat().st_size
        self.assertLessEqual(size_disk, 1024 * 1024)
        self.assertEqual(rec["events_size_bytes"], size_disk)
        self.assertLess(rec["messages_written_lines"], 4000)
        tracemalloc.start()
        try:
            scan = MOD.stream_scan_events_jsonl(r["out_dir"] / "events.jsonl", ["MSG_"])
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(scan["type_counts"].get("send"), rec["messages_written_lines"])
        self.assertLess(peak, 32 * 1024 * 1024)
        self.assertLessEqual(len(scan["type_counts"]), 8)

    def test_19_bridge_hard_timeout_kills_bridge_and_owned_spawn_in_core_override(self):
        self.set_scenario("hang_forever")
        opts = {"script_text": "send(1);", "spawn_exe": sys.executable,
                "out": str(self.work / "spawn_timeout_core"), "duration_s": 0.3, "runtime_python": sys.executable}
        t0 = time.monotonic()
        rc, rec = MOD.run_core(opts, bridge_timeout_override_s=2.1, extra_env={"PYTHONPATH": str(self.site)})
        elapsed = time.monotonic() - t0
        own_pid = rec.get("owned_spawn_pid")
        bridge_pid = rec.get("bridge_pid")
        if isinstance(own_pid, int):
            TRACKED_KNOWN_PIDS.add(own_pid)
        self.assertEqual(rc, 1)
        self.assertEqual(rec["status"], "fail")
        self.assertTrue(rec["timed_out"])
        self.assertTrue(bridge_pid and not pid_running_sync(bridge_pid), "Bridge process still alive after outer timeout kill")
        self.assertTrue(isinstance(own_pid, int) and not pid_running_sync(own_pid), "Owned spawned dummy alive after timeout cleanup")
        self.assertIsNone(tasklist_image_for(own_pid))
        self.assertLess(elapsed, 2.1 + 8.0)
        saved = json.loads(Path(rec["receipt_path"]).read_text(encoding="utf-8"))
        self.assertTrue(MOD.receipt_self_hash_valid(saved))
        self.assertTrue(rec["owned_spawn_timeout_cleanup"])


    def test_20_bridge_hard_timeout_in_attach_mode_preserves_target_process(self):
        self.set_scenario("hang_forever")
        p = self.spawn_manual_sleeper()
        opts = {"script_text": "send(1);", "attach_pid": str(p.pid), "expect_image_name": PYTHON_IMAGE,
                "out": str(self.work / "attach_timeout_preserved"), "duration_s": 0.3, "runtime_python": sys.executable}
        t0 = time.monotonic()
        rc, rec = MOD.run_core(opts, bridge_timeout_override_s=2.0, extra_env={"PYTHONPATH": str(self.site)})
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1)
        self.assertTrue(rec["timed_out"])
        self.assertEqual(rec["status"], "fail")
        self.assertIsNone(p.poll(), "Attach-mode timeout wrongly killed target process")
        self.assertTrue(pid_running_sync(p.pid))
        self.assertFalse(pid_running_sync(rec["bridge_pid"]), "Timeout bridge process persists")
        self.assertTrue(rec["attach_timeout_cleanup_status"]["attach_target_never_terminated_by_bridge_parent_on_timeout"])
        self.assertLess(elapsed, 2.0 + 8.0)


class PartTwoExtraTests(ReFridaRunTests):
    def test_21_public_cli_timeout_total_s_requires_plus_15_margin_and_clean_refusal(self):
        target_out = self.work / "public_timeout_margin_refusal"
        args = ["run", "--script-text", "send(1);", "--spawn-exe", sys.executable, "--out", str(target_out),
                "--duration-s", "0.3", "--timeout-total-s", "10"]
        rc, obj, err, _ = self.run_cli_env(args, use_fake=True)
        self.assertEqual(rc, 2)
        self.assertEqual(err, b"")
        self.assertEqual(obj.get("error_code"), "timeout_below_safety_margin")
        self.assertEqual(obj.get("status"), "error")
        self.assertFalse((target_out / "frida_bridge.py").exists())
        self.assertFalse((self.site / "spawned_pids.txt").exists(), "Refused timeout budget still spawned target process")


    def test_22_spawn_signature_positional_fallback_via_inspect(self):
        (self.site / "positional_spawn.flag").write_text("1", encoding="ascii")
        r = self.run_fake_bridge(["--expect-message-substring", "mred-fake-hello"], name_cue="possig")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        received = json.loads((self.site / "last_spawn_argv.json").read_text(encoding="utf-8"))
        self.assertIsInstance(received, list)
        self.assertEqual([str(x) for x in received[1:]], ["-B", "probe arg with spaces"])
        self.assertEqual(Path(received[0]).resolve(), Path(sys.executable).resolve())
        self.assertFalse(pid_running_sync(r["owned_pid"]))


    def test_23_exports_property_fallback_and_single_dict_argument_wrapping(self):
        (self.site / "force_exports_only.flag").write_text("1", encoding="ascii")
        r = self.run_fake_bridge(["--rpc-only", "--rpc-call", "add:[6,7]", "--rpc-call", 'echo:{"k":[2,3]}'], name_cue="exp_only")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        calls = r["receipt"]["rpc_results"]
        self.assertEqual(calls[0]["result"], 13)
        self.assertEqual(calls[1]["result"], {"k": [2, 3]}, msg=str(calls[1]))


    def test_24_explicit_leave_running_preserved_and_cleaned_by_tests_only(self):
        r1 = self.run_fake_bridge(["--leave-running"], name_cue="leave_running")
        self.assertEqual(r1["rc"], 0, msg=r1["receipt"]["reason"])
        own = r1["owned_pid"]
        self.assertIsNotNone(own)
        TRACKED_KNOWN_PIDS.add(int(own))
        try:
            self.assertTrue(pid_running_sync(int(own)))
            self.assertTrue(r1["receipt"]["leave_running"])
            self.assertTrue(r1["receipt"]["target_process_alive_after"])
        finally:
            for _attempt in range(8):
                if not pid_running_sync(int(own)):
                    break
                terminate_marker_verified_cim_instances()
                time.sleep(0.1)
            self.assertFalse(pid_running_sync(int(own)), "left-running target test could not cleanse marker-sleeper")


    def test_25_verify_clean_run_detects_events_byte_flip_and_receipt_payload_tamper(self):
        r = self.run_fake_bridge(["--expect-message-substring", "NORMAL_FIRST_TAGETTE"], name_cue="verify_clean")
        self.assertEqual(r["rc"], 0)
        rec_path = r["out_dir"] / "run_receipt.json"
        ev_path = r["out_dir"] / "events.jsonl"
        good_receipt_bytes = rec_path.read_bytes()
        good_ev_bytes = ev_path.read_bytes()
        self.assertEqual(self.verify_cli(rec_path)[0], 0)
        tampered_ev = bytes([good_ev_bytes[0] ^ 1]) + good_ev_bytes[1:]
        self.assertEqual(len(tampered_ev), len(good_ev_bytes))
        ev_path.write_bytes(tampered_ev)
        try:
            rc1, obj1, _ = self.verify_cli(rec_path)
            self.assertEqual(rc1, 1)
            self.assertEqual(obj1["status"], "fail")
            self.assertTrue(any("sha256" in s for s in obj1["failure_hashes"]))
        finally:
            ev_path.write_bytes(good_ev_bytes)
        body_tampered = json.loads(good_receipt_bytes.decode("utf-8"))
        body_tampered["status"] = "totally_forged_pass_value"
        rec_path.write_text(json.dumps(body_tampered, indent=1), encoding="utf-8")
        try:
            rc2, obj2, _ = self.verify_cli(rec_path)
            self.assertEqual(rc2, 1)
            self.assertIn("receipt_payload_hash_mismatch", obj2["failure_hashes"])
            direct_rc, direct_obj = MOD.verify_receipt_file(rec_path)
            self.assertEqual((direct_rc, direct_obj["status"]), (1, "fail"))
        finally:
            rec_path.write_bytes(good_receipt_bytes)
        self.assertEqual(self.verify_cli(rec_path)[0], 0)
        self.assertEqual(ev_path.read_bytes(), good_ev_bytes)


    def test_26_verify_detects_missing_artifacts_and_prevents_rehashed_path_escapes(self):
        r = self.run_fake_bridge(name_cue="verify_missing_escape")
        self.assertEqual(r["rc"], 0)
        rec_path = r["out_dir"] / "run_receipt.json"
        orig_rec = rec_path.read_bytes()
        log_file = r["out_dir"] / "bridge_stdout.log"
        moved = self.root / "bridge_stdout_moved_preserve.log"
        os.replace(str(log_file), str(moved))
        try:
            rc1, obj1, _ = self.verify_cli(rec_path)
            self.assertEqual(rc1, 1)
            self.assertTrue(any("missing_artifact" in s for s in obj1["failure_hashes"]))
        finally:
            os.replace(str(moved), str(log_file))
        self.assertEqual(self.verify_cli(rec_path)[0], 0)
        outside = self.root / "outside_work_root_canonical_target.bin"
        outside.write_bytes(b"OUTSIDE_TARGET_BYTES_NOT_ALLOWED_INSIDE_RECEIPT_DIR")
        body = json.loads(orig_rec.decode("utf-8"))
        body["artifacts"]["sneaky_escape"] = {
            "path": "../../outside_work_root_canonical_target.bin",
            "sha256": hashlib.sha256(outside.read_bytes()).hexdigest(), "bytes": outside.stat().st_size,
        }
        forged = MOD.receipt_with_self_hash(body)
        rec_path.write_bytes(MOD.canonical_json_bytes(forged))
        try:
            rc2, obj2, _ = self.verify_cli(rec_path)
            self.assertEqual(rc2, 1)
            self.assertIn("artifact_unsafe_relative_path:sneaky_escape", obj2["failure_hashes"])
        finally:
            rec_path.write_bytes(orig_rec)
        self.assertEqual(self.verify_cli(rec_path)[0], 0)


    def test_27_verify_malformed_json_or_missing_receipt_file_returns_exit2_clean_error(self):
        bad_file = self.root / "corrupted_schema_manifest.json"
        bad_file.write_bytes(b'{"schema_version": 1, "atypi": ')
        rc, obj, err, raw = self.run_cli_env(["verify", "--receipt", str(bad_file)], use_fake=False)
        self.assertEqual(rc, 2)
        self.assertEqual(err, b"")
        self.assertEqual(obj["status"], "error")
        self.assertEqual(len(raw.strip().splitlines()), 1)
        rc2, obj2, err2, _ = self.run_cli_env(["verify", "--receipt", str(self.root / "no_such_receipt_file.json")], use_fake=False)
        self.assertEqual((rc2, obj2["status"], err2), (2, "error", b""))


    def test_28_extra_env_and_file_immutability_warranty_and_lf_json_receipt(self):
        js_file = self.root / "immutable_input_script_buffer.js"
        source_text = 'send({marker:"lf-test"});\nvar selfRef = 1000;'
        js_file.write_bytes(source_text.encode("utf-8"))
        source_before = js_file.read_bytes()
        out_dir = self.work / "extra_env_api_run"
        rc, receipt = MOD.run(script_file=str(js_file), script_text=None, spawn_exe=sys.executable,
                              spawn_arg=[], out=str(out_dir), duration_s=0.25, runtime_python=sys.executable,
                              expect_message_substring=["mred-fake-hello"],
                              extra_env={"PYTHONPATH": str(self.site)})
        self.assertEqual(rc, 0, msg=str(receipt)[:400])
        self.assertEqual(js_file.read_bytes(), source_before)
        self.assertEqual(receipt["input_sha256_before"], receipt["input_sha256_after"])
        self.assertEqual(receipt["binary_sha256_before"], receipt["binary_sha256_after"])
        raw_rec = Path(receipt["receipt_path"]).read_bytes()
        self.assertEqual(raw_rec.count(b"\r"), 0)
        self.assertTrue(MOD.receipt_self_hash_valid(json.loads(raw_rec.decode("utf-8"))))
        self.assertFalse(pid_running_sync(receipt["owned_spawn_pid"]))


    def test_29_import_has_zero_subprocess_popen_side_effect_and_never_imports_frida(self):
        def fail_spawn(*a, **k):
            raise AssertionError("importing ReFridaRun module attempted subprocess execution")
        pyc_pattern = TOOLS_DIR / "__pycache__" / "ReFridaRun"
        before_pyc_top = list(TOOLS_DIR.glob("ReFridaRun*.pyc"))
        with mock.patch.object(subprocess, "Popen", side_effect=fail_spawn), mock.patch.object(subprocess, "run", side_effect=fail_spawn):
            spec = importlib.util.spec_from_file_location("refrida_fresh_isolation_test", str(TOOL_PATH))
            fresh = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fresh)
        self.assertNotIn("frida", vars(fresh))
        self.assertTrue(callable(fresh.run_core))
        self.assertEqual(before_pyc_top, list(TOOLS_DIR.glob("ReFridaRun*.pyc")))


    def test_30_pure_lock_owner_token_init_device_and_foreign_token_protection(self):
        private_lock = self.work / "private_unit_fake_step_lock.lock"
        self.assertFalse(private_lock.exists())
        with mock.patch.object(MOD, "host_memory_pressure_ok", return_value=True):
            with MOD.acquire_heavy_tool_lock(lock_dir=str(private_lock), label="unit_private_test") as guard_info:
                token = guard_info["token"]
                self.assertTrue(token)
                self.assertFalse(MOD.is_stale_heavy_lock(private_lock))
                owner_text = (private_lock / "owner.json").read_text(encoding="utf-8")
                self.assertIn(token, owner_text)
                (private_lock / "owner.json").write_text(json.dumps({"pid": 4, "token": "OtherHolderToken_999"}), encoding="utf-8")
            self.assertTrue(private_lock.is_dir(), "Exiting context deleted another holder's lock token directory")
            self.assertTrue((private_lock / "owner.json").is_file())
        self.assertFalse(MOD.clear_token_lock_safe(private_lock, "wrong_wrong_token"))
        self.assertTrue(private_lock.is_dir())
        self.assertTrue(MOD.clear_token_lock_safe(private_lock, "OtherHolderToken_999"))
        self.assertFalse(private_lock.exists())
        self.assertFalse(MOD.is_heavy_tool_argv([sys.executable, "-B", str(TOOL_PATH), "run"]))


    def test_31_64kb_preview_truncation_flag_with_exact_full_stream_sha256(self):
        r = self.run_fake_bridge(["--rpc-only", "--rpc-call", "make_long_string:[90000]"], name_cue="longpreview")
        self.assertEqual(r["rc"], 0, msg=r["receipt"]["reason"])
        item = r["receipt"]["rpc_results"][0]
        self.assertTrue(item["ok"])
        self.assertIs(item["preview_truncated"], True)
        self.assertLessEqual(len(item["result_preview_json"].encode("utf-8")), 65536)
        expected_hash = hashlib.sha256(json.dumps("M" * 90000).encode("utf-8")).hexdigest()
        self.assertEqual(item["preview_or_capped_sha256"], expected_hash)
        self.assertEqual(item["result"], "M" * 90000)


    def test_32_bad_utf8_script_file_long_or_empty_spawn_args_refused_cleanly(self):
        bad_ucs = self.root / "invalid_utf8_script.js"
        bad_ucs.write_bytes(b'var x = "\xff\xfe\xfd";')
        empty_arg_script_file = self.root / "mini_ok.js"
        empty_arg_script_file.write_text("send(1);", encoding="utf-8")
        base_case = ["run", "--script-file", str(bad_ucs), "--spawn-exe", sys.executable,
                     "--out", str(self.work / "badutf8_out"), "--duration-s", "0.25"]
        rc, obj, err, _ = self.run_cli_env(base_case, use_fake=True)
        self.assertEqual((rc, obj["status"], err), (2, "error", b""))
        for token_arg in ("", "x" * 2049):
            out_dir = self.work / ("bad_spawn_arg_" + str(len(token_arg)))
            args = ["run", "--script-file", str(empty_arg_script_file), "--spawn-exe", sys.executable,
                    "--spawn-arg", token_arg, "--out", str(out_dir), "--duration-s", "0.25"]
            arc, aobj, aerr, _ = self.run_cli_env(args, use_fake=True)
            self.assertEqual((arc, aobj["status"], aerr), (2, "error", b""))
            self.assertFalse((out_dir / "frida_bridge.py").exists())


class PartFinalTests(ReFridaRunTests):
    def test_zz_99_zero_remaining_suite_owned_dummy_processes(self):
        live_marker_pids = query_suite_marker_process_ids()
        try:
            self.assertGreater(len(SUITE_MARKER), 20)
            self.assertEqual(isinstance(live_marker_pids, list), True)
            self.assertEqual(live_marker_pids, [], msg="Win32 process query found surviving mred_tasklst marker processes: %s" % live_marker_pids)
        finally:
            terminate_marker_verified_cim_instances()


def collect_all_ledger_pids() -> set:
    found = set(int(p) for p in TRACKED_KNOWN_PIDS)
    for site in SITES_FOR_ATEXIT:
        ledger = Path(site) / "spawned_pids.txt"
        if ledger.is_file():
            for line in ledger.read_text(encoding="ascii").splitlines():
                token = line.strip()
                if token.isdigit():
                    found.add(int(token))
    return found


def query_suite_marker_process_ids() -> list:
    if os.name != "nt":
        return []
    ps_cmd = (
        "Get-CimInstance Win32_Process -Filter \"Name='" + PYTHON_IMAGE.replace("'", "") +
        "'\" | Where-Object { $_.CommandLine -like '*" + SUITE_MARKER + "*' } | Select-Object -ExpandProperty ProcessId"
    )
    cp = subprocess.run(["powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=30, creationflags=creation_flags())
    out = []
    for line in decode_bytes(cp.stdout).splitlines():
        text = line.strip()
        if text.isdigit():
            out.append(int(text))
    return out


def flatten_suite(sorted_suite) -> list:
    output = []
    for item in sorted_suite:
        if isinstance(item, unittest.TestSuite):
            output.extend(flatten_suite(item))
        else:
            output.append(item)
    return sorted(output, key=lambda test_obj: test_obj._testMethodName)


def handle_refrida_test_cli_arguments() -> None:
    raw_tail_args = list(sys.argv[1:])
    if len(raw_tail_args) == 0:
        return None
    if raw_tail_args in (["-h"], ["--help"]):
        sys.stdout.write("usage: Test-ReFridaRun.py [--help]\n\nRuns deterministic offline test suite (33 cases) when invoked without options. Subprocess dummy children are confined by test harness contracts.\n")
        sys.stdout.flush()
        raise SystemExit(0)
    error_body_singleton = {"status": "error", "ok": False, "error_code": "unsupported_test_suite_cli_arguments",
                            "message": "Run test suite without options; use --help for usage.", "error_type": "ToolInputError",
                            "exit_code": 2, "received_argument_count": len(raw_tail_args)}
    sys.stdout.write(json.dumps(error_body_singleton, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    raise SystemExit(2)


def run_tests_main() -> int:
    handle_refrida_test_cli_arguments()
    T0 = time.monotonic()
    suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    ordered_tests = flatten_suite(suite)
    result = unittest.TestResult()
    for test_obj in ordered_tests:
        test_obj.run(result)
    failed = len(result.failures) + len(result.errors)
    skipped = len(result.skipped)
    count = result.testsRun
    passed = count - failed - skipped
    compact_rows = []
    for test_obj, exc_text in (result.failures + result.errors):
        tail_line = exc_text.strip().splitlines()[-1] if exc_text.strip() else "unknown failure"
        compact_rows.append({"test": test_obj.id()[-110:], "detail": tail_line[:400]})
    ok = failed == 0 and skipped == 0 and passed == count and count >= 26
    body = {
        "status": "pass" if ok else "fail", "ok": ok, "count": count, "passed": passed,
        "failed": failed, "skipped": skipped, "testsRun": count, "failures_preview": compact_rows[:40],
        "elapsed_s": round(time.monotonic() - T0, 3), "suite_token_hex_present_for_final_verify": True,
    }
    raw = (json.dumps(body, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run_tests_main())
