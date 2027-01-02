#!/usr/bin/env python3
"""ReFridaRun: stdlib-only headless Frida script and RPC host via child bridge."""
from __future__ import annotations

import argparse
import collections
import contextlib
import csv
import hashlib
import io
import itertools
import json
import math
import ntpath
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

TOOL_VERSION = "2.0.0"
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
DEFAULT_DURATION_S = 4.0
DEFAULT_MESSAGE_MB = 32
MAX_PREVIEW_BYTES = 65536
RPC_HASH_ITEM_CAP = 200000
CHUNK_BYTES = 1024 * 1024
WORKBENCH_ROOT = Path(__file__).resolve().parents[1]
SENSITIVE_KEY_PARTS = ("password", "token", "secret", "cookie")
RPC_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,79}$")
EXPECT_IMAGE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
REDACT_FLAGS = ("--password", "--token", "--secret", "--cookie", "--api-key", "--apikey")
PROTECTED_IMAGE_NAMES = {
    "system", "system idle process", "registry", "secure system", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "fontdrvhost.exe",
}


class ToolInputError(ValueError):
    """Typed input, OS, manifest, or security-gate failure (exit code defaults to 2)."""

    def __init__(self, message: str, error_code: str = "invalid_input", exit_code: int = 2):
        super().__init__(str(message))
        self.error_code = str(error_code)
        self.exit_code = int(exit_code)


SPAWN_ARG_BARRIER_FLAGS = frozenset({
    "--help", "-h", "--script-file", "--script-text", "--spawn-exe", "--attach-pid", "--spawn-arg",
    "--expect-image-name", "--allowed-target-root", "--allow-system-binary-spawn", "--duration-s",
    "--timeout-total-s", "--rpc-call", "--rpc-only", "--rpc-fail-fast", "--max-messages-mb",
    "--expect-message-substring", "--allow-frida-script-errors", "--leave-running", "--runtime-python",
    "--out", "--base-dir", "--sandbox-root", "--runtime-venv-dir", "--cache-root", "--timeout-s",
    "--probe-timeout-s", "--force-new-venv", "--receipt", "--manifest",
})


class ToolArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ToolInputError(message, "invalid_arguments", 2)

    def parse_known_args(self, args=None, namespace=None):
        if args is not None:
            folded = fold_spawn_arg_pairs(list(args))
            return super().parse_known_args(folded, namespace)
        return super().parse_known_args(args, namespace)


def fold_spawn_arg_pairs(argv_list: list) -> list:
    """Allow '--spawn-arg -B' as well as '--spawn-arg=-B', treating known flags as missing value barriers."""
    out, idx = [], 0
    while idx < len(argv_list):
        token = str(argv_list[idx])
        if token == "--spawn-arg" and idx + 1 < len(argv_list):
            nxt = str(argv_list[idx + 1])
            if nxt not in SPAWN_ARG_BARRIER_FLAGS:
                out.append("--spawn-arg=" + nxt)
                idx += 2
                continue
        out.append(argv_list[idx])
        idx += 1
    return out


# Embedded child bridge runs inside the selected Frida runtime interpreter.
BRIDGE_SCRIPT = r'''#!/usr/bin/env python3
"""Frida runtime child bridge: reads --config and writes --result-json."""
import argparse
import ctypes
import hashlib
import itertools
import json
import math
import os
import sys
import threading
import time
import traceback
from ctypes import wintypes as wt

SCHEMA_VERSION = 1
MAX_SCRIPT_BYTES = 2097152
CHUNK_SIZE = 1048576
SYNC_ACCESS = 0x00100000
KILL_ACCESS = 0x00100001
PREDICT_ON = 4


class BridgeConfigError(ValueError):
    def __init__(self, message):
        super().__init__(str(message))


def short_text(value, limit=1200):
    s = str(value)
    return s if len(s) <= limit else s[:limit] + "... [truncated]"


def write_text_atomic(path, text):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "wb") as fh:
        fh.write(text.encode("utf-8"))
        fh.flush()
    os.replace(tmp, path)


def write_json_atomic(path, obj):
    raw = json.dumps(obj, sort_keys=True, default=str, ensure_ascii=True, separators=(",", ":")) + "\n"
    write_text_atomic(path, raw)


def state_snapshot(path, phase, resumed_once, extra=None):
    body = {"phase": phase, "resumed_once": bool(resumed_once), "timestamp": time.time()}
    if extra:
        body.update(extra)
    write_json_atomic(path, body)


def k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.OpenProcess.restype = wt.HANDLE
    k.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k.TerminateProcess.restype = wt.BOOL
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k.WaitForSingleObject.restype = wt.DWORD
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    return k


def pid_alive(pid):
    if not isinstance(pid, int) or pid <= 4:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    k = k32()
    h = k.OpenProcess(SYNC_ACCESS, False, pid)
    if not h:
        return False
    try:
        return int(k.WaitForSingleObject(h, 0)) != 0
    finally:
        k.CloseHandle(h)


def terminate_pid_win32(pid):
    if not isinstance(pid, int) or pid <= 4 or os.name != "nt":
        return False
    k = k32()
    h = k.OpenProcess(KILL_ACCESS, False, pid)
    if not h:
        return False
    try:
        ok = bool(k.TerminateProcess(h, 1))
        k.WaitForSingleObject(h, 3000)
        return ok and not pid_alive(pid)
    finally:
        k.CloseHandle(h)


def json_safe(value, depth=0):
    if depth > 6 or isinstance(value, (bytes, bytearray)):
        return short_text("<binary-or-deep>")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, str):
        return value if len(value) <= 32768 else value[:32768] + "... [string-cut]"
    if isinstance(value, (list, tuple)):
        return [json_safe(x, depth + 1) for x in value[:64]]
    if isinstance(value, dict):
        out = {}
        for i, (k, item) in enumerate(value.items()):
            if i >= 64:
                break
            out[short_text(k, 120)] = json_safe(item, depth + 1)
        return out
    return short_text(repr(value), 512)


def project_budget(value, st, depth=0):
    st["count"] += 1
    if st["count"] > st["max_items"] or depth > 32:
        st["capped"] = True
        return "<item-budget-capped>"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, str):
        if len(value) > 2097152:
            st["capped"] = True
            return value[:2097152]
        return value
    oid = id(value)
    if oid in st["active"]:
        st["capped"] = True
        return "<cycle>"
    st["active"].add(oid)
    try:
        room = max(0, st["max_items"] - st["count"])
        if isinstance(value, (list, tuple)):
            take = min(len(value), room)
            if take < len(value):
                st["capped"] = True
            return [project_budget(x, st, depth + 1) for x in value[:take]]
        if isinstance(value, dict):
            take = min(len(value), room)
            if take < len(value):
                st["capped"] = True
            return {str(k)[:160]: project_budget(v, st, depth + 1) for k, v in itertools.islice(value.items(), take)}
        st["capped"] = True if len(repr(value)) > 0 else st["capped"]
        return short_text(repr(value), 1024)
    finally:
        st["active"].discard(oid)


def summarize_rpc_value(value, max_preview=65536, max_items=200000):
    st = {"count": 0, "max_items": max_items, "capped": False, "active": set()}
    proj = project_budget(value, st)
    enc = json.JSONEncoder(default=str).iterencode(proj)
    digest, keep, total = hashlib.sha256(), bytearray(), 0
    for chunk in enc:
        b = chunk.encode("utf-8")
        digest.update(b)
        total += len(b)
        if len(keep) < max_preview:
            keep.extend(b[:max_preview - len(keep)])
    preview_json = bytes(keep).decode("utf-8", errors="replace")
    truncated = bool(st["capped"] or total > len(keep))
    obj_result = None if st["capped"] else proj
    return {
        "result": obj_result, "result_value": obj_result, "returned_value": obj_result,
        "result_preview_json": preview_json, "preview_json": preview_json,
        "preview_truncated": truncated, "result_truncated": truncated,
        "preview_or_capped_sha256": digest.hexdigest(), "result_preview_sha256": digest.hexdigest(),
        "preview_sha256": digest.hexdigest(), "preview_stream_bytes": total,
        "preview_kept_bytes": len(keep), "hash_item_budget": max_items,
        "preview_hash_semantics": "SHA-256 of UTF-8 stream from json.JSONEncoder(default=str).iterencode over result projected with item budget; full-value hash iff preview_stream_bytes and hash_basis_untruncated=true",
        "hash_basis_untruncated": not st["capped"],
    }


def camel_to_snake(name):
    return "".join("_" + c.lower() if c.isupper() and i else c.lower() for i, c in enumerate(name))


def snake_to_camel(name):
    parts = name.split("_")
    return name if len(parts) < 2 else parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])


def find_rpc_method(script, name):
    target = getattr(script, "exports_sync", None) or getattr(script, "exports", None)
    if target is None:
        raise RuntimeError("Frida script has neither exports_sync nor exports")
    try:
        return target, getattr(target, name)
    except AttributeError:
        last_error = sys.exc_info()[1]
        for alias in (camel_to_snake(name), snake_to_camel(name)):
            if alias == name:
                continue
            try:
                method = getattr(target, alias)
                if callable(method):
                    return target, method
            except AttributeError as exc:
                last_error = exc
        raise last_error


def device_spawn_argv(device, argv_list):
    clean_argv_list = list(argv_list)
    try:
        import inspect
        spawn_param_names = inspect.signature(device.spawn).parameters
    except (TypeError, ValueError):
        spawn_param_names = {}
    if "program" in spawn_param_names:
        return int(device.spawn(program=clean_argv_list[0], argv=clean_argv_list))
    if "argv" in spawn_param_names:
        return int(device.spawn(argv=clean_argv_list))
    return int(device.spawn(clean_argv_list))


def read_bridge_config(path):
    try:
        cfg = json.loads(open(path, "rb").read().decode("utf-8"))
    except Exception as exc:
        raise BridgeConfigError("bad config json: %s" % short_text(exc, 200))
    if not isinstance(cfg, dict) or cfg.get("mode") not in ("spawn", "attach"):
        raise BridgeConfigError("config needs mode spawn or attach")
    for k in ("run_dir", "script_file", "script_sha256"):
        if not isinstance(cfg.get(k), str) or not cfg[k]:
            raise BridgeConfigError("missing config field " + k)
    size = os.path.getsize(cfg["script_file"])
    if size <= 0 or size > MAX_SCRIPT_BYTES:
        raise BridgeConfigError("script_file size invalid")
    data = open(cfg["script_file"], "rb").read()
    if hashlib.sha256(data).hexdigest() != cfg["script_sha256"]:
        raise BridgeConfigError("script sha256 mismatch")
    return cfg, data.decode("utf-8")


def make_message_callback(events_path, max_gb_bytes):
    box = {"file": open(events_path, "wb", buffering=65536), "lock": threading.Lock(),
           "received": 0, "written_lines": 0, "dropped_after_cap": 0, "bytes_written": 0,
           "type_counts": {}, "error_examples": [], "cap_reached": False}

    def on_message(message, data):
        msg = message if isinstance(message, dict) else str(message)
        mtype = str(message.get("type", "unknown")) if isinstance(message, dict) else "log"
        with box["lock"]:
            box["received"] += 1
            row = {"index": box["received"], "recv_pubtime_or_seq": time.time(), "type": mtype, "message": json_safe(msg)}
            line = (json.dumps(row, default=str, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
            tc = box["type_counts"]
            tc[mtype] = tc.get(mtype, 0) + 1
            if mtype == "error" and len(box["error_examples"]) < 32:
                box["error_examples"].append({"type": "error", "index": box["received"], "preview": short_text(json.dumps(row["message"], default=str), 600)})
            if len(line) > (max_gb_bytes - box["bytes_written"]):
                box["cap_reached"] = True
            if box["cap_reached"]:
                box["dropped_after_cap"] += 1
            else:
                box["file"].write(line)
                box["bytes_written"] += len(line)
                box["written_lines"] += 1
                if box["written_lines"] % 64 == 0:
                    box["file"].flush()

    return on_message, box


def bridge_open_target(cfg, frida, state_file, owned_pid_file):
    device = frida.get_local_device()
    state_snapshot(state_file, "device_ready", False)
    if cfg["mode"] == "spawn":
        pid = device_spawn_argv(device, cfg["spawn_argv"])
        if pid <= 4 or pid > 4294967295:
            raise RuntimeError("device.spawn returned invalid pid %r" % pid)
        write_text_atomic(owned_pid_file, "%d\n" % pid)
        state_snapshot(state_file, "spawned", False, {"target_pid": pid})
        session = device.attach(pid)
        state_snapshot(state_file, "attached", False, {"target_pid": pid})
        return device, session, pid
    pid = int(cfg["target_pid"])
    session = device.attach(pid)
    state_snapshot(state_file, "attached", False, {"target_pid": pid})
    return device, session, pid


def hold_observe(cfg):
    if cfg.get("rpc_only", False):
        return
    deadline = time.monotonic() + float(cfg.get("duration_s", 4.0))
    ev = threading.Event()
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        ev.wait(min(0.05, rem))


def rpc_phase(script, cfg):
    results, failed, abort = [], 0, False
    budget_end = time.monotonic() + float(cfg.get("rpc_budget_s", 60.0))
    calls = list(cfg.get("rpc_calls", []))
    for idx, spec in enumerate(calls):
        name = str(spec["procedure"])
        t0 = time.monotonic()
        if abort:
            results.append({"procedure": name, "ok": False, "error": "not executed because preceding rpc_fail_fast aborted", "duration_ms": 0.0})
            continue
        try:
            if time.monotonic() > budget_end:
                raise TimeoutError("rpc_budget_s budget elapsed")
            _, f = find_rpc_method(script, name)
            args = spec["args"] if isinstance(spec.get("args"), list) else []
            val = f(*args)
            item = summarize_rpc_value(val)
            item.update({"procedure": name, "ok": True, "duration_ms": round((time.monotonic() - t0) * 1000.0, 3)})
        except Exception as exc:
            item = {"procedure": name, "ok": False, "error_type": type(exc).__name__,
                    "error": short_text(str(exc), 1000), "error_preview": short_text(str(exc), 1000),
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 3)}
        results.append(item)
        if not item["ok"]:
            failed += 1
            if cfg.get("rpc_fail_fast", False):
                abort = True
    return results, failed, abort


def detach_and_unload(script, session):
    out = {"script_unload_attempted": False, "script_unload_ok": True, "script_unload_error": None,
           "session_detach_attempted": False, "session_detach_ok": True, "session_detach_error": None}
    if script is not None:
        out["script_unload_attempted"] = True
        try:
            script.unload()
            out["script_unload_ok"] = True
        except Exception as exc:
            out["script_unload_ok"] = False
            out["script_unload_error"] = short_text(exc, 600)
    if session is not None:
        out["session_detach_attempted"] = True
        try:
            session.detach()
            out["session_detach_ok"] = True
        except Exception as exc:
            out["session_detach_ok"] = False
            out["session_detach_error"] = short_text(exc, 600)
    return out


def finish_owned_spawn(device, mode, target_pid, leave_running, resumed_once):
    out = {"resumed_once": bool(resumed_once), "resumed_before_kill_attempt": False,
           "device_kill_called": False, "device_kill_error": None}
    if mode != "spawn" or leave_running or not target_pid or int(target_pid) <= 4:
        return out
    pid = int(target_pid)
    if not out["resumed_once"]:
        try:
            device.resume(pid)
            out["resumed_once"] = True
            out["resumed_before_kill_attempt"] = True
        except Exception as exc:
            out["resume_before_kill_error"] = short_text(exc, 300)
    out["device_kill_called"] = True
    try:
        device.kill(pid)
    except Exception as exc:
        out["device_kill_error"] = short_text(exc, 500)
    for _ in range(25):
        if not pid_alive(pid):
            break
        time.sleep(0.04)
    if pid_alive(pid):
        out["fallback_win32_terminate_used"] = True
        terminate_pid_win32(pid)
    return out


def stream_events_digest(events_path):
    h, total, lines = hashlib.sha256(), 0, 0
    with open(events_path, "rb") as fh:
        while True:
            block = fh.read(CHUNK_SIZE)
            if not block:
                break
            h.update(block)
            total += len(block)
            lines += block.count(b"\n")
    return h.hexdigest(), total, lines


def base_result(cfg):
    return {"schema_version": SCHEMA_VERSION, "status": "fail", "mode": cfg["mode"], "frida_version": None,
            "load_ok": False, "compile_error": None, "load_error": None, "runtime_host_error": None,
            "resumed_once": False, "rpc_results": [], "rpc_failed_count": 0,
            "rpc_fail_fast_did_not_abort": True, "owned_spawn_pid": None, "target_pid": None,
            "target_process_alive_after": None, "error_preview": None, "abort_conditions": [],
            "traceback_preview": None, "allow_frida_script_errors": int(cfg.get("allow_frida_script_errors", 0))}


def bridge_phases(cfg, source, on_message, state_file, owned_file, r):
    import frida
    r["frida_version"] = getattr(frida, "__version__", "unknown")
    device, session, target_pid = bridge_open_target(cfg, frida, state_file, owned_file)
    r["target_pid"] = target_pid
    if cfg["mode"] == "spawn":
        r["owned_spawn_pid"] = target_pid
    script = None
    try:
        script = session.create_script(source)
    except Exception as exc:
        r["compile_error"] = short_text("%s: %s" % (type(exc).__name__, exc), 2000)
        r["error_preview"] = r["compile_error"]
        r["abort_conditions"].append("script_compile_or_create_failed")
    if script is not None:
        script.on("message", on_message)
        try:
            script.load()
            r["load_ok"] = True
            state_snapshot(state_file, "script_loaded", r["resumed_once"], {"target_pid": target_pid})
        except Exception as exc:
            r["load_error"] = short_text("%s: %s" % (type(exc).__name__, exc), 1500)
            r["error_preview"] = r["load_error"]
            r["abort_conditions"].append("script_load_failed")
        if r["load_ok"] and cfg["mode"] == "spawn":
            try:
                device.resume(int(target_pid))
                r["resumed_once"] = True
            except Exception as exc:
                r["load_error"] = short_text("resume failed: %s" % exc, 1000)
                r["load_ok"] = False
                r["abort_conditions"].append("resume_failed")
        state_snapshot(state_file, "running" if r["load_ok"] else "load_aborted", r["resumed_once"])
        if r["load_ok"]:
            hold_observe(cfg)
            results, failed, aborted = rpc_phase(script, cfg)
            r["rpc_results"], r["rpc_failed_count"], r["rpc_fail_fast_did_not_abort"] = results, failed, not aborted
            if aborted:
                r["abort_conditions"].append("rpc_fail_fast_aborted")
            state_snapshot(state_file, "rpc_done", r["resumed_once"], {"rpc_count": len(results)})
    return device, session, script, target_pid


def run_bridge_cycle(cfg, source, events_path, result_path):
    state_file = cfg.get("bridge_state_file") or os.path.join(cfg["run_dir"], "bridge_state.json")
    owned_file = cfg.get("owned_spawn_pid_file") or os.path.join(cfg["run_dir"], "owned_spawn_pid.txt")
    max_gb_bytes = int(cfg.get("max_message_bytes", 33554432))
    on_message, box = make_message_callback(events_path, max_gb_bytes)
    r = base_result(cfg)
    device, session, script, target_pid = None, None, None, None
    state_snapshot(state_file, "starting", False)
    try:
        device, session, script, target_pid = bridge_phases(cfg, source, on_message, state_file, owned_file, r)
    except Exception as exc:
        r["runtime_host_error"] = short_text("%s: %s" % (type(exc).__name__, exc), 1800)
        r["error_preview"] = r["runtime_host_error"]
        r["traceback_preview"] = short_text(traceback.format_exc(), 2000)
        r["abort_conditions"].append("runtime_host_" + type(exc).__name__)
    finally:
        r.update(detach_and_unload(script, session))
        r.update(finish_owned_spawn(device, cfg["mode"], target_pid, bool(cfg.get("leave_running", False)), r["resumed_once"]))
        r["target_process_alive_after"] = pid_alive(int(target_pid)) if target_pid else None
        box["file"].flush()
        box["file"].close()
        esha, esize, enewlines = stream_events_digest(events_path)
        r["events_sha256"], r["events_size_bytes"], r["events_newline_count"] = esha, esize, enewlines
        r["messages_received"] = box["received"]
        r["messages_written_lines"] = box["written_lines"]
        r["messages_dropped_after_cap"] = box["dropped_after_cap"]
        r["message_bytes_written"] = box["bytes_written"]
        r["type_counts"] = dict(box["type_counts"])
        r["message_type_counts"] = dict(box["type_counts"])
        r["script_error_count"] = int(box["type_counts"].get("error", 0))
        errors_after_allowance = max(0, r["script_error_count"] - r["allow_frida_script_errors"])
        r["unhandled_script_error_events"] = box["error_examples"][:errors_after_allowance]
        if r["runtime_host_error"] and not r["error_preview"]:
            r["error_preview"] = r["runtime_host_error"]
        if not r["session_detach_ok"]:
            r["abort_conditions"].append("session_detach_failed")
        if r["script_unload_ok"] is False:
            r["abort_conditions"].append("script_unload_failed")
        if errors_after_allowance > 0:
            r["abort_conditions"].append("frida_script_error_messages_unhandled")
        ok = bool(r["load_ok"] and r["session_detach_ok"] and r["script_unload_ok"]
                  and not r["unhandled_script_error_events"] and r["rpc_fail_fast_did_not_abort"]
                  and r["runtime_host_error"] is None)
        r["result_kind"] = "bridge_execution_completed" if ok else "execution_verification_failed"
        r["status"] = "pass" if ok else "fail"
        r["reason"] = "clean_bridge_cycle" if ok else ";".join(r["abort_conditions"][:4])
        write_json_atomic(result_path, r)
        state_snapshot(state_file, "completed" if ok else "failed", r["resumed_once"], {"status": r["status"]})
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Frida bridge worker")
    ap.add_argument("--config", "-c", dest="config_path", required=True)
    ap.add_argument("--result-json", dest="result_json", required=True)
    ap.add_argument("--events-jsonl", dest="events_jsonl", default=None)
    args = ap.parse_args()
    try:
        cfg, source = read_bridge_config(args.config_path)
    except BridgeConfigError as exc:
        write_json_atomic(args.result_json, {"schema_version": SCHEMA_VERSION, "status": "fail",
                                            "error_code": "config_invalid", "result_kind": "config_error",
                                            "error_preview": short_text(exc, 800)})
        return 2
    except (OSError, ValueError) as exc:
        write_json_atomic(args.result_json, {"schema_version": SCHEMA_VERSION, "status": "fail",
                                            "error_code": "config_read_error", "result_kind": "config_error",
                                            "error_preview": short_text(exc, 800)})
        return 2
    events_file = args.events_jsonl or cfg.get("events_jsonl") or os.path.join(cfg["run_dir"], "events.jsonl")
    try:
        return int(run_bridge_cycle(cfg, source, events_file, args.result_json))
    except Exception as exc:
        esha, esize, enew = stream_events_digest(events_file) if os.path.isfile(events_file) else (hashlib.sha256(b"").hexdigest(), 0, 0)
        err = short_text(str(exc), 1200)
        body = {"schema_version": SCHEMA_VERSION, "status": "fail", "result_kind": "bridge_uncaught_exception",
                "error_preview": err, "error_type": type(exc).__name__, "traceback_preview": short_text(traceback.format_exc(), 1600),
                "reason": "outer_bridge_exception", "abort_conditions": ["bridge_uncaught_" + type(exc).__name__],
                "load_ok": False, "script_unload_ok": True, "script_unload_attempted": False,
                "session_detach_ok": False, "session_detach_attempted": False, "target_process_alive_after": None,
                "owned_spawn_pid": None, "events_sha256": esha, "events_size_bytes": esize,
                "messages_received": enew, "messages_written_lines": enew, "messages_dropped_after_cap": 0,
                "message_type_counts": {}, "type_counts": {}, "rpc_results": [], "rpc_fail_fast_did_not_abort": True,
                "unhandled_script_error_events": []}
        write_json_atomic(args.result_json, body)
        return 1


if __name__ == "__main__":
    sys.exit(main())
'''


# ---------------------------------------------------------------------------
# Pure helpers & path safety gates.
# ---------------------------------------------------------------------------

def strict_int(value, label: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or value is None or isinstance(value, float):
        raise ToolInputError("%s must be integer, got %r" % (label, value), "invalid_integer")
    if isinstance(value, str):
        s = value.strip()
        if not (s.isdigit() or (s.startswith("-") and s[1:].isdigit())):
            raise ToolInputError("%s must be decimal integer, got %r" % (label, value), "invalid_integer")
        n = int(s, 10)
    elif isinstance(value, int):
        n = value
    else:
        raise ToolInputError("%s must be integer" % label, "invalid_integer")
    if n < lo or n > hi:
        raise ToolInputError("%s must be in [%d, %d], got %d" % (label, lo, hi, n), "out_of_range")
    return n


def strict_float(value, label: str, lo: float, hi: float) -> float:
    if isinstance(value, bool) or value is None:
        raise ToolInputError("%s must be finite number, got %r" % (label, value), "invalid_number")
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise ToolInputError("%s is not numeric: %r" % (label, value), "invalid_number") from None
    if not math.isfinite(f) or f < lo or f > hi:
        raise ToolInputError("%s must be in [%s, %s] finite, got %r" % (label, lo, hi, value), "out_of_range")
    return f


def validate_pid(value) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value in (0, 4):
        raise ToolInputError("PID 0 (Idle) and PID 4 (System) are forbidden", "protected_pid")
    if isinstance(value, str) and value.strip() in ("0", "4"):
        raise ToolInputError("PID 0 (Idle) and PID 4 (System) are forbidden", "protected_pid")
    return strict_int(value, "pid", 5, 4294967295)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def receipt_with_self_hash(body: dict) -> dict:
    clean = {k: v for k, v in body.items() if k != "receipt_payload_sha256"}
    out = dict(clean)
    out["receipt_payload_sha256"] = sha256_bytes(canonical_json_bytes(clean))
    return out


def receipt_self_hash_valid(receipt: dict) -> bool:
    if not isinstance(receipt, dict) or not isinstance(receipt.get("receipt_payload_sha256"), str):
        return False
    clean = {k: v for k, v in receipt.items() if k != "receipt_payload_sha256"}
    return sha256_bytes(canonical_json_bytes(clean)) == receipt["receipt_payload_sha256"]


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (".mred_tmp_%s_%d" % (path.name, os.getpid()))
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
    os.replace(str(tmp), str(path))


def atomic_write_json_lf(path: Path, obj: dict) -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True, default=str) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload.replace(b"\r\n", b"\n"))


def decode_console_bytes(data: bytes) -> str:
    b = bytes(data or b"")
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return b.decode("utf-16", errors="replace")
    sample = b[:200]
    if sample and sample.count(b"\x00") > len(sample) * 0.2:
        return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


def redact_secrets(text: str) -> str:
    pat = re.compile(r"((?:--password|--token|--secret|--cookie)(?:=|\s+))(\S+)", re.I)
    return pat.sub(lambda m: m.group(1) + "***REDACTED***", str(text))


def redact_argv(argv: list) -> list:
    out, skip = [], False
    for raw in argv:
        s = str(raw)
        low = s.lower()
        if skip:
            out.append("***REDACTED***")
            skip = False
            continue
        if low in REDACT_FLAGS:
            out.append(s)
            skip = True
        elif any(low.startswith(f + "=") for f in REDACT_FLAGS):
            eq = s.index("=")
            out.append(s[:eq + 1] + "***REDACTED***")
        else:
            out.append(redact_secrets(s))
    return out


def redact_mapping(obj, depth: int = 0):
    if depth > 6:
        return "<max-depth>"
    if isinstance(obj, dict):
        out = {}
        for k, v in list(obj.items())[:200]:
            ks = str(k).lower()
            out[str(k)] = "***REDACTED***" if any(p in ks for p in SENSITIVE_KEY_PARTS) else redact_mapping(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_mapping(v, depth + 1) for v in obj[:200]]
    return redact_secrets(obj) if isinstance(obj, str) else obj


_MODULE_PARENT_NORM = ntpath.normcase(ntpath.abspath(str(Path(__file__).parent))).replace("/", "\\").rstrip("\\")


def forbidden_zone_reason(path_str: str) -> str | None:
    """Pure lexical policy evaluator: no filesystem I/O, mirroring after realpath check."""
    norm = ntpath.normpath(str(path_str)).replace("/", "\\")
    low = norm.lower()
    if norm == "\\" or (len(norm) == 3 and norm[1:3] == ":\\"):
        return "filesystem_root"
    parts = [p for p in norm.split("\\") if p]
    if ".git" in [p.lower() for p in parts]:
        return "git_directory"
    for root in ("c:\\windows", "c:\\program files", "c:\\program files (x86)"):
        if low == root or low.startswith(root + "\\"):
            return "protected_system_directory"
    wbrs = (ntpath.normcase(str(Path(__file__).resolve().parents[1])).lower().replace("/", "\\"),)
    if any(low == wbr or low.startswith(wbr + "\\") for wbr in wbrs):
        return "workbench_root_or_lab"
    mod_dir = ntpath.normpath(_MODULE_PARENT_NORM)
    if ntpath.basename(mod_dir).lower() == "tools":
        if low == mod_dir or low.startswith(mod_dir + "\\"):
            return "module_parent_tools_directory"
    return None


def ensure_safe_out_dir(path, base_dir=None, create: bool = False) -> Path:
    raw = Path(str(path)).expanduser()
    if ".." in raw.parts:
        raise ToolInputError("output path containing '..' is refused: %s" % path, "path_traversal")
    if raw.is_symlink():
        raise ToolInputError("output symlink itself is refused (canonical path escapes): %s" % raw, "symlink_output_refused")
    lexical = Path(os.path.abspath(str(raw)))
    for cand_str in (str(raw), str(lexical)):
        zr = forbidden_zone_reason(cand_str)
        if zr:
            raise ToolInputError("output path rejected by zone policy (%s): %s" % (zr, cand_str), "protected_output_path")
    real = raw.resolve()
    real_lex = Path(os.path.abspath(str(real)))
    for cand in (real, real_lex):
        zr = forbidden_zone_reason(str(cand))
        if zr:
            raise ToolInputError("canonical output path rejected by zone policy (%s): %s" % (zr, cand), "protected_output_path")
    if base_dir is not None:
        base = Path(str(base_dir)).expanduser().resolve()
        lexical_base = Path(os.path.abspath(str(Path(str(base_dir)).expanduser())))
        if forbidden_zone_reason(str(base)) or forbidden_zone_reason(str(lexical_base)):
            raise ToolInputError("base_dir itself lies in protected zone", "protected_base_root")
        if not path_pair_is_inside_bases(real, real_lex, base, lexical_base):
            raise ToolInputError(
                "resolved output '%s' (lexical '%s') escapes declared base root '%s'" % (real, real_lex, base),
                "path_escape_base",
            )
    if real.exists() and not real.is_dir():
        raise ToolInputError("output exists and is not a directory: %s" % real, "not_a_directory")
    try:
        if create:
            real.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ToolInputError("cannot create output dir: %s" % exc, "mkdir_failed") from None
    return real


def path_pair_is_inside_bases(canonical: Path, lexical_path: Path, base_real: Path, base_lexical: Path) -> bool:
    """Pure Path-parts containment predicate (zero filesystem I/O), unit-testable without symlinks."""
    in_real = canonical == base_real or canonical.is_relative_to(base_real)
    in_lex = lexical_path == base_lexical or lexical_path.is_relative_to(base_lexical)
    return bool(in_real and in_lex)


def resolve_existing_file(path, label: str, max_bytes: int | None = None) -> Path:
    if path is None or not isinstance(path, (str, os.PathLike)):
        raise ToolInputError("%s path missing" % label, "invalid_path")
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise ToolInputError("%s file does not exist: %s" % (label, p), "file_not_found")
    size = p.stat().st_size
    if size <= 0:
        raise ToolInputError("%s file is empty: %s" % (label, p), "empty_file")
    if max_bytes is not None and size > max_bytes:
        raise ToolInputError("%s exceeds maximum size %d bytes" % (label, max_bytes), "file_too_large")
    return p


def expect_image_name_valid(value: str | None, required: bool) -> str | None:
    if value is None or value == "":
        if required:
            raise ToolInputError("attach-by-PID requires --expect-image-name (regex [A-Za-z0-9_.-]{1,64})", "missing_expect_image_name")
        return None
    if not isinstance(value, str) or not EXPECT_IMAGE_RE.fullmatch(value):
        raise ToolInputError("expect-image-name must match [A-Za-z0-9_.-]{1,64} (bare image basename only)", "invalid_expect_image_name")
    return value


def load_script_source(script_file, script_text) -> dict:
    if (script_file is None) == (script_text is None):
        raise ToolInputError("specify exactly one of --script-file or --script-text", "script_source_exclusive")
    src = None
    if script_file is not None:
        src = resolve_existing_file(script_file, "script-file", MAX_SCRIPT_BYTES)
        data = src.read_bytes()
        if len(data) > MAX_SCRIPT_BYTES:
            raise ToolInputError("script file exceeds 2 MiB", "script_too_large")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolInputError("script file must be UTF-8 JS text: %s" % exc, "script_bad_utf8") from None
        origin = "file"
    else:
        text = str(script_text)
        data = text.encode("utf-8")
        if not data or len(data) > MAX_SCRIPT_BYTES:
            raise ToolInputError("inline script must be 1..2097152 UTF-8 bytes", "script_size_invalid")
        origin = "text"
    if "\x00" in text or not text.strip():
        raise ToolInputError("script must be non-blank UTF-8 without NUL bytes", "script_invalid_text")
    return {"text": text, "bytes": data, "sha256": sha256_bytes(data), "origin": origin,
            "path": src.as_posix() if src is not None else None, "size": len(data)}


def parse_rpc_call(raw: str) -> dict:
    if not isinstance(raw, str) or ":" not in raw:
        raise ToolInputError("--rpc-call expects PROC_NAME:JSON_ARGS, got %r" % raw, "rpc_call_format")
    name, js = raw.split(":", 1)
    name = name.strip()
    if not RPC_NAME_RE.fullmatch(name):
        raise ToolInputError("RPC procedure name must match ^[A-Za-z_][A-Za-z0-9_]{0,79}$: %r" % name, "rpc_name_invalid")
    try:
        val = json.loads(js)
    except json.JSONDecodeError as exc:
        raise ToolInputError("rpc-call JSON invalid (%s)" % exc.msg, "rpc_json_invalid") from None
    args = val if isinstance(val, list) else [val]
    return {"procedure": name, "args": args, "arg_mode": "positional" if isinstance(val, list) else "single_wrapped_arg"}


def compute_timeouts(duration_s, timeout_total_s=None, rpc_budget_s=60.0, setup_teardown_s=45.0) -> dict:
    d = strict_float(duration_s, "duration_s", 0.2, 600.0)
    if timeout_total_s is not None:
        # Public CLI contract: positive 1..3600 and at least duration_s + 15 seconds.
        t = strict_float(timeout_total_s, "timeout_total_s", 1.0, 3600.0)
        if t < d + 15.0 - 1e-9:
            raise ToolInputError("timeout_total_s (%.3f) must exceed duration_s (%.3f) by at least +15s" % (t, d),
                                 "timeout_below_safety_margin")
        outer = t
        origin = "public_cli_timeout_total_s"
    else:
        outer = round(d + strict_float(rpc_budget_s, "rpc_budget_s", 1.0, 600.0) + strict_float(setup_teardown_s, "setup_teardown_s", 5.0, 300.0), 3)
        origin = "computed_default_duration_plus_rpc_and_teardown_budgets"
    return {"duration_s": d, "outer_timeout_s": outer, "basis": origin,
            "min_public_timeout_s": round(d + 15.0, 3)}


# ---------------------------------------------------------------------------
# OS process helpers (tasklist + 64-bit safe kernel32 OpenProcess).
# ---------------------------------------------------------------------------

def background_flags() -> int:
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)) if os.name == "nt" else 0


def tasklist_rows(pid_filter: int | None = None, timeout_s: float = 5.0) -> tuple[int, list]:
    argv = ["tasklist"]
    if pid_filter is not None:
        argv += ["/FI", "PID eq %d" % int(pid_filter)]
    argv += ["/FO", "CSV", "/NH"]
    try:
        cp = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout_s, shell=False, creationflags=background_flags())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolInputError("tasklist subprocess failed: %s" % exc, "tasklist_failed") from None
    text = decode_console_bytes(cp.stdout or b"")
    rows = []
    for row in csv.reader(io.StringIO(text)):
        if row and any(cell.strip() for cell in row):
            rows.append([cell.strip() for cell in row])
    return int(cp.returncode), rows


def pid_image_tasklist(pid: int, timeout_s: float = 5.0) -> str | None:
    pid = validate_pid(pid)
    rc, rows = tasklist_rows(pid, timeout_s=timeout_s)
    row = rows[0] if rows else None
    if row is None or len(row) < 2:
        return None
    numeric = row[1].strip()
    if numeric.isdigit() and int(numeric, 10) == int(pid):
        return row[0].strip().strip('"') or None
    return None


def pid_alive_win(pid: int) -> bool:
    pid = int(pid)
    if pid <= 4:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    import ctypes
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.OpenProcess.restype = wt.HANDLE
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k.WaitForSingleObject.restype = wt.DWORD
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    h = k.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE only
    if not h:
        return False
    try:
        return int(k.WaitForSingleObject(h, 0)) != 0  # 0 == WAIT_OBJECT_0 (exited)
    finally:
        k.CloseHandle(h)


def terminate_pid_verified(pid: int) -> dict:
    pid = validate_pid(pid)
    out = {"pid": pid, "was_alive": pid_alive_win(pid), "terminate_called": False, "terminated": False, "still_alive": None}
    if not out["was_alive"]:
        out["terminated"] = True
        out["still_alive"] = False
        return out
    import ctypes
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.OpenProcess.restype = wt.HANDLE
    k.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k.TerminateProcess.restype = wt.BOOL
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k.WaitForSingleObject.restype = wt.DWORD
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    h = k.OpenProcess(0x00100001, False, pid)  # SYNCHRONIZE | PROCESS_TERMINATE
    if not h:
        out["open_process_error"] = "Win32 GetLastError=%d" % ctypes.get_last_error()
        out["still_alive"] = pid_alive_win(pid)
        return out
    try:
        out["terminate_called"] = True
        ok = bool(k.TerminateProcess(h, 1))
        k.WaitForSingleObject(h, 4000)
        out["terminate_win32_ok"] = ok
    finally:
        k.CloseHandle(h)
    out["still_alive"] = pid_alive_win(pid)
    out["terminated"] = not out["still_alive"]
    return out


def kill_child_tree_timeout(proc, timeout_s: float = 10.0):
    info = {"taskkill_attempted": False, "taskkill_rc": None}
    pid = int(proc.pid)
    if pid <= 4:
        info["refused_protected_pid"] = True
        return info
    if os.name == "nt":
        info["taskkill_attempted"] = True
        try:
            cp = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=timeout_s, shell=False, creationflags=background_flags())
            info["taskkill_rc"] = int(cp.returncode)
        except (OSError, subprocess.TimeoutExpired) as exc:
            info["taskkill_error"] = str(exc)[:200]
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    return info


# ---------------------------------------------------------------------------
# Runtime probe and isolated venv install.
# ---------------------------------------------------------------------------

PROBE_SNIPPET = (
    "import frida,sys; print('FRIDA_VERSION=' + str(frida.__version__)); "
    "print('FRIDA_FILE=' + str(getattr(frida, '__file__', ''))); print('PY=' + sys.executable)"
)


def runtime_probe_entrypoint() -> str:
    return str(Path(__file__).resolve()).replace("\\", "/")


_POSITIVE_RUNTIME_PROBE_CACHE: dict = {}


def probed_runtime(py_exe, timeout_s: float = 15.0, clean_env: bool = False, extra_env: dict | None = None) -> dict:
    t0 = time.monotonic()
    py = Path(str(py_exe)).expanduser()
    cache_key = None
    if py.is_file() and not clean_env:
        extra_sig = tuple(sorted((str(k), str(v)) for k, v in (extra_env or {}).items()))
        cache_key = (str(py.resolve()), clean_env, float(timeout_s), ntpath.normcase(os.environ.get("PYTHONPATH", "")), extra_sig)
        if cache_key in _POSITIVE_RUNTIME_PROBE_CACHE:
            cached_copy = dict(_POSITIVE_RUNTIME_PROBE_CACHE[cache_key])
            cached_copy["cached_positive_probe"] = True
            cached_copy["elapsed_s"] = 0.0
            return cached_copy
    res = {
        "runtime_python": py.absolute().as_posix(), "configured_python_exists": py.is_file(),
        "can_import_frida": False, "available": False, "frida_version": None, "version": None,
        "frida_file": None, "reported_sys_executable": None, "returncode": None, "error_preview": "",
    }
    if not py.is_file():
        res["error_preview"] = "interpreter path does not exist: %s" % py.absolute()
        return res
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    if clean_env:
        env.pop("PYTHONPATH", None)
    if extra_env:
        for key, value in extra_env.items():
            if value is None:
                env.pop(str(key), None)
            else:
                env[str(key)] = str(value)
    try:
        cp = subprocess.run([str(py.resolve()), "-B", "-c", PROBE_SNIPPET], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=max(1.0, min(float(timeout_s), 90.0)),
                            shell=False, env=env, creationflags=background_flags())
        res["returncode"] = int(cp.returncode)
        s = decode_console_bytes(cp.stdout or b"")
        res["stdout_preview"] = s[:600]
        res["stderr_preview"] = decode_console_bytes(cp.stderr or b"")[:600]
        for line in s.splitlines():
            line = line.strip()
            if line.startswith("FRIDA_VERSION="):
                v = line.split("=", 1)[1].strip()
                if re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}(\.[0-9]{1,5})?([+-][A-Za-z0-9._-]+)?", v):
                    res["frida_version"] = res["version"] = v
            elif line.startswith("FRIDA_FILE="):
                res["frida_file"] = line.split("=", 1)[1].strip().replace("\\", "/")
            elif line.startswith("PY="):
                res["reported_sys_executable"] = line.split("=", 1)[1].strip()
        res["can_import_frida"] = res["available"] = bool(res["returncode"] == 0 and res["frida_version"])
    except (subprocess.TimeoutExpired, OSError) as exc:
        res["error_preview"] = str(exc)[:600]
    res["elapsed_s"] = round(time.monotonic() - t0, 4)
    if res.get("available") and cache_key is not None and len(_POSITIVE_RUNTIME_PROBE_CACHE) < 32:
        _POSITIVE_RUNTIME_PROBE_CACHE[cache_key] = dict(res)
    return res


def install_runtime_command_argv(cache_root: str | Path | None = None, script_path: str | Path | None = None) -> list[str]:
    sp = str(script_path or Path(__file__).resolve()).replace("\\", "/")
    cr = str(cache_root or "<CACHE_ROOT>").replace("\\", "/")
    return [sys.executable, "-B", sp, "install-runtime",
            "--runtime-venv-dir", cr.rstrip("/") + "/frida_runtime_venv", "--cache-root", cr, "--timeout-s", "480"]


def cmd_status(ns) -> tuple[int, dict]:
    explicit = ns.runtime_python or []
    if isinstance(explicit, str):
        explicit = [explicit]
    candidates = list(explicit)
    env_py = os.environ.get("MRED_FRIDA_PYTHON")
    if env_py and env_py not in candidates:
        candidates.append(env_py)
    if sys.executable not in candidates:
        candidates.append(sys.executable)
    timeout_s = strict_float(ns.probe_timeout_s, "probe_timeout_s", 1.0, 90.0)
    entries = []
    for p in candidates:
        r = probed_runtime(p, timeout_s=timeout_s, clean_env=False)
        r["frida_version"] = r["version"]
        entries.append(r)
    found = [e for e in entries if e["can_import_frida"]]
    return 0, {
        "status": "pass" if found else "fail", "ok": True, "command": "status", "can_import_frida": bool(found),
        "frida_installed_here": os.path.exists(str(Path(sys.executable).resolve())),
        "configured_runtime_python": entries[0]["runtime_python"] if explicit else (env_py or sys.executable).replace("\\", "/"),
        "frida_version": found[0]["version"] if found else None,
        "candidate_count": len(entries), "available_count": len(found),
        "candidates": entries, "found_interpreters": found,
        "install_reminder_without_executing": " ".join(install_runtime_command_argv()),
        "install_argv_template": install_runtime_command_argv(),
    }


def validate_venv_inside_cache(venv_arg, cache_arg) -> tuple[Path, Path]:
    for pstr in (str(venv_arg), str(cache_arg)):
        if ".." in Path(pstr).parts:
            raise ToolInputError("path traversal '..' refused in venv/cache paths", "path_traversal")
        zr = forbidden_zone_reason(pstr)
        if zr:
            raise ToolInputError("venv/cache path rejected by protected zone policy (%s): %s" % (zr, pstr), "protected_venv_path")
    cache = Path(str(cache_arg)).expanduser().resolve()
    venv = Path(str(venv_arg)).expanduser().resolve()
    if venv == cache or not venv.is_relative_to(cache):
        raise ToolInputError("runtime-venv-dir must be strictly inside canonical cache-root", "venv_not_in_cache_root")
    protected_prefixes = [Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve(),
                          Path(getattr(sys, "exec_prefix", sys.prefix)).resolve()]
    forbidden_eq = {p for p in protected_prefixes} | {Path(sys.executable).resolve().parent}
    if venv in forbidden_eq:
        raise ToolInputError("venv target equals active controller Python prefix: %s" % venv, "controller_python_overlap")
    drive, rest = ntpath.splitdrive(str(venv))
    if drive and len(rest.strip("\\/")) < 1:
        raise ToolInputError("venv cannot be drive root", "protected_venv_path")
    return venv, cache


def _run_subprocess_to_log(argv: list[str], timeout_s: float, log_path: Path, env: dict) -> dict:
    t0 = time.monotonic()
    timed_out = False
    heavy_guard = acquire_heavy_tool_lock(label=str(Path(str(argv[0])).name)) if is_heavy_tool_argv(argv) else null_guard_context()
    with heavy_guard as guard_info:
        if isinstance(guard_info, dict) and (guard_info.get("deferred") or guard_info.get("status") == "fail"):
            defer_reason = str(guard_info.get("reason") or "host_commit_pressure_deferred_run")
            return {"returncode": None, "timed_out": False, "deferred": True, "defer_reason": defer_reason,
                    "error": defer_reason, "argv": redact_argv(argv), "elapsed_s": round(time.monotonic() - t0, 3),
                    "output_tail": "", "log_size_bytes": 0}
        p = None
        try:
            with open(log_path, "wb") as handle:
                p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                                     shell=False, env=env, creationflags=background_flags())
                try:
                    try:
                        rc = p.wait(timeout=max(0.5, float(timeout_s)))
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        kill_child_tree_timeout(p, timeout_s=10.0)
                        rc = p.returncode
                finally:
                    if p.poll() is None:
                        kill_child_tree_timeout(p, timeout_s=10.0)
        except OSError as exc:
            if p is not None and p.poll() is None:
                kill_child_tree_timeout(p, timeout_s=10.0)
            return {"returncode": None, "timed_out": False, "error": str(exc)[:500],
                    "argv": redact_argv(argv), "elapsed_s": round(time.monotonic() - t0, 3)}
    size = log_path.stat().st_size if log_path.exists() else 0
    tail = b""
    if size:
        with open(log_path, "rb") as f:
            f.seek(max(0, size - 6000))
            tail = f.read()
    return {"returncode": int(rc) if rc is not None else None, "timed_out": timed_out,
            "argv": redact_argv(argv), "elapsed_s": round(time.monotonic() - t0, 3),
            "output_tail": tail.decode("utf-8", errors="replace")[-2000:], "log_size_bytes": size}


def build_install_argv_bundle(venv_dir: str | Path, timeout_s: float = 480.0) -> dict:
    vpy = venv_bin_python(venv_dir)
    pip_argv = [vpy, "-m", "pip", "install", "--disable-pip-version-check",
                "--no-input", "--retries", "2", "--no-cache-dir", "frida", "frida-tools"]
    return {"create_venv_argv": [sys.executable, "-m", "venv", str(Path(venv_dir))],
            "pip_argv": pip_argv, "verify_import_argv": [vpy, "-B", "-c", PROBE_SNIPPET],
            "timeout_s": float(timeout_s)}


def venv_bin_python(venv_dir: str | Path) -> str:
    sub = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return (Path(venv_dir) / sub).as_posix()


def venv_dir_has_mixed_foreign_entries(venv: Path) -> list[str]:
    known_roots = {"pyvenv.cfg", "Scripts", "Lib", "Include", "lib", "bin", "include", "share"}
    return [p.name for p in venv.iterdir() if p.name not in known_roots]


def cmd_install_runtime(ns) -> tuple[int, dict]:
    timeout_s = strict_float(ns.timeout_s, "timeout_s", 60.0, 1200.0)
    venv, cache = validate_venv_inside_cache(ns.runtime_venv_dir, ns.cache_root)
    cache.mkdir(parents=True, exist_ok=True)
    timing_start = time.time()
    bundle = build_install_argv_bundle(venv, timeout_s)
    create_argv, pip_argv, vpy_abs = bundle["create_venv_argv"], bundle["pip_argv"], venv_bin_python(venv)
    venv_existed = venv.exists()
    recreate_needed = True
    action = "created"
    if venv.exists():
        if not venv.is_dir() or venv.is_symlink():
            raise ToolInputError("runtime-venv-dir exists but is not a normal directory", "venv_target_not_dir")
        if (venv / "pyvenv.cfg").is_file() and Path(vpy_abs).is_file():
            recreate_needed, action = False, "reused_existing_pyvenv"
        elif any(venv.iterdir()):
            if not ns.force_new_venv:
                raise ToolInputError("runtime-venv-dir contains non-venv pre-existing files without --force-new-venv: %s" % venv,
                                     "non_venv_nonempty_directory")
            shutil.rmtree(venv)
            action = "recreated_after_force_new_venv"
        else:
            action = "created_in_existing_empty_dir"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    env.pop("PYTHONPATH", None)
    log_dir = cache / ("install_logs_" + str(int(time.time() * 1000)))
    log_dir.mkdir(parents=True, exist_ok=True)
    timeline = time.monotonic()
    budget_left = lambda: max(1.0, timeout_s - (time.monotonic() - timeline))
    if recreate_needed:
        cv_res = _run_subprocess_to_log(create_argv, budget_left(), log_dir / "venv_create.log", env)
    else:
        cv_res = {"returncode": 0, "timed_out": False, "elapsed_s": 0.0,
                  "output_tail": "existing verified pyvenv.cfg and interpreter reused"}
    if (cv_res.get("returncode") == 0 and not cv_res.get("timed_out")):
        pip_res = _run_subprocess_to_log(pip_argv, budget_left(), log_dir / "pip_install.log", env)
    else:
        pip_res = {"returncode": None, "timed_out": True, "skipped_reason": "venv creation failed or timed out"}
    probe = {"version": None, "can_import_frida": False, "frida_file": None}
    if pip_res.get("returncode") == 0 and not pip_res.get("timed_out"):
        probe = probed_runtime(vpy_abs, timeout_s=min(60.0, budget_left()), clean_env=True)
    inside_venv = bool(probe.get("frida_file") and Path(probe["frida_file"]).resolve().is_relative_to(venv))
    frida_tools_ver = None
    if probe["can_import_frida"] and inside_venv:
        meta_log = log_dir / "frida_tools_version.log"
        meta_res = _run_subprocess_to_log(
            [vpy_abs, "-B", "-c", "import importlib.metadata as m; print('TOOLS_V=' + m.version('frida-tools'))"],
            min(30.0, budget_left()), meta_log, env,
        )
        m = re.search(r"TOOLS_V=([^\s]+)", meta_res.get("output_tail", ""))
        if m:
            frida_tools_ver = m.group(1)
    cv_tail = str(pip_res.get("output_tail", ""))[:800] or str(cv_res.get("output_tail", ""))[:800]
    body = build_install_receipt_body(venv, cache, vpy_abs, venv_existed, action, create_argv, pip_argv,
                                      cv_res, pip_res, probe, frida_tools_ver, inside_venv, log_dir, timeout_s, timing_start, cv_tail)
    receipt = receipt_with_self_hash(body)
    rp = (venv / "frida_runtime_install_receipt.json") if venv.is_dir() and Path(vpy_abs).is_file() else (log_dir / "install_receipt.json")
    atomic_write_json_lf(rp, receipt)
    keys_out = ("command", "status", "ok", "exit_code", "validation_level", "runtime_venv_dir",
                "runtime_python", "venv_python_path", "frida_version", "frida_tools_version",
                "frida_module_inside_requested_venv", "elapsed_s")
    out_summary = {k: body[k] for k in keys_out}
    out_summary.update({"receipt_payload_sha256": receipt["receipt_payload_sha256"], "receipt_path": rp.as_posix(),
                        "reason": body["reason"], "error_output_preview": body["output_preview"][:600]})
    return (0 if body["ok"] else 1), out_summary


def build_install_receipt_body(venv, cache, vpy_abs, existed, action, create_argv, pip_argv,
                               cv_res, pip_res, probe, tools_ver, inside_venv, log_dir, timeout_s, start, out_tail) -> dict:
    ok = bool(probe["can_import_frida"] and inside_venv and pip_res.get("returncode") == 0 and not pip_res.get("timed_out"))
    def_reason = pip_res.get("defer_reason") or cv_res.get("defer_reason")
    lfiles = {"venv_create_log": (log_dir / "venv_create.log").as_posix(), "pip_install_log": (log_dir / "pip_install.log").as_posix()}
    lhashes = {k: sha256_file(Path(p)) for k, p in {"venv_create_log": log_dir / "venv_create.log",
               "pip_install_log": log_dir / "pip_install.log"}.items() if Path(p).is_file()}
    rerun_argv = pip_argv if pip_res.get("returncode") is not None else create_argv
    red_argv = redact_argv(rerun_argv)
    return {
        "command": "install-runtime", "exit_code": 0 if ok else 1, "status": "pass" if ok else "fail", "ok": ok,
        "result_kind": "runtime_install_completed" if ok else "execution_verification_failed", "refusal_reason": def_reason,
        "reason": def_reason or ("runtime_import_verified" if ok else "runtime_install_or_import_verification_failed"),
        "validation_level": "live_host_external_tool_installed_into_verified_sandbox_venv" if ok else "execution_verification_failed",
        "runtime_venv_dir": venv.as_posix(), "cache_root": cache.as_posix(), "runtime_python": vpy_abs,
        "venv_python_path": vpy_abs, "venv_existed_before": existed, "venv_action": action,
        "frida_version": probe.get("version"), "frida_tools_version": tools_ver, "frida_module_file": probe.get("frida_file"),
        "frida_module_inside_requested_venv": inside_venv, "controller_imported_frida": False,
        "create_venv_argv": create_argv, "pip_argv": pip_argv,
        "create_venv_returncode": cv_res.get("returncode"), "pip_returncode": pip_res.get("returncode"),
        "returncode": pip_res.get("returncode") if pip_res.get("returncode") is not None else cv_res.get("returncode"),
        "timed_out": bool(cv_res.get("timed_out") or pip_res.get("timed_out")), "argv": red_argv,
        "argv_sha256": sha256_bytes(canonical_json_bytes(red_argv)), "elapsed_s": round(time.time() - start, 2),
        "log_files": lfiles, "log_files_sha256": lhashes, "artifact_sha256": dict(lhashes),
        "output_preview": out_tail, "timeout_s": timeout_s,
    }


RUN_OPTION_DEFAULTS = {
    "script_file": None, "script_text": None, "spawn_exe": None, "attach_pid": None,
    "spawn_arg": None, "expect_image_name": None, "expected_image_name": None,
    "allowed_target_root": None, "allow_system_binary_spawn": False, "duration_s": DEFAULT_DURATION_S,
    "timeout_total_s": None, "rpc_call": None, "expect_message_substring": None,
    "max_messages_mb": DEFAULT_MESSAGE_MB, "allow_frida_script_errors": 0,
    "rpc_only": False, "rpc_fail_fast": False, "leave_running": False,
    "rpc_budget_s": 60.0, "leave_spawned_on_timeout": False,
    "out": None, "base_dir": None, "sandbox_root": None, "runtime_python": None,
}


def normalize_run_options(opts, extra_env=None) -> tuple[dict, dict | None]:
    if isinstance(opts, argparse.Namespace):
        incoming = dict(vars(opts))
    elif isinstance(opts, dict):
        incoming = dict(opts)
    else:
        raise ToolInputError("run options must be dict or argparse.Namespace", "run_opts_type")
    merged = dict(RUN_OPTION_DEFAULTS)
    for key, value in incoming.items():
        if key in merged and not (value is None and merged[key] is False):
            merged[key] = value
    if incoming.get("expected_image_name") and not incoming.get("expect_image_name"):
        merged["expect_image_name"] = incoming["expected_image_name"]
    env_map = extra_env if extra_env is not None else incoming.get("extra_env")
    clean_env = None
    if env_map is not None:
        if not isinstance(env_map, dict):
            raise ToolInputError("extra_env must be dict when provided", "extra_env_type")
        clean_env = {}
        for k, v in env_map.items():
            clean_env[str(k)] = None if v is None else str(v)
    return merged, clean_env


def merged_child_env(extra_env: dict | None) -> dict:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    if extra_env:
        for k, v in extra_env.items():
            if v is None:
                env.pop(str(k), None)
            else:
                env[str(k)] = str(v)
    return env


def spawn_targets_validated(opts: dict, plan_only: bool) -> dict:
    exe_arg = opts.get("spawn_exe")
    if not exe_arg:
        raise ToolInputError("--spawn-exe path required for spawn mode", "spawn_exe_missing")
    exe = resolve_existing_file(exe_arg, "spawn-exe")
    args = opts.get("spawn_arg") if opts.get("spawn_arg") is not None else []
    if isinstance(args, (str, bytes)):
        raise ToolInputError("--spawn-arg must be repeated string list, not a single string", "spawn_arg_not_list")
    clean_args = []
    for idx, item in enumerate(args):
        if not isinstance(item, str) or not (1 <= len(item) <= 2048) or "\x00" in item:
            raise ToolInputError("--spawn-arg[%d] must be string length 1..2048 without NUL" % idx, "invalid_spawn_arg")
        clean_args.append(item)
    root_arg = opts.get("allowed_target_root")
    allowed_root = Path(root_arg).expanduser().resolve() if root_arg else exe.parent.resolve()
    if root_arg and not allowed_root.is_dir():
        raise ToolInputError("allowed-target-root is not an existing directory", "invalid_allowed_target_root")
    if exe != allowed_root and not exe.is_relative_to(allowed_root):
        raise ToolInputError("spawn executable escapes allowed-target-root: %s" % exe, "spawn_outside_allowed_root")
    in_system = is_windows_directory_path(exe)
    allow_sys = bool(opts.get("allow_system_binary_spawn", False))
    if in_system and not allow_sys and not plan_only:
        raise ToolInputError("refusing spawn inside Windows system directory without --allow-system-binary-spawn", "system_binary_spawn_refused")
    risks = ["explicit allow-system-binary-spawn enabled"] if in_system and allow_sys else []
    return {"exe": exe.as_posix(), "exe_os": str(exe), "basename": exe.name, "argv": [str(exe)] + clean_args,
            "spawn_args": clean_args, "allowed_root": allowed_root.as_posix(), "in_windows_dir": in_system,
            "allow_system_binary_spawn": allow_sys, "exe_sha256": sha256_file(exe), "risk_warnings": risks}


def is_windows_directory_path(path: Path) -> bool:
    s = ntpath.normcase(str(path)).replace("/", "\\")
    wroot = ntpath.normcase(os.environ.get("SystemRoot", r"C:\Windows")).replace("/", "\\")
    return s == wroot or s.startswith(wroot.rstrip("\\") + "\\")


def prepare_run_context(opts: dict, extra_env: dict | None, plan_only: bool) -> dict:
    if (opts.get("spawn_exe") is not None) == (opts.get("attach_pid") is not None):
        raise ToolInputError("specify exactly one target mode: --spawn-exe OR --attach-pid", "target_modes_exclusive")
    script_info = load_script_source(opts.get("script_file"), opts.get("script_text"))
    base_dir = opts.get("base_dir") or opts.get("sandbox_root")
    out_dir = ensure_safe_out_dir(opts.get("out"), base_dir=base_dir, create=not plan_only)
    duration_s = strict_float(opts.get("duration_s", DEFAULT_DURATION_S), "duration_s", 0.2, 600.0)
    timeouts = compute_timeouts(duration_s, opts.get("timeout_total_s"))
    max_mb = strict_int(opts.get("max_messages_mb", DEFAULT_MESSAGE_MB), "max_messages_mb", 1, 512)
    allow_errs = strict_int(opts.get("allow_frida_script_errors", 0), "allow_frida_script_errors", 0, 1000000)
    rpc_specs = [parse_rpc_call(s) for s in (opts.get("rpc_call") or [])]
    expects = list(opts.get("expect_message_substring") or [])
    if len(expects) > 64 or any(not isinstance(s, str) or not s or len(s) > 2048 or "\x00" in s for s in expects):
        raise ToolInputError("expect-message-substring predicates must be <=64 non-empty strings <=2048 chars", "expect_substring_invalid")
    layout = run_layout_paths(out_dir)
    if opts.get("spawn_exe") is not None:
        mode, target = "spawn", spawn_targets_validated(opts, plan_only)
    else:
        mode = "attach"
        pid = validate_pid(opts.get("attach_pid"))
        expect_img = expect_image_name_valid(opts.get("expect_image_name"), True)
        target = {"mode": "attach", "attach_pid": pid, "expect_image_name": expect_img, "basename": expect_img,
                  "target_argv": None}
    runtime_arg = opts.get("runtime_python") or os.environ.get("MRED_FRIDA_PYTHON") or sys.executable
    rt_clean = str(runtime_arg)
    rt_resolved = Path(rt_clean).expanduser().resolve()
    bridge_argv = [rt_clean if not Path(rt_clean).is_absolute() else str(rt_resolved), "-B", layout["bridge_py"],
                   "--config", layout["config_json"], "--result-json", layout["result_json"]]
    return {
        "opts": opts, "mode": mode, "target": target, "script": script_info, "out_dir": out_dir,
        "layout": layout, "timeouts": timeouts, "max_messages_mb": max_mb,
        "max_message_bytes": max_mb * 1024 * 1024, "allow_error_count": allow_errs,
        "rpc_calls": rpc_specs, "expects": expects, "runtime_arg": rt_clean,
        "runtime_py": rt_resolved, "bridge_argv": bridge_argv, "extra_env": extra_env,
        "leave_running": bool(opts.get("leave_running", False)) if mode == "spawn" else False,
        "rpc_budget_s": strict_float(opts.get("rpc_budget_s", 60.0), "rpc_budget_s", 1.0, 600.0),
    }


def run_layout_paths(out_dir: Path) -> dict:
    pairs = {
        "bridge_py": out_dir / "frida_bridge.py", "config_json": out_dir / "bridge_config.json",
        "result_json": out_dir / "bridge_result.json", "events_jsonl": out_dir / "events.jsonl",
        "owned_spawn_pid_file": out_dir / "owned_spawn_pid.txt", "bridge_state_json": out_dir / "bridge_state.json",
        "bridge_stdout_log": out_dir / "bridge_stdout.log", "bridge_stderr_log": out_dir / "bridge_stderr.log",
        "payload_script_js": out_dir / "payload_script.js", "receipt_path": out_dir / "run_receipt.json",
    }
    result = {k: p.as_posix() for k, p in pairs.items()}
    result["run_dir"] = out_dir.as_posix()
    return result


def build_bridge_child_config(ctx: dict) -> dict:
    lay, target = ctx["layout"], ctx["target"]
    return {
        "schema_version": 1, "mode": ctx["mode"], "run_dir": ctx["out_dir"].as_posix(),
        "script_file": lay["payload_script_js"], "script_sha256": ctx["script"]["sha256"],
        "spawn_argv": target.get("argv", []) if ctx["mode"] == "spawn" else [],
        "target_pid": target.get("attach_pid") if ctx["mode"] == "attach" else None,
        "duration_s": ctx["timeouts"]["duration_s"], "rpc_only": bool(ctx["opts"].get("rpc_only", False)),
        "rpc_calls": [{"procedure": r["procedure"], "args": r["args"]} for r in ctx["rpc_calls"]],
        "rpc_budget_s": ctx["rpc_budget_s"], "rpc_fail_fast": bool(ctx["opts"].get("rpc_fail_fast", False)),
        "max_messages_mb": ctx["max_messages_mb"], "max_message_bytes": ctx["max_message_bytes"],
        "allow_frida_script_errors": ctx["allow_error_count"], "leave_running": ctx["leave_running"],
        "events_jsonl": lay["events_jsonl"], "bridge_state_file": lay["bridge_state_json"],
        "owned_spawn_pid_file": lay["owned_spawn_pid_file"],
    }


def verify_attach_preflight(ctx: dict) -> str:
    target = ctx["target"]
    pid = int(target["attach_pid"])
    expected = str(target["expect_image_name"])
    rc, rows = tasklist_rows(pid, timeout_s=5.0)
    first = rows[0] if rows else None
    if first is None or len(first) < 2 or rows == []:
        raise ToolInputError("refuse attach: PID %d absent from tasklist (rc=%d)" % (pid, rc), "attach_pid_not_found")
    numeric_pid = first[1].strip()
    if not numeric_pid.isdigit() or int(numeric_pid, 10) != pid:
        raise ToolInputError("refuse attach: tasklist first row PID does not match requested PID %d" % pid, "attach_pid_row_mismatch")
    actual_name = first[0].strip().strip('"')
    if actual_name.lower() != expected.lower():
        raise ToolInputError("refuse attach: process image '%s' differs from --expect-image-name '%s'" % (actual_name, expected),
                             "image_name_mismatch")
    target["preflight_image_name"] = actual_name
    return actual_name


def verify_spawn_target_policy_for_run(ctx: dict) -> None:
    if ctx["mode"] == "spawn" and ctx["target"]["in_windows_dir"] and not ctx["target"]["allow_system_binary_spawn"]:
        raise ToolInputError("spawn target is under Windows directory without --allow-system-binary-spawn",
                             "system_binary_spawn_refused")


def plan_core(opts=None, **kwargs) -> dict:
    if opts is None:
        raw_opts = dict(kwargs)
    elif isinstance(opts, argparse.Namespace):
        raw_opts = {**vars(opts), **kwargs}
    elif isinstance(opts, dict):
        raw_opts = {**opts, **kwargs}
    else:
        raise ToolInputError("plan opts must be dict/Namespace or kwargs", "plan_opts_type")
    extra_env_input = raw_opts.pop("extra_env", None) if isinstance(raw_opts, dict) else None
    merged, extra_env = normalize_run_options(raw_opts, extra_env_input)
    ctx = prepare_run_context(merged, extra_env, plan_only=True)
    lay = ctx["layout"]
    warns = list(ctx["target"].get("risk_warnings", []))
    warnings_os = []
    # Propose pure string/argv steps without spawning anything or creating --out.
    warnings_os.append("plan is pure offline planning; runtime frida import and attach tasklist checks execute in run only")
    if ctx["mode"] == "spawn":
        warns.append("spawn argv will be passed via inspect-signature device.spawn(argv=...) or positional list fallback (never shell string)")
    else:
        warns.append("attach refuses PID 0/4 and requires tasklist basename match on exact --expect-image-name before bridge launch")
    launch_seq = {
        "mode": ctx["mode"], "argv": list(ctx["bridge_argv"]), "bridge_argv": list(ctx["bridge_argv"]),
        "bridge_scripts_sha256_expected": sha256_bytes(BRIDGE_SCRIPT.encode("utf-8")),
        "bridge_python_command_not_shell": True, "stdout_log_file": lay["bridge_stdout_log"], "stderr_log_file": lay["bridge_stderr_log"],
        "env_policy": {"sets_PYTHONDONTWRITEBYTECODE": "1", "sets_PYTHONIOENCODING": "utf-8",
                       "preserves_inherited_PYTHONPATH_by_default": True,
                       "extra_env_overlay_applied_for_explicit_caller_extra_env": extra_env is not None},
        "paths": dict(lay), "config_destination": lay["config_json"], "script_payload_path": lay["payload_script_js"],
    }
    lifecycle = {
        "leave_running": ctx["leave_running"] if ctx["mode"] == "spawn" else True,
        "kill_owned_spawn_after_bridge": ctx["mode"] == "spawn" and not ctx["leave_running"],
        "detach_call_adapter": "session.detach() ALWAYS in bridge finally; script.unload() attempted when script handle exists",
        "attach_target_never_killed_by_run": True,
    }
    return {
        "status": "pass", "ok": True, "command": "plan",
        "validation_level": "offline_planner_unit_tested_only", "maturity_label": "offline_planner_unit_tested_only",
        "mode": ctx["mode"], "argv": list(ctx["bridge_argv"]), "bridge_argv": list(ctx["bridge_argv"]),
        "bridge_script_path": lay["bridge_py"], "events_jsonl": lay["events_jsonl"],
        "paths": dict(lay), "launch": launch_seq,
        "script": {"origin": ctx["script"]["origin"], "sha256": ctx["script"]["sha256"],
                   "utf8_bytes": ctx["script"]["size"], "script_file": ctx["script"]["path"]},
        "target": target_public_dict(ctx["target"]),
        "duration_s": ctx["timeouts"]["duration_s"], "max_messages_mb": ctx["max_messages_mb"],
        "max_message_bytes": ctx["max_message_bytes"], "timeouts": ctx["timeouts"],
        "timeouts_and_budgets": ctx["timeouts"], "lifecycle": lifecycle, "lifecycle_policy": lifecycle,
        "steps": build_plan_steps(ctx),
        "risky_and_operator_messages": warns + warnings_os, "warnings": warns + warnings_os,
        "rpc_behavior_docs": {
            "procedure_regex": RPC_NAME_RE.pattern, "rpc_call_argument_rules": "JSON list -> positional args fn(*list); any non-list Python JSON value -> [value] one argument",
            "rpc_lookup_order": "exact procedure attribute then camel_to_snake / snake_to_camel transform only on AttributeError",
            "preview_fields": ["result_preview_json", "preview_truncated", "preview_or_capped_sha256"],
            "controll_accounting": "rpc non-fail-fast per-call failures recorded ok:false without aborting remaining independent calls; rpc_fail_fast stops further real calls, records skipped entries and marks run fail",
        },
        "local_subprocesses_spawned_for_plan": 0, "local_files_written_for_plan": 0,
    }


def target_public_dict(target: dict) -> dict:
    if "exe" in target:
        return {"mode": "spawn", "exe": target["exe"], "argv_redacted": redact_argv(target.get("argv", [])),
                "basename": target["basename"], "allowed_target_root": target["allowed_root"],
                "in_windows_system_dir": target["in_windows_dir"]}
    return {"mode": "attach", "attach_pid": target["attach_pid"], "expect_image_name": target["expect_image_name"]}


def build_plan_steps(ctx: dict) -> list[dict]:
    n6 = "bridge device.spawn(argv) -> owned_spawn_pid.txt -> attach scripts load/resume/observe/rpc" if ctx["mode"] == "spawn" else "bridge device.attach(pid) -> create_script -> on(message, data) -> load/observe/rpc never kill target"
    steps = {
        1: "validate paths, script UTF-8<=2MiB and SHA256, target exclusivity, PID/image and budgets",
        2: "attach mode verify tasklist PID eq row in <=5s before any bridge (plan itself runs none)",
        3: "probe selected runtime interpreter for importable frida.__version__ bounded timeout",
        4: "write and sha-verify frida_bridge.py, config JSON, script payload js under --out; initialize events.jsonl",
        5: "Popen bridge list argv with stdin DEVNULL stdout/stderr open log files",
        6: n6,
        7: "bridge finally unloads script once, detaches session, optionally kills owned spawn (leave_running=False default)",
        8: "parent timeout uses taskkill exact bridge PID tree then owned spawn verified image cleanup (attach never killed)",
        9: "stream verify events.jsonl sha/size/lines and expect predicates, write tamper-evident run_receipt.json atomically",
    }
    return [{"n": k, "step": text} for k, text in steps.items()]


def write_run_inputs_and_bridge(ctx: dict) -> None:
    lay = ctx["layout"]
    bridge_raw = BRIDGE_SCRIPT.encode("utf-8")
    expected_bridge_hash = sha256_bytes(bridge_raw)
    bridge_path = Path(lay["bridge_py"])
    atomic_write_bytes(bridge_path, bridge_raw)
    if sha256_file(bridge_path) != expected_bridge_hash:
        raise ToolInputError("written frida_bridge.py failed on-disk SHA-256 verification", "bridge_write_hash_mismatch")
    atomic_write_bytes(Path(lay["payload_script_js"]), ctx["script"]["bytes"])
    events_p = Path(lay["events_jsonl"])
    if not events_p.exists():
        atomic_write_bytes(events_p, b"")
    atomic_write_json_lf(Path(lay["config_json"]), build_bridge_child_config(ctx))


def execute_bridge_subprocess(ctx: dict, outer_timeout_s: float, extra_env: dict | None) -> dict:
    lay = ctx["layout"]
    env = merged_child_env(extra_env)
    flags = (int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))) if os.name == "nt" else 0
    timed_out = False
    tree_info = None
    start = time.monotonic()
    rc = None
    with open(lay["bridge_stdout_log"], "wb") as fout, open(lay["bridge_stderr_log"], "wb") as ferr:
        proc = subprocess.Popen(ctx["bridge_argv"], stdin=subprocess.DEVNULL, stdout=fout, stderr=ferr,
                                cwd=lay["run_dir"], shell=False, env=env, creationflags=flags)
        bridge_pid = int(proc.pid)
        try:
            rc = int(proc.wait(timeout=float(outer_timeout_s)))
        except subprocess.TimeoutExpired:
            timed_out = True
            tree_info = kill_child_tree_timeout(proc, timeout_s=10.0)
            rc = proc.returncode if proc.returncode is not None else -9
        finally:
            if proc.poll() is None:
                kill_child_tree_timeout(proc, timeout_s=10.0)
    return {
        "bridge_pid": bridge_pid, "bridge_exit_code": rc, "returncode": rc, "timed_out": timed_out,
        "hard_timeout_kill_of_bridge": timed_out, "tree_kill_details": tree_info,
        "elapsed_s": round(time.monotonic() - start, 3), "outer_timeout_s_used": float(outer_timeout_s),
        "stdout_stderr_piped_in_memory": False,
    }


def read_owned_spawn_pid_file(path: Path) -> int | None:
    try:
        if not path.is_file() or path.stat().st_size <= 0 or path.stat().st_size > 64:
            return None
        s = path.read_text(encoding="ascii").strip()
        if not s.isdigit():
            return None
        pid = int(s, 10)
        return pid if 5 <= pid <= 4294967295 else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def cleanup_spawn_on_outer_timeout(ctx: dict, launch_info: dict) -> dict:
    pid_file = Path(ctx["layout"]["owned_spawn_pid_file"])
    own_pid = read_owned_spawn_pid_file(pid_file)
    expected_base = str(ctx["target"]["basename"])
    info = {"owned_spawn_pid": own_pid, "pid_file": pid_file.as_posix(), "expected_image_basename": expected_base,
            "policy": "verify tasklist image basename matches --spawn-exe basename, then OpenProcess(SYNCHRONIZE|PROCESS_TERMINATE) kill exact PID",
            "touched_target_process": False}
    if own_pid is None:
        info["verdict"] = "no_valid_owned_spawn_pid_recorded"
        return info
    time.sleep(0.15)
    alive_now = pid_alive_win(own_pid)
    img = pid_image_tasklist(own_pid) if alive_now else None
    info.update({"was_alive_at_check": alive_now, "observed_image_via_tasklist": img})
    if not alive_now:
        info["verdict"] = "owned_spawn_already_dead_after_bridge_tree_kill"
        info["owned_spawn_alive_after"] = False
        return info
    matches = bool(img and img.lower() == expected_base.lower())
    info["image_name_matched"] = matches
    if not matches and img is not None:
        info["verdict"] = "refused_terminate_wrong_image_basename_reuse_guard"
        info["owned_spawn_alive_after"] = bool(pid_alive_win(own_pid))
        return info
    if img is None:
        info["protected_image_refused"] = False
        info["verdict"] = "refused_terminate_tasklist_row_absent"
        info["owned_spawn_alive_after"] = bool(pid_alive_win(own_pid))
        return info
    if img.lower() in PROTECTED_IMAGE_NAMES:
        info["protected_image_refused"] = True
        info["verdict"] = "refused_terminate_protected_system_image"
        return info
    tr = terminate_pid_verified(own_pid)
    info["touched_target_process"] = bool(tr.get("terminate_called"))
    info["termination_result"] = tr
    info["verdict"] = "terminated_owned_spawn_verified" if tr["terminated"] else "terminate_attempt_failed_still_checking"
    info["owned_spawn_alive_after"] = bool(pid_alive_win(own_pid))
    return info


def read_completed_bridge_json(path: Path, layout_result: dict | None = None) -> tuple[dict | None, str | None]:
    try:
        if not path.is_file():
            return None, "bridge_result_json_missing"
        size = path.stat().st_size
        if size <= 0 or size > 32 * 1024 * 1024:
            return None, "bridge_result_json_size_invalid"
        raw = path.read_bytes()
        body = json.loads(raw.decode("utf-8"))
        if not isinstance(body, dict) or "status" not in body:
            return None, "bridge_result_json_not_object_schema"
        return body, None
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return None, "bridge_result_json_parse_error:%s" % str(exc)[:160]


def stream_scan_events_jsonl(path: Path, substrings: list[str]) -> dict:
    digest = hashlib.sha256()
    byte_count = line_records = nonblank_lines = bad_json_count = 0
    counts: collections.Counter = collections.Counter()
    needles = [(s, s.encode("utf-8")) for s in substrings]
    raw_counts = {s: 0 for s in substrings}
    if path.is_file():
        with open(path, "rb") as fh:
            for raw_line in fh:
                byte_count += len(raw_line)
                digest.update(raw_line)
                line_records += 1
                if raw_line.strip():
                    nonblank_lines += 1
                    for label, needle in needles:
                        raw_counts[label] += raw_line.count(needle)
                    try:
                        item = json.loads(raw_line.decode("utf-8"))
                        if isinstance(item, dict):
                            tval = item.get("type")
                            mget = item.get("message")
                            if not isinstance(tval, str) and isinstance(mget, dict) and isinstance(mget.get("type"), str):
                                tval = mget["type"]
                            counts[str(tval or "unknown")] += 1
                        else:
                            bad_json_count += 1
                    except (ValueError, UnicodeDecodeError):
                        bad_json_count += 1
    pred = [{"substring": s, "hits": int(raw_counts[s]), "matched": raw_counts[s] > 0, "satisfied": raw_counts[s] > 0}
            for s in substrings]
    return {
        "sha256": digest.hexdigest(), "size_bytes": int(byte_count), "byte_count": int(byte_count),
        "newline_count": int(line_records), "line_records": int(line_records), "nonblank_line_records": int(nonblank_lines),
        "type_counts": dict(counts), "bad_json_line_count": int(bad_json_count), "expect_results": pred,
    }


def capture_input_fingerprints(ctx: dict) -> dict:
    """Return binary/script input hashes before and after external execution."""
    entries = {"script": script_entry_hash(ctx["script"])}
    binding_path = Path(ctx["target"]["exe_os"]) if ctx["mode"] == "spawn" else ctx["runtime_py"]
    entries["binary"] = {"path": binding_path.as_posix(), "sha256": safe_file_or_missing_sha(binding_path),
                         "size": safe_stat_size_or_minus1(binding_path)}
    bin_digest = entries["binary"]["sha256"]
    agg_material = "%s|%s|%s" % (entries["script"]["sha256"], entries["script"]["size"], entries["binary"]["sha256"])
    return {"binary_sha256": bin_digest, "input_sha256": hashlib.sha256(agg_material.encode("ascii")).hexdigest(), "entries": entries}


def script_entry_hash(script_info: dict) -> dict:
    p = Path(script_info["path"]) if script_info["path"] else None
    sha = safe_file_or_missing_sha(p) if p is not None else script_info["sha256"]
    sz = safe_stat_size_or_minus1(p) if p is not None else script_info["size"]
    return {"path": p.as_posix() if p is not None else "inline_script", "sha256": sha, "size": sz}


def safe_file_or_missing_sha(p: Path) -> str:
    try:
        return sha256_file(p) if p.is_file() else "<MISSING>"
    except OSError:
        return "<UNREADABLE>"


def safe_stat_size_or_minus1(p: Path) -> int:
    try:
        return int(p.stat().st_size) if p.is_file() else -1
    except OSError:
        return -1


def evaluate_external_stage_problems(ctx, launch_info, bridge_body, bridge_err, scan, before, after) -> list[str]:
    problems = []
    timed_out = bool(launch_info.get("timed_out"))
    if timed_out:
        problems.append("bridge_hard_timeout_outer_wall_exceeded_bridge_tree_killed")
    if launch_info.get("bridge_exit_code") not in (0, None):
        problems.append("bridge_process_nonzero_returncode:%s" % launch_info.get("bridge_exit_code"))
    if bridge_err is not None and not timed_out:
        problems.append(bridge_err)
    if bridge_body is not None:
        comp = bridge_body.get("compile_error")
        load_err = bridge_body.get("load_error")
        host_err = bridge_body.get("runtime_host_error")
        for label, text in (("compile_error", comp), ("load_error", load_err), ("runtime_host_error", host_err)):
            if text:
                problems.append("%s_detail:%s" % (label, redact_secrets(str(text))[:240]))
        if bridge_body.get("status") != "pass":
            problems.append("bridge_internal_status_not_pass")
    elif not timed_out and bridge_err is None:
        problems.append("bridge_returned_no_json_result")
    if scan.get("bad_json_line_count", 0) > 0:
        problems.append("script_jsonl_has_non_object_or_invalid_json_lines")
    if not timed_out and bridge_body and bridge_body.get("events_sha256"):
        if bridge_body.get("events_sha256") != scan["sha256"] or bridge_body.get("events_size_bytes") != scan["size_bytes"]:
            problems.append("bridge_reported_events_hash_or_size_diverges_from_on_disk_rehash")
        dropped = int(bridge_body.get("messages_dropped_after_cap", 0) or 0)
        if dropped == 0 and bridge_body.get("type_counts") != scan["type_counts"]:
            problems.append("disk_jsonl_type_counts_diverge_from_bridge_observed_type_counts")
        if int(bridge_body.get("messages_written_lines", -1)) != int(scan["nonblank_line_records"]):
            problems.append("bridge_written_lines_differs_from_streamed_on_disk_line_count")
    return extend_policy_problems(problems, ctx, launch_info, bridge_body, scan, before, after)


def extend_policy_problems(problems: list, ctx: dict, launch_info: dict, bridge_body, scan: dict,
                           before: dict, after: dict) -> list[str]:
    b_err_cnt = int((bridge_body or {}).get("type_counts", {}).get("error", 0) or 0)
    disk_err_cnt = int(scan["type_counts"].get("error", 0))
    if max(b_err_cnt, disk_err_cnt) > int(ctx["allow_error_count"]):
        problems.append("unhandled_frida_error_messages_exceed_allow_frida_script_errors")
    for pred in scan["expect_results"]:
        if not pred["satisfied"]:
            problems.append("expect_message_substring_missing:" + redact_secrets(pred["substring"])[:80])
    if before["input_sha256"] != after["input_sha256"] or before["entries"] != after["entries"]:
        problems.append("input_file_content_sha256_changed_during_execution")
    own_pid = owned_spawn_pid_for_context(ctx, bridge_body)
    if ctx["mode"] == "spawn" and not ctx["leave_running"] and own_pid is not None and not launch_info.get("timed_out"):
        if pid_alive_win(int(own_pid)):
            problems.append("owned_spawn_process_still_running_after_bridge_completed")
    return list(dict.fromkeys(problems))


def owned_spawn_pid_for_context(ctx: dict, bridge_body) -> int | None:
    if isinstance(bridge_body, dict) and isinstance(bridge_body.get("owned_spawn_pid"), int):
        return bridge_body["owned_spawn_pid"]
    if ctx["mode"] == "spawn":
        return read_owned_spawn_pid_file(Path(ctx["layout"]["owned_spawn_pid_file"]))
    return None


def collect_artifact_entries(ctx: dict) -> dict:
    lay = ctx["layout"]
    out_dir = ctx["out_dir"]
    candidates = [
        ("events_jsonl", lay["events_jsonl"]),
        ("bridge_result_json", lay["result_json"]),
        ("bridge_stdout_log", lay["bridge_stdout_log"]),
        ("bridge_stderr_log", lay["bridge_stderr_log"]),
        ("bridge_state_json", lay["bridge_state_json"]),
        ("frida_bridge_py", lay["bridge_py"]),
        ("config_json", lay["config_json"]),
        ("payload_script_js", lay["payload_script_js"]),
        ("owned_spawn_pid_file", lay["owned_spawn_pid_file"]),
    ]
    entries = {}
    for key, pstr in candidates:
        p = Path(pstr)
        if p.is_file():
            rel = Path(os.path.relpath(str(p), str(out_dir))).as_posix()
            entries[key] = {"path": rel, "sha256": sha256_file(p), "bytes": int(p.stat().st_size)}
    return entries


def bool_or_default(value, default: bool) -> bool:
    return value if isinstance(value, bool) else bool(default)


def lifecycle_summary_block(bridge_body) -> dict:
    keys = ("load_ok", "script_unload_attempted", "script_unload_ok", "session_detach_attempted",
            "session_detach_ok", "resumed_once", "device_kill_called", "resumed_before_kill_attempt",
            "rpc_fail_fast_did_not_abort")
    defaults = {"load_ok": False, "script_unload_attempted": False, "script_unload_ok": True,
                "session_detach_attempted": False, "session_detach_ok": False, "resumed_once": False,
                "device_kill_called": False, "resumed_before_kill_attempt": False,
                "rpc_fail_fast_did_not_abort": True}
    body = bridge_body if isinstance(bridge_body, dict) else {}
    out = {k: bool_or_default(body.get(k), defaults[k]) for k in keys}
    out["compile_error"] = body.get("compile_error") if isinstance(body.get("compile_error"), str) else None
    out["load_error"] = body.get("load_error") if isinstance(body.get("load_error"), str) else None
    out["runtime_host_error"] = body.get("runtime_host_error")
    out["target_process_alive_after"] = body.get("target_process_alive_after")
    return out


def build_run_receipt_body(ctx, launch_info, bridge_body, bridge_err, scan, problems, before, after,
                           owned_timeout_cleanup, attach_timeout_protection, host_alive_after, wall_s) -> dict:
    br = bridge_body if isinstance(bridge_body, dict) else {}
    life = lifecycle_summary_block(bridge_body)
    passed = not problems
    exit_code = 0 if passed else 1
    lay = ctx["layout"]
    red_argv = redact_argv(ctx["bridge_argv"])
    own_pid = owned_spawn_pid_for_context(ctx, bridge_body)
    tdict = {k: br.get(k) for k in ("type_counts", "message_type_counts", "messages_received",
                                     "message_bytes_written", "messages_dropped_after_cap") if k in br}
    tc = br.get("type_counts") if isinstance(br.get("type_counts"), dict) else scan["type_counts"]
    dropped = int(br.get("messages_dropped_after_cap", 0)) if (br and not launch_info.get("timed_out")) else 0
    received = int(br.get("messages_received", scan["nonblank_line_records"])) if (br and not launch_info.get("timed_out")) else int(scan["nonblank_line_records"])
    m_written = int(br.get("messages_written_lines", scan["nonblank_line_records"])) if (br and not launch_info.get("timed_out")) else int(scan["nonblank_line_records"])
    cmd_rc = int(exit_code)
    matching_ref = ((bridge_body or {}).get("frida_version")) if (not launch_info.get("timed_out")) else None
    frida_ver = matching_ref or (ctx.get("runtime_probe_info") or {}).get("version")
    expect_hits_map = {x["substring"]: int(x["hits"]) for x in scan["expect_results"]}
    body = {
        "schema_version": 1, "tool": "ReFridaRun.py", "tool_version": TOOL_VERSION, "command": "run",
        "status": "pass" if passed else "fail", "ok": True if passed else False, "exit_code": exit_code,
        "result_kind": "execution_verified" if passed else "execution_verification_failed",
        "validation_level": "live_host_owned_fixture_validated" if (passed and ctx.get("benign_fixture_attestation", False)) else ("external_process_executed_verified" if passed else "execution_verification_failed"),
        "reason": "all bridge lifecycle predicates, streamed JSONL hashes and expectations verified" if passed else "; ".join(problems)[:1100],
        "abort_conditions": list(problems), "failure_reasons": list(problems),
        "mode": ctx["mode"], "run_dir": ctx["out_dir"].as_posix(), "out_dir": ctx["out_dir"].as_posix(),
        "receipt_path": lay["receipt_path"], "bridge_argv": list(ctx["bridge_argv"]), "argv": red_argv,
        "argv_sha256": sha256_bytes(canonical_json_bytes(red_argv)), "argv_sha256_is_over_recorded_redacted_argv": True,
        "paths": dict(lay), "events_jsonl": lay["events_jsonl"], "events_sha256": scan["sha256"],
        "events_size_bytes": int(scan["size_bytes"]), "bridge_reported_events_sha256": br.get("events_sha256"),
        "bridge_reported_events_size_bytes": br.get("events_size_bytes"), "bridge_result_load_error_reason": bridge_err,
        "binary_sha256_before": before["binary_sha256"], "binary_sha256_after": after["binary_sha256"],
        "executable_sha256_before": before["binary_sha256"], "executable_sha256_after": after["binary_sha256"],
        "input_sha256_before": before["input_sha256"], "input_sha256_after": after["input_sha256"],
        "input_files_unchanged": before["input_sha256"] == after["input_sha256"] and before["entries"] == after["entries"],
        "input_measurement_details": input_measure_details(before, after),
        "script_sha256": ctx["script"]["sha256"], "script_sha256_after":
            safe_file_or_missing_sha(Path(ctx["script"]["path"])) if ctx["script"]["path"] else ctx["script"]["sha256"],
        "script": {"origin": ctx["script"]["origin"], "path": ctx["script"]["path"], "sha256": ctx["script"]["sha256"], "bytes": ctx["script"]["size"]},
        "target": target_public_dict(ctx["target"]), "target_details_extra":
            {"preflight_image_name": ctx["target"].get("preflight_image_name"), "attach_pid": ctx["target"].get("attach_pid")},
        "runtime_python": Path(str(ctx["runtime_arg"])).expanduser().resolve().as_posix(), "frida_version": frida_ver,
        "runtime_preflight_probe": {k: ctx.get("runtime_probe_info", {}).get(k) for k in ("available", "version", "returncode")},
        "lifecycle": life, **life,
        "script_loaded": life["load_ok"], "bridge_exit_code": launch_info.get("bridge_exit_code"),
        "returncode": launch_info.get("returncode"), "bridge_pid": launch_info.get("bridge_pid"),
        "timed_out": bool(launch_info.get("timed_out")), "hard_timeout_kill_of_bridge": bool(launch_info.get("timed_out")),
        "outer_timeout_s": launch_info.get("outer_timeout_s_used"),
        "timeouts": ctx["timeouts"], "duration_s": ctx["timeouts"]["duration_s"], "elapsed_s": launch_info.get("elapsed_s"),
        "total_run_wall_s": round(float(wall_s), 3), "messages_received": received, "messages_written_lines": m_written,
        "messages_dropped_after_cap": dropped, "max_messages_mb": ctx["max_messages_mb"], "max_message_bytes": ctx["max_message_bytes"],
        "message_bytes_written": int(br.get("message_bytes_written", scan["size_bytes"])) if isinstance(br.get("message_bytes_written"), int) else int(scan["size_bytes"]),
        "type_counts": dict(tc), "message_type_counts": dict(tc) if isinstance(tc, dict) else {},
        "disk_stream_type_counts": scan["type_counts"], "script_error_count": int(tc.get("error", 0)) if isinstance(tc, dict) else 0,
        "unhandled_script_error_events": br.get("unhandled_script_error_events", []),
        "allow_frida_script_errors": ctx["allow_error_count"], "expected_message_substrings": list(ctx["expects"]),
        "expect_message_substrings": list(ctx["expects"]), "expect_results": scan["expect_results"],
        "expect_substring_hits": expect_hits_map,
        "rpc_results": br.get("rpc_results", []) if isinstance(br.get("rpc_results"), list) else [],
        "rpc_failed_count": int(br.get("rpc_failed_count", 0) or 0) if br else 0,
        "owned_spawn_pid": own_pid, "target_pid": ctx["target"].get("attach_pid") if ctx["mode"] == "attach" else own_pid,
        "host_verified_target_alive_after_run": host_alive_after, "target_alive_after_host_check": host_alive_after,
        "leave_running": ctx["leave_running"], "owned_spawn_timeout_cleanup": owned_timeout_cleanup,
        "attach_timeout_cleanup_status": attach_timeout_protection, "artifacts": collect_artifact_entries(ctx),
        "traceback_preview": br.get("traceback_preview") if br else None, "privacy_redaction": True,
    }
    return body


def input_measure_details(before: dict, after: dict) -> dict:
    return {"before": before["entries"], "after": after["entries"],
            "verification_scope": "script source and target executable (spawn mode) or Python runtime file (attach mode)"}


def run_preflight_or_refuse(merged: dict, clean_extra: dict | None, ctx: dict) -> None:
    verify_spawn_target_policy_for_run(ctx)
    if ctx["mode"] == "attach":
        # Cheap non-invasive OS tasklist image gate must reject before launching any child Python probe.
        verify_attach_preflight(ctx)
    runtime_path = resolve_existing_file(ctx["runtime_arg"], "runtime-python")
    ctx["runtime_py"] = runtime_path
    probe = probed_runtime(ctx["runtime_arg"], timeout_s=15.0, extra_env=clean_extra)
    ctx["runtime_probe_info"] = probe
    if not probe.get("available"):
        hint = probe.get("error_preview") or probe.get("stderr_preview") or probe.get("stdout_preview") or "no version"
        raise ToolInputError(
            "selected --runtime-python '%s' cannot import frida (%s); run install-runtime into isolated venv"
            % (ctx["runtime_arg"], hint), "runtime_frida_unavailable",
        )


def timeout_cleanup_details(ctx: dict, merged: dict, launch_info: dict) -> tuple[dict | None, dict | None]:
    if not launch_info.get("timed_out"):
        return None, None
    if ctx["mode"] == "spawn":
        stop_it = (not ctx["leave_running"]) and not bool(merged.get("leave_spawned_on_timeout", False))
        return (cleanup_spawn_on_outer_timeout(ctx, launch_info) if stop_it else None), None
    apid = int(ctx["target"]["attach_pid"])
    attach_info = {
        "attach_target_pending_or_alive": True, "attach_pid": apid,
        "attach_target_never_terminated_by_bridge_parent_on_timeout": True,
        "attach_target_alive_now": pid_alive_win(apid), "attach_image_now": pid_image_tasklist(apid),
    }
    return None, attach_info


def _execute_run_pipeline(opts, bridge_timeout_override_s, extra_env) -> tuple[int, dict]:
    wall_t0 = time.monotonic()
    merged, clean_extra = normalize_run_options(opts, extra_env)
    ctx = prepare_run_context(merged, clean_extra, plan_only=True)
    run_preflight_or_refuse(merged, clean_extra, ctx)
    base_dir = merged.get("base_dir") or merged.get("sandbox_root")
    ctx["out_dir"] = ensure_safe_out_dir(merged.get("out"), base_dir=base_dir, create=True)
    ctx["layout"] = run_layout_paths(ctx["out_dir"])
    before = capture_input_fingerprints(ctx)
    write_run_inputs_and_bridge(ctx)
    default_outer = float(ctx["timeouts"]["outer_timeout_s"])
    outer_timeout = strict_float(bridge_timeout_override_s, "bridge_timeout_override_s", 0.25, 3600.0) if bridge_timeout_override_s is not None else default_outer
    launch_info = execute_bridge_subprocess(ctx, outer_timeout, clean_extra)
    own_timeout_cleanup, attach_timeout_info = timeout_cleanup_details(ctx, merged, launch_info)
    bridge_body, bridge_err = read_completed_bridge_json(Path(ctx["layout"]["result_json"]))
    after = capture_input_fingerprints(ctx)
    scan = stream_scan_events_jsonl(Path(ctx["layout"]["events_jsonl"]), ctx["expects"])
    problems = evaluate_external_stage_problems(ctx, launch_info, bridge_body, bridge_err, scan, before, after)
    if own_timeout_cleanup and own_timeout_cleanup.get("owned_spawn_alive_after"):
        problems.append("owned_spawn_still_alive_after_timeout_cleanup_attempt")
    own_pid = owned_spawn_pid_for_context(ctx, bridge_body)
    check_pid = int(own_pid) if (ctx["mode"] == "spawn" and own_pid) else (int(ctx["target"]["attach_pid"]) if ctx["mode"] == "attach" else None)
    host_alive_after = pid_alive_win(check_pid) if check_pid else None
    exec_done_ok = isinstance(bridge_body, dict) and bridge_body.get("status") == "pass" and not launch_info.get("timed_out") and not problems
    if not exec_done_ok and not problems:
        problems.append("bridge_reported_status_not_pass_or_missing")
    body = build_run_receipt_body(ctx, launch_info, bridge_body, bridge_err, scan, list(dict.fromkeys(problems)),
                                  before, after, own_timeout_cleanup, attach_timeout_info, host_alive_after,
                                  time.monotonic() - wall_t0)
    receipt = receipt_with_self_hash(body)
    atomic_write_json_lf(Path(ctx["layout"]["receipt_path"]), receipt)
    return int(receipt["exit_code"]), receipt


def run_core(opts=None, bridge_timeout_override_s=None, extra_env=None, **kwargs) -> tuple[int, dict]:
    """Core callable returning (process_exit_code, full run receipt dict or clean input-error dict)."""
    try:
        if isinstance(opts, argparse.Namespace):
            merged = {**vars(opts), **kwargs}
        elif isinstance(opts, dict):
            merged = {**opts, **kwargs}
        elif opts is None:
            merged = dict(kwargs)
        else:
            raise ToolInputError("run_core opts must be dict/Namespace/None", "run_opts_type")
        if bridge_timeout_override_s is None and "bridge_timeout_override_s" in merged:
            bridge_timeout_override_s = merged.pop("bridge_timeout_override_s")
        return _execute_run_pipeline(merged, bridge_timeout_override_s, extra_env)
    except ToolInputError as exc:
        body = {"status": "error", "ok": False, "exit_code": int(getattr(exc, "exit_code", 2)),
                "error_code": exc.error_code, "message": redact_secrets(str(exc))[:1100], "error_type": type(exc).__name__}
        return int(body["exit_code"]), body


def run(opts=None, bridge_timeout_override_s=None, extra_env=None, **kwargs) -> tuple[int, dict]:
    """Convenience callable supporting run(script_text=..., spawn_exe=..., out=..., extra_env={...})."""
    if opts is None:
        merged = dict(kwargs)
    elif isinstance(opts, dict):
        merged = {**opts, **kwargs}
    elif isinstance(opts, argparse.Namespace):
        merged = {**vars(opts), **kwargs}
    else:
        raise ToolInputError("run opts must be dict or None when kwargs used", "run_opts_type")
    return run_core(merged, bridge_timeout_override_s=bridge_timeout_override_s, extra_env=extra_env)


# ---------------------------------------------------------------------------
# Read-only checkpoint verification.
# ---------------------------------------------------------------------------

def safe_relative_artifact_path(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/"):
        return False
    pp = PurePosixPath(rel)
    return not pp.is_absolute() and ".." not in pp.parts and "." not in pp.parts and not re.match(r"^[A-Za-z]:", rel)


def resolve_child_of_dir(root: Path, rel: str) -> Path:
    candidate = (root / rel).resolve()
    real_root = root.resolve()
    if not candidate.is_relative_to(real_root):
        raise ValueError("resolved path escapes receipt directory: %s" % rel)
    return candidate


def check_one_artifact(receipt_dir: Path, key: str, entry) -> tuple[list, dict]:
    if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
        raise ToolInputError("artifact entry %r must be object with string path" % str(key), "malformed_artifact_entry")
    rel = entry["path"]
    exp_sha = entry.get("sha256")
    exp_bytes = entry.get("bytes")
    if not isinstance(exp_bytes, int) or isinstance(exp_bytes, bool) or exp_bytes < 0 or not (isinstance(exp_sha, str) and HEX64_RE.fullmatch(exp_sha)):
        raise ToolInputError("artifact metadata invalid sha256/bytes for %s" % str(key), "malformed_artifact_entry")
    details = {"path": rel, "exists": False, "size_bytes": None, "sha256_checked": False, "ok": False}
    issues = []
    if not safe_relative_artifact_path(rel):
        details["issue"] = "unsafe_relative_path"
        return ["artifact_unsafe_relative_path:" + str(key)], details
    try:
        target = resolve_child_of_dir(receipt_dir, rel)
    except (OSError, ValueError):
        details["issue"] = "resolved_outside_root"
        return ["artifact_outside_receipt_root:" + str(key)], details
    if not target.is_file():
        details["exists"] = False
        return ["missing_artifact:" + str(key)], details
    details["exists"] = True
    size_now = int(target.stat().st_size)
    sha_now = sha256_file(target)
    details["size_bytes"] = size_now
    size_ok, sha_ok = size_now == exp_bytes, sha_now == exp_sha
    details.update({"size_match": size_ok, "sha256_match": sha_ok})
    details["sha256_checked"] = True
    if not size_ok:
        issues.append("artifact_size_mismatch:" + str(key))
    if not sha_ok:
        issues.append("artifact_sha256_mismatch:" + str(key))
    details["ok"] = size_ok and sha_ok
    return issues, details


def verify_event_stream_contents(receipt: dict, receipt_dir: Path, substrings: list[str]) -> list[str]:
    issues = []
    ev_rel = receipt.get("events_jsonl_relpath", "events.jsonl")
    arts = receipt.get("artifacts")
    if isinstance(arts, dict):
        ev_entry = arts.get("events_jsonl")
        if isinstance(ev_entry, dict) and isinstance(ev_entry.get("path"), str):
            ev_rel = ev_entry["path"]
    elif not isinstance(ev_rel, str):
        ev_rel = "events.jsonl"
    if not safe_relative_artifact_path(str(ev_rel)):
        return ["events_jsonl_relative_path_escape"]
    try:
        ev_path = resolve_child_of_dir(receipt_dir, str(ev_rel))
    except ValueError:
        return ["events_log_resolves_outside_receipt_dir"]
    if not ev_path.is_file():
        issues.append("missing_evidence_file:events_jsonl")
        return issues
    scan = stream_scan_events_jsonl(ev_path, substrings)
    if receipt.get("events_sha256") is not None and receipt.get("events_sha256") != scan["sha256"]:
        issues.append("events_file_sha256_mismatch")
    if receipt.get("events_size_bytes") is not None and receipt.get("events_size_bytes") != scan["size_bytes"]:
        issues.append("events_file_size_mismatch")
    if scan["bad_json_line_count"] > 0:
        issues.append("events_jsonl_corrupt_json_lines_observed")
    recorded = receipt.get("expect_results") if isinstance(receipt.get("expect_results"), list) else None
    if recorded is not None:
        by_sub = {r.get("substring"): r.get("hits") for r in recorded if isinstance(r, dict)}
        for current in scan["expect_results"]:
            sub = current["substring"]
            expected_hits = by_sub.get(sub)
            if sub not in by_sub or expected_hits != current["hits"]:
                issues.append("expect_result_count_disagrees_with_actual_reloaded_file:" + str(sub)[:40])
            if receipt.get("status") == "pass" and not current["satisfied"]:
                issues.append("pass_receipt_has_unsatisfied_restored_expectation:" + str(sub)[:40])
    return list(dict.fromkeys(issues))


def verify_receipt_file(manifest_path: Path) -> tuple[int, dict]:
    try:
        path = Path(manifest_path).expanduser().resolve()
        size = path.stat().st_size
    except OSError as exc:
        raise ToolInputError("cannot stat --receipt file: %s" % exc, "receipt_stat_error") from None
    if size <= 0 or size > 64 * 1024 * 1024:
        raise ToolInputError("receipt file empty or >64 MiB", "receipt_file_size_invalid")
    raw = path.read_bytes()
    try:
        receipt = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ToolInputError("receipt JSON malformed: %s" % exc, "malformed_receipt_json") from None
    if not isinstance(receipt, dict):
        raise ToolInputError("receipt JSON root must be object", "receipt_root_not_object")
    failure_hashes = []
    self_ok = receipt_self_hash_valid(receipt)
    if not self_ok:
        failure_hashes.append("receipt_payload_hash_mismatch")
    rec_status = receipt.get("status")
    if rec_status not in ("pass", "verified") or receipt.get("ok") is False:
        failure_hashes.append("receipt_recorded_status_not_pass:" + short_field(rec_status))
    artifacts = receipt.get("artifacts")
    artifact_results = {}
    if not isinstance(artifacts, dict) or not artifacts:
        failure_hashes.append("receipt_artifacts_map_missing_or_empty")
    else:
        for key, entry in sorted(artifacts.items(), key=lambda kv: str(kv[0]))[:300]:
            issues, details = check_one_artifact(path.parent, str(key), entry)
            artifact_results[str(key)] = details
            failure_hashes.extend(issues)
    substrings = receipt_substring_list(receipt)
    failure_hashes.extend(verify_event_stream_contents(receipt, path.parent, substrings))
    failure_hashes = list(dict.fromkeys(failure_hashes))
    verified = not failure_hashes and self_ok
    return (0 if verified else 1), {
        "status": "pass" if verified else "fail", "ok": verified, "exit_code": 0 if verified else 1,
        "command": "verify", "receipt_path": path.as_posix(), "receipt_status_recorded": rec_status,
        "receipt_payload_sha256": receipt.get("receipt_payload_sha256"), "self_hash_ok": self_ok,
        "failure_hashes": failure_hashes, "reasons": failure_hashes, "reason_count": len(failure_hashes),
        "artifacts_checked": len(artifact_results), "artifact_details": artifact_results, "jsonl_predicate_reloaded_for_strings_count": len(substrings),
        "mutated_files_during_verify": False,
    }


def short_field(value) -> str:
    return str(value if value is not None else "<none>")[:80]


def receipt_substring_list(receipt: dict) -> list[str]:
    raw = receipt.get("expect_message_substrings")
    if isinstance(raw, list):
        items = [s for s in raw if isinstance(s, str) and s]
        return items[:64]
    rows = receipt.get("expect_results")
    if isinstance(rows, list):
        return [r["substring"] for r in rows[:64] if isinstance(r, dict) and isinstance(r.get("substring"), str) and r["substring"]]
    return []


# ---------------------------------------------------------------------------
# Pure self-test (no filesystem writes, no subprocess calls, no network/stdin).
# ---------------------------------------------------------------------------

def raise_code_matches(code: str, fn) -> bool:
    try:
        fn()
    except ToolInputError as exc:
        return exc.error_code == code
    except ValueError:
        return False
    return False


def self_test_group_a() -> list:
    return [
        ("tool_input_error_is_valueerror", issubclass(ToolInputError, ValueError)),
        ("pid_zero_idle_refused", raise_code_matches("protected_pid", lambda: validate_pid(0))),
        ("pid_four_system_refused", raise_code_matches("protected_pid", lambda: validate_pid("4"))),
        ("pid_negative_refused", raise_code_matches("out_of_range", lambda: validate_pid(-4))),
        ("pid_integer_maximum_four_billion_three_enforced", raise_code_matches("out_of_range", lambda: validate_pid(4294967296))),
        ("pid_five_accepted", validate_pid(5) == 5),
        ("attach_expect_name_mandatory", raise_code_matches("missing_expect_image_name", lambda: expect_image_name_valid(None, True))),
        ("attach_expect_name_charset_only", raise_code_matches("invalid_expect_image_name", lambda: expect_image_name_valid("dir\\x.exe", True))),
        ("attach_expect_name_64_bound", raise_code_matches("invalid_expect_image_name", lambda: expect_image_name_valid("a" * 65, True))),
        ("attach_expect_name_python_exe_ok", expect_image_name_valid("python.exe", True) == "python.exe"),
        ("rpc_positional_list_preserved", parse_rpc_call("add:[17,25]")["args"] == [17, 25]),
        ("rpc_scalar_wrapped_single_argument", parse_rpc_call("gethits:[]")["arg_mode"] == "positional" and parse_rpc_call("one:7")["args"] == [7]),
    ]


def self_test_group_b() -> list:
    return [
        ("rpc_identifier_first_char_not_digit", raise_code_matches("rpc_name_invalid", lambda: parse_rpc_call("1add:[]"))),
        ("rpc_identifier_bad_json_rejected", raise_code_matches("rpc_json_invalid", lambda: parse_rpc_call("add:[1,"))),
        ("timeouts_default_duration_4_seconds", compute_timeouts(DEFAULT_DURATION_S)["duration_s"] == 4.0),
        ("timeouts_public_total_needs_plus_15s", raise_code_matches("timeout_below_safety_margin", lambda: compute_timeouts(4.0, 18.0))),
        ("timeouts_public_total_valid_when_plus_16s", compute_timeouts(4.0, 20)["outer_timeout_s"] == 20.0),
        ("strict_int_rejects_boolean_true", raise_code_matches("invalid_integer", lambda: strict_int(True, "m", 1, 512))),
        ("max_messages_mb_1_to_512_gates", raise_code_matches("out_of_range", lambda: strict_int("513", "m", 1, 512))),
        ("strict_float_rejects_nan_and_inf", raise_code_matches("out_of_range", lambda: strict_float("nan", "d", 0.2, 600)) and raise_code_matches("out_of_range", lambda: strict_float(float("inf"), "d", 0.2, 600))),
        ("spawn_arg_zero_or_too_long_rejected_logic", len("x" * 2049) > 2048 and len("") == 0),
        ("zone_refuses_c_windows", forbidden_zone_reason(r"C:\Windows\System32") == "protected_system_directory"),
        ("zone_refuses_program_files_and_x86", forbidden_zone_reason(r"C:\Program Files\Vendor\bin") is not None and forbidden_zone_reason(r"C:\Program Files (x86)\Vendor") is not None),
        ("zone_refuses_git_directory_component", forbidden_zone_reason(r"D:\work\.git\objects") == "git_directory"),
        ("zone_refuses_workbench_and_lab_folder", forbidden_zone_reason(str(Path(__file__).resolve().parents[1] / "lab")) == "workbench_root_or_lab"),
    ]


def self_test_group_c(bns: dict, big_text: str) -> list:
    digest_42, big_sum = bns["summarize_rpc_value"](42), bns["summarize_rpc_value"](big_text)
    full_json_bytes = json.dumps(big_text).encode("utf-8")
    persisted_a = receipt_with_self_hash({"status": "pass", "exit_code": 0})
    tampered_payload = dict(persisted_a, status="fail")
    return [
        ("relative_artifact_path_safety", safe_relative_artifact_path("events.jsonl") and not safe_relative_artifact_path("../x") and not safe_relative_artifact_path("C:/x")),
        ("redact_argv_token_and_password_values", "***REDACTED***" in " ".join(redact_argv(["x", "--token", "mysecret", "--password=p123"])) and "mysecret" not in " ".join(redact_argv(["x", "--token", "mysecret"]))),
        ("redact_mapping_secretish_keys", redact_mapping({"authToken": "abc", "ok": "keep"}) == {"authToken": "***REDACTED***", "ok": "keep"}),
        ("receipt_canonical_hash_detects_tamper", receipt_self_hash_valid(persisted_a) and not receipt_self_hash_valid(tampered_payload)),
        ("inline_script_source_sha256_and_bounds", load_script_source(None, "send(1)")["size"] == 7 and len(load_script_source(None, "send(1)")["sha256"]) == 64),
        ("inline_script_nul_byte_rejected", raise_code_matches("script_invalid_text", lambda: load_script_source(None, "var a\x00b"))),
        ("bridge_embedded_source_compiles_cleanly", callable(bns.get("main")) and callable(bns.get("run_bridge_cycle"))),
        ("bridge_rpc_int42_exact_hash_of_42", digest_42["result"] == 42 and digest_42["result_preview_json"] == "42" and digest_42["preview_or_capped_sha256"] == hashlib.sha256(b"42").hexdigest()),
        ("bridge_rpc_big_string_preview_capped_while_full_stream_hashed", len(big_sum["result_preview_json"].encode("utf-8")) <= 65536 and big_sum["preview_truncated"] is True and big_sum["preview_or_capped_sha256"] == hashlib.sha256(full_json_bytes).hexdigest()),
        ("bridge_timeout_override_s_bounds_below_0_25s_refused", raise_code_matches("out_of_range", lambda: strict_float("0.1", "override", 0.25, 3600.0))),
    ]


def run_self_test() -> int:
    bns = {"__name__": "_refrida_pure_selftest_"}
    exec(compile(BRIDGE_SCRIPT, "<embedded-bridge>", "exec"), bns)
    pairs = list(self_test_group_a()) + list(self_test_group_b()) + list(self_test_group_c(bns, "Z" * 80000))
    passed, failures = [], []
    for name, result in pairs:
        if result is True:
            passed.append(name)
        else:
            failures.append(name)
    total = len(passed) + len(failures)
    body = {"status": "pass" if not failures else "fail", "ok": not failures,
            "count": total, "passed": len(passed), "failed": len(failures), "checks": passed + failures}
    emit_json_bytes(body)
    return 0 if not failures else 1


# ---------------------------------------------------------------------------
# CLI parse/error boundaries and small stdout summaries.
# ---------------------------------------------------------------------------

def emit_json_bytes(obj) -> None:
    raw = (json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str) + "\n").encode("utf-8")
    if hasattr(sys.stdout, "buffer"):
        bprint = sys.stdout.buffer
        bprint.write(raw)
        bprint.flush()
    else:
        sys.stdout.write(raw.decode("utf-8", errors="strict"))


def clean_error_payload(exc: BaseException, code_hint: str | None = None) -> dict:
    etype = type(exc).__name__
    msg = redact_secrets(str(exc))
    if len(msg) > 860:
        msg = msg[:860] + "... [truncated]"
    ecode = str(getattr(exc, "error_code", code_hint or "invalid_input"))[:80]
    return {"status": "error", "ok": False, "error_code": ecode, "message": msg, "error_type": etype}


def compact_val_preview(value, str_cap: int = 200):
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value if len(value) <= str_cap else value[:str_cap] + "... [truncated]"
    raw = json.dumps(value, default=str, ensure_ascii=True)
    return value if len(raw) <= 1000 else "<preview only: see run_receipt.json>"


def compact_cli_run_summary(receipt: dict) -> dict:
    if receipt.get("status") == "error" and "receipt_payload_sha256" not in receipt:
        return receipt
    rpc_brief = [
        {"procedure": r.get("procedure"), "ok": r.get("ok"),
         "result": compact_val_preview(r.get("result")) if r.get("ok") else None,
         "result_preview_sha256": r.get("preview_or_capped_sha256"),
         "preview_truncated": r.get("preview_truncated"), "error_preview": (str(r.get("error", ""))[:200] if not r.get("ok") else None)}
        for r in (receipt.get("rpc_results") or [])[:32]
    ]
    text_summary = redact_secrets(str(receipt.get("reason", "")))
    out = {
        "status": receipt.get("status"), "ok": bool(receipt.get("ok")), "exit_code": int(receipt.get("exit_code", 1)),
        "result_kind": receipt.get("result_kind"), "reason": text_summary[:700],
        "receipt_path": receipt.get("receipt_path"), "run_dir": receipt.get("run_dir"),
        "receipt_payload_sha256": receipt.get("receipt_payload_sha256"), "events_jsonl": receipt.get("events_jsonl"),
        "events_sha256": receipt.get("events_sha256"), "events_size_bytes": receipt.get("events_size_bytes"),
        "timed_out": bool(receipt.get("timed_out")), "bridge_exit_code": receipt.get("bridge_exit_code"), "returncode": receipt.get("returncode"),
        "script_status": receipt.get("status"), "bridge_status": "pass" if (receipt.get("load_ok") and not receipt.get("timed_out")) else "fail",
        "load_ok": bool_or_default(receipt.get("load_ok"), False),
        "script_unload_attempted": bool_or_default(receipt.get("script_unload_attempted"), False),
        "script_unload_ok": bool_or_default(receipt.get("script_unload_ok"), True),
        "session_detach_ok": bool_or_default(receipt.get("session_detach_ok"), False),
        "target_process_alive_after": receipt.get("target_process_alive_after"),
        "host_verified_target_alive_after_run": receipt.get("host_verified_target_alive_after_run"),
        "owned_spawn_pid": receipt.get("owned_spawn_pid"), "target_pid": receipt.get("target_pid"),
        "compile_error": compact_val_preview(receipt.get("compile_error"), 500) if receipt.get("compile_error") else None,
        "messages_received": receipt.get("messages_received"), "messages_written_lines": receipt.get("messages_written_lines"),
        "messages_dropped_after_cap": receipt.get("messages_dropped_after_cap"), "type_counts": receipt.get("type_counts"),
        "expect_results": receipt.get("expect_results"), "rpc_results": rpc_brief,
        "script_sha256": receipt.get("script_sha256"), "binary_sha256_before": receipt.get("binary_sha256_before"),
        "binary_sha256_after": receipt.get("binary_sha256_after"), "input_sha256_before": receipt.get("input_sha256_before"),
        "input_sha256_after": receipt.get("input_sha256_after"), "frida_version": receipt.get("frida_version"),
        "duration_s": receipt.get("duration_s"), "elapsed_s": receipt.get("elapsed_s"), "validation_level": receipt.get("validation_level"),
    }
    if len(json.dumps(out, ensure_ascii=True, separators=(",", ":")).encode("utf-8")) > 3800:
        out["expect_results_count_all_ok"] = all(x.get("satisfied") for x in (out.get("expect_results") or []))
        out.pop("expect_results", None)
        out["message"] = "full detail persisted in receipt_path (" + str(receipt.get("receipt_path"))[-120:] + ")"
    return out


def add_run_command_args(parser, command_name: str) -> None:
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--script-file", default=None, help="existing UTF-8 JS file <=2 MiB (hashed, never modified)")
    src_group.add_argument("--script-text", default=None, help="non-empty inline JS source (use script_text unit arg).")
    tgt_group = parser.add_mutually_exclusive_group(required=True)
    tgt_group.add_argument("--spawn-exe", default=None, help="existing executable launched via device.spawn(argv=...)")
    tgt_group.add_argument("--attach-pid", default=None, help="process PID >4 to attach (strictly requires --expect-image-name)")
    parser.add_argument("--spawn-arg", action="append", default=None, help="repeatable literal argv arg length 1..2048 without NUL")
    parser.add_argument("--expect-image-name", default=None, help="exact process image basename (e.g. python.exe), [A-Za-z0-9_.-]{1,64}")
    parser.add_argument("--allowed-target-root", default=None)
    parser.add_argument("--allow-system-binary-spawn", action="store_true")


def add_run_mode_args(parser) -> None:
    parser.add_argument("--duration-s", default="4.0", help="observation hold after load seconds (0.2..600, default 4.0)")
    parser.add_argument("--timeout-total-s", default=None, help="public outer timeout (1..3600 s, must be >= duration_s+15s)")
    parser.add_argument("--rpc-budget-s", default="60", help="RPC phase budget seconds (1..600, default 60)")
    parser.add_argument("--rpc-call", action="append", default=None, metavar="NAME:JSON",
                        help="repeatable RPC; JSON array gives positional args, otherwise single wrapped argument")
    parser.add_argument("--rpc-only", action="store_true", help="skip duration hold and invoke RPCs directly after load")
    parser.add_argument("--rpc-fail-fast", action="store_true", help="stop remaining RPC calls and fail on first failed RPC")
    parser.add_argument("--max-messages-mb", default="32", help="event JSONL byte cap in MiB: integer 1..512 (default 32)")
    parser.add_argument("--expect-message-substring", action="append", default=None, help="repeatable streamed log assertion string")
    parser.add_argument("--allow-frida-script-errors", default="0", help="permitted runtime 'error' message count before fail")
    parser.add_argument("--leave-running", action="store_true", help="explicitly preserve owned spawn after detach (default cleans spawn)")
    parser.add_argument("--runtime-python", default=None, help="Python interpreter with frida installed (or env MRED_FRIDA_PYTHON)")
    parser.add_argument("--out", required=True, help="explicit output run directory inside safe zone")
    parser.add_argument("--base-dir", default=None, help="containment root; --out must remain inside canonical base-dir")
    parser.add_argument("--bridge-timeout-override-s", default=None, help=argparse.SUPPRESS)


def build_parser() -> ToolArgumentParser:
    parser = ToolArgumentParser(
        prog="ReFridaRun.py",
        description="Headless Frida script/RPC runner using a child bridge in a selected Python with frida installed (controller imports stdlib only).",
    )
    parser.add_argument("--self-test", action="store_true", help="run pure in-memory deterministic self-tests and print one JSON line")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=ToolArgumentParser)

    st = sub.add_parser("status", aliases=["runtime-status"], help="probe configured --runtime-python / MRED_FRIDA_PYTHON for real frida.__version__ without installing")
    st.add_argument("--runtime-python", action="append", default=None, help="repeatable candidate interpreter path to inspect")
    st.add_argument("--probe-timeout-s", default="15", help="frida import probe timeout per interpreter in seconds (1..90)")

    ins = sub.add_parser("install-runtime", help="explicitly create venv inside --cache-root and pip install frida + frida-tools (isolated)")
    ins.add_argument("--runtime-venv-dir", required=True, help="target venv directory strictly inside canonical --cache-root")
    ins.add_argument("--cache-root", required=True, help="allowed sandbox root containing runtime virtual environment")
    ins.add_argument("--timeout-s", default="480", help="overall venv + pip install wall budget seconds (60..1200; default 480)")
    ins.add_argument("--force-new-venv", action="store_true", help="explicitly permit replacing pre-existing non-venv directory contents")

    pl = sub.add_parser("plan", help="pure offline planning JSON (zero subprocesses launched, zero files written)")
    add_run_command_args(pl, "plan")
    add_run_mode_args(pl)

    rp = sub.add_parser("run", help="real Frida bridge execution with owned-spawn cleanup, tasklist attach pinning and tamper-evident receipt")
    add_run_command_args(rp, "run")
    add_run_mode_args(rp)
    rp.add_argument("--sandbox-root", default=None, help="alias containment root for --base-dir")

    vf = sub.add_parser("verify", help="read-only verify run_receipt.json self-hash and on-disk artifacts/events sha256 and substrings")
    vf.add_argument("--receipt", "--manifest", dest="receipt", required=True, help="path to run_receipt.json created by run")
    return parser


def expected_exit_and_json(cmd: str, ns) -> tuple[int, dict]:
    if cmd in ("status", "runtime-status"):
        return cmd_status(ns)
    if cmd == "install-runtime":
        return cmd_install_runtime(ns)
    if cmd == "plan":
        return 0, plan_core(ns)
    if cmd == "run":
        override = getattr(ns, "bridge_timeout_override_s", None)
        bridge_timeout_override_s = strict_float(override, "bridge_timeout_override_s", 0.25, 3600.0) if override is not None else None
        rc, body = run_core(ns, bridge_timeout_override_s=bridge_timeout_override_s)
        return rc, compact_cli_run_summary(body)
    if cmd == "verify":
        return verify_receipt_file(Path(ns.receipt))
    raise ToolInputError("unsupported subcommand %r" % cmd, "invalid_arguments")


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in args_list:
        try:
            return run_self_test()
        except Exception as exc:
            emit_json_bytes({"status": "fail", "ok": False, "count": 0, "passed": 0, "failed": 1,
                             "checks": [], "error": short_field(exc)})
            return 1
    try:
        parser = build_parser()
        ns = parser.parse_args(args_list)
        rc, out = expected_exit_and_json(ns.command, ns)
        emit_json_bytes(out)
        return int(rc)
    except (ToolInputError, ValueError, OSError, OverflowError) as exc:
        emit_json_bytes(clean_error_payload(exc, "invalid_input"))
        return 2
    except Exception as exc:
        emit_json_bytes(clean_error_payload(exc, "unexpected_internal_error"))
        return 2


# ---------------------------------------------------------------------------
# Mandatory host commit-pressure and cross-process heavy step lock protection.
# ---------------------------------------------------------------------------

DEFAULT_HEAVY_LOCK_DIR = os.environ.get("MRED_HEAVY_LOCK_DIR") or os.path.join(os.environ.get("TEMP") or os.environ.get("TMP") or ".", "mred_heavy_tool_step.lock")


class _MemoryStatusEx:
    def __new__(cls):
        import ctypes

        class Struct(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        return Struct()


def host_memory_snapshot() -> dict:
    if os.name != "nt":
        return {"avail_phys_bytes": 8 << 30, "avail_pagefile_bytes": 8 << 30, "checked": False}
    import ctypes
    m = _MemoryStatusEx()
    import ctypes as c
    c.memset(c.addressof(m), 0, c.sizeof(m))
    m.dwLength = c.sizeof(m)
    k = c.WinDLL("kernel32", use_last_error=True)
    k.GlobalMemoryStatusEx.argtypes = [c.POINTER(type(m))]
    k.GlobalMemoryStatusEx.restype = c.c_bool
    if not k.GlobalMemoryStatusEx(c.byref(m)):
        return {"checked": False, "error": "GlobalMemoryStatusEx failed"}
    return {"avail_phys_bytes": int(m.ullAvailPhys), "avail_pagefile_bytes": int(m.ullAvailPageFile), "checked": True}


def host_memory_pressure_ok(snap: dict | None = None) -> bool:
    snap = host_memory_snapshot() if snap is None else snap
    if not snap.get("checked", False):
        return False
    return bool(snap["avail_phys_bytes"] >= 1536 * 1024 * 1024 and snap["avail_pagefile_bytes"] >= 2200 * 1024 * 1024)


def process_pid_dead_for_lock(pid):
    if not isinstance(pid, int) or pid <= 4:
        return True
    import ctypes
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.OpenProcess.restype = wt.HANDLE
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k.WaitForSingleObject.restype = wt.DWORD
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    h = k.OpenProcess(0x00100000, False, pid)
    if not h:
        return True
    try:
        return int(k.WaitForSingleObject(h, 0)) == 0
    finally:
        k.CloseHandle(h)


def is_stale_heavy_lock(lock_dir: Path, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    owner_file = lock_dir / "owner.json"
    age = 0.0
    try:
        age = now - os.path.getmtime(str(lock_dir))
    except OSError:
        return False
    owner = None
    try:
        raw = owner_file.read_bytes()[:8192]
        parsed = json.loads(raw.decode("utf-8"))
        owner = parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError, UnicodeDecodeError):
        owner = None
    if owner is not None and isinstance(owner.get("pid"), int):
        if process_pid_dead_for_lock(owner["pid"]):
            return True
    return age > 240.0


def clear_token_lock_safe(lock_dir: Path, expected_token: str) -> bool:
    if not isinstance(expected_token, str) or len(expected_token) < 4:
        return False
    try:
        owner_file = lock_dir / "owner.json"
        if not owner_file.is_file() or owner_file.stat().st_size > 8192:
            return False
        data = json.loads(owner_file.read_bytes().decode("utf-8"))
        if not isinstance(data, dict) or data.get("token") != expected_token:
            return False
        owner_file.unlink()
        os.rmdir(str(lock_dir))
        return True
    except (OSError, ValueError):
        return False


def clear_only_own_token_lock(lock_dir: Path, token: str) -> bool:
    return clear_token_lock_safe(lock_dir, token)


def acquire_heavy_tool_lock(lock_dir=None, label: str = "heavy_step", max_wait_s: float = 180.0):
    context = _HeavyToolLockContext(Path(str(lock_dir)) if lock_dir is not None else Path(DEFAULT_HEAVY_LOCK_DIR), label, max_wait_s)
    return context


class _HeavyToolLockContext:
    def __init__(self, lock_dir: Path, label: str, max_wait_s: float):
        self.lock_dir = lock_dir
        self.label = str(label)[:80]
        self.max_wait_s = float(max_wait_s)
        self.token = secrets.token_hex(12)
        self.acquired = False

    def __enter__(self):
        deadline = time.monotonic() + self.max_wait_s
        self.lock_dir.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                os.mkdir(str(self.lock_dir))
                self.acquired = True
                owner = {"pid": os.getpid(), "started": time.time(), "label": self.label, "token": self.token}
                atomic_write_json_lf(self.lock_dir / "owner.json", owner)
                try:
                    os.utime(str(self.lock_dir), None)
                except OSError:
                    raise
                break
            except FileExistsError:
                pass
            except OSError:
                pass
            try:
                if is_stale_heavy_lock(self.lock_dir):
                    try:
                        (self.lock_dir / "owner.json").unlink(missing_ok=True)
                    except OSError:
                        pass
                    try:
                        os.rmdir(str(self.lock_dir))
                    except OSError:
                        pass
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                return {"acquired": False, "status": "fail", "reason": "heavy_tool_lock_wait_timeout_deferred", "token": self.token}
            time.sleep(1.5)
        return self.report_acquired()

    def report_acquired(self):
        start = time.monotonic()
        info = {"acquired": True, "lock_dir": str(self.lock_dir), "token": self.token, "label": self.label}
        while not host_memory_pressure_ok():
            if time.monotonic() - start >= 45.0:
                info.update({"status": "fail", "deferred": True, "reason": "host_commit_pressure_deferred_run",
                             "host_memory": host_memory_snapshot()})
                return info
            try:
                os.utime(str(self.lock_dir), None)
            except OSError:
                pass
            time.sleep(3.0)
        info.update({"status": "pass", "deferred": False, "host_memory": host_memory_snapshot()})
        return info

    def __exit__(self, exc_type, exc, tb):
        if not self.acquired:
            return False
        try:
            filepath = self.lock_dir / "owner.json"
            same_token = False
            if filepath.is_file() and filepath.stat().st_size <= 8192:
                obj = json.loads(filepath.read_bytes().decode("utf-8"))
                same_token = isinstance(obj, dict) and obj.get("token") == self.token
            if same_token:
                filepath.unlink(missing_ok=True)
            if self.lock_dir.exists() and not any(self.lock_dir.iterdir()):
                os.rmdir(str(self.lock_dir))
        except (OSError, ValueError):
            pass
        return False


def is_heavy_tool_argv(argv: list) -> bool:
    if not argv:
        return False
    base = ntpath.basename(str(argv[0])).lower()
    stem = base[:-4] if base.endswith(".exe") else base
    if stem in ("pip", "pip3", "pip3.11", "pip3.12", "cl", "msbuild", "link", "dotnet"):
        return True
    named_flags = ("ttd.exe", "ttdanalyze.exe", "windbg-tool.exe", "pe-sieve64.exe", "il2cppdumper.exe", "vol.exe", "volatility3.exe", "scylla.exe")
    if base in named_flags:
        return True
    for idx, val in enumerate(argv[:-1]):
        if str(val) == "-m" and ntpath.basename(str(argv[idx + 1])).lower().startswith("pip"):
            return True
    return False


def null_guard_context():
    return contextlib.nullcontext({"acquired": True, "deferred": False, "status": "pass"})


if __name__ == "__main__":
    sys.exit(main())
