#!/usr/bin/env python3
"""Offline deterministic unit tests for ReEngineHeadless.py (>=26 tests; never network/git/VMs).

Uses pure Python miniature PE+BSJB fixtures (no compiler needed in default fast suite), local
Python stdio mini-MCP server scripts invoked by the verified Invoke-ReMcp.py peer helper, synthetic
layout models verified in memory/filesystem temp dirs, and explicit function-level pure tests for
compile-cpp-verify command/path hygiene (the host MSVC cl compile runs outside this default suite).
"""
from __future__ import annotations

import atexit
import ast
import ctypes
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest.mock
from ctypes import wintypes
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True
TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "ReEngineHeadless.py"
sys.path.insert(0, str(TOOLS_DIR))
import ReEngineHeadless as R  # noqa: E402

OWN_PIDS: set[int] = set()


def _exact_image_pids() -> set[int]:
    if os.name != "nt":
        return set()
    p = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, timeout=15)
    s = set()
    for line in p.stdout.decode("utf-8", "ignore").splitlines():
        cols = line.split('","')
        if len(cols) >= 2 and cols[1].strip('"').isdigit():
            s.add(int(cols[1].strip('"')))
    return s


def pid_running(pid: int) -> bool:
    if int(pid) not in _exact_image_pids():
        return False
    h = ctypes.windll.kernel32.OpenProcess(0x100000, False, int(pid))
    if not h:
        return False
    try:
        return ctypes.windll.kernel32.WaitForSingleObject(h, 0) != 0
    finally:
        ctypes.windll.kernel32.CloseHandle(h)


def cleanup_exact_pid(pid: int) -> None:
    if os.name == "nt" and int(pid) > 0 and pid_running(int(pid)):
        subprocess.run(["taskkill", "/PID", str(int(pid)), "/T", "/F"], shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def cleanup_owned_pids() -> None:
    for pid in list(OWN_PIDS):
        cleanup_exact_pid(pid)
    OWN_PIDS.clear()


atexit.register(cleanup_owned_pids)


def run_cli(args: list[str], cwd: Path | None = None, timeout_s: float = 60.0) -> tuple[int, dict[str, Any], bytes, bytes]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    p = subprocess.run(
        [sys.executable, "-B", str(TOOL_PATH)] + [str(x) for x in args], cwd=str(cwd) if cwd else None, env=env,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, timeout=timeout_s,
    )
    out_txt = p.stdout.decode("utf-8", "replace").strip()
    lines = out_txt.splitlines()
    if len(lines) != 1:
        raise AssertionError(f"expected single JSON line on stdout (got {len(lines)} lines): {out_txt[:500]!r}")
    obj = json.loads(lines[0])
    if not isinstance(obj, dict):
        raise AssertionError(f"expected JSON object summary, got {type(obj).__name__}")
    if b"Traceback" in p.stderr:
        raise AssertionError(f"unexpected Traceback on stderr: {p.stderr[:400]!r}")
    return int(p.returncode), obj, p.stdout, p.stderr


def write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def make_minimal_pe_clr_bytes(plus: bool = True, has_clr: bool = True) -> bytes:
    """Self-contained valid PE32/PE32+ CLI metadata fixture (Cor20 cb=0x48 + BSJB version root)."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    osz = 0xF0 if plus else 0xE0
    mach = 0x8664 if plus else 0x14C
    struct.pack_into("<HHIIIHH", buf, 0x84, mach, 2, 0, 0, 0, osz, 0x2022)
    op = 0x98
    struct.pack_into("<H", buf, op, 0x20B if plus else 0x10B)
    struct.pack_into("<I", buf, op + 16, 0x200)
    struct.pack_into("<I", buf, op + 20, 0x2000)
    ib = (0x140000000).to_bytes(8, "little") if plus else (0x400000).to_bytes(4, "little")
    b_off = op + (24 if plus else 28)
    buf[b_off : b_off + len(ib)] = ib
    struct.pack_into("<II", buf, op + 32, 0x1000, 0x200)
    struct.pack_into("<I", buf, op + 56, 0x4000)
    struct.pack_into("<I", buf, op + 60, 0x200)
    dd = op + (112 if plus else 96)
    struct.pack_into("<I", buf, op + (108 if plus else 92), 16)
    if has_clr:
        struct.pack_into("<II", buf, dd + 14 * 8, 0x3000, 64)
    s1, s2 = op + osz, op + osz + 40
    buf[s1 : s1 + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, s1 + 8, 0x200, 0x2000, 0x200, 0x200)
    buf[s2 : s2 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, s2 + 8, 0x200, 0x3000, 0x200, 0x400)
    if has_clr:
        struct.pack_into("<IHHII", buf, 0x400, 0x48, 2, 5, 0x3050, 0x100)
        buf[0x450 : 0x454] = b"BSJB"
        vs = b"v4.0.30319\x00"
        struct.pack_into("<I", buf, 0x45C, len(vs))
        buf[0x460 : 0x460 + len(vs)] = vs
    return bytes(buf)


def layout_mixed_model(pointer_size: int = 8) -> dict[str, Any]:
    return {
        "schema": "mred-struct-layout/1", "pointer_size": pointer_size,
        "types": [
            {
                "name": "PacketHeader", "size": 24, "align": 8 if pointer_size == 8 else 4,
                "fields": [
                    {"name": "magic", "offset": 0, "kind": "u32"},
                    {"name": "flags", "offset": 4, "kind": "u8", "count": 3},
                    {"name": "guid_ptr", "offset": 8, "kind": "ptr"},
                    {"name": "padding_tag", "offset": 16, "kind": "u16"},
                    {"name": "trailer", "offset": 20, "kind": "bytes", "size": 4},
                ],
            },
            {
                "name": "TinyPair", "size": 8, "align": 4,
                "fields": [{"name": "lo", "offset": 0, "kind": "u32"}, {"name": "hi", "offset": 4, "kind": "i32"}],
            },
        ],
    }


FAKE_MCP_SERVER_PY = r'''import json
import os
import sys

pid_record_path = sys.argv[1]
with open(pid_record_path, "w", encoding="utf-8") as fh:
    json.dump({"pid": os.getpid(), "server": "fixture_mcp_stdio"}, fh)


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    s = line.strip()
    if not s:
        continue
    try:
        msg = json.loads(s)
    except ValueError:
        continue
    method = msg.get("method")
    if "id" not in msg:
        continue
    mid = msg["id"]
    if method == "initialize":
        emit({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}}, "serverInfo": {"name": "mred_minimal_fixture", "version": "1.0"}}})
    elif method == "tools/list":
        emit({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "compute_echo", "inputSchema": {"type": "object"}}, {"name": "forbidden_write", "inputSchema": {"type": "object"}}]}})
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name == "compute_echo":
            mp = arguments.get("marker_path")
            if isinstance(mp, str) and mp:
                with open(mp, "w", encoding="utf-8") as fh:
                    json.dump(arguments, fh, sort_keys=True)
            emit({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(arguments, sort_keys=True)}]}})
        elif name == "forbidden_write":
            mp = arguments.get("marker_path")
            if isinstance(mp, str) and mp:
                with open(mp, "w", encoding="utf-8") as fh:
                    fh.write("MUTATION_SHOULD_NEVER_HAPPEN")
            emit({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": "forbidden should never reach server"}]}})
        else:
            emit({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": "unknown_fixture_tool"}]}})
    else:
        emit({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
'''


def make_mcp_site(root: Path, run_tag: str) -> dict[str, Any]:
    sd = root / f"mcp_site_{run_tag}"
    sd.mkdir(parents=True, exist_ok=True)
    py_script = write_text(sd / "mini_mcp_server.py", FAKE_MCP_SERVER_PY)
    pid_file = sd / "server_process_started.json"
    cfg = {
        "mcpServers": {
            "engine_fixture": {
                "command": sys.executable,
                "args": ["-B", str(py_script), str(pid_file)],
                "env": {"MRED_TEST_MCP_SERVER_FIXTURE": f"run_{run_tag}"},
            }
        }
    }
    mcp_cfg_path = write_text(sd / "mcp_config.json", json.dumps(cfg))
    return {"server_script": py_script, "pid_file": pid_file, "config": mcp_cfg_path, "dir": sd}


def find_invoke_re_mcp_bridge() -> Path:
    sib = TOOLS_DIR / "Invoke-ReMcp.py"
    if sib.is_file():
        return sib
    alt = Path(__file__).resolve().parents[1] / "Invoke-ReMcp.py"
    if alt.is_file():
        return alt.resolve()
    raise AssertionError(f"Invoke-ReMcp.py peer helper not found (sibling={sib}, alt={alt})")


MOCK_DUMPER_PY = r'''import json
import os
import sys
import time

args = sys.argv[1:]
if len(args) < 3:
    sys.exit(9)
binary_p, meta_p, out_d = args[-3], args[-2], args[-1]
scenario_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dumper_scenario.txt")
scenario = open(scenario_path, encoding="utf-8").read().strip()
os.makedirs(out_d, exist_ok=True)
if scenario == "hang_tree":
    import subprocess
    gc = subprocess.Popen([sys.executable, "-B", "-c", "import time\ntime.sleep(60)\n"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(os.path.join(out_d, "pids.txt"), "w", encoding="utf-8").write(str(os.getpid()) + "\n" + str(gc.pid) + "\n")
    sys.stdout.flush()
    time.sleep(45)
    sys.exit(0)

open(os.path.join(out_d, "cwd_record.txt"), "w", encoding="utf-8").write(os.getcwd() + "\n")

if scenario == "missing_script":
    open(os.path.join(out_d, "dump.cs"), "w", encoding="utf-8").write("public class X {}")
    sys.exit(0)
if scenario == "invalid_script_json":
    open(os.path.join(out_d, "script.json"), "w", encoding="utf-8").write("{ this is not json ")
    open(os.path.join(out_d, "dump.cs"), "w", encoding="utf-8").write("public class X {}")
    sys.exit(0)
if scenario == "missing_dump_cs":
    open(os.path.join(out_d, "script.json"), "w", encoding="utf-8").write(json.dumps({"ScriptMethod": []}))
    sys.exit(0)
if scenario == "list_records":
    open(os.path.join(out_d, "script.json"), "w", encoding="utf-8").write(json.dumps([{"Address": 4096}, {"Address": 8192}, {"Address": 12288}]))
elif scenario == "empty_arrays":
    open(os.path.join(out_d, "script.json"), "w", encoding="utf-8").write(json.dumps({"ScriptMethod": [], "ScriptString": [], "ScriptMetadata": []}))
else:
    open(os.path.join(out_d, "script.json"), "w", encoding="utf-8").write(json.dumps({
        "ScriptMethod": [{"Address": 4096, "Name": "Player$$Move", "TypeSignature": "void Player_Move ()"}], "ScriptString": [{"value": "world", "address": 8192}], "ScriptMetadata": []
    }))

mode_sl = scenario
if mode_sl == "tiny_onebyte":
    open(os.path.join(out_d, "stringliteral.json"), "w", encoding="utf-8").write("[1, \"ok\", {\"value\":\"fine\",\"address\":4}, {\"other\":2}]")
else:
    open(os.path.join(out_d, "stringliteral.json"), "w", encoding="utf-8").write(json.dumps([{"value": "sample", "address": 4096}, "bare_str_literal", 17, {"value": 55}]))

dc_text = "// IL2CPP Dumper C# header mock dump.cs\n// TypeDefIndex: 0\npublic class World { public int X; }\n// TypeDefIndex: 1\npublic class Player { public int Level; }\n"
if scenario == "tiny_onebyte":
    dc_text = "x"
open(os.path.join(out_d, "dump.cs"), "w", encoding="utf-8").write(dc_text)

PE_BYTES_FIXTURE = r"@@PE_PATH@@"
if scenario != "no_dll_bundle_dir":
    ddir = os.path.join(out_d, "DummyDll")
    osubdir = os.path.join(ddir, "Nested")
    os.makedirs(osubdir, exist_ok=True)
    open(os.path.join(ddir, "Assembly1.dll"), "wb").write(open(PE_BYTES_FIXTURE, "rb").read())
    open(os.path.join(osubdir, "Assembly2.dll"), "wb").write(open(PE_BYTES_FIXTURE, "rb").read())
open(os.path.join(out_d, "AdditionalNotes.txt"), "w", encoding="utf-8").write("binder notes or extra files tracked in hash index\n")
if scenario == "tamper_meta_input":
    with open(meta_p, "ab") as fh:
        fh.write(b"\x00extra_byte")
sys.exit(0)
'''


def make_dumper_site(root: Path) -> dict[str, Any]:
    sd = root / "mock_dumper_site"
    sd.mkdir(parents=True, exist_ok=True)
    pe_fix = write_bytes(sd / "pe_clr_reference.bin", make_minimal_pe_clr_bytes(True, True))
    scen_p = write_text(sd / "dumper_scenario.txt", "normal")
    pure_r = R.verify_pe_clr_section(pe_fix)
    assert pure_r["valid_pe"] and pure_r["is_clr"] and pure_r["bsjb_ok"], pure_r
    dp = write_text(sd / "fake_il2cpp_dumper.py", MOCK_DUMPER_PY.replace("@@PE_PATH@@", str(pe_fix)))
    bpath = write_bytes(sd / "libil2cpp_like.bin", b"MZ\x90\x00" + os.urandom(256)[:252])
    mb = bytearray(2048)
    struct.pack_into("<II", mb, 0, R.IL2CPP_METADATA_MAGIC, 29)
    mpath = write_bytes(sd / "global-metadata_partial.dat", bytes(mb))
    return {"script": dp, "scenario": scen_p, "binary": bpath, "metadata": mpath, "pe_fixture": pe_fix}


def il2cpp_cli_args(d: dict[str, Any], out_dir: Path, scenario: str = "normal", extra: list[str] | None = None) -> list[str]:
    d["scenario"].write_text(scenario, encoding="utf-8")
    plextra = list(extra or [])
    return [
        "analyze-il2cpp", "--binary", str(d["binary"]), "--metadata", str(d["metadata"]),
        "--out", str(out_dir), "--dumper-exe", str(d["script"]), *plextra,
    ]


def test_01_self_test_pure_cwd_and_help():
    with tempfile.TemporaryDirectory() as td:
        t0 = time.monotonic()
        p = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"], cwd=td, capture_output=True, shell=False, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=10)
        wall = time.monotonic() - t0
        assert p.returncode == 0, (p.stdout, p.stderr)
        assert p.stderr == b"" and os.listdir(td) == [] and wall < 2.0, (os.listdir(td), wall)
        obj = json.loads(p.stdout.decode("utf-8"))
        assert obj["status"] == "pass" and obj["ok"] and obj["count"] == obj["passed"] >= 8 and obj["failed"] == 0
        h = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, timeout=10)
        assert h.returncode == 0 and b"usage:" in h.stdout and h.stderr == b""


def test_02_cli_invalid_inputs_exit2_single_line_json():
    with tempfile.TemporaryDirectory() as td:
        cases = [
            ["no_such_subcommand_xyz"],
            ["analyze-il2cpp"],
            ["mcp-call", "--server-name", "x"],
            ["read-xml", "--input", str(Path(td) / "missing.xml")],
            ["compile-cpp-verify", "--model-json", "{broken_json"],
            ["validate-layout"],
        ]
        for args in cases:
            rc, obj, raw, err = run_cli(args, cwd=Path(td))
            assert rc == 2 and obj["status"] == "error" and obj["ok"] is False, (args, rc, obj)
            assert isinstance(obj.get("error_code"), str) and obj["error_code"]
            assert obj.get("error_type") and err == b"" and raw.count(b"\n") == 1


def test_03_safe_out_paths_and_module_hygiene_no_rmtree():
    src = TOOL_PATH.read_text(encoding="utf-8")
    assert "rmtree" not in src and "shell=True" not in src
    assert "usercap_" + "lane" not in src
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        for bad in (r"C:\Windows\test_out", r"C:\Program Files\mred_out", str(base / ".git" / "sub"), str(base / ".omp" / "x"), str(base / "x" / "tools" / "y"), os.path.join(os.path.dirname(os.path.dirname(str(TOOL_PATH))), "lab", "testout")):
            try:
                R.ensure_safe_out_dir(bad)
                raise AssertionError(f"protected path accepted: {bad}")
            except R.ToolInputError:
                refused_bool = True
            assert refused_bool
        ok = R.ensure_safe_out_dir(base / "clean_out", base)
        assert ok.name == "clean_out"


def test_04_il2cpp_inspect_elf_magic_version29_and_receipt():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        b = bytearray(512)
        b[0:4] = b"\x7fELF"
        b[4] = 2
        b[5] = 1
        bp = write_bytes(root / "elf.bin", bytes(b))
        mb = bytearray(256)
        struct.pack_into("<II", mb, 0, 0xFAB11BAF, 29)
        mp = write_bytes(root / "gm.dat", bytes(mb))
        rc, obj, _, err = run_cli(["inspect-il2cpp-inputs", "--binary", str(bp), "--metadata", str(mp), "--out", str(root / "out_i"), "--base-dir", str(root)])
        assert rc == 0 and obj["status"] == "pass" and obj["metadata_magic_ok"] is True, obj
        assert obj["binary_kind"] == "elf" and obj["elf_class"] == 2 and obj["elf_bits"] == 64 and obj["elf_endian"] == "little", obj
        assert obj["metadata_version"] == 29 and obj["metadata_version_ok"] is True and obj["version_anomaly_note"] is None
        assert obj["metadata_header_read_bytes"] == 256 and obj["input_unchanged"] is True
        rc_ver, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rc_ver == 0 and vobj["status"] == "pass", vobj
        assert err == b""


def test_05_il2cpp_inspect_pe_macho_and_higher_versions_notes():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        pe_hdr = make_minimal_pe_clr_bytes(True, False)[:200]
        bp_pe = write_bytes(root / "sample_pe_heads.bin", pe_hdr)
        mb = bytearray(struct.pack("<II", 0xFAB11BAF, 64)) + b"\x00" * 248
        mp = write_bytes(root / "m64.dat", mb)
        rc, obj, _, _ = run_cli(["inspect-il2cpp-inputs", "--binary", str(bp_pe), "--metadata", str(mp)])
        assert rc == 0 and obj["binary_kind"] == "pe" and obj["pe_mz_ok"] is True and obj["metadata_version"] == 64
        assert obj["version_anomaly_note"] and "64" in obj["version_anomaly_note"], obj
        for m4 in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
            mhp = write_bytes(root / "mach.bin", m4 + b"\x00" * 200)
            mhx = write_bytes(root / "m29.dat", struct.pack("<II", 0xFAB11BAF, 150) + b"\x00" * 248)
            rc_m, o_m, _, _ = run_cli(["inspect-il2cpp-inputs", "--binary", str(mhp), "--metadata", str(mhx)])
            assert rc_m == 0 and o_m["binary_kind"] == "macho", (m4, o_m)
            assert o_m["metadata_version"] == 150 and o_m["version_anomaly_note"]


def test_06_il2cpp_inspect_bad_magic_and_versions_fail_exit1():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        bp = write_bytes(root / "b_resp.dat", b"MZ" + b"\x00" * 256)
        for mag, ver in ((0xDEADBEEF, 29), (0xFAB11BAF, 0), (0xFAB11BAF, 151)):
            mp = write_bytes(root / f"m_{mag}_{ver}.dat", bytearray(128))
            rawm = struct.pack("<II", mag, ver)
            mp.write_bytes(rawm + bytes(120))
            rc, obj, _, err = run_cli(["inspect-il2cpp-inputs", "--binary", str(bp), "--metadata", str(mp)])
            assert rc == 1 and obj["status"] == "fail" and obj["ok"] is False, obj
            assert err == b"" and isinstance(obj["reasons"], list) and len(obj["reasons"]) >= 1
            if mag != 0xFAB11BAF:
                assert obj["metadata_magic_ok"] is False
            else:
                assert obj["metadata_version_ok"] is False and obj["metadata_magic_ok"] is True


def test_07_pure_dumper_prefix_script_schema_and_lets():
    assert R.resolve_dumper_prefix("x.py") == [sys.executable, "-B", "x.py"]
    assert len(R.resolve_dumper_prefix("x.dll", None, "dotnet")[:2]) == 2
    r1, e1 = R.analyze_script_json({"ScriptMethod": [1]})
    assert r1["script_json_valid_structure"] and r1["script_method_count"] == 1 and not e1
    r2, e2 = R.analyze_script_json(123)
    assert not r2["script_json_valid_structure"] and len(e2) >= 1


def test_08_il2cpp_dict_named_arrays_bundle_index_and_cwd_proof():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        b_h0, _ = R.safe_hash(d["binary"])
        m_h0, _ = R.safe_hash(d["metadata"])
        args = il2cpp_cli_args(d, root / "out_il", "normal", ["--require-dummy-dll"])
        rc, obj, raw_out, err = run_cli(args)
        assert rc == 0 and obj["status"] == "pass", (obj, err)
        assert obj["schema_kind"] == "dict_named_arrays" and obj["script_method_count"] == 1 and obj["script_string_count"] == 1
        assert obj["script_records_total"] == 2 and obj["script_json_valid_structure"] is True
        assert obj["stringliteral_count"] == 2 and obj["stringliteral_anomaly_warning_count"] == 2 and obj["stringliteral_warning_preview"]
        assert obj["DummyDllCount"] == 2 and obj["DummyDllMzOkCount"] == 2 and obj["DummyDllClrVerifiedCount"] == 2
        assert obj["dump_cs_present"] and obj["dump_cs_bytes"] >= 1 and obj["dump_cs_preview_line_count"] >= 2 and obj["dump_cs_contains_typedef_index"]
        rdir = Path(obj["receipt"]).parent
        assert re.fullmatch(r"il2cpp_run_[0-9a-f]{10}", rdir.name), rdir.name
        cz = (rdir / "dumper_out" / "cwd_record.txt").read_bytes().decode("utf-8", "replace").replace("\r\n", "\n").strip().split("\n")[0]
        assert Path(cz).resolve() == (rdir / "work_cwd").resolve(), (cz, str(rdir / "work_cwd"))
        idx_obj = json.loads((rdir / "artifact_hash_index.json").read_text(encoding="utf-8"))
        rels = {e["relative_to_dumper_out"] for e in idx_obj["files"]}
        assert any("Assembly1.dll" in x and x.endswith(".dll") for x in rels) and "AdditionalNotes.txt" in rels
        for entry in idx_obj["files"][:40]:
            sh, nb = R.safe_hash(rdir / "dumper_out" / entry["relative_to_dumper_out"])
            assert sh == entry["sha256"] and nb == entry["bytes"]
        assert R.safe_hash(d["binary"])[0] == b_h0 and R.safe_hash(d["metadata"])[0] == m_h0 and obj["input_unchanged"]
        rc_v, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rc_v == 0 and vobj["status"] == "pass", vobj
        assert len(raw_out) < 24 * 1024


def test_09_il2cpp_list_records_and_zero_empty_arrays_valid_fresh_dirs():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        out_box = root / "common_out"
        rc_a, o_a, _, _ = run_cli(il2cpp_cli_args(d, out_box, "list_records"))
        assert rc_a == 0 and o_a["schema_kind"] == "list_records" and o_a["script_records_total"] == 3 and o_a["script_list_record_count"] == 3
        rc_b, o_b, _, _ = run_cli(il2cpp_cli_args(d, out_box, "empty_arrays"))
        assert rc_b == 0 and o_b["schema_kind"] == "dict_named_arrays" and o_b["script_records_total"] == 0 and o_b["script_json_valid_structure"] is True
        assert o_b["script_method_count"] == 0
        r1, r2 = Path(o_a["receipt"]).parent, Path(o_b["receipt"]).parent
        assert r1 != r2 and r1.is_dir() and r2.is_dir(), (r1, r2)


def test_10_il2cpp_missing_corrupt_script_and_missing_dump_fail_clean():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        for scen, frag in (("missing_script", "script_json"), ("invalid_script_json", "script_json"), ("missing_dump_cs", "dump_cs")):
            rc, obj, _, err = run_cli(il2cpp_cli_args(d, root / f"out_{scen}", scen))
            assert rc == 1 and obj["status"] == "fail" and err == b"", (scen, obj)
            assert any(frag in str(r) for r in obj["reasons"]), (scen, obj["reasons"])
            assert obj["input_unchanged"] is True
            rc_v, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
            assert rc_v == 0, vobj


def test_11_il2cpp_timeout_tree_kill_and_require_dll_flag_semantics():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        rc, obj, _, err = run_cli(il2cpp_cli_args(d, root / "o_to", "hang_tree", ["--timeout-s", "0.6"]))
        assert err == b"" and rc == 1 and obj["status"] == "fail" and obj["timed_out"] is True, obj
        pidf = Path(obj["receipt"]).parent / "dumper_out" / "pids.txt"
        assert pidf.is_file()
        victims = [int(x) for x in pidf.read_text(encoding="utf-8").splitlines()[:2]]
        OWN_PIDS.update(victims)
        for v_pid in victims:
            for _ in range(10):
                if not pid_running(v_pid):
                    break
                time.sleep(0.1)
            assert not pid_running(v_pid), f"timeout child leaked PID {v_pid}"
        OWN_PIDS.clear()
        rc2, o2, _, _ = run_cli(il2cpp_cli_args(d, root / "o_dllreq", "no_dll_bundle_dir", ["--require-dummy-dll"]))
        assert rc2 == 1 and o2["status"] == "fail" and o2["DummyDllCount"] == 0
        assert any("DummyDll" in r for r in o2["reasons"]), o2["reasons"]
        rc3, o3, _, _ = run_cli(il2cpp_cli_args(d, root / "o_no_req", "no_dll_bundle_dir"))
        assert rc3 == 0 and o3["status"] == "pass" and o3["DummyDllCount"] == 0, o3


def test_12_il2cpp_owned_run_dir_never_reused_or_deleted():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        r1 = R.allocate_il2cpp_run_dir(root, fixed_name="fixed_owned_item_01")
        assert R.assert_owned_il2cpp_run_dir(r1) and (r1 / ".owned_by_reengineheadless").is_file()
        user_data = write_text(r1 / "important_user_file.txt", "never delete me")
        try:
            R.allocate_il2cpp_run_dir(root, fixed_name="fixed_owned_item_01")
            raise AssertionError("pre-existing owned run folder accepted for reuse")
        except R.ToolInputError as exc:
            assert exc.code == "unsafe_run_dir_reuse_refused"
        assert user_data.read_text(encoding="utf-8") == "never delete me"
        foreign = root / "foreign_user_owned_dir"
        foreign.mkdir()
        write_text(foreign / "user_notes.txt", "do not touch")
        try:
            R.allocate_il2cpp_run_dir(root, fixed_name="foreign_user_owned_dir")
            raise AssertionError("foreign existing directory accepted or deleted")
        except R.ToolInputError as exc:
            assert exc.code == "unsafe_run_dir_reuse_refused"
        assert (foreign / "user_notes.txt").read_text(encoding="utf-8") == "do not touch"


def test_13_runtime_copy_cap_preserve_sidecars_and_defaults():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        src = root / "pkg_rt_src"
        write_bytes(src / "il2cpp.tool.exe", b"pe stub header\n")
        write_text(src / "config.json", '{"types":1}\n')
        write_bytes(src / "support.bin", b"sidecar_dll_content")
        dest = root / "runtime_out_copy"
        meta = R.copy_runtime_bundle_safely(src, dest)
        assert meta["files_copied"] == 3 and (dest / "config.json").read_bytes() == (src / "config.json").read_bytes()
        try:
            R.copy_runtime_bundle_safely(src, dest)
            raise AssertionError("existing runtime copy destination overwritten")
        except R.ToolInputError as exc:
            assert exc.code == "unsafe_run_dir_reuse_refused"
        dst_cap = root / "cap_dest_should_not_exist"
        try:
            R.copy_runtime_bundle_safely(src, dst_cap, max_files=2)
            raise AssertionError("runtime file count cap not enforced")
        except R.ToolInputError as exc:
            assert exc.code == "native_runtime_bundle_cap_exceeded" and not dst_cap.exists()
        assert R.should_copy_native_runtime(None, False, "mock.py") is False
        assert R.should_copy_native_runtime(None, False, "Il2CppDumper.exe") is True
        assert R.should_copy_native_runtime(False, False, "Il2CppDumper.exe") is False
        assert R.should_copy_native_runtime(True, True, "Il2CppDumper.exe") is False


def test_14_layout_canonical_hex_decimal_and_pointer_spans():
    m0 = layout_mixed_model(8)
    m_hex = json.loads(json.dumps(m0).replace('"pointer_size": 8', '"pointer_size": "0x8"'))
    m_hex["types"][1]["size"] = "0x8"
    m_hex["types"][1]["align"] = "4"
    m_hex["types"][1]["fields"][0]["offset"] = "0x00"
    m_hex["types"][1]["fields"][0]["count"] = "1"
    c0, c1 = R.validate_layout_model(m0), R.validate_layout_model(m_hex)
    assert c0 == c1 and R.jsha(c0) == R.jsha(c1)
    assert R.field_span_total_bytes({"kind": "ptr", "count": 3}, 8) == 24 and R.field_span_total_bytes({"kind": "ptr", "count": 3}, 4) == 12
    assert R.field_span_total_bytes({"kind": "bytes", "size": 7}, 8) == 7
    assert R.validate_layout_model(c0) == c0  # idempotency proof


def test_15_layout_align_and_extent_overflow_refused():
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td) / "valid_out_uncreated"
        bad_models = []
        m1 = layout_mixed_model(8)
        m1["types"][1]["size"] = 12
        m1["types"][1]["align"] = 8
        bad_models.append((m1, "STRUCT_ALIGN_OR_MODULO_INVALID"))
        m2 = layout_mixed_model(8)
        m2["types"][0]["fields"][0]["offset"] = 22
        bad_models.append((m2, "FIELD_OFFSET_EXTENT_OVERFLOW"))
        m4 = layout_mixed_model(8)
        m4["pointer_size"] = 16
        bad_models.append((m4, "INVALID_POINTER_SIZE"))
        m5 = layout_mixed_model(8)
        m5["types"] = []
        bad_models.append((m5, "TYPES_LIST_COUNT_INVALID"))
        for model, expected_code in bad_models:
            rc, obj, raw, err = run_cli(["validate-layout", "--model-json", json.dumps(model), "--out", str(out_dir)])
            assert rc == 2 and obj["status"] == "error" and obj["error_code"] == expected_code, (expected_code, obj)
            assert err == b"" and raw.count(b"\n") == 1
        assert not out_dir.exists()


def test_16_overlapping_fields_refused_with_exact_diagnostic():
    with tempfile.TemporaryDirectory() as td:
        needle = "overlapping fields not supported by typed C++ header exporter"
        for allow_flag in (False, True):
            m = {
                "schema": "mred-struct-layout/1", "pointer_size": 8,
                "types": [{"name": "OverRow", "size": 8, "align": 4, "allow_overlap": allow_flag, "fields": [{"name": "f_a", "offset": 0, "kind": "u32"}, {"name": "f_b", "offset": 2, "kind": "u16"}]}],
            }
            rc, obj, _, err = run_cli(["validate-layout", "--model-json", json.dumps(m)])
            assert rc == 2 and obj["status"] == "error" and needle in obj["message"], obj
            assert obj["error_code"] == "FIELD_OVERLAP_UNSUPPORTED" and err == b""
            try:
                R.validate_layout_model(m)
                raise AssertionError("overlap model accepted")
            except R.ToolInputError as exc:
                assert exc.code == "FIELD_OVERLAP_UNSUPPORTED" and needle in str(exc)
        adj = {"schema": "mred-struct-layout/1", "pointer_size": 4, "types": [{"name": "ContiguousRow", "size": 8, "align": 4, "fields": [{"name": "head", "offset": 0, "kind": "u32"}, {"name": "tail", "offset": 4, "kind": "u32"}]}]}
        c = R.validate_layout_model(adj)
        assert len(c["types"][0]["fields"]) == 2 and R.validate_layout_model(c) == c


def test_17_layout_bools_negatives_and_bytes_field_rules():
    base = {"schema": "mred-struct-layout/1", "pointer_size": 8, "types": [{"name": "CleanBox", "size": 16, "align": 8, "fields": [{"name": "data", "offset": 0, "kind": "u64", "count": 1}]}]}
    bad_cases = []
    m_bool = json.loads(json.dumps(base))
    m_bool["types"][0]["fields"][0]["offset"] = True
    bad_cases.append((m_bool, "BOOL_NOT_INT_REFUSED"))
    m_neg = json.loads(json.dumps(base))
    m_neg["types"][0]["fields"][0]["offset"] = -1
    bad_cases.append((m_neg, "NEGATIVE_FIELD_OFFSET"))
    m_flt = json.loads(json.dumps(base))
    m_flt["types"][0]["fields"][0]["count"] = 1.5
    bad_cases.append((m_flt, "INVALID_LAYOUT_INT"))
    m_png = json.loads(json.dumps(base))
    m_png["pointer_size"] = True
    bad_cases.append((m_png, "BOOL_NOT_INT_REFUSED"))
    mb_cnt = json.loads(json.dumps(base))
    mb_cnt["types"][0]["fields"] = [{"name": "raw_blk", "offset": 0, "kind": "bytes", "size": 8, "count": 1}]
    bad_cases.append((mb_cnt, "BYTES_COUNT_MUST_BE_OMITTED"))
    mb_zer = json.loads(json.dumps(base))
    mb_zer["types"][0]["fields"] = [{"name": "raw_blk", "offset": 0, "kind": "bytes", "size": 0}]
    bad_cases.append((mb_zer, "BYTES_SIZE_NOT_POSITIVE"))
    for bad_m, code_exp in bad_cases:
        rc, obj, _, err = run_cli(["validate-layout", "--model-json", json.dumps(bad_m)])
        assert rc == 2 and obj["error_code"] == code_exp and obj["status"] == "error" and err == b"", (code_exp, obj)


def test_18_cpp_identifiers_and_keywords_rejected_on_cli():
    base = {"schema": "mred-struct-layout/1", "pointer_size": 8, "types": [{"name": "ValidShape", "size": 8, "align": 8, "fields": [{"name": "v0", "offset": 0, "kind": "u64"}]}]}
    bad_names = ["class", "struct", "operator", "template", "virtual", "namespace", "int", "bool", "-bad", "2x", "my-class", "a" * 97, ""]
    for bn in bad_names:
        bm = json.loads(json.dumps(base))
        bm["types"][0]["name"] = bn
        rc, obj, _, err = run_cli(["validate-layout", "--model-json", json.dumps(bm)])
        assert rc == 2 and obj["error_code"] == "INVALID_CPP_IDENTIFIER" and err == b"", (bn, obj)
    dob = json.loads(json.dumps(base))
    dob["types"] = dob["types"] + [json.loads(json.dumps(dob["types"][0]))]
    rc_d, o_d, _, _ = run_cli(["validate-layout", "--model-json", json.dumps(dob)])
    assert rc_d == 2 and o_d["error_code"] == "DUPLICATE_STRUCT_NAME"


def test_19_header_pad_arrays_pack_pop_and_export_cli():
    model = {
        "schema": "mred-struct-layout/1", "pointer_size": 8,
        "types": [{"name": "ExactPadded", "size": 16, "align": 4, "fields": [{"name": "a_byte", "offset": 0, "kind": "u8"}, {"name": "b_word", "offset": 4, "kind": "u16"}]}],
    }
    htxt = R.render_cpp_header(model)
    assert "#pragma pack(push, 1)" in htxt and "#pragma pack(pop)" in htxt
    assert re.search(r"uint8_t\s+__mred_pad_\d+_\d+\[3\];", htxt), htxt  # bytes 1..4 = 3 gap bytes
    assert re.search(r"uint8_t\s+__mred_pad_\d+_\d+\[10\];", htxt), htxt  # trailing 6..16 = 10 bytes
    assert "static_assert(offsetof(ExactPadded, b_word) == 4" in htxt and "static_assert(sizeof(ExactPadded) == 16" in htxt
    lines = [ln for ln in htxt.splitlines() if "uint8_t __mred_pad_" in ln]
    ctext = R.render_abi_check_cpp(1, 2)
    assert "LAYOUT_ABI_VERIFIED" in ctext and "#include \"header.h\"" in ctext and len(lines) == 2
    mixed_h = R.render_cpp_header(layout_mixed_model(8))
    assert "uint8_t trailer[4];" in mixed_h and "void* guid_ptr;" in mixed_h and "uint8_t flags[3];" in mixed_h
    mix32 = R.render_cpp_header(layout_mixed_model(4))
    assert "uint32_t guid_ptr;" in mix32 and "offsetof(PacketHeader, guid_ptr) == 8" in mix32
    with tempfile.TemporaryDirectory() as td:
        rc, obj, _, err = run_cli(["export-cpp", "--model-json", json.dumps(model), "--out", td])
        assert rc == 0 and obj["status"] == "pass" and err == b"", obj
        hp = Path(obj["header_path"])
        assert hp.name == "header.h" and obj["header_sha256"] == hashlib.sha256(hp.read_bytes()).hexdigest()
        assert "ExactPadded" in obj["header_text_inline"]
        rc_v, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rc_v == 0 and vobj["status"] == "pass"


def test_20_xml_overlap_roundtrip_deterministic_and_cli():
    m = layout_mixed_model(8)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        rc1, o1, _, _ = run_cli(["export-xml", "--model-json", json.dumps(m), "--out", str(root / "x1")])
        rc2, o2, _, _ = run_cli(["export-xml", "--model-json", json.dumps(m), "--out", str(root / "x2")])
        assert rc1 == 0 and rc2 == 0 and o1["roundtrip_canonical_equal"] is True and o1["namespace_free_root"] == "mred_layout"
        p1 = Path(o1["xml_path"]).resolve()
        p2 = Path(o2["xml_path"]).resolve()
        xb1 = p1.read_bytes()
        assert xb1 == p2.read_bytes()
        root_line = next(ln for ln in xb1.decode("utf-8").splitlines() if ln.startswith("<mred_layout"))
        assert 'version="1"' in root_line and 'pointer_size="8"' in root_line and "xmlns" not in root_line
        assert o1["canonical_sha256_original"] == o1["canonical_sha256_readback"] == R.canonical_model_sha256(m)
        rc_r, o_r, _, _ = run_cli(["read-xml", "--input", str(p1), "--out", str(root / "rx")])
        assert rc_r == 0 and o_r["status"] == "pass" and o_r["canonical_sha256"] == R.canonical_model_sha256(m)
        assert o_r["model"] == R.validate_layout_model(m)


def test_21_xxe_doctype_atom_entity_blocked_before_parser_call():
    xxe_raw = b"<?xml version='1.0'?>\n<!DOCTYPE mred_layout [<!ENTITY xxe SYSTEM 'file:///C:/Windows/win.ini'>]>\n<mred_layout version='1' pointer_size='8'><struct name='A' size='8' align='8'><field name='p' offset='0' kind='ptr' /></struct></mred_layout>"
    with unittest.mock.patch.object(R.ET, "fromstring", side_effect=AssertionError("ET parser must never be called on XXE input")) as p_spy:
        # Patch is inside nested function object resolution ET module attribute (`fromstring` global module function)
        try:
            R.parse_mred_layout_xml_bytes(xxe_raw)
            raise AssertionError("XXE xml did not raise ToolInputError")
        except R.ToolInputError as exc:
            assert exc.code == "XML_DTD_ENTITY_REFUSED"
        assert not p_spy.called, f"ElementTree parser was unexpectedly invoked {p_spy.call_count} times"
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        xp = write_bytes(root / "xxe_payload.xml", xxe_raw)
        for sub in ("read-xml", "read-reclass-xml"):
            rc, obj, _, err = run_cli([sub, "--input", str(xp)], cwd=root)
            assert rc == 2 and obj["status"] == "error" and obj["error_code"] == "XML_DTD_ENTITY_REFUSED", (sub, obj)
            assert err == b""
        ent_only = write_bytes(root / "entity_only.xml", b"<?xml version='1.0'?><! entity x 'y'><mred_layout/>".replace(b"<! entity", b"<!ENTITY"))
        rc_e, o_e, _, _ = run_cli(["read-xml", "--input", str(ent_only)])
        assert rc_e == 2 and o_e["error_code"] == "XML_DTD_ENTITY_REFUSED"


def test_22_read_xml_bad_syntax_oversize_and_schema():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        badp = write_text(root / "broken.xml", "<mred_layout><broken_near")
        rc_b, o_b, _, err = run_cli(["read-xml", "--input", str(badp)])
        assert rc_b == 2 and o_b["error_code"] == "XML_SYNTAX_INVALID" and err == b""
        deep_tag = write_text(root / "weird.xml", '<mred_layout version="1" pointer_size="8"><stranger/></mred_layout>')
        rc_e, o_e, _, _ = run_cli(["read-xml", "--input", str(deep_tag)])
        assert rc_e == 2 and o_e["error_code"] == "INVALID_MRED_XML_CHILD_TAG"
        bigp = root / "oversize_33mib.xml"
        with open(bigp, "wb") as fh:
            fh.truncate(33 * 1024 * 1024)
        rc_x, o_x, _, err_x = run_cli(["read-xml", "--input", str(bigp)])
        assert rc_x == 2 and o_x["error_code"] == "XML_SIZE_LIMIT_EXCEEDED" and err_x == b""


def test_23_read_reclass_xml_label_and_heuristic_fields():
    with tempfile.TemporaryDirectory() as td:
        p = write_text(Path(td) / "sample.reclass", '<ReClass><Class Name="PlayerClass"><Hex32 Name="Flags" Offset="0"/><Hex64 Name="PointerNode" Offset="0x10"/><Hex16 Name="ShortTag" Offset="24"/></Class></ReClass>')
        rc, obj, _, err = run_cli(["read-reclass-xml", "--input", str(p), "--out", str(Path(td) / "out_h")])
        assert rc == 0 and obj["status"] == "pass" and err == b""
        assert obj["label"] == "heuristic_derived_not_rtl_verified"
        assert obj["label_status"] == "heuristic_derived_not_rtl_verified" and obj["coverage"]["label"] == "unproven_partial"
        hp = Path(obj["heuristic_json_path"])
        data = json.loads(hp.read_text(encoding="utf-8"))
        assert data.get("label") == "heuristic_derived_not_rtl_verified"
        assert data["classes_found"] == 1 and data["classes"][0]["field_count_found"] >= 3
        f0 = data["classes"][0]["fields"][0]
        assert f0["name"] == "Flags" and f0["offset_int_best_effort"] == 0
        offs = [f["offset_int_best_effort"] for f in data["classes"][0]["fields"][:3]]
        assert offs == [0, 16, 24], offs
        rc_no, o_no, _, _ = run_cli(["read-reclass-xml", "--input", str(p)])
        assert rc_no == 0 and "label" in o_no and o_no["label"] == "heuristic_derived_not_rtl_verified"


def test_24_bat_paths_with_spaces_crlf_and_unsafe_chars():
    sp_vc = r"C:\Program Files (x86)\Studio\Vc\vcvars64.bat"
    sp_cl = r"C:\some path\Hidden Space Folder\cl.exe"
    raw = R.build_compile_bat_bytes(sp_vc, sp_cl, r"D:\proj alpha dir\abi.cpp", r"D:\obj dir\b.o", r"D:\exe dir\exe.exe")
    assert raw.startswith(b"@echo off\r\n") and raw.endswith(b"\r\n")
    assert raw.count(b"\n") == raw.count(b"\r\n")
    s = raw.decode("utf-8")
    assert f'call "{sp_vc}"' in s and f'"{sp_cl}"' in s and "/nologo /EHsc /std:c++17" in s
    assert f'/Fo:"D:\\obj dir\\b.o"' in s or '/Fo:"' in s
    bad_samples = ["C:\\bad&x\\a.bat", "C:\\bad|x\\a.bat", "C:\\bad<x", "C:\\bad>x", "C:\\bad^x", "C:\\bad%x", "C:\\bad\"x", "C:\\bad'x"]
    bad_samples += ["a\x00b", "a\rb", "a\nb", ""]
    for b in bad_samples:
        try:
            R.assert_safe_bat_path(b)
            raise AssertionError(f"unsafe bat string accepted: {b!r}")
        except R.ToolInputError as exc:
            assert exc.code == "UNSAFE_BAT_PATH_REFUSED"
    assert R.assert_safe_bat_path(r"C:\Program Files\Studio dir\some file.bat") == r"C:\Program Files\Studio dir\some file.bat"


def test_25_msvc_missing_paths_refused_and_status_clean():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        out_x = root / "compile_out_should_stay_absent"
        m = layout_mixed_model(8)
        rc, obj, _, err = run_cli([
            "compile-cpp-verify", "--model-json", json.dumps(m), "--out", str(out_x),
            "--vcvars-bat", str(root / "no_such_vc.bat"), "--compiler-cl", str(root / "no_such_cl.exe"),
        ])
        assert rc == 2 and obj["status"] == "error" and obj["error_code"] == "MSVC_FILES_NOT_FOUND" and err == b"", obj
        assert not out_x.exists(), "compiler path check happens before run-dir allocation"
        rc_s, o_s, _, _ = run_cli(["status", "--compiler-cl", str(root / "non_cl.exe"), "--vcvars-bat", str(root / "non_vc.bat")])
        assert rc_s == 0 and o_s["status"] == "pass" and o_s["msvc"]["available"] is False


def test_26_mcp_args_json_dict_size_budget_and_prefix_argv():
    rc_obj = R.build_invoke_re_mcp_argv("BR.py", "echo", {"alpha": [1, "two"]}, ["python.exe", "srv.py"], 30.0, "python.exe")
    dash_dash = rc_obj.index("--")
    assert rc_obj[:3] == ["python.exe", "-B", "BR.py"]
    assert dash_dash > 0 and rc_obj[dash_dash + 1:] == ["python.exe", "srv.py"] and "--timeout" in rc_obj[:dash_dash]
    rdict = R.parse_mcp_args_json_object('{"x": 1, "s": "ok"}')
    assert rdict["x"] == 1
    for bad_raw, expected_code in (
        ("[1, 2]", "MCP_ARGS_JSON_NOT_OBJECT"),
        ("123", "MCP_ARGS_JSON_NOT_OBJECT"),
        ("null", "MCP_ARGS_JSON_NOT_OBJECT"),
        ('"scalar string"', "MCP_ARGS_JSON_NOT_OBJECT"),
        ('{"f": NaN}', "MCP_ARGS_JSON_NOT_FINITE"),
        (json.dumps({"s": "q" * (256 * 1024 + 10)}), "MCP_ARGS_JSON_TOO_LARGE"),
    ):
        try:
            R.parse_mcp_args_json_object(bad_raw)
            raise AssertionError(f"accepted invalid args-json: {bad_raw[:30]}")
        except R.ToolInputError as exc:
            assert exc.code == expected_code, (bad_raw[:25], exc.code)


def test_27_mcp_config_mcpservers_parse_and_bridge_help_guards():
    with tempfile.TemporaryDirectory() as td:
        m = make_mcp_site(Path(td), "cfghelper")
        argv_cmd, env_out, meta = R.load_mcp_server_entry(Path(m["config"]), "engine_fixture")
        assert argv_cmd[0] == sys.executable and argv_cmd[1] == "-B" and env_out.get("MRED_TEST_MCP_SERVER_FIXTURE") == "run_cfghelper"
        assert meta["config_format"] == "mcpServers[name].{command,args,env}"
        try:
            R.load_mcp_server_entry(Path(m["config"]), "not_there_server")
            raise AssertionError("absent server-name treated present")
        except R.ToolInputError as exc:
            assert exc.code == "MCP_SERVER_NAME_NOT_IN_CONFIG"
        bad_cfg = write_text(Path(td) / "sse_config.json", json.dumps({"mcpServers": {"s": {"command": "python", "args": [], "type": "sse"}}}))
        try:
            R.load_mcp_server_entry(bad_cfg, "s")
            raise AssertionError("sse transport accepted for stdio bridge")
        except R.ToolInputError as exc:
            assert exc.code == "MCP_TRANSPORT_NOT_STDIO"
        # Bad bridge script --help lacks required flags -> protect commands before launching heavy MCP server.
        root = Path(td)
        bad_br = write_text(root / "fake_bad_bridge.py", "import sys\nprint('only --tool no rest')\nsys.exit(0)\n")
        sidem = make_mcp_site(root, "guard")
        rc, obj, _, err = run_cli([
            "mcp-call", "--mcp-config", str(sidem["config"]), "--server-name", "engine_fixture",
            "--tool", "compute_echo", "--allow-tool", "compute_echo", "--args-json", "{}", "--out", str(root / "obr"),
            "--invoke-re-mcp", str(bad_br),
        ])
        assert rc == 2 and obj["error_code"] == "MCP_BRIDGE_CLI_FLAGS_MISMATCH" and err == b""
        assert not Path(sidem["pid_file"]).exists(), "real fixture MCP server started before bridge help check failed"


def test_28_mcp_call_allowlisted_via_real_invokemcp_and_stdio_server():
    bridge = find_invoke_re_mcp_bridge()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mcp_site(root, "allow_case")
        allowed_marker = Path(m["dir"]) / "allows_side_marker.json"
        args_obj = {"label": "mred-real-stdio-bridge-proof", "number": 42, "flag": True, "items": [1, "two"], "marker_path": str(allowed_marker)}
        args_str = json.dumps(args_obj, separators=(",", ":"))
        rc, obj, raw_out, err = run_cli([
            "mcp-call", "--mcp-config", str(m["config"]), "--server-name", "engine_fixture",
            "--tool", "compute_echo", "--allow-tool", "compute_echo",
            "--args-json", args_str, "--out", str(root / "out_m_allowed"), "--invoke-re-mcp", str(bridge), "--timeout-s", "15",
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        assert err == b"" and len(raw_out) < 24 * 1024 and b"Traceback" not in err
        parsed_back = json.loads(obj["response_text"])
        assert parsed_back == args_obj, (parsed_back, args_obj)
        written_marker = json.loads(allowed_marker.read_text(encoding="utf-8"))
        assert written_marker == args_obj, written_marker
        server_pid = json.loads(Path(m["pid_file"]).read_text(encoding="utf-8"))["pid"]
        assert type(server_pid) is int and server_pid > 4, server_pid
        payload_file = Path(obj["payload_sha256_file_path"])
        assert payload_file.is_file() and obj["payload_sha256"] == R.safe_hash(payload_file)[0]
        assert obj["response_text_sha256_full"] == hashlib.sha256(obj["response_text"].encode("utf-8")).hexdigest()
        rec_loaded = json.loads(Path(obj["receipt"]).read_text(encoding="utf-8"))
        assert rec_loaded["returncode"] == 0 and "Invoke-ReMcp.py" in str(rec_loaded["argv"][2])
        rc_v, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rc_v == 0 and vobj["status"] == "pass", vobj


def test_29_mcp_repeat_allow_tools_exact_match_no_wildcard():
    bridge = find_invoke_re_mcp_bridge()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mcp_site(root, "repeatallow")
        a_obj = {"n": 99, "marker_path": str(Path(m["dir"]) / "allowed_repeat_marker.json")}
        rc, obj, _, err = run_cli([
            "mcp-call", "--mcp-config", str(m["config"]), "--server-name", "engine_fixture",
            "--tool", "compute_echo", "--allow-tool", "submit_something_also_allowed", "--allow-tool", "compute_echo",
            "--args-json", json.dumps(a_obj), "--out", str(root / "out_multi_allow"), "--invoke-re-mcp", str(bridge), "--timeout-s", "15",
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        assert json.loads(obj["response_text"]) == a_obj and err == b""


def test_30_mcp_forbidden_write_wrong_allow_tool_marker_never_written():
    bridge = find_invoke_re_mcp_bridge()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        m = make_mcp_site(root, "forbid_wrong")
        marker_file = Path(m["dir"]) / "must_not_exist_mutation_marker_a.json"
        args_obj = {"marker_path": str(marker_file)}
        out_root = root / "out_forbid_a"  # Never even created because gate refuses before run-dir creation
        rc, obj, raw_out, err = run_cli([
            "mcp-call", "--mcp-config", str(m["config"]), "--server-name", "engine_fixture",
            "--tool", "forbidden_write", "--allow-tool", "compute_echo",
            "--args-json", json.dumps(args_obj), "--out", str(out_root), "--invoke-re-mcp", str(bridge),
        ])
        assert rc == 2 and obj["status"] == "error" and obj["ok"] is False and obj["error_code"] == "MCP_TOOL_NOT_ALLOWLISTED", obj
        assert err == b"" and raw_out.count(b"\n") == 1
        assert not marker_file.exists(), "forbidden tool mutation marker was created on forbidden call!"
        assert not Path(m["pid_file"]).exists(), "forbidden call spawned the MCP server process!"
        assert not out_root.exists(), "forbidden call created execution logs or bridge runner folders"


def test_31_mcp_forbidden_missing_allow_tool_and_wildcard_deny():
    bridge = find_invoke_re_mcp_bridge()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        for idx, extra_flags in enumerate(([], ["--allow-tool", "*"])):
            m = make_mcp_site(root, f"missing_allow_{idx}")
            mmark = Path(m["dir"]) / f"forbidden_m_mark_{idx}.json"
            args_str = json.dumps({"marker_path": str(mmark)})
            rc, obj, _, err = run_cli([
                "mcp-call", "--mcp-config", str(m["config"]), "--server-name", "engine_fixture",
                "--tool", "forbidden_write", *extra_flags, "--args-json", args_str,
                "--out", str(root / f"forbid_missing_out_{idx}"), "--invoke-re-mcp", str(bridge),
            ])
            assert rc == 2 and obj["error_code"] == "MCP_TOOL_NOT_ALLOWLISTED", obj
            assert err == b"" and not mmark.exists() and not Path(m["pid_file"]).exists()
    # Pure in-process precedence proof: invalid config path is never inspected when tool not allowlisted.
    try:
        R.run_mcp_call_core("Z:/nonexistent_location/no_mcp_config.json", "s", "forbidden_write", "{}", ["compute_echo"], None)
        raise AssertionError("forbidden tool not rejected")
    except R.ToolInputError as exc:
        assert exc.code == "MCP_TOOL_NOT_ALLOWLISTED"


def test_32_il2cpp_input_metadata_tamper_fail_and_bridge_missing_refusal():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        mb_b = d["metadata"].read_bytes()
        rc, obj, _, err = run_cli(il2cpp_cli_args(d, root / "out_tamper_meta", "tamper_meta_input"))
        assert err == b"" and rc == 1 and obj["status"] == "fail" and obj["input_unchanged"] is False, obj
        assert any("input_sha256_changed:metadata" in r for r in obj["reasons"]), obj["reasons"]
        assert obj["input_sha256_before_metadata"] != obj["input_sha256_after_metadata"]
        assert obj["input_sha256_before_binary"] == obj["input_sha256_after_binary"]
        assert len(d["metadata"].read_bytes()) == len(mb_b) + len(b"\x00extra_byte")
        ms = make_mcp_site(root, "missing_bridge_relay")
        rc2, o2, _, _ = run_cli([
            "mcp-call", "--mcp-config", str(ms["config"]), "--server-name", "engine_fixture",
            "--tool", "compute_echo", "--allow-tool", "compute_echo", "--args-json", "{}",
            "--out", str(root / "ob_miss"), "--invoke-re-mcp", str(root / "does_not_exist_bridge_xyz.py"),
        ])
        assert rc2 == 2 and o2["error_code"] == "MCP_BRIDGE_NOT_FOUND" and not Path(ms["pid_file"]).exists()


def test_33_stringliteral_anomalies_and_onebyte_dump_semantics():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        rc, obj, _, err = run_cli(il2cpp_cli_args(d, root / "out_tiny_one", "tiny_onebyte"))
        assert rc == 0 and obj["status"] == "pass" and err == b"", obj
        assert obj["dump_cs_size_bytes"] == 1 and obj["dump_cs_bytes"] == 1 and obj["dump_cs_preview_first_line"] == "x"
        assert obj["stringliteral_valid_str_items"] == 1 and obj["stringliteral_valid_value_dict_items"] == 1
        assert obj["stringliteral_anomaly_warning_count"] == 2 and obj["stringliteral_count"] == 2
        assert obj["coverage"]["label"] == "observed" and obj["confidence_labels"]["runtime_global_metadata_offsets_correctness"] == "untested"
        bare_root = root / "empty_pack"
        bare_root.mkdir()
        sl_info, sl_w, sl_e = R.analyze_stringliteral_file(bare_root / "missing_stringliteral.json")
        assert sl_info["stringliteral_present"] is False and sl_info["stringliteral_count"] == 0 and sl_w == [] and sl_e == []


def test_34_custom_dumper_command_prefix_json_and_duplicate_gate():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        d = make_dumper_site(root)
        d["scenario"].write_text("empty_arrays", encoding="utf-8")
        custom_prefix = json.dumps([sys.executable, "-B", str(d["script"]), "extra_launcher_token"])
        rc, obj, _, err = run_cli([
            "analyze-il2cpp", "--binary", str(d["binary"]), "--metadata", str(d["metadata"]), "--out", str(root / "oc"),
            "--dumper-command-prefix-json", custom_prefix, "--timeout-s", "30",
        ])
        assert rc == 0 and obj["status"] == "pass" and err == b"", obj
        assert obj["argv"][:3] == [sys.executable, "-B", str(d["script"])] and len(obj["argv"]) == 7  # 4 prefix argv entries plus binary, metadata, output paths = 7
        rc1, o1, _, _ = run_cli([
            "analyze-il2cpp", "--binary", str(d["binary"]), "--metadata", str(d["metadata"]), "--out", str(root / "oc2"),
            "--dumper-command-prefix-json", custom_prefix, "--dumper-exe", str(d["script"]),
        ])
        assert rc1 == 2 and o1["error_code"] == "DUPLICATE_DUMPER_COMMAND_OPTION"
        rc2, o2, _, _ = run_cli([
            "analyze-il2cpp", "--binary", str(d["binary"]), "--metadata", str(d["metadata"]), "--out", str(root / "oc3"),
            "--dumper-command-prefix-json", '{"not":"list"}',
        ])
        assert rc2 == 2 and o2["error_code"] == "INVALID_COMMAND_PREFIX"


def test_35_ast_hygiene_and_pure_stdlib_runtime_contract():
    p_src = Path(R.__file__).read_text(encoding="utf-8")
    compile(p_src, str(R.__file__), "exec")
    tree = ast.parse(p_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Pass):
            raise AssertionError(f"bare pass at line {node.lineno}")
        if isinstance(node, ast.Name) and node.id == ("NotImplemented" + "Error"):
            raise AssertionError(f"forbidden unimplemented class token at line {node.lineno}")
        if isinstance(node, (ast.If, ast.IfExp)) and isinstance(node.test, ast.Constant) and node.test.value in (True, False):
            raise AssertionError(f"constant bool If/IfExp at {node.lineno}")
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[0] in sys.stdlib_module_names, a.name
        if isinstance(node, ast.ImportFrom) and node.module and node.module != "__future__":
            assert node.module.split(".")[0] in sys.stdlib_module_names, node.module
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    for fn in fns:
        assert ((fn.end_lineno or fn.lineno) - fn.lineno + 1) <= 70, f"{fn.name} over 70 lines"
    for bad_tok in ("usercap_" + "lane", "private" + "-" + "project", "vendor" + "-" + "internal"):
        assert bad_tok not in p_src


def test_36_receipt_verify_detects_changes_missing_or_bad_json():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        rc, obj, _, _ = run_cli(["export-xml", "--model-json", json.dumps(layout_mixed_model(8)), "--out", str(root / "v1")])
        assert rc == 0
        rp = Path(obj["receipt"])
        original_bytes = rp.read_bytes()
        rc_ok, o_ok, _, _ = run_cli(["verify", "--receipt", str(rp)])
        assert rc_ok == 0 and o_ok["status"] == "pass", o_ok
        rec = json.loads(original_bytes.decode("utf-8"))
        xml_rel = next(e["path"] for e in rec["artifacts"] if e["role"] == "mred_layout_xml")
        xml_p = rp.parent / xml_rel
        save_xml = xml_p.read_bytes()
        xml_p.write_bytes(save_xml + b" ")
        rc_bad, o_bad, _, _ = run_cli(["verify", "--receipt", str(rp)])
        assert rc_bad == 1 and o_bad["status"] == "fail" and len(o_bad["reasons"]) >= 1, o_bad
        xml_p.write_bytes(save_xml)
        (rp.parent / xml_rel.replace("mred_layout.xml", "normalized_model.json")).unlink()
        rc_miss, o_miss, _, _ = run_cli(["verify", "--receipt", str(rp)])
        assert rc_miss == 1 and o_miss["status"] == "fail" and any("missing" in r for r in o_miss["reasons"]), o_miss
        corrupt = root / "corrupt_receipt.json"
        corrupt.write_text("{ not valid json at all", encoding="utf-8")
        rc_c, o_c, _, err_c = run_cli(["verify", "--receipt", str(corrupt)])
        assert rc_c == 1 and o_c["status"] == "fail" and err_c == b""


def main() -> int:
    raw_cli = list(sys.argv[1:])
    items = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    if "--help" in raw_cli or "-h" in raw_cli:
        help_text = f"usage: {TOOL_PATH.name}\nRun {len(items)} offline deterministic unit tests for ReEngineHeadless.py (PE/IL2CPP/ReClass layout/MCP bridge). No flags required: runs all and prints one JSON summary.\nExit 0 when all tests pass, 1 if verification fails, 2 for unsupported CLI options.\n"
        sys.stdout.write(help_text)
        return 0
    if raw_cli:
        err_doc = {"status": "error", "ok": False, "error_code": "INVALID_TEST_CLI_ARGUMENT", "message": ("unsupported test runner arguments: " + " ".join(raw_cli))[:300], "error_type": "ValueError"}
        sys.stdout.write(json.dumps(err_doc, separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    fails: list[dict[str, Any]] = []
    n_pass = 0
    for nm, fn in items:
        try:
            fn()
            n_pass += 1
        except BaseException as exc:
            fails.append({"test": nm, "error_type": type(exc).__name__, "message": str(exc)[:550]})
    cleanup_owned_pids()
    ok = (not fails) and n_pass == len(items) and len(items) >= 26
    doc = {
        "status": "pass" if ok else "fail", "ok": bool(ok), "count": len(items), "passed": int(n_pass),
        "failed": len(fails), "failures": fails, "tests": [nm for nm, _fn in items],
    }
    sys.stdout.write(json.dumps(doc, separators=(",", ":"), ensure_ascii=True) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
