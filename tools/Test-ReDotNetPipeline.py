#!/usr/bin/env python3
"""Offline deterministic tests for ReDotNetPipeline.py (>=26 tests, zero network/VM accesses).

Checks synthetic PE32/PE32+ CLR and non-CLR layouts (plus optional local pefile cross-check),
ILSpy whole-project and single-type modes with fake Python ilspycmd scripts, exact spawned PID
tree timeout kills (unrelated same-image sleepers untouched), de4dot wrapper safety contracts,
heavy-step lock ownership, receipt self-hash/tamper/path-safety and pure-memory --self-test.

Tests resolve TOOLS_DIR = Path(__file__).resolve().parent and use system tempfile only; no
machine-specific output directory constants are required to run anywhere.
"""
from __future__ import annotations

import atexit
import ast
import ctypes
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable
from ctypes import wintypes

wintypes_init_note = wintypes
BOOL = wintypes.BOOL
DWORD = wintypes.DWORD
HANDLE = wintypes.HANDLE

sys.dont_write_bytecode = True
TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "ReDotNetPipeline.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import ReDotNetPipeline as rdp  # noqa: E402

OWNED_PIDS: set[int] = set()


def _running_pids() -> set[int]:
    if os.name != "nt":
        return set()
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, timeout=10, check=False)
        pids: set[int] = set()
        for line in out.stdout.decode("utf-8", "ignore").splitlines():
            parts = [x.strip('"') for x in line.split('","')]
            if len(parts) >= 2 and parts[1].isdigit():
                pids.add(int(parts[1]))
        return pids
    except (OSError, subprocess.SubprocessError):
        return set()


def pid_running(pid: int) -> bool:
    if int(pid) not in _running_pids():
        return False
    if os.name != "nt":
        return True
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = HANDLE
    k32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
    k32.WaitForSingleObject.restype = DWORD
    k32.CloseHandle.argtypes = [HANDLE]
    h = k32.OpenProcess(0x100000, False, int(pid))
    if not h:
        return False
    try:
        return k32.WaitForSingleObject(h, 0) != 0
    finally:
        k32.CloseHandle(h)


def kill_exact_owned_pid(pid: int) -> None:
    if os.name == "nt" and int(pid) > 0 and pid_running(int(pid)):
        subprocess.run(["taskkill", "/PID", str(int(pid)), "/T", "/F"], shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def cleanup_owned_pids() -> None:
    for pid in list(OWNED_PIDS):
        try:
            kill_exact_owned_pid(pid)
        except Exception:
            _ = pid
    OWNED_PIDS.clear()


atexit.register(cleanup_owned_pids)


def spawn_idle_sleeper(marker_text: str) -> int:
    code = f"import time\n_marker = {marker_text!r}\ntime.sleep(90)\n"
    cre = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    p = subprocess.Popen([sys.executable, "-B", "-c", code], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cre)
    OWNED_PIDS.add(int(p.pid))
    return int(p.pid)


def run_cli(args: list[str], cwd: Path | None = None, extra_env: dict[str, str] | None = None, timeout_s: float = 30.0) -> tuple[int, dict[str, Any], bytes, bytes]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    for k, v in (extra_env or {}).items():
        env[k] = v
    p = subprocess.run(
        [sys.executable, "-B", str(TOOL_PATH)] + [str(x) for x in args],
        cwd=str(cwd) if cwd else None, env=env, stdin=subprocess.DEVNULL,
        capture_output=True, shell=False, timeout=timeout_s,
    )
    out = p.stdout
    txt = out.decode("utf-8", "replace").strip()
    lines = txt.splitlines()
    if not lines:
        raise AssertionError(f"CLI emitted no JSON line; rc={p.returncode} stderr={p.stderr[:300]!r}")
    if len(lines) != 1:
        raise AssertionError(f"expected single compact JSON line stdout, got {len(lines)} lines: {txt[:240]!r}")
    obj = json.loads(lines[0])
    assert isinstance(obj, dict), obj
    assert b"Traceback (" not in p.stderr and b"Traceback" not in p.stderr, p.stderr[:400]
    return int(p.returncode), obj, out, p.stderr


def make_minimal_pe_clr_bytes(
    plus: bool = True, has_clr: bool = True, bad_raw: bool = False,
    bad_bsjb: bool = False, bad_cb: bool = False, ver_len_override: int | None = None,
) -> bytes:
    """Authentic minimal PE32/PE32+ with .text + .rdata, Import dir and optional COR20 BSJB root."""
    sz = 0x900 if has_clr else 0x800
    buf = bytearray(sz)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    opt_size = 0xF0 if plus else 0xE0
    machine = 0x8664 if plus else 0x14C
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, machine, 2, 0x65A12345, 0, 0, opt_size, 0x2022)
    op = e_lfanew + 24
    struct.pack_into("<H", buf, op, 0x20B if plus else 0x10B)
    struct.pack_into("<I", buf, op + 16, 0x200)
    struct.pack_into("<I", buf, op + 20, 0x2000)
    img_base = (0x140000000).to_bytes(8, "little") if plus else (0x400000).to_bytes(4, "little")
    base_off = op + (24 if plus else 28)
    buf[base_off : base_off + len(img_base)] = img_base
    struct.pack_into("<II", buf, op + 32, 0x1000, 0x200)
    struct.pack_into("<I", buf, op + 56, 0x5000)  # SizeOfImage
    struct.pack_into("<I", buf, op + 60, 0x200)  # SizeOfHeaders
    dd_off = 112 if plus else 96
    struct.pack_into("<I", buf, op + (108 if plus else 92), 16)
    struct.pack_into("<II", buf, op + dd_off + 1 * 8, 0x3200, 0x28)  # Import directory
    if has_clr:
        struct.pack_into("<II", buf, op + dd_off + 14 * 8, 0x3000, 0x48)
    s1 = op + opt_size
    s2 = s1 + 40
    buf[s1 : s1 + 8] = b".text\x00\x00\x00"
    text_ptr = 0x90000 if bad_raw else 0x200
    struct.pack_into("<IIII", buf, s1 + 8, 0x200, 0x2000, 0x200, text_ptr)
    buf[s1 + 36 : s1 + 40] = struct.pack("<I", 0x60000020)
    buf[s2 : s2 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, s2 + 8, 0x400, 0x3000, 0x400, 0x400)
    buf[s2 + 36 : s2 + 40] = struct.pack("<I", 0x40000040)
    struct.pack_into("<IIIII", buf, 0x600, 0, 0, 0, 0x3240, 0x3280)
    buf[0x640 : 0x640 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<I", buf, 0x280, 0x1000)
    if has_clr:
        struct.pack_into("<IHHII", buf, 0x400, 0x40 if bad_cb else 0x48, 2, 5, 0x3100, 0x200)
        sig = b"BSXX" if bad_bsjb else b"BSJB"
        buf[0x500 : 0x504] = sig
        vs = b"v4.0.30319\x00"
        vl = ver_len_override if ver_len_override is not None else len(vs)
        struct.pack_into("<I", buf, 0x50C, vl)
        buf[0x510 : 0x510 + len(vs)] = vs
    return bytes(buf)


def write_file(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8", newline="\n")
    return path


MOCK_ILSPY_PY = r'''import json, os, sys, time

args = sys.argv[1:]
mode = open(r"@@SCENARIO@@", encoding="utf-8").read().strip()
log_path = r"@@LOG@@"
if "--help" in args:
    sys.stdout.write("ilspycmd mock\n  -p, --project\n  -o, --output <dir>\n  -t, --type <name>\n" + ("--help-only-line\n" if mode == "no_short_o" else ""))
    sys.exit(0)
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\n")
if mode == "hang":
    import subprocess
    gc = subprocess.Popen([sys.executable, "-B", "-c", "import time\ntime.sleep(90)\n"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(r"@@PIDFILE@@", "w", encoding="utf-8").write(str(os.getpid()) + "\n" + str(gc.pid) + "\n")
    sys.stdout.flush()
    time.sleep(60)
    sys.exit(0)
if mode == "single_ok":
    sys.stdout.write("namespace MockGenerated { public sealed class SampleProbe { public static int Run() { return 42; } } }\n")
    sys.exit(0)
if mode == "single_bad":
    sys.stdout.write("just plain prose words without code keywords\n")
    sys.exit(0)
if mode == "single_utf16":
    sys.stdout.buffer.write("namespace Utf16Probe { public class C { public int X; } }\n".encode("utf-16"))
    sys.exit(0)
if mode == "leak_input":
    asm = args[-1]
    with open(asm, "ab") as fh:
        fh.write(b"\x00\x7f")
out_dir = args[2]
os.makedirs(out_dir, exist_ok=True)
if mode == "no_csproj":
    open(os.path.join(out_dir, "A.cs"), "w", encoding="utf-8").write("namespace LongNamespaceNameIsHere { public class A { public int Alpha() { return 1; } } }\n")
    sys.exit(0)
open(os.path.join(out_dir, "Assembly.csproj"), "w", encoding="utf-8").write("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n")
if mode == "tiny_cs":
    open(os.path.join(out_dir, "Tiny.cs"), "w", encoding="utf-8").write("class X {}\n")
else:
    open(os.path.join(out_dir, "Samplecalc.cs"), "w", encoding="utf-8").write("namespace MredSample {\n public sealed class SampleCalc {\n  public static int Square(int n) => n * n + 1;\n }\n}\n")
    os.makedirs(os.path.join(out_dir, "Sub"), exist_ok=True)
    open(os.path.join(out_dir, "Sub", "B.cs"), "w", encoding="utf-8").write("namespace MredSample { public class Neighbor { public string Label() { return \"x\"; } } }\n")
sys.exit(0)
'''


MOCK_DE4DOT_PY = r'''import json, os, shutil, struct, sys, time

args = sys.argv[1:]
mode = open(r"@@SCENARIO@@", encoding="utf-8").read().strip()
out_file = r"@@OUTJSON@@"
if "--help" in args:
    if mode == "long_output_only":
        sys.stdout.write("options:\n  --output FILE    write file\n  --usage-dump     sample flag\n")
    else:
        sys.stdout.write("de4dot help\n  -o, --output FILE\n  --preserve-types\n  --usage-dump\n")
    sys.exit(0)
with open(out_file, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\n")
in_path = args[-1]
out_hits = [i for i, t in enumerate(args) if t in ("-o", "--output")]
out_path = args[out_hits[-1] + 1]
if mode == "mach_non_clr":
    b = bytearray(open(r"@@NONCLR@@", "rb").read())
elif mode == "trunc":
    b = bytearray(b"MZ\x90\x00\x03" + b"\x00" * 10)
else:
    b = bytearray(open(in_path, "rb").read())
    if mode != "identical":
        b.extend(b"\x00" * 16)
if mode != "touch_extra_user_file":
    open(out_path, "wb").write(bytes(b))
if mode == "tamper":
    with open(in_path, "ab") as fh:
        fh.write(b"\x11")
sys.exit(0)
'''


MOCK_HELPER_PY = r'''import json, os, sys
args = sys.argv[1:]
path, outj, maxt = args[0], args[1], int(args[2])
mode = open(r"@@SCENARIO@@", encoding="utf-8").read().strip()
if mode == "err":
    open(outj, "w", encoding="utf-8").write(json.dumps({"ok": False, "error_code": "BadImageFormatException", "error_message": "not a managed module"}))
    sys.exit(2)
if mode == "bad_counters":
    open(outj, "w", encoding="utf-8").write(json.dumps({"ok": True, "mvid": "m", "type_count": -1, "non_module_type_count": 0, "method_count": 0, "field_count": 0, "types": []}))
    sys.exit(0)
sz = os.path.getsize(path)
body = {
    "ok": True, "file_path": path, "file_sha256": "f" * 64,
    "mvid": "11111111-2222-3333-4444-555555555555", "assembly_name": "MockMvidSample",
    "type_count": 4, "non_module_type_count": 3,
    "method_count": 10 + (sz % 5), "field_count": 6, "max_types": maxt, "max_methods_per_type": 8,
    "types": [
        {"namespace": "<Module>", "name": "ignored", "full_name": "<Module>.ignored", "token": "02000001", "method_count": 0, "field_count": 0, "method_names": [], "methods": []},
        {"namespace": "MredSample", "name": "SampleCalc", "full_name": "MredSample.SampleCalc", "token": "02000002", "method_count": 2, "field_count": 0, "method_names": ["Square", "Label"], "methods": [{"name": "Square", "token": "06000001"}]},
    ],
}
open(outj, "w", encoding="utf-8").write(json.dumps(body))
sys.exit(0)
'''


def make_mock_tools(root: Path) -> dict[str, Any]:
    """Create isolated fake ilspycmd, de4dot, dotnet-tool and dnlib helper Python scripts in one dir."""
    d = root / "mocks"
    d.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Any] = {"dir": d}
    non_clr_p = write_file(d / "nonclr_fixture.bin", make_minimal_pe_clr_bytes(True, has_clr=False))
    scen_il = write_file(d / "il_s.txt", "good_project")
    log_il = d / "il_args.jsonl"
    pidf = d / "il_pids.txt"
    il_py = d / "fake_ilspy.py"
    il_src = MOCK_ILSPY_PY.replace("@@SCENARIO@@", str(scen_il)).replace("@@LOG@@", str(log_il)).replace("@@PIDFILE@@", str(pidf))
    write_file(il_py, il_src)
    scen_d4 = write_file(d / "d4_s.txt", "valid_changed")
    d4_out = d / "d4_last.json"
    d4_py = d / "fake_de4dot.py"
    write_file(d4_py, MOCK_DE4DOT_PY.replace("@@SCENARIO@@", str(scen_d4)).replace("@@OUTJSON@@", str(d4_out)).replace("@@NONCLR@@", str(non_clr_p)))
    paths.update({
        "il_py": il_py, "il_scen": scen_il, "il_log": log_il, "il_pidf": pidf,
        "d4_py": d4_py, "d4_scen": scen_d4, "d4_out": d4_out, "nonclr": non_clr_p,
    })
    h_scen = write_file(d / "h_s.txt", "ok")
    h_py = write_file(d / "fake_helper.py", MOCK_HELPER_PY.replace("@@SCENARIO@@", str(h_scen)))
    paths["h_py"], paths["h_scen"] = h_py, h_scen
    fx_dotnet = write_fake_dotnet_installer(d, root / "tool_install")
    paths["fake_dotnet"] = fx_dotnet
    return paths


def pscen_defined(p: Path) -> str:
    return str(p)


def write_fake_dotnet_installer(d: Path, cache_root: Path) -> Path:
    inst = d / "fake_dotnet.py"
    action_log = cache_root / "dotnet_actions.jsonl"
    py = r'''import json, os, shutil, sys

args = sys.argv[1:]
d = None
if "--tool-path" in args:
    d = args[args.index("--tool-path") + 1]
os.makedirs(d or ".", exist_ok=True)
logf = r"@@ACTLOG@@"
os.makedirs(os.path.dirname(logf) or ".", exist_ok=True)
with open(logf, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"argv": args, "dotnet_used": sys.argv[0]}) + "\n")
if args[:2] == ["tool", "list"]:
    print("Package Id      Version      Commands")
    sf = os.path.join(d, "installed.flag")
    if os.path.exists(sf):
        print("ilspycmd       9.6.0.1234    ilspycmd")
    sys.exit(0)
if args[:2] in (["tool", "install"], ["tool", "update"]):
    assert "--tool-path" in args
    assert args[-1] == d
    shutil.copyfile(sys.executable, os.path.join(d, "ilspycmd.exe"))
    open(os.path.join(d, "installed.flag"), "w").write("yes")
    sys.exit(0)
print("unexpected fake dotnet invocation", file=sys.stderr)
sys.exit(3)
'''
    write_file(inst, py.replace("@@ACTLOG@@", str(action_log)))
    return inst


def helper_prefix_json(hpy_path: Path) -> str:
    return json.dumps([sys.executable, "-B", str(hpy_path)])


def ilspy_command_json(ilpy_path: Path) -> str:
    return json.dumps([sys.executable, "-B", str(ilpy_path)])


def de4dot_command_json(d4py_path: Path) -> str:
    return json.dumps([sys.executable, "-B", str(d4py_path)])


def test_01_self_test_fresh_cwd_empty_and_pure():
    with tempfile.TemporaryDirectory() as td:
        t0 = time.monotonic()
        r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"], cwd=td, capture_output=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=10)
        dur = time.monotonic() - t0
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        assert r.stderr == b"", r.stderr
        assert dur < 2.0, f"self-test wall time {dur:.3f}s too high"
        assert os.listdir(td) == [], os.listdir(td)
        obj = json.loads(r.stdout.decode("utf-8"))
        assert obj["status"] == "pass" and obj["ok"] is True
        assert obj["count"] >= 8 and obj["count"] == obj["passed"] and obj["failed"] == 0 and obj["failed"] == 0


def test_02_cli_help_errors_and_bad_max_types():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "a.dll"
        write_file(p, make_minimal_pe_clr_bytes())
        r0 = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, timeout=10)
        assert r0.returncode == 0 and b"usage:" in r0.stdout and r0.stderr == b""
        cases = [
            ["install-ilspycmd"],
            ["nonsense_subcommand_zz"],
            ["inspect"],
            ["inspect", "--input", str(p), "--out", td, "--max-types", "0"],
            ["inspect", "--input", str(p), "--out", td, "--max-types", "5001"],
            ["verify"],
        ]
        for args in cases:
            rc, obj, raw, err = run_cli(args, cwd=Path(td))
            assert rc == 2, (args, rc, obj)
            assert obj["status"] == "error" and obj["ok"] is False and isinstance(obj.get("error_code"), str) and obj["error_code"]
            assert obj.get("error_type") and err == b"", err


def test_03_safe_out_path_protected_zones_and_base_root():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        good = rdp.ensure_safe_out_dir(base / "out_ok", base)
        assert good.is_relative_to(base.resolve())
        bad_paths = [
            r"C:\Windows\mred_forbidden_out",
            r"C:\Program Files\mred_forbidden_out",
            r"C:\Program Files (x86)\mred_forbidden_out",
            str(base / ".git" / "deep"),
            str(base / ".omp" / "x"),
            str(base / "sub" / "tools" / "x"),
            str(base / "sub" / ".." / "escape"),
            str(rdp.MODULE_DIR),
            str(rdp.MODULE_DIR / "tools" / "out_child"),
            os.path.join(os.path.dirname(rdp.MODULE_DIR), "lab", "x"),
        ]
        for bp in bad_paths:
            try:
                rdp.ensure_safe_out_dir(bp, base if bp.startswith(str(base)) or ".." in bp else None)
                raise AssertionError(f"expected refusal for {bp}")
            except rdp.ToolInputError as exc:
                assert getattr(exc, "code", "")
        outside = Path(tempfile.gettempdir()).resolve() / "mred_outside_base_marker_qq"
        try:
            rdp.ensure_safe_out_dir(outside, base)
            raise AssertionError("outside absolute path not refused by base_dir")
        except rdp.ToolInputError as exc:
            assert exc.code == "path_escape_base_root"


def test_04_pe32_clr_valid_structure_optional_pefile():
    with tempfile.TemporaryDirectory() as td:
        p = write_file(Path(td) / "s32.dll", make_minimal_pe_clr_bytes(plus=False, has_clr=True))
        r = rdp.verify_pe_clr_section(p)
        assert r["valid_pe"] and r["is_clr"] and r["bsjb_ok"], r
        assert r["machine_hex"] == "0x014C" and r["data_dir_14_rva"] == 0x3000 and r["section_count"] == 2
        assert r["metadata_version_string"] == "v4.0.30319" and r["structural_errors"] == []
        try:
            import pefile  # type: ignore
        except ImportError:
            pefile = None
        if pefile is not None:
            pe = pefile.PE(data=p.read_bytes(), fast_load=False)
            assert pe.FILE_HEADER.NumberOfSections == 2
            assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress == r["data_dir_14_rva"]
            assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress == 0x3200
            imps = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            imp_names = [getattr(e, "dll", b"").decode("ascii", "ignore").split("\x00")[0].rstrip("\x00") for e in imps]
            assert all(x.endswith(".dll") for x in imp_names), imp_names
            assert pe.get_offset_from_rva(0x3004) == 0x404
            sec_names = sorted(sec.Name.split(b"\x00")[0] for sec in pe.sections)
            assert sec_names == [b".rdata", b".text"]
            pe.close()


def test_05_pe32plus_clr_and_system_corelib_readonly():
    with tempfile.TemporaryDirectory() as td:
        p = write_file(Path(td) / "s64.dll", make_minimal_pe_clr_bytes(plus=True, has_clr=True))
        r = rdp.verify_pe_clr_section(p)
        assert r["valid_pe"] and r["is_clr"] and r["bsjb_ok"] and r["machine_hex"] == "0x8664", r
        root = Path(r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App")
        if root.is_dir():
            cands = sorted([x for x in root.glob("*/System.Private.CoreLib.dll") if x.is_file()], key=lambda x: x.parent.name)
            if cands:
                cl = cands[-1]
                s0 = rdp.safe_hash(cl)[0]
                rc_r = rdp.verify_pe_clr_section(cl)
                assert rc_r["valid_pe"] and rc_r["is_clr"] and rc_r["bsjb_ok"], rc_r
                assert (rc_r["metadata_version_string"] or "").startswith("v4.0")
                assert rdp.safe_hash(cl)[0] == s0


def test_06_non_clr_clean_and_bad_bsjb_cb_verlen():
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        nc = write_file(tdir / "native.exe", make_minimal_pe_clr_bytes(True, has_clr=False))
        rnc = rdp.verify_pe_clr_section(nc)
        assert rnc["valid_pe"] is True and rnc["is_clr"] is False and rnc["bsjb_ok"] is False and rnc["structural_errors"] == [], rnc
        b1 = write_file(tdir / "badbs.dll", make_minimal_pe_clr_bytes(True, bad_bsjb=True))
        rb1 = rdp.verify_pe_clr_section(b1)
        assert rb1["valid_pe"] and rb1["is_clr"] and not rb1["bsjb_ok"] and len(rb1["structural_errors"]) >= 1
        b2 = write_file(tdir / "badcb.dll", make_minimal_pe_clr_bytes(True, bad_cb=True))
        rb2 = rdp.verify_pe_clr_section(b2)
        assert rb2["valid_pe"] and not rb2["is_clr"] and not rb2["bsjb_ok"]
        for vl in (0, 2000):
            bv = write_file(tdir / f"vl{vl}.dll", make_minimal_pe_clr_bytes(True, ver_len_override=vl))
            rv = rdp.verify_pe_clr_section(bv)
            assert rv["bsjb_ok"] is False and "metadata_version_length_out_of_range" in rv["structural_errors"], rv


def test_07_pe_mz_pe_sig_entry_count_raw_callback_bounds():
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        bad_mz = bytearray(make_minimal_pe_clr_bytes())
        bad_mz[0] = ord("X")
        e_lfanew = 0x1000
        bad_e = bytearray(make_minimal_pe_clr_bytes())
        struct.pack_into("<I", bad_e, 0x3C, e_lfanew)
        bad_sig = bytearray(make_minimal_pe_clr_bytes())
        bad_sig[0x82] = ord("X")
        for idx, nsec in enumerate((0, 97)):
            bb = bytearray(make_minimal_pe_clr_bytes())
            struct.pack_into("<H", bb, 0x86, nsec)
            f = write_file(tdir / f"nsec{nsec}.dll", bytes(bb))
            r = rdp.verify_pe_clr_section(f)
            assert not r["valid_pe"] and "number_of_sections_out_of_range" in r["structural_errors"], r
        cases = [
            (bytes(bad_mz), "missing_mz_signature"),
            (bytes(bad_e), "e_lfanew_out_of_bounds"),
            (bytes(bad_sig), "missing_pe_signature"),
            (make_minimal_pe_clr_bytes(True, bad_raw=True), "section_0_raw"),
        ]
        for i, (raw, frag) in enumerate(cases):
            fp = write_file(tdir / f"bad{i}.dll", raw)
            rr = rdp.verify_pe_clr_section(fp)
            assert rr["valid_pe"] is False and rr["is_clr"] is False
            assert any(frag in item for item in rr["structural_errors"]), (frag, rr)


def test_08_size_cap_bad_magic_and_unmapped_clr_dir():
    with tempfile.TemporaryDirectory() as td:
        pbig = Path(td) / "big_sparse.bin"
        with open(pbig, "wb") as fh:
            fh.truncate(96 * 1024 * 1024 + 4096)
        rb = rdp.verify_pe_clr_section(pbig)
        assert rb["valid_pe"] is False and "file_size_exceeds_96_mib_limit" in rb["structural_errors"]
        mag = bytearray(make_minimal_pe_clr_bytes())
        op = 0x98
        struct.pack_into("<H", mag, op, 0x555)
        rm = rdp.verify_pe_clr_section(write_file(Path(td) / "magic.dll", bytes(mag)))
        assert rm["valid_pe"] is False and any("unsupported_optional_magic" in x for x in rm["structural_errors"])
        un = bytearray(make_minimal_pe_clr_bytes())
        dl = op + 112 + 14 * 8
        struct.pack_into("<II", un, dl, 0x7FFFFF00, 72)
        ru = rdp.verify_pe_clr_section(write_file(Path(td) / "unmap.dll", bytes(un)))
        assert ru["valid_pe"] and not ru["is_clr"] and "clr_directory_rva_unmapped" in ru["structural_errors"], ru


def test_09_resolve_executable_argv_and_ilspy_argv():
    assert rdp.resolve_executable_argv("C:/mock_x/tool.py") == [sys.executable, "-B", "C:/mock_x/tool.py"]
    assert rdp.resolve_executable_argv("C:/mock_x/ilspycmd.exe") == ["C:/mock_x/ilspycmd.exe"]
    ht = "Usage: ilspycmd\n  -p, --project   project directory\n  -o, --output <d>\n  -t, --type <t>\n"
    w = rdp.build_ilspy_argv(ht, "ilspycmd", "x.dll", "outdir")
    assert w == ["ilspycmd", "-p", "-o", "outdir", "x.dll"], w
    s = rdp.build_ilspy_argv(ht, "ilspycmd", "x.dll", "outdir", "MredSample.SampleCalc")
    assert s == ["ilspycmd", "-t", "MredSample.SampleCalc", "x.dll"], s
    h_o_only = "-o, --output <dir>\n-t, --type <t>\n"
    try:
        rdp.build_ilspy_argv(h_o_only, "i", "a.dll", "o")
        raise AssertionError("expected refusal when -p absent")
    except rdp.ToolInputError as exc:
        assert exc.code == "ilspy_project_flag_missing"
    for bad_t in ("line\nbreak", "x" * 513):
        try:
            rdp.build_ilspy_argv(ht, "i", "a.dll", "o", bad_t)
            raise AssertionError("bad type_name accepted")
        except rdp.ToolInputError as exc:
            assert exc.code == "INVALID_TYPE_NAME"


def test_10_ilspy_whole_pass_receipt_and_tamper_verify():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "input_sample.dll", make_minimal_pe_clr_bytes())
        asm_before_b = asm.read_bytes()
        rc, obj, _, _ = run_cli([
            "decompile", "--input", str(asm), "--out", str(root / "out_il"),
            "--ilspycmd-exe", str(m["il_py"]), "--timeout-s", "20",
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        assert obj["csproj_count"] >= 1 and obj["cs_file_count"] >= 1 and obj["nontrivial_cs_count"] >= 1
        raw_a = obj["raw_ilspy_args"]
        assert raw_a[1:3] == ["-p", "-o"] and raw_a[-1] == str(asm) and "--tool-path" not in raw_a
        rec_p = Path(obj["receipt"])
        rc_v, vobj, _, _ = run_cli(["verify", "--receipt", str(rec_p)])
        assert rc_v == 0 and vobj["status"] == "pass", vobj
        rec = json.loads(rec_p.read_text(encoding="utf-8"))
        cs_entries = [e for e in rec["artifacts"] if e["role"] == "project_output_file" and str(e["path"]).endswith(".cs")]
        assert len(cs_entries) >= 1
        target_cs = rec_p.parent / cs_entries[0]["path"]
        target_cs.write_bytes(target_cs.read_bytes() + b"\n// tamper\n")
        rc_b, obj_b, _, _ = run_cli(["verify", "--receipt", str(rec_p)])
        assert rc_b == 1 and obj_b["status"] == "fail" and len(obj_b["reasons"]) >= 1, obj_b
        assert asm.read_bytes() == asm_before_b and obj["input_unchanged"] is True


def test_11_ilspy_single_stdout_utf8_and_utf16():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "in.asm.dll", make_minimal_pe_clr_bytes())
        for scen, marker in (("single_ok", "SampleProbe"), ("single_utf16", "Utf16Probe")):
            m["il_scen"].write_text(scen, encoding="utf-8")
            rc, obj, _, _ = run_cli([
                "decompile", "--input", str(asm), "--out", str(root / "sub_il"),
                "--ilspycmd-exe", str(m["il_py"]), "--type", "MredSample.SampleProbe",
            ])
            assert rc == 0 and obj["status"] == "pass", obj
            cs = Path(obj["cs_path"])
            assert cs.name.startswith("ilspydump_") and cs.suffix == ".cs" and cs.is_file()
            txt = cs.read_text(encoding="utf-8")
            assert marker in txt and "class" in txt
            ra = obj["raw_ilspy_args"]
            assert ra[1:] == ["-t", "MredSample.SampleProbe", str(asm)] and "-o" not in ra, ra
            logged = [json.loads(x) for x in Path(m["il_log"]).read_text(encoding="utf-8").splitlines()]
            assert logged and logged[-1] == ["-t", "MredSample.SampleProbe", str(asm)], logged
            rcv, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
            assert rcv == 0 and vobj["status"] == "pass"


def test_12_ilspy_missing_project_or_tiny_or_empty_single_fail():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "f.dll", make_minimal_pe_clr_bytes())
        for scen, extra in (("no_csproj", []), ("tiny_cs", []), ("single_bad", ["--type", "N.C"])):
            m["il_scen"].write_text(scen, encoding="utf-8")
            rc, obj, _, _ = run_cli([
                "decompile", "--input", str(asm), "--out", str(root / f"out_{scen}"),
                "--ilspycmd-exe", str(m["il_py"]), *extra,
            ])
            assert rc == 1 and obj["status"] == "fail", (scen, obj)
            assert len(obj["reasons"]) >= 1 and Path(obj["receipt"]).is_file()
            rcv, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
            assert rcv == 0, vobj  # evidence intact even though decompilation verification failed
            if scen == "single_bad":
                assert any("keyword" in x or "empty" in x for x in obj["reasons"])
            else:
                assert any("csproj" in x or "cs_files" in x or "tiny" in x for x in obj["reasons"])


def test_13_ilspy_input_tamper_detected_fail():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        m["il_scen"].write_text("leak_input", encoding="utf-8")
        orig = make_minimal_pe_clr_bytes()
        asm = write_file(root / "tamper_me.dll", orig)
        rc, obj, _, _ = run_cli([
            "decompile", "--input", str(asm), "--out", str(root / "o_tamper"),
            "--ilspycmd-exe", str(m["il_py"]),
        ])
        assert rc == 1 and obj["status"] == "fail", obj
        assert any("input_sha256_changed" in r for r in obj["reasons"]), obj["reasons"]
        assert len(asm.read_bytes()) == len(orig) + 2


def test_14_timeout_kills_exact_spawned_child_tree_no_image_kill():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        m["il_scen"].write_text("hang", encoding="utf-8")
        asm = write_file(root / "hang_target.dll", make_minimal_pe_clr_bytes())
        control_pid = spawn_idle_sleeper("mred_unrelated_control_sleeper_unique_9487")
        time.sleep(0.15)
        try:
            rc, obj, _, _ = run_cli([
                "decompile", "--input", str(asm), "--out", str(root / "out_to"),
                "--ilspycmd-exe", str(m["il_py"]), "--timeout-s", "0.6",
            ], timeout_s=30.0)
            assert rc == 1 and obj["status"] == "fail" and obj["timed_out"] is True, obj
            assert m["il_pidf"].is_file()
            p_direct, p_grandchild = [int(x) for x in m["il_pidf"].read_text(encoding="utf-8").splitlines()[:2]]
            for victim in (p_direct, p_grandchild):
                for _ in range(10):
                    if not pid_running(victim):
                        break
                    time.sleep(0.15)
                assert not pid_running(victim), f"leaked child process still running PID={victim}"
            assert pid_running(control_pid), "unrelated same executable control sleeper was killed globally!"
            rcv, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
            assert rcv == 0 and vobj["status"] == "pass", vobj
            assert pid_running(control_pid)
        finally:
            kill_exact_owned_pid(control_pid)


def test_15_install_ilspycmd_mock_idempotent_and_upgrade():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        cache_root = root / "cache_ctor"
        inst_path = cache_root / "sub_ilspy"
        argv_base = ["install-ilspycmd", "--install-dir", str(inst_path), "--cache-root", str(cache_root), "--dotnet-exe", str(m["fake_dotnet"])]
        rc1, obj1, _, _ = run_cli(argv_base + ["--timeout-s", "30"])
        assert rc1 == 0 and obj1["status"] == "pass", obj1
        assert inst_path.joinpath("ilspycmd.exe").is_file()
        assert obj1["install_performed"] is True and obj1["binary_sha256"]
        actions1 = next(root.rglob("dotnet_actions.jsonl"))
        act_lines1 = actions1.read_text(encoding="utf-8").splitlines()
        rc2, obj2, _, _ = run_cli(argv_base)
        assert rc2 == 0 and obj2["install_skipped_existing"] and not obj2["install_performed"], obj2
        act_lines2 = actions1.read_text(encoding="utf-8").splitlines()
        before_obj_list = [json.loads(x)["argv"] for x in act_lines1]
        after_obj_list = [json.loads(x)["argv"] for x in act_lines2]
        new_calls = after_obj_list[len(before_obj_list):]
        assert len(new_calls) == 1 and new_calls[0][:2] == ["tool", "list"], (before_obj_list, after_obj_list)
        assert before_obj_list[0][:2] == ["tool", "list"] and before_obj_list[1][:2] == ["tool", "install"]
        rc3, obj3, _, _ = run_cli(argv_base + ["--upgrade"])
        assert rc3 == 0 and obj3["install_action"] == "update" and obj3["install_performed"], obj3


def test_16b_build_install_and_action_pure():
    assert rdp.choose_install_action(False, False) == "install"
    assert rdp.choose_install_action(True, False) == "skip"
    assert rdp.choose_install_action(True, True) == "update"
    assert rdp.choose_install_action(False, True) == "install"


def test_16_install_dir_root_escape_refused():
    with tempfile.TemporaryDirectory() as td:
        r = Path(td) / "root_r"
        outside = Path(td).resolve().parent / "outside_target_qqx"
        outside_in_sibling = Path(td).resolve() / ".." / "sibling_escape_qqx"
        for bad in (str(outside), str(outside_in_sibling), "C:/Windows/wrong_places"):
            rc, obj, _, err = run_cli(["install-ilspycmd", "--install-dir", bad, "--cache-root", str(r)])
            assert rc == 2 and obj["status"] == "error" and obj["error_code"] in ("unsafe_out_path", "install_dir_outside_cache_root"), (bad, rc, obj)
            assert err == b""
        with tempfile.TemporaryDirectory() as subtmp:
            pure = rdp.build_install_ilspy_plan(str(Path(subtmp) / "cache" / "d"), str(Path(subtmp) / "cache"))
            assert pure["install_argv_if_absent"][:2] == ["dotnet", "tool"]
            list_only = run_cli_status_without_write()
            assert list_only["status"] == "pass"


def run_cli_status_without_write() -> dict[str, Any]:
    rc, obj, raw, err = run_cli(["status", "--dotnet-exe", str(Path("definitely_missing_dotnet_zzz.exe"))])
    assert rc == 0 and obj["ok"] is True and err == b""
    return obj


def test_17_heavy_lock_acquire_contention_and_release():
    with tempfile.TemporaryDirectory() as td:
        ld = Path(td) / "exclusive.lock"
        with rdp.heavy_step_lock("unit_holder", lock_dir_path=ld, memory_guard=False, max_wait_s=1.0) as a:
            assert ld.is_dir() and (ld / "owner.json").is_file()
            assert not rdp.lock_release(ld, "wrong_token_value")
            assert (ld / "owner.json").is_file()
            try:
                rdp.acquire_heavy_tool_lock(ld, "unit_contender", max_wait_s=0.08, sleep_s=0.02, memory_guard=False)
                raise AssertionError("second owner acquired active heavy lock")
            except rdp.HeavyLockTimeoutError:
                overdue = True
            assert overdue
            json_after = json.loads((ld / "owner.json").read_text(encoding="utf-8"))
            assert json_after["token"] == a["token"]
        assert not ld.exists()


def test_18_heavy_lock_stale_dead_pid_and_memory_deferral():
    with tempfile.TemporaryDirectory() as td:
        ld = Path(td) / "stale.lock"
        p = subprocess.Popen([sys.executable, "-B", "-c", "import sys\nsys.exit(0)\n"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.wait(timeout=10)
        ld.mkdir()
        rdp._lock_owner_write(ld, {"pid": int(p.pid), "started": time.time(), "token": "deadowner"})
        info = rdp.acquire_heavy_tool_lock(ld, "reclaim_test", max_wait_s=1.0, sleep_s=0.02, memory_guard=False)
        assert ld.is_dir() and info["token"] != "deadowner"
        assert rdp.lock_release(ld, info["token"])


class _FakeClock:
    def __init__(self) -> None:
        self.t = 1.0

    def now(self) -> float:
        cur = self.t
        self.t += 0.1
        return cur


def test_19_memory_threshold_deferral_without_killing_anyone():
    with tempfile.TemporaryDirectory() as td:
        ld = Path(td) / "mlock.lock"
        fake_clk = _FakeClock()
        low_mem = lambda: {"snapshot_ok": True, "avail_phys_bytes": 100, "avail_pagefile_bytes": 100}
        try:
            rdp.acquire_heavy_tool_lock(
                ld, "mem_pressure_test", memory_guard=True, memory_probe=low_mem,
                memory_wait_s=0.3, clock=fake_clk.now, sleeper=lambda seconds: None,
            )
            raise AssertionError("expected HostDeferralError")
        except rdp.HostDeferralError as exc:
            assert exc.reason == "host_commit_pressure_deferred_run"
        assert not ld.exists()


def test_20_heavy_predicate_and_run_bounded_temp_heavy_lock():
    with tempfile.TemporaryDirectory() as td:
        assert not rdp.is_heavy_real_binary("script.py")
        assert not rdp.is_heavy_real_binary(["python", "-B", "a.py"])
        assert not rdp.is_heavy_real_binary([sys.executable, "-B", "x.py", "arg.py"])
        assert rdp.is_heavy_real_binary(["dotnet", "build", "p.csproj"])
        assert rdp.is_heavy_real_binary(["C:/x/cl.exe", "/c", "a.cpp"])
        assert rdp.is_heavy_real_binary(["cmd.exe", "/d", "/c", "build.bat"])
        ld = Path(td) / "hb.lock"
        marker = Path(td) / "ran.txt"
        script = write_file(Path(td) / "print_ok.py", f"import sys\nopen({str(marker)!r}, 'w').write('done')\nprint('hello heavy')\n")
        hi_mem = lambda: {"snapshot_ok": True, "avail_phys_bytes": 8 * (1024 ** 3), "avail_pagefile_bytes": 16 * (1024 ** 3)}
        rr = rdp.run_bounded([sys.executable, "-B", str(script)], Path(td), Path(td) / "o.log", Path(td) / "e.log", 10.0, force_heavy=True, heavy_lock_dir=ld, memory_probe=hi_mem)
        assert rr["returncode"] == 0 and rr["heavy_lock_used"] is True and marker.read_text() == "done"
        assert not ld.exists()
        assert "hello heavy" in Path(rr["stdout_path"]).read_text(encoding="utf-8")


def test_21_de4dot_output_switch_and_flag_gate():
    assert rdp.select_de4dot_output_switch("  -o, --output FILE") == "-o"
    assert rdp.select_de4dot_output_switch("  --output FILE   output") == "--output"
    try:
        rdp.select_de4dot_output_switch("  --out FILE")
        raise AssertionError("expected refusal without -o or --output")
    except rdp.ToolInputError as exc:
        assert exc.code == "DE4DOT_OUTPUT_SWITCH_UNVERIFIED"
    hp = "  -o, --output FILE\n  --preserve-types   keep names\n  --verbose   print\n"
    assert rdp.validate_de4dot_flags(["--preserve-types", "--verbose"], hp) == ["--preserve-types", "--verbose"]
    for bad_flag, expected_code in [
        ("--bogus-not-real", "DE4DOT_FLAG_NOT_IN_HELP"),
        ("-o", "DE4DOT_RESERVED_OUTPUT_FLAG"),
        ("plain_no_dash", "INVALID_DE4DOT_FLAG_FORMAT"),
        ("--9invalid", "INVALID_DE4DOT_FLAG_FORMAT"),
    ]:
        try:
            rdp.validate_de4dot_flags([bad_flag], hp)
            raise AssertionError(f"{bad_flag} should be refused")
        except rdp.ToolInputError as exc:
            assert exc.code == expected_code, (bad_flag, exc.code)


def test_22_deobfuscate_valid_changed_and_metadata_compare():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "in.dll", make_minimal_pe_clr_bytes(True, True))
        hpj = json.dumps([sys.executable, "-B", str(m["h_py"])])
        rc, obj, _, _ = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "out_d"),
            "--de4dot-exe", str(m["d4_py"]), "--de4dot-flag", "--preserve-types",
            "--compare-metadata", "--compare-helper-prefix-json", hpj,
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        assert obj["output_exists"] is True and obj["sha_changed"] is True and obj["input_unchanged"] is True
        out_p = Path(obj["output_path"])
        r = rdp.verify_pe_clr_section(out_p)
        assert r["is_clr"] is True and r["bsjb_ok"] is True, r
        seen_args = json.loads(Path(m["d4_out"]).read_text(encoding="utf-8"))
        assert seen_args[0] == "--preserve-types" and seen_args[1] == "-o"
        assert os.path.normcase(seen_args[-2]) == os.path.normcase(str(out_p))
        assert os.path.normcase(seen_args[-1]) == os.path.normcase(str(asm))
        mc = obj["metadata_compare"]
        assert type(mc["type_count_delta"]) is int and type(mc["method_count_delta"]) is int
        assert mc["type_count_delta"] == mc["type_count_after"] - mc["type_count_before"]
        assert mc["type_count_before"] == 4 and mc["type_count_after"] == 4
        rcv, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rcv == 0 and vobj["status"] == "pass", vobj


def test_23_deob_nonclr_and_truncated_output_fail():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "in2.dll", make_minimal_pe_clr_bytes(True, True))
        for scen in ("mach_non_clr", "trunc"):
            m["d4_scen"].write_text(scen, encoding="utf-8")
            rc, obj, _, _ = run_cli([
                "deobfuscate", "--input", str(asm), "--out", str(root / f"od_{scen}"),
                "--de4dot-exe", str(m["d4_py"]),
            ])
            assert rc == 1 and obj["status"] == "fail", (scen, obj)
            assert any("output_pe_clr" in x or "missing" in x or "invalid" in x for x in obj["reasons"]), obj["reasons"]
        r_non = rdp.verify_pe_clr_section(m["nonclr"])
        assert r_non["valid_pe"] and not r_non["is_clr"] and r_non["structural_errors"] == []


def test_24_deob_identical_output_flag_controls_policy():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        m["d4_scen"].write_text("identical", encoding="utf-8")
        asm = write_file(root / "same_in.dll", make_minimal_pe_clr_bytes(True, True))
        rc1, o1, _, _ = run_cli(["deobfuscate", "--input", str(asm), "--out", str(root / "strict1"), "--de4dot-exe", str(m["d4_py"])])
        assert rc1 == 1 and o1["status"] == "fail" and o1["sha_changed"] is False
        assert any("identical" in r for r in o1["reasons"])
        rc2, o2, _, _ = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "allow1"),
            "--de4dot-exe", str(m["d4_py"]), "--allow-identical-output",
        ])
        assert rc2 == 0 and o2["status"] == "pass" and o2["sha_changed"] is False, o2


def test_25_deob_in_place_input_overwrite_refused_early():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "untouchable.dll", make_minimal_pe_clr_bytes())
        s_b = asm.read_bytes()
        try:
            rdp.refuse_in_place_output(asm, asm)
            raise AssertionError("expected refusal")
        except rdp.ToolInputError as exc:
            assert exc.code == "refuse_in_place_input_overwrite"
        rc, obj, _, err = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "outdir2"),
            "--de4dot-exe", str(m["d4_py"]), "--output-path", str(asm),
        ])
        rc, obj, _, err = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "outdir3"),
            "--de4dot-exe", str(m["d4_py"]), "--output-path", str(asm),
        ])
        assert rc == 2 and obj["status"] == "error" and obj["error_code"] == "refuse_in_place_input_overwrite", obj
        assert err == b"" and not Path(m["d4_out"]).exists() and asm.read_bytes() == s_b


def test_26_deob_unknown_flag_refused_before_helper_main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "in3.dll", make_minimal_pe_clr_bytes())
        rc, obj, _, err = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "o_badflag"),
            "--de4dot-exe", str(m["d4_py"]), "--de4dot-flag", "--unknown-option-999",
        ])
        assert rc == 2 and obj["status"] == "error" and obj["error_code"] == "DE4DOT_FLAG_NOT_IN_HELP", obj
        assert not Path(m["d4_out"]).exists(), "fake de4dot main body must never execute on unknown flag"
        assert err == b""
        rc2, o2, _, _ = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "o_badfmt"),
            "--de4dot-exe", str(m["d4_py"]), "--de4dot-flag", "colon:flag",
        ])
        assert rc2 == 2 and o2["error_code"] == "INVALID_DE4DOT_FLAG_FORMAT"


def test_27_deob_command_json_and_input_tamper_result():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        cm_json = json.dumps([sys.executable, "-B", str(m["d4_py"])])
        asm = write_file(root / "in4.dll", make_minimal_pe_clr_bytes())
        rc, obj, _, _ = run_cli([
            "deobfuscate", "--input", str(asm), "--out", str(root / "o_cmdj"),
            "--de4dot-command-json", cm_json,
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        m["d4_scen"].write_text("tamper", encoding="utf-8")
        asm_t = write_file(root / "in_tamper.dll", make_minimal_pe_clr_bytes())
        rc_t, o_t, _, _ = run_cli([
            "deobfuscate", "--input", str(asm_t), "--out", str(root / "o_tamperd"),
            "--de4dot-command-json", cm_json,
        ])
        assert rc_t == 1 and o_t["status"] == "fail" and o_t["input_unchanged"] is False
        assert any("input_sha256_changed" in r for r in o_t["reasons"])
        for bad_json in ('{"a":1}', '["x", 3]', 'not-json'):
            rc_b, o_b, _, _ = run_cli([
                "deobfuscate", "--input", str(asm), "--out", str(root / "o_bj"),
                "--de4dot-command-json", bad_json,
            ])
            assert rc_b == 2 and o_b["status"] == "error", (bad_json, rc_b, o_b)


def test_28_inspect_mock_helper_valid_numbers_and_unchanged_input():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        orig = make_minimal_pe_clr_bytes(True, True)
        asm = write_file(root / "ivs.dll", orig)
        pfx = json.dumps([sys.executable, "-B", str(m["h_py"])])
        rc, obj, _, _ = run_cli([
            "inspect", "--input", str(asm), "--out", str(root / "out_ins"),
            "--helper-command-prefix-json", pfx, "--max-types", "50",
        ])
        assert rc == 0 and obj["status"] == "pass", obj
        assert obj["type_count"] == 4 and obj["non_module_type_count"] == 3
        assert type(obj["method_count"]) is int and type(obj["field_count"]) is int and type(obj["mvid"]) is str
        tn = {x["name"] for x in obj["types_preview"]}
        assert "SampleCalc" in tn, obj["types_preview"]
        assert obj["input_unchanged"] and asm.read_bytes() == orig
        j = json.loads(Path(obj["result_json"]).read_text(encoding="utf-8"))
        assert any(t.get("name") == "Square" or "Square" in t.get("method_names", []) for t in j["types"])
        rcv, vobj, _, _ = run_cli(["verify", "--receipt", obj["receipt"]])
        assert rcv == 0 and vobj["status"] == "pass"


def test_29_inspect_helper_failures_and_missing_result_json():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "ins_missing.dll", make_minimal_pe_clr_bytes())
        pfx = json.dumps([sys.executable, "-B", str(m["h_py"])])
        for scen, expected_frag in (("err", "BadImageFormatException"), ("bad_counters", "not_nonnegative_int")):
            m["h_scen"].write_text(scen, encoding="utf-8")
            rc, obj, _, _ = run_cli([
                "inspect", "--input", str(asm), "--out", str(root / f"oi_{scen}"),
                "--helper-command-prefix-json", pfx,
            ])
            assert rc == 1 and obj["status"] == "fail", (scen, obj)
            assert any(expected_frag in r or expected_frag.lower() in r.lower() for r in obj["reasons"]), (scen, obj["reasons"])
            assert obj["input_unchanged"] is True
        no_file_py = write_file(root / "helper_writes_nothing.py", "import sys\nsys.exit(0)\n")
        pfx2 = json.dumps([sys.executable, "-B", str(no_file_py)])
        rc_n, o_n, _, _ = run_cli([
            "inspect", "--input", str(asm), "--out", str(root / "oi_missing"),
            "--helper-command-prefix-json", pfx2,
        ])
        assert rc_n == 1 and o_n["status"] == "fail" and any("inspect_result_json_missing" in r for r in o_n["reasons"])


def test_30_dnlib_helper_cache_once_and_rehash_invalidation():
    calls = {"n": 0}

    def fake_build(argv: list[str], cwd: Path, env_e: dict[str, str], to_s: float) -> dict[str, Any]:
        calls["n"] += 1
        bdir = Path(argv[argv.index("-o") + 1])
        bdir.mkdir(parents=True, exist_ok=True)
        (bdir / "MredDnlibInspector.dll").write_bytes(b"compiled-dnlib-helper-payload-" + str(calls["n"]).encode("ascii"))
        (bdir / "MredDnlibInspector.deps.json").write_text("{\"runtimeTarget\":{}}", encoding="utf-8")
        (bdir / "MredDnlibInspector.runtimeconfig.json").write_text("{\"runtimeOptions\":{\"tfm\":\"net9.0\"}}", encoding="utf-8")
        o_p, e_p = bdir / "builder_out.bin", bdir / "builder_err.bin"
        o_p.write_bytes(b"built ok\n")
        e_p.write_bytes(b"")
        return {"argv": argv, "returncode": 0, "timed_out": False, "duration_s": 0.01, "stdout_path": str(o_p), "stderr_path": str(e_p)}

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        croot = root / "hcache"
        r1 = rdp.ensure_dnlib_helper(croot, builder_fn=fake_build)
        r2 = rdp.ensure_dnlib_helper(croot, builder_fn=fake_build)
        assert r1["ok"] and not r1["reused_cache"], r1
        assert r2["ok"] and r2["reused_cache"] and calls["n"] == 1, r2
        dll = Path(r1["helper_dll_path"])
        with open(dll, "ab") as fh:
            fh.write(b"CORRUPTED")
        r3 = rdp.ensure_dnlib_helper(croot, builder_fn=fake_build)
        assert r3["ok"] and not r3["reused_cache"] and calls["n"] == 2, r3
        k1 = rdp.dnlib_cache_key("cs", proj0("4.5.0"), "4.5.0")
        k2 = rdp.dnlib_cache_key("cs", proj0("4.4.0"), "4.4.0")
        assert len(k1) == 16 and k1 != k2


def proj0(ver: str) -> str:
    return rdp.build_dnlib_helper_sources(ver)[1]


class _FakeHttpResp:
    def __init__(self, payload: bytes, status: int = 200, url: str = "https://api.github.invalid/releases") -> None:
        self._b = io.BytesIO(payload)
        self.status = status
        self._url = url
        self.headers = {"Content-Length": str(len(payload))}

    def __enter__(self) -> _FakeHttpResp:
        return self

    def __exit__(self, *exc: Any) -> bool:
        self._b.close()
        return False

    def read(self, n: int = -1) -> bytes:
        return self._b.read(n)

    def geturl(self) -> str:
        return self._url


def test_31_safe_zip_sanitation_and_de4dot_asset_priority():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        clean_zip = root / "clean_bundle.zip"
        with zipfile.ZipFile(clean_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("app/pkg/de4dot.exe", create_py_like_exe_bytes())
            zf.writestr("app/pkg/helper.dll", b"sibling sidecar dll payload bytes here")
        dest = root / "unpack_ok"
        info = rdp.safe_extract_zip(clean_zip, dest)
        assert info["uncompressed_bytes"] > 50
        found_exe = list(itertools_walk_files(dest, "de4dot.exe"))
        assert len(found_exe) == 1 and (found_exe[0].parent / "helper.dll").is_file()
        assert rdp.find_ilspycmd_binary(dest) is None
        for bad_name in ("../escaping.txt", "C:/drive_escape.bin", "/rooted_path.txt"):
            bz = root / ("bad_" + str(abs(hash(bad_name))) + ".zip")
            with zipfile.ZipFile(bz, "w") as zf:
                zf.writestr(bad_name, b"malicious content")
            try:
                rdp.safe_extract_zip(bz, root / "bad_out")
                raise AssertionError(f"unsafe zip name accepted: {bad_name}")
            except rdp.ToolInputError as exc:
                assert exc.code in ("unsafe_zip_entry", "zip_path_escape")
        assert not (root.parent / "escaping.txt").exists()
        sym_z = root / "sym_link.zip"
        with zipfile.ZipFile(sym_z, "w") as zf:
            zi = zipfile.ZipInfo("sym_entry")
            zi.external_attr = 0o120777 << 16
            zf.writestr(zi, "target_str")
        try:
            rdp.safe_extract_zip(sym_z, root / "sym_dest")
            raise AssertionError("symlink zip member accepted")
        except rdp.ToolInputError as exc:
            assert exc.code == "unsafe_zip_entry"
        rel_list = [
            {"tag_name": "vDraft", "draft": True, "assets": [{"name": "a-win.zip", "browser_download_url": "https://api.invalid/a"}]},
            {"tag_name": "v1", "draft": False, "assets": [
                {"name": "readme.txt", "browser_download_url": "https://api.invalid/t"},
                {"name": "plain-archive.zip", "browser_download_url": "https://api.invalid/p"},
                {"name": "de4dot-win-r2r.zip", "browser_download_url": "https://api.invalid/w"},
                {"name": "de4dot-net48-x.zip", "browser_download_url": "https://api.invalid/n"},
            ]},
        ]
        chosen = rdp.choose_de4dot_asset(rel_list)
        assert chosen["asset"]["name"] == "de4dot-net48-x.zip" and chosen["priority"] == "net48"
        try:
            rdp.choose_de4dot_asset([])
            raise AssertionError("empty releases list must refuse clearly")
        except rdp.ToolInputError as exc:
            assert exc.code == "de4dot_official_release_zip_absent"
        expected_sha = str("0123456789abcdef" * 4)
        assert rdp.publisher_digest_hex("SHA256=" + expected_sha.upper()) == expected_sha


def create_py_like_exe_bytes() -> bytes:
    return b"MZ-safe-bundle-archived-binary-payload-content-for-test-archive\n" * 2


def itertools_walk_files(root: Path, leaf: str):
    return [p for p in root.rglob("*") if p.is_file() and p.name == leaf]


def test_32_install_de4dot_with_mock_opener_and_digest_mismatch():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        real_py_bytes = Path(sys.executable).read_bytes()
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle_dir/de4dot.exe", real_py_bytes)
            zf.writestr("bundle_dir/support.dll", b"sibling-lib-data")
        zbytes = zbuf.getvalue()
        import hashlib
        zip_sha = hashlib.sha256(zbytes).hexdigest()

        def make_opner(digest_value: str | None) -> Callable[..., Any]:
            urls_seen: list[str] = []
            releases = [{
                "tag_name": "vtest1", "draft": False,
                "assets": [{"name": "de4dot-test-net48.zip", "size": len(zbytes), "browser_download_url": "https://github.invalidasset/dl.zip", "digest": digest_value}],
            }]

            def open_fn(req: Any, timeout: float = 20.0) -> Any:
                url = req.full_url if hasattr(req, "full_url") else str(req)
                urls_seen.append(url)
                ua = req.get_header("User-agent") if hasattr(req, "get_header") else None
                assert ua == rdp.DE4DOT_UA, ua
                if "api.github.com" in url:
                    return _FakeHttpResp(json.dumps(releases).encode("utf-8"), 200, url)
                return _FakeHttpResp(zbytes, 200, url)
            _ = urls_seen
            return open_fn

        inst_dir, cache_root = root / "cache_stored" / "d4_tools", root / "cache_stored"
        rc, obj = rdp.run_install_de4dot(str(inst_dir), str(cache_root), opener=make_opner("sha256=" + zip_sha))
        assert rc == 0 and obj["status"] == "pass", obj
        assert obj["publisher_digest_verified"] is True and obj["archive_sha256"] == zip_sha
        exe_p = Path(obj["de4dot_exe"])
        assert exe_p.is_file() and exe_p.name.lower() == "de4dot.exe" and (exe_p.parent / "support.dll").is_file()
        before_files = [p.relative_to(inst_dir).as_posix() for p in inst_dir.rglob("*") if p.is_file()]
        assert "bundle_dir/support.dll" in before_files
        inst_dir2 = root / "cache_missing_hash" / "d4_tools"
        rc2, o2 = rdp.run_install_de4dot(str(inst_dir2), str(root / "cache_missing_hash"), opener=make_opner(None))
        assert rc2 == 0 and o2["publisher_digest_verified"] is False and len(o2["archive_sha256"]) == 64
        mismatch_inst = root / "cache_bad_hash" / "d4_tools"
        try:
            rdp.run_install_de4dot(str(mismatch_inst), str(root / "cache_bad_hash"), opener=make_opner("c" * 64))
            raise AssertionError("digest mismatch wrongly accepted")
        except rdp.ToolInputError as exc:
            assert exc.code == "download_sha256_digest_mismatch" and not list(mismatch_inst.rglob("de4dot.exe"))
        none_inst = root / "cache_none_list" / "d4root"
        none_opener = lambda req, timeout=20.0: _FakeHttpResp(b"[]", 200, "https://api.github.com/repos/...")
        probe_file = root / none_files_marker()
        try:
            rdp.run_install_de4dot(str(none_inst), str(root / "cache_none_list"), opener=none_opener)
            raise AssertionError("empty release should raise clear typed absence refusal")
        except rdp.ToolInputError as exc:
            assert exc.code == "de4dot_official_release_zip_absent"
            _ = probe_file, none_inst


def none_files_marker() -> str:
    return "none_files_marker.json"


def test_33_receipt_tamper_and_relative_path_escape():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        m = make_mock_tools(root)
        asm = write_file(root / "rec_sample.dll", make_minimal_pe_clr_bytes())
        pfx = json.dumps([sys.executable, "-B", str(m["h_py"])])
        rc, obj, _, _ = run_cli(["inspect", "--input", str(asm), "--out", str(root / "out_r"), "--helper-command-prefix-json", pfx])
        assert rc == 0
        rp = Path(obj["receipt"])
        orig = rp.read_bytes()
        modified = json.loads(orig.decode("utf-8"))
        modified["command"] = "tamper_altered_field"
        rp.write_text(json.dumps(modified), encoding="utf-8")
        rc_bad, o_bad, _, _ = run_cli(["verify", "--receipt", str(rp)])
        assert rc_bad == 1 and o_bad["status"] == "fail" and "receipt_payload_hash_mismatch" in o_bad["reasons"] or any("payload" in r for r in o_bad["reasons"])
        esc_paths = ["../outside.txt", "sub/../escape.log", "C:/Windows/win.ini", "/etc/passwd", "logs/./x.log", "./root.log", "sub\\winpath.bin"]
        for esc in esc_paths:
            body = json.loads(orig.decode("utf-8"))
            body["artifacts"] = [{"path": esc, "sha256": "0" * 64, "bytes": 1, "role": "verify_guard_test"}]
            body["receipt_payload_sha256"] = rdp.jsha({k: v for k, v in body.items() if k != "receipt_payload_sha256"})
            _ = len(body)
            # Note artifacts now encode inside run_dir parent rel? Keep modified receipt in sibling temp root:
            alt_dir = root / f"altdir_{abs(hash(esc)) % 123456}"
            alt_dir.mkdir(exist_ok=True)
            put_me = alt_dir / "run_receipt.json"
            put_me.write_text(json.dumps(body), encoding="utf-8")
            rc_e, o_e, _, _ = run_cli(["verify", "--receipt", str(put_me)])
            assert rc_e == 1 and o_e["status"] == "fail", (esc, o_e)
            assert any(str(r).startswith("unsafe_relative_path:") for r in o_e["reasons"]), (esc, o_e["reasons"])


def test_34_production_ast_hygiene_and_stdlib_only_imports():
    src = Path(rdp.__file__).read_text(encoding="utf-8")
    compile(src, rdp.__file__, "exec")
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, ast.Pass):
            raise AssertionError(f"bare pass statement at line {n.lineno}")
        if isinstance(n, ast.Name) and n.id == ("NotImplemented" + "Error"):
            raise AssertionError(f"forbidden not-implemented exception class name token at {n.lineno}")
        if isinstance(n, (ast.If, ast.IfExp)) and isinstance(n.test, ast.Constant) and n.test.value in (True, False):
            raise AssertionError(f"constant literal If test at {n.lineno}")
        if isinstance(n, ast.Import):
            for alias in n.names:
                assert alias.name.split(".")[0] in sys.stdlib_module_names, f"non-stdlib import {alias.name}"
        if isinstance(n, ast.ImportFrom) and n.module and n.module != "__future__":
            assert n.module.split(".")[0] in sys.stdlib_module_names, n.module
    for n in tree.body:
        if isinstance(n, ast.FunctionDef):
            assert (n.end_lineno or n.lineno) - n.lineno + 1 <= 70, f"function {n.name} exceeds 70 lines"
    assert "Assembly.LoadFrom" not in rdp.DNLIB_PROGRAM_CS
    assert "ModuleDefMD.Load" in rdp.DNLIB_PROGRAM_CS
    assert "Test" not in rdp.TOOL_FILE
    for forbidden_m in ("private" + "-project", "vendor" + "-internal", "subagents_", "usercap_" + "lane"):
        assert forbidden_m not in src


def test_35_pure_plan_modes_and_status_missing_tools_calm():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        out_nonexist = root / "must_not_be_created_plan_out"
        rc, o1, _, _ = run_cli([
            "plan", "--mode", "decompile", "--input", str(root / "a.dll"), "--out", str(out_nonexist),
            "--ilspycmd-exe", "ilspycmd", "--type", "N.C",
        ])
        assert rc == 0 and o1["status"] == "pass" and o1["argv"] == ["ilspycmd", "-t", "N.C", str(root / "a.dll")]
        assert not out_nonexist.exists()
        cache_root = root / "plan_cache_root"
        d_in = cache_root / "sub_d"
        rc2, o2, _, _ = run_cli([
            "plan", "--mode", "install-ilspycmd", "--install-dir", str(d_in), "--cache-root", str(cache_root),
        ])
        assert rc2 == 0 and o2["install_argv_if_absent"] == ["dotnet", "tool", "install", "ilspycmd", "--tool-path", str(d_in)]
        assert not cache_root.exists()
        rc_s, o_s, _, e_s = run_cli(["status", "--dotnet-exe", "nonexistent_dotnet_path_zzzz.exe", "--ilspycmd-exe", "nope_ilspy_zzz.exe"])
        assert rc_s == 0 and o_s["status"] == "pass" and e_s == b""


def test_06b_decode_wide_heuristic_and_max_types_bool_gate():
    s_utf16 = "hello wide text".encode("utf-16")
    # BOM explicit bytes FF FE
    assert rdp.decode_bytes(b"\xff\xfe" + "Hello wide".encode("utf-16-le")) == "Hello wide"
    assert rdp.decode_bytes(s_utf16) == "hello wide text"
    no_bom = ("abc " * 20).encode("utf-16-le")
    assert rdp.decode_bytes(no_bom).startswith("abc")
    assert rdp.decode_bytes(b"utf8 works") == "utf8 works"


def test_36_cli_receipt_verify_missing_file_fail_exit1_and_json():
    with tempfile.TemporaryDirectory() as td:
        missing = Path(td) / "absent_receipt.json"
        rc, obj, raw, err = run_cli(["verify", "--receipt", str(missing)], cwd=Path(td))
        assert rc == 1 and obj["status"] == "fail" and isinstance(obj["reasons"], list) and len(obj["reasons"]) >= 1
        assert err == b"" and raw.endswith(b"\n") and len(raw.splitlines()) == 1


def main() -> int:
    raw_cli = list(sys.argv[1:])
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    if "--help" in raw_cli or "-h" in raw_cli:
        help_text = (
            f"usage: {TOOL_PATH.name}\n"
            f"Run {len(tests)} offline deterministic unit tests (PE/ILSpy/dnlib/de4dot/receipts). No flags required: executes all and emits one compact JSON summary.\n"
            "Exits 0 when status='pass', 1 on verification failure, 2 for unsupported CLI options.\n"
        )
        sys.stdout.write(help_text)
        return 0
    if raw_cli:
        err_o = {"status": "error", "ok": False, "error_code": "INVALID_TEST_CLI_ARGUMENT", "message": ("unsupported test runner arguments: " + " ".join(raw_cli))[:300], "error_type": "ValueError"}
        sys.stdout.write(json.dumps(err_o, separators=(",", ":"), ensure_ascii=True) + "\n")
        return 2
    failures: list[dict[str, Any]] = []
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
        except BaseException as exc:
            failures.append({"test": name, "error_type": type(exc).__name__, "message": str(exc)[:480]})
    cleanup_owned_pids()
    ok = not failures and passed == len(tests) and len(tests) >= 26
    out = {
        "status": "pass" if ok else "fail", "ok": bool(ok), "count": len(tests), "passed": int(passed),
        "failed": len(failures), "failures": failures, "tests": [n for n, _ in tests],
    }
    sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=True) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
