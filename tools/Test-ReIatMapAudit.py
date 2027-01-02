#!/usr/bin/env python3
"""Deterministic offline tests for ReIatMapAudit.py.

Fixtures are all synthetic: synthetic `<hex_slot> <dll> <proc>` map strings, mock EAT dictionaries,
synthetic PE32/PE32+ export-table byte images built with `struct`, synthetic group ranges and
zero-terminator slot lists, and synthetic call-site instruction/immediate/handle-context JSON.
No VM, debugger, dump, live process, or target binary is referenced or touched.
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import ReIatMapAudit as iat  # noqa: E402

CLI = TOOLS_DIR / "ReIatMapAudit.py"

MOCK_EATS = {
    "kernel32.dll": [
        "CloseHandle", "CreateMutexW", "OpenMutexW", "CreateMutexExW",
        "ReleaseMutex", "lstrlenW",
        "CreateSemaphoreW", "OpenSemaphoreW", "CreateSemaphoreExW", "ReleaseSemaphore",
        "InitializeConditionVariable", "InitializeCriticalSection", "InitializeSRWLock",
        "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
        "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive", "SleepConditionVariableCS",
        "VirtualAlloc", "VirtualFree",
    ],
    "ntdll.dll": ["NtAllocateVirtualMemory", "NtQueryVirtualMemory", "RtlInitUnicodeString"],
}


def codes(res: dict) -> set[str]:
    return {f["code"] for f in res["findings"]}


def sev_for(res: dict, code: str) -> list[str]:
    return sorted(f["severity"] for f in res["findings"] if f["code"] == code)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(CLI), *args], text=True, capture_output=True, timeout=30)


def write_eat_json(path: Path, mapping: dict | None = None) -> Path:
    path.write_text(json.dumps(mapping if mapping is not None else MOCK_EATS), encoding="utf-8")
    return path


def make_synthetic_pe(exports: list[str], forwarders: dict[str, str] | None = None, *, pe_plus: bool = True) -> bytes:
    """Build a minimal PE32 or PE32+ image with 1 section and valid EAT name/ordinal/forwarder tables."""
    forwarders = forwarders or {}
    names = list(exports)
    n_names = len(names)
    assert n_names <= 40, "fixture builder sized for <=40 exports"
    n_funcs = n_names + 1
    opt_size = 0xF0 if pe_plus else 0xE0
    lfanew = 0x80
    coff = lfanew + 4
    opt = coff + 20
    sec_off = opt + opt_size

    vaddr = 0x1000
    rawptr = 0x400
    rawsize = 0x2000
    vsize = 0x2000
    total_size = rawptr + rawsize
    buf = bytearray(total_size)
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, lfanew)
    buf[lfanew:lfanew + 4] = b"PE\0\0"
    machine = 0x8664 if pe_plus else 0x14C
    struct.pack_into("<HHIIIHH", buf, coff, machine, 1, 0, 0, 0, opt_size, 0x2102)
    struct.pack_into("<H", buf, opt, 0x20B if pe_plus else 0x10B)
    dd_off = opt + (0x70 if pe_plus else 0x60)
    eat_rva = 0x1000
    eat_size = 0x1000  # EAT range [0x1000, 0x2000): strings live within it, code RVAs at 0x8000+ outside
    struct.pack_into("<II", buf, dd_off, eat_rva, eat_size)

    def rel_to_file(rel_off: int) -> int:
        return rawptr + rel_off

    def put_bytes_rel(rel_off: int, raw: bytes) -> None:
        off = rel_to_file(rel_off)
        buf[off:off + len(raw)] = raw

    # Section header (IMAGE_SECTION_HEADER = 40 bytes; serialise fields explicitly by offset).
    name_bytes = b".rdata\0\0"
    assert len(name_bytes) <= 8
    buf[sec_off:sec_off + 8] = name_bytes
    struct.pack_into("<IIIII", buf, sec_off + 8, vsize, vaddr, rawsize, rawptr, 0)
    # Fields +24 PointerToRelocations=0, +28 PointerToLinenumbers=0, +32/+34 0 (zero-init buffer already 0).
    struct.pack_into("<I", buf, sec_off + 36, 0x40000040)

    aof_rel = 0x40    # RVA 0x1040: ordinal export addresses
    aon_rel = 0x200   # RVA 0x1200: name pointer array
    ord_rel = 0x400   # RVA 0x1400: uint16 ordinal indices
    assert aof_rel + 4 * n_funcs < aon_rel
    assert aon_rel + 4 * n_names < ord_rel

    # DLL name string within export data
    cursor = 0x600
    dll_name_off = cursor
    put_bytes_rel(cursor, b"SynthExports.dll\0")
    cursor += len(b"SynthExports.dll\0")

    ordinals_u16: list[int] = []
    name_ptrs_u32: list[int] = []
    func_ptrs_u32: list[int] = [0x8000]  # ordinal-index-0 reserved offset slot (local_ord == index)

    for idx, exp in enumerate(names, start=1):
        str_off = cursor
        raw_s = exp.encode("ascii") + b"\0"
        put_bytes_rel(cursor, raw_s)
        cursor += len(raw_s)
        name_ptrs_u32.append(eat_rva + str_off)
        ordinals_u16.append(idx)
        if exp in forwarders:
            fwd_bytes = forwarders[exp].encode("ascii") + b"\0"
            # Dedicated forwarder string area starting at 0xB00 (inside EAT range, no name overlap).
            fwd_off = 0xB00 + (idx - 1) * 0x40
            put_bytes_rel(fwd_off, fwd_bytes)
            func_ptrs_u32.append(eat_rva + fwd_off)
        else:
            func_ptrs_u32.append(0x8000 + idx * 0x10)  # normal function RVA, outside EAT range

    assert cursor < 0xB00, f"name strings overflowed dedicated forwarder region: {cursor:#x}"

    struct.pack_into(
        "<IIHHIIIIIII",
        buf,
        rel_to_file(0),
        0, 0, 0, 0, eat_rva + dll_name_off, 1, n_funcs, n_names,
        eat_rva + aof_rel, eat_rva + aon_rel, eat_rva + ord_rel,
    )
    for i, fp in enumerate(func_ptrs_u32):
        struct.pack_into("<I", buf, rel_to_file(aof_rel + i * 4), fp)
    for i, np in enumerate(name_ptrs_u32):
        struct.pack_into("<I", buf, rel_to_file(aon_rel + i * 4), np)
    for i, lo in enumerate(ordinals_u16):
        struct.pack_into("<H", buf, rel_to_file(ord_rel + i * 2), lo)
    return bytes(buf)




# ---------------------------------------------------------------------------
# Test implementations
# ---------------------------------------------------------------------------

def test_eat_checks_clean_and_missing_and_case_and_overrides() -> None:
    clean_map = "\n".join([
        "# synthetic clean map",
        "0x700000 kernel32.dll InitializeConditionVariable",
        "0x700008 kernel32.dll lstrlenW",
        "0x700010 kernel32.dll __imp_CloseHandle",
    ]) + "\n"
    r_clean = iat.audit_private_iat(map_text=clean_map, eat_map=MOCK_EATS)
    # CloseHandle is exported (in MOCK_EATS), only info advisory should follow; errors/clean must be 0:
    assert r_clean["status"] == "pass" and r_clean["summary"]["errors"] == 0, r_clean
    assert r_clean["summary"]["eat_checked"] == 3 and r_clean["summary"]["eat_ok"] == 3

    r_missing = iat.audit_private_iat(map_text="0x7000 kernel32.dll OpenMutexWW\n", eat_map=MOCK_EATS)
    assert r_missing["status"] == "fail" and r_missing["summary"]["errors"] == 1
    assert "eat_missing_proc" in codes(r_missing)
    miss_f = next(f for f in r_missing["findings"] if f["code"] == "eat_missing_proc")
    assert "OpenMutexW" in miss_f.get("suggestions", []), miss_f

    r_case = iat.audit_private_iat(map_text="0x7000 kernel32.dll closehandle\n", eat_map=MOCK_EATS)
    assert "eat_case_mismatch" in codes(r_case) and r_case["status"] == "fail"
    assert sev_for(r_case, "eat_case_mismatch") == ["error"]
    assert "case-sensitive" in r_case["findings"][ [i for i,f in enumerate(r_case["findings"]) if f["code"]=="eat_case_mismatch" ][0] ]["message"]

    # Map without supplied EAT source -> warning eat_unavailable, NOT unflagged pass and not hard failure
    r_no_eat = iat.audit_private_iat(map_text="0x7000 kernel32.dll OpenMutexW\n")
    assert "eat_unavailable" in codes(r_no_eat) and r_no_eat["summary"]["eat_checked"] == 0
    assert r_no_eat["status"] == "pass"  # warnings do not turn exit nonzero

    # Mock EAT overrides take precedence over host System32 even for kernel32.dll (proves hermetic mock lookup):
    r_override_precedence = iat.audit_private_iat(
        map_text="0x7000 kernel32.dll CloseHandle\n",
        eat_map={"kernel32.dll": ["OnlyFakeProc"]},
        use_system32=True,
    )
    assert "eat_missing_proc" in codes(r_override_precedence) and r_override_precedence["summary"]["eat_checked"] == 1


def os_pathname_win_system32_kernel32() -> str:
    return r"C:\Windows\System32\kernel32.dll"


def test_synthetic_pe_parser_and_dll_dir_end_to_end() -> None:
    exports = ["CloseHandleW_test", "OpenMutexW_test", "CloseHandle", "OpenSemaphoreW"]
    forwarders = {"CloseHandle": "KERNELBASE.FwdCloseHandle"}  # forwarder string inside EAT range tested
    for pe_plus in (True, False):
        blob = make_synthetic_pe(["CloseHandle", "OpenSemaphoreW", "CreateMutexW", "ForwardedFn"], {"ForwardedFn": "APISET.RealForwarded"}, pe_plus=pe_plus)
        parsed = iat.parse_pe_exports_bytes(blob)
        assert parsed["pe_plus"] is pe_plus
        exp_set = set(parsed["exports"])
        assert exp_set == {"CloseHandle", "OpenSemaphoreW", "CreateMutexW", "ForwardedFn"}, (pe_plus, exp_set)
        assert parsed["forwarders"].get("ForwardedFn") == "APISET.RealForwarded", parsed["forwarders"]

    with tempfile.TemporaryDirectory(prefix="reiat-synthdll-") as td:
        tdir = Path(td)
        dll_path = tdir / "syntheticimports.dll"
        dll_path.write_bytes(make_synthetic_pe(["AlphaFunc", "BetaFunc", "GammaFunc"]))
        # Overrides must not be needed: auditor resolves via --dll-dir on built-in struct parser
        good_text = "0x9000 syntheticimports.dll AlphaFunc\n0x9008 syntheticimports.dll BetaFunc\n"
        bad_text = "0x9000 syntheticimports.dll MissingExportName\n"

        r_ok = iat.audit_private_iat(map_text=good_text, dll_dirs=[tdir])
        assert r_ok["status"] == "pass" and r_ok["summary"]["eat_checked"] == 2 and r_ok["summary"]["eat_missing"] == 0, r_ok

        r_bad = iat.audit_private_iat(map_text=bad_text, dll_dirs=[tdir])
        assert r_bad["status"] == "fail" and "eat_missing_proc" in codes(r_bad)

        # Also verify prefer_pefile=True fallback/interoperation returns exact same export set
        preferred = iat.get_pe_exports(dll_path, prefer_pefile=True)
        assert set(preferred["exports"]) == {"AlphaFunc", "BetaFunc", "GammaFunc"}
        assert preferred["source"] in ("pefile", "struct")


def test_optional_system32_smoke() -> None:
    sysk32 = Path(os_pathname_win_system32_kernel32())
    if not sysk32.is_file():
        return  # Explicitly optional per assignment; host auto-skips if kernel32.dll absent.
    res = iat.get_pe_exports(sysk32)  # default prefer_pefile=False exercises built-in struct parser
    names = set(res["exports"])
    required = {"CloseHandle", "CreateMutexW", "OpenMutexW", "OpenSemaphoreW", "InitializeCriticalSection", "InitializeSRWLock"}
    assert required.issubset(names), (sorted(required - names), len(names))
    assert isinstance(res["forwarders"], dict) and len(names) > 100


def test_group_ranges_and_strict_and_disjoint_split_and_zero_terminators() -> None:
    ttmp = tempfile.TemporaryDirectory(prefix="reiat-groups-")
    td = Path(ttmp.name)
    try:
        # Clean single-DLL group
        clean_map = "0x1000 kernel32.dll CloseHandle\n0x1008 kernel32.dll ReleaseMutex\n"
        groups = [{"id": "G0", "start": "0x1000", "end": "0x1010", "dll": "kernel32.dll"}]
        r_clean = iat.audit_private_iat(map_text=clean_map, eat_map=MOCK_EATS, groups=groups, strict_groups=True)
        assert r_clean["status"] == "pass" and "group_cross_dll" not in codes(r_clean), r_clean

        # Cross-DLL contention in the same group: warning by default (exit 0 via CLI), hard error under --strict-groups
        cross_map = "0x1000 kernel32.dll CloseHandle\n0x1008 ntdll.dll NtAllocateVirtualMemory\n"
        r_warn = iat.audit_private_iat(map_text=cross_map, eat_map=MOCK_EATS, groups=groups)
        assert "group_cross_dll" in codes(r_warn) and sev_for(r_warn, "group_cross_dll") == ["warning"]
        assert r_warn["summary"]["errors"] == 0

        r_strict = iat.audit_private_iat(map_text=cross_map, eat_map=MOCK_EATS, groups=groups, strict_groups=True)
        assert sev_for(r_strict, "group_cross_dll") == ["error"] and r_strict["status"] == "fail"

        mfile = td / "map.txt"
        mfile.write_text(cross_map, encoding="utf-8")
        gfile_json = td / "groups.json"
        gfile_json.write_text(json.dumps({"groups": groups}), encoding="utf-8")
        eat_file = write_eat_json(td / "eat.json")
        cli_warn = run_cli(str(mfile), "--groups", str(gfile_json), "--eat-json", str(eat_file), "--json")
        assert cli_warn.returncode == 0, (cli_warn.returncode, cli_warn.stdout, cli_warn.stderr)
        assert json.loads(cli_warn.stdout)["summary"]["errors"] == 0

        cli_strict = run_cli(str(mfile), "--groups", str(gfile_json), "--eat-json", str(eat_file), "--strict-groups", "--json")
        assert cli_strict.returncode == 1
        sj = json.loads(cli_strict.stdout)
        assert sj["status"] == "fail" and "group_cross_dll" in sj["summary"]["codes"]

        # Text group ranges file format <start_hex> <end_hex> [dll] also accepted:
        gfile_txt = td / "ranges.txt"
        gfile_txt.write_text("0x1000 0x1010 kernel32.dll\n", encoding="utf-8")
        cli_txtg = run_cli(str(mfile), "--groups", str(gfile_txt), "--eat-json", str(eat_file))
        assert cli_txtg.returncode == 0 and "group_cross_dll" in cli_txtg.stdout  # human text line printed, warning exits 0
        cli_txtg_strict = run_cli(str(mfile), "--groups", str(gfile_txt), "--eat-json", str(eat_file), "--strict-groups")
        assert cli_txtg_strict.returncode == 1 and "Summary:" in cli_txtg_strict.stdout

        # Same DLL split across disjoint non-adjacent groups -> ALWAYS warning even under --strict-groups:
        split_map = (
            "0x1000 kernel32.dll CloseHandle\n"
            "0x2000 ntdll.dll NtAllocateVirtualMemory\n"
            "0x3000 kernel32.dll OpenMutexW\n"
        )
        split_groups = [
            {"id": "GA", "start": "0x1000", "end": "0x1080"},
            {"id": "GB", "start": "0x2000", "end": "0x2080"},
            {"id": "GC", "start": "0x3000", "end": "0x3080"},
        ]
        r_split = iat.audit_private_iat(map_text=split_map, eat_map=MOCK_EATS, groups=split_groups, strict_groups=True)
        assert "dll_split_groups" in codes(r_split)
        assert sev_for(r_split, "dll_split_groups") == ["warning"]
        assert len(sev_for(r_split, "dll_split_groups")) >= 1 and "error" not in sev_for(r_split, "dll_split_groups")
        assert r_split["summary"]["errors"] == 0

        # Zero-terminator slot lists file:
        zfile = td / "zslots.txt"
        zfile.write_text("0x4000\n0x4008\n# comment\n0x0\n0x5000  trailing_cols_ignored\n0x5008\n0\n", encoding="utf-8")
        z_groups = iat.load_group_slots_file(zfile)
        assert len(z_groups) == 2 and z_groups[0]["slots"] == [0x4000, 0x4008] and z_groups[1]["slots"] == [0x5000, 0x5008], z_groups
        zmap = "0x4000 kernel32.dll CloseHandle\n0x4008 ntdll.dll NtAllocateVirtualMemory\n"
        zr = iat.audit_private_iat(map_text=zmap, eat_map=MOCK_EATS, groups=z_groups)
        assert "group_cross_dll" in codes(zr)
        cli_z = run_cli("--map-text", zmap, "--group-slots", str(zfile), "--eat-json", str(eat_file), "--strict-groups", "--json")
        assert cli_z.returncode == 1 and json.loads(cli_z.stdout)["summary"]["codes"].get("group_cross_dll", 0) >= 1
    finally:
        ttmp.cleanup()


def test_duplicates_preserved_and_slot_conflicts() -> None:
    # Conflict: same hex slot assigned different procedures -> hard error
    r_conf = iat.audit_private_iat(map_text="0x7100 kernel32.dll OpenMutexW\n0x7100 kernel32.dll OpenSemaphoreW\n", eat_map=MOCK_EATS)
    assert "duplicate_slot_conflict" in codes(r_conf) and r_conf["status"] == "fail"

    # Identical duplicate line -> warning duplicate_map_line, exit okay
    r_ident = iat.audit_private_iat(map_text="0x7100 kernel32.dll OpenMutexW\n0x7100 kernel32.dll OpenMutexW\n", eat_map=MOCK_EATS)
    assert "duplicate_map_line" in codes(r_ident) and r_ident["summary"]["errors"] == 0

    # Two REAL distinct slots mapped to same API proc -> multi_slot_same_proc warning, BOTH checked by EAT and neither dropped:
    two_slots = "0x7200 kernel32.dll CreateMutexW\n0x7300 kernel32.dll CreateMutexW\n"
    r_multi = iat.audit_private_iat(map_text=two_slots, eat_map=MOCK_EATS)
    assert "multi_slot_same_proc" in codes(r_multi)
    assert r_multi["summary"]["map_rows"] == 2 and r_multi["summary"]["unique_map_slots"] == 2
    assert r_multi["summary"]["eat_checked"] == 2 and r_multi["summary"]["eat_ok"] == 2, r_multi["summary"]
    assert r_multi["summary"]["errors"] == 0 and r_multi["status"] == "pass"


def test_context_access_mask_confusions_with_slot_and_instructions() -> None:
    # Map binds slot 0x6000 as OpenMutexW, callsite immediate setup moves 0x1F0003 (SEMAPHORE_ALL_ACCESS):
    map_am = "0x6000 kernel32.dll OpenMutexW\n0x6008 kernel32.dll OpenSemaphoreW\n0x6010 kernel32.dll CreateMutexW\n0x6018 kernel32.dll CreateMutexExW\n"
    r1 = iat.audit_private_iat(
        map_text=map_am, eat_map=MOCK_EATS,
        callsites={"events": [{"slot": "0x6000", "instructions": ["mov edx, 1F0003h"]}]},
    )
    assert "access_mask_mismatch" in codes(r1) and sev_for(r1, "access_mask_mismatch") == ["error"]

    r_rev = iat.audit_private_iat(
        map_text=map_am, eat_map=MOCK_EATS,
        callsites=[{"slot": "0x6008", "immediates": ["0x1F0001"]}],
    )
    assert "access_mask_mismatch" in codes(r_rev) and sev_for(r_rev, "access_mask_mismatch") == ["error"]

    # Clean OpenMutexW with 0x1F0001 and OpenSemaphoreW with 0x1F0003 -> zero mask errors:
    r_good = iat.audit_private_iat(
        map_text=map_am, eat_map=MOCK_EATS,
        callsites=[{"slot": "0x6000", "immediates": [0x1F0001]}, {"slot": "0x6008", "immediates": [0x1F0003]}],
    )
    assert "access_mask_mismatch" not in codes(r_good) and r_good["summary"]["errors"] == 0

    # Nuance check on plain 3-arg CreateMutexW: window immediate heuristic warns (exit 0), explicit access_mask hard-fails:
    r_cw_warn = iat.audit_private_iat(map_text=map_am, eat_map=MOCK_EATS, callsites=[{"slot": "0x6010", "immediates": ["0x1F0003"]}])
    assert sev_for(r_cw_warn, "access_mask_mismatch") == ["warning"]
    r_cw_direct = iat.audit_private_iat(map_text=map_am, eat_map=MOCK_EATS, callsites=[{"slot": "0x6010", "access_mask": "0x1F0003"}])
    assert sev_for(r_cw_direct, "access_mask_mismatch") == ["error"]


def test_context_handle_pairing_double_close_reuse_and_consumer_types() -> None:
    # Bare double close without intervening producer -> hard error
    ev_dc = [
        {"proc": "OpenMutexW", "handle_reg": "h_m1"},
        {"proc": "ReleaseMutex", "handle_reg": "h_m1"},
        {"proc": "CloseHandle", "handle_reg": "h_m1"},
        {"proc": "CloseHandle", "handle_reg": "h_m1"},
    ]
    r_dc = iat.audit_private_iat(map_text="0x7000 kernel32.dll CloseHandle\n", eat_map=MOCK_EATS, callsites={"events": ev_dc})
    assert "double_close_handle" in codes(r_dc) and sev_for(r_dc, "double_close_handle") == ["error"] and "without an intervening" in next(f["message"] for f in r_dc["findings"] if f["code"] == "double_close_handle")

    # Legitimate close followed by NEW OpenMutex producing new handle then CloseHandle -> no double_close error
    ev_clean_handles = [
        {"proc": "OpenMutexW", "handle_reg": "h_m1"},
        {"proc": "CloseHandle", "handle_reg": "h_m1"},
        {"proc": "OpenMutexW", "handle_reg": "h_m1"},
        {"proc": "CloseHandle", "handle_reg": "h_m1"},
    ]
    r_clean_h = iat.audit_private_iat(map_text="", eat_map=MOCK_EATS, callsites=ev_clean_handles)
    assert "double_close_handle" not in codes(r_clean_h) and r_clean_h["summary"]["errors"] == 0

    # ReleaseSemaphore consumer on OpenMutexW-produced handle (via slot bindings only, no proc strings in events):
    map_slots_h = "0x7000 kernel32.dll CreateMutexW\n0x7008 kernel32.dll ReleaseSemaphore\n0x7010 kernel32.dll ReleaseMutex\n0x7018 kernel32.dll OpenSemaphoreW\n"
    ev_slot_seq = [{"slot": "0x7000", "handle_reg": "hA"}, {"slot": "0x7008", "handle_reg": "hA"}]
    r_sem = iat.audit_private_iat(map_text=map_slots_h, eat_map=MOCK_EATS, callsites=ev_slot_seq)
    assert "release_semaphore_on_mutex" in codes(r_sem) and sev_for(r_sem, "release_semaphore_on_mutex") == ["error"] and r_sem["status"] == "fail"

    # Reverse: OpenSemaphoreW producer then ReleaseMutex consumer -> handle_consumer_type_mismatch
    r_revm = iat.audit_private_iat(
        map_text=map_slots_h, eat_map=MOCK_EATS,
        callsites=[{"slot": "0x7018", "handle_reg": "hS"}, {"slot": "0x7010", "handle_reg": "hS"}],
    )
    assert "handle_consumer_type_mismatch" in codes(r_revm) and r_revm["summary"]["errors"] >= 1

    # Use after close: ReleaseMutex after CloseHandle without new producer -> use_after_close
    r_uac = iat.audit_private_iat(
        map_text="",
        eat_map=MOCK_EATS,
        callsites=[
            {"proc": "OpenMutexW", "handle_reg": "hx"},
            {"proc": "CloseHandle", "handle_reg": "hx"},
            {"proc": "ReleaseMutex", "handle_reg": "hx"},
        ],
    )
    assert "use_after_close" in codes(r_uac) and r_uac["summary"]["errors"] == 1

    # Clean mutex lock cycle: acquire -> ReleaseMutex -> CloseHandle -> zero handle errors
    r_sync = iat.audit_private_iat(
        map_text="", eat_map=MOCK_EATS,
        callsites=[
            {"proc": "OpenMutexW", "immediates": [0x1F0001], "handle_reg": "hm"},
            {"slot": "0x6090", "expected_proc": "WaitForSingleObject", "handle_reg": "hm", "acquire_lock": True},
            {"proc": "ReleaseMutex", "handle_reg": "hm"},
            {"proc": "CloseHandle", "handle_reg": "hm"},
        ],
    )
    assert r_sync["summary"]["errors"] == 0 and "close_on_acquired_mutex" not in codes(r_sync)

    # CloseHandle on acquired unreleased mutex -> close_on_acquired_mutex warning flag
    r_close_held = iat.audit_private_iat(
        map_text="", eat_map=MOCK_EATS,
        callsites=[
            {"proc": "CreateMutexW", "handle_reg": "hm2"},
            {"proc": "WaitForSingleObject", "handle_reg": "hm2", "acquire_lock": True},
            {"proc": "CloseHandle", "handle_reg": "hm2"},
        ],
    )
    assert "close_on_acquired_mutex" in codes(r_close_held) and sev_for(r_close_held, "close_on_acquired_mutex") == ["warning"] and r_close_held["summary"]["errors"] == 0

    # CloseHandle mapped in map where expected ReleaseMutex hint supplied -> close_vs_release_confusion warning
    r_cvr = iat.audit_private_iat(map_text="0x7500 kernel32.dll CloseHandle\n", eat_map=MOCK_EATS, callsites=[{"slot": "0x7500", "expected_proc": "ReleaseMutex"}])
    assert "close_vs_release_confusion" in codes(r_cvr) and sev_for(r_cvr, "close_vs_release_confusion") == ["warning"]

    # Window expiry prevents unrelated distant handles far beyond window from being treated as same handle:
    far_events = [{"proc": "OpenMutexW", "handle_reg": "hwin"}, {"proc": "CloseHandle", "handle_reg": "hwin"}]
    far_events += [{"proc": "lstrlenW", "instructions": ["nop"]} for _ in range(20)]
    far_events.append({"proc": "CloseHandle", "handle_reg": "hwin"})
    r_win = iat.audit_private_iat(map_text="", eat_map=MOCK_EATS, callsites={"window": 8, "events": far_events})
    assert "double_close_handle" not in codes(r_win)


def test_context_unmapped_factory_null_skip_and_missing_slot() -> None:
    # Explicit NULL placeholder in map for a slot called expecting CreateMutexW -> factory_unmapped_slot error
    mp = "0x7700 kernel32.dll NULL\n"
    r_unm = iat.audit_private_iat(map_text=mp, eat_map=MOCK_EATS, callsites=[{"slot": "0x7700", "proc": "CreateMutexW"}])
    assert "factory_unmapped_slot" in codes(r_unm) and sev_for(r_unm, "factory_unmapped_slot") == ["error"] and r_unm["status"] == "fail"
    # NULL placeholder without callsite context is warning only (exit 0):
    r_warn_only = iat.audit_private_iat(map_text=mp, eat_map=MOCK_EATS)
    assert "unmapped_map_slot" in codes(r_warn_only) and r_warn_only["summary"]["errors"] == 0

    # Dropped duplicate-missing slot: slot not in map at all, callsite expects CreateMutexW -> factory_unmapped_slot error
    r_drop = iat.audit_private_iat(
        map_text="0x7000 kernel32.dll OpenMutexW\n", eat_map=MOCK_EATS,
        callsites=[{"slot": "0x8800", "expected_proc": "CreateMutexW"}],
    )
    assert "factory_unmapped_slot" in codes(r_drop) and r_drop["summary"]["errors"] == 1


def test_context_lock_sizes_and_cv_and_consumer_pairing() -> None:
    map_locks = (
        "0x9000 kernel32.dll InitializeCriticalSection\n"
        "0x9008 kernel32.dll InitializeSRWLock\n"
        "0x9010 kernel32.dll InitializeCriticalSection\n"
    )
    # 8-byte allocation on x64 passed to InitializeCriticalSection -> hard error srwlock_size_for_cs
    for size_val, expect_err in ((8, True), (40, False)):
        r_s = iat.audit_private_iat(map_text=map_locks, eat_map=MOCK_EATS, callsites=[{"slot": "0x9000", "size": size_val}])
        assert ("srwlock_size_for_cs" in codes(r_s)) is expect_err, (size_val, r_s["findings"])
        if expect_err:
            assert sev_for(r_s, "srwlock_size_for_cs") == ["error"] and r_s["status"] == "fail"

    # x86 arch threshold: CS=24, SRW=4 -> size 8 triggers confusion error, size 24 does not:
    rx86_bad = iat.audit_private_iat(map_text=map_locks, eat_map=MOCK_EATS, arch="x86", callsites=[{"slot": "0x9000", "size": 8}])
    assert "srwlock_size_for_cs" in codes(rx86_bad)
    rx86_ok = iat.audit_private_iat(map_text=map_locks, eat_map=MOCK_EATS, arch="x86", callsites=[{"slot": "0x9000", "size": 24}])
    assert "srwlock_size_for_cs" not in codes(rx86_ok)

    # Reverse size warning CS size for SRWLOCK:
    r_csrw = iat.audit_private_iat(map_text=map_locks, eat_map=MOCK_EATS, callsites=[{"slot": "0x9008", "size": 40, "cv_adjacent": True}])
    assert "cs_size_for_srwlock" in codes(r_csrw) and sev_for(r_csrw, "cs_size_for_srwlock") == ["warning"]
    assert "cv_adjacency_note" in codes(r_csrw) and sev_for(r_csrw, "cv_adjacency_note") == ["info"]
    cv_note = next(f for f in r_csrw["findings"] if f["code"] == "cv_adjacency_note")
    assert "SleepConditionVariableCS" in cv_note["message"] and "SleepConditionVariableSRW" in cv_note["message"]

    # Consumer-paired lock mismatch (SRWLOCK-init locked object entered by CS API):
    r_lc1 = iat.audit_private_iat(
        map_text=map_locks, eat_map=MOCK_EATS,
        callsites=[
            {"slot": "0x9008", "obj": "obj_lock1"},
            {"slot": "0x9020", "expected_proc": "EnterCriticalSection", "obj": "obj_lock1"},
        ],
    )
    assert "lock_consumer_mismatch" in codes(r_lc1) and sev_for(r_lc1, "lock_consumer_mismatch") == ["error"]

    # Clean CS init -> Enter/LeaveCriticalSection consumers (and generic obj pair) -> no lock_consumer_mismatch:
    r_lc_ok = iat.audit_private_iat(
        map_text=map_locks, eat_map=MOCK_EATS,
        callsites=[
            {"slot": "0x9000", "obj": "obj_cs1", "size": 40},
            {"proc": "EnterCriticalSection", "obj": "obj_cs1"},
            {"proc": "LeaveCriticalSection", "obj": "obj_cs1"},
        ],
    )
    assert "lock_consumer_mismatch" not in codes(r_lc_ok) and r_lc_ok["summary"]["errors"] == 0


def test_threadpool_return_families_env_v3_layout_and_preserving_map_merge() -> None:
    # 1. Return-family distinctions on exact documented threadpool + NT/WDK APIs:
    cpool = iat.api_return_contract("CreateThreadpool")
    assert cpool["known"] is True and cpool["return_family"] == "handle_or_opaque_pool" and cpool["width_bits"] == 64, cpool
    assert cpool["failure_value_hex"] == "0x0" and cpool["cleanup_api"] == "CloseThreadpool"

    ccg = iat.api_return_contract("CreateThreadpoolCleanupGroup")
    assert ccg["return_family"] == "handle_or_opaque_pool" and ccg["handle_kind"] == "PTP_CLEANUP_GROUP" and ccg["cleanup_api"] == "CloseThreadpoolCleanupGroup"

    cmin = iat.api_return_contract("SetThreadpoolThreadMinimum")
    assert cmin["return_family"] == "bool" and cmin["width_bits"] == 32 and "EAX" in cmin["success_means"]
    cmax = iat.api_return_contract("SetThreadpoolThreadMaximum")
    assert cmax["return_family"] == "void" and cmax["width_bits"] == 0 and cmax["success_means"].startswith("VOID")
    cwclose = iat.api_return_contract("CloseThreadpool")
    assert cwclose["return_family"] == "void"
    wsub = iat.api_return_contract("SubmitThreadpoolWork")
    assert wsub["return_family"] == "void"

    nt = iat.api_return_contract("NtClose")
    assert nt["return_family"] == "ntstatus" and nt["width_bits"] == 32 and "STATUS_SUCCESS" in nt["success_means"] and "SUCCESS" in nt["rax_zero_emulation_effect"]
    cfile = iat.api_return_contract("CreateFileW")
    assert cfile["failure_value_hex"] != "0x0", "CreateFile failure sentinel INVALID_HANDLE_VALUE (-1) must not be confused with NULL 0x0"
    assert iat.api_return_contract("__imp_NtClose")["return_family"] == "ntstatus", "GetProcAddress __imp_ prefix strips identically"
    assert iat.api_return_contract("SomePrivateUnknownThunkZZ")["return_family"] == "unknown" and iat.api_return_contract("SomePrivateUnknownThunkZZ")["known"] is False

    # 2. Exact TP_CALLBACK_ENVIRON_V3 x64 layout (Version=3 at +0x00, Pool at +0x08, CleanupGroup handle at +0x10, Size=0x48 at +0x40):
    cg_handle = 0x7FFF00110000
    pool_val = 0x7FFF00112200
    layout_blob = iat.build_tp_callback_env_v3_blob(pool_va=pool_val, cleanup_group_va=cg_handle)
    assert len(layout_blob) == 0x48 == 72
    assert struct.unpack_from("<I", layout_blob, 0x00)[0] == 3, "Version u32 at +0x00 must be 3"
    assert struct.unpack_from("<Q", layout_blob, 0x08)[0] == pool_val, "Pool pointer at +0x08"
    assert struct.unpack_from("<Q", layout_blob, 0x10)[0] == cg_handle, "CleanupGroup handle must sit at exact offset +0x10 (16 decimal)"
    assert struct.calcsize("<Q") == 8  # pointer field width is 8; version is 4-byte ULONG + 4-byte align pad
    assert iat.TP_CALLBACK_ENVIRON_V3_LAYOUT["field_offsets_and_widths"]["CleanupGroup"][0] == 16
    parsed_env = iat.parse_tp_callback_env_v3_blob(layout_blob)
    assert parsed_env["ok"] is True and parsed_env["version_is_3"] is True and parsed_env["size_is_72_hex_0x48"] is True
    assert parsed_env["CleanupGroup"] == cg_handle and parsed_env["CleanupGroup_offset_hex"] == "0x10"
    bad_ver = bytearray(layout_blob)
    struct.pack_into("<I", bad_ver, 0x00, 1)
    pv1 = iat.parse_tp_callback_env_v3_blob(bad_ver)
    assert pv1["ok"] is False and pv1["version_is_3"] is False
    assert iat.parse_tp_callback_env_v3_blob(b"\x03" * 12)["status"] == "too_short"

    # 3. Threadpool contracts listed in ReIatMapAudit HIGH_RISK_APIS data table fire info-only advisories on mapped EAT rows:
    tp_eat = {
        "kernel32.dll": [
            "CreateThreadpool", "SubmitThreadpoolWork", "SetThreadpoolThreadMinimum",
            "SetThreadpoolThreadMaximum", "CreateThreadpoolCleanupGroup", "CreateThreadpoolWork",
            "CloseThreadpool", "CloseHandle", "CreateMutexW",
        ],
    }
    tp_map = (
        "0x9000 kernel32.dll CreateThreadpool\n"
        "0x9008 kernel32.dll SetThreadpoolThreadMaximum\n"
        "0x9010 kernel32.dll SetThreadpoolThreadMinimum\n"
        "0x9018 kernel32.dll CreateThreadpoolCleanupGroup\n"
    )
    tp_run = iat.audit_private_iat(map_text=tp_map, eat_map=tp_eat)
    assert tp_run["status"] == "pass" and tp_run["summary"]["errors"] == 0, tp_run["summary"]
    adv = [f for f in tp_run["findings"] if f["code"] == "high_risk_api_note"]
    adv_p = {f["proc"] for f in adv}
    assert {"CreateThreadpool", "SetThreadpoolThreadMaximum", "SetThreadpoolThreadMinimum", "CreateThreadpoolCleanupGroup"}.issubset(adv_p), adv_p
    assert all(f["severity"] == "info" and f.get("risk_class") for f in adv)

    # 4. Safe additive merge: pre-existing lines (CRLF, spaces, comments) preserved byte-for-byte at prefix:
    base_txt = "# preexisting cataloged slots\r\n0x1000 kernel32.dll CloseHandle\r\n  0x1008 kernel32.dll CreateMutexW   # kept note\r\n"
    add_txt = (
        "0x1010 kernel32.dll CreateThreadpool\n"
        "0x1018 kernel32.dll SetThreadpoolThreadMinimum\n"
        "0x1020 kernel32.dll SetThreadpoolThreadMaximum\n"
        "0x1010 kernel32.dll CreateThreadpool\n"  # exact identical duplicate in batch -> deduplicated once cleanly
    )
    eat_both = {"kernel32.dll": ["CloseHandle", "CreateMutexW", "CreateThreadpool", "SetThreadpoolThreadMinimum", "SetThreadpoolThreadMaximum"]}
    merged_ok = iat.merge_map_additions_preserving_existing(base_txt, add_txt, eat_map=eat_both)
    assert merged_ok["status"] == "pass" and merged_ok["ok"] is True, merged_ok["issues"]
    assert merged_ok["merged_text_prefix_contains_base_text_identically"] is True
    assert merged_ok["merged_text"].startswith(base_txt) and len(merged_ok["merged_text"]) > len(base_txt)
    assert merged_ok["merged_text"].encode("utf-8").startswith(base_txt.encode("utf-8"))
    assert merged_ok["preexisting_slots_byte_identical"] is True and merged_ok["added_new_slot_count"] == 3 and merged_ok["deduplicated_identical_new_in_batch_count"] == 1
    assert merged_ok["applied_lines"] == [
        "0x1010 kernel32.dll CreateThreadpool",
        "0x1018 kernel32.dll SetThreadpoolThreadMinimum",
        "0x1020 kernel32.dll SetThreadpoolThreadMaximum",
    ]
    # Every pre-existing slot unit is still mapped to exact same target proc:
    after_rows, after_parse_errs = iat.parse_map_text(merged_ok["merged_text"])
    assert not after_parse_errs
    subs = {r["slot"]: (r["dll"], r["proc"], r["unmapped"]) for r in after_rows}
    assert subs[0x1000] == ("kernel32.dll", "CloseHandle", False)
    assert subs[0x1008] == ("kernel32.dll", "CreateMutexW", False)
    assert merged_ok["reiat_map_audit_result"] is not None and merged_ok["reiat_map_audit_result"]["status"] == "pass"
    assert merged_ok["reiat_map_audit_result"]["summary"]["errors"] == 0

    # 5. Conflict attempts never modify base slot lines and never leave partial additions in returned merged_text:
    for conflict_add in (
        "0x1008 kernel32.dll CloseHandle\n",               # overwrites pre-existing mapped slot intent -> reject
        "0x1010 kernel32.dll ExecuteZzNotEAT\n0x1000 kernel32.dll CloseHandle\n",  # multiple conflict reduce to exact safe base_text
        "0x1000 kernel32.dll -\n",                         # even null/unmapped token for existing slot refuses
    ):
        c_merge = iat.merge_map_additions_preserving_existing(base_txt, conflict_add, eat_map=eat_both)
        assert c_merge["status"] == "fail" and not c_merge["ok"]
        assert c_merge["merged_text"] == base_txt and c_merge["merged_text"].encode("utf-8") == base_txt.encode("utf-8")
        assert c_merge["preexisting_slots_byte_identical"] is True and c_merge["added_new_slot_count"] == 0

    # 6. Invalid EAT addition or pure unmapped additions rejected cleanly while base output stays byte-identical:
    eat_bad_add = iat.merge_map_additions_preserving_existing(base_txt, "0x1050 kernel32.dll TotallyFakeThreadpoolImport\n", eat_map=eat_both)
    assert eat_bad_add["status"] == "fail" and eat_bad_add["merged_text"] == base_txt
    assert "REIAT_OFFICIAL_AUDIT_REJECTED_MERGED_CANDIDATE" in [i["code"] for i in eat_bad_add["issues"]]
    assert eat_bad_add["reiat_map_audit_result"]["summary"]["errors"] >= 1
    unm_add = iat.merge_map_additions_preserving_existing(base_txt, "0x1050 kernel32.dll -\n")
    assert unm_add["status"] == "fail" and "MAP_ADDITION_TARGET_UNVERIFIED_UNMAPPED_OR_SLOT_INVALID" in [i["code"] for i in unm_add["issues"]]
    inner_dup_conflict = iat.merge_map_additions_preserving_existing("0x1000 kernel32.dll CloseHandle\n", "0x2000 kernel32.dll CloseHandle\n0x2000 kernel32.dll CreateMutexW\n")
    assert inner_dup_conflict["status"] == "fail" and any(i["code"] == "MAP_ADDITION_INTERNAL_DUPLICATE_SLOT_CONFLICT" for i in inner_dup_conflict["issues"])

    # 7. Official CLI additive mode with explicit `--additions-map`, mock `--eat-json` and `--merge-output` runs end-to-end cleanly:
    with tempfile.TemporaryDirectory(prefix="reiat-addcli-") as td:
        tdir = Path(td)
        bf = tdir / "base_map.txt"
        af = tdir / "additions.txt"
        mf_ok = tdir / "merged_good.txt"
        mf_bad = tdir / "merged_must_not_be_written.txt"
        ef = write_eat_json(tdir / "eats.json")
        base_for_cli = "# cli base\n0x1000 kernel32.dll CloseHandle\n"
        bf.write_text(base_for_cli, encoding="utf-8")
        af.write_text("0x3000 kernel32.dll lstrlenW\n", encoding="utf-8")
        c_good = run_cli("--map-text", base_for_cli, "--additions-map", str(af), "--eat-json", str(ef), "--merge-output", str(mf_ok), "--json")
        assert c_good.returncode == 0 and json.loads(c_good.stdout)["ok"] is True, (c_good.returncode, c_good.stdout)
        assert mf_ok.is_file() and mf_ok.read_text(encoding="utf-8").startswith(base_for_cli)
        assert "0x3000 kernel32.dll lstrlenW" in mf_ok.read_text(encoding="utf-8")

        af.write_text("0x1000 kernel32.dll lstrlenW\n", encoding="utf-8")  # same slot conflict
        c_bad = run_cli("--map-text", base_for_cli, "--additions-map", str(af), "--eat-json", str(ef), "--merge-output", str(mf_bad), "--json")
        assert c_bad.returncode == 1 and json.loads(c_bad.stdout)["status"] == "fail"
        assert not mf_bad.exists(), "Failed merge must NOT write candidate output file to --merge-output"
        assert bf.read_text(encoding="utf-8") == base_for_cli, "Input base file untouched"


def test_high_risk_advisory_table_and_cli_exit_codes_and_errors() -> None:
    map_cli = "0x1000 kernel32.dll CloseHandle\n0x1008 kernel32.dll CreateMutexW\n0x1010 kernel32.dll VirtualFree\n"
    r_adv = iat.audit_private_iat(map_text=map_cli, eat_map=MOCK_EATS)
    adv = [f for f in r_adv["findings"] if f["code"] == "high_risk_api_note"]
    adv_procs = {f["proc"] for f in adv}
    assert {"CloseHandle", "CreateMutexW", "VirtualFree"}.issubset(adv_procs), adv_procs
    assert all(f.get("risk_class") and "Mitigation:" in f["message"] for f in adv)
    assert r_adv["summary"]["errors"] == 0  # advisory risks are info/notes, do not fail clean map

    with tempfile.TemporaryDirectory(prefix="reiat-cli-") as td:
        tdir = Path(td)
        m = tdir / "map.txt"
        efile = write_eat_json(tdir / "eat.json")
        # Clean argparse invocations
        m.write_text("0x1000 kernel32.dll InitializeConditionVariable\n0x1008 kernel32.dll lstrlenW\n", encoding="utf-8")
        c0 = run_cli(str(m), "--eat-json", str(efile), "--json")
        assert c0.returncode == 0 and json.loads(c0.stdout)["status"] == "pass"

        # Exit 1 (audit failure) on missing EAT proc
        m_bad = tdir / "bad_map.txt"
        m_bad.write_text("0x2000 kernel32.dll NotAnExportedNameZz\n", encoding="utf-8")
        c1 = run_cli(str(m_bad), "--eat-json", str(efile), "--json")
        assert c1.returncode == 1 and json.loads(c1.stdout)["status"] == "fail"
        c1_text = run_cli(str(m_bad), "--eat-json", str(efile))
        assert c1_text.returncode == 1 and "[ERROR] eat_missing_proc" in c1_text.stdout and "Summary:" in c1_text.stdout

        # Exit 2 on missing input file with `--json` clean structured usage error (no tracebacks, never exit 1 audit-fail)
        c2 = run_cli(str(tdir / "does-not-exist.map"), "--json")
        assert c2.returncode == 2, (c2.returncode, c2.stdout, c2.stderr)
        pje = json.loads(c2.stdout)
        assert pje["status"] == "error" and "file not found" in pje["error"].lower() or "FileNotFoundError" in pje["error"]
        c2_human = run_cli(str(tdir / "does-not-exist.map"))
        assert c2_human.returncode == 2 and "error:" in c2_human.stderr and "Traceback" not in c2_human.stderr

        # Malformed group range -> exit 2 (never crashes with raw traceback)
        gbad = tdir / "g_bad.json"
        gbad.write_text(json.dumps([{"id": "bad", "start": "0x2000", "end": "0x1000"}]), encoding="utf-8")
        cg = run_cli("--map-text", "0x1000 kernel32.dll CloseHandle\n", "--groups", str(gbad), "--eat-json", str(efile), "--json")
        assert cg.returncode == 2 and json.loads(cg.stdout)["status"] == "error"

        # Malformed callsite JSON inline -> exit 2 clean structured error
        cc = run_cli("--map-text", "0x1000 kernel32.dll CloseHandle\n", "--callsites", "{broken::json", "--eat-json", str(efile), "--json")
        assert cc.returncode == 2 and json.loads(cc.stdout)["status"] == "error"

        # CLI end-to-end with synthetic --dll-dir + context rules + inline --map-text
        map_ctx = "0x5000 kernel32.dll OpenMutexW\n"
        ccok = run_cli("--map-text", map_ctx, "--dll-dir", str(make_tmp_dll_dir(tdir / "dlls")), "--callsites", json.dumps([{"slot": "0x5000", "immediates": ["0x1F0003"]}]), "--json")
        assert ccok.returncode == 1 and "access_mask_mismatch" in json.loads(ccok.stdout)["summary"]["codes"], ccok.stdout


_DLL_DIR_CACHE = {}


def make_tmp_dll_dir(target_dir: Path) -> str:
    if str(target_dir) in _DLL_DIR_CACHE:
        return _DLL_DIR_CACHE[str(target_dir)]
    target_dir.mkdir(parents=True, exist_ok=True)
    f = target_dir / "kernel32.dll"
    exports = list(MOCK_EATS["kernel32.dll"])
    f.write_bytes(make_synthetic_pe(exports))
    _DLL_DIR_CACHE[str(target_dir)] = str(target_dir)
    return str(target_dir)


def main() -> int:
    tests = [
        ("eat_checks_clean_and_missing_and_case_and_overrides", test_eat_checks_clean_and_missing_and_case_and_overrides),
        ("synthetic_pe_parser_and_dll_dir_end_to_end", test_synthetic_pe_parser_and_dll_dir_end_to_end),
        ("optional_system32_smoke", test_optional_system32_smoke),
        ("group_ranges_strict_disjoint_split_and_zero_terminators", test_group_ranges_and_strict_and_disjoint_split_and_zero_terminators),
        ("duplicates_preserved_and_slot_conflicts", test_duplicates_preserved_and_slot_conflicts),
        ("context_access_mask_confusions", test_context_access_mask_confusions_with_slot_and_instructions),
        ("context_handle_pairing_and_consumer_types", test_context_handle_pairing_double_close_reuse_and_consumer_types),
        ("context_unmapped_factory_null_skip_and_missing_slot", test_context_unmapped_factory_null_skip_and_missing_slot),
        ("context_lock_sizes_cv_and_consumer_pairing", test_context_lock_sizes_and_cv_and_consumer_pairing),
        ("high_risk_advisory_table_and_cli_exit_codes_and_errors", test_high_risk_advisory_table_and_cli_exit_codes_and_errors),
        ("threadpool_return_families_env_v3_layout_and_preserving_map_merge", test_threadpool_return_families_env_v3_layout_and_preserving_map_merge),
    ]
    for _, fn in tests:
        fn()
    print(json.dumps({"status": "pass", "count": len(tests), "tests": [name for name, _ in tests]}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        import traceback

        traceback.print_exc()
        raise SystemExit(1)
