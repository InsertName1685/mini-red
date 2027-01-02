#!/usr/bin/env python3
"""Offline deterministic unit tests for ReCustomVmmLab.py (zero real MSBuild/cl executions, zero VMs)."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
TOOL_PATH = HERE / "ReCustomVmmLab.py"

spec = importlib.util.spec_from_file_location("mred_recustomvmmlab_unitmod", str(TOOL_PATH))
assert spec and spec.loader
rcvl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rcvl)


HEADER_HV_H = (
    b"#pragma once\nnamespace hv {\n"
    b"inline constexpr uint64_t hypercall_key = 69420;\n"
    b"}\n"
)
HEADER_UM_H = (
    b"#pragma once\n#include <cstdint>\nnamespace hv {\n"
    b"inline constexpr uint64_t hypercall_key = 69420ULL;\n"
    b"inline constexpr uint64_t hypervisor_signature = 'fr0g';\n"
    b"}\n"
)
HV_H_H = b"#pragma once\nnamespace hv { inline constexpr uint64_t hypervisor_signature = 'fr0g'; }\n"
CPUID_CPP_FIXTURE = (
    b'#include "exit-handlers.h"\n'
    b"namespace hv {\n"
    b"void emulate_cpuid(vcpu* const cpu) {\n"
    b"  auto const ctx = cpu->ctx;\n\n"
    b"  int regs[4];\n"
    b"  __cpuidex(regs, ctx->eax, ctx->ecx);\n\n"
    b"  ctx->rax = regs[0];\n"
    b"  ctx->rbx = regs[1];\n"
    b"  ctx->rcx = regs[2];\n"
    b"  ctx->rdx = regs[3];\n"
    b"  skip_instruction();\n}\n}\n"
)


def build_fixture_tree(root: Path, key_hv: str = "69420", key_um: str = "69420") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "hv").mkdir(exist_ok=True)
    (root / "um").mkdir(exist_ok=True)
    (root / "hv" / "hypercalls.h").write_bytes(HEADER_HV_H.replace(b"69420", key_hv.encode("ascii")))
    (root / "um" / "hv.h").write_bytes(HEADER_UM_H.replace(b"69420ULL", (key_um + "ULL").encode("ascii")))
    (root / "hv" / "hv.h").write_bytes(HV_H_H)
    (root / "hv" / "exit-handlers.cpp").write_bytes(CPUID_CPP_FIXTURE.replace(b"\n", b"\r\n"))
    (root / "hv" / "extra.h").write_bytes(b"#pragma once\n")
    return root


def make_minimal_pe(path: Path, machine: int = 0x8664, subsystem: int = 1) -> Path:
    # 2 sections header arrangement, valid PE header offsets for pe_header_facts.
    size = 0x600
    raw = bytearray(size)
    raw[0:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3C, 0x80)
    raw[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", raw, 0x84, machine)
    struct.pack_into("<H", raw, 0x86, 2)
    struct.pack_into("<H", raw, 0x94, 0xF0)
    struct.pack_into("<H", raw, 0x98, 0x20B)
    struct.pack_into("<H", raw, 0x98 + 68, subsystem)
    struct.pack_into("<I", raw, 0x98 + 16, 0x1000)  # Entry RVA non-zero
    struct.pack_into("<II", raw, 0x98 + 112 + 12 * 8, 0x1000, 0x200)
    struct.pack_into("<II", raw, 0x1A8 + 8, 0x1000, 0x200)
    path.write_bytes(raw)
    return path


class MredReCustomVmmTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_ctx = tempfile.TemporaryDirectory(prefix="mred_rcvl_test_")
        self.tmp = Path(self._tmp_ctx.name)
        self.addCleanup(self._tmp_ctx.cleanup)

    def cli(self, args: list[str], cwd: Path | None = None) -> tuple[int, dict, str]:
        r = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH), *args],
            cwd=str(cwd or self.tmp), capture_output=True, text=True, encoding="utf-8",
            timeout=60, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        self.assertNotIn("Traceback", r.stderr, msg=f"unexpected stderr traceback: {r.stderr[-400:]}")
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        if lines and lines[-1].strip().startswith("{"):
            obj = json.loads(lines[-1])
            self.assertEqual(len(lines), 1, msg="expected exactly one JSON line on stdout")
            return r.returncode, obj, r.stdout
        self.fail(f"Expected JSON line on stdout (rc={r.returncode}): out={r.stdout[-300:]!r} err={r.stderr[-300:]!r}")

    # 1..10 CLI hygiene, self-test purity and basic key logic.
    def test_01_self_test_zero_disk_writes_and_exact_summary(self) -> None:
        empty_cwd = self.tmp / "empty_self_cwd"
        empty_cwd.mkdir()
        rc, obj, _ = self.cli(["--self-test"], cwd=empty_cwd)
        self.assertEqual(rc, 0)
        self.assertEqual(obj["status"], "pass")
        self.assertEqual(obj["failed"], 0)
        self.assertEqual(obj["count"], obj["passed"])
        self.assertGreaterEqual(obj["count"], 18)
        self.assertEqual(list(empty_cwd.iterdir()), [])

    def test_02_help_and_all_subcommand_helps_exit_zero(self) -> None:
        r0 = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r0.returncode, 0)
        self.assertIn("Subcommands", r0.stdout)
        for name in rcvl.SUBCOMMAND_HANDLERS:
            with self.subTest(sub=name):
                r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), name, "--help"], cwd=str(self.tmp), capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, msg=f"{name} help stderr {r.stderr}")
                self.assertIn("usage:", r.stdout)
                self.assertNotIn("Traceback", r.stderr)

    def test_03_unknown_and_bad_flags_exit_2_json_no_traceback(self) -> None:
        rc, obj, _ = self.cli(["nonexistent-subcommand"])
        self.assertEqual(rc, 2)
        self.assertEqual(obj["status"], "error")
        rc2, obj2, _ = self.cli(["audit-keys", "--source-root"])
        self.assertEqual(rc2, 2)
        self.assertEqual(obj2["status"], "error")

    def test_04_no_args_returns_structured_command_required(self) -> None:
        rc, obj, _ = self.cli([])
        self.assertEqual(rc, 2)
        self.assertEqual(obj["error_code"], "command_required")

    def test_05_key_56bit_boundaries_valid(self) -> None:
        self.assertEqual(rcvl.parse_key_56bit("1"), 1)
        self.assertEqual(rcvl.parse_key_56bit("0x10'f2cULL".replace("ULL", "")), 0x10F2C)
        self.assertEqual(rcvl.parse_key_56bit(str((1 << 56) - 1)), (1 << 56) - 1)

    def test_06_invalid_key_literals_all_refused(self) -> None:
        for bad in ("0", "-1", str(1 << 56), "0xZZ", "12abc", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(rcvl.ToolInputError):
                    rcvl.parse_key_56bit(bad)

    def test_07_key_patch_preserves_ull_suffix_and_single_semicolon(self) -> None:
        raw = b"inline constexpr uint64_t hypercall_key = 69420ULL;\n"
        out = rcvl.patch_key_header_bytes(raw, "0x100001")
        txt = out.decode("ascii")
        self.assertIn("hypercall_key = 1048577ULL;", txt)
        self.assertEqual(txt.count(";"), 1)
        self.assertEqual(rcvl.parse_hypercall_key_only(out), 1048577)

    def test_08_duplicate_or_missing_key_anchors_refused(self) -> None:
        dup = HEADER_HV_H + b"inline constexpr uint64_t hypercall_key = 55;\n"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.patch_key_header_bytes(dup, 77)
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.patch_key_header_bytes(b"namespace { }\n", 77)

    def test_09_audit_keys_detects_mismatch_with_strict_flag_exit(self) -> None:
        root = build_fixture_tree(self.tmp / "src_mism", key_hv="100", key_um="200")
        rc_a, ja, _ = self.cli(["audit-keys", "--source-root", str(root)])
        self.assertEqual(rc_a, 0)
        self.assertEqual(ja["status"], "pass")
        self.assertFalse(ja["keys_equal"])
        rc_b, jb, _ = self.cli(["audit-keys", "--source-root", str(root), "--require-equal"])
        self.assertEqual(rc_b, 1)
        self.assertEqual(jb["status"], "fail")
        self.assertFalse(jb["keys_equal"])

    def test_10_extract_signature_literal_reads_exact_multichar_token(self) -> None:
        root = build_fixture_tree(self.tmp / "src_sig")
        info = rcvl.extract_hv_signature_literal(root)
        self.assertEqual(info["signature_literal"], "'fr0g'")
        self.assertEqual(info["source_header"], str((root / "hv/hv.h").resolve()))

    # 11..20 patch primitives, stage transaction and all-or-nothing CAS restore.
    def test_11_cpuid_policy_combinations_and_balanced_braces(self) -> None:
        out1 = rcvl.patch_cpuid_exit_handler_bytes(CPUID_CPP_FIXTURE, True, False).decode("utf-8")
        self.assertIn("MRED_HV_CPUID_POLICY_V1", out1)
        self.assertIn("regs[2] &= ~(1u << 31);", out1)
        self.assertNotIn("0x4FFFFFFFu", out1)
        out2 = rcvl.patch_cpuid_exit_handler_bytes(CPUID_CPP_FIXTURE, False, True).decode("utf-8")
        self.assertNotIn("1u << 31", out2)
        self.assertIn("0x4FFFFFFFu", out2)
        for text in (out1, out2):
            self.assertEqual(text.count("{"), text.count("}"))
            self.assertIn("__cpuidex(regs, ctx->eax, ctx->ecx);", text)

    def test_12_already_patched_or_corrupt_cpuid_prologue_refused(self) -> None:
        once = rcvl.patch_cpuid_exit_handler_bytes(CPUID_CPP_FIXTURE)
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.patch_cpuid_exit_handler_bytes(once)
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.patch_cpuid_exit_handler_bytes(b"int main() { return 0; }\n")

    def test_13_patch_plan_memory_only_emits_diffs_and_never_writes_files(self) -> None:
        src = build_fixture_tree(self.tmp / "src_plan")
        before_snap = {str(p.relative_to(src)): rcvl.stream_sha256(p) for p in src.rglob("*") if p.is_file()}
        rc, obj, _ = self.cli(["patch-plan", "--source-root", str(src), "--mode", "both", "--hypercall-key", "0x777"], cwd=self.tmp / "src_plan")
        self.assertEqual(rc, 0)
        self.assertEqual(obj["write_count"], 0)
        self.assertIn("MRED_HV_CPUID_POLICY_V1", obj["unified_diff"])
        self.assertEqual(len(obj["files"]), 3)
        after_snap = {str(p.relative_to(src)): rcvl.stream_sha256(p) for p in src.rglob("*") if p.is_file()}
        self.assertEqual(before_snap, after_snap)

    def test_14_stage_patch_preserves_original_source_and_backup_bytes_exact(self) -> None:
        src = build_fixture_tree(self.tmp / "src_a")
        src_before = {p.relative_to(src).as_posix(): p.read_bytes() for p in src.rglob("*") if p.is_file()}
        stage_dir = self.tmp / "out_work" / "staged_b"
        out = rcvl.stage_and_patch_tree(src, self.tmp / "out_work", stage_dir, mode="both", hypercall_key="0x5150")
        self.assertEqual(out["status"], "pass")
        self.assertTrue(out["original_source_root_sha_unchanged"])
        self.assertEqual(out["files_copied"], 5)
        self.assertEqual(out["patch_file_count"], 3)
        for rel, raw in src_before.items():
            self.assertEqual((src / rel).read_bytes(), raw, msg=f"original source mutated at {rel}")
        for ent in out["entries"]:
            bak = stage_dir / ".mred_patch_original" / ent["rel_path"]
            self.assertEqual(rcvl.stream_sha256(bak), ent["before_sha256"])
            self.assertEqual(bak.read_bytes(), (src / ent["rel_path"]).read_bytes())
        self.assertTrue((stage_dir / "hv" / "exit-handlers.cpp").read_bytes().find(b"\r\n") == -1)

    def test_15_stage_patch_refuses_existing_stage_or_nested_inside_source(self) -> None:
        src = build_fixture_tree(self.tmp / "src_b")
        existing = self.tmp / "preexisting_stage"
        existing.mkdir()
        (existing / "keep.txt").write_text("user", encoding="utf-8")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.stage_and_patch_tree(src, self.tmp, existing, mode="cpuid")
        self.assertEqual((existing / "keep.txt").read_text(encoding="utf-8"), "user")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.stage_and_patch_tree(src, self.tmp, src / "nested_stage", mode="cpuid")
        self.assertFalse((src / "nested_stage").exists())

    def test_16_stage_key_requires_key_before_creating_stage_dir(self) -> None:
        src = build_fixture_tree(self.tmp / "src_key_need")
        out_target = self.tmp / "should_not_exist_stage"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.stage_and_patch_tree(src, self.tmp, out_target, mode="key", hypercall_key=None)
        self.assertFalse(out_target.exists())

    def test_17_walk_pruned_rejects_symlink_and_file_count_cap(self) -> None:
        src = build_fixture_tree(self.tmp / "src_cap")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl._walk_pruned_files(src, max_files=2, max_total_bytes=1024 * 1024)
        target_regular = (src / "hv" / "extra.h").resolve()
        with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=lambda self_obj: self_obj.resolve() == target_regular):
            with self.assertRaises(rcvl.ToolInputError):
                rcvl._walk_pruned_files(src)

    def test_18_restore_roundtrip_restores_exact_crlf_bytes_and_is_idempotent(self) -> None:
        src = build_fixture_tree(self.tmp / "src_restore")
        orig_map = {p.relative_to(src).as_posix(): p.read_bytes() for p in src.rglob("*") if p.is_file()}
        st = self.tmp / "work_r" / "staged_r"
        rcvl.stage_and_patch_tree(src, self.tmp / "work_r", st, mode="both", hypercall_key="0x99")
        res1 = rcvl.restore_staged_patch(st)
        self.assertEqual(res1["status"], "pass")
        self.assertEqual(res1["files_restored"], 3)
        for rel, raw in orig_map.items():
            self.assertEqual((st / rel).read_bytes(), raw, msg=f"roundtrip byte mismatch {rel}")
        res2 = rcvl.restore_staged_patch(st)
        self.assertEqual(res2["status"], "pass")
        self.assertEqual(res2["files_restored"], 0)
        self.assertEqual(res2["already_baselined_skipped"], 3)

    def test_19_cas_conflict_on_second_entry_prevents_first_entry_writes(self) -> None:
        src = build_fixture_tree(self.tmp / "src_cas_atomic")
        st = self.tmp / "work_cas" / "staged_cas"
        stage_out = rcvl.stage_and_patch_tree(src, self.tmp / "work_cas", st, mode="both", hypercall_key="0x1234")
        first_ent = sorted(stage_out["entries"], key=lambda x: x["rel_path"])[0]
        first_target = st / first_ent["rel_path"]
        first_sha_before = rcvl.stream_sha256(first_target)
        second_ent = sorted(stage_out["entries"], key=lambda x: x["rel_path"])[1]
        second_target = st / second_ent["rel_path"]
        second_target.write_bytes(second_target.read_bytes() + b"\n// user concurrent edit\n")
        second_sha_before = rcvl.stream_sha256(second_target)
        out = rcvl.restore_staged_patch(st)
        self.assertEqual(out["status"], "fail")
        self.assertEqual(out["files_written"], 0)
        self.assertFalse(out["all_or_nothing_rollback_performed"])
        self.assertEqual(rcvl.stream_sha256(first_target), first_sha_before)
        self.assertEqual(rcvl.stream_sha256(second_target), second_sha_before)

    def test_20_tampered_backup_manifest_path_and_owner_token_refused_safely(self) -> None:
        src = build_fixture_tree(self.tmp / "src_tamper")
        st = self.tmp / "work_t" / "staged_t"
        rcvl.stage_and_patch_tree(src, self.tmp / "work_t", st, mode="key", hypercall_key="0x2222")
        outside_sentinel = self.tmp / "escape_sentinel.bin"
        outside_sentinel.write_bytes(b"do-not-overwrite")
        manifest_path = st / "reversible_patch_manifest.json"
        man = json.loads(manifest_path.read_text(encoding="utf-8"))
        saved_man_bytes = manifest_path.read_bytes()
        man["entries"][0]["rel_path"] = "../escape_sentinel.bin"
        manifest_path.write_text(json.dumps(man), encoding="utf-8")
        out1 = rcvl.restore_staged_patch(st)
        self.assertEqual(out1["status"], "fail")
        self.assertEqual(outside_sentinel.read_bytes(), b"do-not-overwrite")
        # Restore manifest and tamper backup bytes
        manifest_path.write_bytes(saved_man_bytes)
        bak_fp = st / ".mred_patch_original" / "hv" / "hypercalls.h"
        bak_fp.write_bytes(bak_fp.read_bytes() + b"corrupt")
        out2 = rcvl.restore_staged_patch(st)
        self.assertEqual(out2["status"], "fail")
        # Owner token mismatch raises ToolInputError exit 2 at CLI.
        own_path = st / rcvl.OWNER_FILE_NAME
        own_doc = json.loads(own_path.read_text(encoding="utf-8"))
        own_doc["owner_token"] = "wrong-token"
        own_path.write_text(json.dumps(own_doc), encoding="utf-8")
        rc, obj, _ = self.cli(["restore-patch", "--staged-dir", str(st)])
        self.assertEqual(rc, 2)
        self.assertEqual(obj["error_code"], "owner_token_mismatch")

    # 21..28 Source code protocol fidelity, batch, PE and project compatibility checks.
    def test_21_asm_load_order_never_clobbers_packet_pointer_before_reading_all_args(self) -> None:
        asm = rcvl.render_vmcall_asm()
        lines = [ln.strip() for ln in asm.splitlines() if ln.strip()]
        expected = [
            "mov rax, [rcx]", "mov rdx, [rcx + 10h]", "mov r8,  [rcx + 18h]",
            "mov r9,  [rcx + 20h]", "mov r10, [rcx + 28h]", "mov r11, [rcx + 30h]", "mov rcx, [rcx + 08h]",
        ]
        actual_movs = [ln for ln in lines if ln.startswith("mov ")]
        self.assertEqual(actual_movs, expected)
        self.assertLess(lines.index("mov rcx, [rcx + 08h]"), lines.index("vmcall"))
        self.assertLess(lines.index("vmcall"), lines.index("ret"))

    def test_22_cpp_cli_flag_literals_use_double_quotes_not_multichar_constants(self) -> None:
        cpp = rcvl.render_ping_client_cpp(69420, "'fr0g'")
        import re
        safe_arg_literals = re.findall(r"safe_arg\(argv\[[^\]]+\],\s*([\"'])", cpp)
        self.assertTrue(safe_arg_literals)
        self.assertTrue(all(ch == '"' for ch in safe_arg_literals), f"non-doublequote C string flags: {safe_arg_literals}")
        self.assertIn('std::printf("status=%s\\nmatched_pings=%u of %d\\n", (matched == (unsigned)count) ? "all_matched" : "partial_or_zero_match", matched, (unsigned)count);', cpp)
        self.assertNotIn("GetAsyncKeyState", cpp)
        self.assertNotIn("VK_RETURN", cpp)

    def test_23_layout_mode_reaches_zero_vmcall_counter_branch_before_ping_call_site(self) -> None:
        cpp = rcvl.render_ping_client_cpp(1, "'fr0g'")
        layout_pos = cpp.index('mode=self_layout_only')
        call_site_pos = cpp.index('call_ping_once(seh_code')
        refuse_pos = cpp.index('refused_ping_requires_explicit_inside_guest_flag')
        self.assertLess(layout_pos, refuse_pos)
        self.assertLess(refuse_pos, call_site_pos)

    def test_24_batch_lines_reject_shell_metacharacters_and_paths_preserve_spaces_quoted(self) -> None:
        ok_lines = rcvl.build_ping_batch_lines(
            r"C:\VS 2022\vcvars64.bat", r"C:\MSVC 1\ml64.exe", r"C:\MSVC 1\cl.exe",
            r"F:\tmp a\a.asm", r"F:\tmp a\a.obj", r"F:\tmp a\b.cpp", r"F:\tmp a\b.obj", r"F:\tmp a\c.exe",
        )
        self.assertIn('call "C:\\VS 2022\\vcvars64.bat"', ok_lines[1])
        bat_file = self.tmp / "ok_batch.bat"
        rcvl.write_bat_ascii(bat_file, ok_lines)
        raw = bat_file.read_bytes()
        self.assertTrue(raw.endswith(b"\r\n"))
        self.assertEqual(raw.replace(b"\r\n", b"").count(b"\n"), 0)
        for bad in ("x&calc", "x%PATH%", 'x"bad', "x^bad", "x`bad", "x|bad", "x\nbad"):
            with self.subTest(bad=bad):
                with self.assertRaises(rcvl.ToolInputError):
                    rcvl.build_ping_batch_lines(bad, r"C:\m.exe", r"C:\c.exe", "a", "b", "c", "d", "e")

    def test_25_vcproj_sdk_retarg_and_warning_merge_idempotent(self) -> None:
        raw = b'\xef\xbb\xbf<Project>\n<PropertyGroup Label="Globals">\n<WindowsTargetPlatformVersion>10.0.18362.0</WindowsTargetPlatformVersion>\n</PropertyGroup>\n<ClCompile><DisableSpecificWarnings>4201;5040;%(DisableSpecificWarnings)</DisableSpecificWarnings></ClCompile>\n</Project>\n'
        out = rcvl.prepare_vcproj_compatibility(raw, "10.0.26100.0", True).decode("utf-8")
        self.assertIn("<WindowsTargetPlatformVersion>10.0.26100.0</WindowsTargetPlatformVersion>", out)
        self.assertNotIn("10.0.18362.0", out)
        self.assertIn("4996;4201;5040;%(DisableSpecificWarnings)", out)
        out2 = rcvl.prepare_vcproj_compatibility(out.encode("utf-8"), "10.0.26100.0", True).decode("utf-8")
        self.assertEqual(out2.count("4996;"), 1)
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.prepare_vcproj_compatibility(raw, "9.0.1", True)

    def test_26_pe_header_facts_distinguishes_native_driver_console_exe_and_x86(self) -> None:
        drv = make_minimal_pe(self.tmp / "drv.sys", 0x8664, 1)
        con = make_minimal_pe(self.tmp / "con.exe", 0x8664, 3)
        x86 = make_minimal_pe(self.tmp / "x86.sys", 0x14C, 1)
        self.assertTrue(rcvl.pe_header_facts(drv)["is_x64_native_driver"])
        self.assertFalse(rcvl.pe_header_facts(drv)["is_x64_console_exe"])
        self.assertTrue(rcvl.pe_header_facts(con)["is_x64_console_exe"])
        self.assertFalse(rcvl.pe_header_facts(x86)["is_x64_native_driver"])
        tiny = self.tmp / "tiny.bin"
        tiny.write_bytes(b"MZ")
        self.assertFalse(rcvl.pe_header_facts(tiny)["pe_ok"])

    def test_27_plan_scm_flow_rejects_protected_vm_bad_hashes_and_bad_paths(self) -> None:
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.plan_guest_scm_hypervisor_flow("RE-Win11-Lab", "MredSvc", r"C:\mred\hv.sys", r"C:\mred\ping.exe", "a" * 64)
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.plan_guest_scm_hypervisor_flow("MredDisp-ok", "MredSvc", r"C:\mred\hv.sys", r"C:\mred\ping.exe", "tooshort")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.plan_guest_scm_hypervisor_flow("MredDisp-ok", "MredSvc", r"C:\mred path\hv.sys", r"C:\mred\ping.exe", "a" * 64)

    def test_44_ping_client_cpp_arg_parity_matches_planned_scm_argv(self) -> None:
        src = Path(rcvl.__file__).read_text(encoding="utf-8")
        self.assertIn('(argc % 2) != 0', src)
        self.assertNotIn('argc % 2 != 1', src)
        flow = rcvl.plan_guest_scm_hypervisor_flow("MredDisp-Parity1", "MredSvc", r"C:\mreddisp\lab\hv.sys", r"C:\mreddisp\lab\ping.exe", "D" * 64, ping_count=2)
        ps_line = flow["stages"][3]["powershell_lines"][0]
        tokens_s = ps_line.split(".exe' ", 1)[1].split(";")[0].strip()
        args = tokens_s.split()
        argv = [r"C:\mreddisp\lab\ping.exe"] + args
        argc = len(argv)
        self.assertGreaterEqual(argc, 2)
        self.assertEqual(argv[1], "--i-confirm-inside-guest-vm")
        self.assertEqual(argc % 2, 0, f"planned argv must satisfy even argc guard: {argv}")
        # Simulate client parser loop `for (int i = 2; i + 1 < argc; i += 2)`
        count, interval_ms = 1, 0
        i = 2
        while i + 1 < argc:
            k, v = argv[i], argv[i + 1]
            self.assertIn(k, ("--count", "--interval-ms"), f"unpaired/unknown arg {k}")
            if k == "--count":
                count = int(v)
            else:
                interval_ms = int(v)
            i += 2
        self.assertEqual(i, argc)
        self.assertEqual((count, interval_ms), (2, 20))
        self.assertTrue(1 <= count <= 20 and 0 <= interval_ms <= 100)


    def test_28_plan_scm_flow_orders_stages_and_errorcodes_cleanly(self) -> None:
        flow = rcvl.plan_guest_scm_hypervisor_flow("MredDisp-A1", "MredLabDrv", r"C:\mreddisp\lab\hv.sys", r"C:\mreddisp\lab\mred_hv_ping_client.exe", "C" * 64, ping_count=3)
        ids = [s["stage_id"] for s in flow["stages"]]
        self.assertEqual(ids, [
            "preupload_hash_and_config_check", "scm_create_driver_service", "scm_start_driver_service_bounded",
            "headless_bounded_hypercall_ping_no_keyboard_loop", "scm_stop_driver_calls_driver_unload_stop", "scm_delete_driver_service",
        ])
        self.assertEqual(flow["stages"][3]["acceptable_exit_codes"], [0, 10])
        self.assertEqual(flow["stages"][4]["acceptable_exit_codes"], [0, 1062])
        self.assertEqual(flow["stages"][5]["acceptable_exit_codes"], [0, 1060])
        self.assertEqual(flow["lease_resource"], "vm:MredDisp-A1")

    # 29..35 Lock correctness, conflict pre-fail zero side-effects and early refusals.
    def test_29_heavy_build_lock_enforces_mutual_exclusion_and_releases(self) -> None:
        lock_p = self.tmp / "locks" / "test_step.lock"
        with rcvl.heavy_build_lock(lock_p, "holder", max_wait_seconds=2.0):
            self.assertTrue((lock_p / "owner.json").is_file())
            with self.assertRaises(rcvl.ToolInputError):
                with rcvl.heavy_build_lock(lock_p, "competitor", max_wait_seconds=1.2):
                    self.fail("competitor acquired a lock still owned by live holder")
            self.assertTrue((lock_p / "owner.json").is_file(), "competitor must not remove live owner's lock")
        self.assertFalse(lock_p.exists())
        with rcvl.heavy_build_lock(lock_p, "next_owner", max_wait_seconds=2.0):
            self.assertTrue((lock_p / "owner.json").is_file())
        self.assertFalse(lock_p.exists())

    def test_30_heavy_build_lock_cleans_stale_dead_pid_only_not_peer_live_token(self) -> None:
        stale_p = self.tmp / "stale.lock"
        stale_p.mkdir()
        (stale_p / "owner.json").write_text(json.dumps({"pid": 99999999, "label": "dead", "token": "old"}), encoding="utf-8")
        with mock.patch.object(rcvl, "_pid_terminated", return_value=True):
            with rcvl.heavy_build_lock(stale_p, "reclaimer", max_wait_seconds=2.0):
                self.assertTrue((stale_p / "owner.json").is_file())
        self.assertFalse(stale_p.exists())

        peer_p = self.tmp / "peer_token.lock"
        with rcvl.heavy_build_lock(peer_p, "self", max_wait_seconds=2.0):
            # Simulate peer replacing owner.json token while holder thinks it owns
            (peer_p / "owner.json").write_text(json.dumps({"pid": os.getpid(), "token": "peer_replaced_token"}), encoding="utf-8")
        self.assertTrue((peer_p / "owner.json").is_file(), "must never release a lock whose token changed to peer")
        self.assertEqual(json.loads((peer_p / "owner.json").read_text(encoding="utf-8"))["token"], "peer_replaced_token")

    def test_31_key_conflict_between_cli_and_source_root_refuses_before_creating_output(self) -> None:
        src = build_fixture_tree(self.tmp / "src_key_conf")
        out_target = self.tmp / "nonexistent_ping_parent"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.build_ping_client_offline(out_target, hypercall_key="0x123", from_source_root=src)
        self.assertFalse(out_target.exists())

    def test_32_missing_ping_key_refuses_before_creating_output_or_toolchain_probe(self) -> None:
        out_target = self.tmp / "nonexistent_ping_out2"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.build_ping_client_offline(out_target)
        self.assertFalse(out_target.exists())

    def test_33_build_driver_missing_project_refuses_before_creating_output(self) -> None:
        empty_src = self.tmp / "empty_no_project"
        empty_src.mkdir()
        out_target = self.tmp / "nonexistent_driver_out"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.build_driver_offline(empty_src, out_target)
        self.assertFalse(out_target.exists())

    def test_34_validate_out_dir_blocks_protected_roots_and_work_root_escape(self) -> None:
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.validate_out_dir("C:/Windows/Temp")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.validate_out_dir(str(Path(__file__).resolve().parents[1] / "tools" / "new_out"))
        wr = self.tmp / "declared_root"
        outside = self.tmp / "outside_sibling"
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.validate_out_dir(outside, work_root=wr)
        good = wr / "child_out"
        self.assertEqual(rcvl.validate_out_dir(good, work_root=wr), good.resolve())

    def test_35_owner_marker_missing_restore_refuses_without_modifying_target_files(self) -> None:
        d = self.tmp / "not_owned_dir"
        (d / "hv").mkdir(parents=True)
        target = d / "hv" / "hypercalls.h"
        target.write_bytes(b"original user file")
        (d / "reversible_patch_manifest.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(rcvl.ToolInputError):
            rcvl.restore_staged_patch(d)
        self.assertEqual(target.read_bytes(), b"original user file")

    # 36..43 sign-test-driver offline tests (no real cert creation, no real signtool exec).
    def _make_sign_mocks(self, thumb: str = "A" * 40, fail_signtool_rc: int | None = None,
                         wrong_thumb: bool = False, skip_pe_cert_table: bool = False,
                         cleanup_ok: bool = True) -> tuple[object, list[dict]]:
        import base64 as _b64
        events: list[dict] = []

        def mock_runner(argv: list, cwd: Path, log_dir: Path, tag: str, timeout_s: float, extra_env=None) -> dict:
            log_dir.mkdir(parents=True, exist_ok=True)
            out_f = log_dir / f"{tag}.stdout.bin"
            err_f = log_dir / f"{tag}.stderr.bin"
            err_f.write_bytes(b"")
            ev = {"tag": tag, "argv": list(argv), "env_keys": sorted((extra_env or {}).keys())}
            events.append(ev)
            if str(argv[0]).lower().endswith("powershell.exe"):
                script = _b64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16le")
                assert "MRED_SIGN_PFX" not in script and "Export-Pfx" not in script
                if "New-SelfSignedCertificate" in script:
                    ev["kind"] = "create_cert"
                    cer_p = Path(extra_env["MRED_SIGN_CER_OUT"])
                    cer_p.write_bytes(b"PUBLIC_DER_TEST_CERT_BYTES_" + b"\x01" * 256)
                    payload = {"ok": True, "thumbprint": thumb, "subject": extra_env["MRED_SIGN_SUBJECT"], "cer_sha256": rcvl.stream_sha256(cer_p), "error": None}
                elif "Get-AuthenticodeSignature" in script:
                    ev["kind"] = "inspect_sig"
                    target = Path(extra_env["MRED_SIGN_TARGET_SYS"])
                    payload = {"ok": not wrong_thumb, "status": "UnknownError", "signer_thumbprint": ("B" * 40 if wrong_thumb else thumb), "signer_subject": "CN=MiniRedLabTestSign", "error": None}
                    assert target.is_file()
                else:
                    ev["kind"] = "cleanup_cert"
                    payload = {"ok": cleanup_ok, "cert_store_removed": cleanup_ok, "thumbprint": (extra_env or {}).get("MRED_SIGN_THUMBPRINT", "")}
                out_f.write_text(json.dumps(payload) + "\n", encoding="utf-8")
                return {"returncode": 0 if payload.get("ok") else 1, "timed_out": False, "stdout_dir_file": str(out_f), "stderr_file": str(err_f), "elapsed_s": 0.01}

            assert str(argv[0]).lower().endswith("signtool.exe")
            ev["kind"] = "signtool_sign"
            assert "/p" not in argv and "/f" not in argv, f"PFX password/file flags must never appear: {argv}"
            assert "/sha1" in argv and thumb in argv and "/fd" in argv
            target_sys = Path(argv[-1])
            if fail_signtool_rc is not None:
                out_f.write_text("signtool simulated error\n", encoding="utf-8")
                return {"returncode": fail_signtool_rc, "timed_out": False, "stdout_dir_file": str(out_f), "stderr_file": str(err_f), "elapsed_s": 0.01}
            raw = bytearray(target_sys.read_bytes())
            if not skip_pe_cert_table:
                e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
                opt = e_lfanew + 24
                magic = struct.unpack_from("<H", raw, opt)[0]
                assert magic == 0x20B
                dd_sec = opt + 112 + 4 * 8
                sec_off = len(raw)
                cert_blob = b"PKCS7_FAKE_SIGNATURE_BLOCK_" + b"\x00" * 300
                raw.extend(cert_blob)
                struct.pack_into("<II", raw, dd_sec, sec_off, len(cert_blob))
                target_sys.write_bytes(raw)
            out_f.write_text("signtool simulated signed successfully\n", encoding="utf-8")
            return {"returncode": 0, "timed_out": False, "stdout_dir_file": str(out_f), "stderr_file": str(err_f), "elapsed_s": 0.01}

        return mock_runner, events

    def test_36_sign_driver_pre_write_validation_refusals(self) -> None:
        drv = make_minimal_pe(self.tmp / "hv_in.sys")
        cmd_exe = str(Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32/cmd.exe")
        for tag, dpath, odir, subj in [
            ("missing_drv", str(self.tmp / "nope.sys"), str(self.tmp / "o1"), "CN=MiniRedLabTestSign"),
            ("bad_suffix", str(self.tmp / "not_sys.txt"), str(self.tmp / "o2"), "CN=MiniRedLabTestSign"),
            ("bad_subject", str(drv), str(self.tmp / "o3"), "CN=evil,OU=x"),
        ]:
            with self.subTest(tag=tag):
                (self.tmp / "not_sys.txt").write_text("x", encoding="utf-8")
                with self.assertRaises(rcvl.ToolInputError):
                    rcvl.sign_test_driver_offline(dpath, odir, subject=subj, signtool_path=cmd_exe)
                self.assertFalse(Path(odir).exists())
        exist_out = self.tmp / "already_out"
        exist_out.mkdir()
        with self.assertRaises(rcvl.ToolInputError) as cm:
            rcvl.sign_test_driver_offline(drv, exist_out, signtool_path=cmd_exe)
        self.assertEqual(cm.exception.error_code, "sign_out_dir_already_exists")
        self.assertEqual(list(exist_out.iterdir()), [])

    def test_37_sign_happy_path_mock_no_pfx_no_password_store_cert_removed(self) -> None:
        drv = make_minimal_pe(self.tmp / "hv_src.sys")
        orig_bytes = drv.read_bytes()
        out_dir = self.tmp / "signed_out_ok"
        mock_runner, events = self._make_sign_mocks()
        fake_st = self.tmp / "signtool.exe"
        fake_st.write_bytes(b"MZ")
        res = rcvl.sign_test_driver_offline(drv, out_dir, signtool_path=str(fake_st), runner=mock_runner)
        self.assertEqual(res["status"], "pass", res)
        self.assertTrue(res["original_driver_unchanged"])
        self.assertEqual(drv.read_bytes(), orig_bytes)
        self.assertFalse(res["pfx_written"])
        self.assertFalse(res["password_used_or_on_argv"])
        self.assertTrue(res["cleanup_clean"])
        self.assertTrue(res["pe_security_directory"]["ok"])
        self.assertEqual(res["maturity_labels"]["driver_copy_test_signed_and_thumbprint_verified"], "proven")
        self.assertEqual(res["maturity_labels"]["host_root_or_trustedpublisher_store_modified"], "proven_false_by_design")
        self.assertEqual([e["kind"] for e in events], ["create_cert", "signtool_sign", "inspect_sig", "cleanup_cert"])
        for lf in (out_dir / "host_sign_logs").glob("*.stdout.bin"):
            self.assertNotIn(b"PRIVATE KEY", lf.read_bytes())

    def test_38_signtool_failure_still_runs_cert_cleanup(self) -> None:
        drv = make_minimal_pe(self.tmp / "hv_a.sys")
        out_dir = self.tmp / "signed_fail_st"
        mock_runner, events = self._make_sign_mocks(fail_signtool_rc=53)
        fake_st = self.tmp / "signtool.exe"
        fake_st.write_bytes(b"MZ")
        res = rcvl.sign_test_driver_offline(drv, out_dir, signtool_path=str(fake_st), runner=mock_runner)
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["failure"]["code"], "signtool_sign_failed")
        self.assertEqual(events[-1]["kind"], "cleanup_cert")
        self.assertTrue(res["cleanup_clean"])
        self.assertTrue(res["original_driver_unchanged"])

    def test_39_cleanup_failure_flips_signed_result_to_fail(self) -> None:
        drv = make_minimal_pe(self.tmp / "hv_b.sys")
        out_dir = self.tmp / "signed_cleanup_fail"
        mock_runner, _ = self._make_sign_mocks(cleanup_ok=False)
        fake_st = self.tmp / "signtool.exe"
        fake_st.write_bytes(b"MZ")
        res = rcvl.sign_test_driver_offline(drv, out_dir, signtool_path=str(fake_st), runner=mock_runner)
        self.assertEqual(res["status"], "fail")
        self.assertFalse(res["cleanup_clean"])
        self.assertFalse(res["ok"])

    def test_40_thumbprint_mismatch_and_missing_cert_table_caught(self) -> None:
        fake_st = self.tmp / "signtool.exe"
        fake_st.write_bytes(b"MZ")
        for idx, kw, want_code in [
            (1, {"wrong_thumb": True}, "signer_thumbprint_mismatch"),
            (2, {"skip_pe_cert_table": True}, "pe_cert_table_missing"),
        ]:
            drv = make_minimal_pe(self.tmp / f"hv_c{idx}.sys")
            out_dir = self.tmp / f"signed_bad_{idx}"
            mock_runner, events = self._make_sign_mocks(**kw)
            res = rcvl.sign_test_driver_offline(drv, out_dir, signtool_path=str(fake_st), runner=mock_runner)
            self.assertEqual(res["status"], "fail")
            self.assertEqual(res["failure"]["code"], want_code, res)
            self.assertEqual(events[-1]["kind"], "cleanup_cert")
            self.assertTrue(res["cleanup_clean"])

    def test_41_sign_ps_templates_parse_zero_errors_in_powershell_ast(self) -> None:
        import base64 as _b64
        tpls = {"PS_SIGN_CREATE_CERT": rcvl.PS_SIGN_CREATE_CERT, "PS_SIGN_CLEANUP_CERT": rcvl.PS_SIGN_CLEANUP_CERT, "PS_SIGN_INSPECT_SIGNATURE": rcvl.PS_SIGN_INSPECT_SIGNATURE}
        payload_p = self.tmp / "sign_ps_ast.json"
        payload_p.write_text(json.dumps({k: _b64.b64encode(v.encode("utf-16le")).decode("ascii") for k, v in tpls.items()}), encoding="utf-8")
        checker = self.tmp / "check_sign_ast.ps1"
        checker.write_text(
            "$m = Get-Content -LiteralPath $args[0] -Raw | ConvertFrom-Json\n"
            "$out = @()\n"
            "foreach ($prop in $m.PSObject.Properties) {\n"
            "  $src = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$prop.Value))\n"
            "  $errs = $null; $toks = $null\n"
            "  [void][System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$toks, [ref]$errs)\n"
            "  $out += @{ name = $prop.Name; errors = $errs.Count }\n"
            "}\n"
            "Write-Output ('__SIGN_AST__' + ($out | ConvertTo-Json -Compress))\n",
            encoding="utf-8",
        )
        r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(checker), str(payload_p)], capture_output=True, text=True, timeout=45)
        self.assertEqual(r.returncode, 0, r.stderr)
        line = [ln for ln in r.stdout.splitlines() if ln.startswith("__SIGN_AST__")][-1]
        rows = json.loads(line[len("__SIGN_AST__"):])
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual(row["errors"], 0, f"{row['name']} parse errors")

    def test_42_sign_cli_help_refusals_and_find_signtool(self) -> None:
        r_help = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "sign-test-driver", "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r_help.returncode, 0)
        self.assertIn("usage:", r_help.stdout)
        rc2, obj2, _ = self.cli(["sign-test-driver"])
        self.assertEqual(rc2, 2)
        self.assertEqual(obj2["status"], "error")
        st = rcvl.find_signtool()
        if st is not None:
            self.assertTrue(Path(st).is_file() and Path(st).name.lower() == "signtool.exe")

    def test_43_pe_security_directory_bounds_and_non_mz(self) -> None:
        p = self.tmp / "pe_sec_test.bin"
        p.write_bytes(b"NOT_A_PE_FILE_AT_ALL_" + b"\x00" * 600)
        self.assertEqual(rcvl.pe_security_directory_facts(p)["reason"], "not_mz")
        pe = make_minimal_pe(self.tmp / "pe_sec.sys")
        facts0 = rcvl.pe_security_directory_facts(pe)
        self.assertFalse(facts0["ok"])
        raw = bytearray(pe.read_bytes())
        struct.pack_into("<II", raw, 0x80 + 24 + 112 + 4 * 8, len(raw) + 5000, 512)
        pe.write_bytes(raw)
        f_bad = rcvl.pe_security_directory_facts(pe)
        self.assertFalse(f_bad["ok"])
        self.assertFalse(f_bad["in_bounds"])
        sec_off = len(raw)
        raw.extend(b"\x00" * 220)
        struct.pack_into("<II", raw, 0x80 + 24 + 112 + 4 * 8, sec_off, 220)
        pe.write_bytes(raw)
        f_ok = rcvl.pe_security_directory_facts(pe)
        self.assertTrue(f_ok["ok"])


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed: list[str] = []

    def startTest(self, test):  # noqa: N802 (unittest API)
        self.executed.append(test.id())
        super().startTest(test)



class RecordingRunner(unittest.TextTestRunner):
    resultclass = RecordingResult


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredReCustomVmmTests)
    buf = io.StringIO()
    runner = RecordingRunner(stream=buf, verbosity=1)
    result = runner.run(suite)
    failures = []
    for test, tb in list(result.failures) + list(result.errors):
        last_line = tb.strip().splitlines()[-1][:300] if tb.strip() else "unknown"
        failures.append({"test": test.id(), "summary": last_line})
    count = len(result.executed)
    failed_n = len(failures)
    skipped_n = len(result.skipped)
    passed_n = count - failed_n - skipped_n
    ok = (
        result.wasSuccessful() and failed_n == 0 and skipped_n == 0
        and count >= 35 and passed_n == count and result.testsRun == count
    )
    summary = {
        "status": "pass" if ok else "fail", "ok": bool(ok),
        "count": count, "passed": passed_n, "failed": int(failed_n + skipped_n),
        "failures": failures, "tests": result.executed, "skipped": skipped_n,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
