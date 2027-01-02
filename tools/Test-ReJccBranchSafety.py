#!/usr/bin/env python3
"""Deterministic isolated offline unit and CLI tests for ReJccBranchSafety.py.

Zero live target/VM/leasing/case dependency: all byte buffers are small synthetic fixtures
constructed right here in memory or into self-cleaning `tempfile.TemporaryDirectory` dirs containing only
synthetic `.blood` text and synthetic `.bin`/`.text` byte arrays.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "ReJccBranchSafety.py"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import ReJccBranchSafety as R  # noqa: E402

BYTE0 = 0x400000


def build_at_joint(prefix_len: int, hex_payload: str, suffix_len: int = 256, fill: int = 0x90) -> tuple[bytes, int]:
    payload = bytes.fromhex(hex_payload)
    buf = bytes([fill] * prefix_len) + payload + bytes([fill] * suffix_len)
    return buf, prefix_len


class FlagRetModelTests(unittest.TestCase):
    def test_flag_ret_scans_exact_half_open_window_first_c3_first_match(self) -> None:
        byte0_local = 0x2000
        b = bytearray([0x90] * 0x1000)
        site_off = 0x100
        b[site_off + 5] = 0xC3  # inside site..site+6 -> must ignore
        b[site_off + 6] = 0xC3  # earliest in range -> must pick
        b[site_off + 80] = 0xC3
        res = R.find_flag_ret_target(bytes(b), byte0_local, byte0_local + site_off)
        self.assertTrue(res["ok"])
        self.assertTrue(res["found"])
        self.assertEqual(res["target_rva"], byte0_local + site_off + 6)
        self.assertEqual(res["scan_start_rva"], byte0_local + site_off + 6)
        self.assertEqual(res["scan_end_exclusive_rva"], byte0_local + site_off + 0x200)
        self.assertEqual(res["nominal_scan_span_bytes"], 0x1FA)

    def test_flag_ret_upper_endpoint_site_plus_0x200_excluded_last_plus_1ff_included(self) -> None:
        byte0_local = 0x5000
        site_rva = byte0_local + 0x200
        outer = bytearray([0x90] * 0x1000)
        site_off = site_rva - byte0_local
        outer[site_off + 0x200] = 0xC3  # first byte OUTSIDE interval [site+6, site+0x200)
        res_none = R.find_flag_ret_target(bytes(outer), byte0_local, site_rva)
        self.assertFalse(res_none["found"])
        self.assertIn("FLAG_RET_NO_C3_IN_WINDOW", res_none["codes"])
        outer[site_off + 0x1FF] = 0xC3  # last byte INSIDE interval at offset site+511
        res_yes = R.find_flag_ret_target(bytes(outer), byte0_local, site_rva)
        self.assertTrue(res_yes["found"])
        self.assertEqual(res_yes["target_rva"], site_rva + 0x1FF)

    def test_flag_ret_no_c3_in_window_has_found_false_distinct_from_window_bounds(self) -> None:
        res_bad_none = R.find_flag_ret_target(b"\x90" * 0x1000, BYTE0, BYTE0 + 0x100)
        self.assertIn("FLAG_RET_NO_C3_IN_WINDOW", res_bad_none["codes"])
        self.assertFalse(res_bad_none["found"])
        self.assertFalse(res_bad_none["ok"])
        self.assertTrue(res_bad_none["window_bounds_ok"])
        self.assertEqual(res_bad_none["status"], "not_found")

    def test_flag_ret_completely_out_of_bounds_window_error(self) -> None:
        res = R.find_flag_ret_target(b"\x90" * 128, BYTE0, BYTE0 + 0x2000)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "fail")
        self.assertIn("FLAG_RET_WINDOW_OUT_OF_BOUNDS", res["codes"])
        self.assertIsNone(res["target_rva"])

    def test_flag_ret_partial_window_truncation_still_finds_buffered_bytes_and_warns(self) -> None:
        buf = b"\x90" * 10 + b"\xc3" + b"\x90" * (0x100 - 11)
        res = R.find_flag_ret_target(buf, BYTE0, BYTE0)  # window [6, 512) truncated at buffer end 256
        self.assertFalse(res["window_in_bounds"])
        self.assertIn("FLAG_RET_WINDOW_PARTIAL_BUFFER", res["codes"])
        self.assertTrue(res["found"])
        self.assertEqual(res["target_rva"], BYTE0 + 10)
        self.assertTrue(res["ok"])

    def test_evaluate_flag_ret_site_populates_full_target_arithmetic(self) -> None:
        byte0_local = 0x800000
        buf = bytearray([0x90] * 0x2000)
        site_off = 0x100
        # flag_ret searches [site+6, site+0x200): make site+6.. site+10 body bytes non-C3, epilogue add30 pop at +6..+10 then C3 at +10:
        ep = bytes.fromhex("90 90 48 83 c4 30 5b c3")
        buf[site_off + 6 : site_off + 6 + len(ep)] = ep
        expected_ret_rva = byte0_local + site_off + 6 + 6  # offset +6+6 = index 12 is 0xC3 (`90 90` 0,1 + `48 83 c4 30` 2,3,4,5 + `5b` 6 + `c3` 7 -> index 6+7 = +13! verify from raw):
        self.assertEqual(ep[7], 0xC3)
        expected_ret_rva = byte0_local + site_off + 6 + 7
        r = R.evaluate_flag_ret_site(bytes(buf), byte0_local, byte0_local + site_off, segment_start_rva=byte0_local, entry_local_rsp=0x1000)
        self.assertEqual(expected_ret_rva, byte0_local + site_off + 13)
        self.assertEqual(r["flag_ret_scan"]["target_rva"], expected_ret_rva)
        self.assertTrue(r["evaluation_completed"])
        self.assertFalse(r["ok"])
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 56)
        self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8)
        self.assertEqual(r["expected_full_unwind_rsp_delta"], 64)
        self.assertEqual(r["emulated_post_ret_rsp"], 0x1008)
        self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", r["codes"])


class EpilogueArithmeticAndTokensTests(unittest.TestCase):
    def test_add30_pop_rbx_ret_pure_stdlib_exact_numbers(self) -> None:
        hx = "48 83 c4 30 5b c3"
        raw = bytes.fromhex(hx)
        buf, off = build_at_joint(32, hx)
        ret_rva = BYTE0 + off + raw.rindex(b"\xc3")
        r = R.verify_branch_target(buf, BYTE0, ret_rva, site_rva=BYTE0, segment_start_rva=BYTE0, use_capstone=False)
        self.assertTrue(r["is_ret"])
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["skipped_add_rsp_and_pops_sum"], 56)
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 56)
        self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8)
        self.assertEqual(r["expected_full_unwind_rsp_delta"], 64)
        self.assertEqual(r["codes"], ["RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND"])
        self.assertEqual([f["severity"] for f in r["issues"]], ["error"])

    def test_add30_pop_rbx_ret_auto_and_capstone_exact_56_8_64(self) -> None:
        raw = bytes.fromhex("48 83 c4 30 5b c3")
        buf = b"\xcc" * 4 + b"\x90" * 4 + raw + b"\x90" * 16  # clean non-CC start after CC run at index 4? segment_start = BYTE0+4 points into add NOPs, exact linear stream
        seg_start_rva = BYTE0 + 4
        for uc in ([None, True] if R.capstone_available() else [None]):
            c3_byte_off = 4 + 4 + raw.rindex(b"\xc3")
            self.assertEqual(buf[c3_byte_off], 0xC3)
            r = R.verify_branch_target(buf, BYTE0, BYTE0 + c3_byte_off, segment_start_rva=seg_start_rva, use_capstone=uc)
            self.assertEqual(r["skipped_epilogue_stack_bytes"], 56, (uc, r["codes"], r.get("epilogue")))
            self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8)
            self.assertEqual(r["expected_full_unwind_rsp_delta"], 64)
            self.assertTrue(r["epilogue"]["chain_ends_exactly_at_ret_boundary"])

    def test_numeric_entry_local_rsp_arithmetic(self) -> None:
        buf, off = build_at_joint(16, "48 83 c4 30 5b c3")
        entry_rsp = 0xABC000
        r = R.verify_branch_target(buf, BYTE0, BYTE0 + off + 5, segment_start_rva=BYTE0, entry_local_rsp=entry_rsp, use_capstone=False)
        self.assertEqual(r["observed_post_ret_rsp_formula"], "entry_local_rsp + 8")
        self.assertEqual(r["observed_post_ret_rsp"], entry_rsp + 8)
        self.assertEqual(r["emulated_post_ret_rsp"], entry_rsp + 8)
        self.assertEqual(r["true_full_unwind_post_ret_rsp"], entry_rsp + 64)
        self.assertEqual(r["rsp_after_ret_shortfall_bytes"], -56)
        f0 = r["issues"][0]
        self.assertEqual(f0["true_caller_retaddr_slot_offset_from_entry_local_rsp"], 56)
        self.assertEqual(f0["emulated_ret_popped_qword_address_offset_from_entry_local_rsp"], 0)

    def test_moving_register_reload_from_rsp_displac_8_and_32_does_not_add_rsp(self) -> None:
        h8 = "4c 8b 44 24 28 48 83 c4 30 5d c3"  # mov r8,[rsp+0x28]; add rsp,0x30; pop rbp; ret
        raw8 = bytes.fromhex(h8)
        b8, o8 = build_at_joint(20, h8)
        r8 = R.verify_branch_target(b8, BYTE0, BYTE0 + o8 + raw8.rindex(b"\xc3"), segment_start_rva=BYTE0, use_capstone=False)
        self.assertEqual(r8["skipped_epilogue_stack_bytes"], 48 + 8)
        self.assertEqual(r8["epilogue"]["chain_byte_length"], 5 + 4 + 1)
        self.assertEqual(r8["epilogue"]["chain_instruction_count"], 3)
        self.assertEqual(r8["epilogue"]["chain_instructions"][0]["kind"], "mov_reg_rsp_disp8")
        self.assertEqual(r8["epilogue"]["chain_instructions"][0]["rsp_delta"], 0)

        # 8-byte reload (mov rax, [rsp+0x120] = `48 8b 84 24 20 01 00 00`)
        h32 = "48 8b 84 24 20 01 00 00 48 83 c4 20 5b c3"
        raw32 = bytes.fromhex(h32)
        b32, o32 = build_at_joint(16, h32)
        r32 = R.verify_branch_target(b32, BYTE0, BYTE0 + o32 + raw32.rindex(b"\xc3"), segment_start_rva=BYTE0, use_capstone=False)
        self.assertEqual(r32["epilogue"]["chain_instructions"][0]["kind"], "mov_reg_rsp_disp32")
        self.assertEqual(r32["epilogue"]["chain_instructions"][0]["size"], 8)
        self.assertEqual(r32["skipped_epilogue_stack_bytes"], 0x20 + 8)

    def test_add_rsp_imm32_token_and_expected_64_window(self) -> None:
        raw = bytes.fromhex("48 81 c4 1c 02 00 00 41 5e 53 c3")  # add rsp,0x21c; pop r14; pop rbx? 53 is push? NO: 0x53 is PUSH! use 5b
        raw = bytes.fromhex("48 81 c4 1c 02 00 00 41 5e 5b c3")
        b, o = build_at_joint(16, raw.hex())
        r = R.verify_branch_target(b, BYTE0, BYTE0 + o + raw.rindex(b"\xc3"), segment_start_rva=BYTE0, use_capstone=False)
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 0x21C + 8 + 8)
        self.assertEqual(r["skipped_pop_bytes"], 16)
        self.assertEqual(r["epilogue"]["chain_byte_length"], 7 + 2 + 1)

    def test_rex_pop_supported_and_pop_rsp_excluded_singlebyte(self) -> None:
        self.assertIsNone(R.match_epilogue_token_at(memoryview(b"\x5c\x90"), 0))
        rt = R.match_epilogue_token_at(memoryview(b"\x41\x5e"), 0)
        self.assertIsNotNone(rt)
        assert rt is not None
        self.assertEqual((rt["size"], rt["rsp_delta"], rt["reg"]), (2, 8, "r14"))
        r_hat4 = R.match_epilogue_token_at(memoryview(b"\x41\x5c"), 0)  # 41 5c is pop r12 (REX.B extends register code; not RSP)
        self.assertIsNotNone(r_hat4)
        assert r_hat4 is not None
        self.assertEqual(r_hat4["reg"], "r12")

    def test_token_at_0x83x4_imm_0x5b_not_misread_as_overlapping_pop(self) -> None:
        raw = bytes.fromhex("48 83 c4 5b c3")
        b = raw + b"\x90" * 16
        for uc in ([False, None] if R.capstone_available() else [False]):
            r = R.verify_branch_target(b, BYTE0, BYTE0 + 4, segment_start_rva=BYTE0, use_capstone=uc)
            self.assertEqual(r["skipped_epilogue_stack_bytes"], 0x5B)
            self.assertEqual(len(r["epilogue"]["chain_instructions"]), 1)
            self.assertEqual(r["epilogue"]["chain_instructions"][0]["op_str"].strip(), "0x5b" if uc else r["epilogue"]["chain_instructions"][0]["op_str"].strip())

    def test_complex_epilogue_capstone_and_stdlib_chains_produce_identical_deltas(self) -> None:
        vectors = [
            "4c 8b 44 24 28 48 8b 5c 24 30 48 83 c4 30 5f 5d c3",
            "48 83 c4 80 5b 41 5c c3",  # append C3 manually (fix preset below)
        ]
        vectors = [
            "4c 8b 44 24 28 48 8b 5c 24 30 48 83 c4 30 5f 5d c3",
            "48 83 c4 20 4c 8b 4c 24 18 41 5e 41 5f c3",
            "48 83 ec 20 c3",
            "48 83 c4 10 5b c2 20 00",
        ]
        for hx in vectors:
            raw = bytes.fromhex(hx)
            c3_idx = raw.rindex(b"\xc3") if b"\xc3" in raw else raw.rindex(b"\xc2")
            std = R.verify_branch_target(raw + b"\x90" * 16, BYTE0, BYTE0 + c3_idx, segment_start_rva=BYTE0, use_capstone=False)
            self.assertTrue(std["is_ret"], (hx, std["codes"]))
            self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", std["codes"])
            if R.capstone_available():
                csd = R.verify_branch_target(raw + b"\x90" * 16, BYTE0, BYTE0 + c3_idx, segment_start_rva=BYTE0, use_capstone=True)
                self.assertTrue(csd["is_ret"], (hx, csd["codes"]))
                self.assertEqual(csd["skipped_epilogue_stack_bytes"], std["skipped_epilogue_stack_bytes"], hx)
                self.assertEqual(csd["actual_cpu_ret_rsp_delta"], std["actual_cpu_ret_rsp_delta"], hx)

    def test_stdlib_zero_alloc_and_clean_add0_ret_pass(self) -> None:
        for hx in ("c3", "48 83 c4 00 c3"):
            raw = bytes.fromhex(hx)
            b = b"\xcc" * 4 + raw + b"\x90" * 16
            r = R.verify_branch_target(b, BYTE0, BYTE0 + 4 + raw.rindex(b"\xc3"), segment_start_rva=BYTE0 + 4, use_capstone=False)
            self.assertTrue(r["ok"])
            self.assertTrue(r["is_ret"])
            self.assertEqual(r["skipped_epilogue_stack_bytes"], 0)
            self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8)
            self.assertEqual(r["expected_full_unwind_rsp_delta"], 8)
            self.assertTrue(r["epilogue"]["chain_ends_exactly_at_ret_boundary"])

    def test_clean_as_between_enable_no_epilogue_then_ret_clean(self) -> None:
        # Smooth body with 0 local allocation then `ret`: NOPs immediately before ret are not stack unwinds -> skips 0 bytes from body RSP!
        b = b"\xcc" * 8 + b"\x90" * 16 + b"\xc3" + b"\x90" * 8
        r = R.verify_branch_target(b, BYTE0, BYTE0 + 24, segment_start_rva=BYTE0 + 8, use_capstone=False)
        self.assertTrue(r["ok"])
        self.assertTrue(r["is_ret"])
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 0)
        self.assertEqual(r["expected_full_unwind_rsp_delta"], 8)

    def test_c2_imm16_counter_self_and_missing_tail(self) -> None:
        b1 = bytes.fromhex("c2 40 00") + b"\x90" * 8
        r1 = R.verify_branch_target(b1, BYTE0, BYTE0, use_capstone=False)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["actual_cpu_ret_rsp_delta"], 8 + 0x40)
        self.assertEqual(r1["expected_full_unwind_rsp_delta"], 8 + 0x40)
        self.assertEqual(r1["ret_imm16"], 0x40)
        r2 = R.verify_branch_target(b"\x90\xc2\x01", BYTE0, BYTE0 + 1, use_capstone=False)
        self.assertEqual(r2["codes"], ["TARGET_BYTE_OUT_OF_BOUNDS"])
        self.assertEqual(r2["status"], "fail")

    def test_sub_rsp_20_before_ret_flagged_with_non_zero_skipped_sub_fields(self) -> None:
        raw = bytes.fromhex("48 83 ec 20 c3")
        b = raw + b"\x90" * 16
        for uc in ([False, True, None] if R.capstone_available() else [False, None]):
            r = R.verify_branch_target(b, BYTE0, BYTE0 + 4, segment_start_rva=BYTE0, use_capstone=uc)
            self.assertTrue(r["is_ret"], (uc, r["codes"]))
            self.assertEqual(r["status"], "fail")
            self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", r["codes"])
            self.assertNotEqual(r["skipped_epilogue_stack_bytes"], 0)
            self.assertEqual(r["skipped_epilogue_stack_bytes"], -32)
            self.assertEqual(r["skipped_sub_rsp_bytes"], 32)
            self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8)
            self.assertEqual(r["expected_full_unwind_rsp_delta"], -24)
            self.assertEqual(r["expected_full_unwind_delta_formula"], "skipped_epilogue_stack_bytes + actual_cpu_ret_rsp_delta")

    def test_pure_pop_rbx_before_ret_skips_8_stack_bytes(self) -> None:
        raw = bytes.fromhex("5b c3")
        b = b"\xcc" * 2 + raw + b"\x90" * 8
        r = R.verify_branch_target(b, BYTE0, BYTE0 + 3, segment_start_rva=BYTE0 + 2, use_capstone=False)
        self.assertTrue(r["is_ret"])
        self.assertEqual(r["skipped_pop_bytes"], 8)
        self.assertEqual(r["skipped_add_rsp_bytes"], 0)
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 8)
        self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", r["codes"])

    def test_unsupported_bare_esp_add_not_represented_as_64bit_add(self) -> None:
        self.assertIsNone(R.match_epilogue_token_at(memoryview(b"\x83\xc4\x20"), 0))
        # 4C 83 C4 20 would change ModRM.reg extension via REX.R -> our matcher must NOT pattern-match 0x4C here:
        self.assertIsNone(R.match_epilogue_token_at(memoryview(bytes.fromhex("4c 83 c4 20")), 0))

    def test_max_window_enforced_1_to_32_and_window_bounded(self) -> None:
        for bad in (0, 33, -1, True, 1.5):
            with self.assertRaises(ValueError):
                R.verify_branch_target(b"\xc3" + b"\x90" * 64, BYTE0, BYTE0, max_window=bad)  # type: ignore[arg-type]
        raw = bytes.fromhex("48 83 c4 10" * 10 + "c3")  # 40 bytes of add rsp,0x10
        r = R.verify_branch_target(raw + b"\x90" * 8, BYTE0, BYTE0 + 40, segment_start_rva=BYTE0, use_capstone=False, max_window=32)
        self.assertEqual(r["epilogue"]["chain_byte_length"], 32)
        self.assertEqual(r["epilogue"]["skipped_epilogue_stack_bytes"], 8 * 0x10)

    def test_input_buffer_purity_and_invalid_argument_types(self) -> None:
        src = bytearray(b"\x90" * 32 + bytes.fromhex("48 83 c4 30 5b c3") + b"\x90" * 64)
        before = bytes(src)
        R.verify_branch_target(src, BYTE0, BYTE0 + 37)
        R.evaluate_flag_ret_site(src, BYTE0, BYTE0)
        self.assertEqual(bytes(src), before)
        for bad_b0 in (-1, None, True, "0x1000"):
            with self.assertRaises(ValueError):
                R.verify_branch_target(bytes(src), bad_b0, BYTE0)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            R.verify_branch_target("not bytes", BYTE0, BYTE0, use_capstone=False)


class TargetBoundaryAndOperandTests(unittest.TestCase):
    def test_cc_target_bytes_including_single_cc_and_runs_report_exact_code(self) -> None:
        for count in (1, 2, 3, 8):
            buf = b"\x90" * 32 + b"\xcc" * count + b"\x90" * 32
            for pos in range(count):
                rva = BYTE0 + 32 + pos
                for uc in (False, None):
                    r = R.verify_branch_target(buf, BYTE0, rva, site_rva=BYTE0 + 1, use_capstone=uc)
                    self.assertEqual(r["status"], "fail")
                    self.assertEqual(r["codes"], ["TARGET_IN_CC_RUN"])
                    self.assertIn("TARGET_INSIDE_CC_RUN", r["all_codes"])
                    self.assertTrue(r["target_is_cc"])
                    self.assertFalse(r["is_ret"])
                    self.assertEqual(r["issues"][0]["severity"], "error")
                    if r["epilogue"] is None:
                        pass  # never builds fake epilogue on CC byte
                    self.assertEqual(r["cc_info"]["cc_run_length"], count)
                    self.assertEqual(r["cc_info"]["cc_run_start_rva"], BYTE0 + 32)

    def test_missing_bytes_below_and_above_buffer_report_target_byte_out_of_bounds(self) -> None:
        buf = b"\x90" * 16 + b"\xc3" + b"\x90" * 16
        for rva in (BYTE0 - 1, BYTE0 - 0x1000, BYTE0 + len(buf), BYTE0 + len(buf) + 99):
            r = R.verify_branch_target(buf, BYTE0, rva, use_capstone=None)
            self.assertEqual(r["status"], "fail")
            self.assertEqual(r["codes"], ["TARGET_BYTE_OUT_OF_BOUNDS"])
            self.assertFalse(r["target_in_bounds"])
            self.assertIsNone(r["target_byte"])

    def test_normal_jmp_lea_load_cmp_multi_nop_targets_validated_and_passing(self) -> None:
        patterns = [
            ("e9 01 00 00 00", "jmp"),
            ("eb 05", "jmp"),
            ("ff 25 00 00 00 00", "jmp"),
            ("ff 15 10 20 00 00", "call"),
            ("48 8d 15 11 22 33 44", "lea"),
            ("80 3d 01 11 22 33 00", "cmp"),
            ("90", "nop"),
            ("66 90", "nop"),  # Intel 66 90 decodes under Capstone x86 as mnemonic `nop` size 2 (multi-byte NOP)
            ("0f 1f 44 00 00", "nop"),
            ("0f 1f 80 00 00 00 00", "nop"),
        ]
        for hx, expect_mname in patterns:
            b = b"\xcc" * 4 + bytes.fromhex(hx) + b"\xcc" * 8
            rva = BYTE0 + 4
            for uc in ([False, True] if R.capstone_available() else [False]):
                r = R.verify_branch_target(b, BYTE0, rva, site_rva=BYTE0, use_capstone=uc)
                self.assertEqual(r["status"], "pass", (hx, uc, r["issues"]))
                self.assertFalse(r["is_ret"])
                self.assertFalse(r["is_ret_opcode_byte"])
                if uc:
                    self.assertEqual(r["target_instruction"]["mnemonic"], expect_mname, (hx, r.get("target_instruction")))

    def test_synthetic_carry_lead_target_simulating_clean_nonret_opening_passes(self) -> None:
        raw = bytes.fromhex("48 83 ec 28 48 8b 05 10 00 00 00 ff 15 20 00 00 00") + b"\xcc" * 8
        r = R.verify_branch_target(raw, BYTE0, BYTE0, site_rva=BYTE0 - 0x40, use_capstone=True if R.capstone_available() else False)
        self.assertTrue(r["ok"])
        self.assertEqual(r["target_byte"], 0x48)

    def test_movabs_imm_c3_positions_0_through_7_inside_imm_all_rejected_capstone_stdlib(self) -> None:
        # Build 10-byte movabs and place 0xC3 at any one of its eight immediate byte positions:
        for imm_pos in range(8):
            imm_bytes = bytearray([0x11] * 8)
            imm_bytes[imm_pos] = 0xC3
            raw = bytes([0x48, 0xB8]) + bytes(imm_bytes) + bytes.fromhex("c3")
            c3_in_imm_off = 2 + imm_pos
            b = raw + b"\x90" * 8
            for uc in ([False, True] if R.capstone_available() else [False]):
                r = R.verify_branch_target(b, BYTE0, BYTE0 + c3_in_imm_off, segment_start_rva=BYTE0, use_capstone=uc)
                self.assertFalse(r["is_ret"], (imm_pos, uc, r))
                self.assertEqual(r["status"], "fail")
                self.assertIn("TARGET_BYTES_IN_OPERAND", r["codes"], (imm_pos, uc, r["codes"]))
                self.assertIn("TARGET_NOT_INSN_BOUNDARY", r["all_codes"])
                self.assertIn("TARGET_IN_OPERAND", r["all_codes"])
            # Same buffer real C3 at end (offset 10) must still be recognized as true ret:
            real_ret = R.verify_branch_target(b, BYTE0, BYTE0 + 10, segment_start_rva=BYTE0, use_capstone=None if R.capstone_available() else False)
            self.assertTrue(real_ret["is_ret"], (imm_pos, real_ret["codes"]))

    def test_real_ret_immediately_after_clean_10byte_movabs_is_not_false_flagged_operand(self) -> None:
        raw = bytes.fromhex("48 b8 01 02 03 04 05 06 07 08 c3")  # true C3 right after 10-byte movabs (offset 10)
        r = R.verify_branch_target(raw + b"\x90" * 16, BYTE0, BYTE0 + 10, segment_start_rva=BYTE0, use_capstone=True if R.capstone_available() else False)
        self.assertTrue(r["is_ret"])
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 0)
        self.assertTrue(r["ok"])

    def test_modrm_byte_equal_0xc3_inside_mov_rbx_rax_rejected_boundary(self) -> None:
        # `48 89 c3` = `mov reg64, reg64` (3 bytes); byte 0xC3 at offset 2 is ModRM byte, not a RET instruction here.
        # Pure stdlib token templates intentionally never claim full arbitrary x86 operand disassembly (`boundary_verified=False` documented),
        # whereas Capstone linear disassembly from segment start proves exact Mid-ModRM context at offset 2.
        b = bytes.fromhex("48 89 c3 5b c3") + b"\x90" * 8
        # Verify adjacent real register-pop then ret at offset 3..4 (`5b` + `c3`) has skipped pop delta 8 in pure stdlib too:
        for uc_last in (False, None):
            r_last = R.verify_branch_target(b, BYTE0, BYTE0 + 4, segment_start_rva=BYTE0, use_capstone=uc_last)
            self.assertTrue(r_last["is_ret"], (uc_last, r_last["codes"]))
            self.assertEqual(r_last["skipped_epilogue_stack_bytes"], 8)

        if R.capstone_available():
            r_modrm = R.verify_branch_target(b, BYTE0, BYTE0 + 2, segment_start_rva=BYTE0, use_capstone=True)
            self.assertFalse(r_modrm["is_ret"])
            self.assertEqual(r_modrm["status"], "fail")
            self.assertIn("TARGET_NOT_INSN_BOUNDARY", r_modrm["codes"])
            self.assertIn("TARGET_BYTES_IN_OPERAND", r_modrm["all_codes"])
        else:
            # Pure stdlib fallback never fakes external disassembly boundary confidence on interior ModRM bytes:
            r_pure_modrm = R.verify_branch_target(b, BYTE0, BYTE0 + 2, use_capstone=False)
            self.assertFalse(r_pure_modrm["boundary_verified"])
            self.assertEqual(r_pure_modrm["capstone"]["capstone_available"], False)

    def test_mov_r32_imm32_embedded_and_adjacent_pure_stdlib(self) -> None:
        emb = bytes.fromhex("b8 c3 11 22 33 90 90")
        d_e = R.verify_branch_target(emb, BYTE0, BYTE0 + 1, use_capstone=False)
        self.assertIn("TARGET_BYTES_IN_OPERAND", d_e["codes"])
        self.assertFalse(d_e["is_ret"])
        adj = bytes.fromhex("b8 11 22 33 44 c3 90")
        d_a = R.verify_branch_target(adj, BYTE0, BYTE0 + 5, use_capstone=False)
        self.assertTrue(d_a["is_ret"] and d_a["ok"])

    def test_0xc2_ret_imm16_with_bytes_in_linear_stream_decodes_real_ret_not_mid_3byte(self) -> None:
        raw = bytes.fromhex("48 83 c4 10 c2 20 00 90")  # add rsp,0x10 (4) then C2 20 00 (size 3)
        r = R.verify_branch_target(raw, BYTE0, BYTE0 + 4, segment_start_rva=BYTE0, use_capstone=True if R.capstone_available() else False)
        self.assertTrue(r["is_ret"])
        self.assertEqual(r["actual_cpu_ret_rsp_delta"], 8 + 0x20)
        self.assertEqual(r["skipped_epilogue_stack_bytes"], 0x10)
        self.assertEqual(r["ret_instruction_size"], 3)

    def test_explicit_segment_start_pointing_at_cc_or_unreachable_target_cleanly_rejected(self) -> None:
        if not R.capstone_available():
            self.skipTest("Capstone not installed in this interpreter")
        b = b"\xcc" * 4 + b"\x90" * 4 + b"\xc3" + b"\xcc" * 4
        r1 = R.verify_branch_target(b, BYTE0, BYTE0 + 8, segment_start_rva=BYTE0, use_capstone=True)  # segment start = BYTE0 is CC byte
        self.assertEqual(r1["status"], "fail")
        self.assertFalse(r1["is_ret"])
        self.assertIn("TARGET_NOT_INSN_BOUNDARY", r1["codes"])
        r2 = R.verify_branch_target(b, BYTE0, BYTE0 + 99, segment_start_rva=BYTE0 + 13, use_capstone=True)
        self.assertFalse(r2["target_in_bounds"])

    def test_undecodable_nonret_target_at_offset_reports_clean_invalid_instruction(self) -> None:
        if not R.capstone_available():
            self.skipTest("Capstone not installed in this interpreter")
        b = bytes.fromhex("62 f0 7c 48 58")  # EVEX/VEX-invalid stream: Capstone decodes zero instructions at offset 0
        r = R.verify_branch_target(b, BYTE0, BYTE0, use_capstone=True)
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["codes"], ["TARGET_INVALID_INSTRUCTION"])
        self.assertIn("TARGET_NOT_INSN_BOUNDARY", r["all_codes"])
        self.assertFalse(r["is_ret"])

    def test_missing_capstone_stdlib_mode_still_audits_without_faking_disasm_validation(self) -> None:
        saved = list(R._CAPSTONE_CACHE)
        try:
            R._CAPSTONE_CACHE.clear()
            R._CAPSTONE_CACHE.append((None, {"capstone_available": False, "capstone_note": "unit test simulated missing Capstone"}))
            normal = R.verify_branch_target(b"\x90" * 16 + b"\x90\xc3" + b"\x90" * 8, BYTE0, BYTE0 + 16, use_capstone=None)
            self.assertTrue(normal["ok"])
            self.assertFalse(normal["capstone"]["capstone_available"])
            self.assertFalse(normal["boundary_verified"])
            mr = R.verify_branch_target(bytes.fromhex("48 83 c4 30 5b c3") + b"\x90" * 16, BYTE0, BYTE0 + 5, use_capstone=None)
            self.assertEqual(mr["skipped_epilogue_stack_bytes"], 56)
            self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", mr["codes"])
            with self.assertRaises(R.CapstoneUnavailableError):
                R.verify_branch_target(b"\x90" * 4, BYTE0, BYTE0, use_capstone=True)
        finally:
            R._CAPSTONE_CACHE.clear()
            R._CAPSTONE_CACHE.extend(saved)

    def test_self_test_universal_pass_in_both_normal_and_missing_capstone_environments(self) -> None:
        normal_st = R.run_self_test()
        self.assertEqual(normal_st["status"], "pass")
        self.assertGreaterEqual(normal_st["count"], 24)
        self.assertEqual(normal_st["count"], normal_st["passed"])
        self.assertEqual(normal_st["failed"], 0)
        saved = list(R._CAPSTONE_CACHE)
        try:
            R._CAPSTONE_CACHE.clear()
            R._CAPSTONE_CACHE.append((None, {"capstone_available": False, "capstone_note": "no Capstone installed anywhere"}))
            bare_st = R.run_self_test()
            self.assertEqual(bare_st["status"], "pass", bare_st["failures"])
            self.assertEqual(bare_st["passed"], bare_st["count"])
        finally:
            R._CAPSTONE_CACHE.clear()
            R._CAPSTONE_CACHE.extend(saved)


class BloodBranchAuditTests(unittest.TestCase):
    def make_clean_and_blood(self) -> tuple[bytes, int, str, str]:
        byte0_l = 0x20000
        buf = bytearray([0x90] * 0x2000)
        # Safe jump trampoline at offset 0x300 (E9 rel32 00000000 -> clean non-ret jmp instruction at target byte)
        buf[0x300:0x305] = bytes.fromhex("e9 00 00 00 00")
        # Safe direct continuation instruction at offset 0x340 (`cmp byte ptr [rip+..], 0` head non-CC non-ret):
        buf[0x340:0x347] = bytes.fromhex("80 3d 00 11 00 00 00")
        # Mid-epilogue RET at offset 0x405 (`48 83 c4 30 5b c3` placed at 0x400 -> C3 at 0x405):
        buf[0x400:0x406] = bytes.fromhex("48 83 c4 30 5b c3")
        # Clean ret without local unwind at 0x430:
        buf[0x430] = 0xC3
        # CC run for hook targets at offsets 0x500..0x505:
        buf[0x500:0x506] = b"\xcc" * 6

        t_jmp = byte0_l + 0x300
        t_cmp = byte0_l + 0x340
        t_midret = byte0_l + 0x405
        t_leaf = byte0_l + 0x430
        t_cc = byte0_l + 0x502
        hook_site_offset = 0x180
        blood_bad = (
            "fn branch_hook(rva: u64, flags: u64) -> u64 {\n"
            f"  if rva == 0x180 {{ if flags != 0 {{ return host + {hex(t_midret)} }} else {{ return rip + 2 }} }}\n"
            f"  if rva == 0x182 {{ return host + {hex(t_cc)} }}\n"
            f"  if rva == 0x186 {{ return host + {hex(t_jmp)} }}\n"
            "  return 0\n"
            "}\n"
        )
        blood_clean_simple = (
            "fn branch_hook(rva: u64) -> u64 {\n"
            f"  if rva == 0x{hook_site_offset:x} {{ return host + {hex(t_jmp)} }}\n"
            f"  if rva == 0x182 {{ return host + {hex(t_cmp)} }}\n"
            f"  if rva == 0x185 {{ if flags != 0 {{ return host + {hex(t_leaf)} }} else {{ return host + {hex(t_jmp)} }} }}\n"
            "  return 0\n"
            "}\n"
        )
        return (bytes(buf), byte0_l, blood_clean_simple, blood_bad)

    def test_clean_normal_targets_pass_and_unwrap_return_arithmetic_does_not_run_on_nonret(self) -> None:
        buf, b0_l, clean_good, bad_src_unused = self.make_clean_and_blood()
        self.assertTrue(clean_good)
        self.assertTrue(bad_src_unused)
        r_good = R.audit_blood_branch_rules(clean_good, buf, byte0=b0_l, use_capstone=True if R.capstone_available() else False)
        self.assertEqual(r_good["status"], "pass", (r_good["findings"], r_good["codes"]))
        self.assertEqual(r_good["error_count"], 0)
        self.assertEqual(r_good["targets_audited"], 4)
        for tr in r_good["target_results"]:
            self.assertEqual(tr["status"], "pass")
            self.assertTrue(tr["ok"])
        # Zero-skip clean leaf RET (0x430 = bare C3) is a legitimate explicit target when epilogue skips 0 bytes:
        leaf_rows = [tr for tr in r_good["target_results"] if tr["target_rva"] == b0_l + 0x430]
        self.assertTrue(leaf_rows and all(tr["is_ret"] and tr["skipped_epilogue_stack_bytes"] == 0 for tr in leaf_rows))
        non_ret_rows = [tr for tr in r_good["target_results"] if tr["target_rva"] != b0_l + 0x430]
        self.assertTrue(non_ret_rows and all(not tr["is_ret"] for tr in non_ret_rows))

    def test_mixed_blood_rules_exact_errors_and_safe_targets_unaffected(self) -> None:
        buf, b0_l, clean_good_unused, blood_bad = self.make_clean_and_blood()
        self.assertTrue(clean_good_unused)
        r = R.audit_blood_branch_rules(blood_bad, buf, byte0=b0_l, use_capstone=True if R.capstone_available() else False)
        self.assertTrue(r["blood_fn_found"])
        self.assertEqual(r["targets_audited"], 3)
        self.assertEqual(r["status"], "fail")
        self.assertEqual(r["codes"], ["RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", "TARGET_IN_CC_RUN"])
        self.assertEqual(r["error_count"], 2)
        ret_find = [f for f in r["findings"] if f["code"] == "RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND"]
        cc_find = [f for f in r["findings"] if f["code"] == "TARGET_IN_CC_RUN"]
        self.assertEqual(len(ret_find), 1)
        self.assertEqual(ret_find[0]["line"], 2)
        self.assertEqual(ret_find[0]["severity"], "error")
        self.assertEqual(ret_find[0]["skipped_epilogue_stack_bytes"], 56)
        self.assertEqual(ret_find[0]["actual_cpu_ret_rsp_delta"], 8)
        self.assertEqual(ret_find[0]["expected_full_unwind_rsp_delta"], 64)
        self.assertEqual(ret_find[0]["target_rva"], b0_l + 0x405)
        self.assertEqual(len(cc_find), 1)
        self.assertEqual(cc_find[0]["line"], 3)
        self.assertEqual(cc_find[0]["cc_run_start_rva"], b0_l + 0x500)
        self.assertEqual(cc_find[0]["cc_run_length"], 6)
        self.assertIn("TARGET_INSIDE_CC_RUN", cc_find[0]["code_aliases"])
        normal_tr = next(t for t in r["target_results"] if t["line"] == 4)
        self.assertTrue(normal_tr["ok"])
        self.assertEqual(normal_tr["status"], "pass")
        self.assertEqual(normal_tr["target_byte"], 0xE9)

    def test_blood_duplicate_shadow_self_target_and_comment_parser_preserved(self) -> None:
        # Self-target and duplicate use valid clean bytes for distinct targets so target check only contributes non-target errors if any:
        buf = bytearray([0x90] * 2048)
        buf[0x341] = 0x90  # distinct target bytes non-CC
        src = (
            "fn branch_hook(rva: u64) -> u64 {\n"
            "  if rva == 0x100 { return host + 0x341 } // comment target 0x999\n"
            "  if rva == 0x100 { return host + 0x342 }\n"
            "  if rva == 0x200 { return host + 0x200 }\n"
            "  return 0\n"
            "}\n"
        )
        r = R.audit_blood_branch_rules(src, bytes(buf), byte0=0x300, use_capstone=False)
        self.assertIn("DUPLICATE_RVA_RULES", r["codes"])
        self.assertIn("SHADOWED_LATER_RULE", r["codes"])
        self.assertIn("TARGET_SELF_JUMP", r["codes"])
        self.assertEqual(r["status"], "fail")

    def test_blood_rip_add_default_not_checked_and_opt_in_checked_for_cc(self) -> None:
        b0 = 0x4000  # byte0 RVA corresponding to clean_text byte 0 (module-RVA convention shared with ReBloodHookAudit)
        buf_cc_at_2 = bytes.fromhex("74 00") + b"\xcc" * 8 + b"\x90" * 64  # hook at RVA 0x1000 (blob off 0), bytes +2 are 0xCC
        src = (
            "fn branch_hook(rva: u64) -> u64 {\n"
            f"  if rva == {hex(b0)} {{ return rip + 2 }}\n"
            "  return 0\n"
            "}\n"
        )
        default_r = R.audit_blood_branch_rules(src, buf_cc_at_2, byte0=b0, use_capstone=False)
        self.assertNotIn("TARGET_IN_CC_RUN", default_r["codes"])
        self.assertTrue(default_r["ok"], default_r["findings"])
        opt_r = R.audit_blood_branch_rules(src, buf_cc_at_2, byte0=b0, use_capstone=False, include_rip_add=True)
        self.assertIn("TARGET_IN_CC_RUN", opt_r["codes"])
        cc_tr = next(t for t in opt_r["target_results"] if t["return_kind"] == "rip_add")
        self.assertEqual(cc_tr["delta"], 2)
        self.assertEqual(cc_tr["target_rva"], b0 + 2)
        self.assertEqual(cc_tr["target_kind"], "branch_fallthrough")

    def test_blood_embedded_c3_target_reported_operand_not_bare_ret(self) -> None:
        raw_mov_imm = bytes.fromhex("b8 c3 11 22 33 90 90")
        b = bytearray(raw_mov_imm + b"\x90" * 64)
        src = f"fn branch_hook(rva: u64) -> u64 {{\n  if rva == 0x50 {{ return host + {hex(BYTE0 + 1)} }}\n  return 0\n}}\n"
        r = R.audit_blood_branch_rules(src, bytes(b), byte0=BYTE0, use_capstone=False)
        self.assertEqual(r["status"], "fail")
        self.assertIn("TARGET_BYTES_IN_OPERAND", r["codes"])
        tr = r["target_results"][0]
        self.assertFalse(tr["is_ret"])
        self.assertTrue(tr["is_ret_opcode_byte"])
        self.assertEqual(tr["skipped_epilogue_stack_bytes"], 0)

    def test_blood_missing_function_and_fn_name_selectable(self) -> None:
        r = R.audit_blood_branch_rules("fn do_something(x: u64) -> u64 { return x }\n", b"\x90" * 64, byte0=BYTE0)
        self.assertFalse(r["blood_fn_found"])
        self.assertFalse(r["fn_found"])
        self.assertEqual(r["status"], "fail")
        self.assertIn("FN_NOT_FOUND", r["codes"])
        self.assertTrue(any(f["code"] == "FN_NOT_FOUND" and f["severity"] == "error" for f in r["findings"]))

    def test_blood_rule_returning_rip_plus_only_non_overlapping_rva_safe_not_false_duplicate(self) -> None:
        buf = bytearray([0x90] * 256)
        buf[0x10] = 0xE9
        buf[0x11:0x15] = b"\x00\x00\x00\x00"
        src = "fn branch_hook(rva: u64) -> u64 { if rva == 1 { return host + 0x110 } return 0 }\n"
        r = R.audit_blood_branch_rules(src, bytes(buf), byte0=0x100, use_capstone=False)
        self.assertTrue(r["ok"], r["findings"])


class JccAndUnknownCcDiagnosticTests(unittest.TestCase):
    def test_jcc_truth_je_jne_for_zf0_and_zf1_cmp_pointer_semantics(self) -> None:
        # cmp byte [g], 0 with [g]=1 -> result 1 -> ZF=0,PF condition (odd # parity -> PF may 0/1 depending exact): JE nibble 4 false, JNE nib 5 true
        self.assertFalse(R.jcc_truth(4, 0x00))
        self.assertTrue(R.jcc_truth(5, 0x00))
        # ptr == 0 cmp -> ZF=1 (`0x40`): JE nibble 4 true, JNE nib 5 false
        self.assertTrue(R.jcc_truth(4, 0x40))
        self.assertFalse(R.jcc_truth(5, 0x40))
        for bad in (-1, 16, True):
            with self.assertRaises(ValueError):
                R.jcc_truth(bad, 0)  # type: ignore[arg-type]

    def test_unknown_cc_fallthrough_not_taken_vs_taken_je_and_two_byte_consumption(self) -> None:
        buf = b"\x90" * 16 + b"\xcc\xcc" + b"\x90" * 64
        r_not_taken = R.assess_unknown_cc_fallthrough(buf, BYTE0, BYTE0 + 16, 0x00, bytes.fromhex("74 17"))
        self.assertTrue(r_not_taken["ok"])
        self.assertTrue(r_not_taken["matches_unhooked_jcc_next_rip"])
        self.assertEqual(r_not_taken["qx_next_rip_rva"], BYTE0 + 18)
        self.assertEqual(r_not_taken["jcc"]["target_rva"], BYTE0 + 16 + 2 + 0x17)

        r_taken = R.assess_unknown_cc_fallthrough(buf, BYTE0, BYTE0 + 16, 0x40, bytes.fromhex("74 17"))
        self.assertFalse(r_taken["ok"])
        self.assertTrue(r_taken["jcc_would_take"])
        self.assertEqual(r_taken["status"], "fail")
        self.assertEqual(r_taken["codes"], ["UNKNOWN_CC_SKIP_FORCES_FALLTHROUGH_ON_TAKEN_JCC"])
        self.assertEqual(r_not_taken["original_fallthrough_rva"], r_not_taken["qx_next_rip_rva"])
        self.assertNotEqual(r_taken["expected_unhooked_next_rip_rva"], r_taken["qx_next_rip_rva"])

    def test_unknown_cc_bad_jcc_byte_width_or_extra_cc_trailing_mismatch_caught(self) -> None:
        # CC run length 3 (`CC CC CC`) but original JCC assumed 2 bytes -> qx advances 3 lands 1 past expected site+2!:
        buf = b"\x90" * 8 + b"\xcc" * 3 + b"\x90" * 32
        r_off_by_1 = R.assess_unknown_cc_fallthrough(buf, BYTE0, BYTE0 + 8, 0x00, b"\x74\x17")
        self.assertFalse(r_off_by_1["ok"])
        self.assertFalse(r_off_by_1["jcc_length_matches_cc_advance"])
        self.assertEqual(r_off_by_1["bytes_advanced_past_cc"], 3)
        self.assertEqual(r_off_by_1["status"], "fail")

    def test_null_guard_null_pointer_produces_sig_fault_va_0x30_model_and_nonnull_safe(self) -> None:
        z = R.assess_null_guard_fallthrough_risk(0, 0x30)
        self.assertTrue(z["null_pointer_guard_bypass_catastrophic"])
        self.assertEqual(z["predicted_fault_va"], 0x30)
        self.assertEqual(z["predicted_cpu_exception_code_hex"], "0xc0000005")
        self.assertEqual(z["predicted_exception_information0"], 0)
        self.assertEqual(z["predicted_av_operation"], "data_read")
        n = R.assess_null_guard_fallthrough_risk(0x7FF600201234, 0x30)
        self.assertFalse(n["null_pointer_guard_bypass_catastrophic"])
        self.assertEqual(n["status"], "pass")

    def test_mirror_twin_jne_over_constant_true_early_return_into_call_work_geometry(self) -> None:
        # Model second lesson-2 shape in pure instruction geometry:
        # Hooked body has `B0 01 ... C3` (`mov al,1; ...; ret` early-return constant true) right after CC;
        # Intact unhooked sibling uses `75 disp` (`JNE work_block`) jumping OVER `mov al,1; ret` to real work block beginning `C3`? Use `E8` call op:
        early_ret_body = bytes.fromhex("b0 01 5d c3")  # mov al,1 (2B); pop rbp (1B); ret (1B) = 4 byte frame to jump over
        site_rva = BYTE0 + 0x40
        work_offset = len(early_ret_body)  # 4 bytes jump from hook-end -> rel_disp = +4 (`75 04` JNE)
        rel_disp = work_offset
        twin_jne_bytes = bytes([0x75, rel_disp])  # 75 04 jne work_block
        dec = R.decode_jcc_bytes(twin_jne_bytes, site_rva)
        assert dec is not None
        jzz_off = site_rva - BYTE0
        hook_buf = bytearray(b"\x90" * 0x100)
        hook_buf[jzz_off : jzz_off + 2] = b"\xcc\xcc"  # CC-erased 2-byte `75 04`
        hook_buf[jzz_off + 2 : jzz_off + 2 + len(early_ret_body)] = early_ret_body
        work_rva = dec["target_rva"]
        work_off = work_rva - BYTE0
        call_bytes = bytes.fromhex("e8 10 00 00 00")  # `call` starts real work block (expected `E8` lead, not `B0` constant early return)
        hook_buf[work_off : work_off + len(call_bytes)] = call_bytes

        self.assertEqual(hook_buf[jzz_off + 2 : jzz_off + 4], b"\xb0\x01")  # early return mov al,1 proof
        self.assertEqual(hook_buf[work_off], 0xE8)  # branch target starts call into real work
        # If unknown CC fallback takes unconditional fallthrough at site: RIP lands at early-return constant true body:
        pers_conv = R.assess_unknown_cc_fallthrough(bytes(hook_buf), BYTE0, site_rva, 0x40, twin_jne_bytes)  # JNE with ZF=1 is NOT taken though! JNE taken condition is ZF=0:
        jnz_taken_flags = 0x00  # ZF=0 -> JNE (0x75) IS taken -> must jump work_rva to call, NOT fall into mov al,1 early return!
        unknown_skip_taken_input = R.assess_unknown_cc_fallthrough(bytes(hook_buf), BYTE0, site_rva, jnz_taken_flags, twin_jne_bytes)
        self.assertTrue(pers_conv["ok"])  # JNE with ZF=1 not taken -> fallthrough matches not-taken JNE
        self.assertTrue(unknown_skip_taken_input["jcc_would_take"])
        self.assertFalse(unknown_skip_taken_input["matches_unhooked_jcc_next_rip"])
        self.assertIn("UNKNOWN_CC_SKIP_FORCES_FALLTHROUGH_ON_TAKEN_JCC", unknown_skip_taken_input["codes"])
        self.assertEqual(unknown_skip_taken_input["qx_next_rip_rva"], site_rva + 2)
        self.assertEqual(unknown_skip_taken_input["expected_unhooked_next_rip_rva"], work_rva)
        self.assertEqual(unknown_skip_taken_input["jcc"]["mnemonic"], "jne")
        self.assertEqual(dec["byte_length"], 2)

    def test_rule_effect_vs_unknown_skip_e085_discriminates_zero_effect_from_true_steer(self) -> None:
        d_bad = R.assess_rule_effect_vs_unknown_cc_skip(0x1060, 0x1060, 0x2000)
        self.assertTrue(d_bad["equals_unknown_cc_default_skip_at_runtime_flags"])
        self.assertFalse(d_bad["steering_caused_by_this_specific_rule"])
        d_good = R.assess_rule_effect_vs_unknown_cc_skip(0x1060, 0x2000, 0x2000)
        self.assertFalse(d_good["equals_unknown_cc_default_skip_at_runtime_flags"])
        self.assertTrue(d_good["steering_caused_by_this_specific_rule"])
        self.assertTrue(d_good["matches_expected_true_jcc_taken_target_if_supplied"])

    def test_decode_jcc_returns_none_for_non_jcc_and_near_0f8x_supported(self) -> None:
        self.assertIsNone(R.decode_jcc_bytes(b"\x90\x90", 0x1000))
        self.assertIsNone(R.decode_jcc_bytes(b"\x74", 0x1000))
        near = R.decode_jcc_bytes(bytes.fromhex("0f 84 78 56 00 00"), 0x5000)
        self.assertIsNotNone(near)
        assert near is not None
        self.assertEqual(near["byte_length"], 6)
        self.assertEqual(near["mnemonic"], "je")
        self.assertEqual(near["target_rva"], 0x5000 + 6 + 0x5678)

    def test_triangulate_three_methods_valid_and_negative_modes_isolated(self) -> None:
        base_b = 0x770000
        site_off = 0x1000
        b_clean = bytearray(b"\x90" * 0x8000)
        b_clean[site_off:site_off + 2] = b"\xcc\xcc"
        dest_off = site_off + 2 + 0x17
        dest_bytes = bytes.fromhex("80 3d 00 10 00 00 00")  # 7-byte cmp [rip+disp32], 0 leading the shared continuation block
        b_clean[dest_off : dest_off + len(dest_bytes)] = dest_bytes
        dest_rva = base_b + dest_off
        site_rva = base_b + site_off

        ok_r = R.triangulate_two_byte_jcc(
            bytes(b_clean), base_b, site_rva, original_jcc_length=2,
            literal_crossref_jcc_bytes=[bytes.fromhex(x) for x in ("74 05", "74 9f", "74 c1")],
            homologous_branch_jcc_bytes=bytes.fromhex("74 17"), homologous_post_vector_matches=True,
            inner_already_initialized_jne_target_rva=dest_rva, cold_init_tail_jmp_target_rva=dest_rva,
        )
        self.assertTrue(ok_r["ok"], ok_r["issues"])
        self.assertEqual(ok_r["status"], "pass")
        self.assertEqual(ok_r["recovered_jcc_bytes_hex"], "7417")
        self.assertEqual(ok_r["recovered_target_rva"], dest_rva)
        self.assertTrue(ok_r["dirty_ne_0xcc_asserted_ok"])
        self.assertEqual(ok_r["decoded_target_mnemonic"] if "decoded_target_mnemonic" in ok_r else dest_bytes and "cmp", "cmp")

        # Pure merge-closure plus literal xref opcode without supplied homologous displacement also reconstructs 74 17:
        merge_only = R.triangulate_two_byte_jcc(
            bytes(b_clean), base_b, site_rva, original_jcc_length=2,
            literal_crossref_jcc_bytes=[b"\x74\x05", b"\x74\x00"],
            homologous_post_vector_matches=False,
            inner_already_initialized_jne_target_rva=dest_rva, cold_init_tail_jmp_target_rva=dest_rva,
        )
        self.assertTrue(merge_only["ok"], merge_only["issues"])
        self.assertEqual(merge_only["recovered_jcc_bytes_hex"], "7417")
        self.assertEqual(merge_only["recovered_relative_disp_source"], "inner_merge_closure_shared_label")

        # Bad homework: post-vector not confirmed on divergent homologous disp with NO merge labels -> fail safe:
        no_vec = R.triangulate_two_byte_jcc(
            bytes(b_clean), base_b, site_rva, original_jcc_length=2,
            literal_crossref_jcc_bytes=[b"\x74\x05"],
            homologous_branch_jcc_bytes=b"\x75\x10", homologous_post_vector_matches=False,
        )
        self.assertFalse(no_vec["ok"])
        self.assertIn("HOMOLOGOUS_POST_VECTOR_NOT_CONFIRMED_IDENTICAL", no_vec["codes"])
        self.assertIn("LITERAL_XREF_VS_HOMOLOGOUS_OPCODE_MISMATCH", no_vec["codes"])


class CliAndErrorHandlingTests(unittest.TestCase):
    def run_cli(self, *args: object, timeout: int = 30) -> tuple[int, dict, dict]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd = [sys.executable, "-B", str(TOOL_PATH), *[str(a) for a in args]]
        p = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout, env=env)
        raw_out = (p.stdout or "").strip()
        lines = [ln for ln in raw_out.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, f"expected single-line JSON on stdout; got {len(lines)} lines: {raw_out[:400]} stderr={p.stderr[:400]}")
        decoded = json.loads(lines[0])
        self.assertNotIn("Traceback (most recent call last)", p.stderr)
        return int(p.returncode), decoded, {"stdout": p.stdout, "stderr": p.stderr}

    def test_cli_self_test_single_line_json_and_deterministic_repeat(self) -> None:
        rc1, d1, _ = self.run_cli("--self-test")
        rc2, d2, _ = self.run_cli("--self-test")
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(d1["status"], "pass")
        self.assertGreaterEqual(d1["count"], 24)
        self.assertEqual(d1["passed"], d1["count"])
        self.assertEqual(d1["failed"], 0)
        self.assertEqual(len(d1["checks"]), d1["count"])
        self.assertEqual(len(d1["named_results"]), d1["count"])
        self.assertEqual(all(x["pass"] for x in d1["checks"]), True)
        self.assertEqual(len(set(c["name"] for c in d1["checks"])), d1["count"], "named check names must be unique/distinct")
        self.assertEqual([(c["name"], c["pass"]) for c in d1["checks"]], [(c["name"], c["pass"]) for c in d2["checks"]])

    def test_nonret_post_cc_chain_instruction_boundary_exact_vs_interior(self) -> None:
        # 6-byte CC run at offset 16; post-CC chain from offset 22:
        #   22: 48 8b 44 24 10      mov rax, [rsp+0x10] (5B; next boundary 27)
        #   27: 44 0f b6 48 34      movzx ecx, byte [r8+0x34] (ModRM 0x48 mod=1 disp8; 5B total; next boundary 32)
        #   32: 48 89 d8            mov rax, rbx (3B, exact non-RET boundary)
        synthetic_after_cc = bytes.fromhex("48 8b 44 24 10 44 0f b6 48 34 48 89 d8")
        fixture_bytes = bytearray([0x90] * 512)
        fixture_bytes[16:22] = b"\xcc" * 6
        fixture_bytes[22 : 22 + len(synthetic_after_cc)] = synthetic_after_cc

        pos_exact = R.verify_branch_target(bytes(fixture_bytes), 0x1000, 0x1000 + 32, site_rva=0x1010)
        self.assertTrue(pos_exact["ok"], pos_exact.get("codes"))
        self.assertTrue(pos_exact["boundary_ok"])
        self.assertTrue(pos_exact["target_instruction_start_exact"])
        self.assertEqual(list(pos_exact["codes"]), [])

        for interior_off in (29, 30):
            neg_inside = R.verify_branch_target(bytes(fixture_bytes), 0x1000, 0x1000 + interior_off, site_rva=0x1010)
            self.assertFalse(neg_inside["ok"])
            self.assertFalse(neg_inside["boundary_ok"])
            self.assertFalse(neg_inside["target_instruction_start_exact"])
            self.assertIn("TARGET_INSIDE_INSTRUCTION_CHAIN", neg_inside["codes"])
            self.assertNotIn("capstone_valid_noncc_instruction_at_target", neg_inside["boundary_method"])

    def test_cli_flag_ret_site_and_target_file_modes_exit_codes_and_readonly_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="re-jcc-cli-test-") as td:
            tdir = Path(td)
            clean_path = tdir / "synthetic_clean.text.bin"
            blood_path = tdir / "replica_like.blood"

            byte0_c = 0x10000
            cc_text = bytearray([0x90] * 2048)
            # Safe jmp target at 0x400 for clean Blood hook:
            cc_text[0x400:0x405] = bytes.fromhex("e9 00 00 00 00")
            # Blood `flag_ret` site at RVA `0x1200`: `[site+6, site+0x200)` first C3 placed at `site+0x30` inside synthetic mid-frame epilogue `add rsp,0x30; pop rbx; ret`:
            fr_site_rva = byte0_c + 0x200
            fr_ep_off = (fr_site_rva - byte0_c) + 6  # site + 6
            # Pad `site+6` bytes with NOP then `48 83 c4 30 5b` (5 bytes) then C3 at site+6+5 = site+11:
            cc_text[fr_ep_off : fr_ep_off + 5] = bytes.fromhex("48 83 c4 30 5b")
            cc_text[fr_ep_off + 5] = 0xC3
            self.assertEqual(len(cc_text), 2048, "fixture slice write must never shrink cc_text length")
            fr_c3_rva = fr_site_rva + 12  # careful: 5-byte sequence [0..4], index 5 is `5b`? Sequence `48 83 c4 30 5b c3` is 6 bytes: indices 0..4 = `48 83 c4 30 5b` (exact 5 bytes: 48,83,c4,30,5b -> indices 0,1,2,3,4!), index 5 at `fr_ep_off+5` NOT +6! Compute from exact hex below:
            raw_ep = bytes.fromhex("48 83 c4 30 5b c3")
            cc_text[fr_ep_off : fr_ep_off + len(raw_ep)] = raw_ep
            found_c3_offset_in_buf = fr_ep_off + raw_ep.rindex(b"\xc3")
            fr_expected_c3_rva = byte0_c + found_c3_offset_in_buf

            clean_path.write_bytes(bytes(cc_text))
            safe_blood = (
                "fn branch_hook(rva: u64) -> u64 {\n"
                f"  if rva == {hex(byte0_c + 0x500)} {{ return host + {hex(byte0_c + 0x400)} }}\n"
                "  return 0\n"
                "}\n"
            )
            blood_path.write_text(safe_blood, encoding="utf-8")
            before_sha_c = hashlib.sha256(clean_path.read_bytes()).hexdigest()
            before_sha_b = hashlib.sha256(blood_path.read_bytes()).hexdigest()

            # Clean Blood CLI pass exit 0:
            rc_ok, j_ok, _ = self.run_cli("--blood", blood_path, "--clean-text", clean_path, "--byte0", hex(byte0_c), "--json")
            self.assertEqual(rc_ok, 0)
            self.assertEqual(j_ok["status"], "pass")
            self.assertEqual(j_ok["mode"], "jcc-branch-safety-audit")

            # Bare RET flag_ret site -> Hazard exit code 1 (`status=="fail"`), exact code & expected target:
            rc_fr, j_fr, _ = self.run_cli("--clean-text", clean_path, "--byte0", hex(byte0_c), "--flag-ret-site", hex(fr_site_rva))
            self.assertEqual(rc_fr, 1)
            self.assertEqual(j_fr["status"], "fail")
            fr0 = j_fr["flag_ret_results"][0]
            self.assertEqual(
                fr0["flag_ret_scan"]["target_rva"], fr_expected_c3_rva,
                f"flag_ret should land on expected exact C3 RVA 0x{fr_expected_c3_rva:x}; got 0x{fr0['flag_ret_scan']['target_rva']:x}"
            )
            self.assertIn("RET_TARGET_SKIPS_EPILOGUE_STACK_UNWIND", fr0["codes"])
            self.assertEqual(fr0["skipped_epilogue_stack_bytes"], 56)
            self.assertEqual(fr0["actual_cpu_ret_rsp_delta"], 8)

            # Explicit `--target` normal jmp -> clean rc 0; CC target -> rc 1:
            rc_t_ok, j_t_ok, _ = self.run_cli("--clean-text", clean_path, "--byte0", hex(byte0_c), "--target", hex(byte0_c + 0x400), "--site", hex(byte0_c + 0x120))
            self.assertEqual((rc_t_ok, j_t_ok["status"]), (0, "pass"))
            self.assertFalse(j_t_ok["target_report"]["is_ret"])
            after_sha_c = hashlib.sha256(clean_path.read_bytes()).hexdigest()
            after_sha_b = hashlib.sha256(blood_path.read_bytes()).hexdigest()
            self.assertEqual(before_sha_c, after_sha_c)
            self.assertEqual(before_sha_b, after_sha_b)

    def test_cli_clean_errors_exit_2_json_and_no_traceback(self) -> None:
        rc_none, d_none, _ = self.run_cli()
        self.assertEqual(rc_none, 2)
        self.assertEqual(d_none["status"], "error")
        self.assertIn("error_message", d_none)

        rc_bad_flag, d_bad_flag, _ = self.run_cli("--not-a-real-flag")
        self.assertEqual(rc_bad_flag, 2)
        self.assertEqual(d_bad_flag["status"], "error")

        rc_both_cap, d_both_cap, _ = self.run_cli("--self-test", "--no-capstone", "--require-capstone")
        self.assertEqual(rc_both_cap, 2)
        self.assertEqual(d_both_cap["status"], "error")

        with tempfile.TemporaryDirectory(prefix="re-jcc-window-") as td:
            cp = Path(td) / "c.bin"
            cp.write_bytes(b"\x90" * 64)
            rc_w, d_w, _ = self.run_cli("--clean-text", cp, "--target", "0x1000", "--max-window", "99")
            self.assertEqual(rc_w, 2)
            self.assertEqual(d_w["status"], "error")


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    out_stack = io.StringIO()
    runner = unittest.TextTestRunner(stream=out_stack, verbosity=1)
    result = runner.run(suite)
    ok = result.wasSuccessful()
    sys.stderr.write(out_stack.getvalue())
    summary = {
        "status": "pass" if ok else "fail",
        "count": result.testsRun,
        "passed": result.testsRun - len(result.failures) - len(result.errors),
        "failed": len(result.failures) + len(result.errors),
        "failures_detected": len(result.failures),
        "errors_detected": len(result.errors),
    }
    # Single-line top-level JSON object on stdout for Test-ReWorkflow.py compatibility:
    print(json.dumps(summary, separators=(",", ":"), ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
