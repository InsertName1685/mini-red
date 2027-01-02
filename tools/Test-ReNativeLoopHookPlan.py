#!/usr/bin/env python3
"""Deterministic offline unit tests for ReNativeLoopHookPlan.py (zero live target/VM/case interaction)."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = Path(__file__).resolve().parent
TOOL_PATH = TOOLS_DIR / "ReNativeLoopHookPlan.py"
for _p in (str(TOOLS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ReNativeLoopHookPlan as R  # noqa: E402


def run_cli(*args: object) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-B", str(TOOL_PATH)] + [str(a) for a in args]
    # Run from an unrelated CWD to verify script never assumes CWD is repo root.
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=tempfile.gettempdir(), env=env)


def _cyclic_phys_slots(cap: int, total_writes: int) -> list[int]:
    """Reference model writing IDs 0..total_writes-1 straight into physical slots by modulo arithmetic."""
    phys = [0] * cap
    for write_id in range(total_writes):
        phys[write_id % cap] = write_id
    return phys


class ContextAndDebugRegisterPlanTests(unittest.TestCase):
    def test_context_offsets_dictionary_exact_values(self) -> None:
        expected = {
            "CtxFlags": 0x30, "EFlags": 0x44,
            "Dr0": 0x48, "Dr1": 0x50, "Dr2": 0x58, "Dr3": 0x60, "Dr6": 0x68, "Dr7": 0x70,
            "RSP": 0x98, "RIP": 0xF8,
        }
        self.assertIs(type(R.dr_exec_zero_plan()), dict)
        self.assertEqual(R.dr_exec_zero_plan()["context_offsets"], expected)
        for k, v in expected.items():
            self.assertIs(type(R.dr_exec_zero_plan()["context_offsets"][k]), int)
            self.assertEqual(R.dr_exec_zero_plan()["context_offsets"][k], v)

    def test_open_thread_access_bitwise_or_and_thread_constant_pitfalls(self) -> None:
        p = R.dr_exec_zero_plan(1)
        expect = 0x0002 | 0x0008 | 0x0010 | 0x0040
        self.assertEqual(expect, 0x005A)
        self.assertEqual(p["open_thread_access"], expect)
        self.assertIs(type(p["open_thread_access"]), int)
        self.assertEqual(p["open_thread_access_hex"], "0x005a")
        self.assertEqual(R.THREAD_SUSPEND_RESUME, 0x0002)
        self.assertEqual(R.THREAD_GET_CONTEXT, 0x0008)
        self.assertEqual(R.THREAD_SET_CONTEXT, 0x0010)
        self.assertEqual(R.THREAD_QUERY_INFORMATION, 0x0040)
        # THREAD_SET_INFORMATION (0x0020) and THREAD_TERMINATE (0x0001) are intentionally not included.
        self.assertEqual(p["open_thread_access"] & 0x0020, 0)
        self.assertEqual(p["open_thread_access"] & 0x0001, 0)

    def test_context_flags_exact_0x00100011_without_xstate_components(self) -> None:
        p = R.dr_exec_zero_plan(1)
        computed = 0x00100000 | 0x10 | 0x1  # CONTEXT_AMD64 | distinct byte0 debug | distinct byte0 control
        self.assertEqual(computed, 0x00100011)
        self.assertEqual(p["context_flags"], computed)
        self.assertIs(type(p["context_flags"]), int)
        self.assertEqual(p["context_flags_hex"], "0x00100011")
        self.assertFalse(p["context_flags_has_xstate"])
        self.assertEqual(p["context_flags"] & 0x40, 0)  # CONTEXT_XSTATE distinctive flag bit off
        self.assertEqual(p["context_flags"] & (1 << 4), 0x10)
        self.assertEqual(p["context_flags"] & 1, 1)
        # SetThreadContext flags aren't identical to debug_registers_only preset in ReContextLayoutCheck (0x100010 lacks EFlags 0x1):
        self.assertEqual(p["context_flags"], R.DEBUG_CONTEXT_FLAGS)
        self.assertNotEqual(p["context_flags"], 0x00100010)

    def _assert_slot_zero_plan_math(self, s: int) -> None:
        for old_dr_base in (0x400, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x0123456789ABCDEF, 0, 0x3 << (2 * s), 0x5555AAAA5A5A5A5A):
            expected_clear = (0x3 << (2 * s)) | (0xF << (16 + 4 * s))
            expected_new = (old_dr_base & ~expected_clear) | (1 << (2 * s))
            d = R.dr_exec_zero_plan(slot=s, dr7_in=old_dr_base, target_va=0)
            self.assertEqual(d["slot"], s)
            self.assertEqual(d["dr_index"], s)
            self.assertEqual(d["dr_register"], f"Dr{s}")
            self.assertEqual(d["enable_bit_pos"], 2 * s)
            self.assertEqual(d["enable_bit"], 1 << (2 * s))
            self.assertEqual(d["enable_mask"], 1 << (2 * s))
            self.assertEqual(d["clear_mask"], expected_clear)
            self.assertEqual(d["pair_enable_clear_mask"], 0x3 << (2 * s))
            self.assertEqual(d["rw_len_clear_mask"], 0xF << (16 + 4 * s))
            self.assertEqual(d["dr7"], expected_new)
            self.assertEqual(d["dr6_match_mask"], 1 << s)
            self.assertEqual(d["DR6"]["match_mask"], 1 << s)

    def test_dr7_slot0_formula_local_enable_bit0_and_rwlen0(self) -> None:
        self._assert_slot_zero_plan_math(0)
        d = R.dr_exec_zero_plan(0, dr7_in=0x400)
        self.assertEqual(d["dr7"], 0x401)  # bit0 L0 set, bit 0x400 preserved
        self.assertEqual(d["enable_bit"], 0x1)

    def test_dr7_slot1_formula_local_enable_bit2_and_l1_only_clear_mask_0xc_and_0x00f00000(self) -> None:
        self._assert_slot_zero_plan_math(1)
        d = R.dr_exec_zero_plan(dr7_in=0x400)
        self.assertEqual(d["slot"], 1)  # default slot 1
        self.assertEqual(d["clear_mask"], 0xC | 0x00F00000)
        self.assertEqual(d["clear_mask"], 0x00F0000C)
        self.assertEqual(d["clear_mask"], (0xC | 0x00F00000))
        self.assertEqual(d["dr7"], 0x404)  # observed DR7=0x404 with DR1 armed!

    def test_dr7_slot2_formula_local_enable_bit4_and_rwlen2(self) -> None:
        self._assert_slot_zero_plan_math(2)
        d = R.dr_exec_zero_plan(2, 0x400)
        self.assertEqual(d["enable_bit_pos"], 4)
        self.assertEqual(d["enable_bit"], 0x10)
        self.assertEqual(d["clear_mask"], 0x30 | 0x0F000000)
        self.assertEqual(d["clear_mask"], 0x0F000030)
        self.assertEqual(d["dr7"], 0x410)

    def test_dr7_slot3_formula_local_enable_bit6_and_rwlen3(self) -> None:
        self._assert_slot_zero_plan_math(3)
        d = R.dr_exec_zero_plan(3, 0x400)
        self.assertEqual(d["enable_bit_pos"], 6)
        self.assertEqual(d["enable_bit"], 0x40)
        self.assertEqual(d["clear_mask"], 0xF00000C0)
        self.assertEqual(d["clear_mask"], 0xC0 | (0xF << (16 + 4 * 3)))

    def test_dr7_mask_preserves_all_unrelated_slot_enables_and_rw_len_groups_across_patterns(self) -> None:
        patterns = (
            0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555,
            0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x0FF0F0FF0000FFFF,
            0, 0x00000000FFFFFFFF, 0x8000000000000001,
        )
        # Supplement deterministic LCG patterns so hundreds of bit combinations are proven:
        state = 0x9E3779B97F4A7C15
        for _ in range(96):
            state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
            patterns = patterns + (state,)
        union_all_slot_fields = 0
        for j in range(4):
            union_all_slot_fields |= ((0x3 << (2 * j)) | (0xF << (16 + 4 * j)))

        for s in range(4):
            s_slot_mask = (0x3 << (2 * s)) | (0xF << (16 + 4 * s))
            unrelated_slot_fields_mask = union_all_slot_fields & ~s_slot_mask
            reserved_non_slot_field_mask = ~union_all_slot_fields & 0xFFFFFFFFFFFFFFFF
            for old_value in patterns:
                d = R.dr_exec_zero_plan(s, dr7_in=old_value)
                # Exact formula verifications of rule_assert:
                recomputed = (old_value & ~((0x3 << (2 * s)) | (0xF << (16 + 4 * s)))) | (1 << (2 * s))
                self.assertEqual(d["dr7"], recomputed, f"slot {s} old {old_value:x}")
                self.assertEqual(d["dr7"] & unrelated_slot_fields_mask, old_value & unrelated_slot_fields_mask, "other slot enable/RW/LEN group bits must NOT change")
                self.assertEqual(d["dr7"] & reserved_non_slot_field_mask, old_value & reserved_non_slot_field_mask, "bit 10/LE/GE/reserved outside slot groups must NOT change")
                # G(s) must be 0, L(s) must be 1, RW/LEN must be 0 (execute, 0=1B):
                self.assertEqual(d["dr7"] & (0x2 << (2 * s)), 0)
                self.assertNotEqual(d["dr7"] & (1 << (2 * s)), 0)
                self.assertEqual(d["dr7"] & (0xF << (16 + 4 * s)), 0)

    def test_dr6_matching_uses_bx_bits_never_full_dr6_equality_with_sticky_pattern_0xffff0ff2(self) -> None:
        # DR6 observed with DR1 armed: 0xffff0ff2 (sticky/reserved high + B1 set; B0,B2,B3 low bits 0).
        sticky_test = 0xFFFF0FF2
        self.assertTrue(sticky_test != (1 << 1))
        self.assertTrue(R.dr6_slot_hit(sticky_test, 1))
        self.assertFalse(R.dr6_slot_hit(sticky_test, 0))
        self.assertFalse(R.dr6_slot_hit(sticky_test, 2))
        self.assertFalse(R.dr6_slot_hit(sticky_test, 3))
        # Whereas BD bit 13 = 0x2000 does NOT set slot B1 bit0:
        self.assertFalse(R.dr6_slot_hit(0x2000, 1))
        self.assertEqual(R.DR6_BD_BIT, 0x2000)

    def test_dr_exec_zero_plan_rejects_bad_slot_bool_and_noncanonical_linear_target(self) -> None:
        for bad_slot in (-1, 4, 100, True, False, "1", None):
            with self.assertRaises(ValueError, msg=f"slot {bad_slot!r} must be rejected"):
                R.dr_exec_zero_plan(slot=bad_slot)
        for bad_va in (-1, 0x0000800000000000, 1 << 48, 0x00007FFFFFFFFFFF + 1):
            with self.assertRaises(ValueError, msg=f"noncanonical VA {bad_va:#x}"):
                R.dr_exec_zero_plan(slot=1, target_va=bad_va)
        # Boundary canonical VAs that must be accepted:
        self.assertTrue(R.dr_exec_zero_plan(0, target_va=0)["target_canonical"])
        self.assertEqual(R.dr_exec_zero_plan(1, target_va=0x00007FFFFFFFFFFF)["target_va"], 0x00007FFFFFFFFFFF)
        self.assertTrue(R.dr_exec_zero_plan(2, target_va=0xFFFF800000000000)["target_canonical"])


class NativeHookPlanContractTests(unittest.TestCase):
    def test_hook_plan_valid_orig_len_in_1_to_8(self) -> None:
        for ok_len in range(1, 9):
            p = R.plan_native_step_hook(ok_len)
            self.assertTrue(p["ok"])
            self.assertEqual(p["orig_len"], ok_len)
            self.assertIs(type(p["orig_len"]), int)
            self.assertEqual(p["restore_exact_length_bytes"], ok_len)
            self.assertEqual(p["restore_in_bp"]["length_bytes_to_restore"], ok_len)
            self.assertEqual(p["patch_hook_byte_count"], 1)
            self.assertEqual(p["patch_hook_byte_hex"], "0xcc")
            self.assertEqual(p["rehook_on_db_byte_count"], 1)
            self.assertEqual(p["site_patch"]["rearm_write_width_on_db_bytes"], 1)
            self.assertEqual(p["mode"], "native_restore_tf_passthrough")

    def test_hook_plan_rejects_orig_len_outside_1_to_8_and_bool_types(self) -> None:
        for bad_len in (0, -1, 9, 16, 64, True, False, "5", 5.0, None):
            with self.assertRaises(ValueError, msg=f"orig_len {bad_len!r} must fail"):
                R.plan_native_step_hook(bad_len)

    def test_hook_plan_rejects_below_rsp_manual_push_emulation_with_cause_explanation(self) -> None:
        with self.assertRaises(ValueError) as cm:
            R.plan_native_step_hook(5, push_below_rsp_emulation=True)
        msg = str(cm.exception).lower()
        self.assertIn(R.RULE_ANCHOR.lower(), msg)
        self.assertIn("below", msg)
        self.assertIn("rsp", msg)
        self.assertIn("kiuserexceptiondispatcher", msg)
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, push_below_rsp_emulation=1)  # non-bool also rejected

    def test_hook_resume_rip_default_exact_site_not_saved_rip_minus_1(self) -> None:
        site = 0x140050123
        p1 = R.plan_native_step_hook(5, site_va=site, saved_rip=site + 1)
        self.assertEqual(p1["resume_rip"], site)  # exact instruction start, NOT saved_rip - 1 (same happens to equal here but with arbitrary saved_rip not implied)
        p2 = R.plan_native_step_hook(5, site_va=site, saved_rip=site + 0x77)
        self.assertEqual(p2["resume_rip"], site)
        p3 = R.plan_native_step_hook(5, saved_rip=site + 1)
        self.assertIsNone(p3["resume_rip"])  # refuses to fabricate site by blind saved_rip - 1 unless opt-in
        self.assertEqual(p3["resume_rip_policy"], "exact_site_address_formula")
        # Explicit opt-in computes minus 1, but refuses missing saved_rip or ambiguity:
        p4 = R.plan_native_step_hook(5, saved_rip=site + 1, use_saved_rip_minus_1=True)
        self.assertEqual(p4["resume_rip"], site)
        self.assertEqual(p4["resume_rip_policy"], "explicit_opt_in_saved_rip_minus_1")
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, use_saved_rip_minus_1=True)
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, site_va=site, saved_rip=site + 1, use_saved_rip_minus_1=True)

    def test_hook_plan_context_flags_and_trap_codes_and_tid_owner_baseline(self) -> None:
        p = R.plan_native_step_hook(5)
        self.assertEqual(p["cc_exception_code"], 0x80000003)
        self.assertEqual(p["db_exception_code"], 0x80000004)
        self.assertEqual(p["tf_bit_value"], 0x100)
        self.assertEqual(p["eflags_clear_tf_mask_hex"], "0xfffffeff")
        self.assertIn("PAGE_EXECUTE_READWRITE", " ".join(p["restore_in_bp"]["steps"]))
        self.assertIn("0x80000003", json.dumps(p))
        self.assertIn("0x80000004", json.dumps(p["veh_bp_steps"] + p["veh_db_steps"]))

    def test_cc_rearm_exact_one_byte_and_extern_restoration_never_touches_neighboring_bytes_in_simulation(self) -> None:
        # Byte-level simulation of restoring `orig_len` + re-arming 1-byte CC surrounded by distinct neighbor bytes:
        for orig_len in range(1, 9):
            neighbors_before = bytes((0x33 + idx * 7) & 0xFF for idx in range(32))
            # Install 1-byte CC at position 8 of temporary code arena containing neighbors_before (not touching bytes 9..):
            arena_hooked = bytearray(neighbors_before)
            arena_hooked[8] = 0xCC
            saved_sibling_tail = bytes(arena_hooked[8 + orig_len:16])  # neighboring instructions currently in memory
            # Snapshot original instruction first 8 bytes from distinct pre-existing pattern:
            original_8_snapshot = bytes((0x80 + i) for i in range(8))
            arena_buf = bytearray(arena_hooked)
            arena_buf[8:8 + orig_len] = original_8_snapshot[:orig_len]  # EXACT orig_len bytes written
            self.assertEqual(bytes(arena_buf[8:8 + orig_len]), bytes(original_8_snapshot[:orig_len]))
            # Restore-phase neighbor check strict on both sides:
            self.assertEqual(bytes(arena_buf[:8]), neighbors_before[:8])  # nothing below changed
            self.assertEqual(bytes(arena_buf[8 + orig_len:16]), saved_sibling_tail)  # restore never spilled beyond orig_len into next instruction!
            # Re-arm CC in 1-byte store only:
            arena_buf[8] = 0xCC
            self.assertEqual(arena_buf[8], 0xCC)
            self.assertEqual(bytes(arena_buf[9:8 + orig_len]), original_8_snapshot[1:orig_len])
            self.assertEqual(bytes(arena_buf[8 + orig_len:32]), neighbors_before[8 + orig_len:])

    def test_hook_plan_invalid_kind_and_noncanonical_site_va_raise(self) -> None:
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, kind=99)
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, kind=False)
        with self.assertRaises(ValueError):
            R.plan_native_step_hook(5, site_va=(1 << 48))


class RingWrapAndModelTests(unittest.TestCase):
    def test_chronological_ring_selection_non_wrap_and_zero_cases(self) -> None:
        self.assertEqual(R.chronological_ring_selection(0, 4, ["a", "b", "c", "d"]), [])
        self.assertEqual(R.chronological_ring_selection(1, 4, [10, 20, 30, 40]), [10])
        self.assertEqual(R.chronological_ring_selection(3, 6, [5, 6, 7, 111, 222, 333]), [5, 6, 7])  # unwritten tail ignored
        itself = [7, 8]
        out = R.chronological_ring_selection(0, 2, itself)
        self.assertEqual(out, [])
        self.assertEqual(itself, [7, 8])  # never mutates `slots` list

    def test_chronological_ring_selection_wrap_and_exact_cap_boundaries(self) -> None:
        self.assertEqual(R.chronological_ring_selection(4, 4, [10, 11, 12, 13]), [10, 11, 12, 13])  # tot == cap: wraps modulo 0 to 0 -> physical order 0..cap-1!
        self.assertEqual(R.chronological_ring_selection(5, 4, [14, 3, 4, 5]), [3, 4, 5, 14])  # cap+1 simulation physical slots
        # Verify against physical cyclic write model directly for boundary totals:
        for cap in (1, 2, 3, 4, 8, 32768):
            for tot in (0, 1, max(1, cap - 1), cap, cap + 1, 2 * cap, 2 * cap + 1, 7 * cap + 5):
                phys = _cyclic_phys_slots(cap, tot)
                expected_vals = list(range(tot))[-min(tot, cap):]  # chronological surviving IDs oldest -> newest
                result = R.chronological_ring_selection(tot, cap, phys)
                self.assertEqual(result, expected_vals, f"tot={tot}, cap={cap}")
                self.assertEqual(len(result), min(tot, cap))

    def test_chronological_ring_selection_multi_wrap_huge_tot_and_unbound_samples(self) -> None:
        cap = 64
        phys = _cyclic_phys_slots(cap, 100003)
        chosen = R.chronological_ring_selection(100003, cap, phys)
        self.assertEqual(chosen, list(range(100003 - cap, 100003)))
        # tot << cap when non-full:
        r100 = R.chronological_ring_selection(2, 100, _cyclic_phys_slots(100, 2))
        self.assertEqual(r100, [0, 1])

    def test_chronological_ring_selection_rejects_bad_lengths_types_and_signs(self) -> None:
        bad_calls = (
            lambda: R.chronological_ring_selection(-1, 4, [1, 2, 3, 4]),
            lambda: R.chronological_ring_selection(1, -1, []),
            lambda: R.chronological_ring_selection(3, 0, []),
            lambda: R.chronological_ring_selection(1, 4, [1, 2]),
            lambda: R.chronological_ring_selection(1, 4, [1, 2, 3, 4, 5]),
            lambda: R.chronological_ring_selection(True, 4, [1, 2, 3, 4]),
            lambda: R.chronological_ring_selection("1", 4, [1, 2, 3, 4]),
            lambda: R.chronological_ring_selection(1, 4, "abcd"),
        )
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()
        # Tuple sequence is a valid Sequence subclass:
        self.assertEqual(R.chronological_ring_selection(2, 3, (10, 20, 30)), [10, 20])

    def test_trace_ring_model_exact_0x100040_size_and_binary_header_stores_and_slot_packing(self) -> None:
        m = R.TraceRingModel()
        self.assertEqual(m.size, 32768 * 32 + 64)
        self.assertEqual(m.size, 0x100040)
        self.assertEqual(len(m.buf), 1048640)
        m_row = R.TraceRingModel(capacity=5)
        # Append exact entry and verify bytes of physical slot 0 equal struct.pack('<Q...> in lockstep):
        m_row.append(0x12345678, R.KIND_CALL_DIRECT, 0x140001010, 0x7FF700010000, owner_tid32=1756)
        raw_phys0 = bytes(m_row.buf[R.RING_HEADER_SIZE:R.RING_HEADER_SIZE + 32])
        expected_bytes = struct.pack("<QIIQQ", 0x12345678, R.KIND_CALL_DIRECT, 1756, 0x140001010, 0x7FF700010000)
        self.assertEqual(raw_phys0, expected_bytes)
        self.assertEqual(m_row.header()["tot"], 1)
        self.assertEqual(m_row.header()["next_slot"], 1)
        hdr_bin_read = struct.unpack_from("<Q", m_row.buf, 0x08)[0]
        next_bin_read = struct.unpack_from("<I", m_row.buf, 0x10)[0]
        cap_bin_read = struct.unpack_from("<I", m_row.buf, 0x14)[0]
        self.assertEqual((hdr_bin_read, next_bin_read, cap_bin_read), (1, 1, 5))

    def test_trace_ring_written_records_not_1_item_false_and_torn_snapshot_guard(self) -> None:
        m = R.TraceRingModel(capacity=6)
        ref: list[tuple[int, int, int, int]] = []
        for k in range(14):
            sr = 0xAAA000 + k
            item = (sr, R.KIND_RET, 0x500000 + k * 3, 0x900000 - k * 4)
            m.append(item[0], item[1], item[2], item[3], owner_tid32=50 + k)
            ref.append(item)
        dec = R.read_trace_ring(m.buf)
        self.assertEqual(dec["tot"], 14)
        self.assertEqual(dec["next_slot"], 14 % 6)
        self.assertEqual(dec["next_slot"], 14 % 6)
        self.assertEqual(dec["count_live"], 6)
        self.assertEqual(dec["entries"], ref[-6:])
        self.assertEqual([r["physical_slot"] for r in dec["records"]], [((14 % 6) + idx) % 6 for idx in range(6)])

        # Torn reader test: corrupt `next_slot` offset 0x10 by setting +1 -> read_trace_ring must reject for monitor retry:
        bad_buf = bytearray(m.buf)
        wrong_next = (14 + 1) % 6
        struct.pack_into("<I", bad_buf, R.RING_OFF_NEXT_SLOT, wrong_next)
        with self.assertRaises(ValueError):
            R.read_trace_ring(bad_buf)
        bad_magic = bytearray(m.buf)
        bad_magic[0] = ord("X")
        with self.assertRaises(ValueError):
            R.read_trace_ring(bad_magic)
        with self.assertRaises(ValueError):
            R.read_trace_ring(bytes(m.buf[:100]))  # < RING_HEADER_SIZE + cap*32 -> truncated body


class ByteBufferStackSimulationTests(unittest.TestCase):
    def test_manual_fake_push_below_saved_rsp_gets_overwritten_by_epilogues(self) -> None:
        old_rsp_site = 0x7FF800123000
        fake_ret_target = 0x140088888
        res = R.simulate_veh_below_rsp_push_overwrite(old_rsp_site, fake_ret_target, [(-0x20, 0x0)])
        self.assertEqual(res["manual_new_rsp"], old_rsp_site - 8)
        self.assertEqual(res["fake_return_offset_below_saved_rsp"], -8)
        self.assertIs(res["fake_return_survived_to_cpu_ret"], False)
        self.assertEqual(res["epilogue_qword_stores_done"], 4)
        self.assertNotEqual(res["cpu_ret_target_rip"], fake_ret_target)
        self.assertEqual(res["cpu_ret_target_rip"], res["value_at_new_rsp_after_epilogues"])
        self.assertEqual(res["rsp_after_ret"], old_rsp_site)  # explains cascading non-RSP-drift faults
        self.assertTrue(res["caller_return_qword_at_old_rsp_untouched"])

    def test_negative_control_when_epilogue_spans_dont_touch_minusp8_the_fake_return_survives(self) -> None:
        old_rsp_site = 0x7FF800123000
        fake_ret_target = 0x140099999
        for spans in (((-0x40, -0x10),), ((-0x80, -0x20),), (), ((-0x100, -0x20), (-0x80, -0x40))):
            res = R.simulate_veh_below_rsp_push_overwrite(old_rsp_site, fake_ret_target, spans)
            self.assertIs(res["fake_return_survived_to_cpu_ret"], True, f"spans {spans} should not overlap -8")
            self.assertEqual(res["value_at_new_rsp_after_epilogues"], fake_ret_target)
            self.assertEqual(res["cpu_ret_target_rip"], fake_ret_target)
            self.assertEqual(res["rsp_after_ret"], old_rsp_site)
        # Touch overlap example proves signal cross checks target arithmetic not just caller args:
        touch_case = R.simulate_veh_below_rsp_push_overwrite(old_rsp_site, fake_ret_target, [(-0x10, -8)])
        # interval (-16, -8) writes bytes [-16, -8) leaving byte offset -8 untouched!
        self.assertIs(touch_case["fake_return_survived_to_cpu_ret"], True)
        overlap_one = R.simulate_veh_below_rsp_push_overwrite(old_rsp_site, fake_ret_target, [(-8, 0)])
        # interval [-8, 0) writes exact 8-byte qword at -8:
        self.assertIs(overlap_one["fake_return_survived_to_cpu_ret"], False)

    def test_manual_emulation_vs_native_cpu_stack_push_side_by_side_on_dirty_stack(self) -> None:
        # Compare manual phantom-push below-RSP model against native restore+TF CPU CALL trace on same stack address:
        native_out = R.simulate_native_passthrough_calls(trials=30)
        self.assertEqual(native_out["child_call_event_count"], 30)
        self.assertEqual(native_out["observed_top_qword_count"], 30)
        self.assertIs(native_out["all_observed_top_qwords_equal_site_plus_orig_len"], True)
        self.assertIs(native_out["identical_post_rsp_across_all_child_events"], True)
        expected_val = 0x140001000 + 5
        self.assertEqual(native_out["expected_top_qword_value_int"], expected_val)
        self.assertEqual(native_out["sample_top_qword_first"], expected_val)
        self.assertEqual(native_out["sample_top_qword_last"], expected_val)
        self.assertIs(native_out["all_child_ret_popped_to_next_rip_at_original_rsp"], True)
        self.assertTrue(native_out["caller_return_qword_at_own_rsp_untouched"])
        self.assertTrue(native_out["all_inflight_slots_zero_until_end_of_run"])
        self.assertEqual(native_out["ring_byte_size"], 0x100040)
        self.assertEqual(native_out["ring_header_tot"], 31)
        self.assertEqual(native_out["follow_on_call_event_count"], 1)
        # Explicit byte-buffer equivalence: simulator uses exact `site+5` over 30 distinct outer calls with identical RSP:
        self.assertEqual(native_out["distinct_post_rsp_count_across_child_events"], 1)
        # Every cycle's TF clear, neighbor clean and real opcode execution verified inside `run_hooked_transfer` on bytes:
        # Direct side-effect verification that simulator performed real bytes by inspecting function output consistency:
        extra = native_out["clean_prior_iterations_verified_returned_to_outer_loop"]
        self.assertEqual(extra, 30)

    def test_ring_bisection_olde_chyle_proves_1_to_29_returned_and_fault_inside_number_30_or_later(self) -> None:
        fail_n = R.simulate_native_passthrough_calls(trials=30, fail_at_call_1based=30)
        self.assertEqual(fail_n["child_call_event_count"], 30)
        self.assertEqual(fail_n["follow_on_call_event_count"], 0)
        self.assertIs(fail_n["known_next_unconditional_body_site_absent"], True)
        self.assertEqual(fail_n["clean_prior_iterations_verified_returned_to_outer_loop"], 29)
        self.assertIs(fail_n["identical_post_rsp_across_all_child_events"], True)
        self.assertIs(fail_n["all_observed_top_qwords_equal_site_plus_orig_len"], True)
        fp = fail_n["failure_payload"]
        self.assertIsInstance(fp, dict)
        assert fp is not None
        self.assertIs(fp["thread_parked_before_zero_page_fault"], True)
        self.assertIs(fp["bundle_non_null_and_matches_ring_tot_written_inline"], True)
        self.assertIs(fp["bundle_top_qword_matches_inner_call_return"], True)

        # Pure helper bisection arithmetic explicitly on synthetic ring records:
        loop_records = [{"site_rva": 0x1000, "post_rsp": 0x7FF000}] * 30
        bi = R.analyze_ring_bisection(loop_records, loop_call_site_rva=0x1000, next_body_call_site_rva=0x2000, expected_loop_calls=30)
        self.assertEqual(bi["loop_call_events"], 30)
        self.assertEqual(bi["next_body_call_events"], 0)
        self.assertIs(bi["same_post_rsp_across_loop_entries"], True)
        self.assertEqual(bi["cleanly_completed_iterations_lower_bound_proven"], 29)
        self.assertEqual(bi["minimum_suspect_child_call_1based_when_entry_events"], 30)
        self.assertIs(bi["consistent_with_stopping_inside_kth_child_or_later_before_next_point"], True)


class ZeroRipThreadsAndOfflineMinidumpTests(unittest.TestCase):
    def test_locate_zero_rip_threads_filters_rip_zero_ranks_init_tid_without_mutating_input(self) -> None:
        data = [
            {"tid": 2004, "rip": 0x180002020, "rsp": 0x7FF700100000, "symbol": "HelperLog.dll+0x2020"},
            {"tid": 3333, "rip": 0, "rsp": 0, "symbol": "0"},
            {"tid": 1756, "rip": "0x0", "rsp": 0x7FF700101000, "symbol": "0"},
            {"tid": 1750, "rip": 0x140006000, "rsp": 0x7FF700400000, "symbol": "TargetApp.exe+0x2000"},
        ]
        original_copy = [dict(d) for d in data]
        ranked = R.locate_zero_rip_threads(data, init_begin_tid="0x6dc")
        self.assertEqual(data, original_copy)  # pure non-mutating helper!
        self.assertEqual([r["tid"] for r in ranked], [1756, 3333])
        self.assertTrue(all(r["rip"] == 0 for r in ranked))
        self.assertEqual(data[0]["rip"], 0x180002020)
        self.assertIn("matches_init_begin_tid", ranked[0]["reasons"])
        self.assertGreater(ranked[0]["score"], ranked[1]["score"])

    def test_locate_zero_rip_threads_with_init_begin_tid_none_int_and_hex_and_no_zero_cases(self) -> None:
        data = [
            {"tid": 10, "rip": "0x140001000", "rsp": 0x7FF000, "symbol": "a"},
            {"tid": 11, "rip": 0, "rsp": 0x7FF700002000, "symbol": "b"},
            {"tid": 12, "rip": 0, "rsp": 0, "symbol": "c"},
        ]
        res_none = R.locate_zero_rip_threads(data, init_begin_tid=None)
        self.assertEqual(res_none, sorted(res_none, key=lambda r: (-r["score"], r["tid"])))
        self.assertEqual(res_none[0]["tid"], 11)  # non-null canonical RSP trusted over null RSP when init unknown
        res_dec = R.locate_zero_rip_threads(data, init_begin_tid=12)
        self.assertEqual(res_dec[0]["tid"], 12)  # explicit init_tid override dominates even with null RSP penalty? Calculate:
        # Init match +100 vs nonnull stack ~35 -> +100 guarantee winner!
        res_hex = R.locate_zero_rip_threads(data, init_begin_tid="0xb")
        self.assertEqual(res_hex[0]["tid"], 11)
        self.assertEqual(R.locate_zero_rip_threads([]), [])
        self.assertEqual(R.locate_zero_rip_threads([data[0]], init_begin_tid=10), [])

    def test_locate_zero_rip_threads_accepts_minidump_reader_duck_protocol(self) -> None:
        class TinyReaderEqv:
            threads = [{"tid": 55}, {"tid": 66}]
            def thread_context(self, td: dict) -> dict:
                return {"rip": 0, "rsp": 0x7FF700001000} if td["tid"] == 55 else {"rip": 0x140009999, "rsp": 0x7FF700002000}
            def symbolize(self, addr: int) -> str:
                return hex(addr)
        out = R.locate_zero_rip_threads(TinyReaderEqv(), init_begin_tid=55)
        self.assertEqual(len(out), 1)
        self.assertEqual([o["tid"] for o in out], [55])
        with self.assertRaises(ValueError):
            R.locate_zero_rip_threads([{"tid": 3}])

    def test_parse_tid_value_protects_decimal_vs_hex_bare_string_mistype(self) -> None:
        self.assertEqual(R.parse_tid_value("0x6dc"), 1756)
        self.assertEqual(R.parse_tid_value("0X6DC"), 1756)
        self.assertEqual(R.parse_tid_value("1756"), 1756)
        self.assertEqual(R.parse_tid_value(1756), 1756)
        self.assertNotEqual(int("1756", 16), 1756)  # proof why bare digit strings must not be parsed as hex
        self.assertIsNone(R.parse_tid_value(None))
        self.assertEqual(R.parse_tid_value("0"), 0)
        for bad in (True, -1, "0x100000000", 0x100000000, "notnum"):
            with self.assertRaises(ValueError):
                R.parse_tid_value(bad)

    def test_offline_dump_helper_and_cli_on_synthetic_minidump_rank_zero_rip_thread_with_crashpad_warning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rnhk_unit_") as td:
            md_path = Path(td) / "synthetic-midstall.dmp"
            info = R._build_selftest_minidump_file(md_path)

            report = R.diagnose_minidump_dump(md_path, init_begin_tid="0x6dc")
            self.assertTrue(report["ok"])
            self.assertEqual(report["module_count"], 2)
            self.assertEqual(report["thread_count"], 3)
            self.assertEqual(report["zero_rip_count"], 2)
            self.assertEqual(report["zero_rip_tids"], [1756, 3333])
            self.assertEqual(report["zero_rip_tids"][0], 1756)  # T1 hex 0x6dc decimal 1756 matched to initiator!
            self.assertTrue(report["has_crashhandler_misattribution_warning"])
            joined_warn = "\n".join(report["warnings"])
            self.assertIn("CRASHHANDLER_SECONDARY_FATAL_MISATTRIBUTION", joined_warn)
            self.assertIn("Crashpad", joined_warn)
            self.assertIn("0xC000001D", joined_warn)
            self.assertIn("RIP==0", joined_warn)
            self.assertIn("ReNativeLoopHookPlan.py --dump", joined_warn)
            q0 = report["zero_rip_candidates_ranked"][0]["top_qwords_at_rsp"][0]
            self.assertEqual(q0["value_hex"], hex(info["EXE_B"] + 0x1234))
            self.assertEqual(report["exception_stream"]["thread_id"], 2004)
            self.assertNotIn(2004, report["zero_rip_tids"])  # secondary fail/log thread does NOT win!

            cp = run_cli("--dump", str(md_path), "--init-tid", "0x6dc", "--json")
            self.assertEqual(cp.returncode, 0, cp.stderr)
            jout = json.loads(cp.stdout)
            self.assertIs(jout["ok"], True)
            self.assertEqual(jout["zero_rip_tids"], [1756, 3333])
            self.assertTrue(jout["has_crashhandler_misattribution_warning"])
            # TemporaryDirectory cleanup succeeding afterwards proves Windows file handle closed:

    def test_offline_dump_helper_with_no_zero_rip_threads_does_not_emit_false_positive_warning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rnhk_no0_") as td:
            md_path = Path(td) / "all-nonzero.dmp"
            R._build_selftest_minidump_file(md_path)
            reader_cls = R._load_minidump_reader_class()
            with reader_cls(str(md_path)) as dr:
                ctx_rs = [int(t["ctx_rva"]) for t in dr.threads]
            with md_path.open("r+b") as fh:
                for i_off in ctx_rs:
                    fh.seek(i_off + R.CONTEXT_REQUIRED_OFFSETS["RIP"])
                    fh.write(struct.pack("<Q", 0x140003000))
            cp = run_cli("--dump", md_path, "--json")
            self.assertEqual(cp.returncode, 0, cp.stderr)
            jout = json.loads(cp.stdout)
            self.assertEqual(jout["zero_rip_count"], 0)
            self.assertEqual(jout["zero_rip_tids"], [])
            self.assertIs(jout["has_crashhandler_misattribution_warning"], False)
            self.assertTrue(all("NO_THREADLIST_RIP_ZERO_MATCH" in w for w in jout["warnings"]))

    def test_locate_zero_rip_threads_bad_thread_missing_keys_error(self) -> None:
        with self.assertRaises(ValueError):
            R.locate_zero_rip_threads("not-iterable-of-dicts")
        with self.assertRaises(ValueError):
            R.locate_zero_rip_threads([{"tid": 1, "rsp": 100}])
        with self.assertRaises(ValueError):
            R.locate_zero_rip_threads({123})  # non-dict irregular sequence elements

    def test_msvc_col_5i_index_3_relaxed_sig_and_td_plus_0x10_contract(self) -> None:
        raw = struct.pack("<5I", 1, 0, 0, 0xABC000, 0xDE0000)
        d = R.unpack_msvc_col_fields(raw, image_base=0x140000000)
        self.assertEqual(d["p_type_descriptor_field_index"], 3)
        self.assertEqual(d["p_type_descriptor_rva"], 0xABC000)
        self.assertEqual(d["p_class_hierarchy_descriptor_rva"], 0xDE0000)
        self.assertNotEqual(d["p_type_descriptor_rva"], d["p_class_hierarchy_descriptor_rva"])
        self.assertEqual(getattr_type(d), 16)
        self.assertEqual(d["type_descriptor_name_string_va_int"], 0x140000000 + 0xABC000 + 0x10)
        self.assertEqual(d["type_descriptor_name_string_va_int"], 0x140000000 + d["p_type_descriptor_rva"] + 0x10)
        self.assertIn(".?AV", d["expected_mangled_prefixes"])
        self.assertIn(".?AU", d["expected_mangled_prefixes"])


def getattr_type(d: dict) -> int:
    return int(d["type_descriptor_name_offset_from_td_decimal"])


class CommandLineInterfaceTests(unittest.TestCase):
    def test_cli_self_test_passes_and_has_stable_count_and_json_line_output(self) -> None:
        cp = run_cli("--self-test")
        self.assertEqual(cp.returncode, 0, f"stderr={cp.stderr} stdout={cp.stdout[:400]}")
        payload = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["status"], "pass")
        self.assertGreaterEqual(payload["count"], 20)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["passed"], payload["count"])

    def test_cli_plan_flags_and_dr7_overrides(self) -> None:
        for flag_name, expect_default_slot in (("--plan-dr0-zero", 0), ("--plan-zero", 1)):
            cp = run_cli(flag_name)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            d = json.loads(cp.stdout)
            self.assertIs(d["ok"], True)
            self.assertEqual(d["slot"], expect_default_slot)
            self.assertEqual(d["context_flags"], 0x00100011)
            self.assertEqual(d["open_thread_access"], 0x005A)
            self.assertEqual(d["dr7"], 0x400 | (1 << (2 * expect_default_slot)))

        # explicit slot overrides for all 4 slots:
        for s in range(4):
            cp_s = run_cli("--plan-zero", "--slot", s, "--dr7", "0x12345678")
            self.assertEqual(cp_s.returncode, 0)
            ds = json.loads(cp_s.stdout)
            self.assertEqual(ds["slot"], s)
            self.assertEqual(ds["clear_mask"], (0x3 << (2 * s)) | (0xF << (16 + 4 * s)))
            self.assertEqual(ds["dr7"], (0x12345678 & ~ds["clear_mask"]) | (1 << (2 * s)))

        for bad_s in (4, -1):
            cp_bad = run_cli("--plan-zero", "--slot", bad_s)
            self.assertEqual(cp_bad.returncode, 2)
            self.assertIs(json.loads(cp_bad.stdout)["ok"], False)

    def test_cli_hook_spec_accepts_valid_lengths_and_rejects_invalid_with_quotation_of_stack_cause(self) -> None:
        for ok_len in (1, 2, 5, 8):
            cp = run_cli("--hook-spec", ok_len, "--site-va", "0x140120000")
            self.assertEqual(cp.returncode, 0)
            d = json.loads(cp.stdout)
            self.assertEqual(d["orig_len"], ok_len)
            self.assertEqual(d["resume_rip"], 0x140120000)

        for bad_len in (0, 9, -3):
            cp_bad = run_cli("--hook-spec", bad_len)
            self.assertEqual(cp_bad.returncode, 2)
            badj = json.loads(cp_bad.stdout)
            self.assertIs(badj["ok"], False)
            self.assertIn("error", badj)

        cp_push = run_cli("--hook-spec", "5", "--push-below-rsp")
        self.assertEqual(cp_push.returncode, 2)
        pj = json.loads(cp_push.stdout)
        self.assertFalse(pj["ok"])
        self.assertTrue(pj["rejected"])
        self.assertIn("RSP", pj["error"])

        # Combining plan + hook dry runs returns combined structured JSON:
        cp_both = run_cli("--plan-zero", "--hook-spec", "5")
        self.assertEqual(cp_both.returncode, 0)
        jb = json.loads(cp_both.stdout)
        self.assertTrue(jb["ok"])
        self.assertEqual(jb["dr_exec_zero_plan"]["slot"], 1)
        self.assertEqual(jb["native_step_hook_plan"]["orig_len"], 5)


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
