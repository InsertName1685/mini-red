#!/usr/bin/env python3
"""Deterministic unit and CLI tests for ReContextLayoutCheck.py (zero VM/process interaction)."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

TOOL_PATH = Path(__file__).resolve().parent / "ReContextLayoutCheck.py"
sys.path.insert(0, str(TOOL_PATH.parent))
import ReContextLayoutCheck as R  # noqa: E402


class ContextLayoutAndFlagsTests(unittest.TestCase):
    def test_exact_layout_offsets_and_size(self) -> None:
        self.assertEqual(R.X64_CONTEXT_SIZE, 1232)
        self.assertEqual(R.X64_CONTEXT_ALIGN, 16)
        for name, off in (
            ("ContextFlags", 0x30), ("Dr0", 0x48), ("Dr1", 0x50), ("Dr2", 0x58), ("Dr3", 0x60),
            ("Dr6", 0x68), ("Dr7", 0x70), ("Rsp", 0x98), ("Rbp", 0xA0), ("Rdi", 0xB0), ("Rip", 0xF8),
        ):
            self.assertEqual(R.X64_CONTEXT_OFFSETS[name], off, name)

    def test_wdk_thread_access_constants(self) -> None:
        self.assertEqual(R.THREAD_RIGHTS["THREAD_SUSPEND_RESUME"], 0x0002)
        self.assertEqual(R.THREAD_RIGHTS["THREAD_SET_INFORMATION"], 0x0020)
        self.assertEqual(R.THREAD_RIGHTS["THREAD_GET_CONTEXT"], 0x0008)
        self.assertEqual(R.THREAD_RIGHTS["THREAD_SET_CONTEXT"], 0x0010)

    def test_flags_combine_with_or_not_plus_sum(self) -> None:
        names = ["CONTEXT_AMD64", "CONTEXT_CONTROL", "CONTEXT_INTEGER"]
        out = R.combine_context_flags(names)
        self.assertEqual(out, 0x00100003)
        self.assertEqual(sum(R.CONTEXT_FLAGS[n] for n in names), 0x00300003)
        self.assertNotEqual(out, sum(R.CONTEXT_FLAGS[n] for n in names))

    def test_unknown_flag_name_rejected(self) -> None:
        with self.assertRaises(ValueError):
            R.combine_context_flags(["CONTEXT_NOT_WDK_FOO"])

    def test_minimal_sampler_flags_valid(self) -> None:
        d = R.validate_thread_context_request(buffer_size_bytes=1232, context_flags=0x00100003)
        self.assertTrue(d["ok"], d)
        self.assertEqual(d["issues"], [])

    def test_xstate_flags_and_minidump_raw_rejected(self) -> None:
        for flags in (0x00100040, 0x0010005F):
            d = R.validate_thread_context_request(buffer_size_bytes=8192, context_flags=flags)
            self.assertFalse(d["ok"])
            txt = " ".join(d["issues"])
            self.assertIn("CONTEXT_XSTATE", txt)
            self.assertIn("0x00100040", txt)
            self.assertIn("87", txt)
            self.assertIn("0x00100003", txt)

    def test_bit_0x20_alone_accepted_not_false_positive_xstate(self) -> None:
        # Measured on Windows 11 26300: 0x00100020 returned TRUE/0 error in GetThreadContext, unlike 0x40 XSTATE.
        d = R.validate_thread_context_request(buffer_size_bytes=4096, context_flags=0x00100020)
        self.assertTrue(d["ok"], d)

    def test_explicit_xstate_struct_allows_with_capacity_warning(self) -> None:
        d = R.validate_thread_context_request(
            buffer_size_bytes=32768, context_flags=0x00100040, xstate_structure_supplied=True,
        )
        self.assertTrue(d["ok"])
        self.assertTrue(any("XSTATE" in w for w in d["warnings"]))

    def test_1200_size_rejected_and_mentions_struct_size(self) -> None:
        d = R.validate_thread_context_request(buffer_size_bytes=1200, context_flags=0x00100003)
        self.assertFalse(d["ok"])
        joined = " ".join(d["issues"])
        self.assertIn("1200", joined)
        self.assertIn("1232", joined)

    def test_unaligned_and_missing_amd64_bit_issues(self) -> None:
        d1 = R.validate_thread_context_request(buffer_size_bytes=1232, context_flags=0x00100003, pointer_aligned_16=False)
        self.assertFalse(d1["ok"])
        self.assertIn("16-byte", " ".join(d1["issues"]))
        d2 = R.validate_thread_context_request(buffer_size_bytes=4096, context_flags=0)
        self.assertFalse(d2["ok"])
        self.assertIn("CONTEXT_AMD64", " ".join(d2["issues"]))


class AccessRightsAndDryTemplateTests(unittest.TestCase):
    def test_0x28_open_nonnull_but_suspend_denied_diagnostic(self) -> None:
        # 0x28 = THREAD_GET_CONTEXT(0x8) | THREAD_SET_INFORMATION(0x20) without THREAD_SUSPEND_RESUME(0x2)
        d = R.validate_thread_open_rights(0x28, require_suspend=True)
        self.assertFalse(d["ok"])
        blob = " ".join(d["issues"])
        for piece in ("THREAD_SUSPEND_RESUME", "0x0002", "THREAD_SET_INFORMATION", "0x0020", "5"):
            self.assertIn(piece, blob)
        self.assertEqual(d["least_privilege_mask_for_requested_ops"], "0x2")

    def test_thin_0xA_passes_suspend_and_get_and_exact_mask_calculation(self) -> None:
        d = R.validate_thread_open_rights(0x000A, require_suspend=True, require_get_context=True)
        self.assertTrue(d["ok"], d)
        self.assertEqual(int(d["least_privilege_mask_for_requested_ops"], 16), 0xA)
        self.assertEqual(R.THREAD_RIGHTS["THREAD_SUSPEND_RESUME"] | R.THREAD_RIGHTS["THREAD_GET_CONTEXT"], 0x000A)

    def test_set_context_right_0x10_required(self) -> None:
        d = R.validate_thread_open_rights(0x000A, require_set_context=True)
        self.assertFalse(d["ok"])
        self.assertIn("0x0010", " ".join(d["issues"]))

    def test_dr0_context_template_rejects_1200(self) -> None:
        with self.assertRaises(ValueError):
            R.make_dr0_zero_execution_context_bytes(context_buffer_size=1200)

    def test_dr0_context_template_exact_layout_and_mask(self) -> None:
        seed_dr7 = 0x123456781234FFFF
        b = R.make_dr0_zero_execution_context_bytes(context_buffer_size=1232, current_dr7=seed_dr7)
        self.assertEqual(len(b), 1232)
        self.assertEqual(struct.unpack_from("<I", b, 0x30)[0], 0x00100010)
        for field in ("Dr0", "Dr1", "Dr2", "Dr3", "Dr6"):
            self.assertEqual(struct.unpack_from("<Q", b, R.X64_CONTEXT_OFFSETS[field])[0], 0, field)
        d7 = struct.unpack_from("<Q", b, 0x70)[0]
        expected_d7 = R.x64_dr7_for_single_local_exec(seed_dr7)
        self.assertEqual(d7, expected_d7)
        # Explicit independent field checks:
        self.assertEqual(d7 & 0xFF, 0x01)  # only L0 of the 8 per-breakpoint enable bits is set (G0=0 and L1..G3=0 -> LE/GE check separately)
        self.assertEqual((d7 >> 16) & 0xF, 0)  # RW0 = 00 (execution), LEN0 = 00 (1 byte)
        self.assertEqual(d7 & 0x100, 0x100)  # local exact breakpoint enable LE bit remains set from |0x101
        self.assertEqual(d7 & 0xFFFFFFFF00000000, seed_dr7 & 0xFFFFFFFF00000000)

    def test_dr0_context_template_4k_length_and_dr7_preserved_zero_r7(self) -> None:
        b = R.make_dr0_zero_execution_context_bytes(context_buffer_size=4096, current_dr7=0)
        self.assertEqual(len(b), 4096)
        self.assertEqual(struct.unpack_from("<Q", b, 0x70)[0], 0x101)
        self.assertEqual(b[R.X64_CONTEXT_SIZE:], b"\x00" * (4096 - R.X64_CONTEXT_SIZE))


class CliContractsTest(unittest.TestCase):
    def run_cli(self, args: list[str]) -> tuple[int, dict]:
        p = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH)] + args,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
        lines = [ln for ln in (p.stdout or "").splitlines() if ln.strip()]
        self.assertTrue(lines, f"no JSON stdout from CLI rc={p.returncode} stderr={p.stderr[:300]}")
        return int(p.returncode), json.loads(lines[-1])

    def test_rights_and_context_exit_codes_0_vs_2(self) -> None:
        rc, d = self.run_cli(["rights", "--access", "0x0A", "--require-suspend", "--require-get-context"])
        self.assertEqual((rc, d["ok"]), (0, True))
        rc, d = self.run_cli(["rights", "--access", "0x28", "--require-suspend"])
        self.assertEqual((rc, d["ok"]), (2, False))

        rc, d = self.run_cli(["context", "--size", "1232", "--flags", "0x100003"])
        self.assertEqual((rc, d["ok"]), (0, True))
        for extra_args in (["--flags", "0x10005f"], ["--flags", "0x100040"]):
            args = ["context", "--size", "1232"] + extra_args
            rc, d = self.run_cli(args)
            self.assertEqual((rc, d["ok"]), (2, False))
        rc, d = self.run_cli(["context", "--size", "1200", "--flags", "0x100003"])
        self.assertEqual((rc, d["ok"]), (2, False))
        rc, d = self.run_cli(["context", "--size", "1232", "--flags", "0x100003", "--unaligned"])
        self.assertEqual((rc, d["ok"]), (2, False))

    def test_flags_and_plan_cli(self) -> None:
        rc, d = self.run_cli(["flags", "--names", "CONTEXT_AMD64,CONTEXT_CONTROL,CONTEXT_INTEGER"])
        self.assertEqual((rc, d["ok"], d["context_flags"]), (0, True, "0x100003"))
        rc, d = self.run_cli(["flags", "--names", "NOT_A_FLAG"])
        self.assertEqual((rc, d["ok"]), (2, False))
        rc, d = self.run_cli(["plan-dr0-zero", "--buf-size", "1232", "--dr7", "0"])
        self.assertEqual((rc, d["ok"]), (0, True))
        self.assertEqual(d["buffer_length"], 1232)
        self.assertEqual(d["dr7_hex"], "0x101")
        self.assertEqual(d["dr0_hex"], "0x0")
        self.assertEqual(bytes.fromhex(d["context_hex"]), R.make_dr0_zero_execution_context_bytes())
        rc, d = self.run_cli(["plan-dr0-zero", "--buf-size", "1024"])
        self.assertEqual((rc, d["ok"]), (2, False))


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
    ok = result.wasSuccessful()
    failed = [test_obj.id() for test_obj, _ in (result.failures + result.errors)]
    summary = {
        "status": "pass" if ok else "fail",
        "count": result.testsRun,
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "failed_test_ids": failed,
    }
    print(json.dumps(summary, separators=(",", ":")))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
