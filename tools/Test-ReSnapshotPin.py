#!/usr/bin/env python3
"""Offline unit tests for `ReSnapshotPin.py` (input snapshot SHA pin + verify + Blood/i3 tuple parsing).

Pure stdlib, synthetic files only (conventional aliases `sample*.txt`, `map_*.blood`, synthetic VA/TID/qword
integers); zero personal paths or external target strings. Never touches VMs, network, git or target binaries.

Prints ONE final single-line JSON object `{status, count, passed, failed, failures, tests}` on stdout and returns
exit 0 iff all tests pass (`status == "pass"`), else exit 1.
"""
from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import ReSnapshotPin as rsp  # noqa: E402

TOOL = TOOLS_DIR / "ReSnapshotPin.py"
FIXED_KEYS = {"ok", "count", "words_int", "words_hex", "label", "error"}


def run_cli(*args: str, timeout: int = 120) -> tuple[int, dict, str, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("PYTHONPATH", None)
    cp = subprocess.run(
        [sys.executable, "-B", str(TOOL), *[str(a) for a in args]],
        cwd=tempfile.gettempdir(), env=env, text=True, capture_output=True, timeout=timeout,
    )
    if "Traceback" in (cp.stderr or "") or "Traceback" in (cp.stdout or ""):
        raise AssertionError(f"unexpected Traceback for {args}: stdout_tail={cp.stdout[-400:]!r} stderr_tail={cp.stderr[-600:]!r}")
    stripped = cp.stdout.strip()
    return cp.returncode, json.loads(stripped) if stripped else {}, cp.stdout, cp.stderr


def process_peak_working_set_bytes() -> int | None:
    if os.name == "nt":
        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        try:
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PMC), ctypes.c_ulong]
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            handle = kernel32.GetCurrentProcess()
            if int(psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb)) != 0:
                return int(pmc.PeakWorkingSetSize)
        except Exception:
            return None
        return None
    try:
        import resource  # type: ignore
        val = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return val if sys.platform == "darwin" else val * 1024
    except Exception:
        return None


class _BaseCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="resnap_t_")
        self.td = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, data: bytes | str) -> Path:
        p = self.td / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode("utf-8") if isinstance(data, str) else bytes(data))
        return p

    def assert_clean_error_exit2(self, args: list[str], expected_error: str | None = None) -> dict:
        rc, obj, out, err = run_cli(*args)
        self.assertEqual(rc, 2, msg=f"{args} produced rc={rc}, obj={obj}")
        self.assertEqual(out.count("\n"), 1, msg=f"expected single JSON line stdout, got {out!r}")
        self.assertEqual(obj.get("status"), "error")
        self.assertIs(obj.get("ok"), False)
        if expected_error is not None:
            self.assertEqual(obj.get("error"), expected_error, msg=f"obj={obj}")
        self.assertNotIn("Traceback", err)
        return obj


class TestPinSnapshot(_BaseCase):
    def test_pin_single_file_fields_and_sha_hashes(self) -> None:
        raw = b"alpha\nbeta\n"
        src = self.write("sample_a.txt", raw)
        man = self.td / "out_manifest.json"
        rc, res, out, _ = run_cli("pin", "--input", str(src), "--manifest-out", str(man), "--no-timestamp")
        self.assertEqual(rc, 0, msg=res)
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["ok"], True)
        self.assertEqual(res["manifest_file_sha256"], hashlib.sha256(bytes(man.read_bytes())).hexdigest())

        m = json.loads(man.read_bytes().decode("utf-8"))
        self.assertEqual(m["schema"], "re-snapshot-pin/1")
        self.assertEqual(m["hash_chunk_bytes"], 1048576)
        self.assertNotIn("timestamp_utc", m)
        self.assertEqual(len(m["files"]), 1)
        e = m["files"][0]
        self.assertEqual(e["path"], str(src).replace("\\", "/"))
        self.assertTrue(e["resolved_path"].endswith("sample_a.txt"))
        self.assertEqual(e["size_bytes"], len(raw))
        self.assertEqual(e["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(e["lf_normalized_sha256"], e["content_lf_sha256"])
        self.assertEqual(e["lf_normalized_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertIs(e["race_suspected"], False)

    def test_pin_input_and_file_aliases_preserve_order_determinism_and_timestamp_mode(self) -> None:
        p1 = self.write("one.txt", "one\n")
        p2 = self.write("two.txt", "two\n")
        p3 = self.write("three.txt", "three\n")
        m0 = self.td / "m0.json"
        m1 = self.td / "m1.json"
        m2 = self.td / "m2_with_ts.json"
        args = ["pin", "--input", str(p2), "--file", str(p3), "--input", str(p1), "--no-timestamp"]
        rc0, _, _, _ = run_cli(*args, "--manifest-out", str(m1))
        rc1, *_ = run_cli("pin", "--manifest-out", str(m0), "--input", str(p2), "--file", str(p3), "--input", str(p1), "--no-timestamp")
        self.assertEqual((rc0, rc1), (0, 0))
        self.assertEqual(m0.read_bytes(), m1.read_bytes(), "identical pin arguments with --no-timestamp must produce byte-identical manifest")
        data = json.loads(m1.read_text(encoding="utf-8"))
        self.assertEqual([e["path"] for e in data["files"]], [str(p).replace("\\", "/") for p in (p2, p3, p1)])

        rc_ts, *_ = run_cli("pin", "--file", str(p1), "--manifest-out", str(m2))
        self.assertEqual(rc_ts, 0)
        self.assertIn("timestamp_utc", json.loads(m2.read_bytes().decode("utf-8")))
        vrc, vobj, *_ = run_cli("verify", "--manifest", str(m2))
        self.assertEqual(vrc, 0)
        self.assertEqual(vobj["status"], "pass")

    def test_pin_batch_roundtrip_and_verify_no_mutation(self) -> None:
        paths = [self.write(f"batch_{i}.txt", f"synthetic row {i} content\n" * (i + 1)) for i in range(6)]
        man = self.td / "batch.json"
        rc, *_ = run_cli("pin", "--input", *[str(x) for x in paths], "--manifest-out", str(man), "--no-timestamp")
        self.assertEqual(rc, 0)
        before_bytes = man.read_bytes()
        for _ in range(2):
            vrc, vobj, _, _ = run_cli("verify", "--manifest", str(man))
            self.assertEqual(vrc, 0)
            self.assertEqual(vobj["status"], "pass")
            self.assertEqual(vobj["ok"], True)
            self.assertEqual(vobj["mismatches"], [])
            self.assertEqual(vobj["files_checked"], 6)
        self.assertEqual(man.read_bytes(), before_bytes, "verify must never alter or rewrite manifest bytes")

    def test_lf_normalization_chunk_carry_boundaries_and_equality_rules(self) -> None:
        for step in (1, 2, 3, 4, 7, 16, 1024):
            raw = b"c1\r\nl2\r\nlone\rend\r\nendnl\n" * 53
            chunks = [raw[i:i + step] for i in range(0, len(raw), step)]
            got = b"".join(rsp.iter_lf_normalized_chunks(chunks))
            want = raw.replace(b"\r\n", b"\n")
            self.assertEqual(got, want, f"carry failed at chunk step size {step}")

        crlf_bytes = b"rowA\r\nrowB\r\nrowC_with_lone\rCR\r\nfinal\r"
        crlf_f = self.write("win_crlf.txt", crlf_bytes)
        lf_f = self.write("win_lf.txt", crlf_bytes.replace(b"\r\n", b"\n"))
        m = self.td / "lf_cmp.json"
        self.assertEqual(run_cli("pin", "--file", str(crlf_f), "--file", str(lf_f), "--manifest-out", str(m))[0], 0)
        m_json = json.loads(m.read_text(encoding="utf-8"))
        ec, ef = m_json["files"]
        self.assertEqual(ec["lf_normalized_sha256"], ef["lf_normalized_sha256"], "CRLF and LF copies must share LF-normalized SHA")
        self.assertEqual(ec["lf_normalized_sha256"], ef["sha256"], "LF normalized hash of CRLF raw equals raw hash of LF copy")
        self.assertNotEqual(ec["lf_normalized_sha256"], ec["sha256"], "on CRLF file LF-normalized hash must differ from raw byte hash")
        self.assertEqual(ec["content_lf_sha256"], ec["lf_normalized_sha256"])
        self.assertEqual(ef["lf_normalized_sha256"], ef["sha256"])

        for suf in (".py", ".md", ".blood", ".json", ".txt", ".cfg"):
            tiny_sp = self.write(f"ext{suf.replace('.', '_')}{suf}", "a\r\n")
            mm = self.td / f"m{suf}"
            run_cli("pin", "--file", str(tiny_sp), "--manifest-out", str(mm))
            entry = json.loads(mm.read_text(encoding="utf-8"))["files"][0]
            self.assertIn("lf_normalized_sha256", entry)
        self.assertTrue(rsp.should_normalize_lf("huge.blood", 500 * 1024 * 1024))
        self.assertTrue(rsp.should_normalize_lf("small-unknown.bin", 64))
        self.assertTrue(rsp.should_normalize_lf("exact8m.py", 8 * 1024 * 1024))
        self.assertFalse(rsp.should_normalize_lf("over8m.bin", 8 * 1024 * 1024 + 1))

    def test_manifest_write_pure_lf_bytes_and_no_leftover_temp(self) -> None:
        f = self.write("manifest_lf.txt", "row1\nrow2\n")
        man = self.td / "clean_manifest.json"
        before_listing = sorted(os.listdir(self.td))
        self.assertEqual(run_cli("pin", "--input", str(f), "--manifest-out", str(man))[0], 0)
        raw_m = man.read_bytes()
        self.assertNotIn(b"\r", raw_m, "manifest JSON on disk must have LF only (no CRLF platform translation)")
        self.assertTrue(raw_m.endswith(b"\n"))
        json.loads(raw_m.decode("utf-8"))
        after_listing = sorted(os.listdir(self.td))
        self.assertIn("clean_manifest.json", after_listing)
        for extra in before_listing:
            self.assertIn(extra, after_listing)
        self.assertTrue(len(after_listing) == len(before_listing) + 1, "no leftover temp files aside from manifest")

    def test_pin_refuses_missing_and_directory_preserving_previous_manifest(self) -> None:
        good = self.write("good.txt", "good\n")
        sentinel = self.td / "protected_manifest.json"
        sentinel.write_bytes(b"EXISTING_SENTINEL_MANIFEST_BYTES_DO_NOT_LOSE\n")
        before_listing = sorted(os.listdir(self.td))

        obj = self.assert_clean_error_exit2(["pin", "--input", str(self.td / "does_not_exist.txt"), "--manifest-out", str(sentinel)], "missing_file")
        self.assertTrue(obj.get("missing_path"))
        obj_d = self.assert_clean_error_exit2(["pin", "--input", str(self.td), "--manifest-out", str(sentinel)], "not_regular_file")
        self.assertIs(obj_d["ok"], False)
        # Multi-file pin where 2nd is bad: partial list must never be published:
        self.assert_clean_error_exit2(["pin", "--input", str(good), "--file", str(self.td / "also_missing.txt"), "--manifest-out", str(sentinel)])

        self.assertEqual(sentinel.read_bytes(), b"EXISTING_SENTINEL_MANIFEST_BYTES_DO_NOT_LOSE\n")
        self.assertEqual(sorted(os.listdir(self.td)), before_listing)

    def test_pin_refuses_nonregular_fifo_or_special_stat_mode(self) -> None:
        target = self.write("synthetic_regular.txt", "x\n")
        dest = self.td / "fifo_refuse.json"
        buf_out = io.StringIO()
        with mock.patch.object(rsp.stat, "S_ISREG", new=lambda _mode: False), redirect_stdout(buf_out):
            rc = rsp.main(["pin", "--input", str(target), "--manifest-out", str(dest), "--no-timestamp"])
        self.assertEqual(rc, 2)
        captured_err_json = json.loads(buf_out.getvalue().strip())
        self.assertEqual(captured_err_json["status"], "error")
        self.assertEqual(captured_err_json["error"], "not_regular_file")
        self.assertFalse(dest.exists(), "non-regular file must refuse and not create manifest")
        if hasattr(os, "mkfifo"):
            fpath = self.td / "real_fifo_node"
            os.mkfifo(str(fpath))
            try:
                obj = self.assert_clean_error_exit2(["pin", "--file", str(fpath), "--manifest-out", str(dest)])
                self.assertEqual(obj["error"], "not_regular_file")
            finally:
                os.unlink(str(fpath))

    def test_pin_race_suspected_detection_refuses_clean_pin_publication(self) -> None:
        target = self.write("race_target.txt", "initial content\n")
        dest = self.td / "prior_manifest.json"
        dest.write_bytes(b"PRIOR_GOOD_PIN_MANIFEST\n")
        orig_hash_fn = rsp._hash_file_streaming

        def wrapped_hash(p, *, chunk_bytes=1048576, compute_lf=True):
            res = orig_hash_fn(Path(p), chunk_bytes=chunk_bytes, compute_lf=compute_lf)
            with open(p, "ab") as fh:
                fh.write(b"CONCURRENT_APPEND_BYTES")
                fh.flush()
            st_p = Path(p).stat()
            os.utime(str(p), ns=(int(st_p.st_atime_ns), int(st_p.st_mtime_ns) + 50_000_000))
            return res

        buf_out = io.StringIO()
        with mock.patch.object(rsp, "_hash_file_streaming", side_effect=wrapped_hash), redirect_stdout(buf_out):
            rc = rsp.main(["pin", "--input", str(target), "--manifest-out", str(dest), "--no-timestamp"])
        out_txt = buf_out.getvalue()
        self.assertEqual(rc, 2, msg=out_txt)
        self.assertEqual(out_txt.count("\n"), 1)
        json_obj = json.loads(out_txt.strip())
        self.assertEqual(json_obj["status"], "error")
        self.assertEqual(json_obj.get("error"), "race_suspected_during_pin")
        self.assertIs(json_obj.get("race_suspected"), True)
        self.assertEqual(dest.read_bytes(), b"PRIOR_GOOD_PIN_MANIFEST\n", "race refusal must NOT replace existing manifest with partial/unstable list")
        self.assertEqual(list(self.td.glob("*.pin-tmp")), [])

        # Also direct Python build function refuses via PinCommandError with race_suspected in extra:
        with mock.patch.object(rsp, "_hash_file_streaming", side_effect=wrapped_hash):
            with self.assertRaises(rsp.PinCommandError) as cm:
                rsp.build_pin_manifest([str(target)], include_timestamp=False)
        self.assertIs(cm.exception.extra.get("race_suspected"), True)

    def test_pin_manifest_refuses_overlapping_input_and_missing_output_parent(self) -> None:
        target = self.write("input_to_protect.txt", "must survive intact\n")
        raw_before = target.read_bytes()
        obj_same = self.assert_clean_error_exit2(["pin", "--input", str(target), "--manifest-out", str(target)])
        self.assertEqual(obj_same["error"], "manifest_overlaps_input")
        self.assertEqual(target.read_bytes(), raw_before)

        missing_parent = self.td / "absent_dir_xyz"
        obj_mp = self.assert_clean_error_exit2(["pin", "--input", str(target), "--manifest-out", str(missing_parent / "m.json")])
        self.assertEqual(obj_mp["error"], "missing_manifest_parent")
        self.assertFalse(missing_parent.exists())

    def test_atomic_writer_cleans_temp_on_replace_error(self) -> None:
        src = self.write("input_atomic.txt", b"hello atomic world\n")
        dest = self.td / "existing_manifest_atom.json"
        dest.write_bytes(b"OLD_DEST_MANIFEST_BYTES\n")
        before_dir = sorted(os.listdir(self.td))
        buf_out = io.StringIO()
        with mock.patch.object(rsp.os, "replace", side_effect=OSError("simulated atomic rename failure")), redirect_stdout(buf_out):
            rc = rsp.main(["pin", "--input", str(src), "--manifest-out", str(dest), "--no-timestamp"])
        out_txt = buf_out.getvalue()
        self.assertEqual(rc, 2, msg=out_txt)
        self.assertTrue(out_txt.strip().startswith("{"))
        self.assertEqual(dest.read_bytes(), b"OLD_DEST_MANIFEST_BYTES\n")
        self.assertEqual(sorted(os.listdir(self.td)), before_dir, "temporary file must be cleaned when os.replace fails")

    def test_large_file_64mib_streaming_pin_and_verify_peak_memory(self) -> None:
        big_path = self.td / "incompressible_64mib.bin"
        writer_hasher = hashlib.sha256()
        # 4096 varied cryptographic digest blocks x 16 KiB = exactly 64 MiB incompressible byte stream, ~16 KiB RAM per step.
        with open(big_path, "wb") as fb:
            for i in range(4096):
                block = hashlib.shake_256(struct.pack("<Q", 0x5EED00000000 + i)).digest(16384)
                writer_hasher.update(block)
                fb.write(block)
        raw_sha_expected = writer_hasher.hexdigest()
        self.assertEqual(big_path.stat().st_size, 64 * 1024 * 1024)

        tracemalloc.start()
        try:
            manifest = rsp.build_pin_manifest([str(big_path)], include_timestamp=False, chunk_bytes=rsp.CHUNK_BYTES)
            pin_peak = int(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
        write_sha = manifest["files"][0]["sha256"]
        self.assertEqual(write_sha, raw_sha_expected)
        self.assertEqual(manifest["hash_chunk_bytes"], 1048576)
        self.assertLess(pin_peak, 32 * 1024 * 1024, f"pin tracemalloc peak must be < 32MB, got {pin_peak}")

        tracemalloc.start()
        try:
            vres = rsp.verify_manifest_data(manifest, manifest_label=str(self.td / "unused_mem_manifest.json"), manifest_file_sha256=None)
            ver_peak = int(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
        self.assertEqual(vres["status"], "pass")
        self.assertLess(ver_peak, 32 * 1024 * 1024, f"verify tracemalloc peak must be < 32MB, got {ver_peak}")

        peak_rss_bytes = process_peak_working_set_bytes()
        if peak_rss_bytes is not None:
            self.assertLess(peak_rss_bytes, 200 * 1024 * 1024, f"peak working set must remain < 200 MB, got {peak_rss_bytes}")

        # Also exercise CLI end-to-end on the 64 MiB file to prove subprocess pin + verify streaming:
        man = self.td / "large_cli_pin.json"
        rc_p, _, _, _ = run_cli("pin", "--input", str(big_path), "--manifest-out", str(man), "--no-timestamp", timeout=120)
        self.assertEqual(rc_p, 0)
        rc_v, vobj, _, _ = run_cli("verify", "--manifest", str(man), timeout=120)
        self.assertEqual(rc_v, 0)
        self.assertEqual(hashlib.sha256(man.read_bytes()).hexdigest(), vobj["manifest_file_sha256"])
        # TemporaryDirectory teardown deletes 64 MiB file cleanly.


class TestVerifyManifest(_BaseCase):
    def _pin_four(self) -> tuple[Path, Path, Path, Path, Path]:
        a = self.write("keep_ok.txt", "unchanged good content A\n")
        b = self.write("lost_file.txt", "will be deleted\n")
        c = self.write("size_file.txt", "original size marker 0000\n")
        d = self.write("mutate_file.txt", "same size marker 0123\n")
        man = self.td / "m4.json"
        run_cli("pin", "--input", str(a), "--input", str(b), "--input", str(c), "--input", str(d), "--manifest-out", str(man), "--no-timestamp")
        return man, a, b, c, d

    def test_missing_file_reason_is_missing_and_status_fail_exit1(self) -> None:
        man, _, b, _, _ = self._pin_four()
        b.unlink()
        rc, res, out, _ = run_cli("verify", "--manifest", str(man))
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(res["status"], "fail")
        self.assertIs(res["ok"], False)
        self.assertEqual(len(res["mismatches"]), 1)
        self.assertEqual(res["mismatches"][0]["path"], str(b).replace("\\", "/"))
        self.assertEqual(res["mismatches"][0]["reason"], "missing")

    def test_size_changed_and_sha256_mismatch_distinguished_and_combined_all_three_at_once(self) -> None:
        man, good_a, lost_b, size_c, sha_d = self._pin_four()
        lost_b.unlink()
        size_c.write_bytes(size_c.read_bytes() + b"extra")
        d_size_before = int(sha_d.stat().st_size)
        edited = bytearray(sha_d.read_bytes())
        edited[5] ^= 0xAA
        sha_d.write_bytes(bytes(edited))
        self.assertEqual(int(sha_d.stat().st_size), d_size_before)

        rc, res, _, _ = run_cli("verify", "--manifest", str(man))
        self.assertEqual(rc, 1)
        self.assertEqual(res["status"], "fail")
        reasons_by_base = {Path(m["path"]).name: m["reason"] for m in res["mismatches"]}
        self.assertEqual(reasons_by_base, {"lost_file.txt": "missing", "size_file.txt": "size_changed", "mutate_file.txt": "sha256_mismatch"})
        self.assertEqual(res["files_matched"], 1)
        self.assertEqual(res["files_checked"], 4)
        self.assertNotIn(str(good_a), [m["path"] for m in res["mismatches"]])

        # Isolate single byte-flip mismatch request separately:
        lost_c = self.write("flip_only.txt", "0123456789abcdef\n")
        m1 = self.td / "single_flip.json"
        run_cli("pin", "--input", str(lost_c), "--manifest-out", str(m1))
        raw1 = bytearray(lost_c.read_bytes())
        raw1[0] ^= 1
        lost_c.write_bytes(bytes(raw1))
        rc1, r1, _, _ = run_cli("verify", "--manifest", str(m1))
        self.assertEqual(rc1, 1)
        self.assertEqual([(m["reason"]) for m in r1["mismatches"]], ["sha256_mismatch"])

    def test_verify_self_hash_correct_valid_and_uppercase_hex_pass(self) -> None:
        man, *_ = self._pin_four()
        vs_bytes = man.read_bytes()
        expected_hex_l = hashlib.sha256(vs_bytes).hexdigest()
        for hex_ver in (expected_hex_l, expected_hex_l.upper()):
            rc, obj, out, _ = run_cli("verify", "--manifest", str(man), "--verify-manifest-self-hash", hex_ver)
            self.assertEqual(rc, 0, msg=obj)
            self.assertEqual(obj["status"], "pass")
            self.assertEqual(obj["manifest_file_sha256"], expected_hex_l)
            self.assertIs(obj.get("manifest_self_hash_verified"), True)
        self.assertEqual(man.read_bytes(), vs_bytes)

    def test_verify_self_hash_mismatch_refuses_exit2_before_trusting_entries(self) -> None:
        man, *_ = self._pin_four()
        orig_self_sha = hashlib.sha256(man.read_bytes()).hexdigest()

        tampered_path = self.td / "tampered_manifest.json"
        tampered_obj = json.loads(man.read_text(encoding="utf-8"))
        tampered_obj["files"][0]["path"] = str(self.td / "decoy_nonexistent_target_should_never_be_hashed.txt")
        tampered_obj["files"][0]["sha256"] = "0" * 64
        tampered_path.write_bytes(json.dumps(tampered_obj, indent=2).encode("utf-8") + b"\n")

        rc, obj, out, err = run_cli("verify", "--manifest", str(tampered_path), "--verify-manifest-self-hash", orig_self_sha)
        self.assertEqual(rc, 2, msg=obj)
        self.assertEqual(obj["status"], "error")
        self.assertEqual(obj.get("error") or obj.get("reason"), "hash_mismatch")
        self.assertEqual(obj["files_checked"], 0)
        self.assertIs(obj.get("entries_trusted"), False)

        # Wrong valid-length SHA hex on unmodified manifest also exit 2 hash_mismatch:
        rc_bad, obj_bad, _, _ = run_cli("verify", "--manifest", str(man), "--verify-manifest-self-hash", "0" * 64)
        self.assertEqual(rc_bad, 2)
        self.assertEqual(obj_bad.get("error"), "hash_mismatch")

        # Malformed expected hex strings exit 2 refusal structured JSON:
        for bad_hex in ("not-a-hex-string", "abc", "0x" + orig_self_sha):
            o_bad = self.assert_clean_error_exit2(["verify", "--manifest", str(man), "--verify-manifest-self-hash", bad_hex])
            self.assertIn("hash", str(o_bad.get("error", "")))

    def test_verify_corrupt_json_and_non_object_root_exit2_no_traceback(self) -> None:
        for idx, payload in enumerate((b"{not valid json", b"\x00\xff\x80 nonutf8", b"[]", b"42", b"null", b'"string-not-dict"')):
            p = self.write(f"corrupt_{idx}.json", payload)
            obj = self.assert_clean_error_exit2(["verify", "--manifest", str(p)])
            self.assertIn(obj["error"], ("corrupt_manifest_json", "invalid_manifest_shape"), msg=f"unexpected {obj}")

    def test_verify_missing_required_manifest_or_entry_keys_exit2_structured(self) -> None:
        bad_dicts = [
            {},
            {"schema": "re-snapshot-pin/1"},
            {"files": []},
            {"schema": "wrong-schema/1", "files": []},
            {"schema": "re-snapshot-pin/1", "files": "not-a-list"},
            {"schema": "re-snapshot-pin/1", "files": [123]},
            {"schema": "re-snapshot-pin/1", "files": [{"path": "x"}]},
            {"schema": "re-snapshot-pin/1", "files": [{"path": "x", "size_bytes": -5, "sha256": "b" * 64}]},
            {"schema": "re-snapshot-pin/1", "files": [{"path": "x", "size_bytes": "12", "sha256": "b" * 64}]},
            {"schema": "re-snapshot-pin/1", "files": [{"path": "x", "size_bytes": 12, "sha256": "nothex"}]},
        ]
        for i, bad in enumerate(bad_dicts):
            p = self.write(f"bad_struct_{i}.json", json.dumps(bad))
            obj = self.assert_clean_error_exit2(["verify", "--manifest", str(p)])
            self.assertIs(obj.get("ok"), False)

    def test_verify_missing_manifest_or_missing_cli_manifest_arg_exit2(self) -> None:
        o_nf = self.assert_clean_error_exit2(["verify", "--manifest", str(self.td / "no_such_manifest.json")], "manifest_file_not_found")
        self.assertEqual(o_nf["status"], "error")
        self.assert_clean_error_exit2(["verify"])
        self.assert_clean_error_exit2(["pin"])
        self.assert_clean_error_exit2(["pin", "--manifest-out", str(self.td / "no_inputs.json")], "missing_input_files")
        self.assert_clean_error_exit2(["pin", "--input", str(self.write("p.txt", "x")), "--manifest-out"])
        self.assert_clean_error_exit2(["bogus-subcommand-name"])
        self.assert_clean_error_exit2(["--unknown-top-option-xyz"])

    def test_no_arguments_returns_structured_json_and_exit2(self) -> None:
        obj = self.assert_clean_error_exit2([])
        self.assertEqual(obj["error"], "missing_subcommand")


class TestBloodLogWords(_BaseCase):
    def test_outer_label_hex_literal_with_4_intended_words_plus_4_zeros(self) -> None:
        intended = ["0123456789abcd01", "1122334455667788", "deadbeefcafebabe", "0abcdef012345679"]
        substring_in_label_hex = "cafe0123456789ab"
        label_interior = f"my i3 region track {substring_in_label_hex} group label (nested inner meta)"
        line = f"({label_interior}) " + " ".join(intended + ["0000000000000000"] * 4)

        ex = rsp.extract_log_words(line)
        self.assertIs(ex["ok"], True)
        self.assertEqual(ex["label"], label_interior)
        self.assertEqual(ex["label_start"], line.index("my"))
        self.assertTrue(line[ex["label_start"]:].startswith("my i3 region"))
        self.assertEqual(ex["count"], 8)
        self.assertEqual(ex["words_hex"], intended + ["0000000000000000"] * 4)
        self.assertEqual(ex["words_hex"][:4], intended)
        self.assertEqual([ex["words_hex"][i] for i in range(4)], intended)
        self.assertEqual(ex["words_int"][:4], [int(h, 16) for h in intended])
        self.assertNotIn(substring_in_label_hex, ex["words_hex"])
        self.assertNotIn(int(substring_in_label_hex, 16), ex["words_int"])
        self.assertEqual(ex["words_hex"][4:], ["0000000000000000"] * 4)

        ok4_wrong = rsp.parse_fixed_n_hex_words(line, 4, strict=True)
        self.assertEqual(set(ok4_wrong.keys()), FIXED_KEYS)
        self.assertIs(ok4_wrong["ok"], False)
        self.assertEqual(ok4_wrong["error"], "ambiguous_extra_tokens")

        all8 = rsp.parse_fixed_n_hex_words(line, 8, strict=True)
        self.assertEqual(set(all8.keys()), FIXED_KEYS)
        self.assertIs(all8["ok"], True)
        self.assertEqual(all8["count"], 8)
        self.assertEqual(all8["words_hex"], intended + ["0000000000000000"] * 4)
        self.assertIsNone(all8["error"])

    def test_hex_boundary_regex_bare_0x_15_17_hyphen_and_identifier_rules(self) -> None:
        regex_pass = [
            "0123456789abcdef",
            "0x0123456789abcdef",
            "0XABCDEF0123456789",
            "0123456789abcdef,",
        ]
        for s in regex_pass:
            self.assertEqual(len(rsp.HEX16_WORD_RE.findall(s)), 1, msg=s)
        regex_refuse = [
            "0123456789abcde",       # 15 hex
            "0123456789abcdef0",     # 17 hex
            "0x0123456789abcdef0",   # 0x + 17 hex
            "0x0123456789abcde",     # 0x + 15 hex
            "tag-0123456789abcdef",  # hyphen separator suffix discarded by lookbehind
            "-0123456789abcdef",     # dash-prefixed discarded
            "foo_0123456789abcdef",  # underscore attach
            "x0123456789abcdef",     # letter attach
            "0123456789abcdefX",     # trailing letter attach
        ]
        for s in regex_refuse:
            self.assertEqual(rsp.HEX16_WORD_RE.findall(s), [], msg=f"must refuse {s}")

        data_tokens = [
            "0000000000000011",
            "0x000000000000ABCD",
            "000000000000001",       # 15
            "0000000000000012345",   # 17
            "outer-0000000000000001",
            "a_fedcba9876543210",
            "00000000000000aa,",
            "00000000000000bb",
            "00000000000000cc",
        ]
        combined_line = "(clean label span)" + " " + " ".join(data_tokens)
        r = rsp.parse_fixed_n_hex_words(combined_line, 5, label_substring="clean label", strict=True)
        self.assertEqual(set(r.keys()), FIXED_KEYS)
        self.assertIs(r["ok"], True, msg=str(r))
        want = ["0000000000000011", "000000000000abcd", "00000000000000aa", "00000000000000bb", "00000000000000cc"]
        self.assertEqual(r["words_hex"], want)
        self.assertEqual(r["words_int"], [int(h, 16) for h in want])

    def test_parse_fixed_n_label_substring_extra_modes_and_graceful_errors(self) -> None:
        line = "(my label) deadbeefcafebabe 00000000000000ff"
        ps = rsp.parse_fixed_n_hex_words(line, 2, label_substring="nosuchlabel", strict=True)
        self.assertEqual(set(ps.keys()), FIXED_KEYS)
        self.assertIs(ps["ok"], False)
        self.assertEqual(ps["error"], "label_substring_not_found")

        p_ex_more_nonstrict = rsp.parse_fixed_n_hex_words(line, 1, strict=False)
        p_ex_more_strict = rsp.parse_fixed_n_hex_words(line, 1, strict=True)
        self.assertIs(p_ex_more_nonstrict["ok"], False)
        self.assertEqual(p_ex_more_nonstrict["error"], "extra_hex_tokens_present")
        self.assertIs(p_ex_more_strict["ok"], False)
        self.assertEqual(p_ex_more_strict["error"], "ambiguous_extra_tokens")

        p_fewer = rsp.parse_fixed_n_hex_words(line, 5, strict=True)
        self.assertEqual(p_fewer["count"], 2)
        self.assertIs(p_fewer["ok"], False)
        self.assertIn("too_few", p_fewer["error"])
        self.assertEqual(set(p_fewer.keys()), FIXED_KEYS)

        p_inval_exp = rsp.parse_fixed_n_hex_words(line, -1, strict=True)
        self.assertIs(p_inval_exp["ok"], False)
        self.assertEqual(p_inval_exp["error"], "invalid_expected_count")

        # 15-digit partial hex alone gives 0 words gracefully:
        p_15 = rsp.parse_fixed_n_hex_words("header paragraph 000000000000001 trailing text", 1, strict=True)
        self.assertIs(p_15["ok"], False)
        self.assertEqual(p_15["count"], 0)

    def test_bare_native_blood_format_and_nested_metavar_label_parens(self) -> None:
        h0 = f"{0x00007FF612345678:016x}"
        h1 = f"{0x000000000016dd78:016x}"
        zeros = ["0000000000000000"] * 6
        native_i3_line = "i3 outside host " + " ".join([h0, h1] + zeros)
        ex1 = rsp.extract_log_words(native_i3_line)
        self.assertEqual(ex1["label"], "i3 outside host")
        self.assertEqual(ex1["label_start"], 0)
        self.assertEqual(ex1["count"], 8)
        self.assertEqual(ex1["words_hex"], [h0, h1] + zeros)
        self.assertEqual(ex1["words_int"][0], 0x00007FF612345678)
        self.assertEqual(ex1["words_int"][1], 0x16DD78)

        wq = [f"{v:016x}" for v in (7, 0x654F6A0, 0x1, 0, 0, 0, 0, 0)]
        q_line = "init q0 (row, rva, al) " + " ".join(wq)
        exq = rsp.extract_log_words(q_line)
        self.assertEqual(exq["label"], "init q0 (row, rva, al)")
        self.assertEqual(exq["words_hex"], wq)
        self.assertEqual(exq["words_int"][:3], [7, 0x654F6A0, 0x1])
        self.assertEqual(exq["count"], 8)

    def test_leading_spaces_outer_label_start_pos_and_keyword_affixes(self) -> None:
        line = "   (label words   (inner) trailing) 0000000000000012 00000000000000ab"
        ex = rsp.extract_log_words(line)
        self.assertEqual(ex["label"], "label words   (inner) trailing")
        self.assertEqual(ex["label_start"], line.index("label"))
        self.assertEqual(line[ex["label_start"]:ex["label_start"] + 5], "label")
        self.assertEqual(ex["words_hex"], ["0000000000000012", "00000000000000ab"])
        self.assertTrue(ex["outer_label_parens"] is True)
        self.assertEqual(line[ex["label_close_pos"]], ")")
        self.assertEqual(ex["label_end_pos"], ex["label_close_pos"] + 1)
        self.assertLess(ex["label_close_pos"], line.index("0000000000000012"))

        # Single closing `)` stray AFTER data tokens should not break bare label anchor:
        stray_line = "synth tag " + "ffffffffffffffff " + "ffffffffffffffff" + ") extra_tail_note"
        ex2 = rsp.extract_log_words(stray_line)
        self.assertEqual(ex2["words_hex"][:1], ["ffffffffffffffff"])
        self.assertEqual(ex2["count"], 2)

    def test_cli_parse_blood_log_roundtrip_strict_and_exit_codes(self) -> None:
        w4 = ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "cccccccccccccccc", "dddddddddddddddd"]
        line = "(label with spaces 0000000000000022) " + " ".join(w4)

        rc_ok, res_ok, out_ok, err_ok = run_cli("parse-blood-log", "--line", line, "--expected-count", "4", "--label-substring", "label with")
        self.assertEqual(rc_ok, 0, msg=res_ok)
        self.assertEqual(out_ok.count("\n"), 1)
        self.assertEqual(res_ok["status"], "pass")
        self.assertIs(res_ok["ok"], True)
        self.assertEqual(res_ok["words_hex"], w4)
        self.assertEqual(res_ok["words_int"], [int(x, 16) for x in w4])
        self.assertEqual(len(err_ok), 0)

        # Same 4-word line requested with expected_count=3 -> graceful ok False predicate failure exit 1:
        rc_fail, res_fail, _, _ = run_cli("parse-blood-log", "--line", line, "--expected-count", "3")
        self.assertEqual(rc_fail, 1)
        self.assertIs(res_fail["ok"], False)
        self.assertEqual(res_fail["status"], "fail")
        self.assertEqual(res_fail["error"], "ambiguous_extra_tokens")

    def test_cli_parse_blood_log_file_streaming_and_no_input_exit2(self) -> None:
        w4 = ["1000000000000001", "1000000000000002", "1000000000000003", "1000000000000004"]
        lp = self.write("synthetic_blood_lines.log", (
            "(log A) " + " ".join(w4) + "\n\n"
            "(log B) " + " ".join(reversed(w4)) + "\n"
        ))
        rc, res, _, _ = run_cli("parse-blood-log", "--file", str(lp), "--expected-count", "4")
        self.assertEqual(rc, 0, msg=res)
        self.assertIs(res["ok"], True)
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["lines_matched"], 2)
        self.assertEqual(len(res["results"]), 2)

        self.assert_clean_error_exit2(["parse-blood-log"])
        self.assert_clean_error_exit2(["parse-blood-log", "--expected-count", "2"])


class TestI3TupleParsing(_BaseCase):
    def test_literal_evidence_label_i3_outside_host_real_shaped_line(self) -> None:
        source_label = "i3 outside host"
        rip_val = 0x00007FF6123F4564
        off_val = 0x00000000123F4564
        words = [f"{rip_val:016x}", f"{off_val:016x}"] + ["0000000000000000"] * 6
        line = f"{source_label} " + " ".join(words)

        r_default_anchor = rsp.parse_i3(line, label_anchor=source_label, min_words=8, tid_index=0)
        self.assertIs(r_default_anchor["ok"], True, msg=str(r_default_anchor))
        self.assertEqual(r_default_anchor["label"], source_label)
        self.assertEqual(r_default_anchor["tid_hex"], hex(rip_val))
        self.assertEqual(int(r_default_anchor["tid_hex"], 16), rip_val)
        self.assertEqual(r_default_anchor["tid_int"], rip_val)
        self.assertEqual(r_default_anchor["all_hex_words"], words)
        self.assertEqual(type(r_default_anchor["tuple_int"]), tuple)
        self.assertEqual(r_default_anchor["tuple_int"], tuple([rip_val, off_val] + [0] * 6))
        self.assertEqual(len(r_default_anchor["tuple_int"]), 8)

        # Second logical field position (index 1 = offset from image base) via explicit tid_index:
        r_off = rsp.parse_i3_tid_tuple(line, source_label, 8, tid_index=1)
        self.assertIs(r_off["ok"], True)
        self.assertEqual(r_off["tid_hex"], hex(off_val))

    def test_label_with_spaces_and_hex_digits_ignores_inner_label_hex(self) -> None:
        inner_hex_word = "deadbeef01234567"
        vals = [0xAAAA1111, 0xBBBB2222, 0xCCCC3333]
        label_inner = f"i3 tuple parser (index 3) {inner_hex_word} note"
        line = f"({label_inner}) " + " ".join(f"{v:016x}" for v in vals)

        ex = rsp.extract_log_words(line)
        self.assertEqual(ex["label"], label_inner)
        self.assertEqual(ex["words_hex"], [f"{v:016x}" for v in vals])
        self.assertNotIn(inner_hex_word, ex["words_hex"])

        ri = rsp.parse_i3(line, label_anchor="i3", min_words=3, tid_index=0)
        self.assertIs(ri["ok"], True, msg=str(ri))
        self.assertEqual(ri["label"], label_inner)
        self.assertEqual(ri["all_hex_words"], [f"{v:016x}" for v in vals])
        self.assertEqual(ri["tuple_int"], tuple(vals))
        self.assertEqual(ri["tid_hex"], hex(vals[0]))
        self.assertNotIn(int(inner_hex_word, 16), list(ri["tuple_int"]))

    def test_spaced_label_tid_index3_anchored_exact_not_split1(self) -> None:
        vals = [0x0000000000001111, 0x0000000000002222, 0x0000000000003333, 0xABCDEF010000002B, 0x0000000000004444, 0, 0, 0]
        label_inner = f"capture (i3 frame_landing) prefix token deadbeefcafebabe end"
        line = f"({label_inner}) " + " ".join(f"{v:016x}" for v in vals)
        naive_split_1 = line.split()[1]
        assert naive_split_1 != hex(vals[3]) and naive_split_1 != f"{vals[3]:016x}"

        ri = rsp.parse_i3(line, label_anchor="i3", min_words=8, tid_index=3)
        self.assertIs(ri["ok"], True, msg=str(ri))
        self.assertEqual(ri["tid_index"], 3)
        self.assertEqual(ri["tid_hex"], hex(vals[3]), msg=f"expected exact hex of index-3 value {hex(vals[3])}, got {ri['tid_hex']}")
        self.assertEqual(ri["tid_int"], vals[3])
        self.assertEqual(ri["tid_hex"], hex(ri["tid_int"]))
        self.assertTrue(ri["tid_hex"].startswith("0x"))
        self.assertEqual(ri["tuple_int"], tuple(vals))
        self.assertEqual(ri["all_hex_words"], [f"{v:016x}" for v in vals])

    def test_strict_rejects_extra_or_short_non_strict_rejects_only_short_and_overrides(self) -> None:
        v3 = [0x101, 0x202, 0x303]
        line3 = "(i3 pair label) " + " ".join(f"{v:016x}" for v in v3)
        line4 = line3 + " " + f"{0x404:016x}"
        line2 = "(i3 pair label) " + " ".join(f"{v:016x}" for v in v3[:2])

        r3 = rsp.parse_i3(line3, label_anchor="i3", min_words=3, strict=True)
        self.assertIs(r3["ok"], True)
        self.assertEqual(r3["tuple_int"], tuple(v3))
        self.assertEqual(len(r3["all_hex_words"]), 3)

        r4_strict = rsp.parse_i3_tid_tuple(line4, label_anchor="i3", min_words=3, strict=True)
        self.assertIs(r4_strict["ok"], False, "strict mode must reject extra words beyond tuple length")
        self.assertEqual(r4_strict["error"], "tuple_length_mismatch_extra")
        self.assertIsNone(r4_strict["tid_hex"])

        r4_non = rsp.parse_i3_tid_tuple(line4, label_anchor="i3", min_words=3, strict=False)
        self.assertIs(r4_non["ok"], True)
        self.assertEqual(r4_non["tuple_int"], tuple(v3 + [0x404]))
        self.assertEqual(len(r4_non["all_hex_words"]), 4)

        self.assertIs(rsp.parse_i3(line2, label_anchor="i3", min_words=3, strict=True)["ok"], False)
        self.assertIs(rsp.parse_i3(line2, label_anchor="i3", min_words=3, strict=False)["ok"], False)

        r_anchor_miss = rsp.parse_i3(line3, label_anchor="nonexistent_anchor_tag", min_words=3, strict=True)
        self.assertIs(r_anchor_miss["ok"], False)
        self.assertEqual(r_anchor_miss["error"], "label_anchor_not_found")

        r_override = rsp.parse_i3(line4, label_anchor="i3", min_words=3, strict=True, strict_length=False)
        self.assertIs(r_override["ok"], True, "strict_length kwarg alias must override strict argument")

        # strict True with explicit physical arity expected_words=8 while logical min_words=4 on 8-word line:
        words8 = [f"{(i + 1) * 17:016x}" for i in range(8)]
        r_exp8 = rsp.parse_i3("(i3 eight physical) " + " ".join(words8), label_anchor="i3", min_words=4, expected_words=8, strict=True, tid_index=2)
        self.assertIs(r_exp8["ok"], True)
        self.assertEqual(r_exp8["tid_int"], 3 * 17)
        self.assertEqual(len(r_exp8["tuple_int"]), 8)

    def test_multiline_headers_offset_paragraphs_partial_15hex_and_unbalanced_filtered(self) -> None:
        real_vals = [0x00000000000000AA, 0x00000000000000BB, 0x00000000000000CC, 0x00000000000000DD]
        real_line = "(i3 valid capture tuple) " + " ".join(f"{v:016x}" for v in real_vals)
        text_block = "\n".join([
            "# offset header paragraph: log_vals argument positions for i3 i3 (metadata) raw_partial 000000000000001",
            "log_vals offsets in tag_i3: 0x000000000000001 00000000001234567 longnum",
            "i3 parser summary (offset paragraph) partial only 000000000000001 and 0000000000000012345",
            "preamble words about i3 without hex values",
            "broken label (i3 unbalanced open paren never closed",
            real_line,  # one authentic data line after non-data lines
        ])
        res = rsp.parse_i3_tid_tuple(text_block, label_anchor="i3", min_words=4, strict=True, tid_index=1)
        self.assertIs(res["ok"], True, msg=str(res))
        self.assertEqual(res["matches_count"], 1)
        self.assertEqual(len(res["results"]), 1)
        self.assertEqual(res["tuple_int"], tuple(real_vals))
        self.assertEqual(res["all_hex_words"], [f"{v:016x}" for v in real_vals])
        self.assertEqual(res["tid_int"], real_vals[1])
        self.assertEqual(res["tid_hex"], hex(real_vals[1]))
        self.assertGreaterEqual(int(res.get("skipped_anchor_label_only_lines") or 0), 2)

        no_match = rsp.parse_i3_tid_tuple("prose header only 000000000000001\nother note without data\n", label_anchor="i3_nonexistent", min_words=3)
        self.assertIs(no_match["ok"], False)
        self.assertEqual(no_match["matches_count"], 0)
        self.assertEqual(len(no_match["results"]), 0)

    def test_multiple_matching_candidates_aggregate_and_partial_expected_failure(self) -> None:
        good_l = "(i3 run_A) " + " ".join(f"{v:016x}" for v in (10, 20, 30))
        bad_l = "(i3 run_B) " + " ".join(f"{v:016x}" for v in (10, 20))  # too short for min_words 3
        res_strict = rsp.parse_i3(f"{good_l}\n{bad_l}", label_anchor="i3", min_words=3, strict=True)
        self.assertIs(res_strict["ok"], False)
        self.assertEqual(res_strict["matches_count"], 2)
        self.assertEqual(len(res_strict["results"]), 2)
        self.assertEqual(len(res_strict["errors"]), 1)

        res_non = rsp.parse_i3(f"{good_l}\n{bad_l}", label_anchor="i3", min_words=2, strict=False)
        self.assertIs(res_non["ok"], True)
        self.assertEqual(res_non["matches_count"], 2)
        self.assertEqual([r["label"] for r in res_non["results"]], ["i3 run_A", "i3 run_B"])

    def test_zero_x_hex_prefix_and_mixed_hex_permutation_words_accepted_exactly(self) -> None:
        raw_vals = [0x1A, 0x2B, 0xABCDEF123456789, 0x0000000000000000]  # exact positional hex word strings
        def fmt0x(v: int) -> str:
            return "0x" + format(v, "016x")

        tokens = [fmt0x(raw_vals[0]), format(raw_vals[1], "016x"), fmt0x(raw_vals[2]), "0X" + format(raw_vals[3], "016x")]
        line = "(i3 hex prefix test) " + " ".join(tokens)
        ri = rsp.parse_i3(line, label_anchor="i3", min_words=4, strict=True, tid_index=2)
        self.assertIs(ri["ok"], True, msg=str(ri))
        self.assertEqual(ri["tuple_int"], tuple(raw_vals))
        self.assertEqual(ri["all_hex_words"], [format(v & ((1 << 64) - 1), "016x") for v in raw_vals])
        self.assertEqual(ri["tid_int"], raw_vals[2])
        self.assertEqual(ri["tid_hex"], hex(raw_vals[2]))

    def test_value_boundaries_and_tid_index_errors_graceful_and_cli(self) -> None:
        line = "(i3 pair) " + " ".join(f"{v:016x}" for v in (5, 6))
        r_bad_tid = rsp.parse_i3(line, label_anchor="i3", min_words=2, tid_index=5, strict=False)
        self.assertIs(r_bad_tid["ok"], False)
        self.assertEqual(r_bad_tid["error"], "tid_index_out_of_range")
        self.assertIsNone(r_bad_tid["tid_hex"])

        for bad_kw in ({"min_words": -1}, {"tid_index": -1}):
            with self.assertRaises(ValueError):
                rsp.parse_i3(line, **bad_kw)

        self.assert_clean_error_exit2(["parse-i3", "--line", line, "--tid-index", "-1"])
        self.assert_clean_error_exit2(["parse-i3", "--line", line, "--min-words", "-2"])
        self.assert_clean_error_exit2([])

    def test_cli_parse_i3_roundtrip_line_file_and_predicate_failure_exit1(self) -> None:
        vals = [0xDEAD0001, 0xBEEF0002, 0xFEED0003, 0xCAFE0004]
        line = "(i3 spy (zone 1) label with spaces) " + " ".join(f"{v:016x}" for v in vals)
        rc_ok, res_ok, out_ok, err_ok = run_cli("parse-i3", "--line", line, "--label-anchor", "i3", "--min-words", "4", "--tid-index", "3")
        self.assertEqual(rc_ok, 0, msg=res_ok)
        self.assertEqual(out_ok.count("\n"), 1)
        self.assertEqual(err_ok, "")
        self.assertEqual(res_ok["status"], "pass")
        self.assertIs(res_ok["ok"], True)
        self.assertEqual(res_ok["label"], "i3 spy (zone 1) label with spaces")
        self.assertEqual(res_ok["tid_hex"], hex(vals[3]))
        self.assertEqual(res_ok["tid_hex"], hex(int(res_ok["tid_hex"], 16)))
        self.assertEqual(res_ok["tuple_int"], vals)  # JSON array formats tuples as lists
        self.assertEqual(res_ok["all_hex_words"], [f"{v:016x}" for v in vals])

        pfile = self.write("i3_multiline_input.txt", "\n".join([
            "log header paragraph 15hex 000000000000001 not-a-record",
            "(capture i3 map label) " + " ".join(f"{v:016x}" for v in vals),
        ]))
        rc_f, res_f, _, _ = run_cli("parse-i3", "--file", str(pfile), "--label-anchor", "i3", "--min-words", "4", "--expected-words", "4", "--tid-index", "1")
        self.assertEqual(rc_f, 0, msg=res_f)
        self.assertEqual(res_f["tid_hex"], hex(vals[1]))

        rc_miss, res_miss, _, _ = run_cli("parse-i3", "--line", line, "--label-anchor", "MISSING_ANCHOR_TOKEN")
        self.assertEqual(rc_miss, 1)
        self.assertEqual(res_miss["status"], "fail")
        self.assertIs(res_miss["ok"], False)


class TestCLIHelpSelfTestAndContract(_BaseCase):
    def test_self_test_pure_memory_deterministic_json_exit0(self) -> None:
        r1, o1, out1, err1 = run_cli("--self-test")
        r2, o2, out2, err2 = run_cli("--self-test")
        self.assertEqual(r1, 0)
        self.assertEqual(r2, 0)
        self.assertEqual(out1, out2, "pure-memory self-test output must be deterministic run to run")
        self.assertEqual(len(err1), 0)
        self.assertEqual(out1.count("\n"), 1)
        parsed = json.loads(out1.strip())
        self.assertEqual(parsed["status"], "pass")
        self.assertIs(parsed["ok"], True)
        self.assertGreaterEqual(int(parsed["count"]), 8)

    def test_all_subcommand_help_exits_0_via_subprocess_non_json_adapter(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        for args in (["--help"], ["pin", "--help"], ["verify", "--help"], ["parse-blood-log", "--help"], ["parse-i3", "--help"]):
            cp = subprocess.run([sys.executable, "-B", str(TOOL), *args], cwd=str(self.td), env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(cp.returncode, 0, msg=f"help failed for {args}: {cp.stderr}")
            self.assertIn("usage:", cp.stdout)
            self.assertNotIn("Traceback", cp.stderr)
        self.assertEqual(sorted(os.listdir(self.td)), [], "help invocation must not write files into cwd")

    def test_bad_logs_i3_and_argparse_missing_values_exit2_structured_no_traceback(self) -> None:
        self.assert_clean_error_exit2(["parse-i3"])
        self.assert_clean_error_exit2(["parse-blood-log", "--line"])
        self.assert_clean_error_exit2(["parse-i3", "--line", "abc", "--min-words", "notanint"])
        rc_unb, obj_unb, out_unb, err_unb = run_cli(
            "parse-blood-log", "--line", "(unbalanced label 0000000000000001 0000000000000002", "--expected-count", "2"
        )
        self.assertEqual(rc_unb, 1)
        self.assertIs(obj_unb["ok"], False)
        self.assertEqual(obj_unb["status"], "fail")
        self.assertEqual(obj_unb["error"], "unbalanced_label_parentheses")
        self.assertNotIn("Traceback", out_unb + err_unb)


class _RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records: list[tuple[str, str, bool, str]] = []

    def stopTest(self, test):
        is_ok = True
        err_parts: list[str] = []
        for failed_pair in self.failures + self.errors:
            if failed_pair[0] is test:
                is_ok = False
                err_parts.append(failed_pair[1])
        method_name = getattr(test, "_testMethodName", str(test))
        err_msg = _compact_tb_reason(err_parts[-1]) if err_parts else ""
        self.records.append((method_name, is_ok, err_msg))
        super().stopTest(test)


def _compact_tb_reason(tb_text: str) -> str:
    all_lines = [ln.strip() for ln in (tb_text or "").splitlines() if ln.strip()]
    if not all_lines:
        return "test failed"
    summary_last = all_lines[-1][:320]
    line_no_detail = all_lines[-2][-160:] if len(all_lines) >= 2 else ""
    combined = (line_no_detail + " | " + summary_last) if line_no_detail else summary_last
    return combined.replace("\n", " ")


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite([
        loader.loadTestsFromTestCase(TestPinSnapshot),
        loader.loadTestsFromTestCase(TestVerifyManifest),
        loader.loadTestsFromTestCase(TestBloodLogWords),
        loader.loadTestsFromTestCase(TestI3TupleParsing),
        loader.loadTestsFromTestCase(TestCLIHelpSelfTestAndContract),
    ])
    runner = unittest.TextTestRunner(stream=io.StringIO(), resultclass=_RecordingResult, verbosity=0)
    result = runner.run(suite)
    records = list(result.records)
    tests = [name for (name, _ok, _msg) in records]
    assert len(set(tests)) == len(tests), "every executed unittest case must map to a unique counted test method"
    failures = [{"test": name, "error": msg} for (name, ok_flag, msg) in records if not ok_flag]
    count = len(records)
    failed = len(failures)
    passed = count - failed
    ok_all = (not failures and count >= 16 and passed == count)
    out = {
        "status": "pass" if ok_all else "fail",
        "count": count,
        "passed": passed,
        "failed": failed,
        "failures": failures,
        "tests": tests,
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
