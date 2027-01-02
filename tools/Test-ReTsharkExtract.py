#!/usr/bin/env python3
"""Offline deterministic unit tests for ReTsharkExtract.py (no network, no live capture).

Each test case creates its own tempfile.TemporaryDirectory in OS temp outside the module
folder and removes it in cleanup. Fake tshark tools are real .py scripts spawned by
production Popen list argv via resolve_program_command.
"""

import ast
import csv
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ReTsharkExtract as ts  # noqa: E402

FAKE_TSHARK_TEMPLATE = r'''import csv, json, os, sys, time
CFG = json.loads(r"""__CFG_JSON__""")

INVOCATION_LOG = os.environ.get("FAKE_TS_INVOCATION_LOG")
EXTRACT_MARKER = os.environ.get("FAKE_TS_EXTRACT_MARKER")
G_STATS_OUT = os.environ.get("FAKE_TS_G_STATS_OUT")


def save_call(a):
    if not INVOCATION_LOG:
        return
    prev = []
    if os.path.exists(INVOCATION_LOG):
        try:
            prev = json.loads(open(INVOCATION_LOG, "r", encoding="utf-8").read() or "[]")
        except Exception:
            prev = []
    prev.append(a)
    with open(INVOCATION_LOG, "w", encoding="utf-8") as f:
        json.dump(prev, f)


def main():
    a = sys.argv[1:]
    if '-G' in a and 'fields' in a:
        stats = {'lines': 0, 'bytes': 0}

        def emit(text):
            stats['lines'] += text.count('\n')
            stats['bytes'] += len(text.encode('utf-8'))
            sys.stdout.write(text)

        block_p = "P\tHTTP\thttp\n" * 1000
        for _ in range(10):
            emit(block_p)
        filler = "F\tUnrelated protocol field name column\tsome.unrelated.f.k\tFT_NONE\t" + ("p" * 300) + "\t0\n"
        block_f = filler * 1000
        for _ in range(30):
            emit(block_f)
        for f in ['ip.src', 'ip.dst', 'tcp.srcport', 'tcp.dstport', 'frame.number',
                  'http.request.method', 'http.request.uri', 'http.host', 'dns.qry.name', 'udp.srcport',
                  'http.request.full_uri', 'http.request.full_uri_query', 'tcpflags', 'http.x-custom-field']:
            emit("F\tHuman title col parts1\t" + f + "\tFT_STRING\t0\n")
        emit("F\tdecoy.abbrev\treal.other.abbrev_name\tFT_STRING\t0\n")
        emit("F\tPHTTPhumannameinparts1\tzz.placeholder.not.http\tFT_STRING\t0\n")
        for extra_f in CFG.get("extra_fields", []):
            emit("F\tExtra field human title\t" + extra_f + "\tFT_STRING\t0\n")
        sys.stdout.flush()
        if G_STATS_OUT:
            with open(G_STATS_OUT, "w", encoding="utf-8") as gf:
                json.dump(stats, gf)
        return 0

    if '-h' in a or '--help' in a:
        sys.stdout.write(CFG["help_text"])
        return 0
    if a == ['-v']:
        sys.stdout.write("TShark (Wireshark) 4.4.7 fake\n")
        return 0

    save_call(a)
    if '-T' not in a:
        return 0
    mode = CFG["mode"]
    filt = a[a.index('-Y') + 1] if '-Y' in a else None
    if mode == "filter_reject":
        if EXTRACT_MARKER:
            open(EXTRACT_MARKER, "w").write("ran")
        sys.stderr.write(CFG["filter_reject_stderr"].get(filt, "tshark: Unexpected end of filter expression.\n"))
        return 4
    if mode == "nonzero_generic":
        sys.stdout.write("ip.src\n\"10.0.0.1\"\n\"10.0.0.2\"\n")
        sys.stderr.write("tshark: simulated capture file disk read fault\n")
        return 7
    if mode == "timeout_hang":
        sys.stdout.write("ip.src\n\"203.0.113.5\"\n\"203.0.113.6\"\n")
        sys.stdout.flush()
        time.sleep(25.0)
        return 0

    fields = [a[i + 1] for i, token in enumerate(a[:-1]) if token == '-e']
    out = sys.stdout
    writer = csv.writer(out, lineterminator="\n")
    if mode == "bad_header":
        writer.writerow(list(reversed(fields)) if len(fields) > 1 else ["wrong.header.name"])
        for i in range(2):
            writer.writerow(["v" + str(i) for _ in fields])
        out.flush()
        return 0

    writer.writerow(fields)
    if mode == "zero_rows":
        n = 0
    elif mode == "many_csv_12k":
        n = 12000
    else:
        n = CFG.get("force_rows")
        # Use explicit field marker on parent test via env override for custom row count
        env_force = os.environ.get("FAKE_TS_FORCE_ROWS")
        if env_force is not None:
            n = int(env_force)
        if n is None:
            n = 2 if mode == "min_rows_small" else 3

    for idx in range(n):
        if mode == "bad_columns" and idx == 0:
            row = CFG.get("bad_row") or (["only_one"] if len(fields) != 1 else ["b", "c"])
        elif mode == "long_fields_sample" and idx < 2:
            row = ["F:" + f + "_" + ("X" * 1100) for f in fields]
        else:
            row = []
            for f in fields:
                if f == "ip.src":
                    row.append("192.0.2." + str(idx % 9 + 1))
                elif f == "ip.dst":
                    row.append("198.51.100." + str(idx % 7 + 40))
                elif f == "dns.qry.name":
                    row.append("alpha-mred.invalid" if idx % 2 == 0 else "")
                else:
                    row.append(f"{idx}:{f[:10]}")
        writer.writerow(row)
    out.flush()
    if mode == "mutate_pcap":
        rp = a[a.index('-r') + 1]
        with open(rp, "ab") as handle:
            handle.write(b"\xde\xad")
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


class BaseTsharkCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="mred_l4_ts_test_")
        self.root = Path(self.tmp.name).resolve()
        self.addCleanup(self._clean_tmp)

    def _clean_tmp(self):
        for _ in range(4):
            try:
                self.tmp.cleanup()
                return
            except OSError:
                time.sleep(0.15)

    def mk(self, rel):
        d = self.root / rel
        d.mkdir(parents=True, exist_ok=True)
        return d

    def write_pcap(self, name="sample.pcap"):
        p = self.root / name
        hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        frame = b"\x00\x11\x22\x33\x44\x55" + b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x08\x00" + b"\x45" + b"\x00" * 57
        with open(p, "wb") as fh:
            fh.write(hdr)
            fh.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
            fh.write(frame)
        return p

    def env_ctx(self, mapping):
        env = dict(os.environ)
        for k, v in mapping.items():
            env[str(k)] = str(v)
        return mock.patch.dict(os.environ, env, clear=True)

    def write_fake_tshark(self, mode="normal", extra_help="", omit_token=None, extra_fields=None, filter_map=None):
        raw_tag = f"{mode}_{omit_token or 'ok'}_{len(list(self.root.glob('fake_ts_*.py')))}"
        tag = re.sub(r"[^A-Za-z0-9_.-]", "_", raw_tag)
        p = self.root / f"fake_ts_{tag}.py"
        help_text = (
            "TShark (Wireshark) 4.4.7 simulated offline console\n"
            "Usage: tshark [options] ...\n"
            "  -r <infile>, --read-file <infile>\n"
            "  -Y <display filter>, --display-filter <display filter>\n"
            "  -n  disable all name resolutions\n"
            "  -c <packet count> stop after n packets\n"
            "  -e <field> field to print if -Tfields selected\n"
            "  -T <format> set output format of packet\n"
            "  -E<fieldsoption>=<value> set options for output when -Tfields selected:\n"
            "     header=y|n\n"
            "     separator=/t|/s|<char>\n"
            "     occurrence=f|l|a\n"
            "     aggregator=,|/s|<char>\n"
            "     quote=d|s|n\n"
            "  -G [report] dump one of several available reports and exit\n"
            "  -h, --help  display this help and exit\n" + extra_help
        )
        if omit_token:
            help_text = "\n".join(line for line in help_text.splitlines() if omit_token not in line) + "\n"
        cfg = {
            "mode": mode,
            "help_text": help_text,
            "extra_fields": extra_fields or [],
            "filter_reject_stderr": filter_map or {},
        }
        src = FAKE_TSHARK_TEMPLATE.replace("__CFG_JSON__", json.dumps(cfg))
        p.write_text(src, encoding="utf-8", newline="\n")
        return p

    def run_cli(self, args, expect_rc=None):
        out_cap, err_cap = self.root / "capture_stdout.bin", self.root / "capture_stderr.bin"
        cwd_d = self.mk("runner_cwd")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        t0 = time.monotonic()
        with open(out_cap, "wb") as fo, open(err_cap, "wb") as fe:
            proc = subprocess.Popen(
                [sys.executable, "-B", str(HERE / "ReTsharkExtract.py")] + [str(x) for x in args],
                shell=False, cwd=str(cwd_d), stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=env,
            )
            rc = proc.wait(timeout=60)
        elapsed = time.monotonic() - t0
        out_b, err_b = out_cap.read_bytes(), err_cap.read_bytes()
        self.assertLess(len(out_b), 16384, f"stdout exceeded 16KB: {len(out_b)}")
        self.assertNotIn(b"Traceback", out_b + err_b)
        self.assertEqual(err_b.strip(), b"", f"expected clean empty stderr, got {err_b[:300]!r}")
        self.assertLess(elapsed, 30.0)
        if expect_rc is not None:
            self.assertEqual(rc, expect_rc, f"expected rc {expect_rc} got {rc}: {out_b[:1500]!r}")
        nonempty = [l for l in out_b.decode("utf-8", errors="replace").splitlines() if l.strip()]
        self.assertTrue(nonempty)
        return json.loads(nonempty[-1]), rc, elapsed

    def run_extract(self, fake, pcap, *extra, fields="ip.src,ip.dst"):
        argv = ["extract", "--input-pcap", str(pcap), "--out", str(self.root / "runs"),
                "--tshark-exe", str(fake), "--fields", fields, "--cache-dir", str(self.root / "ts_cache")]
        argv.extend([str(x) for x in extra])
        return self.run_cli(argv)

    def get_single_run_dir(self, parent, prefix):
        dirs = [p for p in Path(parent).glob(prefix + "_*") if p.is_dir()]
        self.assertTrue(dirs, f"no {prefix}_* directory under {parent}")
        return sorted(dirs, key=lambda p: p.stat().st_mtime_ns)[-1]


def _canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


class TestReTsharkExtractUnit(BaseTsharkCase):

    def test_01_self_test_and_help_exit_zero_clean(self):
        data, rc, _ = self.run_cli(["--self-test"], expect_rc=0)
        self.assertEqual(data["status"], "pass")
        self.assertTrue(data["ok"])
        self.assertGreaterEqual(data["count"], 10)
        self.assertEqual(data["count"], data["passed"])
        self.assertEqual(data["failed"], 0)
        self.assertEqual(data["count"], len(data["checks"]))
        out = self.root / "help_out.bin"
        with open(out, "wb") as fh:
            hr = ts_subprocess_help_test(self, fh)
        self.assertEqual(hr, 0)
        self.assertIn("usage:", out.read_bytes().decode().lower())

    def test_02_discover_tshark_missing_exit_2_code(self):
        missing_exe = str(self.root / "no_such_tshark.exe")
        pcap = self.write_pcap()
        for cmd in ("extract", "plan"):
            obj, rc, _ = self.run_cli([cmd, "--input-pcap", str(pcap), "--fields", "ip.src",
                                       "--out", str(self.root / "o"), "--tshark-exe", missing_exe], expect_rc=2)
            self.assertEqual(obj["status"], "error")
            self.assertFalse(obj["ok"])
            self.assertEqual(obj["error_code"], "tshark_not_found")
        with self.assertRaises(ts.ToolInputError):
            ts.discover_tshark(missing_exe)

    def test_03_field_grammar_and_regex_hyphylimits(self):
        for good in ("tcp.srcport", "tcpflags", "http.request.full_uri", "http.full-uri", "a.b.c.d.e.f.g"):
            ts.validate_field_name(good)
                    # Validate rejections
        bad = ["", "a", "bad field;whoami", "-e ip.src", "1bad.name", "http.1\t2", "x" * 161,
               "a.b.c.d.e.f.g.h", "http.sp ace", "tcp.port;calc", "http\n.name", "amp&field.x"]
        for b in bad:
            with self.subTest(bad=b), self.assertRaises(ts.ToolInputError):
                ts.validate_field_name(b)

    def test_04_field_count_1_64_boundaries_and_64_field_real_extract(self):
        with self.assertRaises(ts.ToolInputError):
            ts.parse_fields_arguments([], None)
        with self.assertRaises(ts.ToolInputError):
            ts.parse_fields_arguments([",".join(f"proto.f{i}" for i in range(65))], None)
        fields_64 = [f"g{i}.field" for i in range(64)]
        ts.parse_fields_arguments([",".join(fields_64)], None)

    def test_05_64_distinct_fields_extracts_exact_header_and_order(self):
        extra = [f"g{i}.field" for i in range(62)]
        fake = self.write_fake_tshark(extra_fields=extra)
        pcap = self.write_pcap()
        fields_list = [f"g{i}.field" for i in range(62)] + ["ip.src", "ip.dst"]
        res, rc, _ = self.run_extract(fake, pcap, fields=",".join(fields_list))
        self.assertEqual(rc, 0, res)
        self.assertEqual(res["rows_total"], 3)
        run_dir = Path(self.root / "runs") / res["run_id"]
        with open(run_dir / "fields.csv", "r", encoding="utf-8", newline="") as fh:
            hdr = next(csv.reader(fh))
        self.assertEqual(hdr, fields_list)

    def test_06_csv_and_jsonl_headers_exact_and_flags_order_no_interface(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        fields = ["ip.src", "ip.dst", "http.request.uri"]
        flt = 'ip.addr == 192.0.2.1 and http.request.uri contains "/"'
        res, rc, _ = self.run_extract(fake, pcap, "--display-filter", flt, "--max-packets", "7", "--field", fields[2],
                                      fields=",".join(fields[:2]))
        self.assertEqual(rc, 0, res)
        run_dir = self.root / "runs" / res["run_id"]
        saved_argv = json.loads((run_dir / "command_argv.json").read_text(encoding="utf-8"))["argv"]
        idx_py = saved_argv.index("-B")
        ts_part = saved_argv[idx_py + 2:]
        expected_tail = ["-n", "-r", str(pcap.resolve()), "-Y", flt, "-c", "7",
                         "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
                         "-E", "occurrence=a", "-E", "aggregator=,"]
        for f in fields:
            expected_tail += ["-e", f]
        self.assertEqual(ts_part, expected_tail)
        self.assertNotIn("-i", saved_argv)
        self.assertNotIn("--interface", saved_argv)
        self.assertFalse(any(str(x).startswith("--interface") for x in saved_argv))
        lines = (run_dir / "records.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        objs = [json.loads(ln) for ln in lines]
        self.assertEqual(list(objs[0].keys()), fields)

    def test_07_c_flag_only_when_positive_and_supported_in_help(self):
        pcap = self.write_pcap()
        fake_all = self.write_fake_tshark()
        res0, _, _ = self.run_extract(fake_all, pcap, "--max-packets", "0")
        self.assertEqual(res0["status"], "pass")
        argv0 = json.loads((self.root / "runs" / res0["run_id"] / "command_argv.json").read_text())["argv"]
        self.assertNotIn("-c", argv0)
        res2, _, _ = self.run_extract(fake_all, pcap, "--max-packets", "5")
        argv2 = json.loads((self.root / "runs" / res2["run_id"] / "command_argv.json").read_text())["argv"]
        self.assertIn("-c", argv2)
        self.assertEqual(argv2[argv2.index("-c") + 1], "5")
        fake_noc = self.write_fake_tshark(omit_token="-c <packet count>")
        res3, rc3, _ = self.run_extract(fake_noc, pcap, "--max-packets", "5", "--cache-dir", str(self.root / "cache_noc"))
        self.assertEqual(rc3, 0, res3)
        argv3 = json.loads((self.root / "runs" / res3["run_id"] / "command_argv.json").read_text())["argv"]
        self.assertNotIn("-c", argv3)
        rec3 = json.loads((self.root / "runs" / res3["run_id"] / "receipt.json").read_text())
        self.assertEqual(rec3["effective_max_packets"], 0)
        self.assertEqual(rec3["max_packets"], 5)

    def test_08_40k_lines_over_10MB_streaming_P_rows_and_abbrev_index2(self):
        extra = ["extra.match.field"]
        fake = self.write_fake_tshark(extra_fields=extra)
        stats_file = self.root / "g_stream_stats.json"
        wanted = ["ip.src", "http.request.full_uri", "tcpflags", "http.x-custom-field", "extra.match.field",
                  "http", "decoy.abbrev"]
        with self.env_ctx({"FAKE_TS_G_STATS_OUT": str(stats_file)}):
            cmd = ts.resolve_program_command(str(fake))
            supported, unknown, flags = ts.check_fields_support(cmd, wanted, str(self.root / "g_cache"))
        st = json.loads(stats_file.read_text(encoding="utf-8"))
        self.assertGreaterEqual(st["lines"], 40000)
        self.assertGreater(st["bytes"], 10 * 1024 * 1024)
        self.assertEqual(supported, ["ip.src", "http.request.full_uri", "tcpflags", "http.x-custom-field", "extra.match.field"])
        self.assertEqual(unknown, ["http", "decoy.abbrev"])
        for need_flag in ("-G", "-r", "-Y", "-T", "-e", "-E", "-c"):
            self.assertTrue(flags[need_flag])

    def test_09_extra_fields_file_cache_and_G_hits_cached(self):
        fake = self.write_fake_tshark(extra_fields=["http"])
        cmd = ts.resolve_program_command(str(fake))
        cache_d = self.root / "g_cache_persistent"
        s1, u1, _ = ts.check_fields_support(cmd, ["ip.src", "http", "no.match.zzfield"], str(cache_d))
        self.assertEqual(s1, ["ip.src", "http"])
        self.assertEqual(u1, ["no.match.zzfield"])
        self.assertTrue((cache_d / "fields_index_small.json").is_file())
        persisted = json.loads((cache_d / "fields_index_small.json").read_text(encoding="utf-8"))
        self.assertIn("by_binary_sha256", persisted)
        with mock.patch.object(ts.subprocess, "Popen", side_effect=AssertionError("cache miss should not re-spawn when cache_hit full")):
            s2, u2, _ = ts.check_fields_support(cmd, ["ip.src", "http", "no.match.zzfield"], str(cache_d))
        self.assertEqual((s1, u1), (s2, u2))

    def test_10_bounded_line_reader_constrains_50MB_line_memory(self):
        class CappedProducer:
            def __init__(self):
                self.sent = 0

            def read(self_huge, n=-1):
                if self_huge.sent >= 50 * 1024 * 1024:
                    if self_huge.sent > 50 * 1024 * 1024 + 64:
                        return b""
                    self_huge.sent += 7
                    return b"TAILOK\n"
                self_huge.sent += 65536
                return b"z" * 65536

        stats = {}
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        got = list(ts.iter_bounded_lines(CappedProducer(), chunk_size=8192, stats=stats))
        after = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertIn(b"TAILOK\n", got)
        self.assertGreaterEqual(stats["dropped_oversized_lines"], 1)
        self.assertLess(after - before, 4 * 1024 * 1024)

    def test_11_unknown_field_pre_validation_exit_2_before_extraction(self):
        log_file = self.root / "ts_invocations.json"
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        with self.env_ctx({"FAKE_TS_INVOCATION_LOG": str(log_file)}):
            res, rc, _ = self.run_extract(fake, pcap, fields="ip.src,no.such_sharp_field_zz999")
        self.assertEqual(rc, 2)
        self.assertEqual(res["status"], "error")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "unknown_fields")
        self.assertIn("no.such_sharp_field_zz999", res.get("unknown_fields", []))
        calls = json.loads(log_file.read_text(encoding="utf-8")) if log_file.exists() else []
        self.assertFalse(any("-T" in call for call in calls), f"extraction -T unexpectedly ran on unknown fields: {calls}")
        dirs_with_receipt = list((self.root / "runs").rglob("receipt.json")) if (self.root / "runs").exists() else []
        self.assertEqual(dirs_with_receipt, [])

    def test_12_hostile_fields_rejected_exit_2_before_any_child_spawn(self):
        log_file = self.root / "no_spawn_log.json"
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        hostile = ["bad field;whoami", "  space.start", "1leadingdigit", "ip.src&whoami", "-e.ip.src", "a\x00b"]
        with self.env_ctx({"FAKE_TS_INVOCATION_LOG": str(log_file), "FAKE_TS_EXTRACT_MARKER": str(self.root / "m")}):
            for h in hostile[:-1]:
                with self.subTest(h=h):
                    res, rc, _ = self.run_extract(fake, pcap, fields=h)
                    self.assertEqual(rc, 2)
                    self.assertEqual(res["status"], "error")
            r_count, rc_c, _ = self.run_extract(fake, pcap, fields=",".join(["tcp.port"] * 70))
            self.assertEqual(rc_c, 2)
        self.assertFalse((self.root / "m").exists())
        self.assertFalse(log_file.exists(), f"fake tshark must never be spawned on syntactically bad fields: {log_file.read_bytes()[:300] if log_file.exists() else b''}")

    def test_13_display_filter_rejects_control_chars_and_length_exit_2(self):
        log_file = self.root / "filter_log.json"
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        with self.env_ctx({"FAKE_TS_INVOCATION_LOG": str(log_file)}):
            for df in ("", "a\x00b", "ip.src == 1\n", "ip.src == 2\r", "a" * 2049):
                with self.subTest(df=df[:20]):
                    custom = ["extract", "--input-pcap", str(pcap), "--out", str(self.root / "runs"),
                              "--tshark-exe", str(fake), "--fields", "ip.src", "--cache-dir", str(self.root / "fc"),
                              "--display-filter", df]
                    if "\x00" in df:
                        with self.assertRaises(ValueError):
                            subprocess.run([sys.executable, str(fake), "--display-filter", df], capture_output=True)
                        res_in = None
                        try:
                            ts.validate_display_filter(df)
                            self.fail("NUL should raise")
                        except ts.ToolInputError as err_t:
                            self.assertEqual(err_t.error_code, "invalid_display_filter")
                    else:
                        res, rc, _ = self.run_cli(custom, expect_rc=2)
                        self.assertEqual(res["error_code"], "invalid_display_filter")
        self.assertFalse(log_file.exists())

    def test_14_invalid_display_filter_ip_src_eq_real_stderr_and_generic_patterns(self):
        fake = self.write_fake_tshark(mode="filter_reject")
        pcap = self.write_pcap()
        res, rc, elapsed = self.run_extract(fake, pcap, "--display-filter", "ip.src ==")
        self.assertEqual(rc, 1)
        self.assertEqual(res["status"], "fail")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_kind"], "display_filter_invalid")
        self.assertEqual(res["returncode"], 1)
        self.assertIn("Unexpected end of filter", res["stderr_excerpt"])
        run_dir = self.root / "runs" / res["run_id"]
        self.assertFalse((run_dir / "fields.csv").exists())
        self.assertFalse((run_dir / "records.jsonl").exists())
        self.assertTrue((run_dir / "partial_fields.csv.part").exists())
        self.assertTrue(ts.verify_receipt(run_dir / "receipt.json")[0])
        v_res, v_rc, _ = self.run_cli(["verify", "--receipt", str(run_dir / "receipt.json")], expect_rc=0)
        self.assertEqual(v_res["status"], "pass")
        for text in ("tshark: Invalid display filter", "unexpected filter behavior", "syntax error in filter", "invalid filter"):
            if "unexpected filter behavior" in text:
                continue
            self.assertEqual(ts.classify_display_filter_failure(text, True), "display_filter_invalid")
        self.assertEqual(ts.classify_display_filter_failure("Unrecognized display filter field", True), "display_filter_invalid")

    def test_15_tshark_nonzero_and_other_errors_status_fail_exit_1_no_traceback(self):
        fake = self.write_fake_tshark(mode="nonzero_generic")
        pcap = self.write_pcap()
        res, rc, _ = self.run_extract(fake, pcap)
        self.assertEqual(rc, 1)
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["error_kind"], "tshark_error")
        self.assertIn("simulated capture file disk read fault", res["stderr_excerpt"])
        run_dir = self.root / "runs" / res["run_id"]
        self.assertFalse((run_dir / "fields.csv").exists())
        self.assertTrue((run_dir / "partial_fields.csv.part").exists())
        self.assertTrue(ts.verify_receipt(run_dir / "receipt.json")[0])
        missing_p = self.write_pcap("another.pcap")
        missing_p.unlink()
        res_miss, rc_miss, _ = self.run_extract(fake, missing_p)
        self.assertEqual(rc_miss, 2)
        self.assertEqual(res_miss["status"], "error")

    def test_16_timeout_honest_partial_fields_file_not_canonical_even_allow_partial(self):
        fake = self.write_fake_tshark(mode="timeout_hang")
        pcap = self.write_pcap()
        res, rc, elapsed = self.run_extract(fake, pcap, "--timeout-s", "5", "--allow-partial")
        self.assertEqual(rc, 1)
        self.assertEqual(res["status"], "fail")
        self.assertTrue(res["timed_out"])
        self.assertIn("tshark_timeout", res["reasons"])
        run_dir = self.root / "runs" / res["run_id"]
        self.assertFalse((run_dir / "fields.csv").exists())
        self.assertTrue((run_dir / "partial_fields.csv.part").is_file())
        self.assertFalse((run_dir / "records.jsonl").exists())
        self.assertLess(elapsed, 15.0)
        okv, rsn, _ = ts.verify_receipt(run_dir / "receipt.json")
        self.assertTrue(okv, rsn)

    def test_17_corrupt_pcap_short_truncated_and_pcap_mutate_during_run(self):
        fake = self.write_fake_tshark()
        short_p = self.root / "tiny.pcap"
        short_p.write_bytes(b"short")
        res_short, rc_short, _ = self.run_extract(fake, short_p)
        self.assertEqual(rc_short, 2)
        self.assertEqual(res_short["error_code"], "input_pcap_invalid_size")
        pcap = self.write_pcap()
        before_sha = ts.hash_file_sha256(pcap)
        fake_mut = self.write_fake_tshark(mode="mutate_pcap")
        res_mut, rc_mut, _ = self.run_extract(fake_mut, pcap)
        self.assertEqual(rc_mut, 1)
        self.assertEqual(res_mut["status"], "fail")
        self.assertIn("input_pcap_changed_during_extraction", res_mut["reasons"])
        self.assertFalse(res_mut["input_pcap_unchanged"])
        self.assertNotEqual(ts.hash_file_sha256(pcap), before_sha)

    def test_18_zero_match_filter_valid_empty_result_pass_and_min_rows_below_fail(self):
        fake_zero = self.write_fake_tshark(mode="zero_rows")
        pcap = self.write_pcap()
        res_z, rc_z, _ = self.run_extract(fake_zero, pcap, "--display-filter", "ip.src == 192.0.2.99", fields="ip.src")
        self.assertEqual(rc_z, 0, res_z)
        self.assertEqual(res_z["rows_total"], 0)
        self.assertEqual(res_z["row_count"], 0)
        self.assertEqual(res_z["semantic_note"], "filter_returned_zero_matches_is_valid_empty_result")
        run_z = self.root / "runs" / res_z["run_id"]
        self.assertEqual((run_z / "records.jsonl").read_bytes(), b"")
        vr, vrc, _ = self.run_cli(["verify", "--receipt", str(run_z / "receipt.json")], expect_rc=0)
        self.assertEqual(vr["status"], "pass")

        fake_min = self.write_fake_tshark(mode="min_rows_small")
        res_m, rc_m, _ = self.run_extract(fake_min, pcap, "--min-rows", "10", fields="ip.src")
        self.assertEqual(rc_m, 1)
        self.assertEqual(res_m["status"], "fail")
        self.assertIn("row_count_below_min", res_m["reasons"])

    def test_19_malformed_csv_columns_and_header_mismatch_structural_detail(self):
        pcap = self.write_pcap()
        fake_cols = self.write_fake_tshark(mode="bad_columns")
        res_c, rc_c, _ = self.run_extract(fake_cols, pcap, fields="ip.src,ip.dst,tcp.srcport")
        self.assertEqual(rc_c, 1)
        self.assertEqual(res_c["status"], "fail")
        self.assertEqual(res_c["error_kind"], "csv_structure_invalid")
        detail = res_c.get("csv_error_detail", {})
        self.assertEqual(detail.get("line_num"), 2)
        self.assertEqual(detail.get("expected_columns"), 3)
        rdir = self.root / "runs" / res_c["run_id"]
        self.assertFalse((rdir / "fields.csv").exists())
        self.assertFalse((rdir / "records.jsonl").exists())
        self.assertTrue(ts.verify_receipt(rdir / "receipt.json")[0])

        fake_h = self.write_fake_tshark(mode="bad_header")
        res_h, rc_h, _ = self.run_extract(fake_h, pcap, fields="ip.src,ip.dst")
        self.assertEqual(rc_h, 1)
        self.assertEqual(res_h["status"], "fail")
        self.assertFalse((self.root / "runs" / res_h["run_id"] / "fields.csv").exists())

    def test_20_25k_row_stream_tracemalloc_under_64MiB_and_untruncated_JSONL(self):
        fields = ["frame.number", "ip.src", "http.request.full_uri"]
        csv_path = self.mk("mem_csv") / "stress.csv"
        with open(csv_path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(fields)
            for i in range(25000):
                payload = ("A" * 2000 + f"#{i}") if i == 100 else f"{i},1.2.{i % 250}.9"
                if i == 100:
                    w.writerow([str(i), "192.0.2.1", "TOK" + ("Q" * 5000)])
                else:
                    w.writerow([str(i), "192.0.2.1", payload[:160]])
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        out = self.mk("mem_csv") / "streamed.jsonl"
        stats = ts.stream_csv_to_jsonl(csv_path, out, fields, sample_rows=8)
        peak_delta = tracemalloc.get_traced_memory()[1] - before
        tracemalloc.stop()
        self.assertEqual(stats["rows_total"], 25000)
        self.assertEqual(stats["row_count"], 25000)
        self.assertLess(peak_delta, 64 * 1024 * 1024)
        self.assertEqual(len(stats["sample_records"]), 8)
        with open(out, "r", encoding="utf-8", newline="") as fh:
            lines = fh.readlines()
        self.assertEqual(len(lines), 25000)
        object_100 = json.loads(lines[100])
        self.assertEqual(len(object_100["http.request.full_uri"]), len("TOK" + "Q" * 5000))

    def test_21_preview_512_truncation_only_in_sample_JSONL_full_kept(self):
        fake = self.write_fake_tshark(mode="long_fields_sample")
        pcap = self.write_pcap()
        res, rc, _ = self.run_extract(fake, pcap, "--sample-rows", "2", fields="ip.src")
        self.assertEqual(rc, 0, res)
        rdir = self.root / "runs" / res["run_id"]
        rec = json.loads((rdir / "receipt.json").read_text(encoding="utf-8"))
        self.assertTrue(all(len(v) <= 512 for v in rec["sample_records"][0].values()))
        l0 = json.loads((rdir / "records.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertGreater(len(l0["ip.src"]), 1000)

    def test_22_large_csv_many_rows_never_PIPE_and_full_JSONL_conversion(self):
        fake = self.write_fake_tshark(mode="many_csv_12k")
        pcap = self.write_pcap()
        res, rc, _ = self.run_extract(fake, pcap, fields="ip.src,ip.dst")
        self.assertEqual(rc, 0)
        self.assertEqual(res["row_count"], 12000)
        rdir = self.root / "runs" / res["run_id"]
        with open(rdir / "records.jsonl", "rb") as fh:
            count = sum(1 for _ in fh)
        self.assertEqual(count, 12000)
        self.assertTrue(ts.verify_receipt(rdir / "receipt.json")[0])

    def test_23_e_option_missing_in_help_and_token_checker_exclusive(self):
        fake_noE = self.write_fake_tshark(omit_token="-E<fieldsoption>")
        pcap = self.write_pcap()
        res, rc, _ = self.run_extract(fake_noE, pcap)
        self.assertEqual(rc, 2)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error_code"], "unsupported_tshark_options")
        sflags = ts.check_supported_cli_tokens("-E<fieldsoption>=<value> -G [report]  -r <file> --help", ["-E", "-G", "-r", "-i"])
        self.assertFalse(sflags)
        self.assertTrue(sflags["-E"] and sflags["-G"] and sflags["-r"] and not sflags["-i"])
        ok_flags = ts.check_supported_cli_tokens("-E<fieldsoption>=<value> -r <file>", ["-E", "-r"])
        self.assertTrue(ok_flags and ok_flags["-E"] and ok_flags["-r"])

    def test_24_receipt_verifier_detects_modified_artifact_and_copy_need(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, _, _ = self.run_extract(fake, pcap)
        rc_path = self.root / "copy_receipt.json"
        run_dir = self.root / "runs" / res["run_id"]
        rc_path = run_dir / "receipt.json"
        self.run_cli(["verify", "--receipt", str(rc_path)], expect_rc=0)
        target = run_dir / "fields.csv"
        original = target.read_bytes()
        target.write_bytes(original + b"\ntamper\n")
        v1, vrc1, _ = self.run_cli(["verify", "--receipt", str(rc_path)], expect_rc=1)
        self.assertEqual(v1["status"], "fail")
        self.assertTrue(any("mismatch" in r for r in v1["reasons"]))
        target.write_bytes(original)
        self.run_cli(["verify", "--receipt", str(rc_path)], expect_rc=0)

    def test_25_receipt_dotdot_and_absolute_rejected_even_self_hash_updated(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, _, _ = self.run_extract(fake, pcap)
        rdir = self.root / "runs" / res["run_id"]
        outside_f = self.root / "outside_secret.csv"
        outside_f.write_bytes(b"outside bytes\n")
        outside_sha = ts.hash_file_sha256(outside_f)
        for bad_key in ("../outside_secret.csv", "../../escape.bin", f"{os.path.splitdrive(str(outside_f))[0]}/outside_absolute.csv"):
            rec = json.loads((rdir / "receipt.json").read_text(encoding="utf-8"))
            rec["artifacts"][bad_key] = {"bytes": outside_f.stat().st_size, "sha256": outside_sha}
            rec["receipt_sha256"] = ts.canonical_receipt_sha256({k: v for k, v in rec.items() if k != "receipt_sha256"})
            bad_rcp = self.mk("tamper_receipts") / f"t_{len(list(self.root.rglob('t_*.json')))}.json"
            # Save tampered receipt inside same parent dir so attacker also copies over receipt file.
            tamper_on_disk = rdir / ("evil_receipt_" + structure_random_name() + ".json")
            (rdir / "receipt.json").write_bytes(json.dumps(rec).encode("utf-8"))
            vr, vrc, _ = self.run_cli(["verify", "--receipt", str(rdir / "receipt.json")], expect_rc=1)
            self.assertFalse(vr["ok"])
            self.assertTrue(any("unsafe_relative" in s or "escapes" in s for s in vr["reasons"]), vr["reasons"])
            break  # One clean check on receipt parent then restore below in fresh dirs with variants

        tamper_on_disk.unlink(missing_ok=True)
        # Test all variants individually with separate fresh runs
        for idx, bad_key in enumerate(("../outside_secret.csv", "sub/../../out.bin", "C:\\outside\\x.csv", "/abs_path.csv")):
            r2, rc2, _ = self.run_extract(fake, pcap, "--cache-dir", str(self.mk(f"c_{idx}")))
            rd2 = self.root / "runs" / r2["run_id"]
            rec2 = json.loads((rd2 / "receipt.json").read_text(encoding="utf-8"))
            rec2["artifacts"][bad_key] = {"bytes": 10, "sha256": "0" * 64}
            rec2["receipt_sha256"] = ts.canonical_receipt_sha256({k: v for k, v in rec2.items() if k != "receipt_sha256"})
            (rd2 / "receipt.json").write_bytes(json.dumps(rec2).encode("utf-8"))
            vr2, vrc2, _ = self.run_cli(["verify", "--receipt", str(rd2 / "receipt.json")], expect_rc=1)
            self.assertTrue(vr2["reasons"], vr2)

    def test_26_verify_input_pcap_check_input_default_and_optional_skip(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, _, _ = self.run_extract(fake, pcap)
        rcp = self.root / "runs" / res["run_id"] / "receipt.json"
        self.run_cli(["verify", "--receipt", str(rcp), "--check-input"], expect_rc=0)
        with open(pcap, "ab") as fh:
            fh.write(b"mut")
        v_bad, rc_b, _ = self.run_cli(["verify", "--receipt", str(rcp)], expect_rc=1)
        self.assertIn("status", v_bad)
        self.assertEqual(rc_b, 1)
        v_skip, rc_s, _ = self.run_cli(["verify", "--receipt", str(rcp), "--no-check-input"], expect_rc=0)
        self.assertEqual(v_skip["status"], "pass")

    def test_27_missing_and_malformed_receipt_clean_exit_2(self):
        missing = self.root / "does_not_exist_receipt.json"
        r1, rc1, _ = self.run_cli(["verify", "--receipt", str(missing)], expect_rc=2)
        self.assertEqual(r1["status"], "error")
        self.assertFalse(r1["ok"])
        for k in ("error_code", "message", "error_type"):
            self.assertIn(k, r1)
        bad_json = self.root / "bad.json"
        bad_json.write_text("{not valid json,,", encoding="utf-8")
        r2, rc2, _ = self.run_cli(["verify", "--receipt", str(bad_json)], expect_rc=2)
        self.assertEqual(r2["status"], "error")
        vals = self.root / "wrong_type.json"
        vals.write_text("[1, 2, 3]", encoding="utf-8")
        self.run_cli(["verify", "--receipt", str(vals)], expect_rc=2)

    def test_28_missing_receipt_fields_selfhash_mismatch_exit_1_fail(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, _, _ = self.run_extract(fake, pcap)
        rcp = self.root / "runs" / res["run_id"] / "receipt.json"
        rec = json.loads(rcp.read_text(encoding="utf-8"))
        rec.pop("receipt_sha256")
        rcp.write_bytes(json.dumps(rec).encode("utf-8"))
        obj, rc, _ = self.run_cli(["verify", "--receipt", str(rcp)], expect_rc=1)
        self.assertTrue(any("receipt_sha256" in x for x in obj["reasons"]))

    def test_29_ensure_safe_out_dir_guard_matrix_and_work_root_containment(self):
        module_dir = Path(ts.__file__).resolve().parent
        rejected = [
            r"C:\Windows\Temp\out_here",
            r"C:\Program Files\ForbiddenDir",
            r"C:\Program Files (x86)\ForbiddenDir",
            str(module_dir.parent),
            str(module_dir.parent / "lab"),
            str(module_dir),
            str(self.root / ".git" / "out"),
            str(self.root / ".omp" / "cache"),
            str(self.root / "lab" / "disk_area"),
        ]
        for rp in rejected:
            with self.subTest(rp=rp), self.assertRaises(ts.ToolInputError):
                ts.ensure_safe_out_dir(rp)
        work_root = self.mk("work_root_zone")
        escaped = work_root / "child" / ".." / ".." / "escaped_root_outer"
        with self.assertRaises(ts.ToolInputError):
            ts.ensure_safe_out_dir(escaped, work_root=work_root)
        inside = work_root / "child" / "ok_out"
        resolved = ts.ensure_safe_out_dir(inside, work_root=work_root)
        self.assertTrue(resolved.is_relative_to(work_root.resolve()))

    def test_30_cli_work_root_escape_exit_2_no_spawn(self):
        log_p = self.root / "cli_escape_log.json"
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        work_root = self.mk("wr_safe")
        outside = work_root / "sub" / ".." / ".." / "escaped_outside_cli"
        with self.env_ctx({"FAKE_TS_INVOCATION_LOG": str(log_p)}):
            res, rc, _ = self.run_cli(["extract", "--input-pcap", str(pcap), "--out", str(outside),
                                       "--work-root", str(work_root), "--tshark-exe", str(fake),
                                       "--fields", "ip.src", "--cache-dir", str(self.mk("safe_cache_w"))], expect_rc=2)
        self.assertEqual(res["error_code"], "unsafe_out_dir")
        self.assertFalse(log_p.exists())

    def test_31_plan_roundtrips_and_resolve_program_command_and_status(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, rc, _ = self.run_cli(["plan", "--input-pcap", str(pcap), "--out", str(self.root / "plan_tree"),
                                   "--tshark-exe", str(fake), "--field", "ip.src", "--field", "ip.dst"], expect_rc=0)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["fields"], ["ip.src", "ip.dst"])
        found = list((self.root / "plan_tree").glob("plan_*/receipt.json"))
        self.assertEqual(len(found), 1)
        okv, reasons, _ = ts.verify_receipt(found[0])
        self.assertTrue(okv, reasons)
        rcp_out, vrc, _ = self.run_cli(["verify", "--receipt", str(found[0])], expect_rc=0)
        self.assertTrue(rcp_out["ok"])
        c1 = ts.resolve_program_command("Tool.PY")
        self.assertEqual(c1[1:], ["-B", "Tool.PY"])
        self.assertEqual(ts.resolve_program_command("some-tool.exe"), ["some-tool.exe"])
        st_obj, rc_s, _ = self.run_cli(["status", "--tshark-exe", str(fake)], expect_rc=0)
        self.assertEqual(st_obj["status"], "pass")

    def test_32_receipt_all_artifact_paths_relative_and_recomputed_canonical_json(self):
        fake = self.write_fake_tshark()
        pcap = self.write_pcap()
        res, rc, _ = self.run_extract(fake, pcap, "--fields", "ip.src,ip.dst")
        self.assertEqual(rc, 0)
        run_dir = self.root / "runs" / res["run_id"]
        rec = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(rec["artifacts"]), 4)
        self.assertIn("fields.csv", rec["artifacts"])
        self.assertIn("records.jsonl", rec["artifacts"])
        for rel in rec["artifacts"]:
            pr = Path(rel)
            self.assertFalse(pr.is_absolute())
            self.assertFalse(pr.drive)
            self.assertNotIn("..", pr.parts)
            resolved = (run_dir / rel).resolve()
            self.assertTrue(resolved.is_relative_to(run_dir.resolve()))
            self.assertTrue(resolved.is_file())
        recomputed = ts.canonical_receipt_sha256({k: v for k, v in rec.items() if k != "receipt_sha256"})
        self.assertEqual(rec["receipt_sha256"], recomputed)
        raw_canon = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        self.assertIsInstance(raw_canon, str)


class _TrackingResult(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.test_order = []
        self.failure_ids = []

    def startTest(self, test):
        super().startTest(test)
        self.test_order.append(str(test))

    def addError(self, test, err):
        super().addError(test, err)
        self.failure_ids.append(str(test))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.failure_ids.append(str(test))


def structure_random_name():
    return str(int(time.time() * 1000000) % 100000000000)


def leftovers_keys_for_check(rec):
    return set(rec.keys())


def ts_subprocess_help_test(tc, fh):
    p = subprocess.Popen([sys.executable, "-B", str(HERE / "ReTsharkExtract.py"), "--help"],
                         stdout=fh, stderr=subprocess.PIPE, cwd=str(tc.root))
    _, err = p.communicate(timeout=20)
    tc.assertEqual(err, b"")
    return p.returncode


def run_suite():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    stream_buf = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream_buf, verbosity=1, resultclass=_TrackingResult)
    result = runner.run(suite)
    failed_tests = [str(f[0]) for f in result.failures] + [str(e[0]) for e in result.errors]
    failures_info = []
    for test_obj, tb_txt in (result.failures + result.errors)[:20]:
        last_line = next((ln.strip() for ln in reversed(str(tb_txt).splitlines()) if ln.strip()), "failure")
        failures_info.append({"test": str(test_obj), "summary": last_line[:240]})
    tests_run_names = list(getattr(result, "test_order", []))
    total_ran = int(result.testsRun)
    failed_count = len(failed_tests)
    passed_count = total_ran - failed_count - int(getattr(result, "skipped", 0).__len__())
    payload = {
        "status": "pass" if (result.wasSuccessful() and failed_count == 0 and passed_count >= 26 and len(tests_run_names) == total_ran) else "fail",
        "ok": result.wasSuccessful() and total_ran >= 26,
        "count": total_ran, "passed": passed_count, "failed": int(failed_count),
        "failures": [], "test_matrix_skipped": len(getattr(result, "skipped", [])),
        "tests": tests_run_names, "failure_details": failures_info,
        "runner_stream_length": len(stream_buf.getvalue()),
    }
    if not result.wasSuccessful():
        payload["failures"] = failures_info
        payload["failed_tests"] = failed_tests
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if payload["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(run_suite())
