#!/usr/bin/env python3
"""Hermetic unit test for RePeFromDump.py using synthetic MDMP + synthetic PE template (no external files)."""
from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import RePeFromDump as rp


def build_template() -> bytes:
    # Two sections: .text VA 0x1000 raw_off 0x200 size 0x2000 (2 pages), .data VA 0x4000 raw_off 0x2200 size 0x1000 (1 page)
    # Overlay 64 bytes at 0x3200 (must be preserved exactly).
    b = bytearray(b"\x00" * 0x3300)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    pe = 0x80
    b[pe:pe + 4] = b"PE\x00\x00"
    struct.pack_into("<H", b, pe + 6, 2)  # 2 sections
    opt_size = 0xF0
    struct.pack_into("<H", b, pe + 20, opt_size)
    opt = pe + 24
    struct.pack_into("<H", b, opt, 0x20B)  # PE32+
    struct.pack_into("<Q", b, opt + 24, 0x180000000)  # preferred ImageBase
    struct.pack_into("<I", b, opt + 56, 0x6000)  # SizeOfImage
    sh = opt + opt_size
    # .text
    b[sh:sh + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", b, sh + 8, 0x2000, 0x1000, 0x2000, 0x200)
    # .data
    s2 = sh + 40
    b[s2:s2 + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", b, s2 + 8, 0x1000, 0x4000, 0x1000, 0x2200)
    # fill template raw with sentinel 0xAA so we prove absent=zero zeroes them and keep preserves them
    for i in range(0x200, 0x3200):
        b[i] = 0xAA
    for i in range(0x3200, 0x3300):
        b[i] = (i & 0xFF) ^ 0x5A  # overlay pattern
    return bytes(b)


def build_mdmp(base: int) -> bytes:
    # Only page VA 0x1000 (base+0x1000) and page base+0x4000 (.data) present in Memory64List; page base+0x2000 absent.
    p1 = bytes([0x11]) * 0x1000
    p2 = bytes([0x33]) * 0x1000
    mem64_payload = p1 + p2

    # Build stream blobs and directory
    # ModuleListStream (4): count 1 + one 108-byte module
    name_utf16 = "C:\\lab\\Sample.dll\x00".encode("utf-16le")
    # Layout: 32-byte header + 24-byte directory (2 streams) = data_start at byte 56.
    data_start = 32 + 24
    mod_entry_off_in_stream = 4
    name_off_in_stream = 4 + 108
    mname_file_rva = data_start + name_off_in_stream
    mstream = bytearray(name_off_in_stream + len(name_utf16))
    struct.pack_into("<I", mstream, 0, 1)
    struct.pack_into("<QIIII", mstream, mod_entry_off_in_stream, base, 0x6000, 0, 0, mname_file_rva)
    mstream[name_off_in_stream:name_off_in_stream + len(name_utf16)] = name_utf16

    # Memory64ListStream (9): nr=2, base_rva (absolute FILE offset) = end of mem_hdr in file
    d1 = struct.pack("<QQ", base + 0x1000, 0x1000)
    d2 = struct.pack("<QQ", base + 0x4000, 0x1000)
    hdr_body = d1 + d2
    # mstream length is len(mstream); data_start=56; m64 stream starts at data_start+len(mstream); payload at +48 bytes (16B header + 32B descs)
    m64_payload_file_off = data_start + len(mstream) + 48
    mem_hdr = struct.pack("<QQ", 2, m64_payload_file_off) + hdr_body
    m64 = bytearray(mem_hdr + mem64_payload)

    # Lay out header (32 bytes) + directory (2*12 = 24 bytes) + streams
    dir_pos = 32
    data_start = dir_pos + 24
    dir_entries = struct.pack("<III", 4, len(mstream), data_start) + struct.pack("<III", 9, len(m64), data_start + len(mstream))
    # MINIDUMP_HEADER: Sig(4), Ver(4), NumStreams(4), DirRva(4), CheckSum(4), TimeDateStamp(4), Flags(8) = 32 bytes
    hdr = struct.pack("<IIIIIIQ", 0x504D444D, 0xA793, 2, dir_pos, 0, 0, 0)
    assert len(hdr) == 32
    return hdr + dir_entries + bytes(mstream) + bytes(m64)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="re-pe-from-dump-") as td:
        td_p = Path(td)
        tmpl = build_template()
        tp = td_p / "tmpl.dll"
        tp.write_bytes(tmpl)
        dp = td_p / "dump.dmp"
        dp.write_bytes(build_mdmp(0x7FF600000000))

        # 1) absent=zero: page1 present (0x11), page2 absent (0x00), .data present (0x33), overlay preserved
        out1 = td_p / "out_zero.dll"
        r1 = rp.rebuild_from_dump(dp, tp, out1, "sample.dll", absent="zero")
        assert r1["overall_section_coverage_pct"] == 66.67, r1["overall_section_coverage_pct"]
        b1 = out1.read_bytes()
        assert b1[0x200:0x1200] == bytes([0x11]) * 0x1000, ".text page 1 not copied"
        assert b1[0x1200:0x2200] == bytes(0x1000), ".text page 2 absent must be zeroed"
        assert b1[0x2200:0x3200] == bytes([0x33]) * 0x1000, ".data page not copied"
        assert b1[0x3200:0x3300] == tmpl[0x3200:0x3300], "overlay bytes must be preserved"
        assert struct.unpack_from("<Q", b1, 0x80 + 24 + 24)[0] == 0x180000000, "preferred ImageBase must be preserved"

        # 2) absent=keep: absent page 2 retains template 0xAA bytes while coverage still reports absent count
        out2 = td_p / "out_keep.dll"
        r2 = rp.rebuild_from_dump(dp, tp, out2, "Sample.dll", absent="keep")
        b2 = out2.read_bytes()
        assert b2[0x1200:0x2200] == bytes([0xAA]) * 0x1000, "absent=keep must keep template bytes"
        assert r2["sections"][0]["absent_bytes"] == 0x1000, "absent byte count must still be reported"

        # 3) Missing module raises clear ValueError
        try:
            rp.rebuild_from_dump(dp, tp, td_p / "never.dll", "Nonexistent.dll")
            raise AssertionError("missing module must raise ValueError")
        except ValueError:
            pass

    print("Test-RePeFromDump: PASS (3 checks: zero-fill absent pages, keep+report absent pages, overlay/ImageBase preservation, missing module error)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
