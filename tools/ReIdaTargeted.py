#!/usr/bin/env python3
"""Targeted PE decompilation guided by .pdata RUNTIME_FUNCTION entries.

Avoids full-program auto-analysis on huge Rust/C++ binaries (70k+ functions).
Maps seed RVAs to exact .pdata function ranges, expands N hops through direct E8
calls, disables autoanalysis in IDA, defines instructions step-by-step, and
decompiles with Hex-Rays via IDAPython. Writes per-function .c files and a manifest.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "ida_targeted_export.py"


def pdata_funcs_from_bytes(data: bytes) -> list[tuple[int, int]]:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
    dd_base = e_lfanew + 24 + (112 if magic == 0x20B else 96)
    pd_rva, pd_size = struct.unpack_from("<II", data, dd_base + 3 * 8)
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + optsz
    secs = []
    for i in range(nsec):
        vs, va, rs, rp = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
        secs.append((va, max(vs, rs), rp, rs))

    def rva_to_off(rva: int) -> int | None:
        for va, vs, rp, rs in secs:
            if va <= rva < va + vs and rp + (rva - va) < len(data):
                return rp + (rva - va)
        return None

    image_size = struct.unpack_from("<I", data, e_lfanew + 24 + 56)[0]
    start_off = rva_to_off(pd_rva)
    funcs = []
    if start_off is None:
        start_off = pd_rva
    for off in range(start_off, min(start_off + pd_size - 11, len(data) - 11), 12):
        b, e, _u = struct.unpack_from("<III", data, off)
        if b and e > b and b < image_size and e <= image_size:
            funcs.append((b, e))
    return sorted(set(funcs))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--rvas", required=True, help="comma-separated seed RVAs (hex or decimal)")
    parser.add_argument("--depth", type=int, default=1, help="direct call expansion hops (default 1)")
    parser.add_argument("--max-funcs", type=int, default=250)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--ida", type=Path, default=Path(os.environ.get("RE_IDA_PATH", r"C:\Program Files\IDA Professional 9.1\idat.exe")))
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    data = args.target.read_bytes()
    funcs = pdata_funcs_from_bytes(data)
    if not funcs:
        raise SystemExit("No .pdata RUNTIME_FUNCTION entries found; cannot use .pdata-guided targeting")

    seeds = []
    for part in args.rvas.split(","):
        part = part.strip()
        if part:
            seeds.append(int(part, 16) if part.lower().startswith("0x") else int(part))
    if not seeds:
        raise SystemExit("Provide at least one seed RVA via --rvas")

    work = Path(tempfile.mkdtemp(prefix="re-ida-targeted-"))
    local = work / args.target.name
    shutil.copy2(args.target, local)
    json_out = args.out / "result.json"
    log_path = args.out / "ida.log"
    env = dict(
        os.environ,
        RE_IDA_SEED_RVAS=",".join(hex(s) for s in seeds),
        RE_IDA_DEPTH=str(max(0, args.depth)),
        RE_IDA_MAX_FUNCS=str(max(1, args.max_funcs)),
        RE_IDA_OUTPUT=str(json_out),
    )
    cmd = [str(args.ida), "-A", f"-S{SCRIPT}", f"-L{log_path}", f"-o{work / 'target.i64'}", str(local)]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=args.timeout)
        seconds = round(time.monotonic() - t0, 2)
        if not json_out.is_file():
            (args.out / "stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
            (args.out / "stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
            raise SystemExit(f"IDA did not write result.json (rc={proc.returncode}, timeout={args.timeout}s); see ida.log/stdout.txt")
        result = json.loads(json_out.read_text(encoding="utf-8"))
        result["elapsedSeconds"] = seconds
        result["returnCode"] = proc.returncode
        files = []
        for item in result.get("functions", []):
            rva_val = int(item["rva"], 16)
            fn = args.out / f"func_{rva_val:x}.c"
            code = item.get("code") or ""
            fn.write_text(code, encoding="utf-8")
            files.append({"file": fn.name, "rva": item["rva"], "isSeed": item.get("isSeed"), "chars": len(code)})
        result["files"] = files
        (args.out / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        summary = {
            "status": "pass" if result.get("defined") and not result.get("errors") else "partial",
            "elapsedSeconds": seconds,
            "defined": result.get("defined"),
            "exported": len(files),
            "errors": len(result.get("errors", [])),
            "out": str(args.out),
        }
        print(json.dumps(summary, indent=2))
        return 0 if summary["status"] == "pass" else 1
    except subprocess.TimeoutExpired:
        # Ensure child idat process is not left running.
        subprocess.run(["taskkill", "/IM", "idat.exe", "/T", "/F"], capture_output=True)
        raise SystemExit(f"Timed out after {args.timeout}s")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
