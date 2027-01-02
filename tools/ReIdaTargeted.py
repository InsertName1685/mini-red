#!/usr/bin/env python3
"""Targeted PE decompilation guided by .pdata RUNTIME_FUNCTION or recursive-descent bounds.

Avoids full-program auto-analysis on huge or protected PEs. Supports binaries with
Exception Directory tables AND binaries with .pdata stripped/merged (e.g. protected targets
hosts where MEM_EXECUTE flags are cleared on disk and unwind data lives in .rdata).

Boundary discovery runs ONCE on the host (capstone instruction decoding, never raw byte
E8 scans), producing explicit (start, end) ranges passed to IDA via a JSON file.
"""
from __future__ import annotations

import argparse
import bisect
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
CODE_CHARS = 0x20000000 | 0x00000020  # IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE


def _pe_layout(data: bytes) -> dict:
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
        chars = struct.unpack_from("<I", data, sec_off + i * 40 + 36)[0]
        secs.append((va, max(vs, rs), rp, rs, chars))
    image_size = struct.unpack_from("<I", data, e_lfanew + 24 + 56)[0]
    image_base = struct.unpack_from("<Q", data, e_lfanew + 24 + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, e_lfanew + 24 + 28)[0]
    return {"pd_rva": pd_rva, "pd_size": pd_size, "secs": secs, "image_size": image_size, "image_base": image_base}


def _rva_to_off(secs: list, rva: int) -> int | None:
    for va, vs, rp, rs, _ in secs:
        if va <= rva < va + vs:
            rel = rva - va
            if 0 <= rp + rel < 0x7fffffff:
                return rp + rel
    return None


def pdata_funcs_from_bytes(data: bytes, max_func_bytes: int = 0x100000) -> list[tuple[int, int]]:
    """Return validated (start, end) RVAs from Exception Directory (DataDirectory[3]).

    Rejects bogus/merged non-.pdata pointers by requiring targets in code sections
    (IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_CNT_CODE) and plausible maximum byte length.
    """
    layout = _pe_layout(data)
    pd_rva, pd_size, secs, image_size = layout["pd_rva"], layout["pd_size"], layout["secs"], layout["image_size"]
    if not pd_rva or pd_size < 12:
        return []
    code_secs = [(va, vs) for va, vs, _rp, _rs, ch in secs if ch & CODE_CHARS]

    def is_code(rva: int) -> bool:
        return any(va <= rva < va + vs for va, vs in code_secs)

    start_off = _rva_to_off(secs, pd_rva)
    if start_off is None or start_off >= len(data):
        start_off = pd_rva if pd_rva < len(data) else None
    if start_off is None:
        return []
    funcs = []
    limit = min(start_off + pd_size - 11, len(data) - 11)
    for off in range(start_off, limit, 12):
        b, e, _u = struct.unpack_from("<III", data, off)
        if b and e > b and b < image_size and e <= image_size and (e - b) <= max_func_bytes and is_code(b) and is_code(e - 1):
            funcs.append((b, e))
    funcs = sorted(set(funcs))
    if len(funcs) >= 8:
        raw_pairs = []
        for off in range(start_off, limit, 12):
            b, _e, _ = struct.unpack_from("<III", data, off)
            if b:
                raw_pairs.append(b)
        if len(raw_pairs) >= 8 and sum(1 for i in range(1, len(raw_pairs)) if raw_pairs[i] < raw_pairs[i - 1]) > len(raw_pairs) // 10:
            return []
    return funcs


def _get_cs():
    try:
        import capstone  # type: ignore
        return capstone
    except ImportError:
        import sys
        local_sp = ROOT / ".venv" / "Lib" / "site-packages"
        if local_sp.is_dir():
            sys.path.insert(0, str(local_sp))
        try:
            import capstone  # type: ignore
            return capstone
        except ImportError as exc:
            raise SystemExit(
                "capstone is required for targeted boundary discovery; run with Mini Red's .venv Python "
                "(<workbench>/.venv/Scripts/python.exe) or install requirements.txt"
            ) from exc


def _rva_slice(data: bytes, secs: list, rva: int, n: int) -> bytes:
    off = _rva_to_off(secs, rva)
    if off is None or off >= len(data):
        return b""
    return data[off:off + min(n, max(0, len(data) - off))]


def recdesc_range(data: bytes, layout: dict, fb: int, max_func_bytes: int, max_insns: int = 20000) -> tuple[tuple[int, int], set[int]]:
    """Recursive-descent boundary discovery for a single function entry RVA fb.

    Returns ((fb, fe), call_target_rvas). fe is the highest decoded instruction end.
    Never fabricates ranges: raises ValueError if 0 instructions decode at fb.
    """
    cs_mod = _get_cs()
    md = cs_mod.Cs(cs_mod.CS_ARCH_X86, cs_mod.CS_MODE_64)
    md.detail = True
    secs, image_size = layout["secs"], layout["image_size"]
    code_secs = [(va, vs) for va, vs, _rp, _rs, ch in secs if ch & CODE_CHARS]

    limit = min(fb + max_func_bytes, image_size)
    todo = [fb]
    visited: set[int] = set()
    max_end = fb
    calls: set[int] = set()

    while todo and len(visited) < max_insns:
        cur = todo.pop()
        while fb <= cur < limit and cur not in visited and len(visited) < max_insns:
            in_code = any(va <= cur < va + vs for va, vs in code_secs)
            buf = _rva_slice(data, secs, cur, 16)
            if not in_code and (not buf or not any(buf)):
                break
            if not buf:
                break
            ins_list = list(md.disasm(buf, cur, count=1))
            if not ins_list:
                break
            ins = ins_list[0]
            end = cur + ins.size
            visited.add(cur)
            max_end = max(max_end, end)
            mn = ins.mnemonic

            if mn == "call":
                try:
                    op = ins.operands[0]
                    if op.type == cs_mod.CS_OP_IMM:
                        tgt = int(op.imm) & 0xFFFFFFFFFFFFFFFF
                        if 0 < tgt < image_size:
                            calls.add(tgt)
                except Exception:
                    pass
                cur = end
                continue

            if mn in ("ret", "retf", "int3", "ud2", "hlt"):
                break

            if mn.startswith("j"):
                tgt = None
                try:
                    op = ins.operands[0]
                    if op.type == cs_mod.CS_OP_IMM:
                        tgt = int(op.imm) & 0xFFFFFFFFFFFFFFFF
                except Exception:
                    pass
                if mn == "jmp":
                    if tgt is not None and fb <= tgt < limit:
                        todo.append(tgt)
                    break
                if tgt is not None and fb <= tgt < limit:
                    todo.append(tgt)
                cur = end
                continue

            cur = end

    if max_end <= fb:
        raise ValueError(f"recursive descent decoded 0 instructions at RVA {hex(fb)}")
    calls = {c for c in calls if not (fb <= c < max_end)}
    return (fb, max_end), calls


def pdata_call_targets(data: bytes, layout: dict, fb: int, fe: int) -> set[int]:
    """Instruction-decoded direct call targets inside a known [fb, fe) range (no raw byte scans)."""
    cs_mod = _get_cs()
    md = cs_mod.Cs(cs_mod.CS_ARCH_X86, cs_mod.CS_MODE_64)
    md.detail = True
    secs, image_size = layout["secs"], layout["image_size"]
    calls: set[int] = set()
    chunk = _rva_slice(data, secs, fb, max(0, fe - fb))
    for ins in md.disasm(chunk, fb):
        if ins.mnemonic == "call":
            try:
                op = ins.operands[0]
                if op.type == cs_mod.CS_OP_IMM:
                    tgt = int(op.imm) & 0xFFFFFFFFFFFFFFFF
                    if 0 < tgt < image_size:
                        calls.add(tgt)
            except Exception:
                pass
    return calls


def build_ranges(data: bytes, seeds: list[int], depth: int, max_funcs: int, mode: str, max_func_bytes: int) -> tuple[str, list[dict], list[dict]]:
    layout = _pe_layout(data)
    pfuncs = pdata_funcs_from_bytes(data)
    starts = [b for b, _ in pfuncs]

    def find_func(rva: int):
        idx = bisect.bisect_right(starts, rva) - 1
        for j in range(max(0, idx - 6), min(len(pfuncs), idx + 4)):
            b, e = pfuncs[j]
            if b <= rva < e:
                return (b, e)
        return None

    use_pdata = mode == "pdata" or (mode == "auto" and pfuncs and any(find_func(s) for s in seeds))
    if mode == "pdata" and not use_pdata:
        raise SystemExit("Requested --mode pdata but no valid .pdata RUNTIME_FUNCTION entries matched seeds")

    if use_pdata:
        seed_ranges = []
        for s in seeds:
            fr = find_func(s)
            if fr and fr not in seed_ranges:
                seed_ranges.append(fr)
        all_ranges = list(seed_ranges)
        frontier = list(seed_ranges)
        for _ in range(max(0, depth)):
            nxt = []
            for fb, fe in frontier:
                for tgt in pdata_call_targets(data, layout, fb, fe):
                    fr = find_func(tgt)
                    if fr and fr not in all_ranges and len(all_ranges) < max_funcs:
                        all_ranges.append(fr)
                        nxt.append(fr)
            frontier = nxt
            if len(all_ranges) >= max_funcs:
                break
        ranges = [{"b": b, "e": e, "isSeed": (b, e) in seed_ranges} for b, e in all_ranges[:max_funcs]]
        return "pdata", ranges, []

    # recdesc mode
    bounds: dict[int, int] = {}
    seed_starts: list[int] = []
    frontier: list[tuple[int, int, set[int]]] = []
    errors: list[dict] = []

    for s in seeds:
        if s not in bounds and len(bounds) < max_funcs:
            try:
                (b, e), calls = recdesc_range(data, layout, s, max_func_bytes)
            except Exception as exc:
                errors.append({"rva": hex(s), "error": f"recdesc: {exc}"})
                continue
            bounds[b] = e
            seed_starts.append(b)
            frontier.append((b, e, calls))

    for _ in range(max(0, depth)):
        nxt = []
        for fb, fe, calls in frontier:
            for tgt in sorted(calls):
                if len(bounds) >= max_funcs:
                    break
                if tgt in bounds or any(b <= tgt < e for b, e in bounds.items()):
                    continue
                try:
                    (b, e), calls2 = recdesc_range(data, layout, tgt, max_func_bytes)
                except Exception:
                    continue
                bounds[b] = e
                nxt.append((b, e, calls2))
        frontier = nxt
        if len(bounds) >= max_funcs:
            break

    items = sorted(bounds.items())
    cleaned: list[tuple[int, int]] = []
    for i, (b, e) in enumerate(items):
        if i + 1 < len(items):
            e = min(e, items[i + 1][0])
        if e > b:
            cleaned.append((b, e))

    ordered = sorted(cleaned, key=lambda r: (0 if r[0] in seed_starts else 1, r[0]))[:max_funcs]
    return "recdesc", [{"b": b, "e": e, "isSeed": b in seed_starts} for b, e in ordered], errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--rvas", required=True, help="comma-separated seed RVAs (hex or decimal)")
    parser.add_argument("--depth", type=int, default=1, help="direct call expansion hops (default 1)")
    parser.add_argument("--max-funcs", type=int, default=250)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--mode", choices=["auto", "pdata", "recdesc"], default="auto",
                        help="auto: .pdata when valid and seeds match, else capstone recursive descent (default auto)")
    parser.add_argument("--max-func-bytes", type=lambda s: int(s, 0), default=0x20000,
                        help="per-function byte cap for recursive-descent mode (default 131072; hex 0x accepted)")
    parser.add_argument("--allow-partial", action="store_true", help="exit 0 even if some seeds failed decompilation")
    parser.add_argument("--ida", type=Path, default=Path(os.environ.get("RE_IDA_PATH", r"C:\Program Files\IDA Professional 9.1\idat.exe")))
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    data = args.target.read_bytes()

    seeds = []
    for part in args.rvas.split(","):
        part = part.strip()
        if part:
            seeds.append(int(part, 16) if part.lower().startswith("0x") else int(part))
    if not seeds:
        raise SystemExit("Provide at least one seed RVA via --rvas")

    t_build0 = time.monotonic()
    used_mode, ranges, pre_errors = build_ranges(data, seeds, args.depth, max(1, args.max_funcs), args.mode, args.max_func_bytes)
    build_s = round(time.monotonic() - t_build0, 2)
    ranges_file = args.out / "ranges.json"
    ranges_file.write_text(json.dumps({"mode": used_mode, "ranges": ranges}, indent=2), encoding="utf-8")

    work = Path(tempfile.mkdtemp(prefix="re-ida-targeted-"))
    local = work / args.target.name
    shutil.copy2(args.target, local)
    json_out = args.out / "result.json"
    log_path = args.out / "ida.log"
    env = dict(
        os.environ,
        RE_IDA_RANGES_JSON=str(ranges_file),
        RE_IDA_OUTPUT=str(json_out),
        RE_IDA_MAX_FUNCS=str(max(1, args.max_funcs)),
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
        result["mode"] = used_mode
        result["rangesBuildSeconds"] = build_s
        result["elapsedSeconds"] = seconds
        result["returnCode"] = proc.returncode
        result["errors"] = pre_errors + list(result.get("errors", []))
        files = []
        for item in result.get("functions", []):
            rva_val = int(item["rva"], 16)
            fn = args.out / f"func_{rva_val:x}.c"
            code = item.get("code") or ""
            fn.write_text(code, encoding="utf-8")
            files.append({"file": fn.name, "rva": item["rva"], "isSeed": item.get("isSeed"), "chars": len(code)})
        result["files"] = files
        (args.out / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        ok = bool(result.get("defined")) and not result.get("errors")
        summary = {
            "status": "pass" if ok else "partial",
            "mode": used_mode,
            "elapsedSeconds": seconds,
            "defined": result.get("defined"),
            "exported": len(files),
            "errors": len(result.get("errors", [])),
            "out": str(args.out),
        }
        print(json.dumps(summary, indent=2))
        return 0 if (ok or (args.allow_partial and files)) else 1
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/IM", "idat.exe", "/T", "/F"], capture_output=True)
        raise SystemExit(f"Timed out after {args.timeout}s")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
