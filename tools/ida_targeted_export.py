"""IDAPython targeted decompiler script. Runs inside idat.exe with autoanalysis disabled.

Env:
  RE_IDA_SEED_RVAS  comma-separated hex/dec RVAs
  RE_IDA_DEPTH      call expansion depth (default 1)
  RE_IDA_MAX_FUNCS  cap on total defined functions (default 300)
  RE_IDA_OUTPUT     output JSON path
"""
import json
import os
import struct

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_pro
import ida_ua
import idaapi
import idc

result = {"image_base": None, "defined": 0, "functions": [], "errors": []}


def run():
    # Stop autoanalysis queue immediately so we control what gets created.
    try:
        ida_auto.enable_auto(False)
    except Exception:
        pass

    image_base = idaapi.get_imagebase()
    result["image_base"] = hex(image_base)
    input_path = idc.get_input_file_path()
    data = open(input_path, "rb").read()

    # Parse .pdata RUNTIME_FUNCTION entries from input file (VA offsets match file offsets for our carved image;
    # for disk PEs use get_fileregion_offset / RVA->EA via idaapi).
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    dd_off = e_lfanew + 24 + 112 + 3 * 8
    pd_rva, pd_size = struct.unpack_from("<II", data, dd_off)
    # Map file offsets using section headers for general PEs
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + optsz
    secs = []
    for i in range(nsec):
        vs, va, rs, rp = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
        secs.append((va, max(vs, rs), rp, rs))

    def rva_to_off(rva):
        for va, vs, rp, rs in secs:
            if va <= rva < va + vs:
                rel = rva - va
                if rp + rel < len(data):
                    return rp + rel
        return None

    image_size = struct.unpack_from("<I", data, e_lfanew + 24 + 56)[0]
    funcs = set()
    for off in range(pd_rva, min(pd_rva + pd_size - 11, len(data) - 11), 12):
        b, e, _u = struct.unpack_from("<III", data, off)
        if b and e > b and b < image_size and e <= image_size:
            funcs.add((b, e))
    funcs = sorted(funcs)

    import bisect
    starts = [b for b, _ in funcs]

    def find_func(rva):
        idx = bisect.bisect_right(starts, rva) - 1
        for j in range(max(0, idx - 6), min(len(funcs), idx + 4)):
            b, e = funcs[j]
            if b <= rva < e:
                return (b, e)
        return None

    seed_rvas = [int(x, 0) for x in os.environ.get("RE_IDA_SEED_RVAS", "").split(",") if x.strip()]
    depth = int(os.environ.get("RE_IDA_DEPTH", "1"))
    max_funcs = int(os.environ.get("RE_IDA_MAX_FUNCS", "300"))

    seed_ranges = set()
    for rva in seed_rvas:
        fr = find_func(rva)
        if fr:
            seed_ranges.add(fr)

    all_ranges = set(seed_ranges)
    frontier = set(seed_ranges)
    for _ in range(max(0, depth)):
        nxt = set()
        for fb, fe in frontier:
            off_b = rva_to_off(fb)
            if off_b is None:
                continue
            off_e = rva_to_off(fe)
            if off_e is None or off_e > len(data):
                off_e = off_b + (fe - fb)
            chunk = data[off_b:off_e]
            for i in range(len(chunk) - 5):
                if chunk[i] == 0xE8:
                    disp = struct.unpack_from("<i", chunk, i + 1)[0]
                    dst = fb + i + 5 + disp
                    if 0x1000 <= dst < image_size:
                        fr = find_func(dst)
                        if fr and fr not in all_ranges:
                            all_ranges.add(fr)
                            nxt.add(fr)
        frontier = nxt
        if len(all_ranges) >= max_funcs:
            break

    if len(all_ranges) > max_funcs:
        nb = sorted(all_ranges - seed_ranges, key=lambda x: x[1] - x[0])
        all_ranges = seed_ranges | set(nb[:max(0, max_funcs - len(seed_ranges))])

    ordered = sorted(seed_ranges) + sorted(all_ranges - seed_ranges)
    for b, e in ordered:
        ea = image_base + b
        end_ea = image_base + e
        # Define instructions step-by-step across [ea, end_ea)
        cur = ea
        steps = 0
        while cur < end_ea and steps < 20000:
            steps += 1
            if ida_bytes.is_code(ida_bytes.get_full_flags(cur)):
                insn_len = idc.get_item_size(cur) or 1
                cur += max(1, insn_len)
                continue
            made = ida_ua.create_insn(cur)
            if not made:
                # undefine conflicting items in a small window if needed, or skip 1 byte
                cur += 1
            else:
                cur += made
        ok = ida_funcs.add_func(ea, end_ea)
        if ok or ida_funcs.get_func(ea) is not None:
            result["defined"] += 1
            # Decompile seeds and a bounded set of helpers
            if (b, e) in seed_ranges or len(result["functions"]) < max_funcs // 2:
                try:
                    f = ida_funcs.get_func(ea)
                    cfunc = ida_hexrays.decompile(ea)
                    code = str(cfunc) if cfunc else None
                    result["functions"].append({"rva": hex(b), "va": hex(ea), "endRva": hex(e), "isSeed": (b, e) in seed_ranges, "code": code, "funcFound": bool(f)})
                    if cfunc is None:
                        result["errors"].append({"rva": hex(b), "error": "decompiler returned None"})
                except Exception as exc:
                    result["errors"].append({"rva": hex(b), "error": str(exc)})


try:
    run()
except Exception as exc:
    import traceback
    result["errors"].append({"fatal": str(exc), "trace": traceback.format_exc()})
finally:
    out_path = os.environ.get("RE_IDA_OUTPUT")
    if out_path:
        with open(out_path, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
    ida_pro.qexit(0)
