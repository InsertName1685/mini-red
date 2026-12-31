"""IDAPython targeted decompiler script. Runs inside idat.exe with autoanalysis disabled.

Preferred env (used by ReIdaTargeted.py):
  RE_IDA_RANGES_JSON   path to JSON {"mode": ..., "ranges": [{"b":..,"e":..,"isSeed":bool}, ...]}
  RE_IDA_OUTPUT        output JSON path
  RE_IDA_MAX_FUNCS     cap on decompiled functions (default 300)

Legacy env (standalone use): RE_IDA_SEED_RVAS, RE_IDA_DEPTH, RE_IDA_MAX_FUNCS.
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

result = {"image_base": None, "mode": None, "defined": 0, "functions": [], "errors": []}


def _define_instructions(ea, end_ea):
    cur = ea
    steps = 0
    while cur < end_ea and steps < 50000:
        steps += 1
        if ida_bytes.is_code(ida_bytes.get_full_flags(cur)):
            insn_len = idc.get_item_size(cur) or 1
            cur += max(1, insn_len)
            continue
        made = ida_ua.create_insn(cur)
        if not made:
            cur += 1
        else:
            cur += made


def run():
    try:
        ida_auto.enable_auto(False)
    except Exception:
        pass

    image_base = idaapi.get_imagebase()
    result["image_base"] = hex(image_base)
    max_funcs = int(os.environ.get("RE_IDA_MAX_FUNCS", "300"))
    ranges_path = os.environ.get("RE_IDA_RANGES_JSON")

    ranges = []  # list of (b, e, is_seed)
    if ranges_path and os.path.isfile(ranges_path):
        doc = json.loads(open(ranges_path, "r", encoding="utf-8").read())
        result["mode"] = doc.get("mode", "external")
        for r in doc.get("ranges", []):
            b, e = int(r["b"]), int(r["e"])
            if e > b:
                ranges.append((b, e, bool(r.get("isSeed"))))
    else:
        # Standalone fallback with proper RVA->file-offset mapping and exec-section filter
        result["mode"] = "legacy-pdata"
        input_path = idc.get_input_file_path()
        data = open(input_path, "rb").read()
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
        dd_off = e_lfanew + 24 + (112 if magic == 0x20B else 96) + 3 * 8
        pd_rva, pd_size = struct.unpack_from("<II", data, dd_off)
        nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + optsz
        secs = []
        for i in range(nsec):
            vs, va, rs, rp = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
            ch = struct.unpack_from("<I", data, sec_off + i * 40 + 36)[0]
            secs.append((va, max(vs, rs), rp, rs, ch))

        def rva_to_off(rva):
            for va, vs, rp, rs, _ in secs:
                if va <= rva < va + vs:
                    rel = rva - va
                    if rp + rel < len(data):
                        return rp + rel
            return None

        exec_secs = [(va, vs) for va, vs, _rp, _rs, ch in secs if ch & 0x20000000]
        image_size = struct.unpack_from("<I", data, e_lfanew + 24 + 56)[0]
        seed_rvas = [int(x, 0) for x in os.environ.get("RE_IDA_SEED_RVAS", "").split(",") if x.strip()]
        depth = int(os.environ.get("RE_IDA_DEPTH", "1"))
        all_set = set()
        for off in range(pd_rva, min(pd_rva + pd_size - 11, len(data) - 11), 12) if pd_rva and pd_size else []:
            b, e, _u = struct.unpack_from("<III", data, off)
            if b and e > b and e - b <= 0x100000 and b < image_size and e <= image_size:
                if any(va <= b < va + vs for va, vs in exec_secs):
                    all_set.add((b, e))
        ranges_all = sorted(all_set)
        starts = [b for b, _ in ranges_all]

        def find_func(rva):
            import bisect
            idx = bisect.bisect_right(starts, rva) - 1
            for j in range(max(0, idx - 6), min(len(ranges_all), idx + 4)):
                b, e = ranges_all[j]
                if b <= rva < e:
                    return (b, e)
            return None

        seed_ranges = set()
        for rva in seed_rvas:
            fr = find_func(rva)
            if fr:
                seed_ranges.add(fr)
        frontier = set(seed_ranges)
        for _ in range(max(0, depth)):
            nxt = set()
            for fb, fe in frontier:
                off_b, off_e = rva_to_off(fb), rva_to_off(fe)
                if off_b is None or off_e is None:
                    continue
                chunk = data[off_b:off_e]
                for i in range(0, max(0, len(chunk) - 5), 1):
                    if chunk[i] == 0xE8:
                        disp = struct.unpack_from("<i", chunk, i + 1)[0]
                        fr = find_func(fb + i + 5 + disp)
                        if fr and fr not in all_set:
                            all_set.add(fr)
                            nxt.add(fr)
            frontier = nxt
        seed_b_set = {b for b, _ in seed_ranges}
        ranges = [(b, e, b in seed_b_set) for b, e in sorted(seed_ranges | nxt | set(list(seed_ranges)[:0]))]
        # Decompile seeds first then helpers
        seen = set()
        ordered_tmp = sorted(seed_ranges) + sorted(all_set - seed_ranges)
        ranges = [(b, e, (b, e) in seed_ranges) for b, e in ordered_tmp if not (b in seen or seen.add(b))][:max_funcs]

    ordered = sorted(ranges, key=lambda r: (0 if r[2] else 1, r[0]))[:max_funcs]
    seed_count = sum(1 for _, _, s in ordered if s)
    decomp_budget = max(seed_count, min(max_funcs, max(seed_count * 2, 16)))

    for b, e, is_seed in ordered:
        ea = image_base + b
        end_ea = image_base + e
        try:
            _define_instructions(ea, end_ea)
            # Bounded auto queue pass on THIS function range only (builds basic blocks, tail chunks,
            # stack frames, xrefs) while autoanalysis remains disabled globally outside our ranges.
            try:
                ida_auto.enable_auto(True)
                ida_auto.plan_and_wait(ea, end_ea, True)
                ida_auto.enable_auto(False)
            except Exception:
                try:
                    ida_auto.enable_auto(False)
                except Exception:
                    pass
            ok = ida_funcs.add_func(ea, end_ea)
            f = ida_funcs.get_func(ea)
            if f is None:
                ok = ida_funcs.add_func(ea)
                f = ida_funcs.get_func(ea)
            elif ok and (f.end_ea < end_ea - 2 or f.end_ea > end_ea + 32):
                # Allow IDA to recompute a better boundary via its flow graph if our estimate was off.
                pass
            if f is not None:
                result["defined"] += 1
            if len(result["functions"]) < decomp_budget and (is_seed or len(result["functions"]) < max(seed_count, 1)):
                try:
                    cfunc = ida_hexrays.decompile(ea)
                    code = str(cfunc) if cfunc else None
                    result["functions"].append({"rva": hex(b), "va": hex(ea), "endRva": hex(e), "isSeed": is_seed, "code": code, "funcFound": f is not None})
                    if cfunc is None:
                        result["errors"].append({"rva": hex(b), "error": "decompiler returned None"})
                except Exception as exc:
                    result["errors"].append({"rva": hex(b), "error": str(exc)})
            elif is_seed and not f:
                result["errors"].append({"rva": hex(b), "error": "add_func failed for seed"})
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
