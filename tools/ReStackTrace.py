#!/usr/bin/env python3
"""Resolve exception / parking catch-and-park stack dumps to verified call-return sites (stdlib only).

Why naive stack scanning misleads:
Stack memory contains stale return addresses, string pointers, and struct values that happen to land
inside the module's image range. An address `v` is a return address of an active frame only if some real
CALL instruction ends at the exact byte offset `v`. For fixed immediate positions rather than ambiguous
backwards disassembly, testing the bytes right before `v` is exact and never decodes a different stream:

- Direct `call rel32` (opcode E8, size 5): call must start at exactly `ret_va - 5` and `buf[start] == 0xE8`.
- RIP-indirect `call qword ptr [rip+disp32]` (`FF 15`, size 6; `48..4F FF 15`, size 7): ModRM byte must be
  exact `0x15`. If `--iat-lo`/`--iat-hi` RVAs are supplied, the disp32 target slot must also lie inside
  `[image_base + iat_lo, image_base + iat_hi)` (rules out chance `FF 15` byte pairs in data/immediates).
- Register-indirect `call r64` (`FF /2` with ModRM mod=11, reg=2, byte `(modrm & 0xF8) == 0xD0`): size 2,
  or with single REX prefix (`40..4F FF D0+`) size 3.

Supports both Blood/D1 catch-and-park text logs (`FF-ARGS`, `FF-RS`, `FF-S<number>`) and Windows minidump
files (reuses `ReMinidumpInspect.MinidumpReader`, so Memory64List packing, Rva==0 vs nonzero stack storage,
108B module stride, and AMD64 CONTEXT offsets come from tested code).

Usage:
  python tools/ReStackTrace.py examples/replica.log --module-image analysis/clean_text.bin --module-image-rva 0x1000
  python tools/ReStackTrace.py --dump midstall.dmp [--only-module-suffix .exe]
                                  [--iat-lo-rva 0x693d000 --iat-hi-rva 0x693ebc0] [--stack-max 32768]
      --log PATH (or positional log path legacy mode)
Outputs JSON with deterministically sorted verified stack-return candidates and thread RIP symbols.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Exact (#define FAST_FAIL_<name> <decimal>) list from Windows SDK 10 um/winnt.h (verified by extraction).
_FAST_FAIL_ROWS = (
    "0 FAST_FAIL_LEGACY_GS_VIOLATION;1 FAST_FAIL_VTGUARD_CHECK_FAILURE;2 FAST_FAIL_STACK_COOKIE_CHECK_FAILURE;"
    "3 FAST_FAIL_CORRUPT_LIST_ENTRY;4 FAST_FAIL_INCORRECT_STACK;5 FAST_FAIL_INVALID_ARG;6 FAST_FAIL_GS_COOKIE_INIT;"
    "7 FAST_FAIL_FATAL_APP_EXIT;8 FAST_FAIL_RANGE_CHECK_FAILURE;9 FAST_FAIL_UNSAFE_REGISTRY_ACCESS;"
    "10 FAST_FAIL_GUARD_ICALL_CHECK_FAILURE;11 FAST_FAIL_GUARD_WRITE_CHECK_FAILURE;12 FAST_FAIL_INVALID_FIBER_SWITCH;"
    "13 FAST_FAIL_INVALID_SET_OF_CONTEXT;14 FAST_FAIL_INVALID_REFERENCE_COUNT;18 FAST_FAIL_INVALID_JUMP_BUFFER;"
    "19 FAST_FAIL_MRDATA_MODIFIED;20 FAST_FAIL_CERTIFICATION_FAILURE;21 FAST_FAIL_INVALID_EXCEPTION_CHAIN;"
    "22 FAST_FAIL_CRYPTO_LIBRARY;23 FAST_FAIL_INVALID_CALL_IN_DLL_CALLOUT;24 FAST_FAIL_INVALID_IMAGE_BASE;"
    "25 FAST_FAIL_DLOAD_PROTECTION_FAILURE;26 FAST_FAIL_UNSAFE_EXTENSION_CALL;27 FAST_FAIL_DEPRECATED_SERVICE_INVOKED;"
    "28 FAST_FAIL_INVALID_BUFFER_ACCESS;29 FAST_FAIL_INVALID_BALANCED_TREE;30 FAST_FAIL_INVALID_NEXT_THREAD;"
    "31 FAST_FAIL_GUARD_ICALL_CHECK_SUPPRESSED;32 FAST_FAIL_APCS_DISABLED;33 FAST_FAIL_INVALID_IDLE_STATE;"
    "34 FAST_FAIL_MRDATA_PROTECTION_FAILURE;35 FAST_FAIL_UNEXPECTED_HEAP_EXCEPTION;36 FAST_FAIL_INVALID_LOCK_STATE;"
    "37 FAST_FAIL_GUARD_JUMPTABLE;38 FAST_FAIL_INVALID_LONGJUMP_TARGET;39 FAST_FAIL_INVALID_DISPATCH_CONTEXT;"
    "40 FAST_FAIL_INVALID_THREAD;41 FAST_FAIL_INVALID_SYSCALL_NUMBER;42 FAST_FAIL_INVALID_FILE_OPERATION;"
    "43 FAST_FAIL_LPAC_ACCESS_DENIED;44 FAST_FAIL_GUARD_SS_FAILURE;45 FAST_FAIL_LOADER_CONTINUITY_FAILURE;"
    "46 FAST_FAIL_GUARD_EXPORT_SUPPRESSION_FAILURE;47 FAST_FAIL_INVALID_CONTROL_STACK;48 FAST_FAIL_SET_CONTEXT_DENIED;"
    "49 FAST_FAIL_INVALID_IAT;50 FAST_FAIL_HEAP_METADATA_CORRUPTION;51 FAST_FAIL_PAYLOAD_RESTRICTION_VIOLATION;"
    "52 FAST_FAIL_LOW_LABEL_ACCESS_DENIED;53 FAST_FAIL_ENCLAVE_CALL_FAILURE;54 FAST_FAIL_UNHANDLED_LSS_EXCEPTON;"
    "55 FAST_FAIL_ADMINLESS_ACCESS_DENIED;56 FAST_FAIL_UNEXPECTED_CALL;57 FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS;"
    "58 FAST_FAIL_UNEXPECTED_HOST_BEHAVIOR;59 FAST_FAIL_FLAGS_CORRUPTION;60 FAST_FAIL_VEH_CORRUPTION;"
    "61 FAST_FAIL_ETW_CORRUPTION;62 FAST_FAIL_RIO_ABORT;63 FAST_FAIL_INVALID_PFN;"
    "64 FAST_FAIL_GUARD_ICALL_CHECK_FAILURE_XFG;65 FAST_FAIL_CAST_GUARD;66 FAST_FAIL_HOST_VISIBILITY_CHANGE;"
    "67 FAST_FAIL_KERNEL_CET_SHADOW_STACK_ASSIST;68 FAST_FAIL_PATCH_CALLBACK_FAILED;69 FAST_FAIL_NTDLL_PATCH_FAILED;"
    "70 FAST_FAIL_INVALID_FLS_DATA;71 FAST_FAIL_ASAN_ERROR;72 FAST_FAIL_CLR_EXCEPTION_AOT;"
    "73 FAST_FAIL_POINTER_AUTH_INVALID_RETURN_ADDRESS;74 FAST_FAIL_INVALID_THREAD_STATE;"
    "75 FAST_FAIL_CORRUPT_WOW64_STATE;76 FAST_FAIL_INVALID_EXTENDED_STATE;77 FAST_FAIL_KERNEL_POINTER_EXPECTED"
)
FAST_FAIL_REASONS: dict[int, str] = {
    int(pair.split()[0]): pair.split()[1]
    for pair in (item.strip() for item in _FAST_FAIL_ROWS.split(';'))
    if pair
}
REG64 = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
         'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
HEX16_RE = re.compile(r'\b[0-9a-fA-F]{16}\b')


def fastfail_reason_label(code: int) -> str:
    nm = FAST_FAIL_REASONS.get(code)
    return f'{nm} ({code:#x})' if nm else f'FAST_FAIL_UNKNOWN ({code:#x})'


def _hex16_ints(line: str) -> list[int]:
    return [int(tok, 16) for tok in HEX16_RE.findall(line)]


def find_calls_ending_at(
    ret_va: int,
    read_fn: Callable[[int, int], bytes | None],
    iat_range_known: tuple[int, int] | None = None,
) -> list[dict]:
    """Return exact CALL instructions ending at address `ret_va`.

    read_fn(va, n) returns exactly n bytes or None when any byte is unreadable.
    iat_range_known=(lo_va, hi_va) restricts FF/15 slot disp target into [lo_va, hi_va).
    Deterministic output sorted by preference rank then call_start_va (no duplicate (start, kind)).
    """
    out: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def add(start_va: int, size: int, kind: str, expr: str, rank: int, extra: dict | None = None):
        key = (start_va, kind)
        if key in seen or start_va + size != ret_va:
            return
        seen.add(key)
        item = {
            'call_start_va': start_va,
            'call_size': size,
            'kind': kind,
            'rank': rank,
            'expr': expr,
        }
        if extra:
            item.update(extra)
        out.append(item)

    # 1. Direct E8 rel32 (exact size 5)
    b = read_fn(ret_va - 5, 5)
    if b is not None and len(b) == 5 and b[0] == 0xE8:
        rel = struct.unpack_from('<i', b, 1)[0]
        tgt = (ret_va + rel) & 0xFFFFFFFFFFFFFFFF
        add(ret_va - 5, 5, 'call_rel32', f'call {tgt:#x}', 1, {'target_va': tgt})

    # 2. RIP-relative indirect CALL FF /2 with exact ModRM 0x15 (`call qword ptr [rip+disp32]`, size 7 or 6).
    # Check REX-prefixed 7-byte form FIRST so when bytes are `48 FF 15...` the overlapping 6-byte start at
    # `ret_va - 6` lies INSIDE the 7-byte instruction (between REX byte and 0xFF) and is suppressed below.
    for size, prefix_len in ((7, 2), (6, 1)):
        b = read_fn(ret_va - size, size)
        if b is None or len(b) != size:
            continue
        if size == 6:
            ok_bytes = (b[0] == 0xFF and b[1] == 0x15)
            disp_off = 2
        else:
            ok_bytes = (0x40 <= b[0] <= 0x4F and b[1] == 0xFF and b[2] == 0x15)
            disp_off = 3
        if not ok_bytes or iat_range_known is None:
            # Even without iat_range filter accept exact FF 15 ModRM 0x15 (1/65536 chance before filter).
            if not ok_bytes:
                continue
        # Skip size-6 match if its start lies one byte inside an already accepted REX-prefixed call at ret_va - 7.
        if size == 6 and any(c['kind'] == 'call_rip_indirect' and c['call_start_va'] == ret_va - 7 for c in out):
            continue
        disp = struct.unpack_from('<i', b, disp_off)[0]
        slot_va = (ret_va + disp) & 0xFFFFFFFFFFFFFFFF
        if iat_range_known is not None and not (iat_range_known[0] <= slot_va < iat_range_known[1]):
            continue
        extra = {'iat_slot_va': slot_va, 'iat_filter_verified': iat_range_known is not None}
        add(ret_va - size, size, 'call_rip_indirect', f'call qword ptr [rip + {disp:#x}] (slot {slot_va:#x})',
            0 if iat_range_known is not None else 3, extra)

    # 3. Register-indirect CALL reg (`FF /2` mod=11 reg=2 -> byte `(modrm & 0xF8) == 0xD0`)
    for size in (3, 2):
        b = read_fn(ret_va - size, size)
        if b is None or len(b) != size:
            continue
        if size == 2:
            ok_bytes = (b[0] == 0xFF and (b[1] & 0xF8) == 0xD0)
            modrm = b[1] if ok_bytes else 0
        else:
            ok_bytes = (0x40 <= b[0] <= 0x4F and b[1] == 0xFF and (b[2] & 0xF8) == 0xD0)
            modrm = b[2] if ok_bytes else 0
        # If 3-byte REX form already matched at ret_va - 3, suppress overlapping 2-byte start inside the REX byte.
        if size == 2 and any(c['kind'] == 'call_reg_indirect' and c['call_start_va'] == ret_va - 3 for c in out):
            continue
        if not ok_bytes:
            continue
        rex_b = (b[0] & 1) if size == 3 else 0
        reg_idx = (modrm & 7) + (8 if rex_b else 0)
        rname = REG64[reg_idx]
        rank = 2  # both forms uniquely identify their start offset at exact size
        add(ret_va - size, size, 'call_reg_indirect', f'call {rname}', rank, {'reg': rname})

    out.sort(key=lambda d: (d['rank'], d['call_start_va']))
    return out


def parse_ff_log(text: str) -> dict:
    """Parse Blood FF-ARGS / FF-RS / FF-S<number> blocks (interleaved-safe by S<number>, handles multiple events)."""
    hb = None
    m = re.search(r'host base=\s*([0-9a-fA-F]+)', text)
    if m:
        hb = int(m.group(1), 16)
    events: list[dict] = []
    cur: dict | None = None
    for ln in text.splitlines():
        tag = ln.split(' ', 1)[0] if ln else ''
        if tag.startswith('FF-ARGS'):
            hx = _hex16_ints(ln)
            cur = {
                'site_rva': hx[0] if len(hx) > 0 else None,
                'rcx': hx[1] if len(hx) > 1 else None,
                'rdx': hx[2] if len(hx) > 2 else None,
                'r8': hx[3] if len(hx) > 3 else None,
                'r9': hx[4] if len(hx) > 4 else None,
                'rsp_at_int3': hx[5] if len(hx) > 5 else None,
                'rbp': hx[6] if len(hx) > 6 else None,
                'extra_regs': {},
                'stack_slots': [],
            }
            events.append(cur)
        elif cur is not None and tag.startswith('FF-RS'):
            hx = _hex16_ints(ln)
            names = ('r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rdi', 'eflags')
            for k, v in zip(names, hx):
                cur['extra_regs'][k] = hex(v)
        elif cur is not None and re.match(r'^FF-S\d+$', tag):
            sidx = int(tag[4:])
            hx = _hex16_ints(ln)
            for pos, q in enumerate(hx[:8]):
                cur['stack_slots'].append((sidx * 64 + pos * 8, q))
    for ev in cur and events or []:
        ev['stack_slots'] = list(sorted(set(ev['stack_slots']), key=lambda r: r[0]))
        reason = ev.get('rcx')
        ev['reason_label'] = fastfail_reason_label(reason) if reason is not None else None
        for k in ('site_rva', 'rcx', 'rdx', 'r8', 'r9', 'rsp_at_int3', 'rbp'):
            if ev.get(k) is not None:
                ev[k + '_hex'] = hex(ev[k])
    return {'host_base': hex(hb) if hb is not None else None, 'events': events, 'event_count': len(events)}


def _normalize_opt_int(v: str | None) -> int | None:
    return int(v, 0) if v else None


def analyze_log(
    text: str,
    read_rva: Callable[[int, int], bytes | None] | None,
    iat_lo_rva: int | None = None,
    iat_hi_rva: int | None = None,
    max_frames: int = 96,
) -> dict:
    parsed = parse_ff_log(text)
    hb_str = parsed['host_base']
    hb = int(hb_str, 16) if hb_str else None
    out_events = []
    for ev in parsed['events']:
        frames = []
        e_out = {k: v for k, v in ev.items() if k != 'stack_slots'}
        if read_rva is not None and hb is not None:
            for byte_off, q in ev['stack_slots']:
                if frames and len(frames) >= max_frames * 4:
                    break  # bounded exploration guard to keep output bounded
                if q < hb:
                    continue
                rva = q - hb
                # Only scan assumed image range via read_rva probe; if rva outside mapped bounds read_fn returns None.
                def host_read(va: int, n: int, _hb=hb):
                    if va < _hb or va - _hb < 0:
                        return None
                    return read_rva(va - _hb, n)
                iat_known = ((hb + iat_lo_rva, hb + iat_hi_rva)
                             if (iat_lo_rva is not None and iat_hi_rva is not None and iat_hi_rva > iat_lo_rva)
                             else None)
                calls = find_calls_ending_at(q, host_read, iat_known)
                if calls:
                    for c in calls[:4]:
                        cs = dict(c)
                        del cs['rank']
                        cs['call_start_rva'] = hex(c['call_start_va'] - hb)
                        cs['call_start_va'] = hex(c['call_start_va'])
                        if 'target_va' in cs:
                            cs['target_va'] = hex(cs['target_va'])
                        if 'iat_slot_va' in cs:
                            cs['iat_slot_va'] = hex(cs['iat_slot_va'])
                            cs['iat_slot_rva'] = hex(c['iat_slot_va'] - hb)
                        frames.append({
                            'stack_offset_from_trap_rsp': hex(byte_off),
                            'return_va': hex(q),
                            'return_module_rva': hex(rva),
                            'call': cs,
                        })
        e_out['verified_frame_candidates'] = frames[:max_frames]
        e_out['verified_frame_count'] = len(e_out['verified_frame_candidates'])
        out_events.append(e_out)
    return {'status': 'ok', 'mode': 'log', 'host_base': hb_str, 'events': out_events, 'event_count': len(out_events)}


def analyze_dump(
    dump_path: Path,
    only_module_suffix: str | None = None,
    iat_lo_rva: int | None = None,
    iat_hi_rva: int | None = None,
    stack_max: int = 32768,
    max_frames_per_thread: int = 96,
) -> dict:
    from ReMinidumpInspect import MinidumpReader

    suff = only_module_suffix.lower() if only_module_suffix else None
    threads_out = []
    with MinidumpReader(dump_path) as dr:
        # Pre-index module ranges sorted by base; test each stack value against module owning it.
        mods = sorted(dr.modules, key=lambda m: m[0])

        def find_mod(va: int):
            for b, sz, nm in mods:
                if b <= va < b + sz:
                    return (b, sz, nm)
            return None

        for t in dr.threads:
            tc = dr.thread_context(t)
            rip = tc.get('rip', 0)
            rsp = tc.get('rsp', 0)
            ss, sb = dr.read_thread_stack(t, stack_max)
            start_byte_idx = (rsp - ss) if (ss <= rsp < ss + len(sb)) else 0
            start_byte_idx = max(0, min(start_byte_idx - (start_byte_idx % 8), max(0, len(sb) - (len(sb) % 8))))
            frames = []
            scanned_limit = min(len(sb) - (len(sb) % 8), start_byte_idx + 0x8000)  # cap 32KB per thread
            for k in range(start_byte_idx, scanned_limit, 8):
                q = struct.unpack_from('<Q', sb, k)[0]
                mod = find_mod(q)
                if mod is None:
                    continue
                mb, msz, mname = mod
                use_iat: tuple[int, int] | None = None
                if (iat_lo_rva is not None and iat_hi_rva is not None and iat_hi_rva > iat_lo_rva
                        and (not suff or mname.lower().endswith(suff))):
                    use_iat = (mb + iat_lo_rva, mb + iat_hi_rva)
                calls = find_calls_ending_at(q, lambda va, n: dr.read(va, n), use_iat)
                if not calls:
                    continue
                short = mname.replace('\\', '/').split('/')[-1]
                best = calls[0]
                frames.append({
                    'byte_offset_from_frame_rsp': hex((ss + k) - rsp),
                    'stack_va': hex(ss + k),
                    'return_va': hex(q),
                    'symbol': dr.symbolize(q),
                    'module': short,
                    'module_rva': hex(q - mb),
                    'best_call': {
                        'kind': best['kind'],
                        'call_start_va': hex(best['call_start_va']),
                        'call_start_module_rva': hex(best['call_start_va'] - mb),
                        'size': best['call_size'],
                        'slot_va': hex(best['iat_slot_va']) if 'iat_slot_va' in best else None,
                        'expr': best['expr'],
                    },
                    'candidate_count': len(calls),
                })
                if len(frames) >= max_frames_per_thread:
                    break
            threads_out.append({
                'tid': t['tid'],
                'rip': hex(rip) if rip else None,
                'rip_symbol': dr.symbolize(rip) if rip else None,
                'rsp': hex(rsp) if rsp else None,
                'verified_frame_count': len(frames),
                'verified_frames': frames,
            })
    return {'status': 'ok', 'mode': 'dump', 'dump': str(dump_path), 'thread_count': len(threads_out), 'threads': threads_out}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument('positional_log', nargs='?', default=None, help='Optional replica.log path (positional)')
    src.add_argument('--log', default=None, help='Blood replica.log with FF-ARGS/FF-RS/FF-S lines')
    src.add_argument('--dump', default=None, help='Windows minidump path (.dmp) to scan per-thread stacks')
    ap.add_argument('--host-base', default=None, help='Override host image base hex (for logs lacking host base= line)')
    ap.add_argument('--module-image', default=None, help='Flat code/image bytes file for log mode (e.g. clean_text.bin)')
    ap.add_argument('--module-image-rva', default='0x1000', help='RVA corresponding to offset 0 of --module-image (default 0x1000)')
    ap.add_argument('--only-module-suffix', default=None, help='Suffix of main host module for IAT filter (e.g. .exe)')
    ap.add_argument('--iat-lo-rva', default=None, help='Optional start IAT RVA to filter FF 15 slots (hex or int)')
    ap.add_argument('--iat-hi-rva', default=None, help='Optional exclusive end IAT RVA to filter FF 15 slots')
    ap.add_argument('--stack-max', type=int, default=32768, help='Max bytes read per thread stack (default 32768)')
    ap.add_argument('--max-frames', type=int, default=96, help='Max frames output per stack/event (default 96)')
    ap.add_argument('--summary', action='store_true', help='Emit compact summary JSON')
    args = ap.parse_args()

    log_arg = args.log or args.positional_log
    try:
        if not log_arg and not args.dump:
            print(json.dumps({'status': 'error', 'error': 'provide --log or positional log path or --dump'}))
            return 2
        iat_lo = _normalize_opt_int(args.iat_lo_rva)
        iat_hi = _normalize_opt_int(args.iat_hi_rva)
        if log_arg:
            p = Path(log_arg)
            if not p.is_file():
                print(json.dumps({'status': 'error', 'error': f'log file not found: {p}'}))
                return 2
            text = p.read_text(errors='replace')
            if args.host_base:
                text = re.sub(r'host base=\s*[0-9a-fA-F]+', f'host base= {int(args.host_base, 0):x}', text)
                if not re.search(r'host base=', text):
                    text = f'host base= {int(args.host_base, 0):x}\n' + text
            read_rva = None
            if args.module_image:
                mp = Path(args.module_image)
                if not mp.is_file():
                    print(json.dumps({'status': 'error', 'error': f'module image not found: {mp}'}))
                    return 2
                blob = mp.read_bytes()
                m_rva_base = int(args.module_image_rva, 0) if isinstance(args.module_image_rva, str) else args.module_image_rva

                def read_rva(rva: int, n: int, _b=blob, _rb=m_rva_base):
                    off = rva - _rb
                    if off < 0 or off + n > len(_b):
                        return None
                    return _b[off:off + n]
            rep = analyze_log(text, read_rva, iat_lo, iat_hi, args.max_frames)
            out_path = p.with_suffix('.ffstack.json')
            out_path.write_text(json.dumps(rep, indent=2), encoding='utf-8')
            rep['saved_to'] = str(out_path)
        else:
            dp = Path(args.dump)
            if not dp.is_file():
                print(json.dumps({'status': 'error', 'error': f'dump file not found: {dp}'}))
                return 2
            rep = analyze_dump(dp, args.only_module_suffix, iat_lo, iat_hi, args.stack_max, args.max_frames)
            out_path = dp.with_suffix('.restack.json')
            out_path.write_text(json.dumps(rep, indent=2), encoding='utf-8')
            rep['saved_to'] = str(out_path)
        if args.summary:
            if rep.get('mode') == 'log':
                print(json.dumps({
                    'status': 'ok', 'mode': rep['mode'], 'event_count': rep['event_count'],
                    'reasons': [e.get('reason_label') for e in rep['events']],
                    'verified_frame_counts': [e.get('verified_frame_count') for e in rep['events']],
                    'saved_to': rep['saved_to'],
                }))
            else:
                print(json.dumps({
                    'status': 'ok', 'mode': rep['mode'], 'thread_count': rep['thread_count'],
                    'verified_frame_counts': [t['verified_frame_count'] for t in rep['threads']],
                    'saved_to': rep['saved_to'],
                }))
        else:
            print(json.dumps(rep))
        return 0
    except Exception as exc:
        print(json.dumps({'status': 'error', 'error': f'{type(exc).__name__}: {exc}'}))
        return 2


if __name__ == '__main__':
    sys.exit(main())
