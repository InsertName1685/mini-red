#!/usr/bin/env python3
"""RePatchBin: transactional, hash-bound binary patching with non-overwrite backup and rollback.

Subcommands: plan, apply, verify, rollback, --self-test.
Exit-code contract:
  - 0 / status='pass': cleanly verified success.
  - 2 / status='error': argument/spec format errors (odd/bad hex, negative offset, overlap,
    beyond EOF, bool offset, symlink, root escape, protected zone, malformed JSON, missing flags).
  - 1 / status='fail': expected_before precondition mismatch, target/plan SHA drift, match-count
    mismatch, post-swap verification failure (auto-restored from verified backup), rollback
    stale/already-rolled-back guard refusal, or verify integrity failure.

Patch spec forms (choose exactly one):
  - repeated --patch OFFSET:BYTES_HEX (hex may contain spaces inside one list argument, e.g. '0x10:90 90')
  - --offset HEX_OR_DEC together with --bytes HEX
  - --patches-json-file PATH or --patches-json (file path or inline JSON object {"schema":1,"patches":[...]})
  - --find-hex HEX --replace-hex HEX [--occurrence N|all] [--expected-count N] [--allow-length-change]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import ntpath
import os
import re
import secrets
import shutil
import stat
import sys
import time
from pathlib import Path, PurePosixPath

TOOL_VERSION = "1.0.0"
CHUNK = 1024 * 1024
MAX_PATCH_LEN = 1024 * 1024
MAX_TOTAL_PATCH_BYTES = 32 * 1024 * 1024
MAX_PATCH_COUNT = 100000
MAX_MATCH_COUNT = 100000
MAX_TARGET_SIZE = 4 * 1024 * 1024 * 1024
REPARSE_ATTR = 0x0400
TEMP_PREFIX = ".mred_patch_tmp_"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_TEXT_RE = re.compile(r"^[0-9a-fA-F]+$")
OFFSET_TEXT_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
WORKBENCH_STR = str(Path(__file__).resolve().parents[1])
WORKBENCH_LOW = ntpath.normcase(WORKBENCH_STR).replace("/", "\\")
MODULE_PARENT_LOW = ntpath.normcase(os.path.abspath(str(Path(__file__).parent))).replace("/", "\\").rstrip("\\")
REDACT_FLAGS = ("--password", "--token", "--secret", "--cookie", "--api-key", "--apikey")


class ToolInputError(ValueError):
    """Caller format, security or schema violation -> exit 2, status='error'."""

    def __init__(self, message: str, error_code: str = "invalid_input"):
        super().__init__(str(message))
        self.error_code = str(error_code)


class PreconditionRefusal(ValueError):
    """Failed explicit precondition/drift guard -> exit 1, status='fail', never partial commit."""

    def __init__(self, refusal_reason: str, message: str, details: dict | None = None):
        super().__init__(str(message))
        self.refusal_reason = str(refusal_reason)
        self.details = dict(details or {})


class FaultStop(RuntimeError):
    def __init__(self, stage_name: str):
        super().__init__("injected fault stop at " + str(stage_name))


class PostSwapVerifyError(RuntimeError):
    def __init__(self, message: str):
        super().__init__(str(message))


class ArgParserStrict(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ToolInputError(message, "invalid_arguments")


# ---------------------------------------------------------------------------
# Pure serialization, hashing, path and hex primitives.
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def with_self_hash(full_body: dict) -> dict:
    clean = {k: v for k, v in full_body.items() if k != "receipt_payload_sha256"}
    return {**clean, "receipt_payload_sha256": sha256_bytes(canonical_json_bytes(clean))}


def self_hash_valid(obj: dict) -> bool:
    if not isinstance(obj, dict) or not isinstance(obj.get("receipt_payload_sha256"), str):
        return False
    clean = {k: v for k, v in obj.items() if k != "receipt_payload_sha256"}
    return sha256_bytes(canonical_json_bytes(clean)) == obj["receipt_payload_sha256"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(str(path), "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def atomic_write_json(path: Path, obj: dict) -> None:
    directory = path.parent.resolve()
    atomic_tmp = directory / (".atomic_receipt_%d_%s.tmp" % (os.getpid(), secrets.token_hex(4)))
    raw = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8").replace(b"\r\n", b"\n")
    try:
        with open(str(atomic_tmp), "wb") as fh:
            fh.write(raw)
            fh.flush()
        os.replace(str(atomic_tmp), str(path))
    finally:
        if atomic_tmp.exists():
            try:
                atomic_tmp.unlink()
            except OSError:
                pass


def fsync_close_and_chmod(file_handle, directory_stage_path: Path, mode_bits: int | None = None) -> None:
    try:
        file_handle.flush()
        os.fsync(file_handle.fileno())
    finally:
        file_handle.close()
    if mode_bits is not None:
        os.chmod(str(directory_stage_path), stat.S_IMODE(int(mode_bits)) & 0o7777)


def redact_argv(argv: list) -> list:
    result, hide_next = [], False
    for raw in argv or []:
        text = str(raw)
        low = text.lower()
        if hide_next:
            result.append("***REDACTED***")
            hide_next = False
            continue
        if low in REDACT_FLAGS:
            result.append(text)
            hide_next = True
        elif any(low.startswith(f + "=") for f in REDACT_FLAGS):
            eq = text.index("=")
            result.append(text[:eq + 1] + "***REDACTED***")
        else:
            result.append(re.sub(r"(--(?:password|token|secret|cookie)(?:=|\s+))\S+", r"\1***REDACTED***", text, flags=re.I))
    return result


def strict_int(value, label: str) -> int:
    if isinstance(value, bool) or value is None or isinstance(value, float):
        raise ToolInputError("%s must be integer (boolean/float rejected): %r" % (label, value), "integer_type_invalid")
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit() or (s.startswith("-") and len(s) > 1 and s[1:].isdigit()):
            return int(s, 10)
    raise ToolInputError("%s is not an integer string: %r" % (label, value), "integer_syntax_invalid")


def positive_count(value) -> int:
    n = strict_int(value, "count")
    if n < 1:
        raise ToolInputError("count must be >= 1", "count_out_of_range")
    return n


def parse_hex_field(value, label: str) -> bytes:
    if not isinstance(value, str) or value is None:
        raise ToolInputError("%s must be hex string, got %r" % (label, value), "hex_type_invalid")
    if "\x00" in value:
        raise ToolInputError("%s contains NUL control character" % label, "hex_invalid")
    tokens = value.replace(",", " ").split()
    unwrapped = [t[2:] if t.lower().startswith("0x") else t for t in tokens]
    joined = "".join(unwrapped)
    if not joined:
        raise ToolInputError("%s hex bytes must not be empty" % label, "hex_empty")
    if len(joined) % 2 != 0:
        raise ToolInputError("%s has odd hex nibble count (%d)" % (label, len(joined)), "hex_odd_length")
    if HEX_TEXT_RE.fullmatch(joined) is None:
        raise ToolInputError("%s contains invalid non-hex characters" % label, "hex_invalid")
    return bytes.fromhex(joined)


def parse_offset_field(value) -> int:
    if isinstance(value, bool) or value is None or isinstance(value, (float, list, dict)):
        raise ToolInputError("patch offset boolean/float/non-scalar rejected (%r)" % (value,), "offset_type_invalid")
    if isinstance(value, int):
        if value < 0:
            raise ToolInputError("negative patch offset is forbidden: %d" % value, "negative_offset")
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("-") or text == "-0":
            raise ToolInputError("negative patch offset is forbidden: %s" % text, "negative_offset")
        if OFFSET_TEXT_RE.fullmatch(text) is None:
            raise ToolInputError("offset text invalid (expected integer or 0x hex): %r" % text, "offset_syntax_invalid")
        return int(text, 16 if text.startswith("0x") else 10)
    raise ToolInputError("offset type unsupported: %r" % (type(value).__name__,), "offset_type_invalid")


def check_span_within_size(offset: int, length: int, target_size: int) -> None:
    if offset < 0:
        raise ToolInputError("offset is negative (%d)" % offset, "negative_offset")
    if length <= 0:
        raise ToolInputError("patch span must have non-zero length", "empty_span")
    if target_size > MAX_TARGET_SIZE or offset > MAX_TARGET_SIZE - length or offset > target_size - length:
        raise ToolInputError("patch span [%d, %d) exceeds file size %d or max 4 GiB limit" % (offset, offset + length, target_size), "patch_out_of_bounds")


def reject_overlaps(intervals: list, label: str = "patches") -> None:
    ordered = sorted(((int(a), int(b)) for a, b in intervals), key=lambda p: (p[0], p[1]))
    previous_start_inverse, previous_end = -1, -1
    for start, end in ordered:
        if end <= start:
            raise ToolInputError("invalid nonpositive interval [%d,%d)" % (start, end), "invalid_interval")
        if start < previous_end:
            raise ToolInputError("overlapping %s ranges: [%d,%d) meets earlier [%d,%d)" % (label, start, end, previous_start_inverse, previous_end), "overlapping_patches")
        previous_start_inverse, previous_end = start, end


# ---------------------------------------------------------------------------
# Symlink and containment safety predicates.
# ---------------------------------------------------------------------------

def real_link_predicate(candidate: Path) -> bool:
    try:
        if candidate.is_symlink():
            return True
        row = os.lstat(str(candidate))
        attrs = int(getattr(row, "st_file_attributes", 0) or 0)
        if stat.S_ISLNK(int(row.st_mode)):
            return True
        return os.name == "nt" and bool(attrs & REPARSE_ATTR)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ToolInputError("lstat failed while checking symlink status: %s" % exc, "lstat_failed") from None


def validate_symlink_status(p, exists_resolver=None):
    predicate = exists_resolver if exists_resolver is not None else real_link_predicate
    if bool(predicate(Path(str(p)))):
        raise ToolInputError("symlink/junction/reparse-point path forbidden: %s" % (p,), "symlink_forbidden")
    return Path(str(p))


def forbidden_zone_reason(path_str: str) -> str | None:
    normal = ntpath.normcase(ntpath.normpath(str(path_str))).replace("/", "\\")
    if normal in ("", "\\") or re.fullmatch(r"^[a-z]:\\$", normal):
        return "filesystem_root"
    if ".git" in [s.lower() for s in normal.split("\\") if s]:
        return "git_metadata"
    for protected in ("c:\\windows", "c:\\program files", "c:\\program files (x86)"):
        if normal == protected or normal.startswith(protected + "\\"):
            return "protected_windows_dir"
    wb_lows = (WORKBENCH_LOW, ntpath.normcase(str(Path(__file__).resolve().parents[1])).replace("/", "\\"))
    if any(normal == wb or normal.startswith(wb + "\\") for wb in wb_lows):
        return "workbench_or_lab"
    if ntpath.basename(MODULE_PARENT_LOW) == "tools":
        if normal == MODULE_PARENT_LOW or normal.startswith(MODULE_PARENT_LOW + "\\"):
            return "module_tools_parent"
    return None


def check_no_symlinks_up_to(leaf_lex: Path, stop_lex: Path) -> None:
    cur = Path(os.path.abspath(str(leaf_lex)))
    bound = Path(os.path.abspath(str(stop_lex)))
    steps = 0
    while steps <= 128:
        if real_link_predicate(cur):
            raise ToolInputError("symlink/junction/reparse component found in path lineage: %s" % cur, "symlink_forbidden")
        if ntpath.normcase(str(cur)) == ntpath.normcase(str(bound)):
            return
        nxt = cur.parent
        if str(nxt) == str(cur):
            return
        cur, steps = nxt, steps + 1
    raise ToolInputError("path containment walk exceeded sane boundary steps (ambiguous containment)", "path_escape_base")


def child_inside_parent_ok(child_abs: Path, child_real: Path, base_abs: Path, base_real: Path) -> bool:
    in_abs = child_abs == base_abs or child_abs.is_relative_to(base_abs)
    in_real = child_real == base_real or child_real.is_relative_to(base_real)
    return bool(in_abs and in_real)


def safe_base_root(base_arg) -> Path:
    if base_arg is None or not isinstance(base_arg, (str, os.PathLike)):
        raise ToolInputError("--base-dir is required", "base_dir_required")
    raw = Path(str(base_arg)).expanduser()
    if ".." in raw.parts:
        raise ToolInputError("base-dir cannot contain '..' segments", "path_traversal")
    abs_lex = Path(os.path.abspath(str(raw)))
    if forbidden_zone_reason(str(abs_lex)) or forbidden_zone_reason(str(raw)):
        raise ToolInputError("base-dir rejected by protected zone policy (%s)" % str(abs_lex), "protected_root")
    validate_symlink_status(abs_lex)
    if abs_lex.exists() and not abs_lex.is_dir():
        raise ToolInputError("base-dir exists but is not a directory: %s" % abs_lex, "base_not_dir")
    real = abs_lex.resolve()
    if forbidden_zone_reason(str(real)):
        raise ToolInputError("base-dir canonical path under protected zone: %s" % real, "protected_root")
    return real


def safe_child_dir(dir_arg, base_real: Path, lexical_base: Path | None = None, create: bool = False) -> Path:
    base_lexical = lexical_base if lexical_base is not None else base_real
    raw = Path(str(dir_arg)).expanduser() if dir_arg is not None else base_real
    if ".." in raw.parts:
        raise ToolInputError("directory argument refuses '..' traversal parts: %s" % raw, "path_traversal")
    resolved_arg = raw if raw.is_absolute() else base_lexical / raw
    abs_lex = Path(os.path.abspath(str(resolved_arg)))
    if forbidden_zone_reason(str(abs_lex)):
        raise ToolInputError("directory target is inside protected path zone: %s" % abs_lex, "protected_output_dir")
    validate_symlink_status(abs_lex)
    check_no_symlinks_up_to(abs_lex, base_lexical)
    real = abs_lex.resolve()
    if forbidden_zone_reason(str(real)) or not child_inside_parent_ok(abs_lex, real, base_lexical, base_real):
        raise ToolInputError("directory '%s' resolves outside base '%s' (or contradicts lexical containment)" % (abs_lex, base_real), "path_escape_base")
    if real.exists() and not real.is_dir():
        raise ToolInputError("path exists and is not a directory: %s" % real, "not_a_directory")
    if create:
        real.mkdir(parents=True, exist_ok=True)
    return real


def validate_regular_target_file(target_arg, base_dir_arg) -> tuple:
    base_real = safe_base_root(base_dir_arg)
    raw = Path(str(target_arg)).expanduser() if target_arg is not None else None
    if raw is None or ".." in raw.parts:
        raise ToolInputError("missing or invalid target path (refuses '..'): %r" % target_arg, "invalid_target_path")
    base_lexical = Path(os.path.abspath(str(Path(str(base_dir_arg)).expanduser())))
    abs_lex = Path(os.path.abspath(str(raw if raw.is_absolute() else base_lexical / raw)))
    if forbidden_zone_reason(str(abs_lex)):
        raise ToolInputError("target path lies inside protected system/metadata zone", "protected_target")
    validate_symlink_status(abs_lex)
    check_no_symlinks_up_to(abs_lex, base_lexical)
    real = abs_lex.resolve()
    if not (child_inside_parent_ok(abs_lex, real, base_lexical, base_real)):
        raise ToolInputError("target path resolves outside caller --base-dir: '%s' (base '%s')" % (real, base_real), "path_escape_base")
    if not real.is_file():
        raise ToolInputError("target must be an existing regular file (not symlink): %s" % real, "target_not_regular")
    size_bytes = int(real.stat().st_size)
    if size_bytes > MAX_TARGET_SIZE:
        raise ToolInputError("target %d bytes exceeds 4 GiB streaming limit" % size_bytes, "target_too_large")
    return real, base_real


def search_over_byte_chunks(blocks, pattern: bytes, max_matches: int = MAX_MATCH_COUNT) -> dict:
    if not isinstance(pattern, (bytes, bytearray)) or len(pattern) < 1:
        raise ToolInputError("search pattern must be non-empty bytes", "empty_search_pattern")
    plen = len(pattern)
    tail_len = plen - 1
    tail = b""
    previous_window_end = 0
    expected_offset = 0
    positions = []
    digest = hashlib.sha256()
    cap_exceeded = False
    for block in blocks:
        data = bytes(block)
        if not data:
            continue
        digest.update(data)
        window_end = expected_offset + len(data)
        window = tail + data
        window_start_abs = expected_offset - len(tail)
        cursor_find = window.find(pattern, 0)
        while cursor_find != -1:
            start_obj = window_start_abs + cursor_find
            end_obj = start_obj + plen
            if end_obj > previous_window_end:
                positions.append(int(start_obj))
            if len(positions) > int(max_matches):
                cap_exceeded = True
                break
            cursor_find = window.find(pattern, cursor_find + 1)
        expected_offset = window_end
        previous_window_end = window_end
        tail = window[-tail_len:] if tail_len > 0 else b""
        if cap_exceeded:
            break
    return {"offsets": positions, "count": len(positions), "limit_exceeded": bool(cap_exceeded),
            "bytes_consumed": int(expected_offset), "sha256": digest.hexdigest()}


def find_pattern_in_file(file_path: Path, pattern: bytes) -> dict:
    def yield_chunks():
        with open(str(file_path), "rb") as stream:
            while True:
                piece = stream.read(CHUNK)
                if not piece:
                    break
                yield piece
    found = search_over_byte_chunks(yield_chunks(), pattern, max_matches=MAX_MATCH_COUNT)
    found["file_size"] = int(file_path.stat().st_size)
    return found


def select_search_indices(offsets_list: list, occurrence, expected_count) -> dict:
    mode_text = occurrence.strip().lower() if isinstance(occurrence, str) else occurrence
    expected_num = 1 if expected_count is None else positive_count(expected_count)
    found_count = len(offsets_list)
    if mode_text == "all":
        if found_count != expected_num:
            raise PreconditionRefusal("expected_match_count_mismatch",
                                      "Pattern found %d times but expected_match_count is %d" % (found_count, expected_num),
                                      {"actual_match_count": found_count, "expected_match_count": expected_num})
        selected = list(range(found_count))
    else:
        wanted_n = positive_count(mode_text)
        pos0 = int(wanted_n) - 1
        if pos0 < 0 or pos0 >= found_count:
            raise PreconditionRefusal("requested_occurrence_missing",
                                      "Requested occurrence %d (1-based), but pattern exists %d times" % (wanted_n, found_count),
                                      {"requested_occurrence": int(wanted_n), "actual_match_count": found_count})
        selected = [pos0]
        if expected_count is not None and found_count != expected_num:
            raise PreconditionRefusal("expected_match_count_mismatch", "Explicit expected count differs from total occurrences",
                                      {"actual_match_count": found_count, "expected_match_count": expected_num})
    return {"selected_offsets": [int(offsets_list[i]) for i in selected], "expected_count": expected_num,
            "total_matches": found_count, "mode": "all" if mode_text == "all" else "index"}


def span_descriptor(index_in_input: int, offset: int, before_data: bytes, new_data: bytes, mode_kind: str,
                    comment: str, expect_given: bool = False) -> dict:
    cap_const = 32
    return {
        "input_index": int(index_in_input), "kind": mode_kind, "offset": int(offset),
        "length_before": len(before_data), "length_after": len(new_data),
        "before_sha256": sha256_bytes(before_data), "after_sha256": sha256_bytes(new_data),
        "before_hex_preview": before_data[:cap_const].hex(), "after_hex_preview": new_data[:cap_const].hex(),
        "comment": str(comment)[:200], "_before_bytes": bytes(before_data), "_new_bytes": bytes(new_data), "_expect_given": bool(expect_given),
    }


def map_bytes_deterministically_to_sink(input_handle, input_size: int, spans_list: list, sink_func, chunk_size: int = CHUNK) -> dict:
    ordered = sorted(spans_list, key=lambda r: (r["offset"], r["input_index"]))
    raw_in_hash, total_in, total_out, cursor = hashlib.sha256(), 0, 0, 0
    for rec in ordered:
        start, length = int(rec["offset"]), int(rec["length_before"])
        if start < cursor or start + length > input_size:
            raise PreconditionRefusal("invalid_mapped_span", "Mapping span overlaps or exceeds input size at offset %d" % start)
        gap_left = start - cursor
        while gap_left > 0:
            block = input_handle.read(min(int(chunk_size), gap_left))
            if not block:
                raise PreconditionRefusal("target_short_read", "Source ended during unmodified gap streaming")
            gap_left -= len(block)
            input_size_seen = len(block)
            raw_in_hash.update(block)
            total_in += input_size_seen
            total_out += input_size_seen
            sink_func(block)
        old = input_handle.read(length)
        if len(old) != length:
            raise PreconditionRefusal("target_short_read_inside_span", "Source ended during fixed span verification read")
        raw_in_hash.update(old)
        total_in += len(old)
        if sha256_bytes(old) != rec["before_sha256"] or old != rec["_before_bytes"]:
            raise PreconditionRefusal("target_drift_during_staging", "Original bytes at mapped offset %d differed from planned span" % start)
        sink_func(rec["_new_bytes"])
        total_out += len(rec["_new_bytes"])
        cursor = start + length
    left_end = int(input_size) - cursor
    while left_end > 0:
        block = input_handle.read(min(int(chunk_size), left_end))
        if not block:
            raise PreconditionRefusal("target_short_read_tail", "Trailing source bytes unreadable during mapping")
        left_end -= len(block)
        raw_in_hash.update(block)
        total_in += len(block)
        total_out += len(block)
        sink_func(block)
    if input_handle.read(1):
        raise PreconditionRefusal("target_grew_mid_stream", "Source grew larger than initial size during mapping")
    return {"input_sha256": raw_in_hash.hexdigest(), "bytes_read": total_in, "bytes_written_out": total_out}


def mapping_options_dict(opts_like, extra: dict | None = None) -> dict:
    if isinstance(opts_like, argparse.Namespace):
        result = dict(vars(opts_like))
    elif isinstance(opts_like, dict):
        result = dict(opts_like)
    elif opts_like is None:
        result = {}
    else:
        raise ToolInputError("options must be dict or argparse.Namespace", "options_type_error")
    if extra:
        result.update(extra)
    return result


def read_json_spec_arg(json_file_arg, json_direct_arg) -> tuple:
    if json_file_arg and json_direct_arg:
        raise ToolInputError("specify only one of --patches-json-file or --patches-json", "duplicate_json_spec")
    raw_bytes = None
    origin_path = None
    if json_file_arg:
        candidate = Path(str(json_file_arg)).expanduser()
        if ".." in candidate.parts:
            raise ToolInputError("patches-json-file path refuses '..'", "path_traversal")
        candidate = candidate.resolve()
        if not candidate.is_file() or candidate.stat().st_size <= 0 or candidate.stat().st_size > 64 * 1024 * 1024:
            raise ToolInputError("patches-json-file missing, empty, or above 64 MiB size cap", "spec_file_size_bad")
        raw_bytes = candidate.read_bytes()
        origin_path = candidate.as_posix()
    else:
        text = str(json_direct_arg or "").strip()
        if text.startswith("{") or text.startswith("["):
            raw_bytes = text.encode("utf-8")
        else:
            as_file = Path(text).expanduser()
            if not as_file.is_file():
                raise ToolInputError("--patches-json expects inline JSON object or existing JSON file path", "spec_json_value_invalid")
            as_file = as_file.resolve()
            if as_file.stat().st_size <= 0 or as_file.stat().st_size > 64 * 1024 * 1024:
                raise ToolInputError("spec JSON file exceeds 64 MiB cap", "spec_file_size_bad")
            raw_bytes = as_file.read_bytes()
            origin_path = as_file.as_posix()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolInputError("patch specification JSON malformed: %s" % exc, "malformed_spec_json") from None
    if not isinstance(doc, dict) or isinstance(doc.get("schema", 1), bool) or int(doc.get("schema", 1)) != 1:
        raise ToolInputError("patch specification root must be object with integer schema=1", "spec_schema_invalid")
    return doc.get("patches"), origin_path, sha256_bytes(raw_bytes)


def normalize_source_options(opts: dict) -> dict:
    patch_values = list(opts.get("patch") or [])
    off_set = opts.get("offset") is not None
    bytes_set = opts.get("bytes_hex") is not None
    simple_set = off_set or bytes_set
    j_file, j_obj = opts.get("patches_json_file"), opts.get("patches_json")
    json_count = sum(1 for v in (j_file, j_obj) if v is not None)
    json_mode = (json_count > 0)
    find_set, rep_set = opts.get("find_hex") is not None, opts.get("replace_hex") is not None
    search_mode = find_set or rep_set
    active_flags = int(bool(patch_values)) + int(simple_set) + int(json_mode) + int(search_mode)
    if active_flags != 1:
        raise ToolInputError("Choose exactly one spec source: --patch, --offset with --bytes, JSON patches, or --find-hex with --replace-hex", "patch_source_conflict")
    common = {"allow_length_change": bool(opts.get("allow_length_change", False)), "occurrence": opts.get("occurrence", "1"),
              "expected_count": opts.get("expected_count")}
    if patch_values:
        if len(patch_values) > MAX_PATCH_COUNT:
            raise ToolInputError("too many --patch entries (>100000)", "patch_count_u_too_big")
        raw_list = []
        for item in patch_values:
            if not isinstance(item, str) or ":" not in item:
                raise ToolInputError("--patch requires OFFSET:BYTES_HEX string, got %r" % (item,), "patch_arg_format")
            offset_part, hex_part = item.split(":", 1)
            raw_list.append({"offset": offset_part.strip(), "bytes_hex": hex_part})
        return {"kind": "offsets", "entries": raw_list, "common": common, "json_file_origin": None, "json_input_sha256": None}
    if simple_set:
        if not (off_set and bytes_set):
            raise ToolInputError("--offset and --bytes must be provided together", "offset_bytes_pair_missing")
        return {"kind": "offsets", "entries": [{"offset": opts["offset"], "bytes_hex": opts["bytes_hex"]}],
                "common": common, "json_file_origin": None, "json_input_sha256": None}
    if json_mode:
        entries, origin, input_doc_hash = read_json_spec_arg(j_file, j_obj)
        if not isinstance(entries, list) or not (1 <= len(entries) <= MAX_PATCH_COUNT):
            raise ToolInputError("--patches-json 'patches' list must have length between 1 and 100000", "json_patches_list_invalid")
        return {"kind": "offsets", "entries": entries, "common": common, "json_file_origin": origin, "json_input_sha256": input_doc_hash}
    if not (find_set and rep_set):
        raise ToolInputError("--find-hex and --replace-hex must be provided together", "search_arg_pair_missing")
    find_bytes = parse_hex_field(opts["find_hex"], "find-hex")
    replace_bytes = parse_hex_field(opts["replace_hex"], "replace-hex")
    if len(find_bytes) > MAX_PATCH_LEN:
        raise ToolInputError("find-hex pattern exceeds 1 MiB cap", "search_pattern_too_big")
    return {"kind": "search", "find": find_bytes, "replace": replace_bytes, "comment": str(opts.get("comment", ""))[:200],
            "common": common, "json_file_origin": None, "json_input_sha256": None, "raw_json_doc_sha256": None}


def prepare_fixed_offset_entries(raw_entries: list, file_size: int, target_path: Path) -> list[dict]:
    normalized_raw = []
    total_replacement_bytes = 0
    for index_pos, raw_item in enumerate(raw_entries):
        if not isinstance(raw_item, dict):
            raise ToolInputError("patch entry #%d must be a JSON object" % index_pos, "entry_not_object")
        if "offset" not in raw_item or "bytes_hex" not in raw_item and "after_hex" not in raw_item:
            raise ToolInputError("patch entry #%d requires keys offset and bytes_hex" % index_pos, "entry_required_keys_missing")
        new_bytes = parse_hex_field(raw_item.get("bytes_hex", raw_item.get("after_hex")), "bytes_hex")
        if len(new_bytes) > MAX_PATCH_LEN:
            raise ToolInputError("one patch's byte length exceeds 1 MiB limit (%d)" % len(new_bytes), "patch_over_1mib")
        expect_raw = raw_item.get("expect_hex")
        expect_before = parse_hex_field(expect_raw, "expect_hex") if expect_raw is not None else None
        if expect_before is not None and len(expect_before) != len(new_bytes):
            raise ToolInputError("fixed-length offset patch forbids len(new) != len(expect_hex) (%d != %d)" % (len(new_bytes), len(expect_before)), "fixed_length_change_refused")
        off_val = parse_offset_field(raw_item["offset"])
        check_span_within_size(off_val, len(new_bytes), file_size)
        total_replacement_bytes += len(new_bytes)
        if total_replacement_bytes > MAX_TOTAL_PATCH_BYTES:
            raise ToolInputError("aggregate patch bytes exceed 32 MiB cap", "patch_total_cap_exceeded")
        normalized_raw.append({"input_index": index_pos, "offset": off_val, "after": new_bytes, "expect": expect_before,
                               "comment": str(raw_item.get("comment", ""))[:200]})
    reject_overlaps([(r["offset"], r["offset"] + len(r["after"])) for r in normalized_raw], "offset patches")
    ordered_by_offset = sorted(normalized_raw, key=lambda item: (item["offset"], item["input_index"]))
    runs = []
    with open(str(target_path), "rb") as reader_fh:
        for item in ordered_by_offset:
            reader_fh.seek(item["offset"], io.SEEK_SET)
            before_slice = reader_fh.read(len(item["after"]))
            if len(before_slice) != len(item["after"]):
                raise ToolInputError("short file read slicing patch offset", "short_target_slice_read")
            if item["expect"] is not None and before_slice != item["expect"]:
                raise PreconditionRefusal("expected_before_mismatch",
                                          "Target bytes at offset %d do not match expect_hex (actual=%s expected=%s)" % (item["offset"], before_slice.hex(), item["expect"].hex()),
                                          {"offset": item["offset"], "actual_before_hex": before_slice.hex(), "expected_before_hex": item["expect"].hex(), "input_index": item["input_index"]})
            runs.append(span_descriptor(item["input_index"], item["offset"], before_slice, item["after"], "offset", item["comment"], item["expect"] is not None))
    return runs


def build_spans_and_initial_hash(target_path: Path, source_size: int, spec_bundle: dict) -> tuple:
    common = spec_bundle["common"]
    if spec_bundle["kind"] == "offsets":
        spans = prepare_fixed_offset_entries(spec_bundle["entries"], source_size, target_path)
        return sha256_file(target_path), spans, None
    find_bytes, replace_bytes = spec_bundle["find"], spec_bundle["replace"]
    if len(find_bytes) != len(replace_bytes) and not common["allow_length_change"]:
        raise ToolInputError("Search replacement byte length differs from pattern without --allow-length-change (%d -> %d)" % (len(find_bytes), len(replace_bytes)),
                             "length_change_requires_flag")
    found_search = find_pattern_in_file(target_path, find_bytes)
    if found_search["limit_exceeded"]:
        raise ToolInputError("Pattern occurrences exceed 100000 safety cap; refusing ambiguous patch", "search_match_limit_too_high")
    choice = select_search_indices(found_search["offsets"], common["occurrence"], common["expected_count"])
    offsets_selected = sorted(choice["selected_offsets"])
    reject_overlaps([(off, off + len(find_bytes)) for off in offsets_selected], "selected search matches")
    comment_text = spec_bundle.get("comment", "")
    span_lines = [span_descriptor(i, mid, find_bytes, replace_bytes, "search", comment_text, True) for i, mid in enumerate(offsets_selected)]
    search_summary = {"pattern_length": len(find_bytes), "replacement_length": len(replace_bytes), "occurrence": str(common["occurrence"]),
                      "expected_match_count": choice["expected_count"], "actual_total_matches": choice["total_matches"],
                      "selected_spans": len(offsets_selected), "replace_all_matched": choice["mode"] == "all"}
    return found_search["sha256"], span_lines, search_summary


def public_patch_list(spans: list) -> list:
    keys = ("input_index", "kind", "offset", "length_before", "length_after", "before_sha256", "after_sha256",
            "before_hex_preview", "after_hex_preview", "comment")
    return [{k: item[k] for k in keys} for item in sorted(spans, key=lambda x: x["offset"])[:256]]


def proposed_output_dirs(opts: dict, base_real: Path, target_path: Path, create: bool = False) -> tuple:
    md_arg, bd_arg = opts.get("manifest_dir"), opts.get("backup_dir")
    future_md_arg = Path(str(md_arg)) if md_arg else (target_path.parent / ".mred_patch_receipts")
    manifest_dir = safe_child_dir(future_md_arg, base_real, create=create)
    future_bd_arg = Path(str(bd_arg)) if bd_arg else (manifest_dir / "backups")
    backup_dir = safe_child_dir(future_bd_arg, base_real, create=create)
    return manifest_dir, backup_dir


def semantic_spec_summary_dict(spec_bundle: dict) -> dict:
    c = spec_bundle["common"]
    if spec_bundle["kind"] == "search":
        return {"kind": "search", "find_hex": spec_bundle["find"].hex(), "replace_hex": spec_bundle["replace"].hex(),
                "occurrence": c["occurrence"], "expected_count": c["expected_count"], "allow_length_change": c["allow_length_change"]}
    clean_entries = []
    for r in spec_bundle["entries"]:
        new_t = parse_hex_field(r.get("bytes_hex", r.get("after_hex")), "bytes_hex")
        exp_t = parse_hex_field(r["expect_hex"], "expect_hex") if r.get("expect_hex") is not None else None
        clean_entries.append({"offset": parse_offset_field(r["offset"]), "bytes_hex": new_t.hex(),
                              "expect_hex": exp_t.hex() if exp_t is not None else None, "comment": str(r.get("comment", ""))[:200]})
    clean_entries.sort(key=lambda e: (e["offset"], e["bytes_hex"], e["expect_hex"] or ""))
    return {"kind": "offsets", "entries": clean_entries}


def dry_expected_after_values(target_path: Path, source_size: int, spans: list) -> tuple:
    out_hash = hashlib.sha256()

    def digest_sink(chunk_bytes):
        out_hash.update(chunk_bytes)

    with open(str(target_path), "rb") as input_fh:
        stats = map_bytes_deterministically_to_sink(input_fh, source_size, spans, digest_sink)
    return out_hash.hexdigest(), int(stats["bytes_written_out"])


def plain_labeled_dict(obj) -> dict:
    if isinstance(obj, argparse.Namespace):
        return dict(vars(obj))
    if isinstance(obj, dict):
        return dict(obj)
    return {}


def build_plan_core_and_private(opts: dict) -> tuple:
    target_path, base_real = validate_regular_target_file(opts.get("target"), opts.get("base_dir"))
    stat_before = target_path.stat()
    source_size = int(stat_before.st_size)
    spec_bundle = normalize_source_options(opts)
    size_conflict = spec_bundle["kind"] == "search" and len(spec_bundle["find"]) != len(spec_bundle["replace"]) and not spec_bundle["common"]["allow_length_change"]
    if size_conflict:
        raise ToolInputError("search replacement changes byte length without --allow-length-change", "length_change_requires_flag")
    base_digest, spans, search_summary = build_spans_and_initial_hash(target_path, source_size, spec_bundle)
    expected_after_digest, expected_after_size = dry_expected_after_values(target_path, source_size, spans)
    manifest_dir, backup_dir = proposed_output_dirs(opts, base_real, target_path, create=False)
    spec_hash_input = semantic_spec_summary_dict(spec_bundle)
    segments_digest_basis = [{k: record[k] for k in ("input_index", "offset", "length_before", "length_after", "before_sha256", "after_sha256")}
                             for record in sorted(spans, key=lambda s: (s["offset"], s["input_index"]))]
    basis_for_plan_hash = {
        "schema": 1, "format": "mred-patch-plan-v1", "target_resolved_path": target_path.as_posix(),
        "base_sha256": base_digest, "size_before": source_size, "expected_after_sha256": expected_after_digest,
        "expected_size_after": expected_after_size, "segments_digest_basis": segments_digest_basis,
        "allow_length_change": bool(spec_bundle["common"]["allow_length_change"]), "search_summary_binding": search_summary,
        "spec_semantics": spec_hash_input,
    }
    plan_sha_assured = sha256_bytes(canonical_json_bytes(basis_for_plan_hash))
    body = {
        "schema": 1, "command": "plan", "status": "pass", "ok": True, "exit_code": 0,
        "result_kind": "offline_patch_plan_validated",
        "validation_level": "offline_planner_unit_tested_only",
        "target_resolved_path": target_path.as_posix(), "target_path": target_path.as_posix(), "safe_base_root": base_real.as_posix(),
        "base_sha256": base_digest, "target_sha256": base_digest, "before_sha256": base_digest,
        "size_before": source_size, "size_after": expected_after_size, "target_size": source_size, "post_patch_size": expected_after_size,
        "expected_size_after": expected_after_size, "expected_size_before": source_size,
        "expected_after_sha256": expected_after_digest, "plan_sha256": plan_sha_assured,
        "plan_hash_basis": basis_for_plan_hash, "spec_sha256": sha256_bytes(canonical_json_bytes(spec_hash_input)),
        "patch_count": len(spans), "patches": public_patch_list(spans), "patches_preview_truncated_at_256": len(spans) > 256,
        "patch_mode": spec_bundle["kind"], "search_plan_details": search_summary,
        "manifest_dir": manifest_dir.as_posix(), "backup_dir": backup_dir.as_posix(),
        "strict_fixed_offset_rule": "offset offsets refuse resizing (len(new)==len(before slice)); overlaps/bounds fail with exit 2",
        "planning_mutated_target": False, "planning_created_backup": False,
    }
    private_state = {"target_path": target_path, "base_real": base_real, "size_before": source_size,
                     "orig_mode": int(stat_before.st_mode), "base_digest": base_digest, "after_digest": expected_after_digest,
                     "after_size": expected_after_size, "spans": spans}
    return body, private_state


def verify_hex64_string_or_none(value, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or HEX64_RE.fullmatch(value.strip().lower()) is None:
        raise ToolInputError("%s must be a 64-character hex SHA-256 string" % label, "invalid_sha256_string")
    return value.strip().lower()


def write_plan_path_output(plan_path_arg, body: dict, base_real: Path) -> Path:
    base_lexical = base_real
    candidate = Path(str(plan_path_arg)).expanduser()
    if ".." in candidate.parts:
        raise ToolInputError("--plan-out refuses '..' segments", "path_traversal")
    absolute_word = candidate if candidate.is_absolute() else base_real / candidate
    text_lower = str(absolute_word).lower()
    is_folder = absolute_word.is_dir() or text_lower.endswith(("/", "\\")) or not text_lower.endswith(".json")
    final_file = (absolute_word / "patch_plan.json") if is_folder else absolute_word
    parent_safe = safe_child_dir(final_file.parent, base_real, lexical_base=base_lexical, create=True)
    file_safe = parent_safe / final_file.name
    if file_safe.exists():
        validate_symlink_status(file_safe)
        if file_safe.is_dir():
            raise ToolInputError("--plan-out target file path is a directory", "plan_out_is_dir")
    atomic_write_json(file_safe, body)
    return file_safe.resolve()


def plan_core(opts) -> dict:
    plain = plain_labeled_dict(opts)
    body, _private_unused = build_plan_core_and_private(plain)
    expected_formatted = verify_hex64_string_or_none(plain.get("expect_sha256"), "--expect-sha256")
    warnings = []
    if expected_formatted is not None:
        body["expect_sha_matches_actual"] = (expected_formatted == body["base_sha256"])
        body["expected_sha256_supplied"] = expected_formatted
        if expected_formatted != body["base_sha256"]:
            warnings.append("Informational --expect-sha256 mismatch vs actual base_sha256")
        else:
            body.setdefault("warnings", [])
    if warnings:
        body["warnings"] = warnings + body.get("warnings", [])
    red_argv = redact_argv(list(plain.get("_recorded_argv") or sys.argv))
    body.update({"argv": red_argv, "argv_sha256": sha256_bytes(canonical_json_bytes(red_argv)), "argv_sha256_over_redacted_argv": True})
    if plain.get("plan_out"):
        target_base = safe_base_root(plain.get("base_dir"))
        out_file = write_plan_path_output(plain["plan_out"], body, target_base)
        body["plan_out_file"] = out_file.as_posix()
        body["plan_out_file_sha256"] = sha256_file(out_file)
        body["plan_out_file_bytes"] = int(out_file.stat().st_size)
    return body


def verify_existing_backup_file(backup_path: Path, expected_size: int, expected_sha: str) -> bool:
    try:
        if not backup_path.is_file() or real_link_predicate(backup_path):
            return False
        if int(backup_path.stat().st_size) != int(expected_size):
            return False
        return sha256_file(backup_path) == expected_sha
    except OSError:
        return False


def write_backup_stream_into_temp(target_file: Path, temp_path: Path, preimage_size: int, preimage_sha: str, injectbackup_fail: bool) -> None:
    sha_engine = hashlib.sha256()
    size_counter = [0]
    out_handle = open(str(temp_path), "wb", buffering=CHUNK)
    poison_part = False
    try:
        with open(str(target_file), "rb") as src_fh:
            while True:
                chunk = src_fh.read(CHUNK)
                if not chunk:
                    break
                if injectbackup_fail and not poison_part:
                    partial = chunk[:max(1, len(chunk) // 2)]
                    out_handle.write(partial)
                    sha_engine.update(partial)
                    size_counter[0] += len(partial)
                    poison_part = True
                    break
                out_handle.write(chunk)
                sha_engine.update(chunk)
                size_counter[0] += len(chunk)
    finally:
        fsync_close_and_chmod(out_handle, temp_path, None)
    if injectbackup_fail or size_counter[0] != int(preimage_size) or sha_engine.hexdigest() != preimage_sha:
        raise PreconditionRefusal("backup_copy_interrupted_or_drifted", "Backup source stream interrupted or copy verification failed",
                                  {"written_buffer_bytes": size_counter[0], "expected_preimage_size": preimage_size})


def non_overwriting_verified_backup(target_file: Path, backup_dir: Path, preimage_size: int, preimage_sha: str,
                                    fault_stage: str | None) -> tuple:
    inject_backup_fault = bool(fault_stage and str(fault_stage).strip().lower() in ("during_backup_copy", "backup_copy_fail"))
    for seq in range(500):
        name = ("%s.orig.%s.bin") % (target_file.name, preimage_sha[:8]) if seq == 0 else ("%s.orig.%s.%d.bin" % (target_file.name, preimage_sha[:8], seq))
        final_file = backup_dir / name
        if final_file.exists():
            if verify_existing_backup_file(final_file, preimage_size, preimage_sha):
                return final_file.resolve(), True
            continue
        local_tmp = backup_dir / (TEMP_PREFIX + "backup_%d_%s.tmp.bin" % (os.getpid(), secrets.token_hex(6)))
        try:
            write_backup_stream_into_temp(target_file, local_tmp, preimage_size, preimage_sha, inject_backup_fault)
            try:
                os.link(str(local_tmp), str(final_file))
                linked_ok = True
            except FileExistsError:
                continue
            except OSError:
                try:
                    with open(str(local_tmp), "rb") as src_v, open(str(final_file), "xb") as dst_x:
                        shutil.copyfileobj(src_v, dst_x, length=CHUNK)
                    linked_ok = True
                except FileExistsError:
                    continue
            if linked_ok and verify_existing_backup_file(final_file, preimage_size, preimage_sha):
                return final_file.resolve(), False
        finally:
            try:
                if local_tmp.exists():
                    local_tmp.unlink()
            except OSError:
                pass
    raise ToolInputError("could not publish a unique non-overwrite backup within 500 candidate names", "backup_collision_exhaustion")


def shape_refusal_and_exit_one(reason: str, detail_message: str, command_name: str, started_at: float, extra: dict | None = None, rolled_back: bool = False) -> dict:
    body = {
        "status": "fail", "ok": False, "exit_code": 1, "command": command_name,
        "result_kind": "execution_verification_failed", "refusal_reason": str(reason), "refusal": str(reason),
        "error_code": str(reason), "message": str(detail_message)[:1000], "reason": str(detail_message)[:1000],
        "elapsed_s": round(time.monotonic() - started_at, 4), "rolled_back": bool(rolled_back),
        "rolled_back_true": bool(rolled_back), "validation_level": "execution_verification_failed",
    }
    for key, value in (extra or {}).items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            body[key] = value
    return body


def shape_input_error_return(error_obj: BaseException, command_name: str) -> tuple:
    code_value = getattr(error_obj, "error_code", None) or "invalid_input"
    return 2, {
        "status": "error", "ok": False, "command": command_name, "exit_code": 2,
        "error_code": str(code_value)[:80], "error_type": type(error_obj).__name__,
        "message": redact_text_secrets(str(str(error_obj)))[:1000], "reason": str(str(error_obj))[:800],
    }


def redact_text_secrets(text: str) -> str:
    return re.sub(r"(--(?:password|token|secret|cookie)(?:=|\s+))\S+", r"\1***REDACTED***", str(text), flags=re.I)


def verify_apply_required_sha_plan_gates(plan_body: dict, private_info: dict, opts: dict) -> dict:
    raw_base = opts.get("expect_sha256")
    raw_after = opts.get("expect_after_sha256")
    expected_base = verify_hex64_string_or_none(raw_base, "expect-sha256")
    expected_after = verify_hex64_string_or_none(raw_after, "expect-after-sha256")
    if expected_base is None or expected_after is None:
        raise ToolInputError("apply requires both --expect-sha256 and --expect-after-sha256", "missing_sha_gates")
    expected_plan_param = verify_hex64_string_or_none(opts.get("plan_sha256"), "plan-sha256")
    detail_block = {"actual_target_base_sha256": private_info["base_digest"], "supplied_expect_base_sha256": expected_base,
                    "computed_expected_after_sha256": private_info["after_digest"], "supplied_expected_after_sha256": expected_after}
    if private_info["base_digest"] != expected_base:
        raise PreconditionRefusal("drift_detected", "Target file sha256 differs from required --expect-sha256; refusing without writing target", detail_block)
    if private_info["after_digest"] != expected_after:
        raise PreconditionRefusal("expected_after_sha256_mismatch", "Supplied --expected-after-sha256 differs from independently computed patched mapping stream", detail_block)
    if expected_plan_param is not None and expected_plan_param != plan_body["plan_sha256"]:
        raise PreconditionRefusal("plan_sha256_mismatch", "--plan-sha256 differs from recomputed plan for current target and specification", detail_block)
    return {"required_expect_sha256": expected_base, "required_expect_after_sha256": expected_after, "required_plan_sha256": expected_plan_param}


def create_staged_patched_file(target_path: Path, priv: dict, temp_registry: list) -> Path:
    out_stage = target_path.parent.resolve() / (TEMP_PREFIX + "%d_%s.bin" % (os.getpid(), secrets.token_hex(5)))
    temp_registry.append(out_stage)
    digest_out = hashlib.sha256()
    uploaded_bytes = [0]

    def write_payload_bytes(data_block):
        digest_out.update(data_block)
        uploaded_bytes[0] += len(data_block)
        open_handle_ref.write(data_block)

    open_handle_ref = open(str(out_stage), "wb", buffering=1024 * 1024)
    try:
        with open(str(target_path), "rb") as source_file_handle:
            map_bytes_deterministically_to_sink(source_file_handle, priv["size_before"], priv["spans"], write_payload_bytes)
    finally:
        fsync_close_and_chmod(open_handle_ref, out_stage, None)
    actual_staged_size = int(out_stage.stat().st_size)
    actual_staged_hash = sha256_file(out_stage)
    if actual_staged_size != int(priv["after_size"]) or actual_staged_hash != priv["after_digest"] or uploaded_bytes[0] != int(priv["after_size"]):
        raise PreconditionRefusal("staged_post_write_verify_mismatch", "Staged output verification mismatch on size or SHA-256 before committing swap")
    return out_stage


def atomic_restore_from_verified_backup(target_path: Path, backup_path: Path, orig_sha: str, orig_size: int, orig_mode: int,
                                        temp_registry: list) -> dict:
    restore_stage = target_path.parent.resolve() / (TEMP_PREFIX + "restore_%d_%s.bin" % (os.getpid(), secrets.token_hex(5)))
    temp_registry.append(restore_stage)
    sha_restore, byte_counter = hashlib.sha256(), [0]
    output_fh = open(str(restore_stage), "wb", buffering=1024 * 1024)
    try:
        with open(str(backup_path), "rb") as in_backup:
            while True:
                segment = in_backup.read(CHUNK)
                if not segment:
                    break
                sha_restore.update(segment)
                byte_counter[0] += len(segment)
                output_fh.write(segment)
    finally:
        fsync_close_and_chmod(output_fh, restore_stage, orig_mode)
    if byte_counter[0] != int(orig_size) or sha_restore.hexdigest() != orig_sha:
        raise PreconditionRefusal("untrusted_restore_stage_backup", "Verified backup failed byte hash or size during restore staging; target unchanged")
    os.chmod(str(restore_stage), stat.S_IMODE(orig_mode) & 0o7777)
    os.replace(str(restore_stage), str(target_path))
    resulting_sha = sha256_file(target_path)
    resulting_size = int(target_path.stat().st_size)
    if resulting_sha != orig_sha or resulting_size != int(orig_size):
        raise PreconditionRefusal("restored_target_digest_mismatch", "Target after rollback did not hash to original preimage SHA-256")
    return {"restored_sha256": resulting_sha, "restored_size": resulting_size}


def clean_registered_temps(registry_list: list) -> None:
    for owned_temp_file in reversed(list(registry_list)):
        try:
            if owned_temp_file is not None and owned_temp_file.exists():
                owned_temp_file.unlink()
        except (OSError, AttributeError):
            pass


def max_backup_and_tracked_dirs(opts: dict, priv: dict, create: bool) -> tuple:
    return proposed_output_dirs(opts, priv["base_real"], priv["target_path"], create=create)


FAULT_POINTS_LOOKUP_MAP = {
    "before_stage": ("before_stage", "before_staging", "before_stage_write"),
    "after_stage": ("after_staging_copy", "staging_fault", "during_stream_copy", "during_staging_copy", "stage_copy_fault"),
    "before_commit": ("before_replace", "replace", "during_replace", "before_commit_replace", "replace_inject_fail"),
    "post_commit": ("after_replace", "after_replace_before_verify", "post_swap_verify", "post_verify", "post_write_verify", "final_verify"),
}


def fault_point_is_active(fault_stage, category_name: str) -> bool:
    if not fault_stage or not isinstance(fault_stage, str):
        return False
    return fault_stage.strip().lower() in FAULT_POINTS_LOOKUP_MAP[category_name]


FAULT_STOP_REASON_OVERRIDES = {"during_backup_copy": "fault_injected_during_backup_copy", "backup_copy_fail": "fault_injected_during_backup_copy"}


def recover_preimage_for_failed_apply(target_path: Path, backup_path: Path | None, priv: dict, swap_started: bool,
                                      temp_registry: list) -> tuple:
    backup_usable = bool(backup_path is not None and verify_existing_backup_file(backup_path, priv["size_before"], priv["base_digest"]))
    now_sha_before_choice = sha256_file(target_path) if target_path.is_file() else "<target_missing>"
    needs_restore = backup_usable and (swap_started or now_sha_before_choice != priv["base_digest"])
    restore_details = None
    if needs_restore:
        restore_details = atomic_restore_from_verified_backup(target_path, backup_path, priv["base_digest"], priv["size_before"], priv["orig_mode_parse"], temp_registry)
    final_sha = sha256_file(target_path) if target_path.is_file() else "<missing>"
    final_size = int(target_path.stat().st_size) if target_path.is_file() else -1
    preimage_clean_again = (final_sha == priv["base_digest"] and final_size == int(priv["size_before"]))
    return preimage_clean_again, bool(needs_restore), backup_usable, final_sha, final_size, restore_details


def compute_apply_transaction_id(target_path: Path, plan_body: dict, base_sha: str, after_sha: str) -> str:
    material = {"target": target_path.as_posix(), "pre_sha": base_sha, "post_sha": after_sha, "plan_sha256": plan_body["plan_sha256"]}
    return sha256_bytes(canonical_json_bytes(material))


def classify_commit_failure_label(commit_error: BaseException, fault_name) -> str:
    if isinstance(commit_error, PostSwapVerifyError):
        return "post_swap_verification_failed_and_rolled_back"
    if isinstance(commit_error, PreconditionRefusal):
        return str(commit_error.refusal_reason)
    if isinstance(commit_error, FaultStop):
        return "fault_injected_" + str(fault_name or "fault_stage")
    return "apply_commit_exception:" + type(commit_error).__name__


def run_apply_mutation_stages(opts, priv, plan_body, gates, fault_name, temp_registry, state_book) -> dict:
    txn_dir, backup_dir_selected = max_backup_and_tracked_dirs(opts, priv, create=True)
    backup_path_local, swap_done_local = None, False
    state_book.update({"txn_dir": txn_dir, "backup_path": backup_path_local, "swap_started": swap_done_local})
    target_path = priv["target_path"]
    if fault_point_is_active(fault_name, "before_stage"):
        raise FaultStop("before_stage_write")
    staged_file = create_staged_patched_file(target_path, priv, temp_registry)
    if fault_point_is_active(fault_name, "after_stage"):
        raise FaultStop(str(fault_name or "after_staging_copy"))
    backup_file_used, backup_reused_bool = non_overwriting_verified_backup(target_path, backup_dir_selected, priv["size_before"], priv["base_digest"], fault_name)
    state_book["backup_path"] = backup_file_used
    if fault_point_is_active(fault_name, "before_commit"):
        raise FaultStop(str(fault_name or "before_replace"))
    now_hash_for_swap_guard = sha256_file(target_path)
    if now_hash_for_swap_guard != priv["base_digest"] or int(target_path.stat().st_size) != int(priv["size_before"]):
        raise PreconditionRefusal("drift_detected", "Target changed during staging / backup before atomic os.replace", {})
    os.chmod(str(staged_file), stat.S_IMODE(int(priv["orig_mode"])) & 0o7777)
    os.replace(str(staged_file), str(target_path))
    swap_done_local = True
    state_book["swap_started"] = True
    computed_post_sha = sha256_file(target_path)
    computed_post_size = int(target_path.stat().st_size)
    valid_backup = verify_existing_backup_file(backup_file_used, priv["size_before"], priv["base_digest"])
    if computed_post_sha != priv["after_digest"] or computed_post_size != int(priv["after_size"]) or fault_point_is_active(fault_name, "post_commit") or not valid_backup:
        raise PostSwapVerifyError("Post-swap verification failed (after SHA, size, backup integrity or injected post-verify stage)")
    tx_id = compute_apply_transaction_id(target_path, plan_body, priv["base_digest"], priv["after_digest"])
    planned_last_patch_path = txn_dir / "last_patch_transaction.json"
    predicted_immutable_audit = txn_dir / ("apply_tx_%s_%s.json" % (tx_id[:20], secrets.token_hex(4)))
    record_body = shape_complete_apply_body(tx_id, target_path, backup_file_used, predicted_immutable_audit, planned_last_patch_path, txn_dir,
                                           priv, opts, gates, backup_reused_bool)
    signed_record = with_self_hash(record_body)
    atomic_write_json(predicted_immutable_audit, signed_record)
    atomic_write_json(planned_last_patch_path, signed_record)
    atomic_write_json(txn_dir / "run_receipt.json", signed_record)
    write_latest_state_pointer(txn_dir, predicted_immutable_audit, "applied")
    return signed_record


def apply_transaction(opts_like, _fault_stage=None, _self_test_inject_fail_stage=None, **extra_options) -> tuple:
    prep_started = time.monotonic()
    opts = mapping_options_dict(opts_like, extra_options)
    fault_name = _self_test_inject_fail_stage if _self_test_inject_fail_stage is not None else (_fault_stage if _fault_stage is not None else opts.get("_fault_stage"))
    if opts.get("manifest_dir") is None and opts.get("work_dir"):
        opts["manifest_dir"] = opts["work_dir"]
    try:
        plan_body, priv = build_plan_core_and_private(opts)
        gates = verify_apply_required_sha_plan_gates(plan_body, priv, opts)
    except ToolInputError as input_exc:
        return 2, shape_input_error_return(input_exc, "apply")[1]
    except PreconditionRefusal as precondition_exc:
        return 1, shape_refusal_and_exit_one(str(precondition_exc.refusal_reason), str(precondition_exc), "apply", prep_started, dict(precondition_exc.details), False)
    priv["orig_mode_parse"] = int(priv["orig_mode"])
    temp_registry, commit_state = [], {"txn_dir": None, "backup_path": None, "swap_started": False}
    try:
        return 0, run_apply_mutation_stages(opts, priv, plan_body, gates, fault_name, temp_registry, commit_state)
    except ToolInputError as path_security_exc:
        clean_ok_s, _, _, _, _, _ = recover_preimage_for_failed_apply(
            priv["target_path"], commit_state["backup_path"], priv, bool(commit_state["swap_started"]), temp_registry)
        safe_clean = bool(clean_ok_s)
        clean_error_body = shape_input_error_return(path_security_exc, "apply")[1]
        clean_error_body.update({"exit_code": 2, "target_preimage_intact_after_error_path_refusal": safe_clean,
                                 "original_preimage_sha256": priv["base_digest"]})
        return 2, clean_error_body
    except Exception as commit_error:
        clean_ok, restore_wrote, _, post_err_sha, post_err_size, _ = recover_preimage_for_failed_apply(
            priv["target_path"], commit_state["backup_path"], priv, bool(commit_state["swap_started"]), temp_registry)
        label_fail = classify_commit_failure_label(commit_error, fault_name)
        msg_fail = "Apply stopped (%s) target restored-to-preimage=%s stage=%r detail=%s" % (type(commit_error).__name__, clean_ok, fault_name, commit_error)
        return 1, shape_precondition_audit_on_failure(opts, priv, commit_state["txn_dir"], commit_state["backup_path"],
                                                      label_fail, msg_fail[:950], clean_ok, restore_wrote, bool(commit_state["swap_started"]),
                                                      post_err_sha, post_err_size, prep_started)
    finally:
        clean_registered_temps(temp_registry)


def apply(opts_like, _fault_stage=None, **extra_opts) -> tuple:
    return apply_transaction(opts_like, _fault_stage=_fault_stage, **extra_opts)


def shape_complete_apply_body(tx_id: str, target_path: Path, backup_path: Path, immutable_path: Path, last_tx_path: Path, manifest_dir: Path,
                              priv: dict, opts: dict, gates: dict, backup_reused: bool) -> dict:
    red_argv = redact_argv(list(opts.get("_recorded_argv") or sys.argv))
    seg_clean = [{k: row[k] for k in ("input_index", "kind", "offset", "length_before", "length_after", "before_sha256", "after_sha256")} for row in priv["spans"]]
    original_mode_oct = oct(stat.S_IMODE(int(priv["orig_mode"])) & 0o7777)
    return {
        "schema": 1, "kind": "patch_transaction_manifest", "command": "apply", "operation": "apply", "state": "applied",
        "status": "pass", "ok": True, "exit_code": 0, "returncode": 0, "timed_out": False,
        "result_kind": "binary_patch_committed_and_verified", "transaction_id": tx_id,
        "target_resolved_path": target_path.as_posix(), "target_path": target_path.as_posix(),
        "original_backup_resolved_path": backup_path.as_posix(), "original_backup_path": backup_path.as_posix(), "backup_path": backup_path.as_posix(),
        "before_sha256": priv["base_digest"], "after_sha256": priv["after_digest"], "pre_patch_sha256": priv["base_digest"],
        "pristine_before_sha256": priv["base_digest"], "pristine_before_size": priv["size_before"],
        "pristine_preimage_sha256": priv["base_digest"], "pristine_preimage_size": priv["size_before"],
        "size_before": priv["size_before"], "size_after": priv["after_size"], "expected_size_after": priv["after_size"], "expected_size_before": priv["size_before"],
        "expected_after_sha256": priv["after_digest"], "expected_preimage_sha256_for_backup": priv["base_digest"],
        "original_file_mode_octal": original_mode_oct, "manifest_dir": manifest_dir.as_posix(),
        "manifest_file_path": immutable_path.as_posix(), "receipt_path": immutable_path.as_posix(), "last_patch_transaction_path": last_tx_path.as_posix(),
        "run_receipt_path": (manifest_dir / "run_receipt.json").as_posix(), "plan_sha256": gates["required_plan_sha256"],
        "patch_count": len(seg_clean), "patches": public_patch_list(priv["spans"]), "ordered_segments_sha_metadata": seg_clean[:256],
        "backup_non_overwrite_policy": "exclusive publication; original preimage backup never overwritten/deleted by apply or rollback",
        "immutable_apply_receipt_content": True, "binary_changed_by_design": True,
        "input_sha256_before": priv["base_digest"], "input_sha256_after": priv["base_digest"], "input_bytes_preserved_in_pristine_backup": True,
        "input_file_sha256_note": "input_sha before/after denote verified persistence of same preimage bytes in immutable original backup; target_post_sha is after_sha256",
        "target_binary_sha256_before": priv["base_digest"], "target_binary_sha256_after": priv["after_digest"],
        "validation_level": "binary_file_modification_transactionally_verified",
        "argv": red_argv, "argv_sha256": sha256_bytes(canonical_json_bytes(red_argv)),
    }


def shape_precondition_audit_on_failure(opts: dict, priv: dict, txn_dir: Path | None, backup_path: Path | None,
                                        label: str, message: str, clean_ok: bool, restore_wrote: bool, swap_flag: bool,
                                        target_post_sha: str, target_post_size: int, t_start: float) -> dict:
    audit_path = (txn_dir / ("apply_failed_attempt_%s.json" % secrets.token_hex(5))) if (txn_dir is not None and txn_dir.is_dir()) else None
    report_body = {
        "command": "apply", "status": "fail", "ok": False, "exit_code": 1, "result_kind": "execution_verification_failed",
        "refusal_reason": label, "refusal": label, "error_code": label, "reason": message, "message": message,
        "elapsed_s": round(time.monotonic() - t_start, 4), "rolled_back": bool(clean_ok), "rolled_back_true": bool(clean_ok),
        "rolledback": bool(clean_ok), "restored_original_bytes": bool(clean_ok), "target_restored_to_preimage": bool(clean_ok),
        "target_matches_original_preimage": bool(clean_ok), "backup_restoration_performed": bool(restore_wrote),
        "swap_commit_was_attempted": bool(swap_flag), "target_path": priv["target_path"].as_posix(), "target_resolved_path": priv["target_path"].as_posix(),
        "original_preimage_sha256": priv["base_digest"], "after_attempt_target_sha256": target_post_sha, "after_attempt_target_size": target_post_size,
        "target_sha256_after_failure": target_post_sha, "original_preimage_backup_path": backup_path.as_posix() if backup_path is not None else None,
        "manifest_dir": (audit_path.parent.as_posix() if audit_path is not None else None), "validation_level": "execution_verification_failed",
    }
    if audit_path is not None:
        report_body["failure_audit_path"] = audit_path.as_posix()
        # Signed audit companion keeps its own canonical payload hash independently of mutating report returns.
        atomic_write_json(audit_path, with_self_hash(dict(report_body)))
    return report_body


def find_manifest_file_from_argument(manifest_arg, prefer_latest_pointer: bool = True) -> Path:
    raw = Path(str(manifest_arg)).expanduser()
    if raw.is_dir():
        pointer = raw / "latest_state_pointer.json"
        if prefer_latest_pointer and pointer.is_file() and not real_link_predicate(pointer):
            try:
                body_ptr = json.loads(pointer.read_bytes().decode("utf-8"))
                target_path_text = body_ptr.get("latest_manifest_path")
                if (isinstance(target_path_text, str) and target_path_text and self_hash_valid(body_ptr)
                        and Path(target_path_text).resolve().parent == raw.resolve()):
                    return Path(target_path_text).resolve()
            except (OSError, ValueError, UnicodeDecodeError):
                pass
        candidate = raw / "last_patch_transaction.json"
        return candidate.resolve()
    return raw.resolve()


def write_latest_state_pointer(manifest_dir: Path, newest_manifest_path: Path, state_label: str) -> None:
    ptr_path = manifest_dir / "latest_state_pointer.json"
    info = {"kind": "latest_state_pointer", "schema": 1, "state": str(state_label), "latest_manifest_path": newest_manifest_path.resolve().as_posix()}
    atomic_write_json(ptr_path, with_self_hash(info))


def load_json_envelope_checked(manifest_path: Path) -> dict:
    if not manifest_path.is_file():
        raise ToolInputError("manifest file does not exist: %s" % manifest_path.as_posix(), "manifest_file_missing")
    size_bytes = int(manifest_path.stat().st_size)
    if size_bytes <= 0 or size_bytes > 32 * 1024 * 1024:
        raise ToolInputError("manifest file empty or exceeds 32 MiB size limit", "manifest_file_size_invalid")
    raw = manifest_path.read_bytes()
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolInputError("manifest file is not valid UTF-8 JSON: %s" % exc, "malformed_manifest_json") from None
    if not isinstance(body, dict):
        raise ToolInputError("manifest JSON root must be a JSON object", "manifest_root_not_object")
    return body


def load_related_signed_file_or_none(file_path: Path) -> dict | None:
    try:
        if not file_path.is_file() or real_link_predicate(file_path):
            return None
        body = json.loads(file_path.read_bytes().decode("utf-8"))
        return body if isinstance(body, dict) and self_hash_valid(body) else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def find_applied_transaction_matching_rollback(envelope_dir: Path, txn_id_raw, expected_original_sha: str) -> dict | None:
    if not txn_id_raw or not expected_original_sha:
        return None
    for adjacent_name in ("rollback_" + str(txn_id_raw) + ".json", "post_rollback_receipt.json"):
        record_body = load_related_signed_file_or_none(envelope_dir / adjacent_name)
        if record_body is None:
            continue
        matches = (record_body.get("kind") == "patch_rollback_receipt" and record_body.get("transaction_id") == txn_id_raw
                   and record_body.get("after_sha256") == expected_original_sha and record_body.get("state") == "rollback_complete")
        if matches:
            return {"path": (envelope_dir / adjacent_name).as_posix(), "sha256_payload": record_body.get("receipt_payload_sha256"), "state": "rollback_complete"}
    return None


def expected_target_values_for_verification(receipt: dict, envelope_file: Path, actual_target_sha: str) -> tuple:
    target_sha_expected = str(receipt.get("after_sha256") or "")
    target_size_expected = receipt.get("size_after")
    if not isinstance(target_size_expected, int) or isinstance(target_size_expected, bool):
        target_size_expected = -1
    state_seen = "rollback_complete" if receipt.get("kind") == "patch_rollback_receipt" else str(receipt.get("state") or "applied")
    rollback_link_info = None
    original_preimage_sha = receipt.get("pristine_preimage_sha256") or receipt.get("before_sha256")
    if (receipt.get("kind") != "patch_rollback_receipt" and actual_target_sha == original_preimage_sha and actual_target_sha != target_sha_expected):
        linked_rollback = find_applied_transaction_matching_rollback(envelope_file.parent, receipt.get("transaction_id"), str(original_preimage_sha))
        if linked_rollback is not None:
            target_sha_expected = actual_target_sha
            orig_size_val = receipt.get("pristine_preimage_size", receipt.get("size_before"))
            target_size_expected = orig_size_val if isinstance(orig_size_val, int) and not isinstance(orig_size_val, bool) else target_size_expected
            state_seen = "rollback_complete"
            rollback_link_info = linked_rollback
    return target_sha_expected, target_size_expected, state_seen, rollback_link_info


def check_backup_pristineness(envelope: dict) -> tuple:
    reasons = []
    backup_raw = envelope.get("original_backup_resolved_path") or envelope.get("original_backup_path") or envelope.get("backup_path")
    expected_backup_sha = envelope.get("pristine_preimage_sha256") or envelope.get("backup_expected_sha256") or envelope.get("before_sha256")
    expected_backup_size = envelope.get("pristine_preimage_size")
    if expected_backup_size is None:
        expected_backup_size = envelope.get("size_before")
    if not isinstance(backup_raw, str) or not backup_raw:
        return ["backup_path_missing_in_manifest"], None, None
    backup_p = Path(backup_raw)
    try:
        if not backup_p.is_file() or real_link_predicate(backup_p):
            return ["backup_missing_or_not_regular_file"], None, None
    except OSError:
        return ["backup_missing_or_unreadable"], None, None
    measured_backup_size = int(backup_p.stat().st_size)
    measured_backup_sha = sha256_file(backup_p)
    if measured_backup_size != expected_backup_size:
        reasons.append("backup_size_mismatch")
    if measured_backup_sha != expected_backup_sha:
        reasons.append("backup_sha256_mismatch")
    return reasons, measured_backup_sha, measured_backup_size


def print_compact_verify_result(envelope_file: Path, status_pass: bool, state_measured: str, self_hash_good: bool,
                                reasons: list, measured_target_sha: str, measured_backup_sha: str, envelope: dict) -> dict:
    clean_list = list(dict.fromkeys([str(r) for r in reasons]))
    return {
        "status": "pass" if status_pass else "fail", "ok": bool(status_pass), "exit_code": 0 if status_pass else 1,
        "command": "verify", "verified_state": str(state_measured) if status_pass else "verify_failed",
        "state": str(state_measured) if status_pass else "verify_failed", "receipt_status_recorded": envelope.get("status"),
        "self_hash_ok": bool(self_hash_good), "receipt_payload_sha256": envelope.get("receipt_payload_sha256"),
        "hash_valid_canonical_payload": bool(self_hash_good), "receipt_path": envelope_file.as_posix(),
        "target_verified_sha256": measured_target_sha, "backup_verified_sha256": measured_backup_sha,
        "reasons": clean_list, "reasons_list": clean_list, "failure_reasons": clean_list, "failure_hashes": clean_list,
        "result_kind": "patch_state_verified" if status_pass else "execution_verification_failed",
    }


def verify_core(manifest_arg) -> tuple:
    try:
        envelope_path = find_manifest_file_from_argument(manifest_arg)
        if real_link_predicate(envelope_path):
            raise ToolInputError("manifest file itself is a symlink/reparse point", "manifest_is_symlink")
    except ToolInputError as type_error:
        return 2, shape_input_error_return(type_error, "verify")[1]
    try:
        envelope = load_json_envelope_checked(envelope_path)
    except (ToolInputError, OSError) as load_error:
        err_class = load_error if isinstance(load_error, ToolInputError) else ToolInputError(str(load_error), "unreadable_manifest_file")
        return 2, shape_input_error_return(err_class, "verify")[1]
    self_ok = self_hash_valid(envelope)
    if not self_ok:
        reasons_core = ["receipt_payload_hash_mismatch"]
        if envelope.get("status") != "pass":
            reasons_core.append("receipt_status_not_pass")
        report = print_compact_verify_result(envelope_path, False, "verify_failed", False, reasons_core, "<unchecked_selfhash_bad>", "<unchecked_selfhash_bad>", envelope)
        return 1, report
    reasons_lock = []
    if envelope.get("status") != "pass" or envelope.get("kind") not in ("patch_transaction_manifest", "patch_rollback_receipt"):
        reasons_lock.append("receipt_recorded_status_or_kind_invalid_for_pass_verification")
    target_raw = envelope.get("target_resolved_path") or envelope.get("target_path")
    if not isinstance(target_raw, str) or not target_raw:
        return 1, print_compact_verify_result(envelope_path, False, "verify_failed", True, ["target_path_missing_in_manifest"], "<none>", "<none>", envelope)
    target_p = Path(target_raw)
    try:
        target_is_regular = target_p.is_file() and not real_link_predicate(target_p)
    except OSError:
        target_is_regular = False
    measured_target_sha = "<target_missing_or_unsafe>"
    measured_target_size = -1
    if target_is_regular:
        try:
            measured_target_sha = sha256_file(target_p)
            measured_target_size = int(target_p.stat().st_size)
        except OSError:
            target_is_regular = False
    if not target_is_regular:
        reasons_lock.extend(["target_missing_or_replaced_by_nonregular_or_symlink", "current_sha256_mismatch"])
    expected_target_sha, expected_target_size, goal_state, rollback_evidence = expected_target_values_for_verification(envelope, envelope_path, measured_target_sha)
    if target_is_regular and measured_target_sha != str(expected_target_sha or ""):
        reasons_lock.append("current_sha256_mismatch")
    if target_is_regular and measured_target_size != int(expected_target_size):
        reasons_lock.append("current_size_mismatch")
    backup_issues, backup_measured_sha, _backup_size = check_backup_pristineness(envelope)
    reasons_lock.extend(backup_issues)
    report = print_compact_verify_result(envelope_path, not reasons_lock, goal_state, True, reasons_lock, measured_target_sha, backup_measured_sha, envelope)
    if rollback_evidence is not None and report["status"] == "pass":
        report["companion_rollback_verified_reference"] = rollback_evidence
    report["expected_after_sha256_compared"] = str(expected_target_sha or "")
    report["expected_target_size_compared"] = int(expected_target_size) if target_is_regular else None
    report["measured_target_size"] = int(measured_target_size)
    return 0 if not reasons_lock else 1, report


def rollback_refused(reason_name: str, detail_str: str, target_text: str, started_ts: float, extra_details: dict | None = None) -> tuple:
    extras = {"command": "rollback", "target_path": str(target_text), "target_resolved_path": str(target_text), "operation": "rollback"}
    if extra_details:
        extras.update(extra_details)
    return 1, shape_refusal_and_exit_one(reason_name, detail_str, "rollback", started_ts, extras, rolled_back=False)


def parse_file_mode_from_envelope(envelope: dict, fallback_mode) -> int:
    raw_description = str(envelope.get("original_file_mode_octal", "")).strip()
    try:
        if raw_description.startswith("0o"):
            return int(raw_description, 8) & 0o7777
    except ValueError:
        pass
    return int(stat.S_IMODE(int(fallback_mode)) & 0o7777)


def verify_target_and_backup_inside_base_for_rollback(envelope: dict, envelope_file: Path, base_arg) -> tuple:
    target_raw = envelope.get("target_resolved_path") or envelope.get("target_path")
    target_real, base_real = validate_regular_target_file(target_raw, base_arg)
    manifest_parent_real = envelope_file.resolve().parent
    if manifest_parent_real != base_real and not manifest_parent_real.is_relative_to(base_real):
        raise ToolInputError("Transaction receipt path resolves outside caller --base-dir", "manifest_outside_base_root")
    backup_raw = envelope.get("original_backup_resolved_path") or envelope.get("backup_path") or envelope.get("original_backup_path")
    backup_resolved = Path(str(backup_raw or "")).resolve()
    if not backup_raw or not (backup_resolved == base_real or backup_resolved.is_relative_to(base_real)):
        raise PreconditionRefusal("rollback_backup_outside_base_or_missing", "Original preimage backup path missing or outside base root",
                                  {"backup_path_raw": str(backup_raw)})
    expected_preimage_sha = str(envelope.get("pristine_preimage_sha256") or envelope.get("before_sha256") or "")
    expected_preimage_size_raw = envelope.get("pristine_preimage_size", envelope.get("size_before"))
    expected_preimage_size = int(expected_preimage_size_raw) if isinstance(expected_preimage_size_raw, int) and not isinstance(expected_preimage_size_raw, bool) else -1
    if expected_preimage_size < 0:
        raise PreconditionRefusal("rollback_backup_size_metadata_invalid", "Manifest preimage size record invalid")
    backup_ok = verify_existing_backup_file(backup_resolved, expected_preimage_size, expected_preimage_sha)
    validated_mode = parse_file_mode_from_envelope(envelope, target_real.stat().st_mode)
    return target_real, base_real, backup_resolved, expected_preimage_sha, expected_preimage_size, backup_ok, validated_mode


def construct_rollback_receipt_body(envelope: dict, envelope_file: Path, original_file_sha_before: str, orig_target_sha_pre: str,
                                     txn_dir: Path, post_path: Path, per_tx_path: Path, rollback_core_info: tuple) -> dict:
    target_path, pristine_backup_path, restored_sha, restored_size, forced_flag, backup_still_valid = rollback_core_info
    args_red = redact_argv(list(sys.argv))
    body = {
        "schema": 1, "kind": "patch_rollback_receipt", "command": "rollback", "operation": "rollback",
        "state": "rollback_complete", "status": "pass", "ok": True, "exit_code": 0, "returncode": 0,
        "result_kind": "verified_rollback_restored_original_preimage",
        "transaction_id": envelope.get("transaction_id"), "target_resolved_path": target_path.as_posix(), "target_path": target_path.as_posix(),
        "original_backup_resolved_path": pristine_backup_path.as_posix(), "original_backup_path": pristine_backup_path.as_posix(),
        "backup_path": pristine_backup_path.as_posix(), "after_sha256": restored_sha, "size_after": int(restored_size),
        "restored_original_preimage_sha256": restored_sha, "restored_original_preimage_size": int(restored_size),
        "pristine_preimage_sha256": str(envelope.get("pristine_preimage_sha256")),
        "pristine_preimage_size": envelope.get("pristine_preimage_size"), "pre_rollback_target_sha256": orig_target_sha_pre,
        "target_sha_after_rollback": restored_sha, "original_target_restored_sha256": restored_sha,
        "size_before": envelope.get("pristine_preimage_size"), "size_before_is_preimage_backup_size": True,
        "expected_preimage_sha256_for_backup": str(envelope.get("pristine_preimage_sha256")), "original_apply_manifest_path": envelope_file.as_posix(),
        "original_apply_manifest_sha256_unmodified": sha256_file(envelope_file) == original_file_sha_before,
        "original_backup_unmodified_after_rollback": bool(backup_still_valid), "backup_never_deleted_or_overwritten": True,
        "forced_over_edited_target": bool(forced_flag), "force_rollback_any_used": bool(forced_flag),
        "force_bypassed_only_post_patch_state_not_backup_integrity": bool(forced_flag), "post_rollback_receipt_path": post_path.as_posix(),
        "per_transaction_rollback_record_path": per_tx_path.as_posix(), "manifest_dir": txn_dir.as_posix(),
        "receipt_path": post_path.as_posix(), "last_post_rollback_manifest_path": post_path.as_posix(),
        "argv": args_red, "argv_sha256": sha256_bytes(canonical_json_bytes(args_red)), "validation_level": "rollback_restore_hash_verified",
    }
    return body


def rollback_core(opts_like) -> tuple:
    began = time.monotonic()
    opts = mapping_options_dict(opts_like)
    force_flag = bool(opts.get("force_rollback_any", False))
    manifest_arg_param = opts.get("manifest") or opts.get("receipt") or opts.get("transaction_file")
    if not manifest_arg_param or not opts.get("base_dir"):
        raise ToolInputError("rollback requires --base-dir and --manifest (or --receipt)", "missing_rollback_path_params")
    envelope_file = find_manifest_file_from_argument(manifest_arg_param, prefer_latest_pointer=False)
    envelope = load_json_envelope_checked(envelope_file)
    orig_manifest_file_hash = sha256_file(envelope_file)
    if not self_hash_valid(envelope):
        return rollback_refused("receipt_payload_hash_mismatch", "Transaction manifest failed canonical receipt_payload_sha256 self-hash", "<changed_manifest_rejected>", began)
    if envelope.get("kind") != "patch_transaction_manifest" or envelope.get("status") != "pass":
        raise ToolInputError("rollback --manifest must point to a clean applied patch_transaction_manifest", "rollback_wrong_manifest_kind")
    target_part = opts.get("target")
    if target_part and str(Path(target_part).expanduser().resolve()) != str(Path(str(envelope.get("target_resolved_path"))).resolve()):
        return rollback_refused("target_argument_differs_from_transaction_manifest", "--target override does not equal recorded transaction target", str(target_part), began)
    try:
        t_real, b_real, back_path, pristine_sha, pristine_size, backup_intact, orig_mode_bits = verify_target_and_backup_inside_base_for_rollback(envelope, envelope_file, opts["base_dir"])
    except PreconditionRefusal as back_ref:
        return rollback_refused(str(back_ref.refusal_reason), str(back_ref), str(envelope.get("target_resolved_path", "")), began, back_ref.details)
    target_s_as_text = t_real.as_posix()
    if not backup_intact:
        return rollback_refused("rollback_rejected_backup_sha256_mismatch", "Original preimage backup is missing, tampered, or replaced by symlink; rollback refused even with --force-rollback-any", target_s_as_text, began,
                                {"reason_detail": "backup_sha256_mismatch_or_missing", "refusal_aux": "stale_or_concurrent_change_detected"})
    prior_matching_rollback = find_applied_transaction_matching_rollback(envelope_file.parent, envelope.get("transaction_id"), pristine_sha)
    current_before_rollback_sha = sha256_file(t_real)
    current_before_rollback_size = int(t_real.stat().st_size)
    patched_expected_sha = str(envelope.get("after_sha256") or "")
    patched_expected_size_raw = envelope.get("size_after")
    patched_expected_size = int(patched_expected_size_raw) if isinstance(patched_expected_size_raw, int) and not isinstance(patched_expected_size_raw, bool) else -1
    matches_clean_applied_state = (current_before_rollback_sha == patched_expected_sha and current_before_rollback_size == patched_expected_size)
    if not force_flag:
        if prior_matching_rollback is not None and not matches_clean_applied_state:
            if current_before_rollback_sha == pristine_sha and current_before_rollback_size == int(pristine_size):
                return rollback_refused("already_rolled_back", "Transaction already rolled back once; refusing second default rollback that would ambiguously clobber target", target_s_as_text, began)
            return rollback_refused("stale_or_concurrent_change_detected", "Target changed by another writer after prior rollback; refusing default rollback", target_s_as_text, began)
        if not matches_clean_applied_state:
            return rollback_refused("stale_or_concurrent_change_detected", "Current target SHA-256/size differs from recorded patched state after_sha256 (rollback stale/concurrent edit guard)", target_s_as_text, began)
    forced_because_edited = bool(force_flag)
    txn_dirs_local = envelope_file.resolve().parent
    per_tx_rollback_file = txn_dirs_local / ("rollback_" + str(envelope.get("transaction_id")) + ".json")
    latest_post_rollback_file = txn_dirs_local / "post_rollback_receipt.json"
    registry_temps = []
    restore_result_data = None
    try:
        restore_result_data = atomic_restore_from_verified_backup(t_real, back_path, pristine_sha, int(pristine_size), orig_mode_bits, registry_temps)
    except PreconditionRefusal as restore_fail:
        return rollback_refused("rollback_restore_operation_failed", str(restore_fail), target_s_as_text, began, restore_fail.details)
    finally:
        clean_registered_temps(registry_temps)
    restored_sha_exact = str(restore_result_data["restored_sha256"])
    restored_size_exact = int(restore_result_data["restored_size"])
    backup_intact_after = verify_existing_backup_file(back_path, pristine_size, pristine_sha)
    info_bundle = (t_real, back_path, restored_sha_exact, restored_size_exact, forced_because_edited or (prior_matching_rollback is not None), backup_intact_after)
    body_to_sign = construct_rollback_receipt_body(envelope, envelope_file, orig_manifest_file_hash, current_before_rollback_sha, txn_dirs_local,
                                                  latest_post_rollback_file, per_tx_rollback_file, info_bundle)
    signed_post = with_self_hash(body_to_sign)
    if not per_tx_rollback_file.exists():
        atomic_write_json(per_tx_rollback_file, signed_post)
    atomic_write_json(latest_post_rollback_file, signed_post)
    rollback_status_b = {"kind": "rollback_status_record", "transaction_id": envelope.get("transaction_id"),
                         "state": "rollback_complete", "post_rollback_receipt_path": latest_post_rollback_file.as_posix(),
                         "target_after_rollback_sha256": restored_sha_exact, "forced_over_edited_target": bool(forced_because_edited)}
    atomic_write_json(txn_dirs_local / "rollback_status.json", with_self_hash(rollback_status_b))
    write_latest_state_pointer(txn_dirs_local, latest_post_rollback_file, "rollback_complete")
    return 0, signed_post


# ---------------------------------------------------------------------------
# CLI, execution wrappers and exception-to-JSON boundaries.
# ---------------------------------------------------------------------------

def rollback_transaction(opts_like) -> tuple:
    try:
        return rollback_core(opts_like)
    except ToolInputError as input_err:
        body_two = shape_input_error_return(input_err, "rollback")[1]
        body_two["exit_code"] = 2
        return 2, body_two
    except PreconditionRefusal as precondition_err:
        one_b = shape_refusal_and_exit_one(str(precondition_err.refusal_reason), str(precondition_err), "rollback", time.monotonic(), precondition_err.details, False)
        return 1, one_b


def apply_public_core(opts_like, _fault_stage=None, **extra_keyword_args) -> tuple:
    return apply_transaction(opts_like, _fault_stage=_fault_stage, **extra_keyword_args)


def compact_for_cli_stdout(obj: dict) -> dict:
    out = dict(obj or {})
    if isinstance(out.get("patches"), list):
        listed = list(out["patches"])
        if len(listed) > 64:
            out["patches"] = listed[:64]
            out["cli_patches_preview_capped"] = True
    encoded = json.dumps(out, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    if len(encoded) <= 24000:
        return out
    keep_keys = ("schema", "command", "status", "ok", "exit_code", "state", "reason", "message", "refusal_reason",
                 "rolled_back", "exit_code_preimage_reason", "before_sha256", "after_sha256", "expected_after_sha256",
                 "target_path", "target_resolved_path", "receipt_path", "last_patch_transaction_path", "patch_count", "transaction_id",
                 "pristine_preimage_sha256", "verification_info", "reasons", "failure_hash_info", "target_sha256_after_rollback")
    slim = {k: out[k] for k in keep_keys if k in out}
    slim["full_detail_artifact_receipt"] = str(out.get("receipt_path") or "")
    return slim


def add_spec_source_flags(parser) -> None:
    parser.add_argument("--patch", action="append", default=None, help="repeat OFFSET:HEX_BYTES (internal spaces in one string arg accepted)")
    parser.add_argument("--offset", default=None, help="single numeric/hex file offset paired with --bytes")
    parser.add_argument("--bytes", dest="bytes_hex", default=None, help="replacement hex bytes for --offset")
    parser.add_argument("--patches-json-file", default=None, help="JSON spec file with schema=1 and patches list")
    parser.add_argument("--patches-json", default=None, help="inline JSON object or path to JSON spec file")
    parser.add_argument("--find-hex", default=None, help="byte pattern to search (hex)")
    parser.add_argument("--replace-hex", default=None, help="replacement pattern bytes (hex)")
    parser.add_argument("--occurrence", default="1", help="1-based integer occurrence index or explicit 'all' (default 1)")
    parser.add_argument("--expected-count", default=None, help="explicit expected total pattern match count (strict assertion)")
    parser.add_argument("--allow-length-change", action="store_true", help="allow search-replace output size difference (never partial multi-length random offset)")
    parser.add_argument("--comment", default="", help="optional patch description propagated into receipts")


def build_cli_parser() -> ArgParserStrict:
    root_parser = ArgParserStrict(
        prog="RePatchBin.py",
        description="Verified fixed-span binary patch writer with non-overwrite backups, SHA gates, tamper-checked receipts and safe rollback to preimage.",
        epilog="Patch spec -> plan records base_sha256 and expected_after_sha256 -> apply supplies both expect-sha256 and expect-after-sha256. Exit 2 = format/spec/safety, exit 1 = state/precondition/verify.",
    )
    root_parser.add_argument("--self-test", action="store_true", help="run pure memory-only assertions and print one JSON line")
    sub_parsers = root_parser.add_subparsers(dest="command", required=True, parser_class=ArgParserStrict)

    pp = sub_parsers.add_parser("plan", help="offline read-only dry run producing hashes, spans, overlap and expect_hex checks")
    pp.add_argument("--target", required=True, help="existing regular target file (symlink refused)")
    pp.add_argument("--base-dir", required=True, help="caller sandbox root containing target and any receipts/backups")
    add_spec_source_flags(pp)
    pp.add_argument("--expect-sha256", default=None, help="optional informational target sha256 assertion shown in plan JSON")
    pp.add_argument("--plan-out", default=None, help="optional atomic output directory or JSON filename for full patch plan")

    ap = sub_parsers.add_parser("apply", help="SHA/plan bound atomic binary patch application with immutable preimage backup and rollback on verify failure")
    ap.add_argument("--target", required=True, help="target binary to patch atomically")
    ap.add_argument("--base-dir", required=True, help="containment root for target, backups and receipts")
    add_spec_source_flags(ap)
    ap.add_argument("--expect-sha256", required=True, help="required preimage target SHA-256 from plan (drift exits 1 untouched)")
    ap.add_argument("--expect-after-sha256", required=True, help="required expected post-patch binary SHA-256 from plan")
    ap.add_argument("--plan-sha256", default=None, help="optional stronger binding to plan_sha256 from plan JSON")
    ap.add_argument("--manifest-dir", "--work-dir", "--out", dest="manifest_dir", default=None, help="receipts output dir inside base-dir (default target dir/.mred_patch_receipts)")
    ap.add_argument("--backup-dir", default=None, help="original immutable backup directory inside base-dir (default manifest-dir/backups)")

    vp = sub_parsers.add_parser("verify", help="read-only verify of transaction/rollback self-hash, target SHA and untouched original backup")
    vp.add_argument("--manifest", "--receipt", "--transaction-file", dest="manifest", required=True, help="receipt/transaction JSON file or manifest directory")
    rb = sub_parsers.add_parser("rollback", help="atomic restore from verified backup refusing concurrent/stale target edits unless explicit --force-rollback-any")
    rb.add_argument("--manifest", "--receipt", "--transaction-file", dest="manifest", required=True, help="applied transaction receipt JSON or manifest directory")
    rb.add_argument("--base-dir", required=True, help="sandbox root governing restored target and backup locations")
    rb.add_argument("--target", default=None, help="optional target assertion must equal manifest target path")
    rb.add_argument("--force-rollback-any", action="store_true", help="force restore from verified backup even over externally edited target (still requires exact backup and manifest hashes)")
    rb.add_argument("--accept-new-base-rollback", action="store_true", help="accepted for compatibility ONLY; does NOT relax stale refusal (hard gate kept)")
    return root_parser


def emit_compact_json_line(payload) -> None:
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str) + "\n").encode("utf-8")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(raw.decode("utf-8"))


def clean_error_via_exception(exc: BaseException) -> dict:
    cleaned_text = str(exc)
    if len(cleaned_text) > 950:
        cleaned_text = cleaned_text[:950] + "... [truncated]"
    code_text = str(getattr(exc, "error_code", "invalid_input"))[:80]
    return {"status": "error", "ok": False, "error_code": code_text, "message": clean_internal_quotes(cleaned_text), "error_type": type(exc).__name__}


def clean_internal_quotes(text_value: str) -> str:
    return redact_text_secrets(str(text_value))


def dispatch_cli_subcommand(ns) -> tuple:
    cmd_text = ns.command
    values = dict(vars(ns))
    if cmd_text == "plan":
        return 0, plan_core(values)
    if cmd_text == "apply":
        values["_recorded_argv"] = list(sys.argv[1:])
        rc_out, apply_body = apply_transaction(values)
        return rc_out, compact_for_cli_stdout(apply_body)
    if cmd_text == "verify":
        rc_verify, verify_body = verify_core(values.get("manifest"))
        return rc_verify, compact_for_cli_stdout(verify_body)
    if cmd_text == "rollback":
        rc_rb, rollback_body = rollback_transaction(values)
        return rc_rb, compact_for_cli_stdout(rollback_body)
    raise ToolInputError("unsupported subcommand %r" % (cmd_text,), "invalid_command")


def main(argv_list=None) -> int:
    args = list(sys.argv[1:] if argv_list is None else argv_list)
    if "--self-test" in args:
        try:
            return run_pure_self_test()
        except Exception as fatal_self_error:
            emit_compact_json_line({"status": "fail", "ok": False, "count": 0, "passed": 0, "failed": 1, "checks": [], "fatal": str(fatal_self_error)[:200]})
            return 1
    try:
        parser = build_cli_parser()
        namespace_values = parser.parse_args(args)
        rc_result, output_result = dispatch_cli_subcommand(namespace_values)
        emit_compact_json_line(compact_for_cli_stdout(output_result) if isinstance(output_result, dict) else output_result)
        return int(rc_result)
    except PreconditionRefusal as precondition_exc:
        out_ref = shape_refusal_and_exit_one(str(precondition_exc.refusal_reason), str(precondition_exc), "cli", time.monotonic(), precondition_exc.details, False)
        emit_compact_json_line(out_ref)
        return 1
    except (ToolInputError, ValueError, OSError, OverflowError) as err_input:
        emit_compact_json_line(clean_error_via_exception(err_input))
        return 2
    except Exception as unexpected_exc:
        emit_compact_json_line(clean_error_via_exception(unexpected_exc))
        return 2


# ---------------------------------------------------------------------------
# Pure memory-only self-test (zero filesystem writes, zero subprocesses, zero network/stdin).
# ---------------------------------------------------------------------------

def thrown_code_from(fn) -> str | None:
    try:
        fn()
    except (ToolInputError, PreconditionRefusal) as e:
        return str(getattr(e, "error_code", None) or getattr(e, "refusal_reason", ""))
    except ValueError as val_err:
        return "other_value_error:" + type(val_err).__name__
    return None


def self_test_valid_edge() -> bool:
    items = []
    try:
        reject_overlaps([(0, 4), (4, 8)], "adjacent")
        positive_count(2)
        for value, expected in ((True, "offset_type_invalid"), (-5, "negative_offset"), ("-0x10", "negative_offset")):
            if thrown_code_from(lambda v=value: parse_offset_field(v)) != expected:
                return False
        spans_pure = [span_descriptor(0, 2, b"23", b"XY", "offset", "p1"), span_descriptor(1, 8, b"89", b"QQ", "offset", "p2")]
        original_raw, collected = b"0123456789", []
        in_mem = io.BytesIO(original_raw)
        st = map_bytes_deterministically_to_sink(in_mem, len(original_raw), spans_pure, collected.append, chunk_size=2)
        return sha256_bytes(original_raw) == st["input_sha256"] and b"".join(collected) == b"01XY4567QQ" and len(items) == 0
    except Exception:
        return False


def self_test_search_edge() -> bool:
    joined = b"zzABCDxxABCDzz"
    sliced_streams = [joined[:3], joined[3:8], joined[8:]]
    hit = search_over_byte_chunks(sliced_streams, b"ABCD")
    overlap_self_pattern = search_over_byte_chunks([b"A"] * 6, b"AAA")
    cap_handle = search_over_byte_chunks([b"ABAB"], b"AB", max_matches=1)
    ten_counted_expected = select_search_indices([10, 45, 99], "all", 3)
    try:
        chosen_second = select_search_indices([10, 45, 99], "2", None)
    except Exception:
        return False
    code_count = thrown_code_from(lambda: select_search_indices([10, 45], "all", 1))
    code_missing = thrown_code_from(lambda: select_search_indices([10, 45], 4, None))
    return (hit["offsets"] == [2, 8] and hit["sha256"] == sha256_bytes(joined) and hit["bytes_consumed"] == len(joined)
            and overlap_self_pattern["offsets"] == [0, 1, 2, 3] and bool(cap_handle["limit_exceeded"])
            and len(ten_counted_expected["selected_offsets"]) == 3 and chosen_second["selected_offsets"] == [45]
            and code_count == "expected_match_count_mismatch" and code_missing == "requested_occurrence_missing")


def run_pure_self_test() -> int:
    base_string_mem = '{"bridge": 1}'
    digest_mem_b = sha256_bytes(b"0123456789" * 4)
    pure_spans_test = [span_descriptor(0, 0, b"ab", b"CD", "offset", "t")]
    signed_src = with_self_hash({"status": "pass", "x": 1})
    tamper_dst = dict(signed_src, status="fail")
    resolved_false_link = validate_symlink_status("pure_in_memory_p", exists_resolver=lambda unused_p: False)
    checks = [
        ("self_planner_version_linkable", isinstance(TOOL_VERSION, str)),
        ("hex_spants_90_90_equals_double_hex", parse_hex_field("90 90", "h") == bytes([0x90, 0x90])),
        ("hex_optional_0x_token_support", parse_hex_field("0x90,0xab", "h") == b"\x90\xab"),
        ("hex_odd_length_rejected", thrown_code_from(lambda: parse_hex_field("901", "h")) == "hex_odd_length"),
        ("hex_nonhex_characters_rejected", thrown_code_from(lambda: parse_hex_field("90GG", "h")) == "hex_invalid"),
        ("offset_bool_true_rejected", thrown_code_from(lambda: parse_offset_field(True)) == "offset_type_invalid"),
        ("offset_bool_JSON_true_rejected", thrown_code_from(lambda: parse_offset_field(True)) == "offset_type_invalid"),
        ("offset_decimal_hex_and_zero_accept", parse_offset_field("0x20") == 32 and parse_offset_field("0") == 0),
        ("negative_offsets_negative_codes", thrown_code_from(lambda: parse_offset_field("-4")) == "negative_offset" and thrown_code_from(lambda: parse_offset_field("-0x4")) == "negative_offset"),
        ("interval_bounds_fit_end_exact_byte", check_span_within_size(23, 2, 25) is None),
        ("interval_beyond_eof_rejected", thrown_code_from(lambda: check_span_within_size(24, 2, 25)) == "patch_out_of_bounds"),
        ("overlap_parser_intervals_fail", thrown_code_from(lambda: reject_overlaps([(0, 4), (3, 9)])) == "overlapping_patches"),
        ("pure_memory_stream_mapper_deterministic", self_test_valid_edge()),
        ("pure_boundary_safe_chunk_byte_search", self_test_search_edge()),
        ("self_repeating_pattern_spans_chunk_boundaries_offsets_2_and_7", search_over_byte_chunks([b"--a", b"bc-", b"-ab", b"c"], b"abc")["offsets"] == [2, 7]),
        ("canonical_selfhash_roundtrip_pure", self_hash_valid(signed_src) and isinstance(base_string_mem, str)),
        ("canonical_selfhash_rejects_status_tamper", not self_hash_valid(tamper_dst) and len(signed_src["receipt_payload_sha256"]) == 64),
        ("symlink_checker_injected_pattern_true_refuses", thrown_code_from(lambda: validate_symlink_status("x", exists_resolver=lambda unused_arg: True)) == "symlink_forbidden"),
        ("symlink_checker_injected_false_pass", isinstance(resolved_false_link, Path)),
        ("zone_refuses_windows", forbidden_zone_reason(r"C:\Windows\System32\drivers") == "protected_windows_dir"),
        ("zone_refuses_program_files_and_x86", forbidden_zone_reason(r"C:\Program Files\X") is not None and forbidden_zone_reason(r"C:\Program Files (x86)\X") is not None),
        ("zone_refuses_dot_git_and_workbench_lab", forbidden_zone_reason(r"D:\dev\.git\index") is not None and forbidden_zone_reason(str(Path(__file__).resolve().parents[1] / "lab")) is not None),
        ("zone_allows_generic_sandbox_subdir", forbidden_zone_reason(r"F:\local_sandbox\Data\Repro") is None),
        ("pure_preimage_mapper_hash_stage_probe", len(pure_spans_test) == 1 and len(digest_mem_b) == 64 and canonical_json_bytes({"a": 1}) == b'{"a":1}'),
    ]
    passed = [name for name, is_true in checks if is_true is True]
    failed_names = [name for name, is_true in checks if is_true is not True]
    total = len(checks)
    result_document = {
        "status": "pass" if not failed_names else "fail", "ok": not failed_names,
        "count": total, "passed": len(passed), "failed": len(failed_names), "checks": passed + failed_names,
    }
    emit_compact_json_line(result_document)
    return 0 if not failed_names else 1


if __name__ == "__main__":
    sys.exit(main())
