#!/usr/bin/env python3
"""Input-snapshot SHA-256 pinning, atomic verify, and label-aware Blood `log_vals` word / tuple parsers.

Stdlib-only standalone offline tool. Outputs one single-line JSON object on stdout for all subcommands,
`--self-test`, and structured exit-2 errors (never bare Tracebacks on bad args, missing files, corrupt
manifests, or hash mismatch).

Subcommands:
  pin --input PATH ... [--file PATH ...] --manifest-out PATH [--no-timestamp]
  verify --manifest PATH [--verify-manifest-self-hash HEX64]
  parse-blood-log (--line STR | --file PATH) [--label-substring STR] [--expected-count N] [--no-strict]
  parse-i3 (--line STR | --text STR | --file PATH) [--label-anchor STR] [--min-words N]
                [--tid-index N] [--expected-words N] [--no-strict]
Global: `--self-test` runs pure in-memory deterministic checks and returns `{"status":"pass","count":N,"ok":True}`.

LF hash rule (deterministic):
  For files whose lower-case suffix is one of `.py`, `.md`, `.blood`, `.json`, `.txt`, `.cfg`, OR whose byte size
  is `<= 8 MiB` (8*1024*1024), compute `lf_normalized_sha256` (alias field `content_lf_sha256` carries the same
  value) as the SHA-256 of `raw_bytes.replace(b'\\r\\n', b'\\n')`, streamed with a 1-byte `\\r` leftover carry so
  a `\\r\\n` pair straddling a 1 MiB chunk boundary is handled identically to whole-buffer replacement.

Exit codes:
  pin: 0 published cleanly; 2 input/usage/race/IO refusal (never publishes partial manifest).
  verify: 0 all files match; 1 at least one mismatch (`missing`, `size_changed`, `sha256_mismatch`);
          2 self-hash refusal (`hash_mismatch`), bad expected hex, missing/corrupt manifest, or missing keys.
  parse-blood-log / parse-i3: 0 predicate satisfied (`ok` True); 1 predicate failed (`ok` False); 2 usage/input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable

CHUNK_BYTES = 1048576  # 1 MiB exact (0x100000)
MANIFEST_SCHEMA = "re-snapshot-pin/1"
MANIFEST_VERSION = 1
LARGE_SIZE_LIMIT = 8 * 1024 * 1024  # 8 MiB
LF_NORMALIZE_SUFFIXES = frozenset({".py", ".md", ".blood", ".json", ".txt", ".cfg"})

# Matches both bare 16-hex digits and optional `0x`/`0X` followed by 16 hex digits.
# Lookbehind rejects preceding word chars, `_`, and separator/negative hyphen `-` (discards `...-00123...` affixes).
# Lookahead refuses 15- or 17-digit runs and hex prefixes fused to alphanumeric identifiers.
HEX16_WORD_RE = re.compile(r"(?<![0-9A-Za-z_-])(?:0[xX])?([0-9a-fA-F]{16})(?![0-9A-Za-z])")
HEX64_FULL_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class PinCommandError(Exception):
    """Structured refusal carrying exit code and payload fields."""

    def __init__(self, message: str, *, code: str = "input_error", exit_code: int = 2, extra: dict | None = None):
        self.message = str(message)
        self.code = str(code)
        self.exit_code = int(exit_code)
        self.extra = dict(extra or {})
        super().__init__(self.message)


# ---------------------------------------------------------------------------
# Hashing and LF streaming normalization
# ---------------------------------------------------------------------------

def should_normalize_lf(name_or_path: str, size_bytes: int) -> bool:
    suffix = Path(str(name_or_path)).suffix.lower()
    return bool(suffix in LF_NORMALIZE_SUFFIXES or int(size_bytes) <= LARGE_SIZE_LIMIT)


def iter_lf_normalized_chunks(chunks: Iterable[bytes]) -> Iterable[bytes]:
    """Yield LF-normalized byte chunks with exact 1-byte `\\r` overlap carry across arbitrary chunk splits."""
    carry = b""
    for chunk in chunks:
        bchunk = bytes(chunk)
        if not bchunk and not carry:
            continue
        joined = carry + bchunk
        if joined.endswith(b"\r"):
            part = joined[:-1]
            carry = b"\r"
        else:
            part = joined
            carry = b""
        if part:
            yield part.replace(b"\r\n", b"\n")
    if carry:
        yield carry


def _normalized_input_label(raw_path: str) -> str:
    return str(raw_path).replace("\\", "/")


def _stat_sig(st: os.stat_result) -> tuple:
    mtime_ns = int(getattr(st, "st_mtime_ns", int(float(st.st_mtime) * 1e9)))
    ino = int(getattr(st, "st_ino", 0) or 0)
    dev = int(getattr(st, "st_dev", 0) or 0)
    return (int(st.st_size), mtime_ns, ino, dev)


def _require_regular_stat(path_obj: Path, role: str) -> os.stat_result:
    try:
        st = path_obj.stat()
    except FileNotFoundError as exc:
        raise PinCommandError(f"{role} file not found: {path_obj}", code="missing_file", extra={"missing_path": str(path_obj)}) from exc
    except OSError as exc:
        raise PinCommandError(f"{role} cannot stat: {path_obj} ({exc})", code="stat_failed", extra={"path": str(path_obj)}) from exc
    if not stat.S_ISREG(st.st_mode):
        raise PinCommandError(f"{role} is not a regular file (refusing directory/FIFO/special file): {path_obj}", code="not_regular_file", extra={"path": str(path_obj)})
    return st


def _hash_file_streaming(path_obj: Path, *, chunk_bytes: int = CHUNK_BYTES, compute_lf: bool = True) -> dict:
    """Stream SHA-256 (and optional LF-normalized SHA-256) in chunks without loading whole file into memory."""
    int_chunk = int(chunk_bytes)
    if int_chunk <= 0:
        raise PinCommandError("chunk size must be positive", code="invalid_chunk_size")
    h_raw = hashlib.sha256()
    h_lf = hashlib.sha256() if compute_lf else None
    with open(path_obj, "rb") as fb:
        if compute_lf:
            def byte_chunks() -> Iterable[bytes]:
                while True:
                    part = fb.read(int_chunk)
                    if not part:
                        return
                    h_raw.update(part)
                    yield part

            for lpart in iter_lf_normalized_chunks(byte_chunks()):
                h_lf.update(lpart)
        else:
            while True:
                part = fb.read(int_chunk)
                if not part:
                    break
                h_raw.update(part)
    return {
        "sha256": h_raw.hexdigest(),
        "lf_normalized_sha256": h_lf.hexdigest() if compute_lf else None,
        "hash_chunk_bytes": int_chunk,
    }


def pin_entry_for_file(input_label: str, *, chunk_bytes: int = CHUNK_BYTES, _stat_reader=None) -> dict:
    """Pin one regular file recording stat BEFORE and AFTER hash read and refusing races."""
    raw_label = str(input_label)
    p = Path(raw_label)
    st_before = _require_regular_stat(p, "input")

    size_before = int(st_before.st_size)
    do_lf = should_normalize_lf(raw_label, size_before)
    h_info = _hash_file_streaming(p, chunk_bytes=chunk_bytes, compute_lf=do_lf)
    if _stat_reader is not None:
        st_after = _stat_reader(p)
    else:
        st_after = os.stat(str(p))

    size_after = int(st_after.st_size)
    sig_before = _stat_sig(st_before)
    sig_after = _stat_sig(st_after)
    race = bool(sig_before != sig_after)

    entry = {
        "path": _normalized_input_label(raw_label),
        "resolved_path": os.path.realpath(os.path.abspath(str(p))).replace("\\", "/"),
        "size_bytes": size_after if race else size_before,
        "size_before_bytes": size_before,
        "sha256": str(h_info["sha256"]).lower(),
        "size_at_open_before": int(size_before),
        "size_at_stat_after": size_after,
        "mtime_ns_before": int(sig_before[1]),
        "mtime_ns_after": int(sig_after[1]),
        "inode_before": int(sig_before[2]),
        "inode_after": int(sig_after[2]),
        "hash_chunk_bytes": int(h_info["hash_chunk_bytes"]),
        "race_suspected": bool(race),
    }
    if race:
        return entry
    if do_lf:
        vals = str(h_info["lf_normalized_sha256"]).lower()
        entry["lf_normalized_sha256"] = vals
        entry["content_lf_sha256"] = vals
        entry["lf_normalization_applied"] = bool(vals != entry["sha256"])
    return entry


def build_pin_manifest(input_paths: list[str], *, include_timestamp: bool = True, chunk_bytes: int = CHUNK_BYTES) -> dict:
    """Build clean manifest dict in memory only (never touches manifest output disk file)."""
    if not isinstance(input_paths, list) or not input_paths:
        raise PinCommandError("pin requires at least one --input or --file path", code="missing_input_files")

    entries: list[dict] = []
    race_entries: list[dict] = []
    for raw in input_paths:
        s_label = str(raw)
        if not s_label.strip():
            raise PinCommandError("empty input file path refused", code="empty_input_path")
        entry = pin_entry_for_file(s_label, chunk_bytes=chunk_bytes)
        if entry.get("race_suspected"):
            race_entries.append(dict(entry))
        entries.append(entry)

    if race_entries:
        raise PinCommandError(
            "input file changed size, mtime, or inode while hashing; refusing to publish manifest",
            code="race_suspected_during_pin",
            exit_code=2,
            extra={"race_suspected": True, "reason": "input_changed_during_hash", "racing_files": race_entries, "files": entries},
        )

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "version": MANIFEST_VERSION,
        "hash_algorithm": "sha256",
        "hash_chunk_bytes": int(chunk_bytes),
        "file_count": len(entries),
        "lf_rule_note": "lf_normalized_sha256 computed for LF-normalize suffixes or any file <= 8 MiB via streaming CRLF->LF 1-byte carry (equals raw.replace(b'\\r\\n', b'\\n'))",
        "files": entries,
    }
    if include_timestamp:
        manifest["timestamp_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return manifest


def _encode_manifest_lf_bytes(manifest: dict) -> bytes:
    text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.encode("utf-8") + b"\n"


def write_manifest_atomic(manifest: dict, manifest_out: str, *, guard_inputs: list[str] | None = None) -> str:
    """Atomic write to `--manifest-out` via temp file in destination dir + os.replace with pure LF bytes."""
    dest = Path(str(manifest_out))
    dest_norm = os.path.normcase(os.path.abspath(str(dest)))
    for inp in guard_inputs or []:
        pinp = Path(str(inp))
        if os.path.normcase(os.path.abspath(str(pinp))) == dest_norm:
            raise PinCommandError("--manifest-out must not overwrite a pinned input file", code="manifest_overlaps_input")

    parent = dest.parent if str(dest.parent) else Path(".")
    if not parent.is_dir():
        raise PinCommandError(f"parent directory of --manifest-out does not exist: {parent}", code="missing_manifest_parent")
    if dest.exists() and dest.is_dir():
        raise PinCommandError(f"--manifest-out destination is a directory: {dest}", code="manifest_dest_is_dir")

    payload_bytes = _encode_manifest_lf_bytes(manifest)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".pin-tmp", dir=str(parent))
    replaced = False
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(dest))
        replaced = True
    finally:
        if (not replaced) and os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError as exc:
                sys.stderr.write(f"warning: could not remove manifest temp file {tmp_name}: {exc}\n")

    with open(dest, "rb") as chk:
        manifest_file_sha256 = hashlib.sha256(chk.read()).hexdigest()
    return manifest_file_sha256


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------

def _validate_manifest_structure(obj: object) -> list[dict]:
    if not isinstance(obj, dict):
        raise PinCommandError("manifest root must be a JSON object", code="invalid_manifest_shape")
    required_top = ("schema", "files")
    for k in required_top:
        if k not in obj:
            raise PinCommandError(f"manifest missing required key {k!r}", code="missing_manifest_key")
    if obj.get("schema") != MANIFEST_SCHEMA:
        raise PinCommandError(f"unsupported or missing manifest schema (expected {MANIFEST_SCHEMA})", code="bad_manifest_schema")
    files = obj.get("files")
    if not isinstance(files, list):
        raise PinCommandError("manifest 'files' must be a list", code="invalid_manifest_shape")
    for idx, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise PinCommandError(f"manifest entry #{idx} must be an object", code="invalid_manifest_shape")
        for k in ("path", "size_bytes", "sha256"):
            if k not in entry:
                raise PinCommandError(f"manifest entry #{idx} missing required key {k!r}", code="missing_entry_key")
        if not isinstance(entry["path"], str) or not entry["path"]:
            raise PinCommandError(f"manifest entry #{idx} 'path' must be non-empty string", code="invalid_manifest_shape")
        if not isinstance(entry["size_bytes"], int) or isinstance(entry["size_bytes"], bool) or entry["size_bytes"] < 0:
            raise PinCommandError(f"manifest entry #{idx} 'size_bytes' must be non-negative int", code="invalid_manifest_shape")
        if not isinstance(entry["sha256"], str) or not HEX64_FULL_RE.match(entry["sha256"]):
            raise PinCommandError(f"manifest entry #{idx} 'sha256' must be 64 lowercase/uppercase hex chars", code="invalid_manifest_shape")
    return files


def verify_manifest_data(
    manifest: dict,
    *,
    manifest_label: str,
    manifest_file_sha256: str | None = None,
    chunk_bytes: int = CHUNK_BYTES,
) -> dict:
    """Verify every recorded file read-only against manifest entry (never writes/edits manifest)."""
    entries = _validate_manifest_structure(manifest)
    mismatches: list[dict] = []
    for entry in entries:
        raw_path_label = str(entry["path"])
        target = Path(raw_path_label)
        expected_size = int(entry["size_bytes"])
        expected_sha = str(entry["sha256"]).lower()

        if not target.is_file():
            mismatches.append({
                "path": raw_path_label,
                "reason": "missing",
                "expected_size_bytes": expected_size,
                "expected_sha256": expected_sha,
            })
            continue

        try:
            st = target.stat()
        except OSError as exc:
            mismatches.append({"path": raw_path_label, "reason": "missing", "detail": f"stat failed: {exc}"})
            continue

        if not stat.S_ISREG(st.st_mode):
            mismatches.append({"path": raw_path_label, "reason": "missing", "detail": "not a regular file", "expected_size_bytes": expected_size})
            continue

        actual_size = int(st.st_size)
        if actual_size != expected_size:
            mismatches.append({
                "path": raw_path_label,
                "reason": "size_changed",
                "expected_size_bytes": expected_size,
                "actual_size_bytes": actual_size,
            })
            continue

        try:
            info = _hash_file_streaming(target, chunk_bytes=chunk_bytes, compute_lf=False)
        except OSError as exc:
            mismatches.append({"path": raw_path_label, "reason": "missing", "detail": f"open/read failed: {exc}"})
            continue
        actual_sha = str(info["sha256"]).lower()
        if actual_sha != expected_sha:
            mismatches.append({
                "path": raw_path_label,
                "reason": "sha256_mismatch",
                "expected_size_bytes": expected_size,
                "actual_size_bytes": actual_size,
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
            })

    passed = len(mismatches) == 0
    return {
        "status": "pass" if passed else "fail",
        "ok": passed,
        "manifest": _normalized_input_label(manifest_label),
        "manifest_file_sha256": manifest_file_sha256 if manifest_file_sha256 is not None else None,
        "hash_chunk_bytes": int(chunk_bytes),
        "files_checked": len(entries),
        "files_matched": len(entries) - len(mismatches),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }


def verify_from_disk(manifest_path: str, *, expected_self_sha256: str | None = None) -> tuple[int, dict]:
    p = Path(str(manifest_path))
    if not p.is_file():
        return 2, {
            "status": "error",
            "ok": False,
            "error": "manifest_file_not_found",
            "code": "manifest_file_not_found",
            "manifest": _normalized_input_label(manifest_path),
        }
    try:
        with open(p, "rb") as fh:
            raw_bytes = fh.read()
    except OSError as exc:
        return 2, {"status": "error", "ok": False, "error": "manifest_read_failed", "detail": str(exc)}

    actual_self_sha = hashlib.sha256(raw_bytes).hexdigest()

    if expected_self_sha256 is not None:
        if not isinstance(expected_self_sha256, str) or not HEX64_FULL_RE.match(expected_self_sha256):
            return 2, {
                "status": "error",
                "ok": False,
                "error": "invalid_expected_self_hash_hex",
                "code": "invalid_verify_manifest_self_hash",
                "reason": "expected_self_hash_must_be_64_hex_digits",
                "manifest_file_sha256": actual_self_sha,
            }
        if actual_self_sha != expected_self_sha256.lower():
            return 2, {
                "status": "error",
                "ok": False,
                "error": "hash_mismatch",
                "code": "hash_mismatch",
                "reason": "hash_mismatch",
                "manifest_file_sha256": actual_self_sha,
                "expected_manifest_file_sha256": expected_self_sha256.lower(),
                "files_checked": 0,
                "entries_trusted": False,
                "refusal": "manifest self-hash mismatch; entries not trusted and zero entry files hashed",
            }

    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        return 2, {
            "status": "error",
            "ok": False,
            "error": "corrupt_manifest_json",
            "code": "corrupt_manifest_json",
            "detail": f"{type(exc).__name__}: {exc}",
            "manifest_file_sha256": actual_self_sha,
        }

    try:
        _validate_manifest_structure(obj)
    except PinCommandError as exc:
        payload = {"status": "error", "ok": False, "error": exc.code, "reason": exc.message, "code": exc.code, "manifest_file_sha256": actual_self_sha}
        payload.update(exc.extra)
        return 2, payload

    result = verify_manifest_data(
        obj,
        manifest_label=str(manifest_path),
        manifest_file_sha256=actual_self_sha,
        chunk_bytes=int(obj.get("hash_chunk_bytes") or CHUNK_BYTES),
    )
    result["manifest_self_hash_verified"] = (expected_self_sha256 is not None)
    return (0 if result["status"] == "pass" else 1), result


# ---------------------------------------------------------------------------
# Blood label-aware 16-hex extraction and fixed tuple parsers
# ---------------------------------------------------------------------------

def _balanced_paren_close(s: str, open_pos: int) -> int | None:
    """Return index of matching close `)` for outer `(` at `open_pos` (balanced depth counter, handles nested parens)."""
    depth = 0
    i = int(open_pos)
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
            if depth < 0:
                return None
        i += 1
    return None


def _skip_balance_scan(s: str, offset: int = 0) -> tuple[list[tuple[int, int]], bool]:
    """Return top-level (outer) parenthesized spans `(open_idx, close_idx_inclusive)` and balanced flag."""
    pairs: list[tuple[int, int]] = []
    stack: list[int] = []
    for i in range(int(offset), len(s)):
        ch = s[i]
        if ch == "(":
            stack.append(i)
        elif ch == ")":
            if not stack:
                return pairs, False
            o = stack.pop()
            if not stack:
                pairs.append((o, i))
    if stack:
        return pairs, False
    return pairs, True


def extract_log_words(line: str) -> dict:
    """Extract label span and the 16-hex data words located strictly AFTER label close position.

    Label contract (deterministic, documented):
      1. Outer-paren wrapped label -- line (after optional leading whitespace) starts with `(`:
         label text is the raw string between outer `(` and its BALANCED matching `)` (handling nested parens inside).
         `label[...]` is raw interior string without outer parens, `label_start` is character index of first non-space
         char inside label (start index of first label token), `label_close_pos` is character index of matching close `)`
         (`label_end_pos` = `label_close_pos + 1`).
      2. Bare Blood on-disk format (`tag` written raw by `log_vals` before the first space-separated hex word, e.g. real
         tag `'i3 outside host'` or `'init q0 (row, rva, al)'`):
         label is the stripped text BEFORE the first 16-hex token occurring OUTSIDE any top-level label parentheses.
         `label_close_pos` is index of last non-whitespace char of that label (for labels ending in inner paren text that
         is the inner closing `)` index), `label_end_pos` = `label_close_pos + 1`, and `label_start` is the character
         index of the first non-whitespace char of the label (first label token position).
      In BOTH cases hex tokens inside label parentheses (`m.start() <= label_close_pos` or inside the outer span) are
      NEVER treated as data words: data tokens are exactly those regex matches with `m.start() > label_close_pos`.
    Hex tokens match `HEX16_WORD_RE` = `r'(?:0[xX])?([0-9a-fA-F]{16})'` framed by `(?<![0-9A-Za-z_-])` and `(?![0-9A-Za-z])`
    (supports bare 16hex and `0x`16hex; refuses 15- or 17-digit runs, identifier-embedded runs, and hyphen-suffix runs).
    """
    base_result = {
        "ok": False,
        "label": None,
        "label_start": None,
        "label_close_pos": None,
        "label_end_pos": None,
        "outer_label_parens": False,
        "words": [],
        "words_hex": [],
        "words_int": [],
        "raw_words": [],
        "count": 0,
        "word_spans": [],
        "error": None,
    }
    if not isinstance(line, str):
        base_result["error"] = "input_line_not_str"
        return base_result
    stripped_lead = line.lstrip(" \t\r\n")
    if not stripped_lead:
        base_result["ok"] = True
        return base_result

    p_start = len(line) - len(stripped_lead)
    hex_matches = list(HEX16_WORD_RE.finditer(line))

    if line[p_start] == "(":
        close_idx = _balanced_paren_close(line, p_start)
        if close_idx is None:
            base_result["error"] = "unbalanced_label_parentheses"
            return base_result
        raw_inner = line[p_start + 1:close_idx]
        l_start = p_start + 1
        while l_start < close_idx and line[l_start] in " \t":
            l_start += 1
        label_close_pos = close_idx
        data_matches = [m for m in hex_matches if m.start() > label_close_pos]
        label_str = raw_inner
        outer_wrap = True
    else:
        top_spans, balanced = _skip_balance_scan(line, p_start)
        if not balanced:
            # Ignore stray unmatched `)` AFTER data hex tokens; error only when `(` unclosed before first outside-hex:
            open_before = line.count("(", p_start, hex_matches[0].start() if hex_matches else len(line))
            close_before = line.count(")", p_start, hex_matches[0].start() if hex_matches else len(line))
            if open_before != close_before:
                base_result["error"] = "unbalanced_parentheses"
                return base_result

        def inside_top_span(pos: int) -> bool:
            return any(o < pos < c for o, c in top_spans)

        first_outside_hex = next((m for m in hex_matches if not inside_top_span(m.start())), None)
        if first_outside_hex is not None:
            prefix_before = line[p_start:first_outside_hex.start()]
            raw_label_part = prefix_before.rstrip(" \t\r\v\f")
            label_close_pos = p_start + len(raw_label_part) - 1 if raw_label_part else p_start - 1
            label_str = raw_label_part
        else:
            if top_spans:
                last_c = max(c for _o, c in top_spans)
                label_close_pos = last_c
                label_str = line[p_start:last_c + 1].rstrip()
            else:
                label_close_pos = len(line) - 1
                label_str = line[p_start:].strip()

        l_start = p_start
        data_matches = [m for m in hex_matches if m.start() > label_close_pos]
        outer_wrap = False

    words_hex = [str(m.group(1)).lower() for m in data_matches]
    res = {
        "ok": True,
        "label": label_str,
        "label_start": int(l_start),
        "label_close_pos": int(label_close_pos),
        "label_end_pos": int(label_close_pos) + 1,
        "outer_label_parens": bool(outer_wrap),
        "words": list(words_hex),
        "words_hex": list(words_hex),
        "words_int": [int(h, 16) for h in words_hex],
        "raw_words": [str(m.group(0)) for m in data_matches],
        "count": len(words_hex),
        "word_spans": [(int(m.start()), int(m.end())) for m in data_matches],
        "error": None,
    }
    return res


def parse_fixed_n_hex_words(line: str, expected_count: int, label_substring: str | None = None, *, strict: bool = True) -> dict:
    """Strict fixed card API returning graceful `{ok:...}` dict (7 canonical keys) instead of raising on short/long lines."""
    empty = lambda: {"ok": False, "count": 0, "words_int": [], "words_hex": [], "label": None, "error": None}
    if not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count < 0:
        out = empty()
        out["label"] = None
        out["error"] = "invalid_expected_count"
        return out

    ex = extract_log_words(line if isinstance(line, str) else "")
    label_str = ex.get("label")
    if ex.get("error"):
        out = empty()
        out["label"] = label_str
        out["error"] = str(ex["error"])
        return out
    if label_substring is not None and (label_str is None or str(label_substring) not in str(label_str)):
        out = empty()
        out["label"] = label_str
        out["error"] = "label_substring_not_found"
        return out

    w_hex = list(ex["words_hex"])
    w_int = list(ex["words_int"])
    n = len(w_hex)
    is_ok = (n == int(expected_count))
    err_val = None
    if not is_ok:
        if n > int(expected_count):
            err_val = "ambiguous_extra_tokens" if bool(strict) else "extra_hex_tokens_present"
        else:
            err_val = f"too_few_hex_words_expected_{int(expected_count)}_got_{n}"
    return {
        "ok": bool(is_ok),
        "count": int(n),
        "words_int": w_int,
        "words_hex": w_hex,
        "label": label_str,
        "error": err_val,
    }


def _label_matches_anchor(label: str | None, anchor: str) -> bool:
    if label is None:
        return False
    if not anchor:
        return True
    # Word-delimited anchor token inside label (spaces/brackets/punctuation split words) or exact prefix before spaces/parens:
    bound_regex = r"(?<![0-9A-Za-z_])" + re.escape(anchor) + r"(?![0-9A-Za-z_])"
    return re.search(bound_regex, str(label)) is not None


def _parse_i3_single_line(
    line: str,
    label_anchor: str,
    min_words: int,
    tid_index: int,
    expected_words: int | None,
    strict: bool,
) -> dict:
    ex = extract_log_words(line)
    exp_len = expected_words if expected_words is not None else int(min_words)
    base = {
        "ok": False,
        "label": ex.get("label"),
        "label_start": ex.get("label_start"),
        "label_close_pos": ex.get("label_close_pos"),
        "tid_hex": None,
        "tid_int": None,
        "all_hex_words": list(ex.get("words_hex", [])),
        "raw_hex_words": list(ex.get("raw_words", [])),
        "tuple_int": None,
        "tuple_len": 0,
        "word_count": int(ex.get("count", 0)),
        "tid_index": int(tid_index),
        "min_words": int(min_words),
        "expected_words": (int(expected_words) if expected_words is not None else None),
        "strict": bool(strict),
        "label_anchor": str(label_anchor),
        "error": None,
    }
    if ex.get("error"):
        base["error"] = str(ex["error"])
        return base
    if label_anchor and not _label_matches_anchor(ex.get("label"), str(label_anchor)):
        base["error"] = "label_anchor_not_found"
        return base

    words_hex = list(ex["words_hex"])
    words_int = [int(h, 16) for h in words_hex]
    n_avail = len(words_int)
    base["word_count"] = n_avail

    # Required minimum words present after label:
    if n_avail < int(min_words):
        base["error"] = "too_few_hex_words_below_min_words"
        base["tuple_int"] = tuple(words_int)
        base["tuple_len"] = len(base["tuple_int"])
        return base

    if strict:
        if n_avail != int(exp_len):
            base["error"] = "tuple_length_mismatch_extra" if n_avail > int(exp_len) else "tuple_length_mismatch_short"
            base["tuple_int"] = tuple(words_int)
            base["tuple_len"] = len(base["tuple_int"])
            return base

    if expected_words is not None:
        take_n = int(expected_words)
        selected_int = words_int[:take_n]
    else:
        selected_int = words_int if not strict else words_int[:int(min_words)]

    if not (0 <= int(tid_index) < len(words_int)):
        base["error"] = "tid_index_out_of_range"
        base["tuple_int"] = tuple(selected_int)
        base["tuple_len"] = len(selected_int)
        return base

    tid_val = int(words_int[int(tid_index)])
    base["tid_int"] = tid_val
    base["tid_hex"] = hex(tid_val)
    base["tuple_int"] = tuple(selected_int)
    base["tuple_len"] = len(selected_int)
    base["ok"] = True
    base["error"] = None
    return base


def parse_i3_tid_tuple(
    line_or_text: str,
    label_anchor: str = "i3",
    min_words: int = 3,
    *,
    tid_index: int = 0,
    expected_words: int | None = None,
    strict: bool = True,
    strict_length: bool | None = None,
) -> dict:
    """Parameterized positional tuple parser anchored on label text (never blind `split()[1]`).

    - `label_anchor`: substring/word token that must appear in extracted `label` (labels may contain spaces and nested parens).
    - `min_words`: minimum number of 16-hex data words required after label close.
    - `tid_index`: zero-based index into `all_hex_words` (hex words AFTER label, never raw whitespace tokens) for TID.
    - Tuple length semantics:
      * `strict=True` (default): word count must equal `expected_words` when given, else equal `min_words`
        (extra words injected by overlapping loggers are rejected with `tuple_length_mismatch_extra`; short lines rejected).
      * `strict=False`: only checks `word_count >= min_words` (no reject-extra).
    - `tuple_int`:
      * exact tuple of ints in exact order of first `expected_words` words when `expected_words` is given;
      * otherwise all extracted tuples for `strict=False`, or first `min_words` words for `strict=True` when `min_words` was
        used as the exact-length criterion.
    - Multi-line `line_or_text`: skips header/prose lines and lines lacking label anchor or lacking any valid 16-hex word
      (15-hex partial prefixes fail token regex and yield zero words so partial fragments cannot match). If >1 candidate data
      line matches, returns combined dict (`results` list + first result core fields at top).
    """
    strict_eff = bool(strict) if strict_length is None else bool(strict_length)
    if int(min_words) < 0 or int(tid_index) < 0:
        raise ValueError("min_words and tid_index must be non-negative")
    if expected_words is not None and int(expected_words) < 1:
        raise ValueError("expected_words must be >= 1 when supplied")
    if not isinstance(line_or_text, str):
        raise ValueError("line_or_text must be str")

    raw_lines = [ln.strip("\r") for ln in line_or_text.split("\n") if ln.strip()]
    if not raw_lines:
        out = _parse_i3_single_line("", str(label_anchor), int(min_words), int(tid_index), expected_words, strict_eff)
        out["matches_count"] = 0
        out["results"] = []
        return out

    if len(raw_lines) == 1:
        out = _parse_i3_single_line(raw_lines[0], str(label_anchor), int(min_words), int(tid_index), expected_words, strict_eff)
        out["matches_count"] = 1 if out.get("label") is not None and _label_matches_anchor(out.get("label"), str(label_anchor)) else 0
        out["results"] = [dict(out)]
        return out

    candidates: list[tuple[int, str]] = []
    partial_near = 0
    for idx, ln in enumerate(raw_lines):
        ex = extract_log_words(ln)
        if ex.get("label") is not None and _label_matches_anchor(ex.get("label"), str(label_anchor)):
            if int(ex.get("count", 0)) == 0:
                partial_near += 1
            else:
                candidates.append((idx, ln))

    if not candidates:
        out = {
            "ok": False,
            "label": None,
            "label_start": None,
            "label_close_pos": None,
            "tid_hex": None,
            "tid_int": None,
            "all_hex_words": [],
            "raw_hex_words": [],
            "tuple_int": None,
            "tuple_len": 0,
            "word_count": 0,
            "tid_index": int(tid_index),
            "min_words": int(min_words),
            "expected_words": (int(expected_words) if expected_words is not None else None),
            "strict": bool(strict_eff),
            "label_anchor": str(label_anchor),
            "error": "no_matching_label_data_line",
            "matches_count": 0,
            "skipped_anchor_label_only_lines": partial_near,
            "results": [],
        }
        return out

    parsed_list = [
        _parse_i3_single_line(ln, str(label_anchor), int(min_words), int(tid_index), expected_words, strict_eff)
        for _lineno, ln in candidates
    ]
    all_ok = all(r["ok"] for r in parsed_list)
    primary = dict(parsed_list[0])
    combined = dict(primary)
    combined["ok"] = bool(all_ok)
    combined["matches_count"] = len(parsed_list)
    combined["results"] = parsed_list
    combined["errors"] = [r["error"] for r in parsed_list if not r["ok"]]
    combined["skipped_anchor_label_only_lines"] = partial_near
    if not all_ok:
        combined["error"] = "one_or_more_multiline_tuples_failed_validation"
    return combined


def parse_i3(
    line_or_text: str,
    label_anchor: str = "i3",
    min_words: int = 3,
    *,
    tid_index: int = 0,
    expected_words: int | None = None,
    strict: bool = True,
    strict_length: bool | None = None,
) -> dict:
    """Public `parse_i3` wrapper returning `{label, tid_hex, all_hex_words, tuple_int, ok, ...}` dict."""
    return parse_i3_tid_tuple(
        line_or_text,
        label_anchor,
        min_words,
        tid_index=tid_index,
        expected_words=expected_words,
        strict=strict,
        strict_length=strict_length,
    )


# ---------------------------------------------------------------------------
# Bounded text line input helpers for CLI
# ---------------------------------------------------------------------------

def _read_bounded_lines_from_file(path_str: str, *, max_lines: int = 100000, max_line_chars: int = 65536) -> list[str]:
    p = Path(str(path_str))
    if not p.is_file():
        raise PinCommandError(f"--file input not found: {path_str}", code="missing_input_file")
    out_lines: list[str] = []
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        count = 0
        while count < int(max_lines):
            raw = fh.readline(int(max_line_chars) + 1)
            if not raw:
                break
            if len(raw) > int(max_line_chars):
                # Discard remainder of oversized line before moving on:
                while raw and not raw.endswith("\n"):
                    raw = fh.readline(int(max_line_chars) + 1)
                    if len(raw) <= int(max_line_chars):
                        break
                continue
            out_lines.append(raw.rstrip("\r\n"))
            count += 1
    return out_lines


# ---------------------------------------------------------------------------
# Pure memory --self-test
# ---------------------------------------------------------------------------

def _run_self_test() -> dict:
    checks: list[tuple[str, bool]] = []

    def record(name: str, cond: bool) -> None:
        checks.append((name, bool(cond)))

    crlf_raw = b"line1\r\nline2\r\nend\r"
    for step in (1, 3, 7):
        chunks = [crlf_raw[i:i + step] for i in range(0, len(crlf_raw), step)]
        lf_join = b"".join(iter_lf_normalized_chunks(chunks))
        expected_lf = crlf_raw.replace(b"\r\n", b"\n")
        record(f"lf_stream_step_{step}", lf_join == expected_lf)

    h_mem = hashlib.sha256(b"deterministic fixture").hexdigest()
    record("sha256_len64_hex", len(h_mem) == 64 and h_mem == hashlib.sha256(b"deterministic fixture").hexdigest())

    w4 = ["1111111111111111", "2222222222222222", "aaaaaaaaaaaaaaa1", "bbbbbbbbbbbbbbb2"]
    line_ex = "(i3 tag with 0123456789abcdef inside parens) " + " ".join(w4)
    ex = extract_log_words(line_ex)
    record("extract_label_inside_hex_excluded", ex["ok"] is True and ex["words_hex"] == w4 and "0123456789abcdef" not in ex["words_hex"])
    record("extract_label_start_position", line_ex[ex["label_start"]:].startswith("i3 tag"))

    fn_ok = parse_fixed_n_hex_words(line_ex, 4, strict=True)
    fn_extra = parse_fixed_n_hex_words(line_ex + " 0000000000000000", 4, strict=True)
    fn_short = parse_fixed_n_hex_words(line_ex, 5, strict=True)
    record("parse_fixed_ok", fn_ok["ok"] is True and fn_ok["count"] == 4 and fn_ok["error"] is None)
    record("parse_fixed_ambiguous_extra", fn_extra["ok"] is False and fn_extra["error"] == "ambiguous_extra_tokens")
    record("parse_fixed_fewer_graceful", fn_short["ok"] is False and fn_short["count"] == 4)

    regex_cases = [
        ("bare16", "0000000000001234", True),
        ("0x16", "0x0000000000001234", True),
        ("15hex", "000000000000123", False),
        ("17hex", "00000000000012345", False),
        ("hyphen_suffix", "tag-0000000000001234", False),
        ("identifier_prefix", "x0000000000001234", False),
    ]
    for cname, text_case, want in regex_cases:
        record(f"re_{cname}", (len(HEX16_WORD_RE.findall(text_case)) == 1) == bool(want))

    fmt_test = "0x{:016x}"
    line_i3 = '(i3 (tid) capture label 0123456789abcdef) ' + " ".join(f"{v:016x}" for v in (11, 22, 33)) + " " + fmt_test.format(0x2A7B) + " " + fmt_test.format(99)
    r_i3 = parse_i3(line_i3, label_anchor="i3", min_words=5, tid_index=3, expected_words=5, strict=True)
    record("i3_idx3_label_spaced_hex_label_fixed", r_i3["ok"] is True and r_i3["tid_hex"] == hex(0x2A7B) and r_i3["tuple_int"] == (11, 22, 33, 0x2A7B, 99))
    record("should_normalize_rule", should_normalize_lf("sample.blood", 10**9) and should_normalize_lf("small.unknown", 20) and (not should_normalize_lf("huge.bin", LARGE_SIZE_LIMIT + 1)))

    failed = [n for n, ok in checks if not ok]
    count = len(checks)
    ok_all = len(failed) == 0
    return {
        "status": "pass" if ok_all else "fail",
        "count": count,
        "passed": count - len(failed),
        "ok": bool(ok_all),
        "failed": len(failed),
        "failures_tests": failed,
    }


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------

class _PinArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise PinCommandError(f"invalid arguments: {message}", code="invalid_arguments", exit_code=2, extra={"reason": "argparse_error"})


def build_arg_parser() -> argparse.ArgumentParser:
    p = _PinArgumentParser(description="Input-snapshot SHA-256 pinning, verify, and Blood label-aware 16-hex log parser.")
    p.add_argument("--self-test", action="store_true", help="Run pure in-memory deterministic self-test and emit single-line JSON.")
    sub = p.add_subparsers(dest="subcommand")

    pin_p = sub.add_parser("pin", help="Pin input file SHAs to --manifest-out atomically.")
    pin_p.add_argument("--input", "--file", dest="pin_paths", action="append", default=[], help="Input file path (repeatable; both --input and --file accepted in order).")
    pin_p.add_argument("extra_paths", nargs="*", default=[], help="Optional positional input paths (also supported alongside flags).")
    pin_p.add_argument("--manifest-out", default=None, help="Destination path for atomically written manifest JSON.")
    pin_p.add_argument("--no-timestamp", action="store_true", default=False, help="Omit creation timestamp so manifest bytes are deterministic.")

    ver_p = sub.add_parser("verify", help="Verify current on-disk files against an existing pin manifest (read-only).")
    ver_p.add_argument("--manifest", "--manifest-path", dest="manifest", default=None, help="Manifest JSON path.")
    ver_p.add_argument("manifest_pos", nargs="?", default=None, help="Optional positional manifest path.")
    ver_p.add_argument("--verify-manifest-self-hash", dest="self_sha", default=None, help="Expected SHA-256 hex of manifest file itself (verified before trusting entries).")

    bl_p = sub.add_parser("parse-blood-log", help="Extract label-aware Blood log 16-hex data words from a line or file.")
    bl_p.add_argument("--line", default=None, help="Single log line to parse.")
    bl_p.add_argument("--text", default=None, help="Text block (lines) to parse.")
    bl_p.add_argument("--file", "--input", dest="files", action="append", default=[], help="Input log/text file to stream line-by-line (repeatable; '-' means stdin).")
    bl_p.add_argument("pos_texts", nargs="*", default=[], help="Optional positional log line text.")
    bl_p.add_argument("--label-substring", "--label", dest="label_substring", default=None, help="Optional required label substring.")
    bl_p.add_argument("--expected-count", "--expected", "--expected-words", dest="expected_count", type=int, default=None, help="Expected number of 16-hex words after label (uses strict fixed parser).")
    bl_p.add_argument("--strict", dest="strict_opt", action="store_true", default=True, help="Flag extra hex words as ambiguous_extra_tokens (default).")
    bl_p.add_argument("--no-strict", dest="strict_opt", action="store_false", help="Label extra words with extra_hex_tokens_present instead.")

    i3_p = sub.add_parser("parse-i3", help="Label-anchored positional tuple parser (supports labels with spaces and hex-like literals).")
    i3_p.add_argument("--line", default=None, help="Single line to parse.")
    i3_p.add_argument("--text", default=None, help="Text block (multiple lines including headers) to filter/parse.")
    i3_p.add_argument("--file", "--input", dest="files", action="append", default=[], help="Input text/log file (repeatable; '-' means stdin).")
    i3_p.add_argument("pos_texts", nargs="*", default=[], help="Optional positional line text.")
    i3_p.add_argument("--label-anchor", "--anchor", dest="label_anchor", default="i3", help="Label anchor word/substring (default 'i3').")
    i3_p.add_argument("--min-words", dest="min_words", type=int, default=3, help="Minimum hex word count after label (also strict exact length if --expected-words omitted and strict=True).")
    i3_p.add_argument("--tid-index", "--tid-idx", "--idx", dest="tid_index", type=int, default=0, help="Zero-based word index after label holding TID value (default 0).")
    i3_p.add_argument("--expected-words", dest="expected_words", type=int, default=None, help="Explicit physical hex word arity expected after label for strict mode / tuple slice.")
    i3_p.add_argument("--strict", dest="strict_opt", action="store_true", default=True, help="Strict exact tuple count (reject extra or short) default.")
    i3_p.add_argument("--no-strict", dest="strict_opt", action="store_false", help="Allow extra words beyond min_words (still rejects shorter lines).")
    return p


def _gather_pos_texts(args) -> str:
    parts: list[str] = []
    if getattr(args, "line", None) is not None:
        parts.append(str(args.line))
    if getattr(args, "text", None) is not None:
        parts.append(str(args.text))
    for tx in list(getattr(args, "pos_texts", None) or []):
        parts.append(str(tx))
    for f in list(getattr(args, "files", None) or []):
        if str(f) == "-":
            parts.extend(sys.stdin.read().splitlines())
        else:
            parts.extend(_read_bounded_lines_from_file(str(f)))
    return "\n".join(parts)


def _json_single_line(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")


def _run_pin_from_args(args) -> int:
    raw_paths = list(args.pin_paths or []) + [str(p) for p in (args.extra_paths or [])]
    label_paths = [str(p) for p in raw_paths]
    out_path = args.manifest_out
    if not out_path:
        raise PinCommandError("pin requires --manifest-out PATH", code="missing_manifest_out")

    # Refuse manifest-out overlapping any input before hashing so an existing input can never be overwritten:
    manifest = build_pin_manifest(
        label_paths,
        include_timestamp=(not bool(args.no_timestamp)),
        chunk_bytes=CHUNK_BYTES,
    )
    manifest_sha = write_manifest_atomic(manifest, str(out_path), guard_inputs=label_paths)
    resp = {
        "status": "pass",
        "ok": True,
        "schema": MANIFEST_SCHEMA,
        "manifest_out": _normalized_input_label(str(out_path)),
        "manifest_file_sha256": manifest_sha,
        "hash_chunk_bytes": CHUNK_BYTES,
        "files_pinned": len(manifest["files"]),
        "count": len(manifest["files"]),
    }
    _json_single_line(resp)
    return 0


def _run_verify_from_args(args) -> int:
    mpath = args.manifest or args.manifest_pos
    if not mpath:
        raise PinCommandError("verify requires --manifest PATH", code="missing_manifest_arg")
    rc, obj = verify_from_disk(str(mpath), expected_self_sha256=args.self_sha)
    _json_single_line(obj)
    return int(rc)


def _run_parse_blood_from_args(args) -> int:
    text = _gather_pos_texts(args)
    if not text.strip():
        raise PinCommandError("parse-blood-log requires --line, --text, positional text, or --file with content", code="missing_log_input")
    lines = [ln for ln in text.split("\n") if ln.strip()]
    strict_val = bool(args.strict_opt)

    if args.expected_count is not None:
        res_list = [
            parse_fixed_n_hex_words(ln, int(args.expected_count), args.label_substring, strict=strict_val)
            for ln in lines
        ]
        if len(res_list) == 1:
            resp = dict(res_list[0])
        else:
            all_ok = all(r["ok"] for r in res_list)
            first = res_list[0]
            resp = {
                "ok": all_ok,
                "status": "pass" if all_ok else "fail",
                "count": len(res_list),
                "lines_matched": sum(1 for r in res_list if r["ok"]),
                "words_hex": first["words_hex"],
                "words_int": first["words_int"],
                "label": first["label"],
                "error": next((r["error"] for r in res_list if not r["ok"]), None),
                "failures": [r for r in res_list if not r["ok"]],
                "results": res_list,
            }
            _json_single_line(resp)
            return 0 if all_ok else 1
        ok_single = bool(resp["ok"])
        resp["status"] = "pass" if ok_single else "fail"
        _json_single_line(resp)
        return 0 if ok_single else 1

    ex_list = [extract_log_words(ln) for ln in lines]
    if args.label_substring is not None:
        ex_list = [e for e in ex_list if e.get("label") is not None and str(args.label_substring) in str(e["label"])]
        if not ex_list:
            resp = {"ok": False, "status": "fail", "label": None, "words_hex": [], "words_int": [], "count": 0, "error": "label_substring_not_found"}
            _json_single_line(resp)
            return 1

    if len(ex_list) == 1:
        resp = dict(ex_list[0])
        resp["status"] = "pass" if resp["ok"] else "fail"
        _json_single_line(resp)
        return 0 if resp["ok"] else 1

    all_ok = all(r["ok"] for r in ex_list)
    total_words = sum(int(r["count"]) for r in ex_list)
    resp = {
        "ok": bool(all_ok),
        "status": "pass" if all_ok else "fail",
        "count": int(total_words),
        "line_count": len(ex_list),
        "words_hex": [w for r in ex_list for w in r["words_hex"]],
        "words_int": [wi for r in ex_list for wi in r["words_int"]],
        "label": ex_list[0]["label"] if ex_list else None,
        "results": ex_list,
        "error": None if all_ok else "one_or_more_lines_failed_extraction",
    }
    _json_single_line(resp)
    return 0 if resp["ok"] else 1


def _run_parse_i3_from_args(args) -> int:
    text = _gather_pos_texts(args)
    if not text.strip():
        raise PinCommandError("parse-i3 requires --line, --text, positional text, or --file with content", code="missing_i3_input")
    parsed = parse_i3_tid_tuple(
        text,
        args.label_anchor,
        args.min_words,
        tid_index=args.tid_index,
        expected_words=args.expected_words,
        strict=bool(args.strict_opt),
    )
    resp = dict(parsed)
    resp["status"] = "pass" if resp["ok"] else "fail"
    _json_single_line(resp)
    return 0 if resp["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    use_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        parser = build_arg_parser()
        args = parser.parse_args(use_argv)
        if bool(getattr(args, "self_test", False)) and not getattr(args, "subcommand", None):
            res_st = _run_self_test()
            _json_single_line(res_st)
            return 0 if res_st.get("status") == "pass" and res_st.get("ok") is True else 1

        sub = getattr(args, "subcommand", None)
        if sub == "pin":
            return int(_run_pin_from_args(args))
        if sub == "verify":
            return int(_run_verify_from_args(args))
        if sub == "parse-blood-log":
            return int(_run_parse_blood_from_args(args))
        if sub == "parse-i3":
            return int(_run_parse_i3_from_args(args))
        if getattr(args, "self_test", False):
            res_st = _run_self_test()
            _json_single_line(res_st)
            return 0 if res_st.get("status") == "pass" else 1
        raise PinCommandError("missing subcommand (expected pin, verify, parse-blood-log, or parse-i3; or --self-test)", code="missing_subcommand")
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        return 0
    except PinCommandError as exc:
        payload = {
            "status": "error" if int(exc.exit_code) == 2 else "fail",
            "ok": False,
            "error": exc.code,
            "code": exc.code,
            "message": exc.message,
        }
        for k, v in exc.extra.items():
            if k not in payload:
                payload[k] = v
        _json_single_line(payload)
        return int(exc.exit_code)
    except (OSError, ValueError, KeyError) as exc:
        payload = {"status": "error", "ok": False, "error": type(exc).__name__, "detail": str(exc)}
        if isinstance(exc, FileNotFoundError):
            payload["reason"] = "missing_file"
        _json_single_line(payload)
        return 2
    except Exception as exc:
        payload = {"status": "error", "ok": False, "error": f"internal_{type(exc).__name__}", "detail": str(exc)[:400]}
        _json_single_line(payload)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
