#!/usr/bin/env python3
"""Offline pcap field extraction wrapper around tshark (-n -r <file>, never live capture).

Pure stdlib. Streams tshark CSV straight to binary file handles, streams -G fields
records via bounded line buffers into tiny per-request sets, and converts CSV to JSONL
one row at a time without retaining rows in memory.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Iterable, Iterator

TOOL_NAME = "ReTsharkExtract"
TOOL_VERSION = "1.0.0"
CHUNK_BYTES = 1024 * 1024
MAX_PCAP_BYTES = 32 * 1024 * 1024 * 1024
MAX_FIELDS_COUNT = 64
MAX_FIELD_LEN = 160
MAX_FIELD_SIZE_LIMIT = 16 * 1024 * 1024
FIELD_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_-]+){0,6}$")
HELP_TOKENS = ("-G", "-r", "-Y", "-T", "-e", "-E", "-c")
E_OPTION_NAMES = ("header", "separator", "quote", "occurrence", "aggregator")
ZERO_MATCH_NOTE = "filter_returned_zero_matches_is_valid_empty_result"


class ToolInputError(Exception):
    """Typed input refusal surfaced as one single-line JSON with exit code 2."""

    def __init__(self, message: str, category: str = "cli", error_code=None, extra=None):
        super().__init__(message)
        self.message = str(message)
        self.category = category
        code = error_code
        if code is None and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,80}", self.message):
            code = self.message
        self.error_code = code or category
        self.extra = dict(extra) if isinstance(extra, dict) else {}


class ToolArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ToolInputError(message, category="cli", error_code="cli_invalid_arguments")


class CsvValidationError(ValueError):
    def __init__(self, reason: str, line_number: int = 0, expected_columns=None, got_columns=None, detail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.line_number = int(line_number)
        self.expected_columns = expected_columns
        self.got_columns = got_columns
        self.detail = detail[:400]


class SupportFlags(dict):
    def __bool__(self):
        return all(bool(v) for v in self.values())


def child_env() -> dict:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def no_window_flags() -> int:
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0))


def windows_hidden_startupinfo():
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
    si.wShowWindow = 0
    return si


def resolve_program_command(exe_path_str) -> list:
    s = str(exe_path_str)
    if s.lower().endswith(".py"):
        return [str(sys.executable), "-B", s]
    return [s]


def _is_under(child: Path, parent: Path) -> bool:
    try:
        common = os.path.commonpath([os.path.normcase(str(child)), os.path.normcase(str(parent))])
        return common == os.path.normcase(str(parent))
    except (ValueError, OSError):
        return False


def ensure_safe_out_dir(path, work_root=None) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw:
        raise ToolInputError("out_dir_invalid_text", error_code="unsafe_out_dir")
    resolved = Path(raw).expanduser().resolve()
    if work_root is not None:
        wr = Path(str(work_root)).expanduser().resolve()
        if not _is_under(resolved, wr):
            raise ToolInputError("out_dir_outside_work_root", error_code="unsafe_out_dir")
    for root in (
        Path("C:/Windows"),
        Path("C:/Program Files"),
        Path("C:/Program Files (x86)"),
        Path(__file__).resolve().parents[1],
        Path(__file__).resolve().parents[1] / "tools",
        Path(__file__).resolve().parents[1] / "lab",
    ):
        if _is_under(resolved, root):
            raise ToolInputError("out_dir_forbidden_system_or_workbench_prefix", error_code="unsafe_out_dir")
    for part in [str(p).lower() for p in resolved.parts]:
        if part in (".git", ".omp", "lab"):
            raise ToolInputError("out_dir_forbidden_directory_component", error_code="unsafe_out_dir")
    if _is_under(resolved, Path(__file__).resolve().parent):
        raise ToolInputError("out_dir_inside_module_directory", error_code="unsafe_out_dir")
    if resolved == Path(resolved.anchor):
        raise ToolInputError("out_dir_is_filesystem_root", error_code="unsafe_out_dir")
    return resolved


def is_safe_relative_path(rel) -> bool:
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return False
    if rel.startswith(("/", "\\")) or ":" in rel:
        return False
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if ".." in Path(rel).parts or PureWindowsPath(rel).is_absolute() or PureWindowsPath(rel).drive:
        return False
    return not (Path(rel).is_absolute() or Path(rel).drive)


def hash_file_sha256(path, chunk_size: int = CHUNK_BYTES) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def canonical_receipt_sha256(receipt_without_sha: dict) -> str:
    text = json.dumps(receipt_without_sha, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f"{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(str(tmp), str(path))
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            try:
                os.remove(str(tmp))
            except OSError:
                return


def write_receipt(run_dir: Path, receipt_core: dict) -> Path:
    receipt = dict(receipt_core)
    receipt["receipt_sha256"] = canonical_receipt_sha256(receipt)
    atomic_write_json(run_dir / "receipt.json", receipt)
    receipt_core["receipt_sha256"] = receipt["receipt_sha256"]
    return run_dir / "receipt.json"


def artifact_entries(run_dir: Path, relative_names: Iterable[str]) -> dict:
    artifacts = {}
    for rel in relative_names:
        p = run_dir / rel
        if p.is_file():
            artifacts[str(rel).replace("\\", "/")] = {
                "bytes": int(p.stat().st_size),
                "sha256": hash_file_sha256(p),
            }
    return artifacts


def fresh_run_dir(out_root: Path, prefix: str = "extract") -> Path:
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    for _ in range(50):
        candidate = out_root / f"{prefix}_{stamp}_{secrets.token_hex(4)}"
        try:
            candidate.mkdir(parents=False, exist_ok=False)
            return candidate
        except FileExistsError:
            continue
    raise OSError("could_not_create_unique_run_dir")


def compact_bounded(obj, char_limit: int = 14000) -> str:
    try:
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        text = json.dumps({"status": "error", "ok": False, "error_code": "unserializable_output"})
    if len(text.encode("utf-8", errors="replace")) <= min(char_limit, 15500):
        return text
    keys = (
        "status", "ok", "error_code", "error_kind", "error_type", "run_id", "returncode",
        "tshark_returncode", "rows_total", "row_count", "timed_out", "verified_files", "min_rows", "max_packets",
    )
    out = {k: obj[k] for k in keys if isinstance(obj, dict) and k in obj}
    if isinstance(obj, dict):
        if isinstance(obj.get("reasons"), list):
            out["reasons"] = [str(x)[:180] for x in obj["reasons"][:12]]
        if isinstance(obj.get("unknown_fields"), list):
            out["unknown_fields"] = [str(x)[:80] for x in obj["unknown_fields"][:16]]
        if isinstance(obj.get("fields"), list):
            out["field_count"] = len(obj["fields"])
        for k, v in obj.items():
            if isinstance(v, str) and v and len(v) <= 128 and ("sha256" in k):
                out[k] = v[:64]
        if isinstance(obj.get("sample_records"), list):
            out["sample_preview_first2"] = [
                {k: str(v)[:60] for k, v in list(r.items())[:6]} for r in obj["sample_records"][:2] if isinstance(r, dict)
            ]
        out["summary_truncated_for_stdout"] = True
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))[:char_limit]


def print_json_line(obj) -> None:
    sys.stdout.write(compact_bounded(obj) + "\n")
    sys.stdout.flush()


def emit_error_brief(exc: Exception, code: str, msg: str) -> None:
    payload = {"status": "error", "ok": False, "error_code": code, "message": str(msg)[:400], "error_type": type(exc).__name__}
    if isinstance(exc, ToolInputError) and exc.extra:
        for k, v in exc.extra.items():
            payload[k] = v if isinstance(v, (int, bool, type(None))) else (list(v)[:64] if isinstance(v, list) else str(v)[:300])
    print_json_line(payload)


def validate_field_name(field) -> str:
    if not isinstance(field, str) or not (2 <= len(field) <= MAX_FIELD_LEN) or not FIELD_NAME_RE.fullmatch(field):
        raise ToolInputError("invalid_field_syntax", error_code="invalid_field_syntax", extra={"bad_field": str(field)[:80]})
    return field


def parse_fields_arguments(fields_items=None, field_items=None) -> list:
    raw_parts = []
    for item in fields_items or ():
        if not isinstance(item, str):
            raise ToolInputError("invalid_fields_arg", error_code="invalid_field_syntax")
        raw_parts.extend(item.split(","))
    for item in field_items or ():
        if not isinstance(item, str):
            raise ToolInputError("invalid_fields_arg", error_code="invalid_field_syntax")
        raw_parts.append(item)
    cleaned = []
    for piece in raw_parts:
        if "\x00" in piece or "\n" in piece or "\r" in piece or "\t" in piece:
            raise ToolInputError("invalid_field_syntax", error_code="invalid_field_syntax")
        f = piece.strip(" ")
        validate_field_name(f)
        cleaned.append(f)
    if not (1 <= len(cleaned) <= MAX_FIELDS_COUNT):
        raise ToolInputError("fields_count_out_of_range_1_64", error_code="invalid_field_count")
    return cleaned


def validate_display_filter(value):
    if value is None:
        return None
    if not isinstance(value, str) or not (1 <= len(value) <= 2048) or any(c in value for c in ("\x00", "\r", "\n")):
        raise ToolInputError("display_filter_length_or_chars_invalid", error_code="invalid_display_filter")
    return value


def discover_tshark(tshark_exe=None) -> Path:
    if tshark_exe:
        p = Path(str(tshark_exe)).expanduser()
        try:
            ok = p.is_file()
        except OSError:
            ok = False
        if not ok:
            raise ToolInputError(f"tshark_not_found: {str(tshark_exe)[:120]}", error_code="tshark_not_found")
        return p.resolve()
    candidates = []
    env_path = os.environ.get("TSHARK_EXE")
    if env_path:
        candidates.append(Path(env_path))
    which_hit = shutil.which("tshark")
    if which_hit:
        candidates.append(Path(which_hit))
    candidates.extend([Path("C:/Program Files/Wireshark/tshark.exe"), Path("C:/Program Files (x86)/Wireshark/tshark.exe")])
    for cand in candidates:
        try:
            if cand.is_file():
                return cand.resolve()
        except OSError:
            continue
    raise ToolInputError("tshark_not_found", error_code="tshark_not_found")


def assert_no_capture_args(argv: Iterable[str]) -> list:
    out = []
    for item in argv:
        s = str(item)
        if "\x00" in s or s in ("-i", "--interface", "--capture"):
            raise ValueError("live capture argument forbidden in argv: " + s)
        if s.startswith("--interface=") or s.startswith("--capture=") or s.startswith("--capture-filter"):
            raise ValueError("live capture argument forbidden in argv: " + s)
        out.append(s)
    return out


def build_tshark_extract_argv(
    tshark_exe, absolute_input_pcap, fields, display_filter=None, max_packets=0, help_tokens=None
) -> list:
    prefix = [str(tshark_exe)] if isinstance(tshark_exe, (str, Path)) else [str(x) for x in tshark_exe]
    clean_fields = [validate_field_name(f) for f in fields]
    clean_filter = validate_display_filter(display_filter)
    if not isinstance(max_packets, int) or isinstance(max_packets, bool) or max_packets < 0:
        raise ValueError("max_packets must be a nonnegative int")
    argv = prefix + ["-n", "-r", str(Path(absolute_input_pcap).resolve())]
    if clean_filter is not None:
        argv += ["-Y", clean_filter]
    emit_c = max_packets > 0 and (help_tokens is None or bool(help_tokens.get("-c")))
    if emit_c:
        argv += ["-c", str(max_packets)]
    argv += [
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=a",
        "-E", "aggregator=,",
    ]
    for f in clean_fields:
        argv += ["-e", f]
    return assert_no_capture_args(argv)


def token_present_in_text(text: str, token: str) -> bool:
    pattern = r"(?<![\w-])" + re.escape(token) + r"(?![\w])"
    return re.search(pattern, text) is not None


def check_supported_cli_tokens(help_text: str, tokens) -> SupportFlags:
    text = help_text or ""
    result = SupportFlags()
    for tok in tokens:
        result[str(tok)] = token_present_in_text(text, str(tok))
    return result


def verify_tshark_help_options(help_text: str, require_display_filter: bool = False) -> dict:
    needed = ["-n", "-r", "-G", "-T", "-e", "-E"] + (["-Y"] if require_display_filter else [])
    flags = check_supported_cli_tokens(help_text, list(HELP_TOKENS) + ["-n"])
    missing_fast = [t for t in needed if not flags.get(t, False)]
    if missing_fast:
        raise ToolInputError(
            "tshark_missing_required_cli_tokens",
            category="unsupported_tshark_version",
            error_code="unsupported_tshark_options",
            extra={"missing_tokens": missing_fast},
        )
    missing_e = []
    for name in E_OPTION_NAMES:
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"\s*=", help_text or "") is None:
            missing_e.append(name)
    if missing_e:
        raise ToolInputError(
            "tshark_missing_E_format_options",
            category="unsupported_tshark_version",
            error_code="unsupported_tshark_options",
            extra={"missing_e_options": missing_e},
        )
    return {
        "flags_supported_in_help": {k: bool(flags.get(k)) for k in HELP_TOKENS},
        "flags_shared": True,
        "e_options_verified": list(E_OPTION_NAMES),
        "required_tokens_present": list(needed),
    }


def iter_bounded_lines(
    stream, chunk_size: int = 65536, max_line_bytes: int = 2 * 1024 * 1024, stats: dict = None
) -> Iterator[bytes]:
    buf = bytearray()
    dropping = False
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            if not dropping and buf:
                if stats is not None:
                    stats["yielded_lines"] = stats.get("yielded_lines", 0) + 1
                yield bytes(buf)
                buf.clear()
            break
        start, n = 0, len(chunk)
        while start < n:
            nl = chunk.find(b"\n", start)
            has_nl = nl >= 0
            stop = n if not has_nl else nl + 1
            seg = chunk[start:stop]
            start = stop
            if dropping:
                if has_nl:
                    dropping = False
                    if stats is not None:
                        stats["dropped_oversized_lines"] = stats.get("dropped_oversized_lines", 0) + 1
                continue
            if len(buf) + len(seg) > max_line_bytes:
                dropping = not has_nl
                if has_nl and stats is not None:
                    stats["dropped_oversized_lines"] = stats.get("dropped_oversized_lines", 0) + 1
                buf.clear()
                continue
            buf.extend(seg)
            if has_nl:
                line = bytes(buf)
                buf.clear()
                if stats is not None:
                    stats["yielded_lines"] = stats.get("yielded_lines", 0) + 1
                yield line


def match_g_field_line(raw: bytes, still_wanted: set) -> str:
    if not isinstance(raw, (bytes, bytearray)) or not raw.startswith(b"F\t"):
        return ""
    parts = bytes(raw).decode("utf-8", "replace").rstrip("\r\n").split("\t")
    if len(parts) >= 3 and parts[0] == "F" and parts[2] in still_wanted:
        return parts[2]
    return ""


def parse_g_fields_lines(raw_lines: Iterable[bytes], wanted_fields, stats: dict = None) -> set:
    wanted = set(wanted_fields)
    found = set()
    for raw in raw_lines:
        if stats is not None:
            stats["lines_parsed"] = stats.get("lines_parsed", 0) + 1
        hit = match_g_field_line(raw, wanted)
        if hit:
            found.add(hit)
    return found


def _index_target_file(tshark_cmd: list) -> Path:
    cmd = [str(x) for x in tshark_cmd]
    if cmd and Path(cmd[0]).name.lower() in ("python.exe", "python", "python3.exe", "python3") and len(cmd) >= 3:
        if str(cmd[2]).lower().endswith(".py"):
            return Path(cmd[2]).resolve()
    for item in cmd[:4]:
        if str(item).lower().endswith(".py") and Path(str(item)).is_file():
            return Path(str(item)).resolve()
    return Path(str(cmd[0])).resolve()


def _binary_identity(tshark_cmd: list) -> dict:
    target = _index_target_file(tshark_cmd)
    st = target.stat()
    return {
        "sha256": hash_file_sha256(target),
        "bytes": int(st.st_size),
        "mtime_ns": int(getattr(st, "st_mtime_ns", 0)),
    }


def _load_cache_json(path: Path) -> dict:
    try:
        if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}


def kill_spawned_process_tree(proc: subprocess.Popen, graceful_first: bool = False) -> None:
    if proc is None:
        return
    if graceful_first and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if proc.poll() is None and os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                shell=False,
                check=False,
                creationflags=no_window_flags(),
                env=child_env(),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return


_HELP_MEMO = {}


def probe_tshark_help(tshark_cmd, cache_dir, timeout_s: int = 30) -> dict:
    cache_root = Path(str(cache_dir)).resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    identity = _binary_identity(tshark_cmd)
    memo = _HELP_MEMO.get(identity["sha256"])
    if isinstance(memo, dict) and memo.get("bytes") == identity["bytes"]:
        return {"help_text": memo["text"], "returncode": memo["rc"], "cache_hit": True, "timed_out": False}
    timed_out, rc = False, -1
    with tempfile.TemporaryFile(dir=str(cache_root)) as fo, tempfile.TemporaryFile(dir=str(cache_root)) as fe:
        proc = subprocess.Popen(
            list(tshark_cmd) + ["-h"],
            shell=False, cwd=str(cache_root), stdin=subprocess.DEVNULL, stdout=fo, stderr=fe,
            env=child_env(), creationflags=no_window_flags(), startupinfo=windows_hidden_startupinfo(),
        )
        try:
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_spawned_process_tree(proc)
            rc = proc.returncode if proc.returncode is not None else -9
        fo.seek(0)
        text = fo.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
    if len(_HELP_MEMO) >= 16:
        _HELP_MEMO.clear()
    _HELP_MEMO[identity["sha256"]] = {"bytes": identity["bytes"], "text": text, "rc": rc}
    return {"help_text": text, "returncode": rc, "timed_out": timed_out, "cache_hit": False}


def check_fields_support(tshark_cmd, requested_fields, cache_dir) -> tuple:
    fields = [validate_field_name(f) for f in requested_fields]
    if not (1 <= len(fields) <= MAX_FIELDS_COUNT):
        raise ToolInputError("fields_count_out_of_range_1_64", error_code="invalid_field_count")
    cache_root = Path(str(cache_dir)).resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    identity = _binary_identity(tshark_cmd)
    cache_path = cache_root / "fields_index_small.json"
    blob = _load_cache_json(cache_path)
    by_binary = blob.get("by_binary_sha256")
    if not isinstance(by_binary, dict):
        by_binary = {}
    entry = by_binary.get(identity["sha256"])
    cached_map = {}
    if isinstance(entry, dict) and entry.get("bytes") == identity["bytes"] and entry.get("mtime_ns") == identity["mtime_ns"]:
        raw_map = entry.get("fields")
        if isinstance(raw_map, dict):
            cached_map = {str(k): bool(v) for k, v in list(raw_map.items())[:512]}

    missing_from_cache = [f for f in fields if f not in cached_map]
    found = set(f for f, ok in cached_map.items() if ok and f in set(fields))
    gdump_rc = None
    stopped_early, timed_out = False, False

    if missing_from_cache:
        still = set(missing_from_cache)
        all_wanted = set(fields)
        cmd = list(tshark_cmd) + ["-G", "fields"]
        proc = subprocess.Popen(
            cmd,
            shell=False,
            cwd=str(cache_root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=child_env(),
            creationflags=no_window_flags(),
            startupinfo=windows_hidden_startupinfo(),
        )
        t0 = time.monotonic()
        try:
            for raw_line in iter_bounded_lines(proc.stdout, chunk_size=65536, max_line_bytes=2 * 1024 * 1024):
                if time.monotonic() - t0 > 120.0:
                    timed_out = True
                    break
                hit = match_g_field_line(raw_line, still)
                if hit:
                    found.add(hit)
                    still.discard(hit)
                if not still:
                    stopped_early = True
                    break
        finally:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except OSError:
                pass
            kill_spawned_process_tree(proc, graceful_first=True)
            gdump_rc = proc.returncode if proc.returncode is not None else -1
        if timed_out:
            raise ToolInputError("tshark_G_fields_timeout", error_code="tshark_g_fields_timeout")
        if not stopped_early and gdump_rc != 0:
            raise ToolInputError(f"tshark_G_fields_failed_returncode_{gdump_rc}", error_code="tshark_g_fields_failed")

    merged_map = dict(cached_map)
    for f in missing_from_cache:
        merged_map[f] = f in found
    # Bound per-binary map to requested checked fields plus prior valid limited entries.
    merged_trim = {k: v for k, v in merged_map.items() if v or k in fields}
    if len(merged_trim) > 512:
        merged_trim = dict(list(merged_trim.items())[:512])
    by_binary[identity["sha256"]] = {
        "sha256": identity["sha256"],
        "bytes": identity["bytes"],
        "mtime_ns": identity["mtime_ns"],
        "fields": merged_trim,
    }
    if len(by_binary) > 32:
        for k in list(by_binary.keys())[:-32]:
            by_binary.pop(k, None)
    try:
        atomic_write_json(cache_path, {"by_binary_sha256": by_binary})
    except OSError:
        pass

    helper = probe_tshark_help(tshark_cmd, cache_root)
    flags = check_supported_cli_tokens(helper["help_text"], list(HELP_TOKENS))
    supported = [f for f in fields if merged_trim.get(f, False)]
    unknown = [f for f in fields if not merged_trim.get(f, False)]
    return supported, unknown, flags


def count_newlines_streaming(path, chunk_size: int = CHUNK_BYTES) -> tuple:
    count, total, last_byte = 0, 0, b""
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            total += len(buf)
            last_byte = buf[-1:]
            count += buf.count(b"\n")
    return int(count), bool(total == 0 or last_byte == b"\n")


def stream_csv_to_jsonl(csv_path, jsonl_out_path, fields, sample_rows: int = 10, preview_char_limit: int = 512) -> dict:
    expected_fields = [str(f) for f in fields]
    out_target = Path(jsonl_out_path)
    old_limit = csv.field_size_limit()
    csv.field_size_limit(min(MAX_FIELD_SIZE_LIMIT, 2**31 - 1))
    rows_total = 0
    sample_records = []
    try:
        with open(csv_path, "r", encoding="utf-8", errors="strict", newline="") as fin:
            reader = csv.reader(fin)
            try:
                header = next(reader)
            except StopIteration:
                raise CsvValidationError("csv_header_missing", line_number=reader.line_num) from None
            if header != expected_fields:
                raise CsvValidationError(
                    "csv_header_mismatch",
                    line_number=reader.line_num,
                    expected_columns=len(expected_fields),
                    got_columns=len(header),
                    detail=f"expected_first={expected_fields[:3]} got_first={header[:3]}",
                )
            with open(out_target, "w", encoding="utf-8", newline="\n") as fout:
                for row in reader:
                    if len(row) != len(expected_fields):
                        raise CsvValidationError(
                            "field_column_count_mismatch",
                            line_number=reader.line_num,
                            expected_columns=len(expected_fields),
                            got_columns=len(row),
                        )
                    rows_total += 1
                    obj = dict(zip(expected_fields, row))
                    fout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
                    if len(sample_records) < sample_rows:
                        sample_records.append({
                            k: (v[:preview_char_limit] if len(v) > preview_char_limit else v) for k, v in obj.items()
                        })
    finally:
        csv.field_size_limit(old_limit)
    nl_count, ends_lf = count_newlines_streaming(out_target)
    if nl_count != rows_total or not ends_lf:
        raise CsvValidationError("jsonl_newline_count_mismatch", line_number=nl_count)
    return {"rows_total": rows_total, "row_count": rows_total, "sample_records": sample_records, "records_newline_lines": nl_count}


def classify_display_filter_failure(stderr_text: str, display_filter_given: bool) -> str:
    if not display_filter_given:
        return "tshark_error"
    low = (stderr_text or "").lower()
    markers = (
        "display filter", "syntax error", "invalid filter", "unexpected end of filter",
        "filter expression", "unrecognized display filter", "unexpected token in filter",
    )
    return "display_filter_invalid" if any(m in low for m in markers) else "tshark_error"


def verify_receipt(receipt_path, check_input: bool = True) -> tuple:
    p = Path(str(receipt_path))
    if not p.is_file():
        raise FileNotFoundError(f"receipt file not found: {p}")
    if p.stat().st_size > 64 * 1024 * 1024:
        raise ToolInputError("receipt_file_too_large", error_code="malformed_receipt_file")
    try:
        receipt = json.loads(p.read_text(encoding="utf-8"))
    except UnicodeDecodeError as e:
        raise ToolInputError(f"receipt_not_utf8: {e}", error_code="malformed_receipt_file") from None
    if not isinstance(receipt, dict):
        raise ToolInputError("receipt_root_not_object", error_code="malformed_receipt_file")

    reasons = []
    expected_self = receipt.get("receipt_sha256")
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    actual_self = canonical_receipt_sha256(body)
    if not isinstance(expected_self, str):
        reasons.append("receipt_sha256_missing_or_not_string")
    elif expected_self != actual_self:
        reasons.append("receipt_sha256_mismatch")

    receipt_dir = p.resolve().parent
    artifacts = receipt.get("artifacts")
    verified_files = 0
    if not isinstance(artifacts, dict) or not artifacts:
        reasons.append("artifacts_map_missing_or_empty")
        artifacts = {} if not isinstance(artifacts, dict) else artifacts

    for idx, (rel, meta) in enumerate(artifacts.items()):
        label = rel if is_safe_relative_path(rel) and len(rel) < 160 else f"artifact_index_{idx}"
        if not is_safe_relative_path(rel) or Path(rel).is_absolute() or ".." in Path(rel).parts:
            reasons.append(f"unsafe_relative_artifact_path:{label}")
            continue
        target = (receipt_dir / rel).resolve()
        bad = None
        if not target.is_relative_to(receipt_dir) or target == receipt_dir:
            bad = "artifact_escapes_receipt_directory"
        elif not isinstance(meta, dict) or type(meta.get("bytes")) is not int or not isinstance(meta.get("sha256"), str):
            bad = "artifact_metadata_invalid"
        elif not target.is_file():
            bad = "artifact_missing"
        elif int(target.stat().st_size) != meta["bytes"]:
            bad = "artifact_size_mismatch"
        elif hash_file_sha256(target) != meta["sha256"].lower():
            bad = "artifact_sha256_mismatch"
        if bad:
            reasons.append(f"{bad}:{label}")
        else:
            verified_files += 1

    if "records.jsonl" in artifacts and isinstance(receipt.get("rows_total"), int):
        rec_path = (receipt_dir / "records.jsonl").resolve()
        if rec_path.is_file() and rec_path.is_relative_to(receipt_dir):
            nl_count, ends_lf = count_newlines_streaming(rec_path)
            exp_rows = receipt["rows_total"]
            if nl_count != exp_rows or (exp_rows > 0 and not ends_lf):
                reasons.append("records_jsonl_line_count_mismatch")

    if "fields.csv" in artifacts and isinstance(receipt.get("fields"), list):
        fcsv = (receipt_dir / "fields.csv").resolve()
        if fcsv.is_file() and fcsv.is_relative_to(receipt_dir):
            try:
                with open(fcsv, "r", encoding="utf-8", errors="strict", newline="") as fh:
                    first = fh.readline(2 * 1024 * 1024)
                head = next(csv.reader([first])) if first else None
                if head != receipt["fields"]:
                    reasons.append("fields_csv_header_mismatch")
            except (UnicodeDecodeError, csv.Error) as e:
                reasons.append(f"fields_csv_header_unreadable:{type(e).__name__}")

    if check_input and "input_pcap" in receipt and "input_pcap_sha256" in receipt:
        input_p = Path(str(receipt["input_pcap"]))
        try:
            if not input_p.is_file():
                reasons.append("input_pcap_missing")
            else:
                exp_bytes = receipt.get("input_pcap_bytes")
                if isinstance(exp_bytes, int) and input_p.stat().st_size != exp_bytes:
                    reasons.append("input_pcap_size_changed")
                elif hash_file_sha256(input_p) != str(receipt["input_pcap_sha256"]).lower():
                    reasons.append("input_pcap_sha256_changed")
        except OSError as e:
            reasons.append(f"input_pcap_check_error:{type(e).__name__}")

    return not reasons, reasons, {"verified_files": verified_files, "receipt_sha256": actual_self}


def _check_pcap_input(pcap_str) -> Path:
    p = Path(str(pcap_str)).expanduser().resolve()
    try:
        if not p.is_file():
            raise ToolInputError("input_pcap_not_found", error_code="input_pcap_missing")
        size = p.stat().st_size
    except OSError as e:
        raise ToolInputError(f"input_pcap_stat_failed: {type(e).__name__}", error_code="input_pcap_missing") from None
    if size < 24 or size > MAX_PCAP_BYTES:
        raise ToolInputError(
            f"input_pcap_size_out_of_bounds_{size}", error_code="input_pcap_invalid_size",
            extra={"input_size_bytes": int(size)},
        )
    return p


def _bounded_int(name: str, val, lo: int, hi: int) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or not (lo <= val <= hi):
        raise ToolInputError(f"{name}_out_of_bounds_{lo}_{hi}", error_code="invalid_option_range")
    return int(val)


def _prepare_request(args):
    fields = parse_fields_arguments(args.fields, args.field)
    display_filter = validate_display_filter(args.display_filter)
    limits = {
        "min_rows": _bounded_int("min_rows", args.min_rows, 0, 10**9),
        "max_packets": _bounded_int("max_packets", args.max_packets, 0, 10**9),
        "sample_rows": _bounded_int("sample_rows", args.sample_rows, 1, 100),
        "timeout_s": _bounded_int("timeout_s", args.timeout_s, 5, 1800),
    }
    tshark_path = discover_tshark(args.tshark_exe)
    tshark_cmd = resolve_program_command(str(tshark_path))
    pcap_path = _check_pcap_input(args.input_pcap)
    out_root = ensure_safe_out_dir(args.out, work_root=args.work_root)
    out_root.mkdir(parents=True, exist_ok=True)
    cache_dir = Path(str(args.cache_dir)).expanduser().resolve() if args.cache_dir else (out_root / ".tshark_cache").resolve()
    if args.cache_dir:
        ensure_safe_out_dir(cache_dir, work_root=args.work_root)
    cache_dir.mkdir(parents=True, exist_ok=True)
    help_info = probe_tshark_help(tshark_cmd, cache_dir, timeout_s=min(limits["timeout_s"], 30))
    help_check = verify_tshark_help_options(help_info["help_text"], require_display_filter=display_filter is not None)
    supported, unknown, flags = check_fields_support(tshark_cmd, fields, cache_dir)
    if unknown:
        raise ToolInputError("unknown_fields", error_code="unknown_fields", extra={"unknown_fields": unknown, "supported_fields": supported})
    argv = build_tshark_extract_argv(
        tshark_cmd, str(pcap_path), fields, display_filter=display_filter,
        max_packets=limits["max_packets"], help_tokens=flags,
    )
    return {**limits, "fields": fields, "display_filter": display_filter, "tshark_path": tshark_path,
            "tshark_cmd": tshark_cmd, "pcap_path": pcap_path, "out_root": out_root, "cache_dir": cache_dir,
            "supported": supported, "unknown": unknown, "flags": flags, "help_check": help_check, "argv": argv}


def run_status(args) -> tuple:
    path = None
    version_info = []
    try:
        p0 = discover_tshark(args.tshark_exe)
        proc = subprocess.Popen(
            resolve_program_command(str(p0)) + ["-v"],
            shell=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=child_env(),
            creationflags=no_window_flags(),
        )
        try:
            raw, _ = proc.communicate(timeout=15)
        finally:
            kill_spawned_process_tree(proc, graceful_first=True)
        version_info = (raw or b"").decode("utf-8", errors="replace").splitlines()[:1]
        path = p0
    except (ToolInputError, OSError) as e:
        version_info = [str(e)[:120]]
    info = {
        "status": "pass", "ok": True, "tool": TOOL_NAME, "tool_version": TOOL_VERSION,
        "tshake_found": path is not None, "tshark_path": str(path) if path else None,
        "tshark_sha256": hash_file_sha256(path) if path else None, "version_lines": version_info,
        "offline_only": True, "never_passes_interface_or_capture": True,
    }
    return info, 0


def plan_extraction(args) -> tuple:
    ctx = _prepare_request(args)
    run_dir = fresh_run_dir(ctx["out_root"], prefix="plan")
    pcap_path = ctx["pcap_path"]
    (run_dir / "command_argv.json").write_text(
        json.dumps({"argv": ctx["argv"]}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    tshark_sha = hash_file_sha256(ctx["tshark_path"])
    st = pcap_path.stat()
    core = {
        "kind": "plan", "tool": TOOL_NAME, "status": "pass", "ok": True, "returncode": 0, "run_id": run_dir.name,
        "fields": ctx["fields"], "supported_fields": ctx["supported"], "unknown_fields": [], "display_filter": ctx["display_filter"],
        "min_rows": ctx["min_rows"], "max_packets": ctx["max_packets"], "sample_rows": ctx["sample_rows"], "timeout_s": ctx["timeout_s"],
        "flags_supported_in_help": ctx["help_check"]["flags_supported_in_help"], "flags_shared": True,
        "e_options_verified": ctx["help_check"]["e_options_verified"], "tshark_sha256": tshark_sha,
        "input_pcap": str(pcap_path), "input_pcap_bytes": int(st.st_size), "input_pcap_sha256": hash_file_sha256(pcap_path),
        "artifacts": artifact_entries(run_dir, ["command_argv.json"]),
    }
    write_receipt(run_dir, core)
    payload = dict(core)
    payload["argv"] = ctx["argv"]
    return payload, 0


def execute_extraction(args) -> tuple:
    ctx = _prepare_request(args)
    allow_partial = bool(getattr(args, "allow_partial", False))
    fields = ctx["fields"]
    pcap_path = ctx["pcap_path"]
    input_size_before = int(pcap_path.stat().st_size)
    input_sha_before = hash_file_sha256(pcap_path)

    run_dir = fresh_run_dir(ctx["out_root"], prefix="extract")
    work_cwd = run_dir / "work"
    work_cwd.mkdir(parents=False, exist_ok=False)
    argv = ctx["argv"]
    (run_dir / "command_argv.json").write_text(
        json.dumps({"argv": argv}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    tshark_sha = hash_file_sha256(ctx["tshark_path"])
    flags_supported = ctx["help_check"]["flags_supported_in_help"]

    part_path = run_dir / "raw_fields.csv.part"
    stderr_path = run_dir / "stderr.bin"
    timed_out = False
    with open(part_path, "wb") as out_fh, open(stderr_path, "wb") as err_fh:
        proc = subprocess.Popen(
            argv, shell=False, cwd=str(work_cwd.resolve()), stdin=subprocess.DEVNULL,
            stdout=out_fh, stderr=err_fh, env=child_env(), creationflags=no_window_flags(),
        )
        deadline = time.monotonic() + float(ctx["timeout_s"])
        while True:
            if proc.poll() is not None:
                break
            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                kill_spawned_process_tree(proc)
                break
            time.sleep(min(0.2, max(0.01, deadline - now)))

    input_size_after = int(pcap_path.stat().st_size) if pcap_path.is_file() else -1
    input_sha_after = hash_file_sha256(pcap_path) if pcap_path.is_file() else ""
    input_unchanged = input_sha_after == input_sha_before and input_size_after == input_size_before
    err_raw = stderr_path.read_bytes()[:16000] if stderr_path.is_file() else b""
    err_text = err_raw.decode("utf-8", errors="replace")
    err_excerpt = err_text[:4096]
    proc_rc = proc.returncode if proc.returncode is not None else -1
    max_packets_req = ctx["max_packets"]
    max_packets_eff = max_packets_req if (max_packets_req > 0 and flags_supported.get("-c")) else 0

    base_core = {
        "tool": TOOL_NAME, "kind": "extract", "run_id": run_dir.name, "argv_command_file": "command_argv.json", "tshark_sha256": tshark_sha,
        "input_pcap": str(pcap_path), "input_pcap_bytes": input_size_before, "input_pcap_after_bytes": int(input_size_after),
        "input_pcap_sha256": input_sha_before, "input_pcap_sha256_after": input_sha_after, "input_pcap_unchanged": bool(input_unchanged),
        "fields": list(fields), "supported_fields": list(ctx["supported"]), "display_filter": ctx["display_filter"],
        "min_rows": ctx["min_rows"], "max_packets": max_packets_req, "effective_max_packets": max_packets_eff, "timeout_s": ctx["timeout_s"],
        "sample_rows_requested": ctx["sample_rows"], "timed_out": bool(timed_out), "tshark_returncode": int(proc_rc), "returncode": 1,
        "flags_supported_in_help": flags_supported, "flags_shared": bool(ctx["help_check"]["flags_shared"]),
        "e_options_verified": list(ctx["help_check"]["e_options_verified"]), "allow_partial": allow_partial, "semantic_note": None,
    }

    def fail_out(reasons: list, rels: list, extra_core: dict = None, summary_extra: dict = None) -> tuple:
        core = dict(base_core)
        core.update(extra_core or {})
        core.update(status="fail", ok=False, returncode=1, reasons=list(reasons), artifacts=artifact_entries(run_dir, rels))
        write_receipt(run_dir, core)
        summary = {
            "status": "fail", "ok": False, "returncode": 1, "run_id": run_dir.name, "reasons": list(reasons),
            "timed_out": bool(timed_out), "tshark_returncode": base_core["tshark_returncode"],
            "stderr_excerpt": err_excerpt, "artifacts_saved": list(core["artifacts"].keys()),
        }
        if extra_core and "error_kind" in extra_core or "display_filter_invalid" in reasons:
            summary["error_kind"] = "display_filter_invalid" if "display_filter_invalid" in reasons else extra_core["error_kind"]
        summary.update(summary_extra or {})
        return summary, 1

    if timed_out or proc_rc != 0 or part_path.stat().st_size == 0:
        if part_path.is_file():
            os.replace(str(part_path), str(run_dir / "partial_fields.csv.part"))
        rels = ["partial_fields.csv.part", "stderr.bin", "command_argv.json"]
        if timed_out:
            reasons = ["tshark_timeout"]
            if allow_partial:
                reasons += ["allow_partial_kept_partial_csv_never_promoted", "partial_saved_under_explicit_partial_fields_csv_part"]
            return fail_out(reasons, rels, summary_extra={"partial_file_name": "partial_fields.csv.part"})
        if proc_rc == 0:
            return fail_out(["tshark_output_empty"], rels)
        if classify_display_filter_failure(err_text, ctx["display_filter"] is not None) == "display_filter_invalid":
            return fail_out(
                ["display_filter_invalid"], rels,
                extra_core={"error_kind": "display_filter_invalid", "display_filter": ctx["display_filter"]},
                summary_extra={"display_filter": ctx["display_filter"]},
            )
        return fail_out(["tshark_nonzero_exit"], rels, extra_core={"error_kind": "tshark_error"})

    jsonl_tmp = run_dir / "records.jsonl.streaming.part"
    try:
        conv = stream_csv_to_jsonl(part_path, jsonl_tmp, fields, sample_rows=ctx["sample_rows"], preview_char_limit=512)
    except (CsvValidationError, csv.Error, UnicodeDecodeError) as e:
        if jsonl_tmp.exists():
            try:
                jsonl_tmp.unlink()
            except OSError:
                pass
        os.replace(str(part_path), str(run_dir / "partial_fields.csv.part"))
        rels = ["partial_fields.csv.part", "stderr.bin", "command_argv.json"]
        if isinstance(e, CsvValidationError):
            extra = {
                "error_kind": "csv_structure_invalid", "csv_reason": e.reason, "line_num": e.line_number,
                "expected_columns": e.expected_columns, "got_columns": e.got_columns, "detail": e.detail,
            }
            return fail_out([e.reason], rels, extra_core=extra, summary_extra={"csv_error_detail": extra})
        extra = {"error_kind": "csv_structure_invalid", "csv_reason": "csv_decode_or_reader_error", "detail": f"{type(e).__name__}: {str(e)[:200]}"}
        return fail_out(["csv_decode_or_reader_error"], rels, extra_core=extra)

    os.replace(str(part_path), str(run_dir / "fields.csv"))
    os.replace(str(jsonl_tmp), str(run_dir / "records.jsonl"))
    rels = ["fields.csv", "records.jsonl", "stderr.bin", "command_argv.json"]
    reasons = []
    if not input_unchanged:
        reasons.append("input_pcap_changed_during_extraction")
    rows_total = int(conv["rows_total"])
    if rows_total < ctx["min_rows"]:
        reasons.append("row_count_below_min")
    ok = not reasons
    note = ZERO_MATCH_NOTE if (rows_total == 0 and ctx["min_rows"] == 0 and ok) else None
    core = dict(base_core)
    core.update({
        "status": "pass" if ok else "fail", "ok": ok, "returncode": 0 if ok else 1, "reasons": reasons,
        "rows_total": rows_total, "row_count": rows_total, "sample_records": conv["sample_records"],
        "sample_value_preview_max_chars": 512, "semantic_note": note, "artifacts": artifact_entries(run_dir, rels),
    })
    write_receipt(run_dir, core)
    summary = {
        "status": core["status"], "ok": core["ok"], "returncode": core["returncode"], "run_id": run_dir.name,
        "reasons": reasons, "rows_total": rows_total, "row_count": rows_total, "fields": fields, "tshark_sha256": tshark_sha,
        "input_pcap_sha256": input_sha_before, "input_pcap_unchanged": input_unchanged, "semantic_note": note,
        "artifacts": list(core["artifacts"].keys()), "receipt_sha256": core["receipt_sha256"],
        "stderr_excerpt": err_excerpt, "sample_records": conv["sample_records"][:min(ctx["sample_rows"], 10)],
    }
    return summary, (0 if ok else 1)


def run_verify(args) -> tuple:
    ok, reasons, info = verify_receipt(args.receipt, check_input=bool(args.check_input))
    return {
        "status": "pass" if ok else "fail", "ok": ok, "returncode": 0 if ok else 1, "reasons": list(reasons),
        "verified_files": info["verified_files"], "receipt_sha256": info["receipt_sha256"], "check_input": bool(args.check_input),
    }, (0 if ok else 1)


def run_self_test() -> dict:
    checks = []

    def record(name: str, cond: bool = True):
        if not cond:
            raise AssertionError(f"self-test assertion failed: {name}")
        checks.append(name)

    validate_field_name("tcp.flags")
    validate_field_name("tcpflags")
    validate_field_name("http.request.full_uri")
    validate_field_name("udp.payload.field-name")
    record("field_grammar_accepts_valid_wireshark_forms")

    bad_list = ["", "bad field;whoami", "-e ip.src", "1ip.src", "a", "ip.src\n", "x" * 161, "a." * 8 + "b"]
    ok_bad = sum(1 for b in bad_list if _raises_typed(validate_field_name, b))
    record("field_grammar_rejects_bad_examples", ok_bad == len(bad_list))

    record("fields_merge_order_preserved_exact", parse_fields_arguments(["ip.src,tcp.srcport"], ["tcp.dstport", "tcp.flags"]) == ["ip.src", "tcp.srcport", "tcp.dstport", "tcp.flags"])
    record("fields_over_64_rejected", _raises_typed(parse_fields_arguments, [",".join(["tcp.srcport"] * 65)], None))

    bad_filters = ("a\x00b", "a\nb", "a\rb", "x" * 2049, "")
    record("display_filter_rejects_nul_crlf_length", all(_raises_typed(validate_display_filter, b) for b in bad_filters))
    record("display_filter_exact_preserved", validate_display_filter('dns.qry.name == "alpha-mred.invalid"') == 'dns.qry.name == "alpha-mred.invalid"')

    p_abs = str(Path("C:/tmp/a.pcap").resolve())
    argv = build_tshark_extract_argv("C:/Ts/tshark.exe", "C:/tmp/a.pcap", ["ip.src"], display_filter="http", max_packets=0)
    record("argv_n_before_r_no_capture_abs_pcap", argv[:3] == ["C:/Ts/tshark.exe", "-n", "-r"] and argv[3] == p_abs and "-i" not in argv and "-Y" in argv and "-c" not in argv)
    argv_c = build_tshark_extract_argv("C:/Ts/tshark.exe", "C:/tmp/a.pcap", ["ip.src"], max_packets=7, help_tokens={"-c": True})
    record("argv_c_added_only_when_supported", "-c" in argv_c and "7" in argv_c)
    argv_c2 = build_tshark_extract_argv("C:/Ts/tshark.exe", "C:/tmp/a.pcap", ["ip.src"], max_packets=7, help_tokens={"-c": False})
    record("argv_c_omitted_when_unsupported", "-c" not in argv_c2)

    flags = check_supported_cli_tokens("-G [report]\n -r <infile>\n -E<fieldsoption>=<value>\n  -Q text", list(HELP_TOKENS))
    record("token_detector_handles_E_nospace_and_flags_Y_c_absent", bool(flags["-E"]) and bool(flags["-G"]) and not flags["-Y"] and not flags["-c"])
    record("resolve_program_command_py_vs_exe", resolve_program_command("x.py")[1:] == ["-B", "x.py"] and resolve_program_command("x.exe") == ["x.exe"])

    stats = {}
    huge = io.BytesIO(b"z" * (2 * 1024 * 1024 + 10) + b"\nkeep\n" + b"q" * (3 * 1024 * 1024) + b"\nend-tail")
    got = list(iter_bounded_lines(huge, chunk_size=4096, stats=stats))
    record("bounded_line_reader_drops_2mio_fragments", b"keep\n" in got and got[-1] == b"end-tail" and stats["dropped_oversized_lines"] == 2)

    lines = [b"P\thttp\tname_col_not_abbrev", b"F\tHyperText Transfer Protocol\thttp\tFT_PROTOCOL\t0\t0\t0", b"P\tother\thttp.request.full_uri", b"F\tURI\thttp.request.full_uri\tFT_STRING\t0\t0\t0"]
    record("g_fields_parser_F_only_index2_abbrev", parse_g_fields_lines(lines, {"http", "http.request.full_uri", "other"}) == {"http", "http.request.full_uri"})
    record("display_filter_stderr_classifier_patterns", classify_display_filter_failure("tshark: Unexpected end of filter expression.", True) == "display_filter_invalid" and classify_display_filter_failure("display filter syntax error", True) == "display_filter_invalid")
    record("display_filter_stderr_classifier_clean_io", classify_display_filter_failure("Error opening file", True) == "tshark_error")
    record("relative_path_guard", not is_safe_relative_path("../x") and not is_safe_relative_path("C:\\x") and not is_safe_relative_path("/x") and is_safe_relative_path("sub/a.csv"))
    long_out = compact_bounded({"status": "pass", "ok": True, "rows_total": 3, "sample_records": [{"x": "q" * 50000}] * 40})
    record("stdout_compact_packer_under_16kb", len(long_out.encode("utf-8")) < 16000)
    return {"status": "pass", "ok": True, "count": len(checks), "passed": len(checks), "failed": 0, "checks": checks}


def _raises_typed(fn, *args) -> bool:
    try:
        fn(*args)
    except (ToolInputError, ValueError):
        return True
    return False


def _parser() -> ToolArgumentParser:
    p = ToolArgumentParser(prog=TOOL_NAME, description="Offline pcap field extractor backed by tshark.")
    p.add_argument("--self-test", action="store_true", help="Run pure in-memory self-test assertions and exit.")
    sub = p.add_subparsers(dest="command", required=False)
    opts = [("--work-root", {}), ("--cache-dir", {}), ("--tshark-exe", {}), ("--display-filter", {}),
            ("--min-rows", {"type": int, "default": 0}), ("--max-packets", {"type": int, "default": 0}),
            ("--sample-rows", {"type": int, "default": 10}), ("--timeout-s", {"type": int, "default": 90})]
    for name in ("extract", "plan"):
        sp = sub.add_parser(name)
        sp.add_argument("--input-pcap", required=True)
        sp.add_argument("--out", required=True)
        sp.add_argument("--fields", action="append", default=None)
        sp.add_argument("--field", action="append", default=None)
        for flag, kw in opts:
            sp.add_argument(flag, default=kw.get("default"), type=kw.get("type"))
        if name == "extract":
            sp.add_argument("--allow-partial", action="store_true", default=False)
    vp = sub.add_parser("verify")
    vp.add_argument("--receipt", required=True)
    vp.add_argument("--check-input", action=argparse.BooleanOptionalAction, default=True)
    sub.add_parser("status").add_argument("--tshark-exe", default=None)
    return p


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
        if getattr(args, "self_test", False):
            print_json_line(run_self_test())
            return 0
        handlers = {"extract": execute_extraction, "plan": plan_extraction, "verify": run_verify, "status": run_status}
        fn = handlers.get(args.command)
        if fn is None:
            raise ToolInputError("missing_subcommand_or_self_test", category="cli", error_code="cli_missing_subcommand")
        payload, code = fn(args)
        print_json_line(payload)
        return int(code)
    except ToolInputError as e:
        emit_error_brief(e, e.error_code, e.message)
        return 2
    except json.JSONDecodeError as e:
        emit_error_brief(e, "json_decode_error", e)
        return 2
    except (FileNotFoundError, OSError) as e:
        emit_error_brief(e, "file_not_found" if isinstance(e, FileNotFoundError) else "os_error", e)
        return 2
    except (ValueError, AssertionError) as e:
        emit_error_brief(e, "invalid_value", e)
        return 2
    except Exception as e:
        emit_error_brief(e, "internal_error", f"{type(e).__name__}: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
