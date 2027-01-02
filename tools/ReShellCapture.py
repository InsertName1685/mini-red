#!/usr/bin/env python3
"""MSYS Bash command-substitution (`$(...)`) CRLF path-capture guard (stdlib-only).

Root cause (byte-verified with `od -tx1` in Git Bash MSYS):
  Python `TextIOWrapper` on Windows translates `\\n` to `\\r\\n`. If a captured string already
  ends with `\\r` (e.g. a Windows CRLF line parsed via regex `[^\\n]+` or split without `.strip()`),
  `sys.stdout.write(s + "\\n")` emits `\\r\\r\\n` (`0d 0d 0a`). MSYS `$()` normalization removes
  one trailing `\\r\\n` pair and leaves the extra `\\r` (`\\x0d`) byte inside the captured value;
  an unclosed trailing `\\r` with no final `\\n` also survives `$()`. That CR rides inside the
  variable passed to the next Python/PowerShell call and makes `os.path.isfile(p)` or Test-Path
  fail silently. MSYS `tail -n 1` also preserves interior `\\r` bytes (stripping only `\\n`).

Usage from MSYS Bash (clean stdout, structured errors ONLY on stderr):
  # Stream raw CR removal from multiline path-producing commands (piped with tail -n 1 to take last line):
  WIN_PATH="$(python helper.py | python -B tools/ReShellCapture.py strip-cr | tail -n 1)"

  # Recommended single-path capture: picks last non-empty line, strips CR and matching outer quotes:
  WIN_PATH="$(python helper.py | python -B tools/ReShellCapture.py clean-path --verify-exists)"
  if [ -z "$WIN_PATH" ]; then echo "path capture failed (details on stderr)" >&2; exit 1; fi

Python helper scripts printing paths for `$(...)` can also avoid CRLF at the source:
  from ReShellCapture import print_path_lf
  print_path_lf(out_dll_path)

PURE CONTRACT:
  - NEVER imports or calls `subprocess` in this tool.
  - On `clean-path` failure, **stdout is guaranteed 0 bytes** (error JSON goes to stderr only), so `$(...)`
    never captures error JSON into a path variable. Exit codes: 0 ok; 2 input/usage/empty/corrupt capture;
    3 `--verify-exists` verification failed.
  - `strip-cr` is a streaming binary CR-byte filter. Windows filesystems forbid ASCII control characters
    (0x01-0x1F) in file names, so removing CR bytes never deletes a legal Windows filename character.
    Do NOT pipe binary traces, dumps, PEs, or CSV trace data into this path-oriented text filter.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB ceiling on path-only text capture (never mistake multi-GB trace/binary output)
HARD_MAX_BYTES = 256 * 1024 * 1024
MAX_PATH_CHARS = 64 * 1024           # exceeds long-path `\\?\\` budget (~32k UTF-16 code units)


class CaptureError(ValueError):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


def print_path_lf(text: str) -> None:
    """Write one text line terminated by bare '\\n' (not '\\r\\n') to stdout."""
    data = (str(text) + "\n").encode("utf-8", errors="surrogateescape")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        # StringIO / non-buffered text stream fallback (StringIO ignores newline translation once set):
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


def force_lf_on_stdout() -> None:
    """Ask Python's standard text stdout wrapper to emit bare '\\n' rather than CRLF on Windows."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(newline="\n")
        except (AttributeError, NotImplementedError, ValueError, TypeError):
            pass


def strip_outer_matching_quotes(text: str) -> str:
    s = text.strip(" \t")
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        inner = s[1:-1].strip(" \t")
        if inner:
            return inner
    return s


def clean_capture_text(raw_text: str, *, single_line: bool = True) -> str:
    """Strip CR everywhere, drop blank lines, and (for single_line) return last non-empty trimmed path token."""
    no_cr = raw_text.replace("\r", "")
    lines = [ln.strip(" \t\n") for ln in no_cr.split("\n") if ln.strip(" \t\n")]
    if not lines:
        return ""
    chosen = lines[-1] if single_line else "\n".join(lines)
    return strip_outer_matching_quotes(chosen).strip(" \t")


def verify_target_path(cleaned: str, *, verify_type: str = "file") -> bool:
    p = Path(cleaned)
    if verify_type == "file":
        return p.is_file()
    if verify_type == "dir":
        return p.is_dir()
    if verify_type == "either":
        return p.exists()
    raise CaptureError("invalid_verify_type", f"verify_type must be file|dir|either, got {verify_type!r}")


def run_clean_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    verify_exists: bool = False,
    verify_type: str = "file",
) -> tuple[int, str, dict[str, Any] | None]:
    """Pure core for `clean-path` -> (exit_code, stdout_text_with_LF_or_empty, error_dict_or_None)."""
    if not (1 <= int(max_bytes) <= HARD_MAX_BYTES):
        return 2, "", {"reason": "invalid_max_bytes", "error": f"max_bytes must be 1..{HARD_MAX_BYTES}, got {max_bytes}"}
    if len(data) > int(max_bytes):
        return 2, "", {"reason": "capture_exceeds_max_bytes", "error": f"input {len(data)} bytes exceeds max_bytes={max_bytes}"}
    try:
        text = data.replace(b"\r", b"").decode("utf-8", errors="surrogateescape")
    except UnicodeError as exc:
        return 2, "", {"reason": "capture_decode_failed", "error": str(exc)}

    cleaned = clean_capture_text(text)
    if not cleaned:
        return 2, "", {"reason": "empty_path_capture", "error": "stdin produced no non-empty path line after CR/quote cleanup"}
    if len(cleaned) > MAX_PATH_CHARS:
        return 2, "", {"reason": "path_candidate_too_long", "error": f"selected path candidate length {len(cleaned)} exceeds {MAX_PATH_CHARS}"}
    if any(ord(ch) < 32 for ch in cleaned):
        return 2, "", {"reason": "embeded_control_char_remains", "error": "captured path candidate still contains non-CR ASCII control characters"}

    if verify_exists:
        try:
            ok = verify_target_path(cleaned, verify_type=verify_type)
        except CaptureError as exc:
            return 2, "", {"reason": exc.reason, "error": str(exc)}
        if not ok:
            return 3, "", {
                "reason": "captured_path_not_present",
                "error": f"captured path failed verify_type={verify_type} existence check",
                "cleaned_path_length": len(cleaned),
            }
    return 0, cleaned + "\n", None


class JsonQuietParser(argparse.ArgumentParser):
    """On bad flags, keep stdout empty (we handle JSON to stderr in main) and exit 2."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via subprocess in tests
        raise CaptureError("invalid_arguments", message)


def build_parser() -> argparse.ArgumentParser:
    parser = JsonQuietParser(
        description="MSYS Bash $(...) CRLF path-capture guard (clean path on stdout; JSON errors on stderr only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)
    sub.add_parser("strip-cr", help="Stream stdin removing CR bytes into stdout (use only on text path lines, never binary data).")

    p_clean = sub.add_parser("clean-path", help="Select last non-empty CR-free unquoted path line and print it with LF only.")
    p_clean.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help=f"Builtin safety cap on stdin text bytes (default {DEFAULT_MAX_BYTES}; exceeding refuses cleanly with exit 2 and empty stdout).")
    p_clean.add_argument("--verify-exists", action="store_true", help="Require captured path to exist on disk (exit 3 and empty stdout otherwise).")
    p_clean.add_argument("--verify-type", choices=["file", "dir", "either"], default="file", help="Existence type with --verify-exists (default file).")
    return parser


def emit_stderr_error(reason: str, message: str, extra: dict[str, Any] | None = None) -> None:
    obj: dict[str, Any] = {
        "status": "error",
        "ok": False,
        "tool": "ReShellCapture.py",
        "reason": reason,
        "error": message,
    }
    if extra:
        obj.update(extra)
    sys.stderr.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stderr.flush()


def run_self_test() -> dict:
    """Pure in-memory deterministic self-checks for --self-test flag (zero files, stdin, or pipes)."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok_flag: bool) -> None:
        checks.append({"name": name, "pass": bool(ok_flag)})

    rc_ok, out_ok, err_ok = run_clean_bytes('progress line\r\n"C:\\work\\out\\a.dll"\r \r\n'.encode("utf-8"), verify_exists=False)
    add("double_cr_quotes_and_lf_clean", rc_ok == 0 and out_ok == "C:\\work\\out\\a.dll\n" and err_ok is None)
    rc_empty, out_empty, err_empty = run_clean_bytes(b"\r\n\r\n", verify_exists=False)
    add("empty_input_refused_exit2", rc_empty == 2 and out_empty == "" and isinstance(err_empty, dict))
    rc_missing, out_missing, err_missing = run_clean_bytes(b"F:\\definitely\\not\\here\\file.dll\r\n", verify_exists=True, verify_type="file")
    add("missing_file_refused_exit3", rc_missing == 3 and out_missing == "" and isinstance(err_missing, dict))
    rc_over, out_over, err_over = run_clean_bytes(b"12345678901234567890\n", max_bytes=8, verify_exists=False)
    add("oversize_input_refused_exit2", rc_over == 2 and out_over == "" and isinstance(err_over, dict))

    passed = sum(1 for c in checks if c["pass"])
    return {"status": "pass" if passed == len(checks) else "fail", "ok": passed == len(checks), "count": len(checks), "passed": passed, "failed": len(checks) - passed, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "--self-test":
        result = run_self_test()
        sys.stdout.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        return 0 if result["ok"] else 1
    try:
        args = build_parser().parse_args(raw_argv)
    except CaptureError as exc:
        emit_stderr_error(exc.reason, exc.message)
        return 2

    if args.subcmd == "strip-cr":
        buf_out = getattr(sys.stdout, "buffer", None)
        if buf_out is None:
            # StringIO fallback (pure memory tests): explicit chunk loop on read
            total = 0
            while True:
                s = sys.stdin.read(1024 * 1024)
                if not s:
                    break
                total += len(s)
                if total > HARD_MAX_BYTES:
                    sys.stdout.flush()
                    # Cannot unwrite prior text chunks on non-seekable stream; cap for StringIO safety
                    break
                sys.stdout.write(s.replace("\r", ""))
            return 0
        buf_in = sys.stdin.buffer
        while True:
            chunk = buf_in.read(1024 * 1024)
            if not chunk:
                break
            clean_chunk = chunk.replace(b"\r", b"")
            if clean_chunk:
                buf_out.write(clean_chunk)
        buf_out.flush()
        return 0

    # clean-path: bounded transactional read of max_bytes + 1 so oversize never emits partial path to stdout.
    max_b = int(args.max_bytes)
    if not (1 <= max_b <= HARD_MAX_BYTES):
        emit_stderr_error("invalid_max_bytes", f"--max-bytes must be in 1..{HARD_MAX_BYTES}, got {max_b}")
        return 2
    max_read = max_b + 1
    data = sys.stdin.buffer.read(max_read) if hasattr(sys.stdin, "buffer") else sys.stdin.read(max_read).encode("utf-8")
    rc, out_text, err = run_clean_bytes(
        data,
        max_bytes=max_b,
        verify_exists=bool(args.verify_exists),
        verify_type=args.verify_type,
    )
    if rc != 0 or err is not None:
        e = err or {"reason": "internal_error", "error": "unexpected empty error record"}
        emit_stderr_error(str(e.get("reason", "unknown_error")), str(e.get("error", "capture refusal")), {k: v for k, v in e.items() if k not in ("reason", "error")})
        sys.stdout.flush()
        return rc
    # Print bare LF directly via binary buffer to guarantee NO CRLF translation on Windows tty:
    buf_out = getattr(sys.stdout, "buffer", None)
    encoded = out_text.encode("utf-8", errors="surrogateescape")
    if buf_out is not None:
        buf_out.write(encoded)
        buf_out.flush()
    else:
        print_path_lf(out_text.rstrip("\n"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
