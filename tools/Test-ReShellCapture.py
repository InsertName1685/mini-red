#!/usr/bin/env python3
"""Deterministic offline tests for ReShellCapture.py including real MSYS Bash `$(...)` CR reproduction."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
TOOL = TOOLS_DIR / "ReShellCapture.py"
PY = sys.executable
sys.path.insert(0, str(TOOLS_DIR))

import ReShellCapture as RSC  # noqa: E402


def run_cli(args: list[str], input_bytes: bytes = b"") -> tuple[int, bytes, bytes]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    cp = subprocess.run([PY, "-B", str(TOOL), *args], input=input_bytes, capture_output=True, timeout=30, env=env)
    return cp.returncode, cp.stdout, cp.stderr


def t_pure_clean_and_verify_bytes() -> None:
    target = Path(sys.executable).resolve()
    line = str(target)
    rc, out, err = RSC.run_clean_bytes(f"progress log line 1\r\n\"{line}\" \r\n\r\n".encode("utf-8"), verify_exists=True, verify_type="file")
    assert rc == 0 and isinstance(out, str) and out == line + "\n" and "\r" not in out and err is None, (rc, out, err)
    rc2, out2, err2 = RSC.run_clean_bytes(b"   \r\n\t\r\n  \r\n", verify_exists=True)
    assert rc2 == 2 and out2 == "" and err2 is not None and err2["reason"] == "empty_path_capture"

    rc3, out3, err3 = RSC.run_clean_bytes(f"D:/does/not/exist_xyz.mred\r\n".encode(), verify_exists=True)
    assert rc3 == 3 and out3 == "" and err3 is not None and err3["reason"] == "captured_path_not_present"

    rc4, out4, _ = RSC.run_clean_bytes(b"abc\r\ndef\r\n", max_bytes=4)
    assert rc4 == 2 and out4 == ""

    # Single quote inside legitimate path must NOT be stripped when unbalanced outer quotes not enclosing entire token:
    s = RSC.clean_capture_text("'C:\\temp\\O\\'Brien\\a.dll'\r\nignored?\r\n'C:\\foo bar\\app.dll'\r\n")
    assert s == "C:\\foo bar\\app.dll", repr(s)


def t_cli_clean_path_all_or_nothing_stdout() -> None:
    rc, out, err = run_cli(["clean-path", "--verify-exists"], b"C:\\definitely\\not\\present\\q999.bin\r\n")
    assert rc == 3 and out == b"", (rc, out, err)
    eo = json.loads(err.decode("utf-8").strip())
    assert eo["status"] == "error" and eo["reason"] == "captured_path_not_present", eo

    rc2, out2, err2 = run_cli(["clean-path"], b"\r\n\r\n")
    assert rc2 == 2 and out2 == b"" and json.loads(err2.decode("utf-8"))["reason"] == "empty_path_capture"

    rc3, out3, err3 = run_cli(["clean-path", "--max-bytes", "16"], b"a" * 5000 + b"\r\n")
    assert rc3 == 2 and out3 == b"" and json.loads(err3.decode("utf-8"))["reason"] == "capture_exceeds_max_bytes"

    rc4, out4, err4 = run_cli(["clean-path"], b"C:\\a\\b.bin\x00junk\r\n")
    assert rc4 == 2 and out4 == b"" and json.loads(err4.decode("utf-8"))["reason"] == "embeded_control_char_remains"

    rc5, out5, err5 = run_cli(["--bad-flag"])
    assert rc5 == 2 and out5 == b"" and json.loads(err5.decode("utf-8"))["status"] == "error", (rc5, out5, err5)


def t_streaming_strip_cr_multimegabyte() -> None:
    size = 5 * 1024 * 1024 + 137  # crosses non-aligned 1 MiB chunk boundaries
    raw_line = (b"F:/lab/path/item.dll\r\n" * ((size // 22) + 10))[:size]
    rc, out, err = run_cli(["strip-cr"], raw_line)
    expected = raw_line.replace(b"\r", b"")
    assert rc == 0 and out == expected and b"\r" not in out and err == b"" and size > 1024 * 1024, (rc, len(out), len(expected))


def t_force_lf_and_print_helpers_with_crlf_text_wrapper() -> None:
    backend = io.BytesIO()
    wrapper = io.TextIOWrapper(backend, encoding="utf-8", newline="\r\n")
    orig = sys.stdout
    try:
        sys.stdout = wrapper
        RSC.force_lf_on_stdout()
        sys.stdout.write("via-config\nC:\\a\\b.dll\n")
        sys.stdout.flush()
        RSC.print_path_lf("next.dll")
    finally:
        sys.stdout = orig
    wrapper.flush()
    assert backend.getvalue() == b"via-config\nC:\\a\\b.dll\nnext.dll\n" and b"\r" not in backend.getvalue(), backend.getvalue()


def find_msys_bash() -> str:
    env_bash = os.environ.get("RE_MSYS_BASH", "").strip()
    candidates: list[Path] = [Path(env_bash)] if env_bash else []
    pf = Path(os.environ.get("ProgramFiles", "C:\\Program Files"))
    local_pf = Path(os.environ.get("ProgramFiles(x86)", str(pf)))
    for c in (pf / "Git" / "usr" / "bin" / "bash.exe", pf / "Git" / "bin" / "bash.exe", local_pf / "Git" / "usr" / "bin" / "bash.exe", Path("C:\\msys64\\usr\\bin\\bash.exe")):
        candidates.append(c)
    for cand in candidates:
        s_low = str(cand).lower()
        if not cand.is_file() or "\\system32\\" in s_low or "\\windowsapps\\" in s_low:
            continue
        cp = subprocess.run([str(cand), "-c", "uname -s"], capture_output=True, text=True, timeout=10)
        uname_s = (cp.stdout or "").strip()
        if cp.returncode == 0 and uname_s.startswith(("MSYS", "MINGW", "CYGWIN")):
            return str(cand.resolve())
    raise RuntimeError("True MSYS/Git Bash executable not found (WSL system32\\bash.exe deliberately excluded); set RE_MSYS_BASH explicitly")


def t_real_msys_bash_command_substitution_reproduction() -> None:
    bash_path = find_msys_bash()

    with tempfile.TemporaryDirectory(prefix="msyscr_real_") as td_s:
        td = Path(td_s)
        target = td / "out" / "target.dll"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"MZ fake test file" * 64)
        for_path = target.resolve().as_posix()  # forward slashes understood by MSYS builtins & Python
        py_as_posix = Path(PY).resolve().as_posix()
        tool_posix = TOOL.resolve().as_posix()
        bash_outfile = (td / "bash_result.txt").resolve().as_posix()

        # Exact empirically observed byte mechanism verified via od:
        # Producer path string already ends with '\r' (e.g. parsed from CRLF log via [^\n]+ without .strip()),
        # then sys.stdout.write(val + '\n') -> Windows TextIOWrapper -> '\r\r\n' (0d 0d 0a) on raw pipe;
        # Bash $() removes/normalizes one '\r\n' ending and LEAVES one trailing '\x0d' in RAW.
        prod_multi = td / "prod_multi.py"
        prod_multi.write_text(
            "import sys\n"
            "sys.stdout.write('STAGING OK line\\n')\n"
            "sys.stdout.write(sys.argv[1] + chr(13) + chr(10))\n",
            encoding="utf-8",
            newline="\n",
        )
        prod_clean = td / "prod_clean.py"
        prod_clean.write_text("import sys\nsys.stdout.write(sys.argv[1] + chr(13) + chr(10))\n", encoding="utf-8", newline="\n")
        prod_missing = td / "prod_missing.py"
        prod_missing.write_text("import sys\nsys.stdout.write('Z:/mred_env_absent_999.dll' + chr(13) + chr(10))\n", encoding="utf-8", newline="\n")

        # Pure Python checker invoked with env vars - zero nested quote escaping anywhere:
        checker = td / "check_envs.py"
        checker.write_text(
            "import json, os\n"
            "real = os.environ['REAL_CLEAN']\n"
            "s0 = os.environ['RAW_UNPROTECTED']\n"
            "s1 = os.environ['VIA_CLEANPATH']\n"
            "s2 = os.environ['VIA_STRIPCR']\n"
            "sm = os.environ['VIA_MISSING']\n"
            "print(json.dumps({\n"
            "  'cr_in_raw_unprotected': chr(13) in s0,\n"
            "  'isfile_raw_unprotected': os.path.isfile(s0),\n"
            "  'cleanpath_isfile': os.path.isfile(s1),\n"
            "  'cleanpath_equals_real': s1 == real,\n"
            "  'stripcr_isfile': os.path.isfile(s2),\n"
            "  'stripcr_equals_real': s2 == real,\n"
            "  'missing_capture_stdout_empty': len(sm) == 0,\n"
            "}, sort_keys=True))\n",
            encoding="utf-8",
            newline="\n",
        )

        script_lines = [
            "#!/usr/bin/env bash",
            "set -u",
            f"PYBIN='{py_as_posix}'",
            f"TOOL_F='{tool_posix}'",
            f"REAL_CLEAN='{for_path}'",
            f"PROD_MULTI='{prod_multi.resolve().as_posix()}'",
            f"PROD_CLEAN='{prod_clean.resolve().as_posix()}'",
            f"PROD_MISS='{prod_missing.resolve().as_posix()}'",
            f"CHK='{checker.resolve().as_posix()}'",
            f"RES_OUT='{bash_outfile}'",
            'export REAL_CLEAN',
            'RAW_UNPROTECTED=$("$PYBIN" -B "$PROD_MULTI" "$REAL_CLEAN")',
            'VIA_CLEANPATH=$("$PYBIN" -B "$PROD_MULTI" "$REAL_CLEAN" | "$PYBIN" -B "$TOOL_F" clean-path --verify-exists)',
            'RC_CLEANPATH=$?',
            'VIA_STRIPCR=$("$PYBIN" -B "$PROD_CLEAN" "$REAL_CLEAN" | "$PYBIN" -B "$TOOL_F" strip-cr)',
            'VIA_MISSING=$("$PYBIN" -B "$PROD_MISS" | "$PYBIN" -B "$TOOL_F" clean-path --verify-exists 2>/dev/null)',
            'export RAW_UNPROTECTED VIA_CLEANPATH VIA_STRIPCR VIA_MISSING',
            '"$PYBIN" -B "$CHK" > "$RES_OUT"',
            'echo "rc_cleanpath=$RC_CLEANPATH" >> "$RES_OUT"',
        ]
        sh_file = td / "run_cr_repro2.sh"
        sh_file.write_text("\n".join(script_lines) + "\n", encoding="utf-8", newline="\n")
        cp = subprocess.run(
            [bash_path, sh_file.resolve().as_posix()],
            capture_output=True,
            text=True,
            timeout=30,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
        raw_res = (td / "bash_result.txt").read_text(encoding="utf-8").strip().splitlines()
        kv = json.loads(raw_res[0])
        assert raw_res[1].strip() == "rc_cleanpath=0", raw_res
        assert kv == {
            "cr_in_raw_unprotected": True,
            "isfile_raw_unprotected": False,
            "cleanpath_isfile": True,
            "cleanpath_equals_real": True,
            "stripcr_isfile": True,
            "stripcr_equals_real": True,
            "missing_capture_stdout_empty": True,
        }, kv


def main() -> int:
    tests = [
        ("pure_clean_and_verify_bytes", t_pure_clean_and_verify_bytes),
        ("cli_clean_path_all_or_nothing_stdout", t_cli_clean_path_all_or_nothing_stdout),
        ("streaming_strip_cr_multimegabyte", t_streaming_strip_cr_multimegabyte),
        ("force_lf_and_print_helpers_with_crlf_text_wrapper", t_force_lf_and_print_helpers_with_crlf_text_wrapper),
        ("real_msys_bash_command_substitution_reproduction", t_real_msys_bash_command_substitution_reproduction),
    ]
    failures = []
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:
            import traceback

            traceback.print_exc(file=sys.stderr)
            failures.append({"test": name, "error": f"{type(exc).__name__}: {exc}"})
    passing = [n for n, _ in tests if n not in {f["test"] for f in failures}]
    print(json.dumps({"status": "pass" if not failures else "fail", "count": len(tests), "passed": len(passing), "failures": failures, "tests": [n for n, _ in tests]}))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
