#!/usr/bin/env python3
"""Run IDA's text UI in batch mode against a copy of a PE/input file."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--ida", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    target = args.target.expanduser().resolve()
    if not target.is_file():
        parser.error(f"target is not a file: {target}")
    ida = args.ida or Path(os.environ.get("RE_IDA_PATH", r"C:\Program Files\IDA Professional 9.1\idat.exe"))
    ida = ida.expanduser().resolve()
    if not ida.is_file():
        parser.error(f"IDA text executable not found: {ida}; set --ida or RE_IDA_PATH")

    output = args.output.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    input_dir = output / "input"
    input_dir.mkdir(exist_ok=True)
    working_target = input_dir / target.name
    shutil.copy2(target, working_target)
    export_path = output / "ida-export.json"
    log_path = output / "ida.log"
    script = root / "tools" / "ida_headless_export.py"
    env = os.environ.copy()
    env["RE_IDA_OUTPUT"] = str(export_path)
    command = [str(ida), "-A", f"-S{script}", f"-L{log_path}", str(working_target)]
    started = datetime.now(timezone.utc).isoformat()
    try:
        completed = subprocess.run(
            command,
            cwd=input_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=args.timeout,
            check=False,
        )
        returncode = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
        error = None
    except subprocess.TimeoutExpired as exc:
        returncode = None
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        error = f"IDA timed out after {args.timeout}s"
    (output / "stdout.txt").write_text(stdout, encoding="utf-8", errors="replace")
    (output / "stderr.txt").write_text(stderr, encoding="utf-8", errors="replace")

    export = None
    if export_path.is_file():
        try:
            export = json.loads(export_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            error = f"invalid IDA export: {exc}"
    if returncode != 0 and error is None:
        error = f"IDA exited with code {returncode}"
    if export is None and error is None:
        error = "IDA did not produce an export"
    if export and export.get("error") and error is None:
        error = export["error"]

    manifest = {
        "schema": 1,
        "startedUtc": started,
        "target": str(target),
        "targetSha256": sha256(target),
        "workingCopy": str(working_target),
        "ida": str(ida),
        "command": command,
        "returnCode": returncode,
        "export": str(export_path) if export_path.is_file() else None,
        "functionCount": export.get("function_count") if export else None,
        "error": error,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 1 if error else 0


if __name__ == "__main__":
    raise SystemExit(main())
