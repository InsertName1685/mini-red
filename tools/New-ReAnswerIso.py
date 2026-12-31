#!/usr/bin/env python3
"""Create a small non-bootable ISO containing autounattend.xml."""
from __future__ import annotations

import argparse
from pathlib import Path
import pycdlib


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answer", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not args.answer.is_file():
        raise SystemExit(f"answer file not found: {args.answer}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, vol_ident="RELAB")
    iso.add_file(str(args.answer), iso_path="/AUTOUNAT.XML;1", joliet_path="/autounattend.xml")
    iso.write(str(args.output))
    iso.close()
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
