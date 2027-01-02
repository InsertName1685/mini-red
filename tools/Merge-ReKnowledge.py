#!/usr/bin/env python3
"""Validate and merge knowledge catalog JSONL batches into entries.jsonl with zero ID overlap."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "knowledge" / "entries.jsonl"
CATEGORIES = {"ntapi", "pe", "obfuscation", "anti-analysis", "injection", "kernel", "auth", "game", "dynamic", "workflow"}
REQUIRED = {"id", "category", "title", "summary", "when_to_use", "keywords", "caveats", "probe", "sources", "evidence", "confidence", "last_reviewed"}


def validate_lines(path: Path, existing_ids: set[str]) -> list[dict]:
    items: list[dict] = []
    seen: set[str] = set()
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        item = json.loads(line)
        missing = REQUIRED - item.keys()
        if missing:
            raise ValueError(f"{path.name}:{line_no} missing keys: {sorted(missing)}")
        for key in ("title", "summary", "when_to_use", "caveats", "probe"):
            if not isinstance(item[key], str) or not item[key].strip():
                raise ValueError(
                    f"{path.name}:{line_no} field '{key}' must be a non-empty string (got {type(item[key]).__name__})"
                )
        kid = item["id"]
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", kid):
            raise ValueError(f"{path.name}:{line_no} invalid id: {kid}")
        if kid in existing_ids or kid in seen:
            raise ValueError(f"{path.name}:{line_no} duplicate/overlapping id: {kid}")
        if item["category"] not in CATEGORIES:
            raise ValueError(f"{path.name}:{line_no} invalid category: {item['category']}")
        if item["evidence"] not in {"official", "source", "paper", "community"}:
            raise ValueError(f"{path.name}:{line_no} invalid evidence: {item['evidence']}")
        if item["confidence"] not in {"high", "medium", "low"}:
            raise ValueError(f"{path.name}:{line_no} invalid confidence: {item['confidence']}")
        if (
            not isinstance(item["keywords"], list)
            or not item["keywords"]
            or not all(isinstance(k, str) and k.strip() for k in item["keywords"])
        ):
            raise ValueError(f"{path.name}:{line_no} keywords must be a non-empty list of non-empty strings")
        if not isinstance(item["sources"], list) or not item["sources"]:
            raise ValueError(f"{path.name}:{line_no} sources must be non-empty list")
        for u in item["sources"]:
            if not (isinstance(u, str) and u.startswith(("https://", "http://"))):
                raise ValueError(f"{path.name}:{line_no} invalid source URL: {u}")
        seen.add(kid)
        items.append(item)
    if not items:
        raise ValueError(f"{path} has no entries")
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="batch JSONL files to merge")
    parser.add_argument("--apply", action="store_true", help="append validated entries and rebuild index")
    args = parser.parse_args()

    existing = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines() if line.strip()]
    existing_ids = {item["id"] for item in existing}
    all_new: list[dict] = []
    for f in args.files:
        batch = validate_lines(f, existing_ids)
        existing_ids.update(item["id"] for item in batch)
        all_new.extend(batch)
        print(json.dumps({"file": str(f), "valid": len(batch)}))

    if not args.apply:
        print(json.dumps({"status": "dry-run", "wouldAdd": len(all_new), "totalAfter": len(existing) + len(all_new)}))
        return 0

    original_text = SOURCE.read_text(encoding="utf-8")
    text = original_text
    if text and not text.endswith("\n"):
        text += "\n"
    text += "\n".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in all_new) + "\n"

    import importlib.util
    spec = importlib.util.spec_from_file_location("re_knowledge", ROOT / "tools" / "ReKnowledge.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    def _atomic_write_text(target: Path, payload: str) -> None:
        tmp = target.with_name(target.name + ".merge-tmp")
        try:
            tmp.write_text(payload, encoding="utf-8", newline="\n")
            tmp.replace(target)
        finally:
            if tmp.exists():
                tmp.unlink()

    try:
        _atomic_write_text(SOURCE, text)
        count = mod.build()
    except BaseException:
        try:
            _atomic_write_text(SOURCE, original_text)
            mod.build()  # rebuild pre-merge index to restore catalog+index consistency
        except Exception as restore_err:
            print(f"CRITICAL: failed restoring catalog after failed merge: {restore_err}", file=sys.stderr)
        raise

    print(json.dumps({"status": "merged", "added": len(all_new), "total": count}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
