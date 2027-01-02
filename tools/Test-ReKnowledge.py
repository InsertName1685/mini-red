#!/usr/bin/env python3
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "ReKnowledge.py"

def run(*args):
    result = subprocess.run([sys.executable, str(CLI), *args], cwd=ROOT, text=True, capture_output=True, check=True)
    return json.loads(result.stdout)

def main():
    check = run("check")
    assert check["status"] == "pass" and check["entries"] >= 40
    first = run("build")
    second = run("build")
    assert first["entries"] == second["entries"]
    queries = {
        "ProcessDebugPort anti debug": "process-debug-port",
        "devirtualization symbolic execution": "symbolic-devirtualization-coverage",
        "NtQueryInformationProcess": "ntqueryinformationprocess-debug-classes",
        "DPAPI license token": "dpapi-secrets",
        "MinHook trampoline": "minhook-trampoline-repair",
    }
    observed = {}
    for query, expected in queries.items():
        rows = run("search", "--query", query, "--limit", "8")
        assert rows, query
        observed[query] = [row["id"] for row in rows]
        assert any(expected in row["id"] or expected.split("-")[0] in row["id"] for row in rows), (query, observed[query])
    item = run("get", "--id", "ntdoc-phnt-provenance")
    assert item["sources"] and item["caveats"] and item["probe"]
    assert run("search", "--query", "!!!", "--limit", "3") == []
    assert run("list", "--category", "kernel", "--limit", "2")

    # Regression: Merge-ReKnowledge.validate_lines must reject list-typed `caveats` and other wrong-typed fields
    # BEFORE any JSONL merge writes entries.jsonl (ReKnowledge.build joins `caveats` as a string).
    import importlib.util as _iu
    import tempfile as _tf
    _sp = _iu.spec_from_file_location("merge_re_knowledge_schema_test", ROOT / "tools" / "Merge-ReKnowledge.py")
    _mr = _iu.module_from_spec(_sp)
    assert _sp and _sp.loader
    _sp.loader.exec_module(_mr)
    base_item = run("get", "--id", "ntdoc-phnt-provenance")
    base_item["id"] = "zz-schema-regression-probe-item"
    bad_variants = (
        ("caveats", ["list instead of string"]),
        ("caveats", 123),
        ("probe", ["list instead of string"]),
        ("when_to_use", ""),
        ("keywords", [1]),
        ("keywords", []),
        ("sources", ["not-a-url"]),
    )
    rejected_count = 0
    with _tf.TemporaryDirectory() as _td:
        _bp = Path(_td) / "batch.jsonl"
        for fld, bad_val in bad_variants:
            clone = json.loads(json.dumps(base_item))
            clone[fld] = bad_val
            _bp.write_text(json.dumps(clone, ensure_ascii=False) + "\n", encoding="utf-8")
            try:
                _mr.validate_lines(_bp, set())
            except ValueError:
                rejected_count += 1
            else:
                raise AssertionError(f"validate_lines accepted invalid {fld}={bad_val!r}")
        _bp.write_text(json.dumps(base_item, ensure_ascii=False) + "\n", encoding="utf-8")
        assert len(_mr.validate_lines(_bp, set())) == 1

    print(json.dumps({"status": "pass", "entries": check["entries"], "merge_schema_rejected": rejected_count, "queries": observed}, indent=2))

if __name__ == "__main__":
    main()
