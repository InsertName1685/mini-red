#!/usr/bin/env python3
"""Mini Red turn-1 partial synthesis rollups and supervision enforcement helpers.

Stdlib only (Python >= 3.10) — ships anywhere Mini Red runs (clone, stage, plugin).

CLI usage:
    python -B tools/ReAgentRollup.py init <dir> --role ROLE --scope SCOPE
    python -B tools/ReAgentRollup.py upsert <dir> --id REC --claim CLAIM \
        --confidence CLASS [--coverage-done N] [--coverage-total N] \
        [--denominator-source STR] [--fingerprint STR] [--stop-reason STR] \
        [--evidence PATH ...] [--can-consume 0|1] [--next-probe STR]
    python -B tools/ReAgentRollup.py validate <dir>
    python -B tools/ReAgentRollup.py --check-invariance runs.json
    python -B tools/ReAgentRollup.py --classify-stop stop.json

Exact exported pure/supervision function names (importable in Python):
    classify_simulator_stop(fingerprint_info: dict) -> dict
    assert_ground_truth_invariant(runs: list[dict]) -> dict
    detect_verified_zero_progress(snapshots: list[dict], min_checks: int = 3,
                                  min_span_seconds: float = 180.0) -> dict
    permitted_parent_cancellation_class(code: str) -> bool
    parent_cancellation_decision(code: str, evidence: dict | None = None) -> dict
    take_rollup_snapshot(directory, *, last_error_signature=None, request_count=None) -> dict
    init_rollup(directory, role, scope) -> dict
    upsert_rollup(directory, **kwargs) -> dict
    validate_rollup(directory) -> dict

Ground-truth promotion rule (critical):
    Synthetic Unicorn runs are supporting evidence ONLY. Promotion into Blood
    emulation (`if rva` hook additions, IAT `map` promotions) requires either:
      * cross-seed / cross-address-layout invariant agreement on at least two
        completed hardware-equivalent traces reaching their real continuation
        target (`assert_ground_truth_invariant` returns `ok=True`), OR
      * verified live hardware behavior under an explicit experiment card.
    One seed returning cleanly (even with plausible RAX=0) while another seed
    faults on unmapped memory NEVER proves target semantics (field lesson:
    a deterministic service passed on synthetic seed M1 and real-argument seed
    M2 with identical RAX=0 and 9 identical output qwords; another service
    returned RAX=0 on M1 while M2 faulted on unmapped memory at step 195 was
    hypothesis-only).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIDENCE_CLASSES = ("proven", "observed", "unproven_partial", "model_failure", "untested")
CONFIDENCE_SET = frozenset(CONFIDENCE_CLASSES)
CONFIDENCE_ENUM = CONFIDENCE_CLASSES

SCHEMA_VERSION = 1
SCHEMA_PROTOCOL = "mini-red/rollup-partials/v1"
PARTIALS_NAME = "partials.json"
ROLLUP_MD_NAME = "ROLLUP.md"
MARKER_BEGIN = "<!-- MRED_PARTIAL_ROLLUP_BEGIN -->"
MARKER_END = "<!-- MRED_PARTIAL_ROLLUP_END -->"

PERMITTED_PARENT_CANCELLATION_CLASSES = frozenset({
    "safety_boundary_violation",
    "shared_resource_conflict",
    "memory_cpu_runaway",
    "verified_zero_progress_loop",
    "hard_budget_envelope_synthesis_rescue_only",
})

FORBIDDEN_PARENT_CANCELLATION_CLASSES = frozenset({
    "soft_request_budget_exceeded",
    "ignored_parent_tool_count_countdown",
    "slow_flex_latency",
    "still_researching_new_traces_past_200_requests",
})

RECORD_REQUIRED_KEYS = (
    "id",
    "claim",
    "confidence",
    "coverage",
    "failure_fingerprint",
    "stop_reason",
    "evidence",
    "can_consume",
    "can_be_promoted_as_ground_truth",
    "next_probe",
    "updated_at",
)
ROOT_REQUIRED_KEYS = (
    "schema_version",
    "protocol",
    "role",
    "scope",
    "created_at",
    "updated_at",
    "counts",
    "records",
)

# Windows null-page band is below 64 KiB: 0xFFFF (< 0x10000) is missing/low-context
# territory, while 0x10000 (>= 0x10000, > 0xFFFF) is the first canonical user VA.
LOW_NULL_VA_LIMIT_EXCLUSIVE = 0x10000
MIN_CANONICAL_USER_VA = 0x10000
LOW_CANONICAL_USER_VA_END = 0x0000800000000000

_DIR_LOCKS: dict[str, threading.Lock] = {}
_DIR_LOCKS_GUARD = threading.Lock()


class RollupValidationError(ValueError):
    """Raised when rollup schema or caller arguments violate the contract."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            neg = s.startswith("-")
            body = s[1:] if neg else s
            try:
                if body.lower().startswith("0x"):
                    v = int(body, 16)
                elif body and any(c in "abcdefABCDEF" for c in body) and all(
                    c in "0123456789abcdefABCDEF" for c in body
                ):
                    v = int(body, 16)
                else:
                    return None
                return -v if neg else v
            except ValueError:
                return None
    return None


def _hex_norm(value: Any) -> str:
    n = _to_int(value)
    if n is None or n < 0:
        raise RollupValidationError(f"Expected non-negative integer/hex value, got {value!r}")
    return hex(n)


def _fmt_opt_hex(value: Any) -> str | None:
    n = _to_int(value)
    if value is None:
        return None
    if n is None:
        return str(value)
    return hex(n if n >= 0 else n & 0xFFFFFFFFFFFFFFFF)


def compute_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    by_cls = {cls: 0 for cls in CONFIDENCE_CLASSES}
    for rec in records:
        by_cls[rec["confidence"]] += 1
    return {
        "total": len(records),
        "proven": by_cls["proven"],
        "observed": by_cls["observed"],
        "unproven_partial": by_cls["unproven_partial"],
        "model_failure": by_cls["model_failure"],
        "untested": by_cls["untested"],
    }


def validate_partials_data(data: Any) -> dict[str, int]:
    """Validate full partials.json schema and return counts; raise ValueError."""
    if not isinstance(data, dict):
        raise RollupValidationError("partials.json root must be a JSON object")
    for key in ROOT_REQUIRED_KEYS:
        if key not in data:
            raise RollupValidationError(f"partials.json missing required key {key!r}")
    if not _is_int(data["schema_version"]) or data["schema_version"] != SCHEMA_VERSION:
        raise RollupValidationError(f"schema_version must be integer {SCHEMA_VERSION}")
    if data["protocol"] != SCHEMA_PROTOCOL:
        raise RollupValidationError(f"protocol must be {SCHEMA_PROTOCOL!r}")
    for key in ("role", "scope", "created_at", "updated_at"):
        if not isinstance(data[key], str) or (key != "scope" and not data[key].strip()):
            raise RollupValidationError(f"root field {key!r} must be a valid string")

    records = data["records"]
    if not isinstance(records, list):
        raise RollupValidationError("records must be a list")
    seen_ids: set[str] = set()
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise RollupValidationError(f"records[{idx}] must be an object")
        for key in RECORD_REQUIRED_KEYS:
            if key not in rec:
                raise RollupValidationError(f"records[{idx}] missing required field {key!r}")
        rid = rec["id"]
        if not isinstance(rid, str) or not rid.strip():
            raise RollupValidationError(f"records[{idx}].id must be a non-empty string")
        if rid in seen_ids:
            raise RollupValidationError(f"duplicate record id {rid!r} in records list")
        seen_ids.add(rid)
        if not isinstance(rec["claim"], str) or not rec["claim"].strip():
            raise RollupValidationError(f"record {rid!r}: claim must be a non-empty string")
        conf = rec["confidence"]
        if not isinstance(conf, str) or conf not in CONFIDENCE_SET:
            raise RollupValidationError(
                f"record {rid!r}: invalid confidence {conf!r}; expected one of {list(CONFIDENCE_CLASSES)}"
            )
        cov = rec["coverage"]
        if not isinstance(cov, dict):
            raise RollupValidationError(f"record {rid!r}: coverage must be an object")
        for cov_key in ("done", "total"):
            if cov_key not in cov:
                raise RollupValidationError(f"record {rid!r}: coverage missing {cov_key!r}")
            val = cov[cov_key]
            if val is not None and (not _is_int(val) or val < 0):
                raise RollupValidationError(
                    f"record {rid!r}: coverage.{cov_key} must be non-negative integer or null"
                )
        if "denominator_source" not in cov or not isinstance(cov["denominator_source"], str):
            raise RollupValidationError(
                f"record {rid!r}: coverage.denominator_source must be a string"
            )
        for opt_key in ("failure_fingerprint", "stop_reason", "next_probe"):
            if rec[opt_key] is not None and not isinstance(rec[opt_key], str):
                raise RollupValidationError(f"record {rid!r}: {opt_key} must be a string or null")
        ev = rec["evidence"]
        if not isinstance(ev, list) or not all(isinstance(x, str) for x in ev):
            raise RollupValidationError(f"record {rid!r}: evidence must be an array of strings")
        if not isinstance(rec["can_consume"], bool):
            raise RollupValidationError(f"record {rid!r}: can_consume must be a boolean")
        if not isinstance(rec["can_be_promoted_as_ground_truth"], bool):
            raise RollupValidationError(
                f"record {rid!r}: can_be_promoted_as_ground_truth must be a boolean"
            )
        if not isinstance(rec["updated_at"], str) or not rec["updated_at"].strip():
            raise RollupValidationError(f"record {rid!r}: updated_at must be a non-empty string")
        if conf != "proven" and rec["can_be_promoted_as_ground_truth"]:
            raise RollupValidationError(
                f"record {rid!r}: only confidence='proven' may set "
                "can_be_promoted_as_ground_truth=true (unproven_partial/model_failure/etc. never promote bare)"
            )

    expected_counts = compute_counts(records)
    counts = data["counts"]
    if not isinstance(counts, dict):
        raise RollupValidationError("counts must be an object")
    for k, v in expected_counts.items():
        if k not in counts or not _is_int(counts[k]) or counts[k] != v:
            raise RollupValidationError(f"counts.{k} must equal {v}, got {counts.get(k)!r}")
    return expected_counts


def _normalize_old_record(rec: Any) -> dict[str, Any]:
    """Migrate pre-seeded partial records into canonical schema without wiping content."""
    if not isinstance(rec, dict):
        raise RollupValidationError("Existing partials.json record is not an object")
    rid = rec.get("id")
    if not isinstance(rid, str) or not rid.strip():
        raise RollupValidationError("Existing partials.json record missing string id")
    conf = rec.get("confidence", "untested")
    if conf not in CONFIDENCE_SET:
        raise RollupValidationError(f"Record {rid!r} has unknown confidence {conf!r}")
    cov = rec.get("coverage")
    if not isinstance(cov, dict):
        cov = {
            "done": cov if _is_int(cov) else None,
            "total": None,
            "denominator_source": "legacy migration placeholder",
        }
    can_consume = rec.get("can_consume")
    if not isinstance(can_consume, bool):
        can_consume = conf in ("proven", "observed")
    can_gt = rec.get("can_be_promoted_as_ground_truth")
    if not isinstance(can_gt, bool) or conf != "proven":
        can_gt = conf == "proven"
    golden_ev = rec.get("evidence")
    ev_list = list(golden_ev) if isinstance(golden_ev, list) and all(isinstance(x, str) for x in golden_ev) else []

    def _opt_str(k: str) -> str | None:
        v = rec.get(k)
        return v if isinstance(v, str) else None

    upd = rec.get("updated_at")
    return {
        "id": rid,
        "claim": rec["claim"] if isinstance(rec.get("claim"), str) and rec["claim"].strip() else rid,
        "confidence": conf,
        "coverage": {
            "done": cov.get("done"),
            "total": cov.get("total"),
            "denominator_source": str(cov.get("denominator_source", "")),
        },
        "failure_fingerprint": _opt_str("failure_fingerprint"),
        "stop_reason": _opt_str("stop_reason"),
        "evidence": ev_list,
        "can_consume": can_consume,
        "can_be_promoted_as_ground_truth": can_gt,
        "next_probe": _opt_str("next_probe"),
        "updated_at": upd if isinstance(upd, str) and upd.strip() else utc_now_iso(),
    }


def _mutex_for(directory: Path) -> threading.Lock:
    key = os.path.normcase(str(directory.resolve()))
    with _DIR_LOCKS_GUARD:
        lock = _DIR_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _DIR_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def _rollup_lock(directory: Path, timeout: float = 4.5, stale_after: float = 120.0):
    """Lock by per-directory thread mutex plus cross-process O_EXCL `.rollup.lock`.

    Uses exclusive-create lock file rather than Windows `msvcrt` byte-range locks
    because byte-range locks are per-process and do not serialize threads inside
    the same process. Bounded wait is < 5s; lock file is removed in `finally`.
    """
    mutex = _mutex_for(directory)
    with mutex:
        bounded = min(max(float(timeout), 0.05), 4.5)
        lock_path = directory / ".rollup.lock"
        deadline = time.monotonic() + bounded
        owned = False
        while not owned:
            try:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.write(fd, f"{os.getpid()} {time.time():.3f}\n".encode("ascii"))
                finally:
                    os.close(fd)
                owned = True
            except FileExistsError:
                try:
                    st = lock_path.stat()
                    if time.time() - st.st_mtime > stale_after:
                        lock_path.unlink()
                        continue
                except FileNotFoundError:
                    continue
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {bounded:.2f}s waiting for rollup lock {lock_path}"
                    )
                time.sleep(0.025)
        try:
            yield
        finally:
            if owned:
                with contextlib.suppress(OSError):
                    lock_path.unlink()


def _read_json_strict(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RollupValidationError(f"{path.name} is malformed JSON: {exc}") from exc


def _replace_file(src: Path, dst: Path) -> None:
    """Indirection wrapper over os.replace for isolated fault-injection tests."""
    os.replace(src, dst)


def _atomic_write_text(path: Path, payload: str, validator: Any = None) -> None:
    """Write `<name>.tmp.<pid>` in same dir, validate, fsync, os.replace; clean tmp on error."""
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if validator is not None:
            validate_input = json.loads(tmp.read_text(encoding="utf-8"))
            validator(validate_input)
        elif not tmp.read_text(encoding="utf-8").strip():
            raise RollupValidationError(f"Refusing to replace {path.name} with blank markdown")
        _replace_file(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    _atomic_write_text(path, payload, validator=validate_partials_data)


def _md_cell(value: Any) -> str:
    if value is None or value == "":
        return "—"
    text = str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|").strip()
    return text if text else "—"


def render_marked_block(data: dict[str, Any]) -> str:
    counts = compute_counts(data["records"])
    lines = [
        MARKER_BEGIN,
        f"- Role: `{_md_cell(data['role'])}`",
        f"- Scope: {_md_cell(data['scope'])}",
        f"Updated: {_md_cell(data['updated_at'])}",
        (
            f"{counts['total']} records ({counts['proven']} proven, "
            f"{counts['observed']} observed, {counts['unproven_partial']} unproven_partial, "
            f"{counts['model_failure']} model_failure, {counts['untested']} untested)"
        ),
        "",
    ]
    records = data["records"]
    if not records:
        lines.extend(["_No records persisted yet; upsert after each completed batch._", ""])
    for cls in CONFIDENCE_CLASSES:
        group = [r for r in records if r["confidence"] == cls]
        if not group:
            continue
        lines.extend([
            f"### {cls} ({len(group)})",
            "",
            "| ID | Claim | Coverage (done/total) | Failure fingerprint | Stop reason | "
            "Evidence paths | Next probe | Can consume / promote |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for r in group:
            cov = r["coverage"]
            done_s = "—" if cov["done"] is None else str(cov["done"])
            tot_s = "—" if cov["total"] is None else str(cov["total"])
            cov_text = f"{done_s}/{tot_s} ({cov['denominator_source'] or 'n/a'})"
            ev_text = "<br>".join(_md_cell(p) for p in r["evidence"]) if r["evidence"] else "—"
            can_text = (
                f"{int(bool(r['can_consume']))} / "
                f"{int(bool(r['can_be_promoted_as_ground_truth']))}"
            )
            row_vals = [
                r["id"],
                r["claim"],
                cov_text,
                r["failure_fingerprint"],
                r["stop_reason"],
            ]
            cells = [_md_cell(v) for v in row_vals] + [ev_text, _md_cell(r["next_probe"]), can_text]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    lines.append(MARKER_END)
    return "\n".join(lines)


def _splice_marked_block(existing_md: str | None, data: dict[str, Any]) -> str:
    block = render_marked_block(data)
    if existing_md is None:
        return (
            "# ROLLUP — Uncertainty-Labelled Partial Synthesis\n\n"
            "Custom worker narrative outside `MRED_PARTIAL_ROLLUP` markers is preserved verbatim.\n\n"
            + block
            + "\n"
        )
    b_idx = existing_md.find(MARKER_BEGIN)
    e_idx = existing_md.find(MARKER_END)
    if b_idx != -1 and e_idx != -1 and e_idx > b_idx:
        return existing_md[:b_idx] + block + existing_md[e_idx + len(MARKER_END):]
    sep = "" if not existing_md else ("\n\n" if not existing_md.endswith("\n") else "\n")
    return existing_md + sep + block + "\n"


def init_rollup(directory: str | Path, role: str, scope: str) -> dict[str, Any]:
    """Create ROLLUP.md and partials.json atomically; idempotent on re-init, keep all records."""
    if not isinstance(role, str) or not role.strip():
        raise RollupValidationError("role must be a non-empty string")
    if not isinstance(scope, str) or not scope.strip():
        raise RollupValidationError("scope must be a non-empty string")
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    with _rollup_lock(d):
        now = utc_now_iso()
        json_path = d / PARTIALS_NAME
        md_path = d / ROLLUP_MD_NAME
        if json_path.exists():
            prior = _read_json_strict(json_path)
            if not isinstance(prior, dict) or not isinstance(prior.get("records"), list):
                raise RollupValidationError(f"Refusing re-init over non-record file {json_path}")
            records = [_normalize_old_record(r) for r in prior["records"]]
            ids = [r["id"] for r in records]
            if len(ids) != len(set(ids)):
                raise RollupValidationError("Existing partials.json contains duplicate record IDs")
            created_at = prior.get("created_at") if isinstance(prior.get("created_at"), str) else now
        else:
            created_at = now
            records = []
        data: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "protocol": SCHEMA_PROTOCOL,
            "role": role,
            "scope": scope,
            "created_at": created_at,
            "updated_at": now,
            "counts": compute_counts(records),
            "records": records,
        }
        validate_partials_data(data)
        _atomic_write_json(json_path, data)
        existing_md = md_path.read_text(encoding="utf-8") if md_path.exists() else None
        _atomic_write_text(md_path, _splice_marked_block(existing_md, data))
        return data


def upsert_rollup(
    directory: str | Path,
    *,
    record_id: str,
    claim: str,
    confidence: str,
    coverage_done: int | None = None,
    coverage_total: int | None = None,
    denominator_source: str = "",
    fingerprint: str | None = None,
    stop_reason: str | None = None,
    evidence: list[str] | tuple[str, ...] | None = None,
    can_consume: int | bool | None = None,
    next_probe: str | None = None,
) -> dict[str, Any]:
    """Validate inputs BEFORE touching files, then atomically upsert one record by ID."""
    if not isinstance(record_id, str) or not record_id.strip():
        raise RollupValidationError("id must be a non-empty string")
    if not isinstance(claim, str) or not claim.strip():
        raise RollupValidationError("claim must be a non-empty string")
    if not isinstance(confidence, str) or confidence not in CONFIDENCE_SET:
        raise RollupValidationError(
            f"invalid confidence {confidence!r}; expected one of {list(CONFIDENCE_CLASSES)}"
        )
    if coverage_done is not None and (not _is_int(coverage_done) or coverage_done < 0):
        raise RollupValidationError("coverage_done must be a non-negative integer or None")
    if coverage_total is not None and (not _is_int(coverage_total) or coverage_total < 0):
        raise RollupValidationError("coverage_total must be a non-negative integer or None")
    if not isinstance(denominator_source, str):
        raise RollupValidationError("denominator_source must be a string")
    for fname, fval in (("fingerprint", fingerprint), ("stop_reason", stop_reason), ("next_probe", next_probe)):
        if fval is not None and not isinstance(fval, str):
            raise RollupValidationError(f"{fname} must be a string or None (got {type(fval).__name__})")
    if evidence is None:
        ev_list: list[str] = []
    elif isinstance(evidence, (list, tuple)) and all(isinstance(x, str) and x.strip() for x in evidence):
        ev_list = list(evidence)
    else:
        raise RollupValidationError("evidence must be a list/tuple of non-empty strings or None")
    if can_consume is None:
        can_consume_val = confidence in ("proven", "observed")
    elif isinstance(can_consume, bool):
        can_consume_val = can_consume
    elif _is_int(can_consume) and can_consume in (0, 1):
        can_consume_val = bool(can_consume)
    else:
        raise RollupValidationError(f"can_consume must be 0, 1, True, False, or None (got {can_consume!r})")

    d = Path(directory)
    if not d.is_dir():
        raise FileNotFoundError(f"Output directory {d} does not exist; run init first")
    with _rollup_lock(d):
        json_path = d / PARTIALS_NAME
        if not json_path.is_file():
            raise FileNotFoundError(f"{json_path} missing; run init first (turn-1 contract)")
        data = _read_json_strict(json_path)
        validate_partials_data(data)
        now = utc_now_iso()
        record = {
            "id": record_id,
            "claim": claim,
            "confidence": confidence,
            "coverage": {
                "done": coverage_done,
                "total": coverage_total,
                "denominator_source": denominator_source,
            },
            "failure_fingerprint": fingerprint,
            "stop_reason": stop_reason,
            "evidence": ev_list,
            "can_consume": can_consume_val,
            "can_be_promoted_as_ground_truth": confidence == "proven",
            "next_probe": next_probe,
            "updated_at": now,
        }
        records = list(data["records"])
        idx = next((i for i, r in enumerate(records) if r["id"] == record_id), None)
        if idx is None:
            records.append(record)
        else:
            records[idx] = record
        new_data = dict(data)
        new_data["updated_at"] = now
        new_data["records"] = records
        new_data["counts"] = compute_counts(records)
        validate_partials_data(new_data)
        _atomic_write_json(json_path, new_data)
        md_path = d / ROLLUP_MD_NAME
        existing_md = md_path.read_text(encoding="utf-8") if md_path.exists() else None
        _atomic_write_text(md_path, _splice_marked_block(existing_md, new_data))
        return new_data


def validate_rollup(directory: str | Path) -> dict[str, Any]:
    """Validate partials.json schema and ROLLUP.md presence; raise ValueError or return summary."""
    d = Path(directory)
    json_path = d / PARTIALS_NAME
    md_path = d / ROLLUP_MD_NAME
    if not json_path.is_file():
        raise RollupValidationError(f"Missing required file {json_path}")
    if not md_path.is_file():
        raise RollupValidationError(f"Missing required file {md_path}")
    if not md_path.read_text(encoding="utf-8").strip():
        raise RollupValidationError(f"{md_path} is empty")
    data = _read_json_strict(json_path)
    counts = validate_partials_data(data)
    return {
        "ok": True,
        "status": "pass",
        "dir": str(d),
        **counts,
        "confidence_classes": list(CONFIDENCE_CLASSES),
        "scope": data["scope"],
        "role": data["role"],
        "updated_at": data["updated_at"],
    }


# ---------------------------------------------------------------------------
# Pure simulator-stop classification and supervision rules
# ---------------------------------------------------------------------------


def _stop_result(
    *,
    category: str,
    confidence_class: str,
    fingerprint: str,
    route_action: str,
    can_consume_hypothesis: bool = True,
    stop_pattern: str | None = None,
    can_promote: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    if confidence_class not in CONFIDENCE_SET:
        raise ValueError(f"internal error: confidence class {confidence_class} invalid")
    out: dict[str, Any] = {
        "category": category,
        "stop_pattern": stop_pattern or category,
        "confidence_class": confidence_class,
        "confidence": confidence_class,
        "failure_fingerprint": fingerprint,
        "should_promote_bare": False,
        "should_promote": False,
        "can_be_promoted_as_ground_truth": False,
        "can_promote": bool(can_promote),
        "can_consume_for_hypothesis_only": bool(can_consume_hypothesis),
        "route_action": route_action,
        "next_probe": route_action,
    }
    for k, v in extra.items():
        out.setdefault(k, v)
    return out


def classify_simulator_stop(fingerprint_info: dict[str, Any]) -> dict[str, Any]:
    """Map a simulator/emulator stop fingerprint dict to a deterministic route decision.

    Recognized classes (boundary rules and exact outputs are tested):
    1. `partial_minidump_unmapped_data` -> `category="partial_dump_unmapped_pointer"`,
       `confidence_class="unproven_partial"`: fault context has non-null canonical
       user VA (`fault_address >= 0x10000`, i.e. > 0xFFFF; strictly `> 0x10000` noted
       as normal upper user range starts) AND `in_memory64_ranges is False` (or missing
       dump range implied by unmapped error with `in_memory64_ranges=None`).
       Route to host-only exact alternative-offset cross-seed run or real guest
       hardware microtrace; never declare synthetic memory contents target truth.
    2. `synthetic_assumption_only` -> `category="synthetic_assumption_only"`,
       `confidence_class="unproven_partial"`, `should_promote_bare=False`,
       `can_promote` false unless independent-seed invariance has passed — applies
       FREE EVEN WHEN return was clean (synthetic pages filled on slice).
    3. `unemulated_isa_extension` -> `model_failure` when `UC_ERR_INSN_INVALID` or
       AVX/AVX2/AVX-512 `vinsertf128`/`vmovdqu64`/`ymm`/`zmm`/`xgetbv`/unsupported
       `xmm` SIMD/KeyError on XCR0 or unimplemented SIMD mnemonics. Route to native
       guest hardware microtrace or concrete-value Capstone manual step explicitly
       tagged `decoded_not_executed`; never blindly loop mutating opcode/epilogue stubs.
    4. `timing_poisoned_predicate` (default `confidence_class="unproven_partial"`)
       when `rdtsc_observed` true and opaque arithmetic or `bt` (bit test)/branch
       predicate on slice -> `failure_fingerprint="rdtsc_dependent_opaque_branch"`.
       Route to real hardware trace (real TSC monotonicity) or explicitly mark
       timing-dependent branch probabilities dirty under fixed/mock RDTSC.
       EXPLICITLY FORBIDS "tune TSC constant until preferred branch taken".
    5. `tight_cycle_non_monotonic_loop` (`category="tight_cycle_non_monotonic_loop"`,
       `confidence_class="unproven_partial"`) when `repeated_state_hashes >= 2` and
       no positive `bytes_written_delta`/`cursor_delta` over the slice. Stop extending
       budget blindly; narrow loop guard decode or real CPU trace.
       Monotonic progress (`bytes_written_delta > 0` or `cursor_delta > 0` over slice)
       at budget boundary instead gets `category="monotonic_progress_budget_exhausted"`
       and allows ONE bounded extension proportional to measured rate, still
       `unproven_partial` until completion.
    6. `missing_context_or_null_ptr` when `fault_address < 0x10000` (like `0x30`,
       including boundary `0xFFFF` vs canonical user VA `0x10000`) and initial
       context/input pointer block wasn't seeded from trace -> category
       `"insufficient_initial_context_for_embedding"`. Never report target NULL deref.
    7. `harness_script_exception` when `python_model_exception` set (and not an
       unhandled SIMD toolchain KeyError above) -> `category="harness_local_tool_bug_not_target_semantics"`,
       `confidence_class="untested"`. Never cite a local Python exception (such as
       `unsupported operand type(s) for &: 'NoneType' and 'int'`) as target behavior.
    Fallback: `category="unclassified_partial_stop"`, `confidence_class="unproven_partial"`,
    `can_consume_for_hypothesis_only=True`, `can_be_promoted_as_ground_truth=False`.
    """
    if not isinstance(fingerprint_info, dict):
        return _stop_result(
            category="unclassified_partial_stop",
            confidence_class="unproven_partial",
            fingerprint="unclassified_partial_stop",
            route_action="Provide simulator stop dictionary; keep partial data as unproven hypothesis only.",
        )

    info = fingerprint_info
    error_name = str(info.get("error_name") or info.get("error") or "")
    err_l = error_name.lower()
    mn_raw = info.get("last_instruction_mnemonic", info.get("mnemonic"))
    mn = str(mn_raw).strip().lower() if mn_raw is not None else ""
    disasm = str(
        info.get("last_instruction_text") or info.get("last_instruction_disasm") or info.get("instructions_tail") or ""
    ).lower()
    py_exc = info.get("python_model_exception")
    py_exc_s = str(py_exc) if py_exc is not None else ""
    py_exc_l = py_exc_s.lower()
    fa = _to_int(info.get("fault_address"))
    steps = _to_int(info.get("steps_executed")) or 0
    limit_raw = _to_int(info.get("instruction_step_limit"))
    limit = limit_raw if limit_raw is not None and limit_raw > 0 else 0
    budget_exhausted = bool(info.get("budget_exhausted") or info.get("step_limit_hit") or (limit > 0 and steps >= limit))
    repeated = _to_int(info.get("repeated_state_hashes")) or 0
    bytes_delta = _to_int(info.get("bytes_written_delta")) or 0
    cursor_delta = _to_int(info.get("cursor_delta")) or 0
    rdtsc_observed = bool(info.get("rdtsc_observed"))
    synth_filled = bool(info.get("synthetic_pages_filled"))
    in_mem64 = info.get("in_memory64_ranges", None)
    in_initial_ptr_domain = info.get("in_initial_context_pointer_domain", None)
    cross_seed_ok = bool(
        info.get("cross_seed_invariant")
        or info.get("invariance_passed")
        or info.get("independent_seeds_invariant_verified")
        or info.get("cross_seed_invariance_passed")
    )

    echo = {
        "error_name": error_name or None,
        "last_instruction_mnemonic": mn or None,
        "fault_address": _fmt_opt_hex(fa) if fa is not None else None,
        "in_memory64_ranges": in_mem64 if isinstance(in_mem64, bool) else None,
        "in_initial_context_pointer_domain": in_initial_ptr_domain if isinstance(in_initial_ptr_domain, bool) else None,
        "synthetic_pages_filled": synth_filled,
        "steps_executed": steps,
        "instruction_step_limit": limit or None,
        "repeated_state_hashes": repeated,
        "bytes_written_delta": bytes_delta,
        "cursor_delta": cursor_delta,
        "rdtsc_observed": rdtsc_observed,
    }

    # 1. Unemulated ISA extension.
    avx_simd_tokens = ("vinsertf128", "vmovdqu64", "ymm", "zmm", "xgetbv", "avx512", "avx2")
    simd_in_mn = any(t in mn or t in disasm for t in avx_simd_tokens)
    is_insn_invalid = (
        "uc_err_insn_invalid" in err_l
        or info.get("opcode_invalid") is True
        or info.get("uc_err_insn_invalid") is True
    )
    is_xcr0 = (
        mn == "xgetbv"
        or "xgetbv" in disasm
        or info.get("xcr0_missing") is True
        or info.get("unsupported_xcr0") is True
        or ("xcr0" in py_exc_l and any(k in py_exc_l for k in ("keyerror", "unimplemented", "unsupported", "not implemented")))
    )
    xmm_hint = "xmm" in mn or "xmm" in disasm or "xmm" in str(info.get("unsupported_register") or "").lower()
    is_simd_exc = bool(py_exc) and (
        any(t in py_exc_l for t in avx_simd_tokens)
        or (simd_in_mn and any(k in py_exc_l for k in ("keyerror", "pyexc", "keynotfound", "unsupported", "not implemented")))
        or (xmm_hint and ("keyerror" in py_exc_l or "opcode" in py_exc_l))
    )
    if is_insn_invalid or simd_in_mn or is_xcr0 or is_simd_exc:
        sub_kind = "unsupported_simd_instruction"
        if mn.startswith("v") or "ymm" in mn or "zmm" in mn:
            sub_kind = "avx_avx2_vector_opcode"
        elif is_xcr0:
            sub_kind = "xgetbv_or_xcr0"
        bytes_hex = info.get("last_instruction_bytes_hex")
        return _stop_result(
            category="unemulated_isa_extension",
            confidence_class="model_failure",
            fingerprint="unemulated_isa_extension_uc_err_insn_invalid",
            stop_pattern="unemulated_isa_extension",
            route_action=(
                "Model failure: emulator lacks ISA support for this instruction/feature (do NOT claim target semantics "
                "from non-execution). Route to (a) native guest hardware microtrace on CPU supporting target ISA under "
                "a single-owner experiment card; OR (b) manual Capstone concrete-value decoding/single-instruction "
                "architectural step for ONLY that exact instruction, annotating output explicitly `decoded_not_executed`. "
                "NEVER loop mutating random epilogue jumps, patching AVX opcode bytes away, or blind register stubbing."
            ),
            can_consume_hypothesis=False,
            isa_detail=sub_kind,
            last_instruction_bytes_hex=bytes_hex if isinstance(bytes_hex, str) else None,
            evidence_fields=echo,
        )

    # 2. Harness Python bug (script local semantics, never target behavior).
    if py_exc:
        return _stop_result(
            category="harness_local_tool_bug_not_target_semantics",
            confidence_class="untested",
            fingerprint="harness_script_python_exception",
            stop_pattern="harness_script_exception",
            route_action=(
                f"Fix local harness Python exception ({py_exc_s[:200]}) before further emulation. For "
                "`unsupported operand type(s) for &: 'NoneType' and 'int'`, find the lookup that returned None and "
                "guard its None return value / default in plain Python unit tests on local fixtures. NEVER cite this "
                "Python exception/traceback as target faulting semantics, target crash verdict, or Blood hook rationale."
            ),
            can_consume_hypothesis=False,
            python_model_exception=py_exc_s,
            evidence_fields=echo,
        )

    # 3. Timing-poisoned opaque predicate from RDTSC.
    cond_branch = mn.startswith("j") and mn not in ("jmp", "jrcxz", "jecxz")
    opaque_arith_mn = {"bt", "bts", "btr", "btc", "ror", "rol", "rcl", "rcr", "imul", "mul", "shl", "shr", "sar", "shld", "shrd"}
    has_opaque_marker = bool(
        info.get("opaque_arithmetic_marker") is True
        or info.get("opaque_arithmetic") is True
        or info.get("rdtsc_feeds_branch") is True
        or info.get("in_timing_slice") is True
        or mn in opaque_arith_mn
        or cond_branch
        or disasm.strip().startswith("bt ")
    )
    if rdtsc_observed and has_opaque_marker:
        return _stop_result(
            category="timing_poisoned_predicate",
            confidence_class="unproven_partial",
            fingerprint="rdtsc_dependent_opaque_branch",
            stop_pattern="timing_poisoned_predicate",
            route_action=(
                "RDTSC/TSC read feeds opaque arithmetic/bit-test predicate. Route to a REAL hardware execution trace "
                "(where processor TSC advances monotonically at platform rate) or explicitly mark these timing-dependent "
                "branch outcomes/probabilities DIRTY under fixed/mock RDTSC. Strictly forbid 'tune TSC constant until "
                "preferred branch taken': never search TSC constants until a desired branch direction appears."
            ),
            can_consume_hypothesis=False,
            evidence_fields=echo,
        )

    if synth_filled and (str(info.get("status") or info.get("return_status") or "") in ("clean_return", "reached_target_exit") or info.get("returned_cleanly") is True):
        return _stop_result(
            category="synthetic_assumption_only",
            confidence_class="unproven_partial",
            fingerprint="synthetic_assumption_only_even_on_clean_return",
            stop_pattern="synthetic_assumption_only",
            route_action=(
                "Slice filled synthetic_pages_filled=True pages yet returned cleanly on ONE seed/layout: clean emulation "
                "exit on invented page contents is still `unproven_partial` supporting evidence (`should_promote_bare=False`). "
                "`can_promote` stays False unless independent-seed invariance has been proven by `assert_ground_truth_invariant` "
                "over >=2 distinct seed_ids with `address_space_independent=True` (plus verified live behavior where applicable)."
            ),
            can_consume_hypothesis=True,
            can_promote=cross_seed_ok,
            evidence_fields=echo,
        )

    # 4. Low/null VA context pointer bug (< 0x10000).
    if fa is not None and fa < LOW_NULL_VA_LIMIT_EXCLUSIVE:
        ctx_proven_seeded = (
            (info.get("initial_context_seeded_from_trace") is True or in_initial_ptr_domain is True)
            and info.get("context_register_uninitialized") is not True
        )
        if not ctx_proven_seeded:
            return _stop_result(
                category="insufficient_initial_context_for_embedding",
                confidence_class="unproven_partial",
                fingerprint="low_null_va_context_pointer_unseeded",
                stop_pattern="missing_context_or_null_ptr",
                route_action=(
                    f"Fault address {hex(fa)} is in the reserved low/null page band (< {hex(LOW_NULL_VA_LIMIT_EXCLUSIVE)}; "
                    f"for example struct field offset deref like 0x30 when a pointer register is zero). Initial context / "
                    "input pointer block was not proven seeded from trace. This is an insufficient-embedding context bug, "
                    "NOT target NULL-deref semantics. Seed exact initial context registers/stack struct and pointed buffers "
                    "from real trace/dump TEB+context provenance, or decompile the tag extraction from static offsets first."
                ),
                can_consume_hypothesis=False,
                evidence_fields=echo,
            )

    # 5. Partial minidump missing heap pointer page at canonical user VA (>= 0x10000).
    unmapped_error = info.get("unmapped_access") is True or any(
        tok in err_l for tok in ("uc_err_read_unmapped", "uc_err_write_unmapped", "uc_err_fetch_unmapped", "unmapped")
    )
    if fa is not None and fa >= MIN_CANONICAL_USER_VA and fa < LOW_CANONICAL_USER_VA_END:
        absent_from_dump = in_mem64 is False or (in_mem64 is None and unmapped_error)
        synthetic_dependent = synth_filled and not cross_seed_ok and info.get("synthetic_pages_were_read") is True
        if absent_from_dump:
            return _stop_result(
                category="partial_dump_unmapped_pointer",
                confidence_class="unproven_partial",
                fingerprint="partial_dump_unmapped_pointer_va",
                stop_pattern="partial_minidump_unmapped_data",
                route_action=(
                    f"Pointer VA {hex(fa)} is canonical non-null user VA (>= 0x10000) missing from minidump Memory64List "
                    f"(in_memory64_ranges={in_mem64}), or unmapped during trace. Partial minidumps legitimately omit "
                    "pages not present at dump time. Route to: (a) HOST-ONLY exact alternative-offset cross-seed run "
                    "(re-anchor pointer offsets to ranges actually present in minidump across >=2 independent bases, or "
                    "explicitly map only ranges with verified content + invariance check), OR (b) real GUEST HARDWARE "
                    "microtrace capturing page contents dynamically. Never treat synthetic page contents as target truth."
                ),
                can_consume_hypothesis=True,
                evidence_fields=echo,
            )
        if synthetic_dependent:
            return _stop_result(
                category="synthetic_assumption_only",
                confidence_class="unproven_partial",
                fingerprint="synthetic_assumption_only_unverified_pages",
                stop_pattern="synthetic_assumption_only",
                route_action=(
                    f"Access at VA {hex(fa)} depended on synthetic_pages_filled pages. Until >=2 independent address "
                    "layouts (`address_space_independent=True`, distinct `seed_id`) complete and agree identically on "
                    "continuation and outputs under `assert_ground_truth_invariant`, this remains hypothesis-only."
                ),
                can_consume_hypothesis=True,
                evidence_fields=echo,
            )

    # 6. Monotonic progress budget exhaustion vs tight non-monotonic state loop.
    monotonic_over_slice = (bytes_delta > 0 or cursor_delta > 0)
    if monotonic_over_slice and (budget_exhausted or repeated >= 2 or info.get("monotonic_progress_slice")):
        base = limit if limit else max(steps, 1000)
        suggested_extra = max(1, min(base // 2, base))
        if steps > 0 and bytes_delta > 0:
            suggested_extra = min(suggested_extra, max(1, int(base))) or 1
        suggested_total = (limit if limit else max(steps, 1)) + suggested_extra
        return _stop_result(
            category="monotonic_progress_budget_exhausted",
            confidence_class="unproven_partial",
            fingerprint="monotonic_progress_budget_exhausted",
            stop_pattern="monotonic_progress_budget_exhausted",
            route_action=(
                f"Monotonic buffer/cursor progress detected over slice (bytes_written_delta={bytes_delta}, "
                f"cursor_delta={cursor_delta} > 0), capped by instruction budget/cycles rather than a tight loop. "
                f"Permit AT MOST ONE bounded additional budget extension proportional to measured write/cursor rate "
                f"(suggest <= +{suggested_extra} steps -> total cap <= {suggested_total}), then STOP even if still "
                "running. Preserve `unproven_partial` until full clean continuation exit plus `assert_ground_truth_invariant`."
            ),
            can_consume_hypothesis=True,
            monotonic_progress=True,
            one_bounded_extension_allowed=True,
            suggested_additional_steps=suggested_extra,
            recommended_total_step_limit=suggested_total,
            evidence_fields=echo,
        )

    if repeated >= 2:
        return _stop_result(
            category="tight_cycle_non_monotonic_loop",
            confidence_class="unproven_partial",
            fingerprint="tight_cycle_non_monotonic_state_hash",
            stop_pattern="tight_cycle_non_monotonic_loop",
            route_action=(
                f"Tight repeating state loop: repeated_state_hashes={repeated} (>=2 identical full architectural + "
                "stack/IP window state hashes) with no forward output/cursor delta. STOP extending instruction budget. "
                "Decode the short loop guard/counter update statically and compute closed-form state transition or "
                "exact loop trip bound in plain Python (corroborated against 3-5 genuine state input/output pairs), "
                "OR trace loop entry/exit live on a real target CPU. Do not promote any partial output from the cycle."
            ),
            can_consume_hypothesis=True,
            monotonic_progress=False,
            one_bounded_extension_allowed=False,
            evidence_fields=echo,
        )

    # 7. Synthetic assumption even on clean return.
    status_s = str(info.get("status") or info.get("return_status") or "")
    clean_return = status_s in ("clean_return", "reached_target_exit") or info.get("returned_cleanly") is True
    if synth_filled:
        return _stop_result(
            category="synthetic_assumption_only",
            confidence_class="unproven_partial",
            fingerprint=(
                "synthetic_assumption_only_even_on_clean_return" if clean_return else "synthetic_assumption_only"
            ),
            stop_pattern="synthetic_assumption_only",
            route_action=(
                "Slice relied on `synthetic_pages_filled=True` synthetic memory. Even a clean simulator return on ONE "
                "seed/layout is `unproven_partial` hypothesis evidence ONLY (`should_promote_bare=False`, promotion "
                "stays False unless independent-seed invariance `assert_ground_truth_invariant` passes on >=2 distinct "
                "`seed_id` values with `address_space_independent=True` and identical continuation/RAX/writes, or "
                "verified live hardware behavior)."
            ),
            can_consume_hypothesis=True,
            can_promote=cross_seed_ok,
            evidence_fields=echo,
        )

    # Fallback for unknown or plain budget exhaustion without specific known fingerprint.
    return _stop_result(
        category="unclassified_partial_stop",
        confidence_class="unproven_partial",
        fingerprint="unclassified_partial_stop",
        stop_pattern="unclassified_partial_stop",
        route_action=(
            "Unclassified partial stop (or budget exhaustion without decoded progress/fingerprint evidence). Keep "
            "`unproven_partial` and preserve hypothesis-only use (`can_consume_for_hypothesis_only=True`); record last "
            "instruction RVA/bytes and uncovered page offsets in `partials.json`, then choose one narrow static or "
            "live microtrace probe instead of blind budget escalation."
        ),
        can_consume_hypothesis=True,
        budget_exhausted=budget_exhausted,
        stop_reason_detail=info.get("stop_reason") if isinstance(info.get("stop_reason"), str) else None,
        evidence_fields=echo,
    )


def _norm_offset_key(key: Any) -> str:
    if isinstance(key, int) and not isinstance(key, bool):
        return hex(key)
    s = str(key).strip()
    if not s:
        raise RollupValidationError("empty written_outputs offset key")
    if s.lower().startswith("0x"):
        return hex(int(s, 16))
    if s.isdigit():
        return hex(int(s, 10))
    return hex(int(s, 16))


def assert_ground_truth_invariant(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify >=2 independent completed runs agree on exit target, RAX and overlapping writes.

    Required proof shape (`ok=True`):
      * >=2 completed runs: `status` in `{"clean_return", "reached_target_exit"}` AND
        `completed_to_real_continuation is True`.
      * Each compared run carries `seed_id` with >=2 distinct values, AND >=2 distinct
        `seed_id` runs have `address_space_independent is True`. Re-running the same
        fixed seed_id or claiming independence while running one fixed layout fails.
      * All compared runs return the same `return_rip_rva` (int or hex string) and the
        same `return_rax` (int/hex or explicit `None` only if None on every compared run).
      * For `written_outputs` `{offset_hex: value_hex}` keys present in ALL compared
        runs (intersection), values agree identically. `invariant_writes_count` gives
        how many overlapping offsets agreed (`0` when no overlap written or none supplied).

    Returns `{ok, reason, shared_rax, shared_return_rip, invariant_writes_count, mismatches}`
    WITHOUT raising on bad inputs (including crashes such as `unmapped_data_access` at
    step 195 in one seed while another returned cleanly).
    """
    out: dict[str, Any] = {
        "ok": False,
        "reason": "",
        "shared_rax": None,
        "shared_return_rip": None,
        "invariant_writes_count": 0,
        "mismatches": [],
    }
    mismatches: list[Any] = out["mismatches"]
    if not isinstance(runs, list):
        out["reason"] = "`runs` must be a list of dictionaries"
        return out

    completed: list[tuple[int, dict[str, Any]]] = []
    incomplete_notes: list[str] = []
    for idx, r in enumerate(runs):
        if not isinstance(r, dict):
            incomplete_notes.append(f"runs[{idx}] not an object")
            continue
        st = r.get("status")
        done_ok = r.get("completed_to_real_continuation") is True
        if st in ("clean_return", "reached_target_exit") and done_ok:
            completed.append((idx, r))
        else:
            err = r.get("error_name") or r.get("stop_reason") or r.get("fault_category") or r.get("last_error") or ""
            incomplete_notes.append(
                f"runs[{idx}] seed={r.get('seed_id')!r} status={st!r} "
                f"completed_to_real_continuation={r.get('completed_to_real_continuation')!r} "
                f"steps_executed={r.get('steps_executed')!r} reason={str(err)[:140]!r}"
            )

    if len(completed) < 2:
        out["reason"] = (
            "Need >=2 completed runs (clean_return/reached_target_exit with completed_to_real_continuation=True); "
            f"only {len(completed)} qualified. Uncompleted runs: " + "; ".join(incomplete_notes)
        )
        return out

    all_seeds: set[str] = set()
    indep_seeds: set[str] = set()
    bad_seeds: list[str] = []
    for idx, r in completed:
        sid = r.get("seed_id")
        if sid is None or isinstance(sid, bool) or not str(sid).strip():
            bad_seeds.append(f"runs[{idx}].seed_id={sid!r}")
            continue
        skey = str(sid)
        all_seeds.add(skey)
        if r.get("address_space_independent") is True:
            indep_seeds.add(skey)
    if bad_seeds:
        out["reason"] = "Completed runs with missing/empty seed_id: " + ", ".join(bad_seeds)
        return out
    if len(all_seeds) < 2:
        out["reason"] = f"All {len(completed)} completed runs share fixed seed_id {sorted(all_seeds)}; same seed is not cross-seed proof"
        return out
    if len(indep_seeds) < 2:
        out["reason"] = (
            f"Need >=2 distinct seed_ids with address_space_independent=True; got independent seeds "
            f"{sorted(indep_seeds)} (all distinct seeds {sorted(all_seeds)}) -> fixed address layout invalidates proof"
        )
        return out

    layout_ids = [r.get("address_layout_id") for _, r in completed]
    if all(v is not None and str(v).strip() for v in layout_ids) and len({str(v) for v in layout_ids}) < 2:
        out["reason"] = f"All runs explicitly state identical address_layout_id {layout_ids[0]!r}; same fixed layout excluded"
        return out

    # Pick the independent completed runs (address_space_independent True) taking one run per distinct seed_id.
    proof_runs: list[dict[str, Any]] = []
    proof_indices: list[int] = []
    seen: set[str] = set()
    for idx, r in completed:
        if r.get("address_space_independent") is True and str(r["seed_id"]) not in seen:
            seen.add(str(r["seed_id"]))
            proof_runs.append(r)
            proof_indices.append(idx)

    # 1. Continuation RIP check.
    rip_strings: list[str | None] = []
    for i, r in zip(proof_indices, proof_runs):
        label = f"runs[{i}] seed={r.get('seed_id')!r}"
        if "return_rip_rva" not in r:
            rip_strings.append(None)
            mismatches.append({"run": label, "field": "return_rip_rva", "reason": "missing key"})
            continue
        try:
            rip_strings.append(_hex_norm(r["return_rip_rva"]))
        except Exception as exc:
            rip_strings.append(None)
            mismatches.append({"run": label, "field": "return_rip_rva", "value": r.get("return_rip_rva"), "error": str(exc)})

    rip_ok = False
    shared_rip = None
    if rip_strings[0] is not None and all(v is not None for v in rip_strings):
        if len(set(rip_strings)) == 1:
            rip_ok = True
            shared_rip = rip_strings[0]
    if not rip_ok or len(rip_strings) != len(proof_runs):
        if not any(isinstance(m, dict) and m.get("field") == "return_rip_rva" for m in mismatches):
            mismatches.append({"field": "return_rip_rva", "mismatch": True, "values_per_run": rip_strings})

    # 2. Final RAX check. Explicit `None` is valid ONLY when non-None on no compared run (all None).
    rax_values: list[str | None] = []
    rax_error = False
    for i, r in zip(proof_indices, proof_runs):
        label = f"runs[{i}] seed={r.get('seed_id')!r}"
        if "return_rax" not in r:
            rax_error = True
            rax_values.append("<missing>")
            mismatches.append({"run": label, "field": "return_rax", "reason": "missing key (use explicit null for void)"})
            continue
        v = r["return_rax"]
        if v is None:
            rax_values.append(None)
        else:
            try:
                rax_values.append(_hex_norm(v))
            except Exception as exc:
                rax_error = True
                rax_values.append("<invalid>")
                mismatches.append({"run": label, "field": "return_rax", "value": v, "error": str(exc)})

    distinct_rax = set(rax_values)
    all_void_none = (None in distinct_rax) and (all(v is None for v in rax_values))
    some_mixed_none = (None in distinct_rax) and (not all_void_none)
    rax_ok = (not rax_error) and (len(distinct_rax) == 1) and not some_mixed_none
    if rax_ok:
        out["shared_rax"] = rax_values[0] if not all_void_none else None
    else:
        mismatches.append({"field": "return_rax", "mismatch": True, "values_per_run": rax_values})

    # 3. Overlapping written_outputs equality.
    out_maps: list[dict[str, str]] = []
    for i, r in zip(proof_indices, proof_runs):
        label = f"runs[{i}] seed={r.get('seed_id')!r}"
        wo = r.get("written_outputs", None)
        m: dict[str, str] = {}
        if wo is None:
            wo = {}
        if isinstance(wo, dict):
            for k, v in wo.items():
                try:
                    nk = _norm_offset_key(k)
                    nv = _hex_norm(v)
                    m[nk] = nv
                except Exception as exc:
                    mismatches.append({"run": label, "field": f"written_outputs[{k!r}]", "error": str(exc)})
        else:
            mismatches.append({"run": label, "field": "written_outputs", "error": f"must be object, got {type(wo).__name__}"})
        out_maps.append(m)

    common_keys = set.intersection(*(set(m.keys()) for m in out_maps)) if out_maps else set()
    agreed_writes = 0
    writes_mismatch = False
    for off in sorted(common_keys):
        vals = [m[off] for m in out_maps]
        if len(set(vals)) == 1:
            agreed_writes += 1
        else:
            writes_mismatch = True
            mismatches.append({"field": "written_outputs", "offset": off, "values_per_run": vals})

    out["invariant_writes_count"] = agreed_writes if not writes_mismatch else sum(
        1 for off in common_keys if len({m[off] for m in out_maps}) == 1
    )
    out["shared_return_rip"] = shared_rip
    out["invariant_writes_count_common_total"] = len(common_keys)
    out["distinct_seed_ids"] = sorted(seen)
    out["completed_runs"] = len(completed)
    out["compared_runs"] = len(proof_runs)

    if mismatches or not rip_ok or not rax_ok:
        out["reason"] = (
            f"Ground-truth invariance FAILED across {len(proof_runs)} independent runs ({len(mismatches)} mismatch(es)). "
            "Check return_rip_rva, return_rax and overlapping written_outputs above; never promote diverging synthetic outputs."
        )
        return out

    out["ok"] = True
    out["reason"] = (
        f"Cross-seed invariance PASSED across {len(proof_runs)} independent completed runs (seed_ids {sorted(seen)}): "
        f"identical continuation RIP RVA {shared_rip}, final RAX {out['shared_rax']!r}, and {agreed_writes} overlapping "
        f"written word(s) agreeing ({len(common_keys)} overlapping keys). Equivalent proof shape to tag -12 M1/M2."
    )
    return out


def detect_verified_zero_progress(
    snapshots: list[dict[str, Any]],
    min_checks: int = 3,
    min_span_seconds: float = 180.0,
) -> dict[str, Any]:
    """Pure predicate: True ONLY for a genuine, content-identical, coverage-stalled loop.

    Rules (ALL must hold):
      * At least `max(3, min_checks)` snapshots ordered by `observed_at_unix` and
        real wall-clock span `last_ts - first_ts >= min_span_seconds` (protects flex
        thinking turns that may legitimately spend 2+ minutes reasoning before writing).
      * Over all consecutive step deltas, `coverage_done_sum` NEVER increases AND
        `proven_count` NEVER increases, AND `partials_records_fingerprint` is
        unchanged across all snapshots, AND `artifacts_freeform_sha` (hash of new
        proven/discrete artifacts excluding pure heartbeat timestamps) is unchanged
        across all snapshots.
      * `last_error_signature`, when non-null IS present, must be non-null and
        identical across all snapshots (stale repeated traceback, not changing bugs
        actively being solved). Changing error failure fingerprints count as work.
      * `request_count` is NEVER used as a progress signal — its counter value
        (rising from 201 to 250 or 300) does not stop a loop being zero-progress
        when ALL content hashes and coverage stayed flat, and is completely
        harmless/ignored when content IS progressing.

    Returns `{verified_zero_progress: bool, reason: str, ...}`.
    """
    req_checks = max(3, int(min_checks)) if isinstance(min_checks, (int, float)) and not isinstance(min_checks, bool) else 3
    req_span = float(min_span_seconds) if isinstance(min_span_seconds, (int, float)) and not isinstance(min_span_seconds, bool) else 180.0
    base_info: dict[str, Any] = {
        "verified_zero_progress": False,
        "reason": "",
        "request_count_ignored": True,
        "required_checks": req_checks,
        "required_span_seconds": req_span,
    }

    if not isinstance(snapshots, list) or len(snapshots) < req_checks:
        have = len(snapshots) if isinstance(snapshots, list) else 0
        base_info["reason"] = f"Need >= {req_checks} snapshots; got {have}"
        return base_info

    times: list[float] = []
    for i, s in enumerate(snapshots):
        if not isinstance(s, dict):
            base_info["reason"] = f"snapshot[{i}] is not a dict"
            return base_info
        ts = s.get("observed_at_unix")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(float(ts)):
            base_info["reason"] = f"snapshot[{i}] has invalid observed_at_unix {ts!r}"
            return base_info
        times.append(float(ts))

    order = sorted(range(len(snapshots)), key=lambda idx: times[idx])
    ordered = [snapshots[idx] for idx in order]
    ots = [times[idx] for idx in order]
    span = ots[-1] - ots[0]
    base_info["snapshot_count"] = len(ordered)
    base_info["span_seconds"] = round(span, 6)
    if span < req_span:
        base_info["reason"] = f"Real wall-clock span {span:.3f}s < min_span_seconds {req_span:.3f}s (flex thinking protection)"
        return base_info

    # Validate content fields are present with expected types.
    covs: list[int] = []
    provens: list[int] = []
    fingerprints: list[str] = []
    artifact_hashes: list[str] = []
    error_sigs: list[str | None] = []
    for i, s in enumerate(ordered):
        cd, pc = s.get("coverage_done_sum"), s.get("proven_count")
        if not _is_int(cd) or not _is_int(pc):
            base_info["reason"] = f"ordered snapshot[{i}] coverage_done_sum/proven_count must be integers"
            return base_info
        fp, ah = s.get("partials_records_fingerprint"), s.get("artifacts_freeform_sha")
        if not isinstance(fp, str) or not isinstance(ah, str):
            base_info["reason"] = f"ordered snapshot[{i}] missing string content fingerprints"
            return base_info
        es = s.get("last_error_signature", None)
        if es is not None and not isinstance(es, str):
            base_info["reason"] = f"ordered snapshot[{i}] last_error_signature must be null or string"
            return base_info
        covs.append(cd)
        provens.append(pc)
        fingerprints.append(fp)
        artifact_hashes.append(ah)
        error_sigs.append(es)

    problems: list[str] = []
    if len(set(covs)) != 1 or any(covs[i + 1] > covs[i] for i in range(len(covs) - 1)):
        problems.append("coverage_done_sum changed or increased over span (content coverage is not flat)")
    if len(set(provens)) != 1 or any(provens[i + 1] > provens[i] for i in range(len(provens) - 1)):
        problems.append("proven_count changed or increased over span (proven finding set is not flat)")
    if len(set(fingerprints)) != 1:
        problems.append("partials_records_fingerprint changed (content/coverage changed)")
    if len(set(artifact_hashes)) != 1:
        problems.append("artifacts_freeform_sha changed (new discrete analysis artifacts written)")
    if set(error_sigs) != {None}:
        if None in set(error_sigs) or len(set(error_sigs)) != 1:
            problems.append("last_error_signature changed between snapshots (bugs actively changing, not one stale loop)")

    base_info["coverage_done_seq"] = covs
    base_info["proven_count_seq"] = provens
    base_info["observed_request_counts_ignored_values"] = [
        s.get("request_count") for s in ordered if "request_count" in s
    ]
    if problems:
        base_info["reason"] = "; ".join(problems)
        return base_info

    base_info["verified_zero_progress"] = True
    base_info["reason"] = (
        f"Verified content-identical loop: {len(ordered)} checks over {span:.1f}s real time with unchanged "
        "coverage_done_sum, proven_count, partials_records_fingerprint, artifacts_freeform_sha and stale "
        "error signature (request counts ignored)."
    )
    return base_info


def permitted_parent_cancellation_class(code: str) -> bool:
    """True ONLY for exact allowlisted parent hard-kill classes (soft budgets never allowed)."""
    return isinstance(code, str) and code in PERMITTED_PARENT_CANCELLATION_CLASSES


def parent_cancellation_decision(code: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    """Explain why a parent-requested kill code is allowed or forbidden.

    Note: allowlisting `hard_budget_envelope_synthesis_rescue_only` still requires
    caller discipline documented in AGENTS.md (near real 1.5x cutoff, one last
    non-countdown persistence steer already sent and failed, unsaved progress only
    in context). For `verified_zero_progress_loop`, pass `evidence` containing the
    result of `detect_verified_zero_progress` so the decision requires True.
    """
    if not permitted_parent_cancellation_class(code):
        reason = f"code {code!r} is NOT a permitted parent cancellation class"
        if code in FORBIDDEN_PARENT_CANCELLATION_CLASSES:
            reason += " (explicit forbidden class: soft budget / countdown / slow flex / informative tracing)"
        return {"allowed": False, "class": code, "reason": reason}
    if code == "verified_zero_progress_loop":
        if not isinstance(evidence, dict) or evidence.get("verified_zero_progress") is not True:
            return {
                "allowed": False,
                "class": code,
                "reason": "verified_zero_progress_loop requires evidence from detect_verified_zero_progress with verified_zero_progress=True",
            }
    if code == "hard_budget_envelope_synthesis_rescue_only" and evidence is not None:
        remaining = evidence.get("hard_cutoff_remaining_requests")
        if evidence.get("last_rescue_steer_sent_without_persist") is not True:
            return {
                "allowed": False,
                "class": code,
                "reason": "requires prior non-countdown steer to persist ROLLUP/partials with no observable persistence",
            }
        if isinstance(remaining, (int, float)) and remaining >= 30:
            return {
                "allowed": False,
                "class": code,
                "reason": f"hard_cutoff_remaining_requests={remaining} still ample for OMP native force-stopped yield at 1.5x budget",
            }
    return {"allowed": True, "class": code, "reason": f"allowlisted parent cancellation class {code}"}


def take_rollup_snapshot(
    directory: str | Path,
    *,
    last_error_signature: str | None = None,
    request_count: int | None = None,
    observed_at_unix: float | None = None,
) -> dict[str, Any]:
    """Capture one deterministic content-based progress snapshot from disk (never in context).

    `partials_records_fingerprint` covers substantive record fields (excluding
    `updated_at` heartbeat timestamps). `artifacts_freeform_sha` covers record
    claim/evidence/coverage/confidence fields PLUS optional small `<dir>/proven_artifacts.txt`
    (max 256 KiB read) where real proven/discrete test outputs and hashes are logged.
    Passing `request_count` is accepted for traceability diagnostics but ignored by
    `detect_verified_zero_progress`.
    """
    d = Path(directory)
    data = _read_json_strict(d / PARTIALS_NAME)
    validate_partials_data(data)
    records = data["records"]
    semantic_records = [
        {
            "id": r["id"],
            "claim": r["claim"],
            "confidence": r["confidence"],
            "coverage": r["coverage"],
            "failure_fingerprint": r["failure_fingerprint"],
            "stop_reason": r["stop_reason"],
            "evidence": r["evidence"],
            "next_probe": r["next_probe"],
            "can_consume": r["can_consume"],
        }
        for r in sorted(records, key=lambda x: x["id"])
    ]
    rec_blob = json.dumps(semantic_records, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    art_extra = b""
    prov = d / "proven_artifacts.txt"
    if prov.is_file():
        content = prov.read_bytes()
        art_extra = content[:262144]
    art_hasher = hashlib.sha256(rec_blob)
    art_hasher.update(b"\n--proven-artifacts--\n")
    art_hasher.update(art_extra)
    cov_done_sum = sum(int(r["coverage"]["done"] or 0) for r in records)
    return {
        "observed_at_unix": float(time.time() if observed_at_unix is None else observed_at_unix),
        "partials_records_fingerprint": hashlib.sha256(rec_blob).hexdigest(),
        "coverage_done_sum": cov_done_sum,
        "proven_count": int(data["counts"]["proven"]),
        "artifacts_freeform_sha": art_hasher.hexdigest(),
        "last_error_signature": last_error_signature,
        "request_count": request_count,
    }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


NAMES_FOR_LESSON = "See docs/SUBAGENT_SUPERVISION_PROTOCOL.md for routing fingerprints and Main supervision rules."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog=NAMES_FOR_LESSON,
    )
    parser.add_argument("--check-invariance", metavar="FILE_JSON", help="Run assert_ground_truth_invariant on JSON file (list or {'runs': [...]}) and exit 0/1")
    parser.add_argument("--classify-stop", metavar="FILE_JSON", help="Run classify_simulator_stop on fingerprint_info JSON file and exit 0")
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Create turn-1 ROLLUP.md and partials.json (idempotent)")
    p_init.add_argument("dir")
    p_init.add_argument("--role", required=True)
    p_init.add_argument("--scope", required=True)

    p_up = sub.add_parser("upsert", help="Atomically insert/update one record by id")
    p_up.add_argument("dir")
    p_up.add_argument("--id", required=True)
    p_up.add_argument("--claim", required=True)
    p_up.add_argument("--confidence", required=True, help=f"Exact enum: {list(CONFIDENCE_CLASSES)}")
    p_up.add_argument("--coverage-done", type=int, default=None)
    p_up.add_argument("--coverage-total", type=int, default=None)
    p_up.add_argument("--denominator-source", default="")
    p_up.add_argument("--fingerprint", default=None)
    p_up.add_argument("--stop-reason", default=None)
    p_up.add_argument("--evidence", nargs="+", action="append", default=None, help="One or more evidence paths (repeatable or space-separated)")
    p_up.add_argument("--can-consume", type=int, choices=(0, 1), default=None)
    p_up.add_argument("--next-probe", default=None)

    p_val = sub.add_parser("validate", help="Validate schema and ROLLUP.md; exit 0 with counts JSON or nonzero")
    p_val.add_argument("dir")
    return parser


def _fail_payload(code_label: str, exc: BaseException) -> int:
    payload = {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}", "check": code_label}
    print(json.dumps(payload), flush=True)
    print(f"ERROR ({code_label}): {exc}", file=sys.stderr, flush=True)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.check_invariance:
            raw = json.loads(Path(args.check_invariance).read_text(encoding="utf-8"))
            if isinstance(raw, dict) and "runs" in raw:
                runs = raw["runs"]
            else:
                runs = raw
            res = assert_ground_truth_invariant(runs)
            print(json.dumps(res, indent=2), flush=True)
            return 0 if res.get("ok") else 1
        if args.classify_stop:
            raw = json.loads(Path(args.classify_stop).read_text(encoding="utf-8"))
            res = classify_simulator_stop(raw)
            print(json.dumps(res, indent=2), flush=True)
            return 0
        if args.command == "init":
            data = init_rollup(args.dir, args.role, args.scope)
            out = {"ok": True, "status": "initialized_or_preserved", "counts": data["counts"], "dir": str(Path(args.dir).resolve())}
            print(json.dumps(out), flush=True)
            return 0
        if args.command == "upsert":
            ev: list[str] | None = None
            if args.evidence is not None:
                ev = []
                for grp in args.evidence:
                    ev.extend(grp)
            data = upsert_rollup(
                args.dir,
                record_id=args.id,
                claim=args.claim,
                confidence=args.confidence,
                coverage_done=args.coverage_done,
                coverage_total=args.coverage_total,
                denominator_source=args.denominator_source,
                fingerprint=args.fingerprint,
                stop_reason=args.stop_reason,
                evidence=ev,
                can_consume=args.can_consume,
                next_probe=args.next_probe,
            )
            out = {"ok": True, "status": "upserted", "id": args.id, "counts": data["counts"]}
            print(json.dumps(out), flush=True)
            return 0
        if args.command == "validate":
            summary = validate_rollup(args.dir)
            print(json.dumps(summary), flush=True)
            return 0
    except (RollupValidationError, ValueError, FileNotFoundError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        code = args.check_invariance and "check_invariance" or args.command or "cli"
        return _fail_payload(str(code), exc)
    parser.error("subcommand required (init, upsert, validate) or top-level --check-invariance/--classify-stop")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
