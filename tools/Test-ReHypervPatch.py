#!/usr/bin/env python3
"""Hermetic tests for Apply-ReHypervPatch.py — works both in source checkout and extracted release (no third_party required).

Uses installed hyperv_console_mcp files as fixture source, reconstructs pristine pre-patch state by
reverse-applying the patch (verifying SHA-256 against patches/...manifest.json originalSha256), and
asserts patched SHA-256 against the manifest's patchedSha256. Never mutates live installations.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
PATCH = ROOT / "patches" / "hyperv-console-mcp-checkpoint-timeouts.patch"
MANIFEST = ROOT / "patches" / "hyperv-console-mcp-checkpoint-timeouts.manifest.json"
APPLIER = ROOT / "tools" / "Apply-ReHypervPatch.py"


def load_applier_module():
    spec = importlib.util.spec_from_file_location("apply_re_hyperv_patch", APPLIER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_applier(target: Path):
    p = subprocess.run([sys.executable, str(APPLIER), "--target", str(target), "--patch", str(PATCH)], capture_output=True, text=True, timeout=30)
    try:
        payload = json.loads(p.stdout)
    except Exception:
        payload = {"raw": p.stdout[-300:], "stderr": p.stderr[-300:]}
    return p.returncode, payload


def h(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-dir", type=Path, help="Optional explicit installed hyperv_console_mcp package directory (or its site-packages parent)")
    args = parser.parse_args()

    assert PATCH.is_file() and MANIFEST.is_file(), "patch or manifest missing under patches/"
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    orig = manifest["originalSha256"]
    patched = manifest["patchedSha256"]
    applier_mod = load_applier_module()
    git_apply = applier_mod.git_apply

    # 1) Resolve fixture source: installed package first (works without third_party/), then source repo fallback.
    fixture_pkg_dir: Path | None = None
    fixture_origin = ""
    try:
        sp = applier_mod.find_installed_package_dir(args.package_dir)
        fixture_pkg_dir = sp / "hyperv_console_mcp" / "hostwmi"
        fixture_origin = f"{fixture_pkg_dir} (trusted package resolver)"
    except RuntimeError:
        src_repo = ROOT / "third_party" / "hyperv-console-mcp" / "src" / "hyperv_console_mcp" / "hostwmi"
        if src_repo.is_dir():
            fixture_pkg_dir = src_repo
            fixture_origin = f"{fixture_pkg_dir} (ROOT source checkout fallback)"
    if fixture_pkg_dir is None:
        print(json.dumps({"status": "fail", "error": "no installed hyperv_console_mcp package or third_party source available for fixture"}, indent=2))
        return 1

    checks = [f"resolved fixture package from {fixture_origin} (installed-package fallback works without third_party/)"]

    with tempfile.TemporaryDirectory(prefix="re-hyperv-patch-test-") as tmp:
        base = Path(tmp)
        for label, prefix, strip in (("src-layout", "src/hyperv_console_mcp", 1), ("site-packages-layout", "hyperv_console_mcp", 2)):
            d = base / label
            for name in ("checkpoint.py", "backend.py"):
                p = d / f"{prefix}/hostwmi/{name}"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes((fixture_pkg_dir / name).read_bytes())

            # Normalize fixture to pristine pre-patch state: reverse-apply if patched, else verify already unpatched.
            rev_check = git_apply(d, strip, ["--check", "-R"], PATCH)
            if rev_check.returncode == 0:
                rev = git_apply(d, strip, ["-R"], PATCH)
                assert rev.returncode == 0, f"{label} fixture reverse failed: {rev.stderr}"
            else:
                fwd_check = git_apply(d, strip, ["--check"], PATCH)
                assert fwd_check.returncode == 0, f"{label} fixture matches neither pre-patch nor post-patch patch context"

            # Verify pristine pre-patch bytes match manifest originalSha256.
            for name in ("checkpoint.py", "backend.py"):
                key = f"src/hyperv_console_mcp/hostwmi/{name}"
                got = h(d / f"{prefix}/hostwmi/{name}")
                assert got == orig[key], f"{label} fixture {name} pre-patch hash mismatch vs manifest: {got} != {orig[key]}"

            rc1, r1 = run_applier(d)
            assert rc1 == 0 and r1["status"] == "applied", f"{label} apply failed: {rc1} {r1}"
            for name in ("checkpoint.py", "backend.py"):
                key = f"src/hyperv_console_mcp/hostwmi/{name}"
                got = h(d / f"{prefix}/hostwmi/{name}")
                assert got == patched[key], f"{label} {name} patched hash mismatch vs manifest: {got} != {patched[key]}"

            rc2, r2 = run_applier(d)
            assert rc2 == 0 and r2["status"] == "already_applied", f"{label} idempotency failed: {rc2} {r2}"
            checks.append(f"{label}: pristine hash verified -> fresh apply matches manifest patchedSha256 -> idempotent re-apply (non-git dir)")

        # Corrupted context must be refused cleanly (never forced, file untouched).
        corrupt = base / "corrupt" / "src" / "hyperv_console_mcp" / "hostwmi"
        corrupt.mkdir(parents=True)
        for name in ("checkpoint.py", "backend.py"):
            (corrupt / name).write_text("def unexpected_vendor_version():\n    return 1\n", encoding="utf-8")
        before = {n: h(corrupt / n) for n in ("checkpoint.py", "backend.py")}
        rcc, rcorr = run_applier(base / "corrupt")
        assert rcc != 0 and rcorr.get("status") == "error", f"corrupt file not refused: {rcc} {rcorr}"
        assert all(h(corrupt / n) == before[n] for n in before), "corrupt target was modified despite refusal"
        checks.append("incompatible/corrupted target refused without modification")

    # 2) Non-mutating live installation verification (never modifies a live install during test).
    live_target = None
    if (ROOT / "third_party" / "hyperv-console-mcp" / "src" / "hyperv_console_mcp").is_dir():
        live_target = ROOT / "third_party" / "hyperv-console-mcp"
        strip = 1
    else:
        try:
            live_target = applier_mod.find_installed_package_dir(args.package_dir)
            strip = 2
        except RuntimeError:
            live_target = None

    live_note = "no live target present"
    if live_target is not None:
        # Use exact strip for live_target layout (-p1 for repo root, -p2 for container of hyperv_console_mcp).
        strip_l = 1 if (live_target / "src" / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file() else 2
        rev_l = git_apply(live_target, strip_l, ["--check", "-R"], PATCH)
        if rev_l.returncode == 0:
            # Already patched: applier takes the read-only already_applied branch (never writes).
            rc_l, r_l = run_applier(live_target)
            assert rc_l == 0 and r_l.get("status") == "already_applied", f"expected already_applied on patched live target: {r_l}"
            live_note = f"live installation already patched (non-mutating already_applied verified at {live_target})"
        else:
            live_note = f"live installation is unpatched and was left untouched by test ({live_target}); hermetic apply/idempotency verified above"
    checks.append(live_note)

    # 3) Decoy .venv / cwd trust boundary test: never execute or patch environments from cwd.
    with tempfile.TemporaryDirectory(prefix="re-decoy-venv-test-") as decoy_tmp:
        decoy = Path(decoy_tmp)
        decoy_exe_dir = decoy / ".venv" / "Scripts"
        decoy_exe_dir.mkdir(parents=True)
        # Non-executable marker file: if buggy code attempts to execute it, OSError is raised (and recorded).
        (decoy_exe_dir / "python.exe").write_bytes(b"DECOY_PYTHON_MUST_NEVER_EXECUTE")
        decoy_sp_hostwmi = decoy / ".venv" / "Lib" / "site-packages" / "hyperv_console_mcp" / "hostwmi"
        decoy_sp_hostwmi.mkdir(parents=True)
        decoy_local_hostwmi = decoy / "hyperv_console_mcp" / "hostwmi"
        decoy_local_hostwmi.mkdir(parents=True)
        for d in (decoy_sp_hostwmi, decoy_local_hostwmi):
            for name in ("checkpoint.py", "backend.py"):
                (d / name).write_text(f"DECOY_SENTINEL_DO_NOT_PATCH_{name}\n", encoding="utf-8")

        def snapshot_decoy():
            out = {}
            for p in decoy.rglob("*"):
                if p.is_file():
                    out[str(p.relative_to(decoy))] = h(p)
            return out

        before_snap = snapshot_decoy()
        old_cwd = os.getcwd()
        try:
            os.chdir(decoy)
            with mock.patch.object(applier_mod.subprocess, "run", wraps=subprocess.run) as rec:
                try:
                    chosen = applier_mod.find_installed_package_dir()
                except RuntimeError:
                    chosen = None
            # Every Python executable invoked by the resolver must be ROOT/.venv or sys.executable, never under decoy.
            allowed_exes = {Path(sys.executable).resolve(), (ROOT / ".venv" / "Scripts" / "python.exe").resolve(), (ROOT / ".venv" / "bin" / "python").resolve()}
            for call in rec.call_args_list:
                argv = call.args[0] if call.args else call.kwargs.get("args", [])
                if argv and isinstance(argv, list) and str(argv[0]).lower().endswith((".exe", "python")) and "git" not in str(argv[0]).lower():
                    exe_p = Path(argv[0]).resolve()
                    decoy_res = decoy.resolve()
                    assert exe_p != decoy_res and decoy_res not in exe_p.parents, f"resolver tried to execute binary inside decoy: {argv}"
                    assert exe_p in allowed_exes or exe_p in {Path("git").resolve()}, f"unexpected executable invoked: {argv}"
                    if Path(argv[0]).name.lower().startswith("python"):
                        assert "-I" in argv, f"python probe was not run with isolated -I flag: {argv}"
            if chosen is not None:
                assert decoy not in chosen.resolve().parents and chosen.resolve() != decoy.resolve(), f"resolver returned decoy path: {chosen}"
        finally:
            os.chdir(old_cwd)

        # Real out-of-process CLI run from decoy cwd WITHOUT --target/--package-dir: must never touch decoy.
        p_dec = subprocess.run([sys.executable, str(APPLIER), "--patch", str(PATCH)], cwd=str(decoy), capture_output=True, text=True, timeout=30)
        after_snap = snapshot_decoy()
        assert before_snap == after_snap, "decoy files were modified by running from decoy cwd!"
        # Decoy marker files must still contain sentinel strings (not patched content)
        for d in (decoy_sp_hostwmi, decoy_local_hostwmi):
            for name in ("checkpoint.py", "backend.py"):
                assert (d / name).read_text(encoding="utf-8").startswith("DECOY_SENTINEL_DO_NOT_PATCH_")
        checks.append("decoy .venv and cwd decoy packages: never executed (probes -I only in trusted envs), never patched, never returned as target")

    print(json.dumps({"status": "pass", "checks": checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
