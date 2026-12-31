#!/usr/bin/env python3
"""Idempotently apply (or verify) the local hyperv-console-mcp checkpoint-timeout patch.

Supports both layouts:
  - source checkout / git repo: <target>/src/hyperv_console_mcp/...  (git apply -p1)
  - site-packages install:      <target>/hyperv_console_mcp/...      (git apply -p2, strips a/src/)

Does not require the target directory to be a git repository. Never force-overwrites;
if the patch neither applies cleanly forward nor reverse-checks cleanly, exits 1.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATCH = ROOT / "patches" / "hyperv-console-mcp-checkpoint-timeouts.patch"
TEST_SOURCE = ROOT / "patches" / "hyperv-console-mcp-checkpoint-timeouts.test_hostwmi_checkpoint_timeouts.py.txt"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def detect_layout(target: Path) -> tuple[Path, int]:
    if (target / "src" / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
        return target, 1
    if (target / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
        return target, 2
    raise RuntimeError(f"checkpoint.py not found under expected src/ or site-packages layout in {target}")


def _wrap_pkg_container(pkg_dir: Path) -> Path:
    """Given a dir containing checkpoint.py under hyperv_console_mcp/hostwmi, return parent of hyperv_console_mcp."""
    # pkg_dir is .../hyperv_console_mcp -> return parent (site-packages or <repo>/src), which detect_layout handles (-p2).
    return pkg_dir.parent


def find_installed_package_dir(explicit: Path | None = None) -> Path:
    """Locate a directory containing hyperv_console_mcp/hostwmi/checkpoint.py without trusting cwd.

    Only three trusted sources are consulted — NEVER cwd or ancestor directories:
      1. Explicit --package-dir supplied by the caller (validated to contain hyperv_console_mcp).
      2. Release/workbench-local venv at ROOT/.venv (physical site-packages or ROOT/.venv python.exe -I).
      3. Current interpreter sys.executable run with -I (isolated: no cwd/script dir or PYTHONPATH on sys.path).
    """
    if explicit is not None:
        d = explicit.resolve()
        if (d / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
            return d
        if (d / "hostwmi" / "checkpoint.py").is_file() and d.name == "hyperv_console_mcp":
            return _wrap_pkg_container(d)
        raise RuntimeError(f"explicit package-dir does not contain hyperv_console_mcp/hostwmi/checkpoint.py: {explicit}")

    # 1) Trusted ROOT-local .venv physical site-packages (pure read-only path check, zero execution).
    local_sp = ROOT / ".venv" / "Lib" / "site-packages"
    if (local_sp / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
        return local_sp

    # 2) Current interpreter's own system site-packages directories (read-only path check).
    import site
    sys_paths: list[Path] = []
    for p in site.getsitepackages():
        sys_paths.append(Path(p))
    for entry in sys.path:
        if entry and Path(entry).name.lower() == "site-packages":
            sys_paths.append(Path(entry))
    seen_sp: set[str] = set()
    for sp in sys_paths:
        key = str(sp.resolve()).lower()
        if key in seen_sp:
            continue
        seen_sp.add(key)
        if (sp / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
            return sp.resolve()

    # 3) Isolated (-I) import resolution ONLY via trusted ROOT/.venv interpreter or current sys.executable.
    local_venv_pys = [ROOT / ".venv" / "Scripts" / "python.exe", ROOT / ".venv" / "bin" / "python"]
    interpreters: list[Path] = [py for py in local_venv_pys if py.is_file()] + [Path(sys.executable)]
    seen_py: set[str] = set()
    for py in interpreters:
        key = str(py.resolve()).lower()
        if key in seen_py:
            continue
        seen_py.add(key)
        try:
            r = subprocess.run(
                [str(py), "-I", "-c", "import importlib.util; s=importlib.util.find_spec('hyperv_console_mcp'); locs=list(s.submodule_search_locations or []) if s else []; print(locs[0] if locs else '')"],
                cwd=str(ROOT), capture_output=True, text=True, timeout=15,
            )
        except Exception:
            continue
        loc = r.stdout.strip().splitlines()[-1].strip() if r.returncode == 0 and r.stdout.strip() else ""
        if not loc:
            continue
        pkg_dir = Path(loc).resolve()
        if (pkg_dir / "hostwmi" / "checkpoint.py").is_file():
            return _wrap_pkg_container(pkg_dir)

    # 4) Source checkout bundled alongside tools/ in this same workbench (ROOT-relative only, never cwd-relative).
    src_root = ROOT / "third_party" / "hyperv-console-mcp" / "src"
    if (src_root / "hyperv_console_mcp" / "hostwmi" / "checkpoint.py").is_file():
        return src_root
    raise RuntimeError(
        "installed hyperv_console_mcp package not found in trusted environment; run tools/Install-RePythonDeps.ps1 "
        "in the workbench/release root or pass --package-dir explicitly"
    )


def git_apply(cwd: Path, strip: int, extra: list[str], patch_file: Path) -> subprocess.CompletedProcess[str]:
    """Run git apply strictly rooted at cwd, ignoring any enclosing .git repository."""
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    # Point GIT_DIR at a nonexistent directory so git cannot walk up into a parent repository.
    env["GIT_DIR"] = str(cwd.resolve() / ".re_nonexistent_git_dir_for_apply")
    env["GIT_WORK_TREE"] = str(cwd.resolve())
    return subprocess.run(
        ["git", "apply", f"-p{strip}", *extra, str(patch_file)],
        cwd=str(cwd.resolve()), env=env, capture_output=True, text=True, timeout=30,
    )


def apply_patch(target: Path, patch_file: Path) -> dict:
    if not shutil.which("git"):
        return {"status": "error", "error": "git executable not found on PATH (required by git apply)"}
    if not patch_file.is_file():
        return {"status": "error", "error": f"patch file missing: {patch_file}"}
    try:
        cwd, strip = detect_layout(target.resolve())
    except RuntimeError as exc:
        return {"status": "error", "error": str(exc)}

    fwd = git_apply(cwd, strip, ["--check"], patch_file)
    if fwd.returncode == 0:
        applied = git_apply(cwd, strip, [], patch_file)
        if applied.returncode != 0:
            return {"status": "error", "error": f"git apply failed after --check: {applied.stderr.strip()}"}
        # Never claim success if 0 files changed or reverse-check does not now pass.
        post_rev = git_apply(cwd, strip, ["--check", "-R"], patch_file)
        post_fwd = git_apply(cwd, strip, ["--check"], patch_file)
        if post_rev.returncode != 0 or post_fwd.returncode == 0:
            return {
                "status": "error",
                "error": "post-apply verification failed: patch did not modify target as expected",
                "stderr": applied.stderr.strip()[-300:],
            }
        added_test = False
        if (cwd / "tests").is_dir() and TEST_SOURCE.is_file():
            shutil.copyfile(TEST_SOURCE, cwd / "tests" / "test_hostwmi_checkpoint_timeouts.py")
            added_test = True
        hashes: dict[str, str] = {}
        for rel in ("src/hyperv_console_mcp", "hyperv_console_mcp"):
            if (cwd / rel / "hostwmi").is_dir():
                for name in ("checkpoint.py", "backend.py"):
                    key = f"{rel}/hostwmi/{name}"
                    hashes[key] = sha256(cwd / key)
        return {
            "status": "applied",
            "cwd": str(cwd),
            "strip": strip,
            "addedRegressionTests": added_test,
            "sha256": hashes,
        }

    rev = git_apply(cwd, strip, ["--check", "-R"], patch_file)
    if rev.returncode == 0:
        return {"status": "already_applied", "cwd": str(cwd), "strip": strip}

    return {
        "status": "error",
        "error": "patch applies neither forward nor reverse cleanly (modified or unsupported hyperv-console-mcp version)",
        "forwardStderr": fwd.stderr.strip()[-400:],
        "reverseStderr": rev.stderr.strip()[-400:],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, help="Repo root, site-packages dir, or hyperv_console_mcp package dir")
    parser.add_argument("--package-dir", type=Path, help="Explicit installed hyperv_console_mcp package directory or its site-packages parent")
    parser.add_argument("--patch", type=Path, default=DEFAULT_PATCH)
    args = parser.parse_args()

    try:
        if args.target:
            # Accept site-packages dir, repo root, or hyperv_console_mcp dir itself.
            if (args.target / "hostwmi" / "checkpoint.py").is_file() and args.target.name.lower() == "hyperv_console_mcp":
                target = args.target.parent
            else:
                target = args.target
        elif args.package_dir:
            target = find_installed_package_dir(args.package_dir)
        elif (ROOT / "third_party" / "hyperv-console-mcp" / "src" / "hyperv_console_mcp").is_dir():
            target = ROOT / "third_party" / "hyperv-console-mcp"
        else:
            target = find_installed_package_dir()
    except RuntimeError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1

    result = apply_patch(target, args.patch)
    result["target"] = str(target)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("applied", "already_applied") else 1


if __name__ == "__main__":
    raise SystemExit(main())
