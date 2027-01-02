#!/usr/bin/env python3
"""Offline deterministic tests for Mini Red VM/hypervisor/test-signing doc and bundle safety gates.

Pure filesystem reads + PowerShell static AST parse of Build-ReWorkbenchBundle.ps1.
Never executes Hyper-V cmdlets or build scripts.
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class MredVmDocSafetyTests(unittest.TestCase):
    def test_01_rules_md_critical_vm_and_testsign_invariants_present(self) -> None:
        txt = (ROOT / ".omp" / "RULES.md").read_text(encoding="utf-8")
        for needle in (
            "Dismount-VHD -Confirm:$false",
            "bcdboot /nofirmwaresync",
            "bcdedit /store",
            "Never load drivers on host or RE-Win11-Lab",
            "never load VMM/test drivers on host",
            "hypervisorlaunchtype off",
            "Never silently edit global config.yml",
            "NEVER kills on soft request budget",
            "vm:<name>",
        ):
            self.assertIn(needle.lower(), txt.lower(), f".omp/RULES.md missing critical rule: {needle}")

    def test_02_vm_lab_skill_covers_new_tools_and_honest_labels(self) -> None:
        txt = (ROOT / ".omp" / "skills" / "vm-lab" / "SKILL.md").read_text(encoding="utf-8")
        for needle in (
            "ReCustomVmmLab.py", "sign-test-driver", "test-sign-cert-cer-artifact",
            "ReGuestBaseImageLab.py", "ReGuestTtdBridge.py", "ReDisposableLiveLab.py",
            "ReHostHypervGate.py", "RePromotePostOobeVhdx.py",
            "mred_ping_client_exit=0", "Dismount-VHD", "untested",
        ):
            self.assertIn(needle, txt, f"vm-lab SKILL.md missing {needle}")

    def test_03_vm_operator_agent_rules_present_and_compact(self) -> None:
        p = ROOT / ".omp" / "agents" / "vm-operator.md"
        txt = p.read_text(encoding="utf-8")
        self.assertLessEqual(p.stat().st_size, 15_000, "vm-operator.md prompt size exceeds 15KB budget")
        for needle in ("sign-test-driver", "ReGuestBaseImageLab.py", "ReGuestTtdBridge.py", "no `-Force`", "RE-Win11-Lab"):
            self.assertIn(needle, txt, f"vm-operator.md missing {needle}")

    def test_04_prompt_size_budgets_prevent_bloat(self) -> None:
        budgets = {
            ".omp/RULES.md": 15_999,
            ".omp/skills/vm-lab/SKILL.md": 28_000,
            ".omp/agents/vm-operator.md": 15_000,
            "AGENTS.md": 15_999,
        }
        for rel, cap in budgets.items():
            sz = (ROOT / rel).stat().st_size
            self.assertLessEqual(sz, cap, f"{rel} size {sz} exceeds budget {cap}")

    def test_05_headless_docs_have_exact_commands_for_new_tools(self) -> None:
        txt = (ROOT / "docs" / "HEADLESS-TOOLCHAINS.md").read_text(encoding="utf-8")
        for needle in (
            "ReGuestBaseImageLab.py inspect-iso",
            "ReGuestBaseImageLab.py build",
            "sign-test-driver --driver",
            "--test-sign-cert-cer-artifact",
            "ReGuestTtdBridge.py",
            "Test-ReGuestBaseImageLab.py",
            "Test-ReGuestTtdBridge.py",
        ):
            self.assertIn(needle, txt, f"HEADLESS-TOOLCHAINS.md missing {needle}")

    def test_06_bundle_builder_must_exist_and_doc_tool_ref_gate(self) -> None:
        ps1 = (ROOT / "tools" / "Build-ReWorkbenchBundle.ps1").read_text(encoding="utf-8")
        for rel in (
            r"tools\ReGuestBaseImageLab.py", r"tools\Test-ReGuestBaseImageLab.py",
            r"tools\ReGuestTtdBridge.py", r"tools\Test-ReGuestTtdBridge.py",
            r"tools\RePsDirectGuestRunner.py", r"tools\Test-RePsDirectGuestRunner.py",
            r"tools\ReCustomVmmLab.py", r"tools\Test-ReCustomVmmLab.py",
            r"tools\ReDisposableLiveLab.py", r"tools\Test-ReDisposableLiveLab.py",
            r"tools\ReSyscallTrace.py", r"tools\ReHypervisorLab.py",
            r"tools\ReHostHypervGate.py", r"tools\Test-ReHostHypervGate.py",
            r"tools\RePromotePostOobeVhdx.py", r"tools\Test-RePromotePostOobeVhdx.py",
        ):
            self.assertIn("'" + rel + "'", ps1, f"Bundle mustExist missing {rel}")
        self.assertIn("Documentation $docForToolRef references missing bundled tool", ps1)
        self.assertIn("$p.StartsWith('lab/')", ps1)
        self.assertIn("mred.js", ps1)
        # Assert package manifest stays native OMP dialect (never Claude dialect):
        pkg = json.loads((ROOT / "packaging" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg.get("name"), "mini-red")
        self.assertIn("./extensions/mred.js", pkg.get("omp", {}).get("extensions", []))

    def test_07_bundle_builder_powershell_ast_zero_errors(self) -> None:
        p1 = ROOT / "tools" / "Build-ReWorkbenchBundle.ps1"
        code = f"$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('{str(p1)}',[ref]$t,[ref]$e)|Out-Null;Write-Output ('ERR=' + $e.Count)"
        b64 = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-EncodedCommand", b64], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ERR=0", r.stdout, r.stdout + r.stderr)

    def test_08_bundle_excludes_lab_cases_vhdx_pyc_secrets(self) -> None:
        ps1 = (ROOT / "tools" / "Build-ReWorkbenchBundle.ps1").read_text(encoding="utf-8")
        for token in ("vhdx", "avhdx", ".pyc", "cases/", "lab/", "guest-credential*", ".env.local", "mcp.json"):
            self.assertIn(token, ps1, f"Bundle cleanliness guard missing token {token}")
        gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("lab/", gi)
        self.assertIn("*.vhdx", gi) if "*.vhdx" in gi else self.assertIn("*vhdx*", gi)

    def test_09_agent_allowlists_web_search_once_and_preserve_tools(self) -> None:
        agents = sorted((ROOT / ".omp" / "agents").glob("*.md"))
        self.assertEqual(len(agents), 9, f"Expected 9 shipped Mini Red agents, found {len(agents)}")
        for ap in agents:
            txt = ap.read_text(encoding="utf-8")
            m = re.search(r"(?s)^---\s*\n(.*?)\n---", txt)
            self.assertIsNotNone(m, f"No frontmatter in {ap.name}")
            fm = m.group(1)
            tm = re.search(r"(?m)^tools:\s*(.*)$", fm)
            if tm is None:
                self.fail(f"Missing tools frontmatter in {ap.name}")
            tools_line = tm.group(1)
            count_ws = len(re.findall(r"\bweb_search\b", tools_line))
            self.assertEqual(count_ws, 1, f"{ap.name} tools frontmatter web_search count={count_ws}")

    def test_10_package_version_matches_version_file(self) -> None:
        ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        pkg = json.loads((ROOT / "packaging" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg.get("version"), ver, f"package.json version {pkg.get('version')} != VERSION {ver}")


if __name__ == "__main__":
    import io
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredVmDocSafetyTests)
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    failures = []
    for t, tb in result.failures + result.errors:
        failures.append({"test": str(t), "summary": tb.strip().splitlines()[-1][:400]})
    summary = {
        "status": "pass" if result.wasSuccessful() else "fail", "ok": result.wasSuccessful(),
        "count": result.testsRun, "passed": result.testsRun - len(failures) - len(result.skipped),
        "failed": len(failures), "skipped": len(result.skipped), "failures": failures,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    raise SystemExit(0 if summary["ok"] else 1)
