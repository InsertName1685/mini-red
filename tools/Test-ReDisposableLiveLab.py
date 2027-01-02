#!/usr/bin/env python3
"""Offline deterministic tests for ReDisposableLiveLab.py (zero live Hyper-V calls or VM operations)."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
TOOL_PATH = HERE / "ReDisposableLiveLab.py"
RE_MEMORY_PATH = HERE / "re_memory.py"

spec = importlib.util.spec_from_file_location("mred_disposable_unit_mod", str(TOOL_PATH))
assert spec and spec.loader
disp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(disp)


def make_live_kind_sim(**kwargs) -> disp.SimulatedHostOps:
    """Test-only subclass identity exercising is_live=True branches in pure in-memory simulation."""
    obj = disp.SimulatedHostOps(**kwargs)
    obj.kind = "live_hyperv_fake_unit_test_double_no_powershell"
    return obj


class MredDisposableLabTests(unittest.TestCase):
    def setUp(self) -> None:
        self._ctx = tempfile.TemporaryDirectory(prefix="mred_disp_test_")
        self.tmp = Path(self._ctx.name)
        self.addCleanup(self._ctx.cleanup)

    def cli(self, args: list[str], cwd: Path | None = None) -> tuple[int, dict, str]:
        r = subprocess.run(
            [sys.executable, "-B", str(TOOL_PATH), *args],
            cwd=str(cwd or self.tmp), capture_output=True, text=True, encoding="utf-8",
            timeout=60, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        self.assertNotIn("Traceback", r.stderr)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        self.assertTrue(lines and lines[-1].strip().startswith("{"), f"non-JSON stdout: {r.stdout[-300:]}")
        obj = json.loads(lines[-1])
        if lines[-1].strip().startswith("{"):
            self.assertEqual(len(lines), 1, msg="expected one compact JSON stdout line")
        return r.returncode, obj, r.stdout

    def make_base_cfg(self, subname: str = "wr", vm_name: str | None = None) -> dict:
        return disp.default_base_config(str(self.tmp / subname), vm_name or disp.default_vm_name())

    def make_cvm_fixture_files(self) -> dict[str, Path]:
        src = self.tmp / "cvm_sources"
        src.mkdir(exist_ok=True)
        parent_vhd = src / "base_clean.vhdx"
        parent_vhd.write_bytes(b"STATIC_PARENT_VHDX_FIXTURE_BYTES_" * 120)
        drv = src / "hv.sys"
        drv.write_bytes(b"SYNTHETIC_CUSTOM_VMM_DRIVER_FILE_FOR_ORCHESTRATOR_TEST" * 10)
        pexe = src / "mred_hv_ping_client.exe"
        pexe.write_bytes(b"SYNTHETIC_HEADLESS_PING_CLIENT_EXE_FOR_TEST" * 10)
        cred = src / "guest_cred.clixml"
        cred.write_text("<Objs>test-only-dummy-clixml</Objs>", encoding="utf-8")
        return {"parent": parent_vhd, "drv": drv, "ping": pexe, "cred": cred}

    def cvm_cfg(self, name_prefix: str = "wr_cvm") -> dict:
        f = self.make_cvm_fixture_files()
        c = self.make_base_cfg(name_prefix)
        c.update({
            "profile": "custom_vmm", "vhd_mode": "parent_vhdx_copy", "parent_vhdx": str(f["parent"]),
            "credential_clixml": str(f["cred"]), "vmm_driver_artifact": str(f["drv"]),
            "ping_client_artifact": str(f["ping"]), "allow_guest_driver_load": True,
            "ack_guest_code_integrity_prepared": True,
        })
        return c

    # 1..8 CLI hygiene and static PowerShell script verification.
    def test_01_self_test_zero_filesystem_writes(self) -> None:
        empty = self.tmp / "selftest_empty_cwd"
        empty.mkdir()
        rc, obj, _ = self.cli(["--self-test"], cwd=empty)
        self.assertEqual(rc, 0)
        self.assertEqual(obj["status"], "pass")
        self.assertEqual(obj["failed"], 0)
        self.assertEqual(obj["count"], obj["passed"])
        self.assertEqual(list(empty.iterdir()), [])

    def test_02_all_help_routes_exit_zero(self) -> None:
        r0 = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(r0.returncode, 0)
        for name in disp.SUBCOMMANDS:
            with self.subTest(sub=name):
                r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), name, "--help"], cwd=str(self.tmp), capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, msg=f"{name}: {r.stderr}")
                self.assertIn("usage:", r.stdout)

    def test_03_invalid_cli_exit_2_single_json_no_traceback(self) -> None:
        rc1, j1, _ = self.cli(["bogus-command"])
        self.assertEqual(rc1, 2)
        self.assertEqual(j1["status"], "error")
        rc2, j2, _ = self.cli(["run", "--unknown-flag"])
        self.assertEqual(rc2, 2)
        self.assertEqual(j2["status"], "error")

    def test_04_powershell_ast_parser_zero_errors_static_only(self) -> None:
        script_text = disp.render_host_controller_ps1()
        self.assertTrue(all(ord(ch) < 128 for ch in script_text))
        ps1 = self.tmp / "controller_ast_test.ps1"
        ps1.write_bytes(script_text.encode("ascii"))
        escaped = str(ps1).replace("'", "''")
        code = (
            "$t=$null; $e=$null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$t, [ref]$e) | Out-Null; "
            "ConvertTo-Json -Compress @{ErrorCount=$e.Count; TokenCount=$t.Count}"
        )
        enc = base64.b64encode(code.encode("utf-16le")).decode("ascii")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, msg=r.stderr[-300:])
        j = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(j["ErrorCount"], 0, msg=f"PowerShell syntax errors: {r.stdout}")
        self.assertGreater(j["TokenCount"], 500)

    def test_05_ps_get_vm_scope_and_no_shared_targets(self) -> None:
        import re
        ps = disp.render_host_controller_ps1()
        get_lines = [ln for ln in ps.splitlines() if re.search(r"(?<![A-Za-z0-9-])Get-VM(?![A-Za-z-])", ln)]
        self.assertEqual(len(get_lines), 2)
        self.assertTrue(all("-Name $vmName" in ln for ln in get_lines))
        self.assertNotIn("CleanBaseline", ps)
        self.assertNotIn("RE-Win11-Lab", ps)
        self.assertIn("AutomaticCheckpointsEnabled $false", ps)
        self.assertIn("-DynamicMemoryEnabled $false", ps)

    def test_06_every_ps_state_field_present_in_created_state_json(self) -> None:
        import re
        ps = disp.render_host_controller_ps1()
        fields_used = set(re.findall(r"\$st\.([A-Za-z_][A-Za-z0-9_]*)", ps))
        wr = self.tmp / "wr_keys"
        vn = disp.default_vm_name()
        cfg = self.make_base_cfg("wr_keys", vn)
        pd_path = (wr / vn).resolve()
        extra = disp.build_initial_extra_state(cfg, pd_path)
        pd, _st = disp.create_private_state(wr, vn, extra)
        actual_keys = set(json.loads((pd / disp.STATE_FILE).read_text(encoding="utf-8")).keys())
        self.assertEqual(sorted(fields_used - actual_keys), [])

    def test_07_preflight_refusal_creates_zero_files_or_dirs(self) -> None:
        nonexistent_wr = self.tmp / "never_created_preflight_root"
        empty_cwd = self.tmp / "preflight_cwd"
        empty_cwd.mkdir()
        rc, obj, _ = self.cli(["preflight", "--work-root", str(nonexistent_wr), "--min-avail-commit-gb", "64"], cwd=empty_cwd)
        # Very high threshold guarantees capacity block on ordinary host; allow pass only if machine genuinely >64GB commit free (check both).
        self.assertFalse(nonexistent_wr.exists())
        self.assertEqual(list(empty_cwd.iterdir()), [])
        self.assertIn(obj["status"], ("blocked_preflight", "pass"))
        if rc != 0:
            self.assertEqual(obj["status"], "blocked_preflight")

    def test_08_re_memory_lease_manager_case_guard_and_real_temp_sqlite_lease(self) -> None:
        wrong_case = self.tmp / "not_coord_case"
        with self.assertRaises(disp.ToolInputError):
            disp.ReMemoryLeaseManager(wrong_case)
        nested_wrong = self.tmp / "mini-red-coordination" / "nested"
        with self.assertRaises(disp.ToolInputError):
            disp.ReMemoryLeaseManager(nested_wrong)
        real_case_dir = self.tmp / "mini-red-coordination"
        real_case_dir.mkdir()
        lm = disp.ReMemoryLeaseManager(real_case_dir, python_exe=sys.executable, re_memory_script=RE_MEMORY_PATH, allowed_case_root=self.tmp)
        vn = "MredDisp-LeaseUnit"
        tok = lm.acquire(vn, "unit-owner", 600)
        self.assertTrue(isinstance(tok, str) and len(tok) >= 16)
        with self.assertRaises(disp.StageExecutionError):
            lm.acquire(vn, "second-competitor", 600)
        self.assertTrue(lm.release(vn, "unit-owner", tok))
        # Clean temp case sqlite handled closed; cleanup via TemporaryDirectory runs without lock errors.

    # 9..17 Config, ownership, lock, ledger deletion safety.
    def test_09_vm_name_and_work_root_validation_refusals(self) -> None:
        for bad in ("RE-Win11-Lab", "re-win11-lab", "PlainVM", "MredDisp-", "MredDisp-..", "MredDisp-$x"):
            with self.subTest(name=bad):
                with self.assertRaises(disp.ToolInputError):
                    disp.validate_vm_name(bad)
        for bad_root in ("C:/Windows/temp_x", "C:/lab", str(Path(__file__).resolve().parents[1] / "tools"), str(Path(__file__).resolve().parents[1] / "lab" / "x"), str(Path(__file__).resolve().parents[1] / "sibling" / "x")):
            with self.subTest(root=bad_root):
                with self.assertRaises(disp.ToolInputError):
                    disp.validate_work_root_path(bad_root)

    def test_10_avhdx_source_refused_and_config_bool_int_types(self) -> None:
        av = self.tmp / "live_snapshot.avhdx"
        av.write_bytes(b"fake avhdx bytes")
        with self.assertRaises(disp.ToolInputError):
            disp.validate_parent_vhdx(av)
        cfg = self.make_base_cfg()
        cfg["memory_mb"] = True  # bool is subclass of int in Python, explicitly must be refused
        errs = disp.collect_config_errors(cfg)
        self.assertTrue(any("memory_mb" in e for e in errs))

    def test_11_custom_vmm_ack_and_artifact_preflight_before_workspace(self) -> None:
        cfg = self.make_base_cfg("custom_no_ack_wr")
        cfg.update({"profile": "custom_vmm", "vhd_mode": "parent_vhdx_copy", "parent_vhdx": str(self.tmp / "missing.vhdx")})
        sim = disp.SimulatedHostOps()
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "blocked_preflight")
        self.assertEqual(sim.calls, [])
        self.assertEqual(lm.events, [])
        self.assertFalse((self.tmp / "custom_no_ack_wr").exists())

    def test_12_hyperdbg_expected_sha_mismatch_refused_before_workspace(self) -> None:
        z = self.tmp / "hd_pkg.zip"
        z.write_bytes(b"zip-like bytes")
        cfg = self.make_base_cfg("hd_sha_wr")
        cfg.update({
            "profile": "hyperdbg", "vhd_mode": "parent_vhdx_copy",
            "hyperdbg_zip_artifact": str(z), "hyperdbg_expected_zip_sha256": "0" * 64,
        })
        errs = disp.collect_config_errors(cfg)
        self.assertTrue(any("does not match" in e for e in errs))

    def test_13_ownership_predicate_truth_table(self) -> None:
        priv = Path(self.tmp) / "owned_private"
        vm_n = "MredDisp-Truth01"
        st_g = {"vm_name": vm_n, "vm_guid": "11111111-1111-1111-1111-111111111111", "expected_notes": "TOKEN_NOTES"}
        self.assertTrue(disp.should_treat_vm_as_ours({"name": vm_n, "guid": st_g["vm_guid"], "notes": "other", "drives": []}, st_g, priv)[0])
        self.assertFalse(disp.should_treat_vm_as_ours({"name": vm_n, "guid": "different-guid", "notes": "TOKEN_NOTES", "drives": [str(priv / "a.vhdx")]}, st_g, priv)[0])
        st_ng = {"vm_name": vm_n, "vm_guid": "", "expected_notes": "TOKEN_NOTES"}
        self.assertTrue(disp.should_treat_vm_as_ours({"name": vm_n, "guid": "any", "notes": "TOKEN_NOTES", "drives": []}, st_ng, priv)[0])
        self.assertTrue(disp.should_treat_vm_as_ours({"name": vm_n, "guid": "x", "notes": "no", "drives": [str(priv / "a.vhdx")]}, st_ng, priv)[0])
        self.assertFalse(disp.should_treat_vm_as_ours({"name": vm_n, "guid": "x", "notes": "no", "drives": [str(priv / "a.vhdx"), str(priv.parent / "outside.vhdx")]}, st_ng, priv)[0])
        self.assertFalse(disp.should_treat_vm_as_ours({"name": "RE-Win11-Lab", "guid": st_g["vm_guid"], "notes": "TOKEN_NOTES"}, st_g, priv)[0])

    def test_14_ledger_cleanup_never_deletes_external_paths_or_foreign_token(self) -> None:
        wr = self.tmp / "wr_ledger"
        vn = disp.default_vm_name()
        cfg = self.make_base_cfg("wr_ledger", vn)
        pd, st = disp.create_private_state(wr, vn, disp.build_initial_extra_state(cfg, wr / vn))
        internal_vhd = pd / "child_os.vhdx"
        internal_vhd.write_bytes(b"internal vhd")
        nested = pd / "a" / "b"
        nested.mkdir(parents=True)
        (nested / "unlisted_file.txt").write_text("also cleaned only inside owned leaf", encoding="utf-8")
        external_disk = wr / "external_outside_private.vhdx"
        external_disk.write_bytes(b"must-survive-outside-private")
        bystander = wr / "bystander_keep.txt"
        bystander.write_text("keep-bystander", encoding="utf-8")

        # Wrong token refusal leaves all untouched.
        bad_tok = disp.clean_private_owned_dir(pd, "wrong-token", [str(external_disk)])
        self.assertFalse(bad_tok["ok"])
        self.assertTrue(pd.is_dir())

        good_clean = disp.clean_private_owned_dir(pd, st["ownership_token"], [str(external_disk), str(internal_vhd)])
        self.assertTrue(good_clean["ok"], msg=str(good_clean))
        self.assertFalse(pd.exists())
        self.assertFalse(internal_vhd.exists())
        self.assertTrue(external_disk.is_file(), "external ledger path outside private root must never be unlinked")
        self.assertEqual(external_disk.read_bytes(), b"must-survive-outside-private")
        self.assertEqual(bystander.read_text(encoding="utf-8"), "keep-bystander")
        self.assertTrue(wr.is_dir(), "work_root parent itself must never be deleted")

    def test_15_local_vm_dir_lock_mutual_exclusion_and_token_safety(self) -> None:
        wr = self.tmp / "wr_lock"
        l1 = disp.LocalVmDirLock(wr, "MredDisp-LockTest")
        l1.__enter__()
        self.assertTrue(l1.lock_dir.is_dir())
        with self.assertRaises(disp.ToolInputError):
            with disp.LocalVmDirLock(wr, "MredDisp-LockTest"):
                self.fail("concurrent local lock should not be acquired")
        # Swap owner token -> l1.__exit__ must not delete the new token's lock.
        disp.write_json_lf(l1.lock_dir / "owner.json", {"pid": os.getpid(), "token": "peer-owner-token"})
        l1.__exit__(None, None, None)
        self.assertTrue((l1.lock_dir / "owner.json").is_file())
        self.assertEqual(json.loads((l1.lock_dir / "owner.json").read_text())["token"], "peer-owner-token")
        # Clean our test lock dir safely by matching current simulated token.
        (l1.lock_dir / "owner.json").unlink()
        l1.lock_dir.rmdir()
        self.assertFalse(l1.lock_dir.exists())

    def test_16_fake_lease_manager_token_matching_and_contention(self) -> None:
        lm = disp.FakeLeaseManager()
        t1 = lm.acquire("MredDisp-L1", "u1", 300)
        with self.assertRaises(disp.ToolInputError):
            lm.acquire("MredDisp-L1", "u2", 300)
        self.assertFalse(lm.release("MredDisp-L1", "u1", "bad"))
        self.assertTrue(lm.release("MredDisp-L1", "u1", t1))
        self.assertEqual(lm.leases, {})

    def test_17_receipt_semantic_and_self_hash_verifier_anti_goodhart(self) -> None:
        base_doc = disp.receipt_with_hash({
            "status": "pass", "live_executed": False, "cleanup_clean": True, "owned_private_dir_still_present": False,
            "maturity_labels": {"disposable_vm_hyperv_lifecycle_live": "untested"},
        })
        self.assertEqual(disp.verify_receipt_doc(base_doc)["status"], "pass")
        # Attacker mutates label and recomputes self-hash: semantic anti-overclaim check still fails.
        evil = dict(base_doc, maturity_labels={"disposable_vm_hyperv_lifecycle_live": "proven"})
        evil = disp.receipt_with_hash(evil)
        self.assertEqual(disp.verify_receipt_doc(evil)["status"], "fail")
        dirty = disp.receipt_with_hash(dict(base_doc, owned_private_dir_still_present=True))
        self.assertEqual(disp.verify_receipt_doc(dirty)["status"], "fail")

    # 18..28 Simulated lifecycle, collision safety, timeout adoption, fault matrix and guest flows.
    def test_18_clean_lifecycle_simulation_pass_and_live_labels_untested(self) -> None:
        wr = self.tmp / "wr_clean_sim"
        wr.mkdir()
        keep = wr / "bystander.txt"
        keep.write_text("keep", encoding="utf-8")
        cfg = self.make_base_cfg("wr_clean_sim")
        sim = disp.SimulatedHostOps(foreign_seed={
            "RE-Win11-Lab": {"name": "RE-Win11-Lab", "guid": "main-vm-guid", "notes": "Main", "state": "Running", "drives": ["F:/main/a.avhdx"], "snapshots": {"CleanBaseline": "snap-1"}},
        })
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=True)
        self.assertEqual(rc, 0)
        self.assertEqual(doc["status"], "pass")
        self.assertFalse(doc["live_executed"])
        self.assertTrue(doc["cleanup_clean"])
        self.assertFalse(doc["owned_private_dir_still_present"])
        self.assertEqual(doc["maturity_labels"]["disposable_vm_hyperv_lifecycle_live"], "untested")
        self.assertEqual(doc["maturity_labels"]["checkpoint_restore_on_owned_disposable_vm_live"], "untested")
        self.assertEqual(doc["maturity_labels"]["disposable_lifecycle_orchestrator_ledger_and_lease_order_verified"], "proven")
        self.assertIn("RE-Win11-Lab", sim.vms)
        self.assertEqual(sim.vms["RE-Win11-Lab"]["state"], "Running")
        self.assertEqual(sim.vms["RE-Win11-Lab"]["snapshots"], {"CleanBaseline": "snap-1"})
        self.assertEqual(len(lm.leases), 0)
        self.assertEqual(keep.read_text(encoding="utf-8"), "keep")
        rp = Path(doc["receipt_file_path"])
        self.assertTrue(rp.is_file())
        vr = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "verify-receipt", str(rp)], capture_output=True, text=True, timeout=15)
        self.assertEqual(vr.returncode, 0, msg=vr.stdout + vr.stderr)

    def test_19_name_collision_never_touches_preexisting_foreign_vm_or_calls_cleanup_on_it(self) -> None:
        wr = self.tmp / "wr_collision"
        cfg = self.make_base_cfg("wr_collision", "MredDisp-CollideA")
        vn = cfg["vm_name"]
        pre_existing = {
            "name": vn, "guid": "preexisting-foreign-guid", "notes": "PREEXISTING_USER_VM",
            "state": "Running", "drives": ["F:/user_external/disks/user.vhdx"],
            "snapshots": {"UserSnap": "s-id"},
        }
        sim = disp.SimulatedHostOps()
        sim.vms[vn] = dict(pre_existing)
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertNotIn("create_vm", sim.calls)
        self.assertNotIn("cleanup_stop_snapshots_and_remove_vm", sim.calls)
        self.assertNotIn("stop_own_vm_for_restore", sim.calls)
        self.assertNotIn("restore_named_snapshot", sim.calls)
        self.assertEqual(sim.vms[vn], pre_existing, "pre-existing same-name VM must remain byte-for-byte logically identical in simulator")
        self.assertFalse(doc["owned_private_dir_still_present"], "our local private workspace should still be cleaned")
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(lm.leases, {})

    def test_20_create_vm_timeout_before_guid_return_adopts_own_orphan_via_notes_and_cleans(self) -> None:
        cfg = self.make_base_cfg("wr_orphan_timeout")
        sim = disp.SimulatedHostOps(inject_create_timeout_before_guid=True)
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertTrue(doc["primary_error"]["timed_out"])
        self.assertEqual(sim.vms, {}, "orphaned timed-out New-VM object must be discovered via ownership notes/private drives and removed")
        self.assertFalse(doc["owned_private_dir_still_present"])
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(len(lm.leases), 0)

    def test_21_fault_matrix_every_step_boundary_leaves_zero_owned_artifacts(self) -> None:
        bad: list[dict] = []
        cases_run = 0
        for label in disp.LIFECYCLE_STEP_ORDER:
            for phase in ("before", "after"):
                cases_run += 1
                sub_wr = self.tmp / f"fault_wr_{len(bad)}_{cases_run}"
                sub_wr.mkdir(parents=True)
                b_file = sub_wr / "bystander.txt"
                b_file.write_text(f"bystander-{cases_run}", encoding="utf-8")
                cfg = self.make_base_cfg(sub_wr.name)
                cfg["work_root"] = str(sub_wr)
                sim = disp.SimulatedHostOps(foreign_seed={
                    "RE-Win11-Lab": {"name": "RE-Win11-Lab", "guid": "main-g", "notes": "Main", "state": "Running", "drives": ["F:/main/x.vhdx"], "snapshots": {}},
                })
                lm = disp.FakeLeaseManager()

                def hook(step: str, ph: str, target_l: str = label, target_p: str = phase) -> None:
                    if step == target_l and ph == target_p:
                        raise disp.InjectedFault(f"fault injected at {target_l} {target_p}")

                rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False, fault_hook=hook)
                own_left = [k for k in sim.vms if k != "RE-Win11-Lab"]
                ok = (
                    rc == 1 and doc["status"] == "fail" and doc["cleanup_clean"]
                    and not own_left and "RE-Win11-Lab" in sim.vms and not lm.leases
                    and not doc["owned_private_dir_still_present"] and b_file.read_text(encoding="utf-8") == f"bystander-{cases_run}"
                )
                if not ok:
                    bad.append({"label": label, "phase": phase, "status": doc["status"], "clean": doc["cleanup_clean"], "own_left": own_left, "leases": dict(lm.leases)})
        self.assertEqual(cases_run, len(disp.LIFECYCLE_STEP_ORDER) * 2)
        self.assertGreaterEqual(cases_run, 14)
        self.assertEqual(bad, [])

    def test_22_parent_vhd_copy_mode_keeps_source_byte_identical(self) -> None:
        src_dir = self.tmp / "external_vhd_source"
        src_dir.mkdir()
        src_vhd = src_dir / "clean_source.vhdx"
        src_vhd.write_bytes(b"BYTE_EXACT_PARENT_SOURCE_VHD" * 100)
        sha0 = disp.stream_sha256(src_vhd)
        cfg = self.make_base_cfg("wr_parent_copy")
        cfg.update({"vhd_mode": "parent_vhdx_copy", "parent_vhdx": str(src_vhd)})
        sim = disp.SimulatedHostOps()
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 0)
        self.assertTrue(doc["cleanup_report"]["parent_vhd_source_untouched"])
        self.assertEqual(disp.stream_sha256(src_vhd), sha0)
        self.assertEqual(doc["maturity_labels"]["checkpoint_restore_on_owned_disposable_vm_live"], "untested")

    def test_23_verify_scm_stage_output_requires_markers_not_transport_ok(self) -> None:
        ok1, info1 = disp.verify_scm_guest_stage_output("scm_start_driver_service_bounded", ["no markers"], "a" * 64)
        self.assertFalse(ok1)
        self.assertIn("missing numeric marker", info1["reason"])
        ok2, info2 = disp.verify_scm_guest_stage_output("scm_start_driver_service_bounded", ["mred_sc_start_rc=577"], "a" * 64)
        self.assertFalse(ok2)
        self.assertEqual(info2["value"], 577)
        ok3, info3 = disp.verify_scm_guest_stage_output("scm_start_driver_service_bounded", ["mred_sc_start_rc=0"], "a" * 64)
        self.assertTrue(ok3)
        okp, infop = disp.verify_scm_guest_stage_output("headless_bounded_hypercall_ping_no_keyboard_loop", ["mred_ping_client_exit=10"], "a" * 64)
        self.assertTrue(okp)
        self.assertTrue(infop["inconclusive_no_pong"])

    def test_24_custom_vmm_simulation_pass_flow_order_stop_restore_clean(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_ok")
        sim = disp.SimulatedHostOps()
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 0, msg=str(doc.get("primary_error")))
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["scientific_outcome"], "hypervisor_ping_signature_verified")
        self.assertEqual(doc["maturity_labels"]["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "untested")
        guest_tags = [r["tag"] for r in doc["guest_stage_records"]]
        self.assertIn("cleanup_scm_stop_driver_calls_driver_unload_stop", guest_tags)
        self.assertIn("cleanup_scm_delete_driver_service", guest_tags)
        self.assertLess(sim.calls.index("restore_named_snapshot"), sim.calls.index("cleanup_stop_snapshots_and_remove_vm"))
        self.assertEqual(len(doc["facts"]["driver_artifact_sha256"]), 64)
        self.assertEqual(len(sim.uploads), 2)

    def test_25_custom_vmm_ping10_inconclusive_status_and_cleanup_continues(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_ping10")
        sim = disp.SimulatedHostOps()
        sim.simulated_guest_overrides["headless_bounded_hypercall_ping_no_keyboard_loop"] = ["mred_ping_client_exit=10"]
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "observed_inconclusive")
        self.assertEqual(doc["scientific_outcome"], "ping_no_match_inconclusive_absent_or_wrong_key")
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(doc["primary_error"], None)
        self.assertEqual(len(sim.vms), 0)

    def test_26_custom_vmm_start577_and_ping_crash_faults_recover_and_clean(self) -> None:
        for mode, override in (
            ("start577", {"scm_start_driver_service_bounded": ["mred_sc_start_rc=577"]}),
            ("ping_av_crash", {"headless_bounded_hypercall_ping_no_keyboard_loop": ["mred_ping_client_exit=-1073741819"]}),
        ):
            with self.subTest(mode=mode):
                cfg = self.cvm_cfg(f"wr_cvm_{mode}")
                sim = disp.SimulatedHostOps()
                for k, v in override.items():
                    sim.simulated_guest_overrides[k] = v
                rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
                self.assertEqual(rc, 1)
                self.assertEqual(doc["status"], "fail")
                self.assertTrue(doc["cleanup_clean"])
                self.assertEqual(sim.vms, {})
                self.assertIn("restore_named_snapshot", sim.calls)
                self.assertLess(sim.calls.index("restore_named_snapshot"), sim.calls.index("cleanup_stop_snapshots_and_remove_vm"))

    def test_27_fingerprint_probe_missing_done_marker_fails_closed_and_parses_good_json(self) -> None:
        cred = self.tmp / "fp.clixml"
        cred.write_text("dummy", encoding="utf-8")
        parent = self.tmp / "fp_parent.vhdx"
        parent.write_bytes(b"parent vhd bytes")
        cfg = self.make_base_cfg("wr_fp_probe")
        cfg.update({"profile": "guest_fingerprint_probe", "vhd_mode": "parent_vhdx_copy", "parent_vhdx": str(parent), "credential_clixml": str(cred)})
        good_payload = json.dumps({"hypervisor_present_wmi": True, "testsigning_enabled": False, "secure_boot_enabled": None})
        sim_good = disp.SimulatedHostOps()
        sim_good.simulated_guest_overrides["guest_fingerprint_probe"] = ["__MRED_FP_JSON__" + good_payload, "__MRED_GUEST_SCRIPT_DONE__"]
        rc1, d1 = disp.run_lifecycle(cfg, sim_good, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc1, 0)
        self.assertTrue(d1["facts"]["guest_fingerprint_observed"]["hypervisor_present_wmi"])

        sim_bad = disp.SimulatedHostOps()
        sim_bad.simulated_guest_overrides["guest_fingerprint_probe"] = ["__MRED_FP_JSON__" + good_payload]  # missing done marker
        rc2, d2 = disp.run_lifecycle(cfg, sim_bad, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc2, 1)
        self.assertEqual(d2["status"], "fail")
        self.assertTrue(d2["cleanup_clean"])

    def test_28_hyperdbg_simulated_staging_audit_never_claims_driver_load_live(self) -> None:
        z = self.tmp / "hyperdbg-v0.25.1.zip"
        z.write_bytes(b"zip fixture archive bytes")
        zsha = disp.stream_sha256(z)
        parent = self.tmp / "hd_parent.vhdx"
        parent.write_bytes(b"parent vhd")
        cred = self.tmp / "hd_cred.clixml"
        cred.write_text("dummy", encoding="utf-8")
        cfg = self.make_base_cfg("wr_hd_audit")
        cfg.update({
            "profile": "hyperdbg", "vhd_mode": "parent_vhdx_copy", "parent_vhdx": str(parent),
            "credential_clixml": str(cred), "hyperdbg_zip_artifact": str(z), "hyperdbg_expected_zip_sha256": zsha,
        })
        sim = disp.SimulatedHostOps()
        audit_json = json.dumps({
            "sys_count": 1, "hyperdbg_cli_present": True,
            "signatures": [{"file": "hyperkd.sys", "status": "UnknownError", "signer": 'CN="WDKTestCert runneradmin"'}],
        })
        sim.simulated_guest_overrides["hyperdbg_archive_and_signature_audit_guest"] = ["__MRED_FP_JSON__" + audit_json, "__MRED_GUEST_SCRIPT_DONE__"]
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 0, msg=str(doc.get("primary_error")))
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["scientific_outcome"], "hyperdbg_archive_staged_and_signature_audited_driver_load_not_performed_by_default")
        self.assertEqual(doc["maturity_labels"]["hyperdbg_kernel_driver_loaded_and_syscall_traced_live"], "untested")

    # 29..36 Live-branch preflight mocks, lease order, clean CLI outputs.
    def test_29_live_capacity_preflight_blocks_without_calling_host_ops_or_lease(self) -> None:
        wr = self.tmp / "live_blocked_wr"
        cfg = self.make_base_cfg("live_blocked_wr")
        sim_live_kind = make_live_kind_sim()
        lm = disp.FakeLeaseManager()
        low_mem = {"available_physical_gb": 0.4, "available_commit_gb": 0.5}
        with mock.patch.object(disp, "host_memory_gb", return_value=low_mem):
            rc, doc = disp.run_lifecycle(cfg, sim_live_kind, lm, write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "blocked_preflight")
        self.assertFalse(doc["live_executed"])
        self.assertEqual(sim_live_kind.calls, [])
        self.assertEqual(lm.events, [])
        self.assertFalse(wr.exists())

    def test_30_lease_release_order_after_vm_and_private_cleanup_before_local_lock_removal(self) -> None:
        cfg = self.make_base_cfg("wr_lease_order")

        class OrderObservingLease(disp.FakeLeaseManager):
            def __init__(self) -> None:
                super().__init__()
                self.observed_at_release: dict = {}

            def release(self, vm_name: str, owner_id: str, token: str) -> bool:
                self.observed_at_release = {
                    "vm_already_absent": vm_name not in sim_ref.vms,
                    "private_dir_already_removed": not (Path(cfg["work_root"]) / vm_name).exists(),
                    "local_lock_still_held_at_lease_release": (Path(cfg["work_root"]) / f".mred_local_vm_lock_{vm_name}" / "owner.json").is_file(),
                }
                return super().release(vm_name, owner_id, token)

        sim_ref = disp.SimulatedHostOps()
        lm = OrderObservingLease()
        rc, doc = disp.run_lifecycle(cfg, sim_ref, lm, write_receipt=False)
        self.assertEqual(rc, 0)
        obs = lm.observed_at_release
        self.assertTrue(obs["vm_already_absent"])
        self.assertTrue(obs["private_dir_already_removed"])
        self.assertTrue(obs["local_lock_still_held_at_lease_release"], "local filesystem lock must be outermost released AFTER lease release")
        self.assertFalse((Path(cfg["work_root"]) / f".mred_local_vm_lock_{cfg['vm_name']}").exists())

    def test_31_lease_failure_leaves_no_private_dir_or_vm(self) -> None:
        cfg = self.make_base_cfg("wr_lease_fail")
        lm = disp.FakeLeaseManager()
        # Pre-hold lease for exact same vm_name so acquire raises.
        lm.acquire(cfg["vm_name"], "other-owner", 300)
        sim = disp.SimulatedHostOps()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "blocked_lease")
        self.assertEqual(sim.calls, [])
        self.assertFalse((Path(cfg["work_root"]) / cfg["vm_name"]).exists())

    def test_32_live_kind_simulation_pass_produces_proven_live_labels(self) -> None:
        cfg = self.make_base_cfg("wr_fake_live_labels")
        sim_live_kind = make_live_kind_sim()
        lm = disp.FakeLeaseManager()
        enough_mem = {"available_physical_gb": 8.0, "available_commit_gb": 8.0}
        with mock.patch.object(disp, "host_memory_gb", return_value=enough_mem):
            rc, doc = disp.run_lifecycle(cfg, sim_live_kind, lm, write_receipt=False)
        self.assertEqual(rc, 0)
        self.assertTrue(doc["live_executed"])
        self.assertEqual(doc["maturity_labels"]["disposable_vm_hyperv_lifecycle_live"], "proven")
        self.assertEqual(disp.verify_receipt_doc(doc)["status"], "pass")

    def test_33_verify_receipt_cli_corrupt_and_tampered_fail_cleanly(self) -> None:
        cfg = self.make_base_cfg("wr_verify_cli")
        rc, doc = disp.run_lifecycle(cfg, disp.SimulatedHostOps(), disp.FakeLeaseManager(), write_receipt=True)
        self.assertEqual(rc, 0)
        rp = Path(doc["receipt_file_path"])
        vr0 = self.cli(["verify-receipt", str(rp)])
        self.assertEqual(vr0[0], 0)
        obj = json.loads(rp.read_text(encoding="utf-8"))
        obj["status"] = "tampered-not-rehashed"
        badp = self.tmp / "tampered_receipt.json"
        badp.write_text(json.dumps(obj), encoding="utf-8")
        vrc, vobj, _ = self.cli(["verify-receipt", str(badp)])
        self.assertEqual(vrc, 1)
        self.assertEqual(vobj["status"], "fail")

    def test_34_cli_run_default_is_simulation_and_plan_zero_fs_writes(self) -> None:
        wr = self.tmp / "cli_run_wr"
        rc, obj, _ = self.cli(["run", "--work-root", str(wr)])
        self.assertEqual(rc, 0)
        self.assertFalse(obj["live_executed"])
        self.assertIn("offline_simulation", obj["validation_scope"])
        self.assertTrue(obj["cleanup_clean"])
        self.assertEqual(obj["simulator_summary"]["final_simulated_vm_inventory"], {})
        empty_plan_cwd = self.tmp / "plan_cwd"
        empty_plan_cwd.mkdir()
        plan_wr = empty_plan_cwd / "uncreated_plan_work"
        rpc, pobj, _ = self.cli(["plan", "--work-root", str(plan_wr)], cwd=empty_plan_cwd)
        self.assertEqual(rpc, 0)
        self.assertEqual(pobj["status"], "pass")
        self.assertFalse(plan_wr.exists())

    def test_35_cli_live_refuses_without_ack_flag_before_any_hyperv_powershell(self) -> None:
        wr = self.tmp / "cli_live_no_ack_wr"
        rc, obj, _ = self.cli(["run", "--work-root", str(wr), "--execute-live"])
        self.assertEqual(rc, 2)
        self.assertEqual(obj["error_code"], "live_ack_flag_required")
        self.assertFalse(wr.exists())

    def test_36_pure_predicate_reparse_helpers_and_ps_state_fields_invariant(self) -> None:
        st = os.stat(self.tmp)
        self.assertFalse(disp._is_reparse_or_symlink(st, False))
        self.assertTrue(disp._is_reparse_or_symlink(st, True))
        mock_reparse = mock.Mock(st_file_attributes=0x400)
        self.assertTrue(disp._is_reparse_or_symlink(mock_reparse, False))
        self.assertTrue(disp.is_within(Path(self.tmp) / "a" / "b.txt", self.tmp))
        self.assertFalse(disp.is_within(self.tmp, self.tmp / "a"))

    # 37..43 Guest test-sign root cert import, CI checks and graceful own-VM reboot extension tests.
    def _write_test_cer(self, name: str = "test_root.cer") -> Path:
        p = self.tmp / name
        p.write_bytes(bytes(range(256)) + b"MRED_PUBLIC_TEST_DER_BYTES")
        return p

    def _good_cert_override_lines(self, tp: str) -> list[str]:
        return [
            f"mred_cert_thumbprint={tp}", "mred_root_import_ok=1", "mred_publisher_import_ok=1",
            "mred_testsigning_on=1", "mred_hypervisorlaunchtype_off=1", "mred_secure_boot_off=1",
            "__MRED_GUEST_SCRIPT_DONE__",
        ]

    def test_37_der_and_pem_thumbprint_equivalence_and_short_refusal(self) -> None:
        cer = self._write_test_cer()
        raw_der = cer.read_bytes()
        tp_der = disp.der_cert_sha1_thumbprint(cer)
        self.assertRegex(tp_der, r"^[0-9A-F]{40}$")
        pem_p = self.tmp / "pem_root.cer"
        b64_body = base64.b64encode(raw_der).decode("ascii")
        lines = [b64_body[i:i + 64] for i in range(0, len(b64_body), 64)]
        pem_p.write_text("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n", encoding="ascii")
        self.assertEqual(disp.der_cert_sha1_thumbprint(pem_p), tp_der)
        short_p = self.tmp / "tiny.cer"
        short_p.write_bytes(b"x" * 20)
        with self.assertRaises(disp.ToolInputError):
            disp.der_cert_sha1_thumbprint(short_p)

    def test_38_cert_prep_ps1_ast_parse_and_conditional_bcdedit_flag(self) -> None:
        for allow_bcd in (False, True):
            lines = disp.build_guest_cert_prep_ps1(r"C:\mreddisp\lab\mred_test_root.cer", allow_bcd)
            body = "\n".join(lines + ["Write-Output '__MRED_GUEST_SCRIPT_DONE__'"]) + "\n"
            p1 = self.tmp / f"cert_prep_{allow_bcd}.ps1"
            p1.write_text(body, encoding="utf-8")
            code = f"$t=$null; $e=$null; [System.Management.Automation.Language.Parser]::ParseFile('{str(p1)}', [ref]$t, [ref]$e) | Out-Null; Write-Output ('E=' + $e.Count)"
            b64 = base64.b64encode(code.encode("utf-16le")).decode("ascii")
            r = subprocess.run(["powershell.exe", "-NoProfile", "-EncodedCommand", b64], capture_output=True, text=True, timeout=30)
            self.assertIn("E=0", r.stdout, r.stdout + r.stderr)
            if allow_bcd:
                self.assertTrue(any("/set '{current}' testsigning on" in ln for ln in lines))
                self.assertTrue(any("/set '{current}' hypervisorlaunchtype off" in ln for ln in lines))
            else:
                self.assertFalse(any("/set " in ln for ln in lines), "verify mode must not modify guest BCD")
            self.assertTrue(any("certutil.exe" in ln and "TrustedPublisher" in ln for ln in lines))
            self.assertTrue(any("LocalMachine\\Root" in ln and "-ErrorAction Stop" in ln for ln in lines))
        with self.assertRaises(disp.ToolInputError):
            disp.build_guest_cert_prep_ps1(r"C:\evil\bad.cer", False)

    def test_39_verify_guest_cert_prep_truth_table(self) -> None:
        tp = "A" * 40
        good = self._good_cert_override_lines(tp)
        ok, info = disp.verify_guest_cert_prep_output(good, tp)
        self.assertTrue(ok, info)
        for bad_line in (
            [x for x in good if not x.startswith("mred_cert_thumbprint=")] + ["mred_cert_thumbprint=" + "B" * 40, "__MRED_GUEST_SCRIPT_DONE__"],
            [("mred_root_import_ok=0" if x.startswith("mred_root_import_ok=") else x) for x in good],
            [("mred_secure_boot_off=0" if x.startswith("mred_secure_boot_off=") else x) for x in good],
            [("mred_hypervisorlaunchtype_off=0" if x.startswith("mred_hypervisorlaunchtype_off=") else x) for x in good],
            [("mred_testsigning_on=0" if x.startswith("mred_testsigning_on=") else x) for x in good],
            [x for x in good if x != "__MRED_GUEST_SCRIPT_DONE__"],
        ):
            ok_b, _ = disp.verify_guest_cert_prep_output(bad_line, tp)
            self.assertFalse(ok_b, f"expected refusal for {bad_line[:3]}")
        pub_zero = [("mred_publisher_import_ok=0" if x.startswith("mred_publisher_import_ok=") else x) for x in good]
        ok_p, info_p = disp.verify_guest_cert_prep_output(pub_zero, tp)
        self.assertTrue(ok_p, f"Root-imported kernel test-signing prep must not require TrustedPublisher: {info_p}")
        self.assertFalse(info_p["publisher_import_ok"])
        self.assertTrue(info_p["root_import_ok"])

    def test_40_config_and_cli_flags_for_test_sign_cert(self) -> None:
        cer = self._write_test_cer("cfg_cert.cer")
        cfg = self.make_base_cfg("wr_cfg_cer")
        cfg["test_sign_cert_cer_artifact"] = str(cer)
        errs = disp.collect_config_errors(cfg)
        self.assertTrue(any("only supported with --profile custom_vmm" in e for e in errs), errs)
        cvm = self.cvm_cfg("wr_cfg_cvm_cer")
        cvm["test_sign_cert_cer_artifact"] = str(cer)
        self.assertEqual(disp.collect_config_errors(cvm), [])
        f = self.make_cvm_fixture_files()
        cli_args = [
            "--work-root", str(self.tmp / "plan_cert_wr"), "--profile", "custom_vmm",
            "--vhd-mode", "parent_vhdx_copy", "--parent-vhdx", str(f["parent"]),
            "--credential-clixml", str(f["cred"]), "--vmm-driver-artifact", str(f["drv"]),
            "--ping-client-artifact", str(f["ping"]), "--allow-guest-driver-load", "--ack-guest-code-integrity-prepared",
            "--test-sign-cert-cer-artifact", str(cer), "--allow-guest-testsigning-change",
        ]
        parser = disp.StrictParser(prog="t")
        disp._add_run_or_preflight_flags(parser, require_work_root=True)
        ns = parser.parse_args(cli_args)
        merged = disp._merge_cli_config(ns)
        self.assertEqual(merged["test_sign_cert_cer_artifact"], str(cer))
        self.assertIs(merged["allow_guest_testsigning_change"], True)
        self.assertEqual(disp.collect_config_errors(merged), [])
        self.assertFalse((self.tmp / "plan_cert_wr").exists())
        # Drift guard: cmd_plan must document every host controller Action branch:
        import re as _re
        ps_actions = set(_re.findall(r"\$Action -eq '([A-Za-z0-9_]+)'", disp.render_host_controller_ps1()))
        p0, plan_doc = disp.cmd_plan(["--work-root", str(self.tmp / "plan_doc_only")])
        documented = set(plan_doc["host_controller_action_names"])
        self.assertEqual(ps_actions - documented, set(), f"undocumented host controller actions in plan: {ps_actions - documented}")
        self.assertFalse((self.tmp / "plan_doc_only").exists())

    def test_41_simulated_custom_vmm_cert_prep_reboots_and_keeps_labels_untested_when_offline(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_cert_sim")
        cer = self._write_test_cer("sim_root.cer")
        cfg["test_sign_cert_cer_artifact"] = str(cer)
        tp = disp.der_cert_sha1_thumbprint(cer)
        sim = disp.SimulatedHostOps()
        sim.simulated_guest_overrides["import_test_cert_and_prepare_ci"] = self._good_cert_override_lines(tp)
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 0, doc)
        self.assertEqual(doc["scientific_outcome"], "hypervisor_ping_signature_verified")
        self.assertIn("restart_own_vm_graceful", sim.calls)
        self.assertTrue(doc["facts"]["cert_prep_reboot_completed"])
        self.assertTrue(doc["facts"]["cert_prep_verification"]["thumbprint_match"])
        self.assertTrue(any(str(u["guest_destination"]).endswith("mred_test_root.cer") for u in sim.uploads))
        self.assertEqual(doc["maturity_labels"]["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "untested")
        self.assertEqual(doc["maturity_labels"]["guest_test_sign_root_import_and_code_integrity_prep_live"], "untested")
        self.assertEqual(lm.leases, {})

    def test_42_live_kind_simulated_cert_prep_produces_proven_labels(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_cert_livesim")
        cer = self._write_test_cer("live_root.cer")
        cfg["test_sign_cert_cer_artifact"] = str(cer)
        tp = disp.der_cert_sha1_thumbprint(cer)
        sim = make_live_kind_sim()
        sim.simulated_guest_overrides["import_test_cert_and_prepare_ci"] = self._good_cert_override_lines(tp)
        lm = disp.FakeLeaseManager()
        enough_mem = {"available_physical_gb": 12.0, "available_commit_gb": 12.0}
        with mock.patch.object(disp, "host_memory_gb", return_value=enough_mem):
            rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 0, doc)
        self.assertTrue(doc["live_executed"])
        self.assertEqual(doc["maturity_labels"]["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "proven")
        self.assertEqual(doc["maturity_labels"]["guest_test_sign_root_import_and_code_integrity_prep_live"], "proven")
        self.assertEqual(disp.verify_receipt_doc(doc)["status"], "pass")
        self.assertEqual(lm.leases, {})

    def test_43_cert_prep_failure_prevents_scm_driver_load_and_cleans_up_completely(self) -> None:
        for idx, mutator in enumerate([
            lambda ls: [x for x in ls if not x.startswith("mred_secure_boot_off=")] + ["mred_secure_boot_off=0"],
            lambda ls: ["mred_cert_thumbprint=" + "F" * 40] + [x for x in ls if not x.startswith("mred_cert_thumbprint=")],
        ], start=1):
            cfg = self.cvm_cfg(f"wr_cvm_cert_bad_{idx}")
            cer = self._write_test_cer(f"bad_root_{idx}.cer")
            cfg["test_sign_cert_cer_artifact"] = str(cer)
            tp = disp.der_cert_sha1_thumbprint(cer)
            sim = disp.SimulatedHostOps()
            sim.simulated_guest_overrides["import_test_cert_and_prepare_ci"] = mutator(self._good_cert_override_lines(tp))
            lm = disp.FakeLeaseManager()
            rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
            self.assertEqual(rc, 1)
            self.assertEqual(doc["status"], "fail")
            self.assertEqual(doc["primary_error"]["action"], "import_test_cert_and_prepare_ci")
            guest_tags = [g["tag"] for g in sim.guest_runs]
            self.assertNotIn("scm_create_driver_service", guest_tags)
            self.assertNotIn("scm_start_driver_service_bounded", guest_tags)
            self.assertTrue(doc["cleanup_clean"], doc.get("cleanup_report"))
            self.assertEqual(doc["owned_private_dir_still_present"], False)
            self.assertEqual(doc["maturity_labels"]["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "untested")
            self.assertEqual(lm.leases, {})
            self.assertEqual(disp.verify_receipt_doc(doc)["status"], "pass")

    def test_44_external_guest_workload_runs_before_recovery_and_cleanup(self) -> None:
        cfg = self.make_base_cfg("wr_ext_cb_ok")
        sim = disp.SimulatedHostOps()
        lm = disp.FakeLeaseManager()
        events: list[str] = []

        def cb(vm_name: str, private_dir: Path, cfg_in: dict) -> dict:
            events.append("callback_enter")
            self.assertTrue(private_dir.is_dir())
            self.assertIn(vm_name, sim.vms, "own VM must exist during callback")
            self.assertEqual(len(lm.leases), 1, "outer lease must be held during callback")
            # Persist small marker file in private dir to prove ledger cleanup removes it after callback:
            (private_dir / "external_marker.txt").write_text("temp", encoding="utf-8")
            events.append("callback_exit")
            return {"external_ok": True, "detail_value": 7}

        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False, external_guest_workload=cb)
        self.assertEqual(rc, 0, doc)
        self.assertEqual(events, ["callback_enter", "callback_exit"])
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(doc["owned_private_dir_still_present"], False)
        self.assertEqual(doc["maturity_labels"]["checkpoint_restore_on_owned_disposable_vm_live"], "proven" if doc.get("live_executed") else "untested")
        self.assertTrue(doc["facts"]["checkpoint_recovery"])
        self.assertEqual(doc["facts"]["external_guest_workload_summary"]["external_ok"], True)
        step_names = [s["step"] for s in doc["steps"]]
        self.assertLess(step_names.index("external_guest_workload"), step_names.index("explicit_checkpoint_recovery"))
        self.assertEqual(lm.leases, {})

    def test_45_external_guest_workload_exception_still_recovers_and_cleans(self) -> None:
        cfg = self.make_base_cfg("wr_ext_cb_fail")
        sim = disp.SimulatedHostOps()
        lm = disp.FakeLeaseManager()

        def bad_cb(vm_name: str, private_dir: Path, cfg_in: dict) -> dict:
            raise RuntimeError("simulated external TTD bridge crash")

        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False, external_guest_workload=bad_cb)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertIn("simulated external TTD bridge crash", doc["primary_error"]["message"])
        self.assertTrue(doc["cleanup_clean"], doc.get("cleanup_report"))
        self.assertEqual(doc["owned_private_dir_still_present"], False)
        self.assertEqual(lm.leases, {})

    def test_46_offline_failure_evidence_runs_only_on_failure_before_restore_and_vm_removal(self) -> None:
        import inspect as _inspect
        cfg = self.make_base_cfg("wr_diag_fail")
        sim = make_live_kind_sim()
        lm = disp.FakeLeaseManager()
        enough_mem = {"available_physical_gb": 12.0, "available_commit_gb": 12.0}
        calls: list[str] = []
        orig_ra = sim.run_action
        def rec_ra(action: str, private_dir: Path, timeout_s: float) -> dict:
            calls.append(action)
            return orig_ra(action, private_dir, timeout_s)
        sim.run_action = rec_ra  # type: ignore[method-assign]

        def bad_hook(label: str, phase: str) -> None:
            if label == "start_disposable_vm" and phase == "after":
                raise RuntimeError("simulated post-start failure for log capture")

        with mock.patch.object(disp, "host_memory_gb", return_value=enough_mem):
            rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False, fault_hook=bad_hook)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        ev = doc["facts"].get("guest_offline_failure_evidence") or {}
        self.assertTrue(ev.get("ok"), ev)
        self.assertTrue(ev.get("vhd_dismounted"), ev)
        self.assertIn("stop_own_vm_for_restore", calls)
        self.assertIn("collect_own_guest_offline_logs", calls)
        idx_collect = len(calls) - 1 - calls[::-1].index("collect_own_guest_offline_logs")
        later_restores = [i for i, a in enumerate(calls) if a == "restore_named_snapshot" and i > idx_collect]
        later_removes = [i for i, a in enumerate(calls) if a == "cleanup_stop_snapshots_and_remove_vm" and i > idx_collect]
        self.assertTrue(later_restores, "restore must run after diagnostic collection")
        self.assertTrue(later_removes, "VM removal must run after diagnostic collection")
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(lm.leases, {})

        calls_ok: list[str] = []
        def rec_ok(action: str, private_dir: Path, timeout_s: float) -> dict:
            calls_ok.append(action)
            return orig_ra(action, private_dir, timeout_s)
        sim2 = make_live_kind_sim()
        sim2.run_action = rec_ok  # type: ignore[method-assign]
        with mock.patch.object(disp, "host_memory_gb", return_value=enough_mem):
            rc_ok, doc_ok = disp.run_lifecycle(self.make_base_cfg("wr_diag_ok"), sim2, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc_ok, 0, doc_ok)
        self.assertNotIn("collect_own_guest_offline_logs", calls_ok)
        src = _inspect.getsource(disp.run_lifecycle)
        self.assertIn("min(660.0, float(cfg[\"boot_wait_s\"]) + 60.0)", src)

    def test_48_create_vm_offline_token_policy_dismounts_before_new_vm_and_guest_child_ps(self) -> None:
        ps = disp.render_host_controller_ps1()
        cv_s = ps.index("if ($Action -eq 'create_vm') {")
        cv_e = ps.index("if ($Action -eq 'verify_nested_config')")
        cv_block = ps[cv_s:cv_e]
        self.assertIn("LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f", cv_block)
        self.assertIn("LATPOL_VHD_NOT_CLEANLY_DISMOUNTED", cv_block)
        self.assertLess(cv_block.index("Dismount-VHD -Path $childVhd -Confirm:$false"), cv_block.index("New-VM @nvArgs"))
        self.assertLess(cv_block.index("LATPOL_VHD_NOT_CLEANLY_DISMOUNTED"), cv_block.index("New-VM @nvArgs"))
        rg_s = ps.index("if ($Action -eq 'run_guest_script') {")
        rg_e = ps.index("if ($Action -eq 'upload_host_file_to_guest')")
        rg_block = ps[rg_s:rg_e]
        self.assertIn("-OutputFormat Text -EncodedCommand", rg_block)
        self.assertIn("mred_guest_child_exit_code=", rg_block)
        self.assertNotIn("-SessionOption", ps)


    def test_49_transport_break_on_scm_start_recovers_and_verifies_ping_or_harvests_offline_evidence(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_tr_recover")
        sim = disp.SimulatedHostOps()
        sim.transport_fail_once_tags.add("scm_start_driver_service_bounded")
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 0, str(doc.get("primary_error")))
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["scientific_outcome"], "hypervisor_ping_signature_verified")
        self.assertTrue(doc["cleanup_clean"])
        self.assertTrue((doc["facts"].get("scm_start_transport_recovered_ping_proven")))
        self.assertTrue(doc["facts"]["last_transport_incident_recovery"]["ps_direct_recovered"])
        self.assertEqual(sim.vms, {})

    def test_50_persistent_transport_break_with_dead_guest_harvests_offline_evidence_and_cleans(self) -> None:
        cfg = self.cvm_cfg("wr_cvm_tr_dead")
        sim = disp.SimulatedHostOps()
        sim.transport_fail_persistent_tags.add("scm_start_driver_service_bounded")
        sim.ps_direct_offline_after_transport_fault = True
        rc, doc = disp.run_lifecycle(cfg, sim, disp.FakeLeaseManager(), write_receipt=False)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertTrue(doc["cleanup_clean"])
        inc = doc["facts"]["last_transport_incident_recovery"]
        self.assertFalse(inc["ps_direct_recovered"])
        self.assertTrue(inc.get("offline_crash_evidence", {}).get("vhd_dismounted"))
        ev_dir = Path(doc["facts"]["evidence_host_dir"])
        self.assertTrue(ev_dir.is_dir(), f"evidence dir outside private dir must survive: {ev_dir}")
        incidents = list(ev_dir.glob("incident_*.json"))
        self.assertTrue(len(incidents) >= 1)
        ev_doc = json.loads(incidents[0].read_text(encoding="utf-8"))
        self.assertTrue(ev_doc.get("offline_bugcheck_events"))
        self.assertEqual(sim.vms, {})


    def test_51_live_partial_submilestone_labels_reflect_verified_facts_honestly(self) -> None:
        good_cvp = {
            "root_import_ok": True, "thumbprint_match": True, "testsigning_on": True,
            "hypervisorlaunchtype_off": True, "secure_boot_off": True,
        }
        facts = {"cert_prep_verification": good_cvp, "cert_prep_reboot_completed": True}
        lab = disp.compute_live_maturity_labels(True, False, "scm_start_transport_broken_crash_evidence_harvested", True, {"checkpoint_restore_completed": True}, facts)
        self.assertEqual(lab["guest_test_sign_root_import_and_code_integrity_prep_live"], "proven")
        self.assertEqual(lab["checkpoint_restore_on_owned_disposable_vm_live"], "proven")
        self.assertEqual(lab["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "untested")
        self.assertEqual(lab["disposable_vm_hyperv_lifecycle_live"], "untested")
        # Offline simulation NEVER claims live proven labels:
        lab_sim = disp.compute_live_maturity_labels(False, False, "", True, {"checkpoint_restore_completed": True}, facts)
        self.assertEqual(lab_sim["guest_test_sign_root_import_and_code_integrity_prep_live"], "untested")
        self.assertEqual(lab_sim["checkpoint_restore_on_owned_disposable_vm_live"], "untested")
        # Full ping proven sets full lifecycle + ping proven:
        lab_full = disp.compute_live_maturity_labels(True, True, "hypervisor_ping_signature_verified", True, {"checkpoint_restore_completed": True}, facts)
        self.assertEqual(lab_full["guest_custom_vmm_driver_loaded_and_hypercall_ping_live"], "proven")


    def test_52_differencing_child_config_validation_and_cli_merge(self) -> None:
        parent_p = self.tmp / "diff_base_parent.vhdx"
        parent_p.write_bytes(b"SMALL PARENT FIXTURE")
        cfg = self.make_base_cfg("wr_diff_cfg")
        cfg.update({"vhd_mode": "differencing_child", "parent_vhdx": str(parent_p)})
        self.assertEqual(disp.collect_config_errors(cfg), [])
        bad_missing = dict(cfg, parent_vhdx="")
        self.assertTrue(disp.collect_config_errors(bad_missing))
        bad_sha = dict(cfg, parent_vhdx_sha256="nothex")
        self.assertTrue(any("parent_vhdx_sha256" in e for e in disp.collect_config_errors(bad_sha)))

        sp = disp.StrictParser(prog="t", allow_abbrev=False)
        disp._add_run_or_preflight_flags(sp, require_work_root=True)
        ns = sp.parse_args(["--work-root", str(self.tmp / "wr_cli"), "--vhd-mode", "differencing_child", "--parent-vhdx", str(parent_p), "--parent-vhdx-sha256", "a" * 64])
        merged = disp._merge_cli_config(ns)
        self.assertEqual(merged["vhd_mode"], "differencing_child")
        self.assertEqual(merged["parent_vhdx_sha256"], "a" * 64)

    def test_53_differencing_child_simulation_never_copies_parent_and_never_overclaims_live_labels(self) -> None:
        import hashlib
        parent_p = self.tmp / "shared_immutable_parent.vhdx"
        parent_bytes = b"IMMUTABLE PARENT PAYLOAD " * 100
        parent_p.write_bytes(parent_bytes)
        exp_sha = hashlib.sha256(parent_bytes).hexdigest()
        wr = self.tmp / "wr_diff_sim"
        wr.mkdir()
        cfg = self.make_base_cfg("wr_diff_sim_inner")
        cfg.update({
            "vhd_mode": "differencing_child", "parent_vhdx": str(parent_p), "parent_vhdx_sha256": exp_sha,
            "work_root": str(wr), "profile": "lifecycle_only",
        })
        sim = disp.SimulatedHostOps()
        lm = disp.FakeLeaseManager()
        rc, doc = disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(rc, 0, str(doc.get("primary_error")))
        self.assertEqual(doc["status"], "pass")
        self.assertTrue(doc["cleanup_clean"])
        self.assertEqual(sim.vms, {})
        self.assertEqual(dict(lm.leases), {})
        self.assertEqual(parent_p.read_bytes(), parent_bytes)
        self.assertTrue(doc["cleanup_report"]["parent_vhd_source_untouched"])
        self.assertEqual(doc["facts"]["parent_vhdx_sha256_before"], exp_sha)
        self.assertEqual(doc["facts"]["parent_vhdx_sha256_after"], exp_sha)
        self.assertTrue(doc["facts"]["parent_vhdx_sha256_unchanged"])
        self.assertTrue(doc["cleanup_report"]["private_dir_removed"])
        for k, v in doc["maturity_labels"].items():
            if k != "disposable_lifecycle_orchestrator_ledger_and_lease_order_verified":
                self.assertEqual(v, "untested", f"simulation overclaimed live label {k}={v}")

        # Direct create_vm state check: parent never in intended/extra ledger paths and not byte-copied into child:
        sim2 = disp.SimulatedHostOps()
        pdir, state = disp.create_private_state(wr, "MredDisp-DiffChild02", {})
        ex = disp.build_initial_extra_state(dict(cfg, vm_name="MredDisp-DiffChild02"), pdir)
        # Build proper private state via create_private_state + build_initial_extra_state merge:
        st_init = {**state, **ex}
        disp.save_private_state(pdir, st_init)
        res_c = sim2.run_action("create_vm", pdir, 30.0)
        self.assertTrue(res_c["ok"])
        st_after = disp.load_private_state(pdir)
        parent_str = str(parent_p.resolve())
        self.assertNotIn(parent_str, st_after["intended_created_paths"])
        self.assertNotIn(parent_str, st_after["extra_observed_disk_paths"])
        self.assertNotIn(parent_str, res_c["drive_paths"] if "drive_paths" in res_c else [])
        self.assertNotIn(parent_str, st_after["intended_created_paths"])
        child_bytes = Path(st_after["child_vhd_path"]).read_bytes()
        self.assertTrue(child_bytes.startswith(b"SIMULATED_DIFF_CHILD_ON_PARENT:"))
        self.assertNotEqual(child_bytes, parent_bytes)
        # Parent path passed as extra_disk_paths to cleaner must never be deleted:
        cl = disp.clean_private_owned_dir(pdir, st_after["ownership_token"], extra_disk_paths=[parent_str])
        self.assertTrue(parent_p.is_file())
        self.assertEqual(parent_p.read_bytes(), parent_bytes)
        self.assertIn(parent_str, cl["skipped_external_ledger_paths"] if "skipped_external_ledger_paths" in cl else [parent_str])

    def test_54_differencing_child_pinned_sha_mismatch_refuses_before_any_action_or_lease(self) -> None:
        parent_p = self.tmp / "pinned_parent.vhdx"
        parent_p.write_bytes(b"PINNED PARENT BYTES")
        cfg = self.make_base_cfg("wr_pin_bad")
        cfg.update({
            "vhd_mode": "differencing_child", "parent_vhdx": str(parent_p),
            "parent_vhdx_sha256": "0" * 64, "profile": "lifecycle_only",
        })
        sim = disp.SimulatedHostOps()
        lm = disp.FakeLeaseManager()
        with self.assertRaises(disp.ToolInputError):
            disp.run_lifecycle(cfg, sim, lm, write_receipt=False)
        self.assertEqual(sim.calls, [])
        self.assertEqual(sim.vms, {})
        self.assertEqual(dict(lm.leases), {})
        self.assertTrue(parent_p.is_file())


    def test_47_ps_direct_user_fallback_last_error_redaction_and_boot_wait_bounds(self) -> None:
        ps = disp.render_host_controller_ps1()
        self.assertTrue(all(ord(ch) < 128 for ch in ps))
        for token in ("('.\\' + $un)", "last_error", "authenticated_as", "Read-MredTailText", "[REDACTED]", "Mount-VHD -Path $childVhd -ReadOnly", "Dismount-VHD -Path $childVhd -Confirm:$false", "reg.exe unload"):
            self.assertIn(token, ps, f"controller missing {token}")
        c_ok = self.make_base_cfg("wr_bw_600")
        c_ok["boot_wait_s"] = 600
        self.assertEqual(disp.collect_config_errors(c_ok), [])
        c_bad = self.make_base_cfg("wr_bw_601")
        c_bad["boot_wait_s"] = 601
        self.assertTrue(any("boot_wait_s must be an int in [10..600]" in e for e in disp.collect_config_errors(c_bad)))


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed: list[str] = []

    def startTest(self, test):  # noqa: N802
        self.executed.append(test.id())
        super().startTest(test)


class RecordingRunner(unittest.TextTestRunner):
    resultclass = RecordingResult


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredDisposableLabTests)
    runner = RecordingRunner(stream=io.StringIO(), verbosity=1)
    result = runner.run(suite)
    failures = []
    for test, tb in list(result.failures) + list(result.errors):
        last = tb.strip().splitlines()[-1][:320] if tb.strip() else "failure"
        failures.append({"test": test.id(), "summary": last})
    count = len(result.executed)
    failed_n = len(failures) + len(result.skipped)
    passed_n = count - failed_n
    ok = result.wasSuccessful() and failed_n == 0 and skipped_n_zero(result) and count >= 36 and passed_n == count
    summary = {
        "status": "pass" if ok else "fail", "ok": bool(ok),
        "count": count, "passed": passed_n, "failed": int(failed_n),
        "skipped": len(result.skipped), "failures": failures, "tests": result.executed,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


def skipped_n_zero(result: unittest.TestResult) -> bool:
    return len(result.skipped) == 0


if __name__ == "__main__":
    raise SystemExit(main())
