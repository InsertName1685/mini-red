
# ==================== p00_header.py ====================
#!/usr/bin/env python3
"""Portable offline release test suite for ReHypervisorLab.py anti-fingerprinting and custom VMM capabilities.

Can live inside workbench tools/, plugin bundle tools/ or an extracted archive tools/ directory:
- Resolves the module under test by default to TOOLS_DIR / ReHypervisorLab.py beside this file.
- Optional overrides: --tool <path>, RE_RHL_UNDER_TEST=<path>, MRED_WORKBENCH_ROOT=<root>, --skip-ps-parser
  or MRED_SKIP_PS_SYNTAX=1 (cleanly skips PowerShell static ParseFile test on non-Windows hosts).
- Standard library only; loads modules via types.ModuleType + compile with sys.dont_write_bytecode=True (zero __pycache__).
- All test fixtures live exclusively in auto-cleaned tempfile.TemporaryDirectory contexts. Child processes run with cwd
  in system temp and child-only environment flags (this process's os.environ['TEMP'] is left untouched).
"""
from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def _consume_test_flag_args(argv: list[str]) -> dict[str, Any]:
    flags_parse: dict[str, Any] = {
        "tool_cli": None,
        "skip_ps_parser": str(os.environ.get("MRED_SKIP_PS_SYNTAX") or "").strip().lower() in ("1", "true", "yes"),
    }
    out_argv: list[str] = list(argv[:1])
    idx = 1
    while idx < len(argv):
        token_s = argv[idx]
        if token_s == "--tool" and idx + 1 < len(argv):
            flags_parse["tool_cli"] = str(argv[idx + 1])
            idx += 2
            continue
        if token_s.startswith("--tool="):
            flags_parse["tool_cli"] = str(token_s.split("=", 1)[1])
            idx += 1
            continue
        if token_s in ("--skip-ps-parser", "--skip-ps-syntax"):
            flags_parse["skip_ps_parser"] = True
            idx += 1
            continue
        out_argv.append(token_s)
        idx += 1
    argv[:] = out_argv
    return flags_parse


CLI_FLAGS = _consume_test_flag_args(sys.argv)

TOOLS_DIR = Path(__file__).resolve().parent
WORKBENCH_ROOT = Path(os.environ.get("MRED_WORKBENCH_ROOT") or str(TOOLS_DIR.parent))
TOOL_PATH = Path(os.environ.get("RE_RHL_UNDER_TEST") or str(TOOLS_DIR / "ReHypervisorLab.py"))
if CLI_FLAGS["tool_cli"]:
    TOOL_PATH = Path(str(CLI_FLAGS["tool_cli"]))
TOOL_PATH = TOOL_PATH.resolve()

PARENT_TEMP_AT_IMPORT = os.environ.get("TEMP")
TOOLS_DIR_ENTRIES_AT_IMPORT = frozenset(os.listdir(str(TOOLS_DIR))) if TOOLS_DIR.is_dir() else frozenset()
CHILD_CWD_FALLBACK = str(Path(os.environ.get("TEMP") or tempfile.gettempdir()).resolve())

METRICS: dict[str, Any] = {
    "tool_under_test_path": str(TOOL_PATH),
    "tools_dir_root": str(TOOLS_DIR),
    "workbench_root_resolved": str(WORKBENCH_ROOT),
    "ps_static_parse_files_count": 0,
    "ps_static_parse_error_count": 0,
    "skip_ps_static_parser": False,
    "ps_parser_skipped": False,
}


def _load_tool_module() -> types.ModuleType:
    if not TOOL_PATH.is_file():
        raise SystemExit(json.dumps({
            "status": "fail", "count": 0, "passed": 0, "failed": 1,
            "failures": [f"Module under test not found: {TOOL_PATH}"], "tests": [],
        }))
    src_code_str = TOOL_PATH.read_text(encoding="utf-8")
    co = compile(src_code_str, str(TOOL_PATH), "exec")
    mod = types.ModuleType("ReHypervisorLabPackageUnderTest")
    mod.__dict__["__file__"] = str(TOOL_PATH)
    mod.__file__ = str(TOOL_PATH)
    exec(co, mod.__dict__)
    return mod


RHL = _load_tool_module()


def run_tool_cli(*args_value: object, timeout_s: int = 60, cwd_override: str | None = None) -> subprocess.CompletedProcess[str]:
    child_env = dict(os.environ)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    child_env["PYTHONIOENCODING"] = "utf-8"
    child_cwd = str(Path(cwd_override).resolve()) if cwd_override else CHILD_CWD_FALLBACK
    cmd_list: list[str] = [sys.executable, "-B", str(TOOL_PATH)]
    for a_t in args_value:
        cmd_list.append(str(a_t))
    return subprocess.run(
        cmd_list,
        cwd=child_cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        env=child_env,
    )


def make_temp_dir_bound(case_obj: unittest.TestCase) -> Path:
    td = tempfile.TemporaryDirectory(prefix="mred_rhl_pkg_tests_")
    case_obj.addCleanup(td.cleanup)
    return Path(td.name)


def u32_le_hex(raw4: bytes) -> str:
    return f"0x{int.from_bytes(raw4, 'little'):08x}"


def build_c_probe_payload(
    vendor12: bytes = b"Microsoft Hv",
    interface4: bytes = b"Hv#1",
    hyper_bit_val: int = 1,
    extended_nonzero_fill: bool = True,
) -> dict[str, Any]:
    cx1_ecx = f"0x{((1 << 31) | 0x87):08x}" if hyper_bit_val else "0x00000080"
    leaves_map: dict[str, dict[str, str]] = {
        "0x00000000": {"eax": "0x0000000d", "ebx": "0x756e6547", "ecx": "0x6c65746e", "edx": "0x49656e69"},
        "0x00000001": {"eax": "0x000a0653", "ebx": "0x10200800", "ecx": cx1_ecx, "edx": "0x178bfbff"},
        "0x40000000": {"eax": "0x4000000a", "ebx": u32_le_hex(vendor12[0:4]), "ecx": u32_le_hex(vendor12[4:8]), "edx": u32_le_hex(vendor12[8:12])},
        "0x40000001": {"eax": u32_le_hex(interface4), "ebx": "0x0", "ecx": "0x0", "edx": "0x0"},
    }
    for leaf_offset in (2, 3, 4, 5, 6, 9, 10):
        val_w = (0x800 + leaf_offset * 16) if extended_nonzero_fill else 0
        leaves_map[f"0x{(0x40000000 + leaf_offset):08x}"] = {
            "eax": f"0x{val_w:08x}", "ebx": f"0x{(val_w + 1) if val_w else 0:08x}",
            "ecx": "0x00000000", "edx": "0x00000000",
        }
    return {
        "schema": "mred.cpuid-timing-probe.v1",
        "leaves": leaves_map,
        "hypervisor_bit": hyper_bit_val,
        "vendor_12char_from_ebx_ecx_edx": vendor12.decode("ascii"),
        "interface_signature_eax_0x40000001": u32_le_hex(interface4),
        "tsc_cpuid_40000000_mean_cycles_per_call": "530.25",
        "tsc_cpuid_0_mean_cycles_per_call": "130.5",
        "ratio_cpuid_hyper_leaf_vs_std_0": "4.064902",
    }


def clean_style_probe_dict(vendor_name: str = "Dell Inc.", model_name: str = "PowerEdge Tower", hypervisor_present_cim: bool = False) -> dict[str, Any]:
    return {
        "probe_schema": "mred-fp-probe-v1",
        "experiment_id": "portablepack",
        "platform_identity": {
            "Manufacturer": vendor_name, "Model": model_name, "HypervisorPresent": hypervisor_present_cim,
            "SystemFamily": "SystemFamilyLabel", "SystemSKUNumber": "SKU-A", "TotalPhysicalMemory": 16777216000,
        },
        "bios_info": [{"Manufacturer": vendor_name, "Name": model_name, "SMBIOSBIOSVersion": "2.1.0", "Version": "2.1.0"}],
        "bios_registry": {
            "SystemManufacturer": vendor_name, "SystemProductName": model_name,
            "BIOSVendor": vendor_name, "BIOSVersion": "2.1.0",
        },
        "system_os_cim": {"Caption": "Windows 11", "Version": "10.0.26300", "BuildNumber": "26300", "Manufacturer": vendor_name},
        "baseboard_info": [{"Manufacturer": vendor_name, "Product": model_name}],
        "system_product_info": {"Vendor": vendor_name, "Name": model_name, "Version": "1", "UUID_sha256": "b" * 64, "UUID_prefix8": "99887766"},
        "disk_models": [{"Model": "NVMe SolidDrive 2TB", "Manufacturer": vendor_name}],
        "nic_adapter_strings": [{"Name": "Ethernet NIC Controller 10G", "DriverDescription": "LAN Adapter Driver"}],
        "gpu_adapter_strings": [{"Name": "Graphics Adapter G100", "AdapterCompatibility": "GPU OEM"}],
        "pnp_device_ids": ["PCI\\VEN_8086&DEV_10FB", "ACPI\\PNP0A03\\0"],
        "cpuid_c_probe": None,
        "probe_errors": [],
        "telemetry_sources": ["guest_powershell_cim_registry_extended"],
    }


def hypervisor_looking_strings_probe() -> dict[str, Any]:
    d = clean_style_probe_dict("VMware", "Virtual Machine", True)
    d["bios_registry"] = {"SystemManufacturer": "VMware", "SystemProductName": "VMware Virtual Platform", "BIOSVendor": "VMware Inc.", "BIOSVersion": "VMW.mouse".replace(".mouse", "71")}
    d["bios_info"] = [{"Manufacturer": "VMware", "Version": "Hyper-V Virtual Machine BIOS Fallback"}]
    d["nic_adapter_strings"] = [{"Name": "Red Hat VirtIO Ethernet Adapter"}]
    d["gpu_adapter_strings"] = [{"Name": "VirtualBox SVGA Graphics"}]
    d["disk_models"] = [{"Model": "QEMU HARDDISK"}]
    d["pnp_device_ids"] = ["ACPI\\VMBUS\\1", "PCI\\VEN_15AD&DEV_07A0"]
    return d


CANONICAL_PATCH_TEXT_PORTABLE = (
    "diff --git a/src/vmm.c b/src/vmm.c\n"
    "--- a/src/vmm.c\n"
    "+++ b/src/vmm.c\n"
    "@@ -1,2 +1,3 @@\n"
    " int padded = 0;\n"
    "-int toggled = 1;\n"
    "+int toggled = 2;\n"
    "+int appended = 3;\n"
    "diff --git a/src/aux.c b/src/aux.c\n"
    "--- a/src/aux.c\n"
    "+++ b/src/aux.c\n"
    "@@ -5 +5 @@\n"
    "-int state_x = 9;\n"
    "+int state_x = 8;\n"
)


def assert_refused_json_exit2(case_self: unittest.TestCase, proc: subprocess.CompletedProcess[str], expected_reason_key: str | None = None, must_not_exist_output_file: Path | None = None) -> dict[str, Any]:
    case_self.assertEqual(proc.returncode, 2, f"CLI return code expected 2, got {proc.returncode}: {proc.stdout[:1200]} {proc.stderr[:800]}")
    case_self.assertNotIn("Traceback", proc.stderr)
    parsed_j = json.loads(proc.stdout)
    case_self.assertEqual(parsed_j.get("status"), "error")
    case_self.assertTrue(parsed_j.get("rejected", False) or parsed_j.get("refused", False), json.dumps(parsed_j)[:500])
    if expected_reason_key is not None:
        case_self.assertEqual(parsed_j.get("reason"), expected_reason_key, json.dumps(parsed_j)[:900])
    if must_not_exist_output_file is not None:
        case_self.assertFalse(must_not_exist_output_file.exists(), f"Refused run wrote partial manifest: {must_not_exist_output_file}")
        leftovers_tmp = [p for p in must_not_exist_output_file.parent.iterdir() if p.name.startswith(must_not_exist_output_file.name + ".tmp")]
        case_self.assertEqual(leftovers_tmp, [], f"Temporary scratch partials remain after refusal: {leftovers_tmp}")
    return parsed_j


class PackageTestBase(unittest.TestCase):
    def attempt_tempdir(self) -> Path:
        return make_temp_dir_bound(self)

# ==================== p01_caps_baseline.py ====================
# Class: maturity labels, pre-existing capability invariants, baseline planner contracts (10 test cases).


class TestMaturityAndBaselineContracts(PackageTestBase):
    def test_01_three_maturity_strings_exact_in_matrix_and_plans(self) -> None:
        caps = RHL.describe_capabilities()
        mlabels = caps["maturity_labels"]
        self.assertIsInstance(mlabels.get("all_label_values"), list)
        self.assertEqual(len(mlabels["all_label_values"]), 3)
        self.assertEqual(set(mlabels["all_label_values"]), {
            "implemented_offline_verified_planner",
            "requires_lab_validation_custom_vmm",
            "unsupported_closed_source_hvix64",
        })
        self.assertEqual(mlabels["planner_and_parser_component"], "implemented_offline_verified_planner")
        self.assertEqual(mlabels["custom_vmm_runtime_component"], "requires_lab_validation_custom_vmm")
        self.assertEqual(mlabels["closed_source_hvix64_component"], "unsupported_closed_source_hvix64")
        fp_p = RHL.build_fingerprint_audit_plan(experiment_id="mat_prog_v")
        vmx_p = RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor")
        self.assertEqual(fp_p["maturity_label"], "implemented_offline_verified_planner")
        self.assertEqual(vmx_p["maturity_label"], "implemented_offline_verified_planner")

    def test_02_pre_existing_capability_keys_subset_preserved(self) -> None:
        caps = RHL.describe_capabilities()
        expected_old_supported = [
            "hyperv_vm_config_and_snapshot",
            "guest_kernel_debug_nt_symbols",
            "custom_vtx_hypervisor_planning_only_not_turnkey_tested",
            "vmware_windbg_ttd_frida_via_mcp_if_vmware_guest_configured",
            "hyperv_mcp_tools",
        ]
        expected_old_not = [
            "microsoft_hvix64_source_modification",
            "in_guest_hooking_hvix64_directly",
            "automatic_hyperdbg_install_load_out_of_the_box",
        ]
        for k_old in expected_old_supported:
            self.assertIn(k_old, caps["supported_by_mini_red"], f"Prior supported capability key missing: {k_old}")
            self.assertTrue(caps["supported_by_mini_red"][k_old].get("supported"))
        for k_old_n in expected_old_not:
            self.assertIn(k_old_n, caps["not_supported_as_turnkey"], f"Prior not-supported capability key missing: {k_old_n}")
            self.assertFalse(caps["not_supported_as_turnkey"][k_old_n].get("supported_as_turnkey"))
        self.assertNotIn("microsoft_hvix64_source_modification", caps["supported_by_mini_red"])
        self.assertEqual(caps["not_supported_as_turnkey"]["microsoft_hvix64_source_modification"].get("maturity_label"), "unsupported_closed_source_hvix64")

    def test_03_baseline_constants_and_custom_vmm_maturity_tag_exact_unchanged(self) -> None:
        self.assertEqual(RHL.SCHEMA_VERSION, 1)
        self.assertEqual(RHL.CUSTOM_VMM_MATURITY, "planning_only_requires_manual_lab_validation")
        self.assertEqual(RHL.CUSTOM_VMM_CAPABILITY_KEY, "custom_vtx_hypervisor_planning_only_not_turnkey_tested")
        self.assertTrue(callable(RHL.build_custom_vmm_manifest))
        self.assertTrue(callable(RHL.build_hyperv_config_plan))
        self.assertTrue(callable(RHL.build_hvix64_refusal))

    def test_04_baseline_hyperv_config_plan_deterministic_and_shape_exact(self) -> None:
        k_cfg = dict(vm_name="BasePackCfgVM", vcpus=4, memory_mb=8192, nested_virt=True, checkpoint_name="PackCfgCheck1", lease_owner="pack-config-op")
        r1 = RHL.build_hyperv_config_plan(**k_cfg)
        r2 = RHL.build_hyperv_config_plan(**k_cfg)
        self.assertEqual(r1, r2)
        self.assertEqual(r1["status"], "pass")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["plan_kind"], "hyperv_vm_config_plan")
        self.assertIn("Checkpoint-VM", r1["checkpoint_create_command"])
        self.assertIn("Get-VMProcessor", r1["pre_state_capture_script_text"])
        self.assertTrue(r1["rollback_checkpoint_restore_commands"])
        with self.assertRaises(ValueError):
            RHL.build_hyperv_config_plan(vm_name="BasePackCfgVM", vcpus=0)

    def test_05_baseline_custom_vmm_9_stages_and_order_and_finally_invariant(self) -> None:
        wdir = self.attempt_tempdir()
        bin_p = wdir / "baseline_vmm_verify.sys"
        raw_b = b"MZ" + b"\x42" * 3000
        bin_p.write_bytes(raw_b)
        m_vmm = RHL.build_custom_vmm_manifest(
            vm_name="BasePackVmm", checkpoint_name="PreCK-PkgBase", vmm_artifact=str(bin_p),
            load_command_template="vmmtool {artifact_guest_path}", unload_command_template="vmmtool --clean",
            lease_owner="pack-vmm-op", stop_condition="stop on budget",
        )
        self.assertTrue(m_vmm["ok"])
        self.assertFalse(m_vmm["turnkey_tested"])
        self.assertEqual(m_vmm["capability_maturity"], RHL.CUSTOM_VMM_MATURITY)
        kinds_p = [s["kind"] for s in m_vmm["stages"]]
        want_defaults = ["lease", "checkpoint", "preflight", "upload", "load", "observe", "unload", "checkpoint_restore", "lease_release"]
        self.assertEqual(len(kinds_p), 9)
        self.assertEqual(kinds_p, want_defaults)
        self.assertEqual([s["order"] for s in m_vmm["stages"]], list(range(1, 10)))
        self.assertTrue(m_vmm["stages"][-1]["in_finally"])
        self.assertIn("re_memory.py", m_vmm["finally_list"][-1])
        self.assertIn("release", m_vmm["finally_list"][-1].lower())
        self.assertEqual(m_vmm["vmm_artifact"]["sha256"], hashlib.sha256(raw_b).hexdigest())

    def test_06_baseline_custom_vmm_validator_metachar_refusals(self) -> None:
        adir = self.attempt_tempdir()
        apath = adir / "mini.sys"
        apath.write_bytes(b"MZ" + b"\x55" * 2048)
        common_vmm_call = dict(
            vm_name="BaseVMMRef", checkpoint_name="PackCK2", vmm_artifact=str(apath),
            load_command_template="ld {artifact_guest_path}", unload_command_template="unld",
            lease_owner="op-base", stop_condition="bounded labels",
        )
        for bad_load in ("", "ld {artifact_guest_path}; calc", "ld {artifact_guest_path} && calc", "ld {artifact_guest_path} > dump.txt", "{unapproved_ph}"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_custom_vmm_manifest(**dict(common_vmm_call, load_command_template=bad_load))

    def test_07_refuse_hvix64_python_contract_stays_exit2_and_closed_source(self) -> None:
        for tgt_key in ("microsoft_hvix64_source_modification", "in_guest_hooking_hvix64_directly"):
            ref_obj_px = RHL.build_hvix64_refusal(tgt_key, "both")
            self.assertFalse(ref_obj_px["ok"])
            self.assertTrue(ref_obj_px["refused"])
            self.assertEqual(ref_obj_px["exit_code"], 2)
            self.assertIn("closed-source", ref_obj_px["explanation"])
            self.assertIn("hvix64", ref_obj_px["explanation"])
            self.assertGreaterEqual(len(ref_obj_px["safe_alternatives"]), 3)

    def test_08_refuse_hvix_cli_both_normal_and_deterministic_outputs(self) -> None:
        for bin_label in ("hvix64", "hvax64", "both"):
            ev_r1 = run_tool_cli("refuse-hvix64", "--target", "microsoft_hvix64_source_modification", "--binary", bin_label)
            ev_r2 = run_tool_cli("refuse-hvix64", "--target", "microsoft_hvix64_source_modification", "--binary", bin_label)
            self.assertEqual(ev_r1.returncode, 2)
            self.assertEqual(json.loads(ev_r1.stdout), json.loads(ev_r2.stdout))
            self.assertTrue(json.loads(ev_r1.stdout)["refused"])

    def test_09_validate_command_template_only_allowed_placeholders_and_linked_resolution(self) -> None:
        self.assertEqual(RHL.validate_command_template("{artifact_guest_path}", "load_command_template"), "{artifact_guest_path}")
        rs = RHL.resolve_command_template(r"{guest_dir}\run_tool.exe {artifact_guest_path}", artifact_guest_path=r"C:\lab\pkg_vmm\vmm_pkg.sys", guest_dir=r"C:\lab\pkg_vmm")
        self.assertEqual(rs, r"C:\lab\pkg_vmm\run_tool.exe C:\lab\pkg_vmm\vmm_pkg.sys")
        tick_wrapped = chr(96) + "echo {artifact_guest_path}" + chr(96)
        for passive_bad_tpl in ("{unlisted_brace_key}", "{artifact_guest_path} ; rm -f x", tick_wrapped, "x {artifact_guest_path:bad}"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.validate_command_template(passive_bad_tpl, "load_command_template")

    def test_10_guest_lab_dir_validator_allows_clean_lab_subdirs_and_rejects_root_or_spaces(self) -> None:
        self.assertEqual(RHL.validate_guest_lab_dir(r"D:\lab\fp\pack_case"), r"D:\lab\fp\pack_case")
        self.assertEqual(RHL.validate_guest_lab_dir(r"C:\lab\pack_1"), r"C:\lab\pack_1")
        self.assertEqual(RHL.validate_guest_lab_dir(r"C:\lab\only"), r"C:\lab\only")
        for bad_dir_v in (r"C:\Windows\Temp", r"C:\lab\has spaces\child", r"E:\outside\dir", "relative\\lab\\child", r"C:\lab\bad$var"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.validate_guest_lab_dir(bad_dir_v)

# ==================== p02_fp_plan_parse.py ====================
# Class: fingerprint planner, PS read-only guards, C/kd sources, parser inputs and before/after verifier (14 tests).


class TestFingerprintPlanParseVerifierPort(PackageTestBase):
    def test_01_plan_defaults_maturity_guest_paths_and_key_aliases(self) -> None:
        p_fp = RHL.build_fingerprint_audit_plan(experiment_id="pack_fp_plan_1", vm_name="PackVMDelta")
        self.assertTrue(p_fp["ok"])
        self.assertEqual(p_fp["status"], "pass")
        self.assertEqual(p_fp["maturity_label"], "implemented_offline_verified_planner")
        self.assertEqual(p_fp["guest_output_dir"], r"C:\lab\fingerprints\pack_fp_plan_1")
        self.assertEqual(p_fp["lease_resource"], "vm:PackVMDelta")
        self.assertIn("<ORIGINAL_LEASE_TOKEN>", p_fp["lease"]["release_command_finally"])
        self.assertEqual(p_fp["guest_spoz_powershell_probe_text"], p_fp["guest_powershell_probe_script_text"])

    def test_02_ps_readonly_guards_and_kd_script_exact_msr_list(self) -> None:
        p_12 = RHL.build_fingerprint_audit_plan(experiment_id="ps_readonly_pack", include_msr_kd_probe=True, include_rdtsc_timing_source=True)
        ps_body = p_12["guest_powershell_probe_script_text"]
        lower_ps = ps_body.lower()
        for forbidden_ps_elem in ("set-itemproperty", "new-item", "set-item", "remove-item", "reg add", "reg delete", "bcdedit /set", "sc.exe", "stop-process", "rdmsr"):
            self.assertNotIn(forbidden_ps_elem, lower_ps)
        content_lns = [ln_s for ln_s in ps_body.splitlines() if ln_s.strip().startswith("Set-Content")]
        self.assertEqual(len(content_lns), 1)
        self.assertIn("$ResultFilePath", content_lns[0])
        self.assertIn("MRED_FP_JSON:", ps_body)
        kd_txt_lns = p_12["kd_readonly_msr_probe_script_text"].strip().splitlines()
        self.assertIn("rdmsr 40000000", kd_txt_lns)
        self.assertIn("rdmsr 40000001", kd_txt_lns)
        self.assertIn("rdmsr c0000082", kd_txt_lns)
        self.assertEqual(sum(ln_s.strip().startswith("rdmsr ") for ln_s in kd_txt_lns), 3)

    def test_03_optional_provenance_sources_disabled_flags(self) -> None:
        p_omit = RHL.build_fingerprint_audit_plan(experiment_id="opt_omit_xy", include_rdtsc_timing_source=False, include_msr_kd_probe=False)
        self.assertEqual(p_omit["cpuid_timing_c_source_text"], "")
        self.assertEqual(p_omit["kd_readonly_msr_probe_script_text"], "")
        self.assertEqual(p_omit["guest_cpuid_c_build_and_run_template_text"], "")
        self.assertNotEqual(p_omit["guest_powershell_probe_script_text"], "")

    def test_04_plan_parameter_bounds_flags_and_custom_guest_output_refusals(self) -> None:
        for bad_exp_id in ("", "../out", "space text id", "semi;id"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_fingerprint_audit_plan(experiment_id=bad_exp_id)
        for bad_duration in (0, -3, 61):
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_fingerprint_audit_plan(experiment_id="exp_dur_pack", duration_s=bad_duration)
        with self.assertRaises(RHL.LabPlanError):
            RHL.build_fingerprint_audit_plan(experiment_id="exp_hv_env", hypervisor_environment="qemu_unlabelled_unknown_bad")
        cli_bad_gd = run_tool_cli("plan-fingerprint-audit", "--experiment-id", "fp_dg_req", "--guest-output-dir", r"C:\ProgramData\hvt")
        assert_refused_json_exit2(self, cli_bad_gd, None)
        cli_ok_args = run_tool_cli("plan-fingerprint-audit", "--experiment-id", "cli_fp_port_pack", "--no-rdtsc-source", "--no-kd-msr-probe")
        self.assertEqual(cli_ok_args.returncode, 0, cli_ok_args.stderr)
        self.assertEqual(json.loads(cli_ok_args.stdout)["duration_s"], 10)

    def test_05_c_source_probe_leaves_and_macros_bounded_interpolations(self) -> None:
        src_c_text = RHL.build_cpuid_timing_c_source_text(20, 640)
        self.assertIn("#define MRED_LOOPS 20", src_c_text)
        self.assertIn("#define MRED_INNER 640", src_c_text)
        self.assertIn("__cpuid(", src_c_text)
        self.assertIn("__rdtsc()", src_c_text)
        for hex_leaf in ("0x40000001", "0x40000006", "0x40000009", "0x4000000A"):
            self.assertIn(hex_leaf, src_c_text)
        self.assertNotIn("rdmsr", src_c_text)

    def test_06_tlfs_signature_endian_and_interface_string_constants(self) -> None:
        self.assertEqual(RHL.assemble_vendor_signature(0x7263694D, 0x666F736F, 0x76482074), "Microsoft Hv")
        self.assertEqual(int.to_bytes(0x31237648, 4, "little"), b"Hv#1")
        raw_vendor = b"VMwareVMware"
        self.assertEqual(len(raw_vendor), 12)
        self.assertEqual(RHL.assemble_vendor_signature(int.from_bytes(raw_vendor[0:4], "little"), int.from_bytes(raw_vendor[4:8], "little"), int.from_bytes(raw_vendor[8:12], "little")), "VMwareVMware")

    def test_07_parser_accepts_dict_raw_json_noisy_sentinel_and_bom_files_equal(self) -> None:
        tmp_boms = self.attempt_tempdir()
        pdata = hypervisor_looking_strings_probe()
        pdata["cpuid_c_probe"] = build_c_probe_payload()
        raw_compact = json.dumps(pdata, separators=(",", ":"))
        noisy_wrap = f"outer header\nmetadata captured count=1\nMRED_FP_JSON:{raw_compact}\nMRED_FP_PROBE_COMPLETE\nouter trailer\n"
        p_utf8 = tmp_boms / "probe_cap_utf8.json"
        p_utf16 = tmp_boms / "probe_cap_utf16.json"
        p_utf8.write_bytes(b"\xef\xbb\xbf" + raw_compact.encode("utf-8"))
        p_utf16.write_bytes(raw_compact.encode("utf-16"))

        p1 = RHL.parse_fingerprint_probe_output(pdata)
        p2 = RHL.parse_fingerprint_probe_output(raw_compact)
        p3 = RHL.parse_fingerprint_probe_output(noisy_wrap)
        self.assertEqual(p1["marker_hits_by_category"], p2["marker_hits_by_category"])
        self.assertEqual(p1["marker_hits_by_category"], p3["marker_hits_by_category"])
        self.assertEqual(p1["cpuid"]["vendor_signature_12_recomputed_from_regs"], "Microsoft Hv")
        for raw_f in (p_utf8.read_text(encoding="utf-8-sig"), p_utf16.read_text(encoding="utf-16")):
            pf_norm = RHL.parse_fingerprint_probe_output(raw_f)
            self.assertEqual(pf_norm["cpuid"]["interface_ascii4"], "Hv#1")
            self.assertEqual(pf_norm["marker_hits_by_category"], p1["marker_hits_by_category"])

    def test_08_parse_conflicting_two_sentinel_markup_nonprobe_and_malformed_refuse_exact(self) -> None:
        o_first = clean_style_probe_dict("FirstCorp", "OneModel")
        i_other = clean_style_probe_dict("OtherCo", "OtherModel")
        t_disagree = f"MRED_FP_JSON:{json.dumps(o_first)}\nnoise line\nMRED_FP_JSON:{json.dumps(i_other)}"
        with self.assertRaises(RHL.LabPlanError) as cm_dis:
            RHL.parse_fingerprint_probe_output(t_disagree)
        self.assertEqual(cm_dis.exception.reason, "ambiguous_multiple_distinct_probe_json_payloads")
        t_dupe_same = f"MRED_FP_JSON:{json.dumps(o_first)}\nMRED_FP_JSON:{json.dumps(o_first)}"
        self.assertEqual(RHL.parse_fingerprint_probe_output(t_dupe_same)["source_meta"]["marker_line_count"], 2)
        for bad_obj_input in ({"no_probe_keys": True}, {}, {"probe_schema": "lonelypress"}):
            with self.assertRaises(RHL.LabPlanError) as cm_np:
                RHL.parse_fingerprint_probe_output(bad_obj_input)
            self.assertEqual(cm_np.exception.reason, "unrecognized_fingerprint_fixture_schema")
        for bad_txt_input in ("not a json line at all", "{broken: 1", "MRED_FP_JSON:{bad json"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.parse_fingerprint_probe_output(bad_txt_input)

    def test_09_single_element_unwrapped_powershell_json_shapes_preserved_and_u32_guarded(self) -> None:
        d_basis = clean_style_probe_dict("VMware, Inc.", "VMware Virtual Machine (Guest)")
        u_single = dict(d_basis)
        u_single["bios_info"] = d_basis["bios_info"][0]
        u_single["baseboard_info"] = d_basis["baseboard_info"][0]
        u_single["disk_models"] = d_basis["disk_models"][0]
        u_single["nic_adapter_strings"] = d_basis["nic_adapter_strings"][0]
        u_single["gpu_adapter_strings"] = d_basis["gpu_adapter_strings"][0]
        u_single["pnp_device_ids"] = d_basis["pnp_device_ids"][0]
        self.assertEqual(RHL.parse_fingerprint_probe_output(u_single)["marker_hits_by_category"], RHL.parse_fingerprint_probe_output(d_basis)["marker_hits_by_category"])
        self.assertEqual(RHL.parse_u32_reg("0x31237648", "port_u"), 0x31237648)
        self.assertEqual(RHL.parse_u32_reg(2048, "port_int_u"), 2048)
        for wrong_u_in in ("0xZZZZ", "-10", True, "abcd"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.parse_u32_reg(wrong_u_in, "port_invalid_u")

    def test_10_vendor_only_spoofed_remmarkers_surfaced_Hv1_and_extended_leaves_before_after(self) -> None:
        pre_b_data = make_lookalike_clean_microsoft_hv()
        before_p = pre_b_data
        after_fake_lower_bit = clean_style_probe_dict("Generic BareMetal Vendor", "WorkStation Tower Z", False)
        after_fake_lower_bit["cpuid_c_probe"] = build_c_probe_payload(vendor12=b"GenuineIntel", interface4=b"Hv#1", hyper_bit_val=1, extended_nonzero_fill=True)
        rep_vendor_only = RHL.verify_fingerprint_before_after(before=before_p, after=after_fake_lower_bit)
        self.assertTrue(rep_vendor_only["ok"])
        self.assertEqual(rep_vendor_only["status"], "pass")
        self.assertEqual(rep_vendor_only["delta"]["cpuid_vendor_before"], "Microsoft Hv")
        self.assertEqual(rep_vendor_only["delta"]["cpuid_vendor_after"], "GenuineIntel")
        self.assertFalse(rep_vendor_only["delta"]["cpuid_interface_changed"])
        self.assertEqual(rep_vendor_only["before_summary"]["cpuid_interface_ascii"], "Hv#1")
        self.assertEqual(rep_vendor_only["after_summary"]["cpuid_interface_ascii"], "Hv#1")
        self.assertTrue(rep_vendor_only["after_summary"]["nonzero_extended_leaf_count"] > 0)
        self.assertIn("hv_interface_signature_Hv1_0x40000001_still_present", rep_vendor_only["delta"]["incomplete_masking_indicators_after"])
        self.assertEqual(rep_vendor_only["environment_fingerprint_assessment_label"], "vendor_string_changed_but_interface_or_other_cues_remain")
        # Also vendor spoof while flipping bit to 0: interface leak + extended leaves still observed明确:
        after_fake_bit_zero = clean_style_probe_dict("Generic BareMetal Vendor", "WorkStation Tower Z", False)
        after_fake_bit_zero["cpuid_c_probe"] = build_c_probe_payload(vendor12=b"GenuineIntel", interface4=b"Hv#1", hyper_bit_val=0, extended_nonzero_fill=True)
        rep_bit_zero = RHL.verify_fingerprint_before_after(before=before_p, after=after_fake_bit_zero)
        self.assertIn("hv_interface_signature_Hv1_0x40000001_still_present", rep_bit_zero["delta"]["incomplete_masking_indicators_after"])
        self.assertEqual(rep_bit_zero["environment_fingerprint_assessment_label"], "vendor_string_changed_but_interface_or_other_cues_remain")

    def test_11_cim_vs_cpuid_source_labels_not_conflated_asymmetric_sources_warn(self) -> None:
        cim_only_side = clean_style_probe_dict("Hyper V Host Label", " Windows Virtual Machine ", True)
        cim_only_side["platform_identity"]["HypervisorPresent"] = True
        cim_only_side["cpuid_c_probe"] = None
        r_cim = RHL.verify_fingerprint_before_after(before=cim_only_side, after=cim_only_side)
        bs_cim = r_cim["before_summary"]
        self.assertIsNone(bs_cim["cpuid_hypervisor_bit"])
        self.assertTrue(bs_cim["win32_computersystem_hypervisor_present_bool"])
        self.assertEqual(bs_cim["hypervisor_bit_evidence_source"], "cim_win32_computersystem_if_present")
        enriched_c = dict(cim_only_side)
        enriched_c["cpuid_c_probe"] = build_c_probe_payload()
        r_mix = RHL.verify_fingerprint_before_after(before=cim_only_side, after=enriched_c)
        self.assertEqual(r_mix["after_summary"]["hypervisor_bit_evidence_source"], "cpuid_leaf1_ecx31")
        self.assertTrue(r_mix["before_after_evidence_reconciliation"]["comparable_sources_asymmetric_flag"])
        self.assertIn("asymmetric_telemetry_sources_different_in_before_vs_after", r_mix["before_after_evidence_reconciliation"]["comparability_warning"])

    def test_12_kd_msr_parser_format_variants_faults_unobserved_partial_and_bad_input(self) -> None:
        txt_kd_good_fault = "\n".join([
            ".echo MRED_KD_MSR_PROBE_BEGIN", "kd> rdmsr 40000000",
            "msr[0x40000000] = 0x000000007372656c", "kd> rdmsr 40000001",
            "Unable to read MSR 40000001 (#GP fault)", "kd> rdmsr c0000082",
            "0xc0000082: 0x00007fff80001122",
        ])
        r_kd = RHL.parse_kd_msr_observations(txt_kd_good_fault)
        self.assertEqual(r_kd["per_msr"]["40000000"]["status"], "value_observed")
        self.assertEqual(r_kd["per_msr"]["40000000"]["value_uint64"], int("7372656c", 16))
        self.assertEqual(r_kd["per_msr"]["40000001"]["status"], "read_fault_or_refused_unproven_value")
        self.assertIsNone(r_kd["per_msr"]["40000001"]["value_uint64"])
        self.assertEqual(r_kd["per_msr"]["c0000082"]["value_uint64"], 0x7FFF80001122)

        r_absent = RHL.parse_kd_msr_observations("kd session with normal output only, no msr commands at all\n")
        self.assertEqual(set(r_absent["per_msr"].keys()), {"40000000", "40000001", "c0000082"})
        for msr_k in ("40000000", "40000001", "c0000082"):
            self.assertEqual(r_absent["per_msr"][msr_k]["status"], "unobserved_not_in_trace")
            self.assertIsNone(r_absent["per_msr"][msr_k]["value_uint64"])

        r_partial_unparsed = RHL.parse_kd_msr_observations("kd> rdmsr 40000000\nunusual text field hex? nope numeric missing\n")
        self.assertEqual(r_partial_unparsed["per_msr"]["40000000"]["status"], "unparsed_ambiguous_segment")
        self.assertIsNone(r_partial_unparsed["per_msr"]["40000000"]["value_uint64"])

        garbage_strings_list = ["\x00\xff乱码!\x99%$@", "@@@###***\n---===\n", "X" * 20000]
        for g_s in garbage_strings_list:
            r_trash = RHL.parse_kd_msr_observations(g_s)
            self.assertEqual(r_trash["counts_by_status"]["unobserved_not_in_trace"], 3)
            self.assertEqual(r_trash["per_msr"]["40000000"]["value_uint64"], None)

    def test_13_verify_cli_from_temp_cwd_error_exit_json_and_optional_file_inputs(self) -> None:
        t_dir_pair = self.attempt_tempdir()
        fb = t_dir_pair / "before_file_pack.json"
        fa = t_dir_pair / "after_file_pack.json"
        db_json = clean_style_probe_dict("VMware", "Virtual Machine", True)
        db_json["cpuid_c_probe"] = build_c_probe_payload()
        da_json = clean_style_probe_dict("Dell Inc.", "PowerEdge Edge T440", False)
        fb.write_text(json.dumps(db_json), encoding="utf-8")
        fa.write_text(json.dumps(da_json), encoding="utf-8")
        res_cli_v = run_tool_cli("verify-fingerprint", "--before", str(fb), "--after", str(fa))
        self.assertEqual(res_cli_v.returncode, 0, res_cli_v.stderr)
        j_v = json.loads(res_cli_v.stdout)
        self.assertEqual(j_v["status"], "pass")
        self.assertTrue(j_v["ok"])
        self.assertIn("parse_warnings", json.dumps(j_v["before_normalized_meta"]))

        garbage_before = t_dir_pair / "garbage_before_input.txt"
        garbage_before.write_text("garbage nonprobe text $$$ | not a JSON", encoding="utf-8")
        out_never_made = t_dir_pair / "verify_never_write_on_error.json"
        rv_err = run_tool_cli("verify-fingerprint", "--before", str(garbage_before), "--after", str(fa), "--out", str(out_never_made))
        self.assertEqual(rv_err.returncode, 2, rv_err.stdout + rv_err.stderr)
        self.assertNotIn("Traceback", rv_err.stderr)
        self.assertEqual(json.loads(rv_err.stdout)["status"], "error")
        self.assertFalse(out_never_made.exists())

    def test_14_reduction_metrics_and_privacy_maturity_caveats_in_verifier_report(self) -> None:
        before_heavy = hypervisor_looking_strings_probe()
        before_heavy["cpuid_c_probe"] = build_c_probe_payload()
        after_clean = clean_style_probe_dict("Contoso Hardware Corp", "Contoso Workstation W1", False)
        after_clean["cpuid_c_probe"] = build_c_probe_payload(vendor12=b"GenuineIntel", interface4=b"....", hyper_bit_val=0, extended_nonzero_fill=False)
        rv_im = RHL.verify_fingerprint_before_after(before=before_heavy, after=after_clean)
        self.assertLess(rv_im["after_summary"]["marker_hit_total"], rv_im["before_summary"]["marker_hit_total"])
        self.assertEqual(rv_im["marker_hit_total_before"], sum(rv_im["marker_hits_by_category_before"].values()))
        self.assertEqual(rv_im["marker_hit_total_after"], sum(rv_im["marker_hits_by_category_after"].values()))
        self.assertEqual(len(rv_im["caveats"]), 4)
        c_blob_low = " ".join(rv_im["caveats"]).lower()
        self.assertIn("100% transparency", c_blob_low)
        self.assertNotIn("undetectable", json.dumps(rv_im).lower())


def make_lookalike_clean_microsoft_hv() -> dict[str, Any]:
    b_lab = clean_style_probe_dict("Microsoft Corporation", "Virtual Machine", True)
    b_lab["bios_registry"] = {"SystemManufacturer": " Microsoft Corporation".strip(), "SystemProductName": " Virtual Machine".strip(), "BIOSVendor": "Microsoft Corporation", "BIOSVersion": "Hyper-V Release"}
    b_lab["cpuid_c_probe"] = build_c_probe_payload(vendor12=b"Microsoft Hv", interface4=b"Hv#1", hyper_bit_val=1, extended_nonzero_fill=True)
    return b_lab

# ==================== p03_vmx.py ====================
# Class: VMware .vmx fingerprint configuration string planner contracts (8 tests).


class TestVMwareVMXPlanContracts(PackageTestBase):
    def test_01_minimal_profile_lines_key_equals_quote_value_and_maturity(self) -> None:
        p_min_vx = RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor", vm_name="VMXPackVM-A")
        self.assertTrue(p_min_vx["ok"])
        self.assertEqual(p_min_vx["status"], "pass")
        self.assertTrue(p_min_vx["dry_run_only"])
        self.assertEqual(p_min_vx["maturity_label"], "implemented_offline_verified_planner")
        self.assertEqual(p_min_vx["vmx_lines_to_apply"], ['hypervisor.cpuid.v0 = "FALSE"'])
        self.assertEqual(p_min_vx["vmx_lines_text"], 'hypervisor.cpuid.v0 = "FALSE"\n')
        for st_d in p_min_vx["settings"]:
            self.assertEqual(st_d["line"], f'{st_d["key"]} = "{st_d["value"]}"')
            self.assertNotIn('"', st_d["value"])

    def test_02_reflect_host_profile_plus_custom_pairs_dedup_and_origin(self) -> None:
        p_rh = RHL.build_vmware_vmx_fp_plan(
            profile="reflect_host_smbios_plus_cpuid_vendor", vm_name="VMXPackVM-B",
            vmx_options=["bios.vendor=Phoenix BIOS Co", "smbios.test.label=OEM Desk-1", "bios.vendor=Phoenix BIOS Co"],
        )
        expected_lines = [
            'SMBIOS.reflectHost = "TRUE"',
            'hypervisor.cpuid.v0 = "FALSE"',
            'bios.vendor = "Phoenix BIOS Co"',
            'smbios.test.label = "OEM Desk-1"',
        ]
        self.assertEqual(p_rh["vmx_lines_to_apply"], expected_lines)
        self.assertEqual(p_rh["settings"][:2][0]["origin"], "preset")
        self.assertEqual(p_rh["settings"][2]["origin"], "custom_pair")
        self.assertIn("user_supplied_vmx_key_flag_no_research_assumption", p_rh["settings"][2]["origin_note"])

    def test_03_custom_option_values_reject_quotes_newline_backslashes_and_shell_tokens(self) -> None:
        Should_inject_values = [
            'unhold"tInject', "line\nbreakInside", "single'quoteEnd", "backslash\\InsidePath",
            "dollar$Growing", "$(expressionToken)", "ampersand&Join", "semicol;colon", "new\rchar",
            "back`tickExpr", "pipe|branch", "", "   ",
        ]
        for bad_str_v in Should_inject_values:
            with self.subTest(val=repr(bad_str_v)), self.assertRaises(RHL.LabPlanError):
                RHL.build_vmware_vmx_fp_plan(vmx_options=["bios.vendor=" + bad_str_v])
        for bad_key_k in ("bad key", "quote\"key", "dash-key", "brace{key}"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_vmware_vmx_fp_plan(vmx_options=[bad_key_k + "=SafeVal1"])

    def test_04_cli_quote_or_newline_injection_writes_no_partial_json_out(self) -> None:
        scratch_vm = self.attempt_tempdir()
        out_candidate = scratch_vm / "do_not_write_refused_vmx.json"
        payload_badly = ['bios.vendor=Bad"quote', "bios.vendor=Break\nLine", "bios.vendor=$env:EVAL", "bios.vendor=Bad\\Path"][0]
        for payload_try_v in ('bios.vendor=Bad"quote', "bios.vendor=Break\nLine", "bios.vendor=$env:TEST_VAR", "bios.vendor=Bad\\Verify"):
            oc_target = scratch_vm / ("ref_" + hashlib.sha256(payload_try_v.encode("utf-8")).hexdigest()[:8] + ".json")
            self.assertFalse(oc_target.exists())
            cli_move = run_tool_cli("plan-vmware-vmx-fp", "--vmx-option", payload_try_v, "--out", str(oc_target))
            assert_refused_json_exit2(self, cli_move, None, oc_target)
        self.assertNotEqual(payload_badly, "unused")

    def test_05_conflicting_override_refused_and_identical_override_deduped(self) -> None:
        with self.assertRaises(RHL.LabPlanError) as cm_vx_conf:
            RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor", vmx_options=["hypervisor.cpuid.v0=TRUE"])
        self.assertEqual(cm_vx_conf.exception.reason, "incompatible_vmx_override_conflict")
        p_dedup = RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor", vmx_options=["hypervisor.cpuid.v0=FALSE"])
        self.assertEqual(p_dedup["vmx_lines_to_apply"], ['hypervisor.cpuid.v0 = "FALSE"'])

    def test_06_workflow_lease_ids_restore_and_release_order_with_finally(self) -> None:
        vpl = RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor", vm_name="VmxFlowOrder")
        flow_rows = vpl["ordered_workflow"]
        self.assertEqual([row["step"] for row in flow_rows], list(range(len(flow_rows))))
        last_step_d = flow_rows[-1]
        self.assertEqual(last_step_d["id"], "7.release_lease_in_finally")
        self.assertTrue(last_step_d["in_finally"])
        self.assertTrue(last_step_d.get("is_last", True))
        self.assertIn("re_memory.py", last_step_d["command_or_note"])
        self.assertIn("<ORIGINAL_LEASE_TOKEN>", last_step_d["command_or_note"])
        rel_ib = next(i for i, r_w in enumerate(flow_rows) if r_w["id"].endswith("release_lease_in_finally"))
        rest_ib = next(i for i, r_x in enumerate(flow_rows) if r_x["id"].startswith("6.rollback_restore_prior_vmx_filepath") or r_x["id"] == "6.rollback_restore_prior_vmx_contents_by_sha256")
        probe_ib = next(i for i, r_y in enumerate(flow_rows) if r_y["id"].startswith("5.bounded_probe_run"))
        self.assertLess(probe_ib, rest_ib)
        self.assertLess(rest_ib, rel_ib)

        rb_list = vpl["rollback_steps"]
        self.assertIn("finally", rb_list[-1].lower())
        self.assertIn("release", rb_list[-1].lower())
        self.assertIn("re_memory.py", rb_list[-1])

    def test_07_original_vmx_optional_file_sha_pin_vs_none_vs_absent_refusal(self) -> None:
        vx_default_none = RHL.build_vmware_vmx_fp_plan(vm_name="NoVmxPinV")
        self.assertIsNone(vx_default_none["original_vmx_sha256"])
        self.assertIsInstance(vx_default_none["warnings"], list)
        self.assertTrue(len(vx_default_none["warnings"]) > 0)

        t_vx = self.attempt_tempdir()
        vmx_file_m = t_vx / "hash_me_test.vmx"
        v_bytes = b'guestOS = "win11-64"\r\nmemsize = "16384"\r\n'
        vmx_file_m.write_bytes(v_bytes)
        vv_hash = RHL.build_vmware_vmx_fp_plan(vmx_file_host_path=str(vmx_file_m))
        self.assertEqual(vv_hash["original_vmx_sha256"], hashlib.sha256(v_bytes).hexdigest())
        self.assertEqual(vv_hash["original_vmx_size_bytes"], len(v_bytes))

        with self.assertRaises(RHL.LabPlanError):
            RHL.build_vmware_vmx_fp_plan(vmx_file_host_path=str(t_vx / "does_not_exist_for_vmx.vmx"))
        cli_vx_miss = run_tool_cli("plan-vmware-vmx-fp", "--vmx-file-host-path", str(t_vx / "never_exist.vmx"))
        assert_refused_json_exit2(self, cli_vx_miss, "vmx_file_host_path_missing", None)

    def test_08_profile_and_checkpoint_validation_and_cli_out_atomic_success(self) -> None:
        with self.assertRaises(RHL.LabPlanError):
            RHL.build_vmware_vmx_fp_plan(profile="non_real_vmx_feature_profile")
        with self.assertRaises(RHL.LabPlanError):
            RHL.build_vmware_vmx_fp_plan(original_checkpoint_name=" contain spaces bad ")
        act_dir_t = self.attempt_tempdir()
        vmx_out_path = act_dir_t / "clean_vmx_manifest_out.json"
        r_ok_vx = run_tool_cli("plan-vmware-vmx-fp", "--vm-name", "CleanVmxVM", "--profile", "hide_vmx_cpuid_vendor", "--checkpoint-name", "PreVmxNoSpaces1", "--out", str(vmx_out_path))
        self.assertEqual(r_ok_vx.returncode, 0, r_ok_vx.stderr)
        self.assertEqual(json.loads(r_ok_vx.stdout), json.loads(vmx_out_path.read_text(encoding="utf-8")))

# ==================== p04_vmm_base.py ====================
# Class: custom VMM card SHA/provenance, git metadata file reads, toolchains and template gating (10 tests).


class TestVMMCardProvenanceTemplates(PackageTestBase):
    def build_fixture_files(self) -> tuple[Path, list[Path]]:
        base_t = self.attempt_tempdir()
        patch_p = base_t / "research_hv_fix.patch"
        patch_p.write_text(CANONICAL_PATCH_TEXT_PORTABLE, encoding="utf-8")
        d_one = base_t / "out_sys"
        d_two = base_t / "out_efi"
        d_one.mkdir()
        d_two.mkdir()
        a_sys = d_one / "custom_vm_hv.sys"
        a_efi = d_two / "custom_boot_ve.efi"
        a_sys.write_bytes(b"MZ" + b"\x3c" * 8192)
        a_efi.write_bytes(b"MZ" + b"\x5e" * 1500)
        return patch_p, [a_sys, a_efi]

    def base_keyword_plan_input(self, patch_p: Path, art_list: list[Path] | None = None) -> dict[str, Any]:
        return dict(
            experiment_id="portvmm01",
            vm_name="VMMPortableLab-1",
            source_commit_sha="0123456789abcdef0123456789abcdef01234567",
            patch_file_host_path=str(patch_p),
            expected_artifacts_host_paths=[str(a) for a in art_list] if art_list is not None else [],
            load_command_template=r"{guest_dir}\driverctl_run.exe --start {artifact_guest_path}",
            unload_command_template=r"{guest_dir}\driverctl_run.exe --stop {artifact_guest_path}",
            lease_owner="pack-vmm-card-op",
            stop_condition="bounded pack observation timer reached label only",
        )

    def test_01_patch_sha256_and_bypass_online_stream_summary_counts_exact(self) -> None:
        pf, arts = self.build_fixture_files()
        c_res = RHL.build_vmm_source_card_plan(**self.base_keyword_plan_input(pf, arts))
        self.assertTrue(c_res["ok"])
        self.assertEqual(c_res["status"], "pass")
        self.assertEqual(c_res["patch_sha256"], hashlib.sha256(pf.read_bytes()).hexdigest())
        self.assertEqual(c_res["patch_size_bytes"], pf.stat().st_size)
        self.assertEqual(c_res["patch_sha256"], c_res["patch_provenance"]["patch_sha256"])
        pst_s = c_res["patch_stream_summary"]
        self.assertEqual(pst_s["lines_total"], 14)
        self.assertEqual(pst_s["git_diff_file_header_lines"], 2)
        self.assertEqual(pst_s["unified_hunk_header_lines"], 2)
        self.assertEqual(pst_s["added_lines"], 3)
        self.assertEqual(pst_s["removed_lines"], 2)
        self.assertEqual(pst_s["touched_paths_unique_first32"], ["src/vmm.c", "src/aux.c"])

    def test_02_artifact_hashes_exact_and_guest_destinations_separate(self) -> None:
        pf, arts = self.build_fixture_files()
        c_art = RHL.build_vmm_source_card_plan(**self.base_keyword_plan_input(pf, arts))
        self.assertEqual(len(c_art["artifacts_expected_and_hashed"]), 2)
        seen_dest_paths: set[str] = set()
        for art_rec in c_art["artifacts_expected_and_hashed"]:
            host_path_art = Path(art_rec["host_artifact_path"])
            raw_data_art = host_path_art.read_bytes()
            self.assertEqual(art_rec["sha256"], hashlib.sha256(raw_data_art).hexdigest())
            self.assertEqual(art_rec["size_bytes"], len(raw_data_art))
            self.assertIn(c_art["guest_stage_dir"], art_rec["intended_guest_destination"])
            seen_dest_paths.add(art_rec["intended_guest_destination"])
        self.assertEqual(len(seen_dest_paths), 2)
        self.assertIn("verify_in_guest_before_load", c_art["upload_hash_manifest_status"])

    def test_03_full40_hex_commit_sha_enforced_and_cli_exit_two_structured(self) -> None:
        pf, arts = self.build_fixture_files()
        bkw = self.base_keyword_plan_input(pf, arts)
        for bad_sha_in in ("abc1234", "a" * 39, "a" * 41, "w" * 40):
            with self.assertRaises(RHL.LabPlanError) as cm_sha:
                RHL.build_vmm_source_card_plan(**dict(bkw, source_commit_sha=bad_sha_in))
            self.assertEqual(cm_sha.exception.reason, "require_full_40_hex_commit_sha")
        cli_40 = run_tool_cli(
            "plan-vmm-source-card", "--experiment-id", "c40cli", "--vm-name", "C40VM",
            "--source-commit-sha", "ab12", "--patch-file-host-path", str(pf),
        )
        assert_refused_json_exit2(self, cli_40, "require_full_40_hex_commit_sha")
        upper_ok = RHL.build_vmm_source_card_plan(**dict(bkw, source_commit_sha="ABCDEF0123456789ABCDEF0123456789ABCDEF01"))
        self.assertEqual(upper_ok["source_provenance"]["source_commit_sha_40_normalized"], "abcdef0123456789abcdef0123456789abcdef01")

    def test_04_patch_missing_empty_and_oversize_64mib_refused_and_no_partial_file(self) -> None:
        pf, _ = self.build_fixture_files()
        t_dir_p = pf.parent
        e_empty = t_dir_p / "zero_bytes.patch"
        e_empty.write_bytes(b"")
        big_pf_cap = t_dir_p / "oversize_greater_than_64m.patch"
        with open(big_pf_cap, "wb") as fh_sp:
            fh_sp.seek(64 * 1024 * 1024)
            fh_sp.write(b"z")
        self.assertEqual(big_pf_cap.stat().st_size, 64 * 1024 * 1024 + 1)
        for bad_pth in (str(t_dir_p / "missing_originally_patch.diff"), str(e_empty), str(big_pf_cap)):
            with self.assertRaises(RHL.LabPlanError) as cm_p:
                RHL.build_vmm_source_card_plan(**self.base_keyword_plan_input(Path(bad_pth), []))
            self.assertEqual(cm_p.exception.reason, "patch_file_too_large_or_missing_or_empty")
            out_p_bad = t_dir_p / ("refused_p_" + hashlib.md5(bad_pth.encode()).hexdigest()[:8] + ".json")
            cli_p_bad_r = run_tool_cli(
                "plan-vmm-source-card", "--experiment-id", "pf_size_chk", "--vm-name", "PfMV",
                "--source-commit-sha", "a" * 40, "--patch-file-host-path", bad_pth, "--out", str(out_p_bad),
            )
            assert_refused_json_exit2(self, cli_p_bad_r, "patch_file_too_large_or_missing_or_empty", out_p_bad)

    def test_05_duplicate_guest_artifact_basename_collision_refused(self) -> None:
        pf, arts = self.build_fixture_files()
        twin_folder = pf.parent / "second_build_same_name"
        twin_folder.mkdir()
        a_fork_twin = twin_folder / arts[0].name
        a_fork_twin.write_bytes(b"different_binary_bytes_same_basename")
        with self.assertRaises(RHL.LabPlanError) as cm_dup_name:
            RHL.build_vmm_source_card_plan(**self.base_keyword_plan_input(pf, [arts[0], a_fork_twin]))
        self.assertEqual(cm_dup_name.exception.reason, "duplicate_artifact_basename")

    def test_06_four_toolchain_plans_dry_run_only_strings_and_references(self) -> None:
        pf, arts = self.build_fixture_files()
        bkw_t = self.base_keyword_plan_input(pf, arts)
        for tc_name in ("msvc_wdk", "cmake_msvc_vmm", "edk2_uefi_boot_flow", "qemu_kvm_source_stack"):
            cr_t = RHL.build_vmm_source_card_plan(**dict(bkw_t, vmm_toolchain=tc_name, build_jobs=2))
            self.assertTrue(cr_t["dry_run_only"] is True)
            self.assertTrue(cr_t["module_executes_nothing"] is True)
            self.assertEqual(cr_t["toolchain"], tc_name)
            self.assertTrue(cr_t["build_command_plan"])
            self.assertTrue(cr_t["build_command_plan"]["strings_are_manual_dry_run_descriptors_only"])
            blob_str = json.dumps(cr_t["build_command_plan"])
            if tc_name == "msvc_wdk":
                self.assertIn("msbuild.exe", blob_str)
            elif tc_name == "cmake_msvc_vmm":
                self.assertIn("cmake", blob_str)
            elif tc_name == "edk2_uefi_boot_flow":
                self.assertIn("UEFI", json.dumps(cr_t))
                self.assertIn("Secure Boot", blob_str)
            else:
                self.assertIn("--enable-kvm", blob_str)
                self.assertIn("https://docs.kernel.org/virt/kvm/index.html", cr_t["toolchain_references_http200_verified_public_urls"])

    def test_07_load_unload_templates_require_both_paired_and_bind_hash_artifact(self) -> None:
        pf, arts = self.build_fixture_files()
        clean_kw = self.base_keyword_plan_input(pf, arts)
        for omit_field in ("load_command_template", "unload_command_template"):
            w_dd = dict(clean_kw)
            w_dd[omit_field] = None
            with self.assertRaises(RHL.LabPlanError) as cm_rp:
                RHL.build_vmm_source_card_plan(**w_dd)
            self.assertEqual(cm_rp.exception.reason, "incomplete_load_unload_template_pair")

        for missing_art_tok in ("echo --load-only", r"{guest_dir}\run_all.exe --start --no-binding"):
            with self.assertRaises(RHL.LabPlanError) as cm_tok:
                RHL.build_vmm_source_card_plan(**dict(clean_kw, load_command_template=missing_art_tok))
            self.assertEqual(cm_tok.exception.reason, "load_template_missing_artifact_substitution_token")
        full_ok_pair = RHL.build_vmm_source_card_plan(**clean_kw)
        self.assertTrue(full_ok_pair["load_command_template_requested_and_validated"])
        self.assertIsInstance(full_ok_pair["resolved_load_command"], str)
        self.assertIn("{", full_ok_pair["load_command_template"])

    def test_08_metachar_templates_refused_by_validator_direct_and_in_card(self) -> None:
        pf, arts = self.build_fixture_files()
        clean_tkw = self.base_keyword_plan_input(pf, arts)
        good_u = clean_tkw["unload_command_template"]
        tick_token = chr(96) + "whoami" + chr(96)
        bad_t_list = [
            "{artifact_guest_path} $(id)", "{artifact_guest_path} $PWN", tick_token + " {artifact_guest_path}",
            "{artifact_guest_path} ; rm -rf tmp", r"x & rm {artifact_guest_path}",
        ]
        for bad_template_too in bad_t_list:
            with self.assertRaises(RHL.LabPlanError):
                RHL.validate_command_template(bad_template_too, "load_command_template")
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_vmm_source_card_plan(**dict(clean_tkw, load_command_template=bad_template_too, unload_command_template=good_u))

    def test_09_local_git_head_loose_packed_detached_reads_without_git_cli(self) -> None:
        pf, _a = self.build_fixture_files()
        commit_v = "a" * 40
        root_git = pf.parent / "work_tree_git_test"
        (root_git / ".git" / "refs" / "heads").mkdir(parents=True)
        (root_git / ".git" / "HEAD").write_text("ref: refs/heads/work\n", encoding="ascii")
        (root_git / ".git" / "refs" / "heads" / "work").write_text(commit_v + "\n", encoding="ascii")
        kw_src = self.base_keyword_plan_input(pf, None)
        kw_src["source_repo_host_path"] = str(root_git)
        kw_src["source_commit_sha"] = commit_v
        r_mat = RHL.build_vmm_source_card_plan(**kw_src)
        self.assertEqual(r_mat["source_provenance"]["git_head_check"]["head_kind"], "branch_ref")
        self.assertEqual(r_mat["source_provenance"]["head_vs_commit_state"], "match")

        packed_git_parent = pf.parent / "packed_only_tree"
        (packed_git_parent / ".git").mkdir(parents=True)
        (packed_git_parent / ".git" / "HEAD").write_text("ref: refs/heads/pk\n", encoding="utf-8")
        (packed_git_parent / ".git" / "packed-refs").write_text(
            "# packed refs\n" + commit_v + " refs/heads/pk\n", encoding="ascii",
        )
        pr_res = RHL.build_vmm_source_card_plan(**dict(kw_src, source_repo_host_path=str(packed_git_parent)))
        self.assertEqual(pr_res["source_provenance"]["head_vs_commit_state"], "match")
        self.assertIn("packed_refs", pr_res["source_provenance"]["git_head_check"]["head_resolved_evidence_source_label"])

        nongit_source = pf.parent / "plain_src_no_git_folder"
        nongit_source.mkdir()
        c_plain_repo = RHL.build_vmm_source_card_plan(**dict(kw_src, source_repo_host_path=str(nongit_source)))
        self.assertEqual(c_plain_repo["source_provenance"]["head_vs_commit_state"], "no_git_metadata")

    def test_10_card_maturity_source_family_uri_and_runtime_tags(self) -> None:
        pf, _a = self.build_fixture_files()
        b_in = self.base_keyword_plan_input(pf, None)
        b_in["source_repo_uri"] = "https://example.com/open-src/custom-vmm.git"
        c_uri = RHL.build_vmm_source_card_plan(**b_in)
        self.assertEqual(c_uri["source_provenance"]["source_repo_uri"], "https://example.com/open-src/custom-vmm.git")
        self.assertEqual(c_uri["planner_maturity_label"], "implemented_offline_verified_planner")
        self.assertEqual(c_uri["custom_vmm_runtime_maturity_label"], "requires_lab_validation_custom_vmm")
        self.assertEqual(c_uri["maturity_label"], "implemented_offline_verified_planner")
        self.assertEqual(len(c_uri["lifecycle_sequence"]), 12)
        for bad_uri in ("https://example.com/a\nrepo", "https://example.com/rm;whoami"):
            with self.assertRaises(RHL.LabPlanError):
                RHL.build_vmm_source_card_plan(**dict(b_in, source_repo_uri=bad_uri))

# ==================== p05_vmm_sign.py ====================
# Class: test-signing gating, exact lifecycle indices/order, secret metadata & hvix64 refusals (10 tests).


class TestVMMLifecycleAndGatesPort(PackageTestBase):
    def pack_card_kw(self) -> dict[str, Any]:
        t_root = self.attempt_tempdir()
        pf_s = t_root / "lifecycle_p.patch"
        pf_s.write_text(CANONICAL_PATCH_TEXT_PORTABLE, encoding="utf-8")
        art_p = t_root / "lifecycle_payload.sys"
        art_p.write_bytes(b"MZ" + b"\xa3" * 6000)
        return dict(
            experiment_id="lpkgcard0", vm_name="LifecycleVMCardVM", source_commit_sha="f" * 40,
            patch_file_host_path=str(pf_s), expected_artifacts_host_paths=[str(art_p)],
            load_command_template=r"{guest_dir}\tools\vm_card_ctl.exe --bind {artifact_guest_path}",
            unload_command_template=r"{guest_dir}\tools\vm_card_ctl.exe --drop {artifact_guest_path}",
            lease_owner="lpkg-owner-main", case_name="hypervisor-lab",
            stop_condition="STOP-CONDITION-LABEL-DO-NOT-PARSE-IN-SHELL-77",
        )

    def make_card_v(self, **extra_flags: Any) -> dict[str, Any]:
        merged_kw = self.pack_card_kw()
        merged_kw.update(extra_flags)
        return RHL.build_vmm_source_card_plan(**merged_kw)

    def test_01_testsigning_false_never_has_bcdedit_setter_anywhere_serialized(self) -> None:
        for ts_kwargs in (
            {},
            {"enable_testsigning": False},
            {"enable_testsigning": False, "acknowledge_reversible_bcdedit": True, "acknowledge_secureboot_disabled_at_firmware": True},
        ):
            c_false_obj = self.make_card_v(**ts_kwargs)
            j_full_str = json.dumps(c_false_obj)
            self.assertNotIn("bcdedit /set", j_full_str)
            self.assertNotIn("bcdedit.exe /set", j_full_str)
            self.assertEqual(c_false_obj["testsigning_change"]["apply_commands"], [])
            self.assertEqual(c_false_obj["testsigning_change"]["inverse_rollback_commands"], [])
            for preflight_item in c_false_obj["readonly_preflight_checks"]:
                self.assertNotIn("/set", preflight_item["command_text"].lower())
                self.assertTrue(preflight_item["read_only_only"])

    def test_02_testsigning_true_requires_both_acks_exact_reason_on_python_and_cli(self) -> None:
        for flag_pair_miss in (
            {"acknowledge_reversible_bcdedit": True, "acknowledge_secureboot_disabled_at_firmware": False},
            {"acknowledge_reversible_bcdedit": False, "acknowledge_secureboot_disabled_at_firmware": True},
            {"acknowledge_reversible_bcdedit": False, "acknowledge_secureboot_disabled_at_firmware": False},
        ):
            with self.assertRaises(RHL.LabPlanError) as cm_acks:
                self.make_card_v(**dict(flag_pair_miss, enable_testsigning=True))
            self.assertEqual(cm_acks.exception.reason, "enable_testsigning_requires_secureboot_and_bcdedit_acknowledgement")

        kw_p = self.pack_card_kw()
        out_ts_never = Path(kw_p["patch_file_host_path"]).parent / "cli_ts_missing_ack_no_file.json"
        res_ts_c = run_tool_cli(
            "plan-vmm-source-card", "--experiment-id", "tscli2", "--vm-name", "TSCardVM",
            "--source-commit-sha", "e" * 40, "--patch-file-host-path", kw_p["patch_file_host_path"],
            "--enable-testsigning", "--acknowledge-reversible-bcdedit", "--out", str(out_ts_never),
        )
        assert_refused_json_exit2(self, res_ts_c, "enable_testsigning_requires_secureboot_and_bcdedit_acknowledgement", out_ts_never)

    def test_03_testsigning_on_off_exact_strings_and_reboot_secure_boot_caveats(self) -> None:
        c_s = self.make_card_v(
            enable_testsigning=True, acknowledge_reversible_bcdedit=True, acknowledge_secureboot_disabled_at_firmware=True,
        )
        ts_block = c_s["testsigning_change"]
        self.assertEqual(ts_block["apply_commands"], ['bcdedit.exe /set "{current}" testsigning on'])
        self.assertEqual(ts_block["inverse_rollback_commands"], ['bcdedit.exe /set "{current}" testsigning off'])
        self.assertTrue(ts_block["takes_effect_only_after_reboot_for_kernel"])
        self.assertTrue(ts_block["does_not_disable_secure_boot_by_itself"])
        urls_joined = " ".join(ts_block["sources_http200"])
        self.assertIn("the-testsigning-boot-configuration-option", urls_joined)
        self.assertIn("bcdedit--set", urls_joined)
        card_caveat_blob_low = json.dumps(c_s, ensure_ascii=False).lower()
        self.assertTrue("reboot" in card_caveat_blob_low)
        self.assertIn("Secure Boot", json.dumps(c_s, ensure_ascii=False))

    def test_04_reversible_lifecycle_manifest_stage_indices_and_last_in_finally(self) -> None:
        lc_card_s = self.make_card_v(
            enable_testsigning=True, acknowledge_reversible_bcdedit=True, acknowledge_secureboot_disabled_at_firmware=True,
        )
        stages_main = lc_card_s["stages"]
        stages_rev = lc_card_s["reversible_lifecycle_manifest"]
        self.assertEqual(stages_main, stages_rev)
        tags_id_list = [st_dict["id"] for st_dict in stages_main]
        indices_list = [st_d["stage_index"] for st_d in stages_main]
        self.assertEqual(indices_list, list(range(len(stages_main))))
        self.assertEqual(indices_list[-1], len(tags_id_list) - 1)
        self.assertEqual([s_o["order"] for s_o in stages_main], list(range(1, len(stages_main) + 1)))
        final_tag_kind_last = stages_main[-1]["kind"]
        self.assertEqual(final_tag_kind_last, "lease_release")
        self.assertTrue(stages_main[-1]["in_finally"] is True)
        self.assertTrue(stages_main[-1]["is_last"] is True)
        self.assertEqual(stages_main[0]["kind"], "lease")
        self.assertIn("re_memory.py" , json.dumps(stages_main[0]))
        self.assertIn("ReVmLock", json.dumps(stages_main[0]))

    def test_05_exact_stage_index_invariants_load_unload_evidence_restore(self) -> None:
        card_ord = self.make_card_v()
        kinds_list_s = [item_k["kind"] for item_k in card_ord["stages"]]
        want_ordered_kinds_sl = [
            "lease", "checkpoint", "baseline_probe", "gated_prerequisite", "upload", "load",
            "observe", "unload", "evidence_preserve", "checkpoint_restore", "verify_receipt", "lease_release",
        ]
        self.assertEqual(kinds_list_s, want_ordered_kinds_sl)
        idx_unload_pos = kinds_list_s.index("unload")
        idx_evidence_pull_pos = kinds_list_s.index("evidence_preserve")
        idx_restore_pos = kinds_list_s.index("checkpoint_restore")
        idx_lease_release_pos = kinds_list_s.index("lease_release")
        self.assertLess(idx_unload_pos, idx_restore_pos)
        self.assertLess(idx_evidence_pull_pos, idx_restore_pos)
        self.assertLess(kinds_list_s.index("upload"), kinds_list_s.index("load"))
        self.assertLess(kinds_list_s.index("load"), kinds_list_s.index("observe"))
        self.assertEqual(idx_lease_release_pos, len(kinds_list_s) - 1)
        self.assertTrue(card_ord["unload_before_checkpoint_restore"])
        self.assertTrue(card_ord["evidence_before_checkpoint_restore"])
        self.assertTrue(card_ord["ordered_lifecycle_invariants_all_satisfied"])

    def test_06_inverse_testsigning_off_before_restore_ps_and_before_release_in_finally(self) -> None:
        card_i_le = self.make_card_v(
            enable_testsigning=True, acknowledge_reversible_bcdedit=True, acknowledge_secureboot_disabled_at_firmware=True,
        )
        sts_g = card_i_le["stages"]
        idx_gp_on = [i_i for i_i, sx in enumerate(sts_g) if any("testsigning on" in cd_s for cd_s in sx["command_strings"])]
        self.assertEqual([sts_g[i_on]["kind"] for i_on in idx_gp_on], ["gated_prerequisite"])
        restore_st = next(st_r for st_r in sts_g if st_r["kind"] == "checkpoint_restore")
        restore_lines_r = restore_st["command_strings"]
        pos_off_cmd = next(i_c for i_c, c_lane in enumerate(restore_lines_r) if "testsigning off" in c_lane)
        pos_restore_ps = next(i_c for i_c, c_lane in enumerate(restore_lines_r) if "Restore-VMSnapshot" in c_lane)
        self.assertLess(pos_off_cmd, pos_restore_ps)
        self.assertIn('bcdedit.exe /set "{current}" testsigning off', restore_lines_r[pos_off_cmd])

        fl_list_s = card_i_le["finally_list"]
        fl_off_ix = next(i_f for i_f, f_str in enumerate(fl_list_s) if "testsigning off" in f_str)
        self.assertLess(fl_off_ix, len(fl_list_s) - 1)
        self.assertIn("release", fl_list_s[-1].lower())
        self.assertIn("<ORIGINAL_LEASE_TOKEN>", fl_list_s[-1])
        self.assertIn("re_memory.py", fl_list_s[-1])
        self.assertIn("} finally {", card_i_le["host_orchestration_powershell_finally_template"])
        self.assertTrue(card_i_le["lease_release_is_last_in_finally"])

    def test_07_stop_condition_is_pure_label_never_injected_into_command_strings(self) -> None:
        special_label = "UNIQUE-STOP-TAG-STRING-444-Only-Metadata"
        c_sl = self.make_card_v(stop_condition=special_label, bounded_test_duration_s=37)
        self.assertEqual(c_sl["stop_condition"], special_label)
        self.assertEqual(c_sl["bounded_test_duration_s"], 37)
        for st_i in c_sl["reversible_lifecycle_manifest"]:
            for cmd_l_i in st_i["command_strings"]:
                self.assertNotIn(special_label, cmd_l_i)
                self.assertNotIn("UNIQUE-STOP-TAG", cmd_l_i)
        with self.assertRaises(ValueError):
            self.make_card_v(stop_condition="abc\nsecond_shell_line", bounded_test_duration_s=30)

    def test_08_closed_hvix_source_family_refused_with_closed_source_label_and_cli(self) -> None:
        bkw_h = self.pack_card_kw()
        for bad_closed_f in ("hvix64", "hvax64", "microsoft_hvix64"):
            with self.assertRaises(RHL.LabPlanError) as cm_hv:
                RHL.build_vmm_source_card_plan(**dict(bkw_h, source_family=bad_closed_f))
            ex_d = cm_hv.exception.to_json_dict()
            dump_j_s = json.dumps(ex_d)
            self.assertIn("unsupported_closed_source_hvix64", dump_j_s)
            self.assertIn("closed-source", (ex_d.get("message", "") + dump_j_s))
            self.assertEqual(ex_d["exit_code"], 2)

        p_biref = run_tool_cli(
            "plan-vmm-source-card", "--experiment-id", "hvclosed1", "--vm-name", "HVRefVM",
            "--source-commit-sha", "c" * 40, "--patch-file-host-path", bkw_h["patch_file_host_path"],
            "--source-family", "hvix64",
        )
        j_pv = assert_refused_json_exit2(self, p_biref, "unsupported_closed_source_hvix64_source_modification")
        self.assertIn("hvix64", json.dumps(j_pv).lower())

    def test_09_secret_metadata_password_token_and_values_never_leaked_into_receipt(self) -> None:
        false_secret_v = "SENSITIVE-CREDENTIAL-VAL-DO-NOT-EMIT-2027"
        bkw_sec = self.pack_card_kw()
        for bad_sec_k in ("password", "token", "API_TOKEN", "admin_password"):
            with self.assertRaises(RHL.LabPlanError) as cm_ks:
                RHL.build_vmm_source_card_plan(**dict(bkw_sec, vmm_build_metadata={bad_sec_k: false_secret_v}))
            self.assertEqual(cm_ks.exception.reason, "forbidden_secret_field_in_build_metadata")
        cli_sec_run = run_tool_cli(
            "plan-vmm-source-card", "--experiment-id", "skeycli1", "--vm-name", "SecretRefVM",
            "--source-commit-sha", "d" * 40, "--patch-file-host-path", bkw_sec["patch_file_host_path"],
            "--toolchain-meta", f"password={false_secret_v}",
        )
        parsed_sec = assert_refused_json_exit2(self, cli_sec_run, "forbidden_secret_field_in_build_metadata")
        self.assertNotIn(false_secret_v, cli_sec_run.stdout)
        self.assertNotIn(false_secret_v, json.dumps(parsed_sec))

    def test_10_hyperdbg_transparent_mode_unhide_and_readiness_status_truthful_labels(self) -> None:
        c_tp = self.make_card_v(
            include_hyperdbg_transparent_mode_plan=True,
            load_command_template=r"{guest_dir}\tools\loader_h.exe {artifact_guest_path}",
            unload_command_template=r"{guest_dir}\tools\loader_h.exe unload {artifact_guest_path}",
        )
        self.assertTrue(c_tp["hyperdbg_transparent_mode_plan"]["enabled_by_explicit_flag"])
        self.assertEqual(c_tp["hyperdbg_transparent_mode_plan"]["pre_unload_inverse_unhide_debugger_command_line"], "!unhide")
        un_st_t = next(st_x for st_x in c_tp["stages"] if st_x["kind"] == "unload")
        un_list_t = un_st_t["command_strings"]
        self.assertEqual(un_list_t[0], "!unhide")
        pos_uh = un_list_t.index("!unhide")
        pos_un = next(i_u for i_u, c_u in enumerate(un_list_t) if "unload" in c_u and c_u != "!unhide")
        self.assertLess(pos_uh, pos_un)

        ready_field = c_tp["prerequisite_acknowledgements_and_live_readiness_gates"]
        possible_ready_labels = (
            "ready_only_if_offline_preflight_readonly_checks_pass_and_acks_true",
            "live_execution_blocked_missing_operator_acknowledgement",
        )
        self.assertIn(ready_field["live_execution_readiness_status"], possible_ready_labels)
        self.assertNotIn("ready_to_run_live_now", json.dumps(ready_field))

# ==================== p06_purity_ps.py ====================
# Class: module AST purity, runtime side-effect trap, PS ParseFile static-only, child cwd/env hygiene and privacy (8 tests).


class TestPortableArtifactPurityAndPowershelf(PackageTestBase):
    def _make_small_patch_for_ps(self) -> Path:
        tmp_fix_dir = self.attempt_tempdir()
        p_fix_local = tmp_fix_dir / "patch_for_ps.ps_static.patch"
        p_fix_local.write_text(CANONICAL_PATCH_TEXT_PORTABLE, encoding="utf-8")
        return p_fix_local

    def test_01_default_tool_path_and_root_resolution_contract(self) -> None:
        self.assertEqual(TOOLS_DIR, Path(__file__).resolve().parent)
        default_candidate_file = TOOLS_DIR / "ReHypervisorLab.py"
        if CLI_FLAGS["tool_cli"] or os.environ.get("RE_RHL_UNDER_TEST"):
            self.assertTrue(TOOL_PATH.is_file())
        else:
            self.assertTrue(default_candidate_file.is_file(), "Portable release layout expects ReHypervisorLab.py beside test by default")
            self.assertEqual(TOOL_PATH, default_candidate_file.resolve())
        if os.environ.get("MRED_WORKBENCH_ROOT"):
            self.assertEqual(str(WORKBENCH_ROOT), os.environ.get("MRED_WORKBENCH_ROOT"))
        else:
            self.assertEqual(WORKBENCH_ROOT, TOOLS_DIR.parent)

    def test_02_tool_module_ast_zero_subprocess_and_zero_process_call_names(self) -> None:
        source_rhl_text = TOOL_PATH.read_text(encoding="utf-8")
        parsed_tree_rhl = ast.parse(source_rhl_text, filename=str(TOOL_PATH))
        import_names_hits: list[str] = []
        name_sub_subj: list[int] = []
        strict_call_ast_hits: list[tuple[str, int]] = []
        banned_call_attrs = ("run", "Popen", "call", "check_output", "check_call", "system", "popen", "execv")
        for ast_n in ast.walk(parsed_tree_rhl):
            if isinstance(ast_n, ast.Import):
                for al_n in ast_n.names:
                    if al_n.name == "subprocess" or al_n.name.startswith("subprocess."):
                        import_names_hits.append(al_n.name)
            elif isinstance(ast_n, ast.ImportFrom):
                if ast_n.module and (ast_n.module == "subprocess" or ast_n.module.startswith("subprocess.")):
                    import_names_hits.append(ast_n.module)
            elif isinstance(ast_n, ast.Name) and ast_n.id == "subprocess":
                name_sub_subj.append(int(ast_n.lineno))
            elif isinstance(ast_n, ast.Call):
                fn_obj = ast_n.func
                if isinstance(fn_obj, ast.Attribute) and fn_obj.attr in banned_call_attrs:
                    strict_call_ast_hits.append((fn_obj.attr, int(ast_n.lineno)))
                elif isinstance(fn_obj, ast.Name) and fn_obj.id in ("Popen", "system", "popen", "execv"):
                    strict_call_ast_hits.append((fn_obj.id, int(ast_n.lineno)))
        self.assertEqual(import_names_hits, [], f"Module imports blocked names: {import_names_hits}")
        self.assertEqual(name_sub_subj, [], "Module AST references subprocess identifier in Name node")
        self.assertEqual(strict_call_ast_hits, [], f"Module makes blocked process-execution calls: {strict_call_ast_hits}")

    def test_03_runtime_popen_and_os_system_monkeypatch_guard_planning_runs_clean(self) -> None:
        t_artifacts_dir = self.attempt_tempdir()
        patch_loc = t_artifacts_dir / "pure_guard_test.patch"
        patch_loc.write_text(CANONICAL_PATCH_TEXT_PORTABLE, encoding="utf-8")
        bin_loc = t_artifacts_dir / "pure_guard_v.sys"
        bin_loc.write_bytes(b"MZ" + b"\x12" * 2048)

        orig_pclass = subprocess.Popen
        orig_rfunc = subprocess.run
        orig_syscmd = os.system

        def guarded_popen(*a_tr: Any, **k_tr: Any) -> Any:
            raise AssertionError("Module attempted to spawn a subprocess through Popen")

        def guarded_run(*a_tr: Any, **k_tr: Any) -> Any:
            raise AssertionError("Module attempted to execute subprocess.run")

        def guarded_sys(cmd_tr: Any) -> Any:
            raise AssertionError("Module attempted to call os.system")

        try:
            subprocess.Popen = guarded_popen  # type: ignore[assignment]
            subprocess.run = guarded_run  # type: ignore[assignment]
            os.system = guarded_sys  # type: ignore[assignment]
            fp_p_json = RHL.build_fingerprint_audit_plan(experiment_id="trap_pure_fp")
            self.assertTrue(fp_p_json["ok"])
            vmx_p_json = RHL.build_vmware_vmx_fp_plan(profile="hide_vmx_cpuid_vendor")
            self.assertTrue(vmx_p_json["ok"])
            card_t_p = RHL.build_vmm_source_card_plan(
                experiment_id="trap_vcardx", vm_name="TrapPureVM", source_commit_sha="4" * 40,
                patch_file_host_path=str(patch_loc), expected_artifacts_host_paths=[str(bin_loc)],
            )
            self.assertTrue(card_t_p["ok"])
            ab_compare = RHL.verify_fingerprint_before_after(
                before=clean_style_probe_dict(), after=hypervisor_looking_strings_probe(),
            )
            self.assertTrue(ab_compare["ok"])
            caps_t_p = RHL.describe_capabilities()
            self.assertIn("maturity_labels", caps_t_p)
        finally:
            subprocess.Popen = orig_pclass  # type: ignore[assignment]
            subprocess.run = orig_rfunc  # type: ignore[assignment]
            os.system = orig_syscmd  # type: ignore[assignment]

    def test_04_ps_static_parser_parsefile_all_scripts_and_preflight_lines(self) -> None:
        pow_exe = ""
        if os.name == "nt" and not CLI_FLAGS["skip_ps_parser"]:
            k_system = Path(os.environ.get("SystemRoot") or r"C:\Windows")
            cand_wpowershell = k_system / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            if cand_wpowershell.is_file():
                pow_exe = str(cand_wpowershell)
            else:
                found_pow_which = shutil.which("powershell.exe")
                if found_pow_which:
                    pow_exe = str(found_pow_which)
        if not pow_exe:
            METRICS["skip_ps_static_parser"] = True
            METRICS["ps_parser_skipped"] = True
            METRICS["ps_static_parse_files_count"] = 0
            self.skipTest("Windows powershell.exe not available or explicit skip flag set; PS static parser is skipped cleanly.")

        parsed_pairs_value_text: list[str] = []
        must_cover_texts: list[str] = []

        def add_candidate(origin_txt: Any, also_required_from_plan: bool) -> None:
            if isinstance(origin_txt, str) and origin_txt.strip():
                if also_required_from_plan:
                    must_cover_texts.append(origin_txt)
                if origin_txt not in parsed_pairs_value_text:
                    parsed_pairs_value_text.append(origin_txt)

        for exp_sub_plan_id in ("ps_static_a", "ps_static_b", "ps_static_c"):
            fp_p_pillar = RHL.build_fingerprint_audit_plan(
                experiment_id=exp_sub_plan_id,
                include_rdtsc_timing_source=(exp_sub_plan_id != "ps_static_c"),
            include_msr_kd_probe=(exp_sub_plan_id != "ps_static_b"),
            guest_output_dir=(r"C:\lab\customfp\psdir" if exp_sub_plan_id == "ps_static_b" else None),
        )
        fp_ps_origin_keys = (
            "guest_spoz_powershell_probe_text",
            "guest_powershell_probe_script_text",
            "guest_readonly_probe_script_text",
        )
        for k_origin_txt in fp_ps_origin_keys:
            add_candidate(fp_p_pillar[k_origin_txt], True)
        add_candidate(fp_p_pillar["guest_cpuid_c_build_and_run_template_text"], True)

        for prof_pick in ("hide_vmx_cpuid_vendor", "reflect_host_smbios_plus_cpuid_vendor"):
            vxp_s = RHL.build_vmware_vmx_fp_plan(profile=prof_pick, vmx_options=["bios.vendor=Safe Pack Vendor"])
            add_candidate(vxp_s["vmx_backup_apply_reference_ps_script_text"], False)
            add_candidate(vxp_s["vmx_rollback_reference_ps_script_text"], False)

        pinned_vmx_input_file = self.attempt_tempdir() / "pinned_hash_input.vmx"
        pinned_vmx_input_file.write_text('displayName = "Pin"\n', encoding="utf-8")
        for vpname_p in ("hide_vmx_cpuid_vendor", "reflect_host_smbios_plus_cpuid_vendor"):
            vp_s_has_sha = RHL.build_vmware_vmx_fp_plan(vmx_file_host_path=str(pinned_vmx_input_file), profile=vpname_p)
            add_candidate(vp_s_has_sha["vmx_rollback_reference_ps_script_text"], False)
            add_candidate(vp_s_has_sha["vmx_backup_apply_reference_ps_script_text"], False)

        stage_art_file_ps = self.attempt_tempdir() / "ps_stage_art.sys"
        stage_art_file_ps.write_bytes(b"MZ" + b"\x31" * 1500)
        m_base_stage_scripts = RHL.build_custom_vmm_manifest(
            vm_name="PSStaticBaseVmmVM", checkpoint_name="PSStaticBaseCK",
            vmm_artifact=str(stage_art_file_ps), load_command_template="t {artifact_guest_path}",
            unload_command_template="t --clean", lease_owner="ps-static-base-op", stop_condition="bounded label",
        )
        direct_ps_keys_on_stages = ("guest_preflight_script_text", "guest_verify_sha256_script_text", "guest_observation_script_text", "host_verification_script_text")
        for stage_obj_s in m_base_stage_scripts["stages"]:
            for sub_p_key_str in direct_ps_keys_on_stages:
                if sub_p_key_str in stage_obj_s:
                    add_candidate(stage_obj_s[sub_p_key_str], False)

        for ts_flag_onoff in (False, True):
            src_card_ps_s = RHL.build_vmm_source_card_plan(
                experiment_id=("pscard_ts_y" if ts_flag_onoff else "pscard_ts_n"),
                vm_name="PSStaticLabVM", source_commit_sha="b" * 40,
                patch_file_host_path=str(self._make_small_patch_for_ps()),
                enable_testsigning=ts_flag_onoff,
                acknowledge_reversible_bcdedit=ts_flag_onoff,
                acknowledge_secureboot_disabled_at_firmware=ts_flag_onoff,
            )
            add_candidate(src_card_ps_s["guest_preflight_script_text"], True)
            add_candidate(src_card_ps_s["outer_host_preflight_script_text"], True)
            add_candidate(src_card_ps_s["host_orchestration_powershell_finally_template"], True)
            for pf_item in src_card_ps_s["readonly_preflight_checks"]:
                if pf_item["runtime_target"] in ("host_windows_powershell", "guest_windows_powershell"):
                    add_candidate(pf_item["command_text"], True)

        ps_root_temp_folder = self.attempt_tempdir()
        ps_input_dir = ps_root_temp_folder / "static_ps1_files"
        ps_input_dir.mkdir()
        written_ps1_files: list[Path] = []
        for file_ix, body_text_flat in enumerate(parsed_pairs_value_text):
            f_target_ps1 = ps_input_dir / f"candidate_{file_ix:03d}_static.ps1"
            self.assertEqual(f_target_ps1.suffix, ".ps1")
            self.assertIsNotNone(__import__("re").fullmatch(r"[A-Za-z0-9_.-]+\.ps1", f_target_ps1.name))
            ft_check_str = f_target_ps1.read_text(encoding="utf-8") if f_target_ps1.exists() else None
            self.assertIsNone(ft_check_str)
            f_target_ps1.write_text(body_text_flat, encoding="utf-8")
            written_ps1_files.append(f_target_ps1)
            final_read_txt = f_target_ps1.read_text(encoding="utf-8")
            self.assertTrue(len(final_read_txt) > 0)

        for required_raw_text_covered in must_cover_texts:
            self.assertIn(required_raw_text_covered, parsed_pairs_value_text, "At least one .ps1 fingerprint plan script string was omitted from static parser batch!")

        ps_static_runner_code = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "$j = $env:MRED_PS_PARSE_JSON; $arr = ConvertFrom-Json $j; $bad = 0; "
            "foreach ($f in $arr) { $errs = $null; $toks = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$toks, [ref]$errs); "
            "if ($errs -and $errs.Count -gt 0) { "
            "Write-Output ($f + ' :: ERR_COUNT=' + $errs.Count + ' :: ' + (@($errs | ForEach-Object {"
            "('L' + $_.Extent.StartLineNumber + ': ' + $_.Message) }) -join ' | ')); $bad++ "
            "} else { Write-Output ('OK_PS_PARSE ' + $f) } }; "
            "Write-Output ('BAD=' + $bad); exit $bad"
        )
        enc_64 = base64.b64encode(ps_static_runner_code.encode("utf-16le")).decode("ascii")
        child_ps_env = dict(os.environ)
        child_ps_env["PYTHONDONTWRITEBYTECODE"] = "1"
        child_ps_env["MRED_PS_PARSE_JSON"] = json.dumps([str(f_path_ps) for f_path_ps in written_ps1_files])
        spawned_ps = subprocess.run(
            [pow_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc_64],
            cwd=str(ps_root_temp_folder), capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=45, env=child_ps_env,
        )
        lines_from_ps_parser_stdout = spawned_ps.stdout.splitlines()
        error_tag_lines = [ln_out for ln_out in lines_from_ps_parser_stdout if " :: ERR_COUNT=" in ln_out]
        METRICS["ps_static_parse_files_count"] = len(written_ps1_files)
        METRICS["ps_static_parse_error_count"] = len(error_tag_lines)
        METRICS["skip_ps_static_parser"] = False
        METRICS["ps_parser_skipped"] = False
        self.assertGreaterEqual(len(written_ps1_files), 18, f"Expected wide static PS corpus, got {len(written_ps1_files)}")
        self.assertEqual(spawned_ps.returncode, 0, f"Parser.ParseFile host call returned {spawned_ps.returncode}:\n{spawned_ps.stdout}\n{spawned_ps.stderr[:1000]}")
        self.assertEqual(error_tag_lines, [], f"PowerShell static parser syntax errors: {error_tag_lines}")
        self.assertEqual(lines_from_ps_parser_stdout[-1].strip(), "BAD=0")

# ==================== p07_clihygiene.py ====================
# Class: CLI working-directory and --out hygiene, alias execution, --write-scripts and privacy guarantees (6 tests).


class TestCLIHygieneAliasesAndPrivacyPort(PackageTestBase):
    def test_01_help_exit_zero_for_root_and_all_canonical_and_alias_subcommands(self) -> None:
        help_targets_cli = [
            ["--help"],
            ["plan-fingerprint-audit", "--help"],
            ["verify-fingerprint", "--help"],
            ["plan-vmware-vmx-fp", "--help"],
            ["vmware-vmx-fp", "--help"],
            ["plan-vmm-source-card", "--help"],
            ["vmm-source-card", "--help"],
        ]
        for cli_h_args in help_targets_cli:
            pch = run_tool_cli(*cli_h_args)
            self.assertEqual(pch.returncode, 0, f"Failed --help for args {cli_h_args}: {pch.stderr}{pch.stdout[:800]}")
            self.assertIn("usage", pch.stdout.lower())

    def test_02_all_new_and_alias_cli_subcommands_succeed_running_in_system_temp_cwd(self) -> None:
        t_dir_clip = self.attempt_tempdir()
        pf_cli_doc = t_dir_clip / "parse_me_clean_small.patch"
        pf_cli_doc.write_text(CANONICAL_PATCH_TEXT_PORTABLE, encoding="utf-8")

        cli_plan_cases = [
            ("plan-fingerprint-audit", ["--experiment-id", "cli_pack_fp_a"], "fingerprint-audit"),
            ("fingerprint-audit", ["--experiment-id", "cli_pack_fp_b"], None),
            ("plan-vmware-vmx-fp", ["--profile", "hide_vmx_cpuid_vendor"], None),
            ("vmware-vmx-fp", ["--profile", "hide_vmx_cpuid_vendor"], None),
            ("plan-vmm-source-card", ["--experiment-id", "vmm_card_a", "--vm-name", "CardCliVM", "--source-commit-sha", "5" * 40, "--patch-file-host-path", str(pf_cli_doc)], None),
            ("vmm-source-card", ["--experiment-id", "vmm_card_b", "--vm-name", "CardCliVM", "--source-commit-sha", "5" * 40, "--patch-file-host-path", str(pf_cli_doc)], None),
        ]

        expected_cwd_path = Path(CHILD_CWD_FALLBACK)
        self.assertTrue(expected_cwd_path.is_dir())
        for sub_cmd_s, extra_args_s, mode_alternate_s in cli_plan_cases:
            full_cp_shell_free = run_tool_cli(sub_cmd_s, *extra_args_s)
            self.assertEqual(full_cp_shell_free.returncode, 0, f"CLI {sub_cmd_s} failed: {full_cp_shell_free.stderr}{full_cp_shell_free.stdout[:1200]}")
            res_j_for_cmd = json.loads(full_cp_shell_free.stdout)
            self.assertEqual(res_j_for_cmd["status"], "pass")
            self.assertTrue(res_j_for_cmd["dry_run_only"])
            if mode_alternate_s:
                self.assertEqual(res_j_for_cmd["mode"], mode_alternate_s)
        self.assertNotEqual(expected_cwd_path, TOOLS_DIR)

    def test_03_verify_fingerprint_cli_clean_files_and_manifest_out_explicit_temp(self) -> None:
        v_map_dir = self.attempt_tempdir()
        source_b = hypervisor_looking_strings_probe()
        target_a = clean_style_probe_dict("Dell Technologies", "Dell Precision 7000 Rack")
        fb_ready = v_map_dir / "before_guest.json"
        fa_ready = v_map_dir / "after_guest.json"
        destination_ver_report = v_map_dir / "verify_report_out.json"
        fb_ready.write_text(json.dumps(source_b), encoding="utf-8")
        fa_ready.write_text(json.dumps(target_a), encoding="utf-8")
        output_before_paths_before_cli: set[str] = {p_z.name for p_z in v_map_dir.iterdir()}

        ver_cli_rep = run_tool_cli("verify-fingerprint", "--before", str(fb_ready), "--after", str(fa_ready), "--out", str(destination_ver_report))
        self.assertEqual(ver_cli_rep.returncode, 0, ver_cli_rep.stderr + ver_cli_rep.stdout[:1200])
        stdout_parsed_d = json.loads(ver_cli_rep.stdout)
        outfile_parsed_d = json.loads(destination_ver_report.read_text(encoding="utf-8"))
        self.assertEqual(stdout_parsed_d, outfile_parsed_d)
        self.assertEqual(stdout_parsed_d["status"], "pass")
        new_files_arising = {p_q.name for p_q in v_map_dir.iterdir()} - output_before_paths_before_cli
        self.assertEqual(new_files_arising, {"verify_report_out.json"}, f"Unexpected extra files appeared beside observation fixtures: {new_files_arising}")

    def test_04_write_scripts_option_creates_plain_text_files_only_in_requested_dir(self) -> None:
        target_ws_dir = self.attempt_tempdir() / "requested_host_scripts_only"
        run_ws_proc = run_tool_cli("plan-fingerprint-audit", "--experiment-id", "fwrite_sc1", "--write-scripts", str(target_ws_dir))
        self.assertEqual(run_ws_proc.returncode, 0, run_ws_proc.stderr)
        src_j_out_ws = json.loads(run_ws_proc.stdout)
        rec_after_scripts = src_j_out_ws["host_script_write_receipt"]
        files_written_list_r = rec_after_scripts["files_written_receipt_list"]
        self.assertEqual(len(files_written_list_r), 4)
        self.assertTrue(rec_after_scripts["execution_performed_on_scripts"] is False)
        for rf_item_ws in files_written_list_r:
            p_name_ws = Path(rf_item_ws["path"])
            self.assertTrue(p_name_ws.parent == target_ws_dir.resolve())
            raw_bytes_f_ws = p_name_ws.read_bytes()
            self.assertEqual(len(raw_bytes_f_ws), rf_item_ws["size_bytes"])
            self.assertEqual(hashlib.sha256(raw_bytes_f_ws).hexdigest(), rf_item_ws["sha256"])

    def test_05_no_new_tools_dir_subdirs_pycache_pyc_and_parent_TEMP_env_unchanged(self) -> None:
        initial_tools_entries = TOOLS_DIR_ENTRIES_AT_IMPORT
        current_names_tools = set(os.listdir(str(TOOLS_DIR)))
        added_since_import = current_names_tools - set(initial_tools_entries)
        newly_spawned_dirs_in_tools = [name_new for name_new in sorted(added_since_import) if (TOOLS_DIR / name_new).is_dir()]
        self.assertEqual(newly_spawned_dirs_in_tools, [], f"Test created directories inside tools dir: {newly_spawned_dirs_in_tools}")
        self.assertEqual(sorted(TOOLS_DIR.glob("*.pyc")), [], "Raw .pyc files must not sit directly inside tools dir")
        pycache_dir_child = TOOLS_DIR / "__pycache__"
        self.assertFalse(pycache_dir_child.exists(), "__pycache__ folder must never appear in clean tools dir during -B tests")
        self.assertEqual(os.environ.get("TEMP"), PARENT_TEMP_AT_IMPORT, "Portable runner must never mutate parent os.environ['TEMP']")

    def test_06_privacy_strings_and_host_tools_path_never_in_emitted_plan_json(self) -> None:
        priv_forbidden_patterns = [
            "F" + ":/Projects/private-" + "case",
            "F" + ":\\Projects\\private-" + "case",
            "C" + ":\\Users\\ExampleUser" + "\\Downloads",
            "C" + ":/Users/ExampleUser/Downloads",
            "C:" + "\\Users\\" + "ExampleUser",
        ]
        own_test_source = Path(__file__).resolve().read_text(encoding="utf-8")
        subject_module_source = TOOL_PATH.read_text(encoding="utf-8")
        for forbidden_anchor_p in priv_forbidden_patterns:
            self.assertNotIn(forbidden_anchor_p, subject_module_source, f"Personal/private path leaked in ReHypervisorLab module: {forbidden_anchor_p}")
            self.assertNotIn(forbidden_anchor_p, own_test_source, f"Personal/private path literal present in portable test script: {forbidden_anchor_p}")
        tool_abs_path = str(TOOL_PATH)
        tool_abs_parent = str(TOOLS_DIR)
        fp_plan_dump_out = json.dumps(RHL.build_fingerprint_audit_plan(experiment_id="privacy_json_pack"), sort_keys=True)
        self.assertNotIn(tool_abs_parent, fp_plan_dump_out)
        self.assertNotIn(tool_abs_path, fp_plan_dump_out)
        self.assertTrue(subprocess.__name__ != RHL.__name__)

# ==================== p08_footer.py ====================
# Deterministic standard package suite runner: single-line JSON summary and exit code; also stdlib unittest-discoverable.


def _current_peak_working_set_mb() -> float:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PMcounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(PMcounters), wintypes.DWORD]
            k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            pm = PMcounters()
            pm.cb = ctypes.sizeof(PMcounters)
            if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pm), ctypes.sizeof(pm)):
                return round(float(pm.PeakWorkingSetSize) / (1024.0 * 1024.0), 2)
            return -1.0
        except Exception:
            return -1.0
    return -1.0


class PackageJsonResult(unittest.TextTestResult):
    def __init__(self, stream: io.StringIO, descriptions: bool, verbosity: int) -> None:
        self.case_outcomes: list[tuple[str, str]] = []
        self.failure_details: list[str] = []
        super().__init__(stream, descriptions, verbosity)

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.case_outcomes.append((test.id(), "pass"))

    def addFailure(self, test: unittest.TestCase, err: tuple[Any, BaseException, Any]) -> None:
        import traceback
        super().addFailure(test, err)
        self.case_outcomes.append((test.id(), "fail"))
        last_tb_line = traceback.format_tb(err[2])[-1].strip().replace("\n", " ")[:220]
        self.failure_details.append(f"{test.id()} :: {last_tb_line} :: {str(err[1])[:650]}")

    def addError(self, test: unittest.TestCase, err: tuple[Any, BaseException, Any]) -> None:
        import traceback
        super().addError(test, err)
        self.case_outcomes.append((test.id(), "error"))
        last_tb_err_line = traceback.format_tb(err[2])[-1].strip().replace("\n", " ")[:220]
        self.failure_details.append(f"{test.id()} :: ERROR {type(err[1]).__name__} :: {last_tb_err_line} :: {str(err[1])[:650]}")

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.case_outcomes.append((test.id(), "skipped"))


class PackageJsonRunner(unittest.TextTestRunner):
    resultclass = PackageJsonResult


def main() -> int:
    t0 = time.monotonic()
    discovered_suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    text_sink = io.StringIO()
    active_runner = PackageJsonRunner(stream=text_sink, verbosity=1)
    result: PackageJsonResult = active_runner.run(discovered_suite)
    total_count = int(result.testsRun)
    failed_count = int(len(result.failures) + len(result.errors))
    passed_count = int(total_count - failed_count)
    test_names_clean = [tid for tid, _status_str in result.case_outcomes]
    passed_ok = (failed_count == 0 and result.wasSuccessful())

    summary_line_obj = {
        "status": "pass" if passed_ok else "fail",
        "count": total_count,
        "passed": passed_count,
        "failed": failed_count,
        "skipped": len(result.skipped),
        "failures": list(result.failure_details),
        "tests": test_names_clean,
        "metrics": dict(METRICS),
        "skip_ps_static_parser": bool(METRICS.get("skip_ps_static_parser", False)),
        "ps_static_parse_files_tested": int(METRICS.get("ps_static_parse_files_count") or 0),
        "process_peak_rss_mb": _current_peak_working_set_mb(),
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "tool_tested": str(TOOL_PATH),
    }
    sys.stdout.write(json.dumps(summary_line_obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if passed_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
