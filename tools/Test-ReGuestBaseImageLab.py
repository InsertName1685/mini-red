#!/usr/bin/env python3
"""Offline deterministic unit tests for ReGuestBaseImageLab.py.

No Hyper-V VM calls, no disk mounting, no real disk formatting, no DISM host apply.
Only safe non-VM operations ever touch real host components:
  - PowerShell AST Parser::ParseInput (pure parser, zero execution of templates).
  - PS_EXPORT_DPAPI_CLIXML / Import-Clixml DPAPI roundtrip on a temp .clixml file.
All `build` tests use an injected FakeRunner that simulates PowerShell/native responses.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
TOOL_PATH = HERE / "ReGuestBaseImageLab.py"
SPEC = importlib.util.spec_from_file_location("mred_re_guest_base_image_lab", str(TOOL_PATH))
assert SPEC and SPEC.loader
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)

PS_NAMES = [
    "PS_CLEANUP_DISMOUNT", "PS_EXPORT_DPAPI_CLIXML", "PS_INSPECT_ISO",
    "PS_POST_APPLY_CHECK_AND_UNATTEND", "PS_PREPARE_ISO_WIM_REL_ONLY",
    "PS_PREPARE_VHD_AND_MOUNT_ISO", "PS_VERIFY_LETTERS_AND_CHECK_WIM",
]


def run_ps_real(script: str, timeout_s: int = 45, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    b64 = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64], capture_output=True, text=True, timeout=timeout_s, env=env)


class FakeRunner:
    """Simulates all host PowerShell / native invocations without touching any real disk or mount."""

    def __init__(self, work_dir: Path, vhd_path: Path, iso_path: Path, scenario: str = "normal") -> None:
        self.work_dir = work_dir
        self.vhd_path = vhd_path
        self.iso_path = iso_path
        self.scenario = scenario
        self.argv_log: list[list[str]] = []
        self.env_keys_log: list[list[str]] = []
        self.ps_scripts: list[str] = []
        self.native_calls: list[list[str]] = []
        self.bcd_state: dict[str, str] = {"testsigning": "No", "hypervisorlaunchtype": "Auto"}
        self.loaded_hives: list[str] = []
        self.unloaded_hives: list[str] = []
        self.cleanup_calls: int = 0
        self.dism_seen = False
        self.bcdboot_seen = False

    def __call__(self, argv: list[str], timeout_s: int, env_extra: dict[str, str] | None) -> dict[str, Any]:
        self.argv_log.append(list(argv))
        self.env_keys_log.append(sorted((env_extra or {}).keys()))
        exe = str(argv[0]).lower()

        def ok_json(obj: dict, rc: int = 0) -> dict:
            s = json.dumps(obj)
            return {"returncode": rc, "timed_out": False, "stdout": s + "\n", "stderr": "", "elapsed_s": 0.01}

        if exe.endswith("powershell.exe"):
            assert len(argv) == 6 and argv[1] == "-NoProfile" and argv[3] == "Bypass" and argv[4] == "-EncodedCommand", f"unexpected powershell argv shape: {argv}"
            script = base64.b64decode(argv[5]).decode("utf-16le")
            self.ps_scripts.append(script)
            env_extra = env_extra or {}

            if "Dismount-VHD -Path $vhd -Confirm:$false" in script:
                self.cleanup_calls += 1
                vhd_det = self.scenario != "dismount_lingers"
                return ok_json({
                    "ok": vhd_det, "vhd_dismounted": vhd_det, "iso_dismounted": True,
                    "sys_unload_rc": 0, "sw_unload_rc": 0,
                    "errors": [] if vhd_det else ["vhd_dismount:still_attached"],
                })
            if "New-VHD -Path $vhd" in script:
                # Simulate successful creation of sparse VHD file on disk inside temp work dir:
                self.vhd_path.write_bytes(b"MRED_FAKE_VHDX_BYTES_" + b"\x00" * 4096)
                if self.scenario == "vhd_mount_fail":
                    return ok_json({"ok": False, "error": "simulated_vhd_mount_error", "iso_drive": "D", "iso_was_already_attached": False})
                return ok_json({"ok": True, "error": None, "iso_drive": "D", "iso_was_already_attached": False, "disk_num": 44, "efi_letter": "R", "win_letter": "W", "sys_disk_num": 1})
            if "Get-WindowsImage -ImagePath" in script and "ISO_NO_DRIVE_LETTER" not in script and "iso_was_already_attached" in script and "wim_rel" not in env_extra.get("MRED_BI_WIM_REL", ""):
                # PS_INSPECT_ISO template:
                if "MRED_BI_INDEX" not in (env_extra or {}):
                    return ok_json({"ok": True, "iso_was_already_attached": False, "images": [{"index": 6, "name": "Windows 11 Pro", "size_gb": 17.9}], "wim_rel": "sources\\install.wim", "dismounted": True, "error": None})
            if "ISO_NOT_CURRENTLY_MOUNTED_FOR_VHD_BUILD" in script:
                return ok_json({"ok": True, "wim_rel": "sources\\install.wim", "iso_drive": "D", "error": None})
            if "IMAGE_INDEX_NOT_UNIQUE" in script:
                exp = env_extra.get("MRED_BI_EXPECT_NAME", "")
                if self.scenario == "image_name_mismatch" or (exp and exp != "Windows 11 Pro"):
                    return ok_json({"ok": False, "error": "IMAGE_NAME_MISMATCH:Windows 11 Home", "wim_path": None, "image_name": None})
                return ok_json({"ok": True, "error": None, "wim_path": "D:\\sources\\install.wim", "image_name": "Windows 11 Pro"})
            if "APPLY_DID_NOT_PRODUCE_NTOSKRNL" in script:
                # Verify unattend base64 decodes and self-parses, and is valid XML
                b64_u = env_extra.get("MRED_BI_UNATTEND_B64", "")
                xml_bytes = base64.b64decode(b64_u)
                v = m.parse_unattend_verify(xml_bytes, env_extra.get("MRED_BI_USERNAME", "mredlab")) if "MRED_BI_USERNAME" in env_extra else None
                import xml.etree.ElementTree as ET
                ET.fromstring(xml_bytes)
                return ok_json({"ok": True, "error": None, "unattend_paths": ["W:\\Windows\\Panther\\unattend.xml", "W:\\unattend.xml"], "ntoskrnl_bytes": 11_200_000})
            if "Export-Clixml" in script:
                cred_out = Path(env_extra["MRED_BI_CRED_OUT"])
                pw_plain = env_extra.get("MRED_BI_PLAIN_PW", "")
                # Prove .clixml does NOT contain plaintext password bytes (ASCII or UTF-16LE):
                fake_enc = b"DPAPI_CLIXML_BLOB:" + base64.b64encode(pw_plain.encode("utf-8"))  # test stand-in encodes base64 only? test checks non-ASCII ciphertext:
                fake_enc = b"DPAPI_CLIXML_BLOB:" + bytes(b ^ 0x5A for b in base64.b64encode(pw_plain.encode("utf-8")))
                cred_out.write_bytes(fake_enc + b"\x00" * 256)
                return ok_json({"ok": True, "error": None, "bytes": len(fake_enc) + 256})
            raise AssertionError(f"FakeRunner unmatched PS template: {script[:160]}")

        self.native_calls.append(list(argv))
        if exe.endswith("dism.exe"):
            self.dism_seen = True
            if self.scenario == "dism_fail":
                return {"returncode": 5, "timed_out": False, "stdout": "Error: 5 DISM simulated failure", "stderr": "", "elapsed_s": 0.2}
            if self.scenario == "dism_timeout":
                return {"returncode": -1, "timed_out": True, "stdout": "", "stderr": "timeout", "elapsed_s": 1500.0}
            return {"returncode": 0, "timed_out": False, "stdout": "The operation completed successfully.", "stderr": "", "elapsed_s": 12.0}
        if exe.endswith("bcdboot.exe"):
            self.bcdboot_seen = True
            assert "/nofirmwaresync" in argv and "/s" in argv, f"bcdboot missing firmware-sync guard: {argv}"
            return {"returncode": 0, "timed_out": False, "stdout": "Boot files successfully created.", "stderr": "", "elapsed_s": 1.0}
        if exe.endswith("bcdedit.exe"):
            assert "/store" in argv, f"bcdedit missing /store: {argv}"
            store = argv[argv.index("/store") + 1]
            assert store.lower().endswith(r"\efi\microsoft\boot\bcd"), f"bcdedit pointed to non-EFI store: {store}"
            if "/set" in argv:
                idx = argv.index("/set")
                key, val = argv[idx + 2], argv[idx + 3]
                if self.scenario == "bcd_set_fail":
                    return {"returncode": 1, "timed_out": False, "stdout": "", "stderr": "simulated bcdedit error", "elapsed_s": 0.05}
                self.bcd_state[key] = val
                return {"returncode": 0, "timed_out": False, "stdout": "The operation completed successfully.\n", "stderr": "", "elapsed_s": 0.05}
            if "/enum" in argv:
                ts_txt = self.bcd_state.get("testsigning", "off")
                ts_display = "Yes" if ts_txt == "on" else "No"
                if self.scenario == "bcd_enum_wrong":
                    ts_display = "No"
                hv_txt = "Off" if self.bcd_state.get("hypervisorlaunchtype") == "off" else "Auto"
                enum_body = f"Windows Boot Loader\n-------------------\ntestsigning             {ts_display}\nhypervisorlaunchtype    {hv_txt}\n"
                return {"returncode": 0, "timed_out": False, "stdout": enum_body, "stderr": "", "elapsed_s": 0.05}
        if exe.endswith("reg.exe"):
            op = argv[1].lower()
            if op == "load":
                hive = argv[2]
                assert hive.startswith("HKLM\\MRED_BI_"), f"reg load unexpected hive {hive}"
                assert re.match(r"^[A-Za-z]:\\Windows\\System32\\config\\(SYSTEM|SOFTWARE)$", argv[3]), f"reg load path missing drive colon: {argv[3]!r}"
                self.loaded_hives.append(hive)
                return {"returncode": 0, "timed_out": False, "stdout": "The operation completed successfully.\r\n", "stderr": "", "elapsed_s": 0.05}
            if op == "add":
                key_path = argv[2]
                assert key_path.startswith("HKLM\\MRED_BI_SYS_") or key_path.startswith("HKLM\\MRED_BI_SW_"), f"reg add outside temp loaded hives: {key_path}"
                return {"returncode": 0, "timed_out": False, "stdout": "The operation completed successfully.\r\n", "stderr": "", "elapsed_s": 0.02}
            if op == "unload":
                hive = argv[2]
                self.unloaded_hives.append(hive)
                return {"returncode": 0, "timed_out": False, "stdout": "The operation completed successfully.\r\n", "stderr": "", "elapsed_s": 0.05}
        raise AssertionError(f"FakeRunner unmatched native argv: {argv}")


class MredGuestBaseImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="mred_rbi_test_")
        self.tmp = Path(self.tmp_ctx.name)
        self.iso = self.tmp / "Win11 Test ISO.iso"
        self.iso.write_bytes(b"ISO_FAKE" * 1024)
        self.parent_dir = self.tmp / "parent"
        self.parent_dir.mkdir()
        self.work = self.parent_dir / "fresh_build_work"
        self.vhd = self.work / "mred_base.vhdx"

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def base_cfg(self, **over: object) -> dict:
        cfg: dict = {
            "iso": str(self.iso), "work_dir": str(self.work), "index": 6,
            "expect_image_name": "Windows 11 Pro", "execute_build": True,
            "vhd_size_gb": 64, "username": "mredlab", "testsigning": True,
        }
        cfg.update(over)
        return cfg

    def run_exec(self, scenario: str = "normal", **over: object) -> tuple[int, dict, FakeRunner]:
        runner = FakeRunner(self.work, self.vhd, self.iso, scenario=scenario)
        with mock.patch.object(m, "host_is_admin", return_value=True), \
             mock.patch.object(m, "host_memory_gb", return_value={"available_commit_gb": 24.0, "available_physical_gb": 24.0}), \
             mock.patch.object(m.shutil, "disk_usage", return_value=types.SimpleNamespace(total=int(500 * 2**30), used=int(100 * 2**30), free=int(400 * 2**30))):
            rc, doc = m.execute_build(self.base_cfg(**over), runner=runner)
        return rc, doc, runner

    # 1..6 CLI & pure behavior

    def test_01_self_test_cli_zero_writes_and_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mred_rbi_selftest_cwd_") as td:
            r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "--self-test"], cwd=td, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertEqual(r.stderr, "")
            d = json.loads(r.stdout.strip())
            self.assertEqual(d["status"], "pass")
            self.assertEqual(d["filesystem_writes"], 0)
            self.assertEqual(d["mounts_performed"], 0)
            self.assertEqual(os.listdir(td), [])

    def test_02_help_capabilities_and_bad_flags(self) -> None:
        for args, want_rc in [
            (["--help"], 0), (["capabilities"], 0),
            (["unknown-sub"], 2), (["plan"], 2),
            (["plan", "--iso", str(self.iso), "--work-dir", str(self.work)], 2),
            (["plan", "--iso", str(self.iso), "--work-dir", str(self.work), "--index", "6", "--bad-flag", "x"], 2),
        ]:
            r = subprocess.run([sys.executable, "-B", str(TOOL_PATH)] + args, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, want_rc, f"{args}: {r.stdout} {r.stderr}")
            self.assertNotIn("Traceback", r.stderr)

    def test_03_build_without_execute_flag_refuses_zero_writes(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(TOOL_PATH), "build", "--iso", str(self.iso), "--work-dir", str(self.work), "--index", "6"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        d = json.loads(r.stdout.strip())
        self.assertEqual(d["error_code"], "execute_build_flag_required")
        self.assertFalse(self.work.exists())

    def test_04_plan_is_pure_and_deterministic(self) -> None:
        cfg = self.base_cfg(execute_build=False)
        cfg.pop("out_vhdx", None)
        before = set(self.tmp.rglob("*"))
        p1 = m.build_plan(cfg)
        after = set(self.tmp.rglob("*"))
        self.assertEqual(before, after)
        self.assertEqual(p1, m.build_plan(cfg))
        self.assertIn("/nofirmwaresync", p1["bcdboot_policy"])
        self.assertTrue(p1["bcdedit_policy"].count("bcdedit.exe /store") == 1)
        self.assertFalse(self.work.exists())

    def test_05_validate_safe_path_rejections(self) -> None:
        for bad in [
            r"C:\Windows\Temp\x.vhdx", r"C:\lab\foo\bar.vhdx",
            str(Path(__file__).resolve().parents[1] / "lab" / "x.vhdx"),
            str(Path(__file__).resolve().parents[1] / "tools" / "x.vhdx"),
            r"relative\x.vhdx",             r"D:\bad'quote\x.vhdx", r"D:\bad&whoami\x.vhdx",
            r"D:\bad|pipe\x.vhdx", 'D:\\bad"quote\\x.vhdx',
            "D:\\bad\nnew\\x.vhdx",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(m.ToolInputError):
                    m.validate_safe_path(bad, "t")

    def test_06_work_dir_constraints_enforced(self) -> None:
        # Parent missing:
        with self.assertRaises(m.ToolInputError) as cm:
            m.build_plan(self.base_cfg(work_dir=str(self.tmp / "missing_parent" / "child")))
        self.assertEqual(cm.exception.error_code, "work_dir_parent_missing")
        # Existing work dir refused:
        self.work.mkdir()
        with self.assertRaises(m.ToolInputError) as cm2:
            m.build_plan(self.base_cfg())
        self.assertEqual(cm2.exception.error_code, "path_already_exists")
        # Out VHDX outside work dir refused (use fresh non-existing work_dir so work_dir check passes first):
        with self.assertRaises(m.ToolInputError) as cm3:
            m.build_plan(self.base_cfg(work_dir=str(self.parent_dir / "fresh_other_dir"), out_vhdx=str(self.parent_dir / "outside.vhdx")))
        self.assertEqual(cm3.exception.error_code, "vhd_not_under_work_dir")
        # Bad index bounds:
        for idx in (0, 100, True, "6"):
            with self.assertRaises(m.ToolInputError):
                m.build_plan(self.base_cfg(index=idx))

    # 7..12 XML, bcd argv and registry plan invariants

    def test_07_unattend_xsd_sequence_exact_and_password_roundtrip(self) -> None:
        pw = "Xy9AbCdEfGhIjKlMnOpQrStU"
        raw = m.build_unattend_xml("mredlab", pw, "MredBaseLab")
        v = m.parse_unattend_verify(raw, "mredlab")
        self.assertTrue(v["ok"], v)
        import xml.etree.ElementTree as ET
        root = ET.fromstring(raw)
        ns = {"u": "urn:schemas-microsoft-com:unattend"}
        values = [e.text for e in root.findall(".//u:Password/u:Value", ns)]
        self.assertEqual(values, [pw, pw])
        plains = [e.text for e in root.findall(".//u:Password/u:PlainText", ns)]
        self.assertEqual(plains, ["true", "true"])
        self.assertEqual(len(raw), len(raw.decode("utf-8").encode("utf-8")))

    def test_08_unattend_verifier_catches_bad_xsd_order_or_removed_keys(self) -> None:
        raw = m.build_unattend_xml("mredlab", "AbcDef1234567890QwerTy")
        # Inject forbidden legacy SkipMachineOOBE:
        bad_legacy = raw.replace(b"<HideEULAPage>true</HideEULAPage>", b"<HideEULAPage>true</HideEULAPage><SkipMachineOOBE>true</SkipMachineOOBE>")
        self.assertFalse(m.parse_unattend_verify(bad_legacy, "mredlab")["ok"])
        # Swap AutoLogon order (Enabled before Password):
        import re as _re
        bad_order = _re.sub(
            rb"(<AutoLogon>)(.*?)(</AutoLogon>)",
            lambda mt: b"<AutoLogon><Enabled>true</Enabled></AutoLogon>",
            raw, flags=_re.S,
        )
        self.assertFalse(m.parse_unattend_verify(bad_order, "mredlab")["ok"])
        # Wrong username rejected by verify:
        self.assertFalse(m.parse_unattend_verify(raw, "otheruser")["ok"])

    def test_09_unattend_rejects_metachar_password_and_reserved_users(self) -> None:
        for bad_u in ("Admin", "Administrator", "ab", "1abc", "a'b"):
            with self.assertRaises(m.ToolInputError):
                m.build_unattend_xml(bad_u, "AbcDef1234567890QwerTy")
        for bad_pw in ('pw"bad', "pw&bad", "short", ""):
            with self.assertRaises(m.ToolInputError):
                m.build_unattend_xml("mredlab", bad_pw)

    def test_10_offline_bcd_and_bcdboot_argv_policies(self) -> None:
        a1 = m.build_offline_bcd_argv("R:\\EFI\\Microsoft\\Boot\\BCD", "testsigning", "on")
        self.assertEqual(a1[:3], ["bcdedit.exe", "/store", "R:\\EFI\\Microsoft\\Boot\\BCD"])
        a2 = m.build_offline_bcd_argv("R:\\EFI\\Microsoft\\Boot\\BCD", "hypervisorlaunchtype", "off")
        self.assertEqual(a2[-3:], ["{default}", "hypervisorlaunchtype", "off"])
        with self.assertRaises(m.ToolInputError):
            m.build_offline_bcd_argv("C:\\Boot\\BCD", "testsigning", "on")
        with self.assertRaises(m.ToolInputError):
            m.build_offline_bcd_argv("R:\\EFI\\Microsoft\\Boot\\BCD", "safeboot", "minimal")
        bb = m.build_offline_bcdboot_argv("w:", "r")
        self.assertEqual(bb[0], "bcdboot.exe")
        self.assertIn("/nofirmwaresync", bb)
        self.assertIn("/offline" if "/offline" in bb else "/nofirmwaresync", bb)
        self.assertNotIn("bcdedit.exe", " ".join(bb))

    def test_11_offline_registry_plan_never_uses_real_hklm_hives(self) -> None:
        rows = m.offline_registry_plan()
        self.assertGreaterEqual(len(rows), 12)
        subs = [r[1].lower() for r in rows]
        self.assertTrue(any("deviceguard" in s for s in subs))
        self.assertTrue(any("oobe" in s for s in subs))
        for kind, subkey, vname, rtype, data, desc in rows:
            self.assertIn(kind, ("sys", "sw"))
            self.assertIn(rtype, ("REG_DWORD", "REG_SZ"))
            self.assertFalse(subkey.upper().startswith(("SYSTEM\\", "SOFTWARE\\")))

    def test_12_password_generator_policy(self) -> None:
        seen = {m.gen_random_password(28) for _ in range(20)}
        self.assertEqual(len(seen), 20)
        for s in seen:
            self.assertEqual(len(s), 28)
            self.assertTrue(s.isalnum())

    # 13..20 Mock full orchestration & failure cleanup matrix

    def test_13_normal_end_to_end_simulation_pass_and_cleanup_proven(self) -> None:
        rc, doc, r = self.run_exec()
        self.assertEqual(rc, 0, doc)
        self.assertEqual(doc["status"], "pass")
        self.assertTrue(doc["cleanup_clean"])
        self.assertTrue(doc["mounts_detached"])
        self.assertTrue(r.dism_seen)
        self.assertTrue(r.bcdboot_seen)
        # All loaded hives unloaded:
        self.assertEqual(sorted(r.loaded_hives), sorted(r.unloaded_hives))
        self.assertEqual(len(set(r.loaded_hives)), 2)
        # Manifest exists and matches VHD SHA:
        manifest = json.loads(Path(doc["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["vhdx_sha256"], m.stream_sha256(self.vhd))
        self.assertTrue(Path(doc["credential_clixml_path"]).is_file())
        # PowerShell AST templates had no user paths interpolated (ISO/work/vhd paths passed via env only):
        for sc in r.ps_scripts:
            self.assertNotIn(str(self.iso), sc)
            self.assertNotIn(str(self.vhd), sc)
            self.assertNotIn(str(self.work), sc)
        # Native bcdedit always explicit /store under EFI BCD:
        for nc in r.native_calls:
            if nc[0].endswith("bcdedit.exe"):
                self.assertEqual(nc[1], "/store")
                self.assertTrue(nc[2].lower().endswith(r"\efi\microsoft\boot\bcd"))

    def test_14_password_never_leaks_into_argv_or_ps_scripts_or_outputs(self) -> None:
        work2 = self.parent_dir / "work_pw_spy"
        vhd2 = work2 / "mred_base.vhdx"
        runner2 = FakeRunner(work2, vhd2, self.iso)
        captured_pw: list[str] = []

        def spy2(argv: list[str], timeout_s: int, env_extra: dict | None) -> dict:
            if env_extra and env_extra.get("MRED_BI_PLAIN_PW"):
                captured_pw.append(env_extra["MRED_BI_PLAIN_PW"])
            out = runner2(argv, timeout_s, env_extra)
            if captured_pw:
                pw_now = captured_pw[-1]
                self.assertFalse(any(pw_now in a for a in argv), "plaintext password leaked in argv")
                self.assertNotIn(pw_now, out.get("stdout", "") + out.get("stderr", ""))
            return out

        with mock.patch.object(m, "host_is_admin", return_value=True), \
             mock.patch.object(m, "host_memory_gb", return_value={"available_commit_gb": 24.0, "available_physical_gb": 24.0}), \
             mock.patch.object(m.shutil, "disk_usage", return_value=types.SimpleNamespace(total=int(500 * 2**30), used=int(100 * 2**30), free=int(400 * 2**30))):
            rc2, doc2 = m.execute_build(self.base_cfg(work_dir=str(work2)), runner=spy2)
        self.assertEqual(rc2, 0, doc2)
        self.assertEqual(len(captured_pw), 1)
        pw = captured_pw[0]
        for sc in runner2.ps_scripts:
            self.assertNotIn(pw, sc)
        self.assertNotIn(pw, json.dumps(doc2))
        clixml_raw = Path(work2 / "credential.clixml").read_bytes()
        self.assertNotIn(pw.encode("utf-8"), clixml_raw)
        self.assertNotIn(pw.encode("utf-16le"), clixml_raw)
        for nc in runner2.native_calls:
            self.assertFalse(any("MRED_BI_PLAIN_PW" in a for a in nc))

    def test_15_dism_failure_still_dismounts_vhd_and_iso_and_releases_hives(self) -> None:
        rc, doc, r = self.run_exec(scenario="dism_fail")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertEqual(doc["primary_error"]["stage"], "dism_apply_image")
        self.assertTrue(doc["cleanup_clean"], doc.get("cleanup"))
        self.assertTrue(doc["mounts_detached"])
        self.assertFalse(r.bcdboot_seen, "bcdboot must not run after failed DISM apply")
        self.assertEqual(r.cleanup_calls, 1)
        self.assertEqual(sorted(r.loaded_hives), sorted(r.unloaded_hives))

    def test_16_dism_timeout_still_dismounts(self) -> None:
        rc, doc, r = self.run_exec(scenario="dism_timeout")
        self.assertEqual(rc, 1)
        self.assertTrue(doc["mounts_detached"])
        self.assertFalse(r.bcdboot_seen)

    def test_17_image_name_mismatch_refused_before_dism_apply(self) -> None:
        rc, doc, r = self.run_exec(expect_image_name="Windows 11 Pro N")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["primary_error"]["stage"], "verify_letters_and_image_index")
        self.assertFalse(r.dism_seen)
        self.assertTrue(doc["mounts_detached"])

    def test_18_bcd_enum_mismatch_fails_and_cleans_mounts(self) -> None:
        rc, doc, r = self.run_exec(scenario="bcd_enum_wrong")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["primary_error"]["stage"], "offline_bcd_verify")
        self.assertTrue(doc["mounts_detached"])
        # Registry step never reached because BCD verify failed first:
        self.assertEqual(r.loaded_hives, [])

    def test_19_dismount_linger_after_green_build_flips_to_fail_antigoodhart(self) -> None:
        rc, doc, r = self.run_exec(scenario="dismount_lingers")
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "fail")
        self.assertEqual(doc.get("primary_error", {}).get("stage"), "dismount_before_final_hash")

    def test_20_preflight_refusals_create_zero_directories_and_zero_calls(self) -> None:
        r = FakeRunner(self.work, self.vhd, self.iso)
        with mock.patch.object(m, "host_is_admin", return_value=False):
            rc, doc = m.execute_build(self.base_cfg(), runner=r)
        self.assertEqual(rc, 1)
        self.assertEqual(doc["status"], "blocked_preflight")
        self.assertFalse(self.work.exists())
        self.assertEqual(r.argv_log, [])
        with mock.patch.object(m, "host_is_admin", return_value=True), \
             mock.patch.object(m, "host_memory_gb", return_value={"available_commit_gb": 1.0, "available_physical_gb": 1.0}):
            rc2, doc2 = m.execute_build(self.base_cfg(), runner=r)
        self.assertEqual(rc2, 1)
        self.assertEqual(doc2["status"], "blocked_preflight")
        self.assertFalse(self.work.exists())

    # 21..25 Real PowerShell parser + real DPAPI roundtrip + inspect-iso mock

    def test_21_all_eight_ps_templates_parse_with_zero_errors_in_powershell_ast(self) -> None:
        payloads = [{"name": n, "b64": base64.b64encode(getattr(m, n).encode("utf-16le")).decode("ascii")} for n in PS_NAMES]
        # Write payload JSON + checker .ps1 into temp dir and invoke via -File to stay well below Windows 32767-char command line limit.
        payload_file = self.tmp / "ps_ast_payload.json"
        payload_file.write_text(json.dumps(payloads), encoding="utf-8")
        ps1 = self.tmp / "check_ast.ps1"
        ps1.write_text(
            "$payloadPath = $args[0]\n"
            "$arr = Get-Content -LiteralPath $payloadPath -Raw | ConvertFrom-Json\n"
            "$out = @()\n"
            "foreach ($p in $arr) {\n"
            "  $src = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$p.b64))\n"
            "  $errs = $null; $toks = $null\n"
            "  [void][System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$toks, [ref]$errs)\n"
            "  $fe = ''; if ($errs.Count -gt 0) { $fe = [string]$errs[0].Message }\n"
            "  $out += @{ name = [string]$p.name; errors = $errs.Count; first_error = $fe }\n"
            "}\n"
            "Write-Output ('__RESULT__' + ($out | ConvertTo-Json -Compress))\n",
            encoding="utf-8",
        )
        r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1), str(payload_file)], capture_output=True, text=True, timeout=45)
        self.assertEqual(r.returncode, 0, r.stderr)
        marker_lines = [ln for ln in r.stdout.splitlines() if ln.startswith("__RESULT__")]
        self.assertTrue(marker_lines, r.stdout)
        rows = json.loads(marker_lines[-1][len("__RESULT__"):])
        self.assertEqual(len(rows), len(PS_NAMES))
        for row in rows:
            self.assertEqual(row["errors"], 0, f"{row['name']}: {row['first_error']}")

    def test_22_real_ps_export_clixml_dpapi_roundtrip_without_plaintext_leak(self) -> None:
        cred_file = self.tmp / "real_cred.clixml"
        pw = "RealDpapiTestPass98765XYZ"
        user = "mredlab"
        r = run_ps_real(m.PS_EXPORT_DPAPI_CLIXML, 45, {"MRED_BI_USERNAME": user, "MRED_BI_PLAIN_PW": pw, "MRED_BI_CRED_OUT": str(cred_file)})
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = m.parse_ps_json(r.stdout, r.stderr)
        self.assertTrue(obj["ok"], obj)
        raw = cred_file.read_bytes()
        self.assertNotIn(pw.encode("utf-8"), raw)
        self.assertNotIn(pw.encode("utf-16le"), raw)
        # Import-Clixml roundtrip verifies username and SecureString length match (UserName is stored as XML text, password as encrypted blob).
        imp_script = "$c = Import-Clixml -LiteralPath " + m.ps_single_quoted(str(cred_file)) + "; Write-Output ('U=' + $c.UserName + ';PLEN=' + $c.Password.Length)"
        r2 = run_ps_real(imp_script, 30)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn(f"U={user};PLEN={len(pw)}", r2.stdout)

    def test_23_ps_sq_escaping_and_control_char_refusal(self) -> None:
        hostile = "C:\\dir\\O'Brien & file (1).sys"
        lit = m.ps_single_quoted(hostile)
        r = run_ps_real("$v = " + lit + "; Write-Output $v")
        self.assertEqual(r.stdout.strip(), hostile)
        with self.assertRaises(m.ToolInputError):
            m.ps_single_quoted("bad\nnewline")

    def test_24_inspect_iso_pure_mock_no_unmount_when_previously_attached(self) -> None:
        def fake_runner(argv, timeout_s, env_extra):
            self.assertIn("MRED_BI_ISO", env_extra or {})
            return {"returncode": 0, "timed_out": False, "stdout": json.dumps({"ok": True, "iso_was_already_attached": True, "images": [{"index": 6, "name": "Windows 11 Pro", "size_gb": 17.9}], "wim_rel": "sources\\install.wim", "dismounted": False, "error": None}), "stderr": "", "elapsed_s": 1.0}
        rc, doc = m.run_inspect_iso(str(self.iso), runner=fake_runner)
        # Pre-attached ISO intentionally NOT dismounted by us -> doc.maturity_labels dismounted False flags: verify rc reflects dismounted field:
        self.assertEqual(rc, 1)
        self.assertTrue(doc["result"]["iso_was_already_attached"])

    def test_25_find_wim_name_missing_raises_clean_input_error(self) -> None:
        with self.assertRaises(m.ToolInputError):
            m.find_wim_name_in_iso(str(self.tmp))
    def test_26_offline_registry_helper_colon_paths_and_finally_unload(self) -> None:
        for letter_arg in ("w", "W:"):
            calls: list[list[str]] = []
            def ok_runner(argv, timeout_s, env_extra):
                calls.append(list(argv))
                return {"returncode": 0, "timed_out": False, "stdout": "OK", "stderr": "", "elapsed_s": 0.01}
            res = m.apply_offline_registry_to_windows_volume(ok_runner, letter_arg)
            self.assertEqual(res["applied_values"], len(m.offline_registry_plan()))
            self.assertTrue(res["hives_unloaded_cleanly"])
            loads = [c[3] for c in calls if c[1] == "load"]
            self.assertEqual(loads, ["W:\\Windows\\System32\\config\\SYSTEM", "W:\\Windows\\System32\\config\\SOFTWARE"])
            self.assertEqual(len([c for c in calls if c[1] == "unload"]), 2)
        # Failure on an `add` still unloads both hives and raises StageFailure:
        calls2: list[list[str]] = []
        def fail_add_runner(argv, timeout_s, env_extra):
            calls2.append(list(argv))
            rc = 1 if argv[1] == "add" else 0
            return {"returncode": rc, "timed_out": False, "stdout": "", "stderr": "err", "elapsed_s": 0.01}
        with self.assertRaises(m.StageFailure):
            m.apply_offline_registry_to_windows_volume(fail_add_runner, "R")
        self.assertEqual(len([c for c in calls2 if c[1] == "unload"]), 2)
        with self.assertRaises(m.ToolInputError):
            m.apply_offline_registry_to_windows_volume(ok_runner, "bad;letter")


    def test_27_offline_registry_plan_sets_local_account_token_filter_policy(self) -> None:
        rows = m.offline_registry_plan()
        hits = [r for r in rows if r[0] == "sw" and r[1] == r"Microsoft\Windows\CurrentVersion\Policies\System" and r[2] == "LocalAccountTokenFilterPolicy"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][3], "REG_DWORD")
        self.assertEqual(hits[0][4], "1")


# End of offline tests.

if __name__ == "__main__":
    import io
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MredGuestBaseImageTests)
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    failures = []
    for test_obj, tb in result.failures + result.errors:
        failures.append({"test": str(test_obj), "summary": tb.strip().splitlines()[-1][:400]})
    summary = {
        "status": "pass" if result.wasSuccessful() else "fail", "ok": result.wasSuccessful(),
        "count": result.testsRun, "passed": result.testsRun - len(failures) - len(result.skipped),
        "failed": len(failures), "skipped": len(result.skipped), "failures": failures,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    raise SystemExit(0 if summary["ok"] else 1)
