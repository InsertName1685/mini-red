#!/usr/bin/env python3
"""Offline hermetic tests for Test-ReHyperVGuest checkpoint cleanup safety policy (never touches a VM)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("guest_acceptance", ROOT / "tools" / "Test-ReHyperVGuest.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

LAB = "0301f439-42d2-406c-abb5-6dd6dc6c5180"
PRE_OTHER = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TEST_ID = "11223344-5566-7788-99aa-bbccddeeff00"
UNRELATED_ID = "99999999-8888-7777-6666-555555555555"
BASE_INITIAL = {LAB, PRE_OTHER}
CLEAN_JSON = '{"fixture":false,"cdb":false,"notepad":false}'


class FakeVm:
    """Stateful fake Hyper-V table driven by checkpoint/vm_power/guest_exec calls."""

    def __init__(
        self, checkpoints: dict[str, str], *,
        fail_restore: bool = False,
        fail_verify_after: int | None = None,
        guest_state: dict | None = None,
        guest_output_override: str | None | object = None,
        guest_missing_output: bool = False,
    ):
        self.checkpoints = dict(checkpoints)
        self.fail_restore = fail_restore
        self.fail_verify_after = fail_verify_after
        self.guest_state = guest_state if guest_state is not None else {"fixture": False, "cdb": False, "notepad": False}
        self.guest_output_override = guest_output_override
        self.guest_missing_output = guest_missing_output
        self.calls: list[tuple[str, dict]] = []
        self.deletes: list[str] = []
        self.restores: list[str] = []
        self.list_calls = 0

    def call(self, tool: str, arguments: dict, retry_seconds: int = 0) -> dict:
        self.calls.append((tool, arguments))
        if tool == "checkpoint_list":
            self.list_calls += 1
            if self.fail_verify_after is not None and self.list_calls >= self.fail_verify_after:
                raise RuntimeError("simulated checkpoint_list transport failure")
            items = [{"id": cid, "name": name} for cid, name in self.checkpoints.items()]
            return {"structuredContent": {"vm": "RE-Win11-Lab", "checkpoints": items, "count": len(items)}}
        if tool == "checkpoint":
            action = arguments["action"]
            sid = str(arguments.get("snapshot_id", "")).lower()
            if action == "restore":
                if self.fail_restore:
                    raise RuntimeError("simulated restore failure")
                assert sid in self.checkpoints, f"restore unknown {sid}"
                self.restores.append(sid)
                # Simulate restore reverting guest files to clean snapshot state unless overridden
                return {"structuredContent": {"restored": True}}
            if action == "delete":
                assert sid in self.checkpoints, f"delete unknown {sid}"
                del self.checkpoints[sid]
                self.deletes.append(sid)
                return {"structuredContent": {"deleted": True}}
            if action == "create":
                self.checkpoints[sid] = arguments["name"]
                return {"structuredContent": {"checkpoint": {"id": sid, "name": arguments["name"]}}}
        if tool == "vm_power":
            return {"structuredContent": {"accepted": True, "state": arguments.get("action")}}
        if tool == "vm_get":
            return {"structuredContent": {"vm": {"state": "Off"}}}
        if tool == "guest_exec":
            if arguments.get("command") == m.GUEST_CLEANUP_COMMAND:
                if self.guest_missing_output:
                    return {"structuredContent": {"execution": {}}}
                out = self.guest_output_override if self.guest_output_override is not None else json.dumps(self.guest_state, separators=(",", ":"))
                return {"structuredContent": {"execution": {"output": out, "had_errors": False}}}
            return {"structuredContent": {"execution": {"output": "ok"}}}
        raise AssertionError(f"unexpected tool {tool}")

    def record(self, name: str, response: dict) -> dict:
        return response

    def call_index(self, predicate) -> int:
        for i, (t, a) in enumerate(self.calls):
            if predicate(t, a):
                return i
        return -1


def run_case(vm: FakeVm, *, initial_listed=True, initial_ids=None, snapshot_created=True, snapshot_id=TEST_ID, no_restore=False, status="pass", cleanup_verify_timeout=0.0):
    result = {"status": status, "steps": [], "cleanup": {}}
    ids = BASE_INITIAL if initial_ids is None else initial_ids
    return m.finalize_guest_cleanup(
        vm.call, vm.record,
        no_restore=no_restore,
        initial_listed=initial_listed,
        initial_snapshot_ids=set(ids),
        snapshot_created=snapshot_created,
        snapshot_id=snapshot_id,
        result=result,
        cleanup_verify_timeout=cleanup_verify_timeout,
    )


checks = []

# 1) parse_checkpoint_items rejects malformed payloads
for bad in ({}, {"content": []}, {"structuredContent": {}}, {"structuredContent": {"checkpoints": None}}, {"structuredContent": {"checkpoints": [{"name": "no-id"}]}}):
    try:
        m.parse_checkpoint_items(bad)
        raise AssertionError(f"parse_checkpoint_items accepted malformed input: {bad}")
    except RuntimeError:
        pass
assert m.parse_checkpoint_items({"structuredContent": {"checkpoints": []}}) == []
assert m.select_deletable_test_checkpoint(LAB, BASE_INITIAL, True) is None
assert m.select_deletable_test_checkpoint(TEST_ID, BASE_INITIAL, False) is None
checks.append("strict checkpoint inventory parser and deletion policy guard")

# 2) parse_guest_cleanup_state strictness: missing execution, missing output, '{}', missing keys, non-bool, extra keys, non-False
bad_guest = [
    {},
    {"structuredContent": {}},
    {"structuredContent": {"execution": {}}},
    {"structuredContent": {"execution": {"output": ""}}},
    {"structuredContent": {"execution": {"output": "{}"}}},
    {"structuredContent": {"execution": {"output": '{"fixture":false,"cdb":false}'}}},
    {"structuredContent": {"execution": {"output": '{"fixture":0,"cdb":false,"notepad":false}'}}},
    {"structuredContent": {"execution": {"output": '{"fixture":"false","cdb":false,"notepad":false}'}}},
    {"structuredContent": {"execution": {"output": '{"fixture":false,"cdb":false,"notepad":false,"extra":false}'}}},
    {"structuredContent": {"execution": {"output": '{"fixture":false,"cdb":true,"notepad":false}'}}},
]
for b in bad_guest:
    try:
        m.parse_guest_cleanup_state(b)
        raise AssertionError(f"parse_guest_cleanup_state accepted invalid state: {b}")
    except RuntimeError:
        pass
assert m.parse_guest_cleanup_state({"structuredContent": {"execution": {"output": CLEAN_JSON}}}) == {"fixture": False, "cdb": False, "notepad": False}
checks.append("guest cleanup parser requires exact fixture/cdb/notepad all strictly False (rejects {} and missing output)")

# 3) Normal pass: delete ONLY after restore AND after clean guest verification call; pre-existing untouched
vm = FakeVm({LAB: "Lab-Clean-Baseline", PRE_OTHER: "user-snapshot", TEST_ID: "re-hyperv-acceptance-x"})
r = run_case(vm)
assert r["status"] == "pass" and r["cleanup"]["inventoryVerified"] and r["cleanup"]["verified"] and r["cleanup"]["snapshotDeleted"]
assert vm.deletes == [TEST_ID] and vm.restores == [TEST_ID]
assert set(vm.checkpoints) == {LAB, PRE_OTHER}
i_restore = vm.call_index(lambda t, a: t == "checkpoint" and a.get("action") == "restore")
i_clean_verify = vm.call_index(lambda t, a: t == "guest_exec" and a.get("command") == m.GUEST_CLEANUP_COMMAND)
i_delete = vm.call_index(lambda t, a: t == "checkpoint" and a.get("action") == "delete")
assert -1 < i_restore < i_clean_verify < i_delete, f"wrong order: restore={i_restore}, verify={i_clean_verify}, delete={i_delete}"
checks.append("normal pass order is restore -> guest all-False verification -> delete own snapshot only")

# 4) Unverified initial inventory: ZERO deletes/restores
vm = FakeVm({LAB: "Lab-Clean-Baseline", PRE_OTHER: "user-snapshot", TEST_ID: "test"})
r = run_case(vm, initial_listed=False, initial_ids=set(), snapshot_created=True, snapshot_id=TEST_ID, status="fail")
assert vm.deletes == [] and vm.restores == [] and r["status"] == "fail" and r["cleanup"]["inventoryVerified"] is False
checks.append("unverified initial inventory prevents all deletions")

# 5) Failed restore: rollback checkpoint retained, zero guest verify needed before retention, fails
vm = FakeVm({LAB: "Lab-Clean-Baseline", TEST_ID: "test"}, fail_restore=True)
r = run_case(vm, initial_ids={LAB})
assert vm.deletes == [] and r["status"] == "fail" and r["cleanup"]["snapshotRestored"] is False
assert TEST_ID in vm.checkpoints and r["cleanup"]["retainedCheckpoints"] == [{"id": TEST_ID, "name": "test"}]
checks.append("failed restore retains rollback checkpoint and never deletes")

# 6) Unknown snapshot_id (create timed out): retain ambiguous, zero deletes/restores
vm = FakeVm({LAB: "Lab-Clean-Baseline", UNRELATED_ID: "re-hyperv-acceptance-timed-out"})
r = run_case(vm, initial_ids={LAB}, snapshot_created=False, snapshot_id=None, status="fail")
assert vm.deletes == [] and vm.restores == [] and r["status"] == "fail" and r["cleanup"]["retainedCheckpoints"][0]["id"] == UNRELATED_ID
checks.append("unknown snapshot_id never triggers deletion or unknown restore")

# 7) Unrelated new checkpoint never deleted (our own deleted after verification; unrelated retained & reported)
vm = FakeVm({LAB: "Lab-Clean-Baseline", TEST_ID: "test", UNRELATED_ID: "someone-elses-snapshot"})
r = run_case(vm, initial_ids={LAB})
assert UNRELATED_ID in vm.checkpoints and TEST_ID not in vm.checkpoints
assert r["status"] == "fail" and r["cleanup"]["retainedCheckpoints"] == [{"id": UNRELATED_ID, "name": "someone-elses-snapshot"}]
checks.append("unrelated checkpoints retained, never deleted, and reported")

# 8) Inventory verification error: fails status (not swallowed)
vm2 = FakeVm({LAB: "Lab-Clean-Baseline"}, fail_verify_after=1)
r2 = run_case(vm2, initial_ids={LAB}, snapshot_created=False, snapshot_id=None, status="pass")
assert r2["status"] == "fail" and r2["cleanup"]["inventoryVerified"] is False
assert "simulated checkpoint_list transport failure" in r2["cleanup"]["verificationError"]
checks.append("inventory verification errors fail closed and are never swallowed")

# 9) Guest artifacts remain True after restore: rollback checkpoint retained (NOT deleted), verified=False, status fail
vm = FakeVm({LAB: "Lab-Clean-Baseline", TEST_ID: "test"}, guest_state={"fixture": True, "cdb": False, "notepad": False})
r = run_case(vm, initial_ids={LAB})
assert vm.deletes == [] and r["cleanup"]["snapshotDeleted"] is False and r["cleanup"]["verified"] is False
assert r["status"] == "fail" and TEST_ID in vm.checkpoints and LAB in vm.checkpoints
assert "guest cleanup" in r["cleanup"].get("retainedReason", "").lower()
checks.append("artifacts remaining after restore retain rollback checkpoint (no deletion before verification)")

# 10) Malformed guest verification output ({}, missing output, missing key) after restore: never delete
for label, kwargs in (
    ("empty-json-object", {"guest_output_override": "{}"}),
    ("missing-output", {"guest_missing_output": True}),
    ("missing-notepad-key", {"guest_output_override": '{"fixture":false,"cdb":false}'}),
):
    vm = FakeVm({LAB: "Lab-Clean-Baseline", TEST_ID: "test"}, **kwargs)
    r = run_case(vm, initial_ids={LAB})
    assert vm.deletes == [] and r["cleanup"]["snapshotDeleted"] is False and r["cleanup"]["verified"] is False
    assert r["status"] == "fail" and TEST_ID in vm.checkpoints, f"deleted on malformed guest output ({label}): {r}"
checks.append("malformed guest output ({}, missing output/keys) retains rollback checkpoint and never deletes")

# 11) --no-restore: NEVER restores and NEVER deletes, retains checkpoint, reports retention (even if tests passed)
vm = FakeVm({LAB: "Lab-Clean-Baseline", PRE_OTHER: "user-snapshot", TEST_ID: "test"})
r = run_case(vm, no_restore=True, status="pass")
assert vm.deletes == [] and vm.restores == []
assert r["cleanup"]["snapshotDeleted"] is False and r["cleanup"]["snapshotRestored"] is False
assert set(vm.checkpoints) == {LAB, PRE_OTHER, TEST_ID} and r["cleanup"]["verified"] is False
assert r["status"] == "pass" and r["cleanup"]["inventoryVerified"] is True
assert r["cleanup"]["retainedCheckpoints"] == [{"id": TEST_ID, "name": "test"}]
assert "--no-restore" in r["cleanup"]["retainedReason"]
# Also when tests failed and --no-restore is set: still zero deletes and retains status=fail
vm_f = FakeVm({LAB: "Lab-Clean-Baseline", TEST_ID: "test"})
r_f = run_case(vm_f, initial_ids={LAB}, no_restore=True, status="fail")
assert vm_f.deletes == [] and r_f["status"] == "fail"
checks.append("--no-restore never restores or deletes; retains and reports checkpoint on both pass and fail runs")

print(json.dumps({"status": "pass", "checks": checks}, indent=2))
