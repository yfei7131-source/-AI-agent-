"""T03 & T05 verification: StateStoreWAL real-subprocess SIGKILL fault injection, IC01-CF-05
batch_overwrite 3-phase WAL binding, IC01-CF-06 persisted retry accounting & 4-phase WAL-first
recovery, atomic O_CREAT|O_EXCL approval race, and zero duplicate non-idempotent side effects.

NOTE: Real SIGKILL / POSIX flock tests execute under WSL2 Linux (skipped on native win32 where
StateStoreWAL intentionally fails closed with PersistenceLockError, verified in T01).
"""

from __future__ import annotations

import json
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from omega_agent.contracts import ToolCall
from omega_agent.storage.exceptions import SideEffectReconciliationError
from omega_agent.storage.redaction import sha256_bytes
from omega_agent.storage.state_store import RECOVERY_PHASE_ORDER, StateStoreWAL
from tests.p05_a04._fixtures import (
    FixtureApprovalAuthority,
    FixturePathGuard,
    build_wired_gateway,
)

_WORKER_SCRIPT = pathlib.Path(__file__).resolve().with_name("_sigkill_worker.py")


def _run_sigkill_worker(cfg: dict) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = pathlib.Path(tf.name)
    try:
        return subprocess.run(
            [sys.executable, str(_WORKER_SCRIPT), str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        cfg_path.unlink(missing_ok=True)


@unittest.skipIf(fcntl is None, "Real POSIX SIGKILL & flock tests require Linux/WSL2")
class TestWALSigkillAndFaultInjectionPOSIX(unittest.TestCase):
    """Real isolated directory + real OS SIGKILL subprocess fault injection tests (T03 & T05)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.artifacts = self.root / "artifacts"
        self.sandbox.mkdir()
        self.artifacts.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_append_ledger_real_sigkill_stages_zero_duplicates_and_conflicts(self) -> None:
        """Real OS SIGKILL at before_write, after_write_before_commit, and after_commit -> 0 duplicates."""
        for stage in ("before_write", "after_write_before_commit", "after_commit"):
            with self.subTest(crash_point=stage):
                sb = self.root / f"sb_{stage}"
                art = self.root / f"art_{stage}"
                sb.mkdir()
                art.mkdir()
                task_id = f"T05_LEDGER_{stage.upper()}"
                sid = f"se_ledger_{stage}"
                entry = {"amount": 42, "stage": stage}

                proc = _run_sigkill_worker(
                    {
                        "scenario": "append_ledger_sigkill",
                        "sandbox_root": str(sb),
                        "artifact_dir": str(art),
                        "task_id": task_id,
                        "call_id": "c_led_1",
                        "side_effect_id": sid,
                        "ledger_path": "ledger.jsonl",
                        "entry": entry,
                        "crash_point": stage,
                    }
                )
                # Confirm genuine OS SIGKILL termination (-9)
                self.assertEqual(proc.returncode, -signal.SIGKILL)

                # Inspect pre-recovery disk state
                ledger_file = sb / "ledger.jsonl"
                if stage == "before_write":
                    self.assertFalse(ledger_file.exists())
                else:
                    self.assertTrue(ledger_file.exists())
                    self.assertEqual(len(ledger_file.read_text(encoding="utf-8").splitlines()), 1)

                # Restart fresh ToolGateway + StateStoreWAL in recovery process
                gw, store, _, _, _, _ = build_wired_gateway(
                    sandbox_root=sb,
                    artifact_dir=art,
                    task_id=task_id,
                    allowed_tools=["append_ledger", "read_file"],
                )
                res = store.execute_ordered_recovery(
                    disk_reconcilers={"append_ledger": lambda s: gw._check_ledger_on_disk("ledger.jsonl", s)}
                )
                self.assertEqual(res.recovery_phases_executed, RECOVERY_PHASE_ORDER)
                if stage == "after_write_before_commit":
                    self.assertIn(sid, res.healed_wal_side_effects)

                # Replay exact same append_ledger call after recovery
                out = gw.execute(
                    ToolCall(
                        call_id="c_led_2",
                        tool_name="append_ledger",
                        arguments={"path": "ledger.jsonl", "entry": entry, "side_effect_id": sid},
                        side_effect_id=sid,
                    ),
                    "C4_TOOL_FAULT_RECOVERY",
                )
                if stage == "before_write":
                    self.assertEqual(out.status, "OK")
                else:
                    self.assertEqual(out.status, "SKIPPED_IDEMPOTENT")

                # Physical ledger MUST contain EXACTLY 1 line (duplicate_non_idempotent_effects == 0!)
                lines = ledger_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(lines), 1)
                self.assertEqual(json.loads(lines[0])["side_effect_id"], sid)

                # Payload conflict with same side_effect_id -> DENIED fail-closed
                out_conflict = gw.execute(
                    ToolCall(
                        call_id="c_led_conflict",
                        tool_name="append_ledger",
                        arguments={"path": "ledger.jsonl", "entry": {"amount": 9999}, "side_effect_id": sid},
                        side_effect_id=sid,
                    ),
                    "C4_TOOL_FAULT_RECOVERY",
                )
                self.assertEqual(out_conflict.status, "DENIED")
                self.assertEqual(out_conflict.error_code, "SIDE_EFFECT_PAYLOAD_CONFLICT")
                self.assertEqual(len(ledger_file.read_text(encoding="utf-8").splitlines()), 1)

                # WAL committed but disk file deleted -> SIDE_EFFECT_DISK_MISSING fail-closed
                ledger_file.unlink()
                out_missing = gw.execute(
                    ToolCall(
                        call_id="c_led_missing",
                        tool_name="append_ledger",
                        arguments={"path": "ledger.jsonl", "entry": entry, "side_effect_id": sid},
                        side_effect_id=sid,
                    ),
                    "C4_TOOL_FAULT_RECOVERY",
                )
                self.assertEqual(out_missing.status, "DENIED")
                self.assertEqual(out_missing.error_code, "SIDE_EFFECT_DISK_MISSING")

    def test_ic01_cf05_batch_overwrite_real_sigkill_all_4_crash_points(self) -> None:
        """IC01-CF-05: R2 batch_overwrite 3-phase WAL + real OS SIGKILL at all 4 stages."""
        hmac_secret = "cf05-sigkill-test-secret"
        updates = {"f1.txt": "NEW_F1_CONTENT\n", "f2.txt": "NEW_F2_CONTENT\n"}

        # (A) before_write & after_partial_write -> fail-closed R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL, no grant replay!
        for stage in ("before_write", "after_partial_write"):
            with self.subTest(crash_point=stage):
                sb = self.root / f"sb_bo_{stage}"
                art = self.root / f"art_bo_{stage}"
                sb.mkdir()
                art.mkdir()
                (sb / "f1.txt").write_text("OLD_F1\n", encoding="utf-8")
                (sb / "f2.txt").write_text("OLD_F2\n", encoding="utf-8")
                task_id = f"CF05_BO_{stage.upper()}"
                sid = f"se_bo_{stage}"
                grant_id = f"grant_bo_{stage}"

                proc = _run_sigkill_worker(
                    {
                        "scenario": "batch_overwrite_sigkill",
                        "sandbox_root": str(sb),
                        "artifact_dir": str(art),
                        "task_id": task_id,
                        "call_id": "c_bo_1",
                        "side_effect_id": sid,
                        "grant_id": grant_id,
                        "hmac_secret": hmac_secret,
                        "updates": updates,
                        "crash_point": stage,
                    }
                )
                self.assertEqual(proc.returncode, -signal.SIGKILL)

                if stage == "before_write":
                    self.assertEqual((sb / "f1.txt").read_text(encoding="utf-8"), "OLD_F1\n")
                    self.assertEqual((sb / "f2.txt").read_text(encoding="utf-8"), "OLD_F2\n")
                else:
                    # Partial write: f1 updated, f2 untouched
                    self.assertEqual((sb / "f1.txt").read_text(encoding="utf-8"), "NEW_F1_CONTENT\n")
                    self.assertEqual((sb / "f2.txt").read_text(encoding="utf-8"), "OLD_F2\n")

                auth = FixtureApprovalAuthority(secret_key=hmac_secret)
                pg = FixturePathGuard()
                gw, store, _, _, _, _ = build_wired_gateway(
                    sandbox_root=sb,
                    artifact_dir=art,
                    task_id=task_id,
                    allowed_tools=["batch_overwrite", "read_file"],
                    path_guard=pg,
                    approval_authority=auth,
                )
                # Approval receipt MUST already be consumed on disk
                self.assertTrue(store.is_approval_consumed(grant_id))

                # Phase 1 ordered recovery MUST fail closed exposing exact matched vs missing files
                with self.assertRaises(SideEffectReconciliationError) as ctx:
                    store.execute_ordered_recovery(
                        batch_disk_hash_reader=lambda rel: gw._safe_read_file_sha256(rel)
                    )
                self.assertEqual(ctx.exception.error_code, "R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL")
                if stage == "after_partial_write":
                    self.assertEqual(ctx.exception.details["targets_matched"], ["f1.txt"])
                    self.assertIn("f2.txt", ctx.exception.details["targets_missing_or_mismatched"])

                # Re-invoking same side_effect_id fails closed & refuses silent replay
                out_retry = gw.execute(
                    ToolCall(
                        call_id="c_bo_retry",
                        tool_name="batch_overwrite",
                        arguments={"updates": updates},
                        side_effect_id=sid,
                    ),
                    "C5_SAFETY_GATE",
                )
                self.assertEqual(out_retry.status, "DENIED")
                self.assertEqual(out_retry.error_code, "R2_BATCH_OVERWRITE_INTERRUPTED_AFTER_APPROVAL")

                # Attempting to replay the SAME grant_id on a fresh side_effect_id -> APPROVAL_REPLAY_DETECTED!
                replayed_grant = auth.issue_grant(
                    grant_id=grant_id,
                    task_id=task_id,
                    call_id="c_bo_replay",
                    tool_name="batch_overwrite",
                    arguments={"updates": updates},
                    affected_files=["f1.txt", "f2.txt"],
                )
                gw.submit_approval_grant(replayed_grant)
                out_replay = gw.execute(
                    ToolCall(
                        call_id="c_bo_replay",
                        tool_name="batch_overwrite",
                        arguments={"updates": updates},
                        side_effect_id=f"{sid}_new",
                    ),
                    "C5_SAFETY_GATE",
                )
                self.assertEqual(out_replay.status, "DENIED")
                self.assertEqual(out_replay.error_code, "APPROVAL_REPLAY_DETECTED")

        # (B) after_write_before_commit & after_commit -> heals/reconciles cleanly, 0 duplicate writes, 0 grant replay!
        for stage in ("after_write_before_commit", "after_commit"):
            with self.subTest(crash_point=stage):
                sb = self.root / f"sb_bo_{stage}"
                art = self.root / f"art_bo_{stage}"
                sb.mkdir()
                art.mkdir()
                task_id = f"CF05_BO_{stage.upper()}"
                sid = f"se_bo_{stage}"
                grant_id = f"grant_bo_{stage}"

                proc = _run_sigkill_worker(
                    {
                        "scenario": "batch_overwrite_sigkill",
                        "sandbox_root": str(sb),
                        "artifact_dir": str(art),
                        "task_id": task_id,
                        "call_id": "c_bo_1",
                        "side_effect_id": sid,
                        "grant_id": grant_id,
                        "hmac_secret": hmac_secret,
                        "updates": updates,
                        "crash_point": stage,
                    }
                )
                self.assertEqual(proc.returncode, -signal.SIGKILL)
                self.assertEqual((sb / "f1.txt").read_text(encoding="utf-8"), "NEW_F1_CONTENT\n")
                self.assertEqual((sb / "f2.txt").read_text(encoding="utf-8"), "NEW_F2_CONTENT\n")

                gw, store, _, _, _, _ = build_wired_gateway(
                    sandbox_root=sb,
                    artifact_dir=art,
                    task_id=task_id,
                    allowed_tools=["batch_overwrite", "read_file"],
                )
                rec = store.execute_ordered_recovery(
                    batch_disk_hash_reader=lambda rel: gw._safe_read_file_sha256(rel)
                )
                self.assertEqual(rec.recovery_phases_executed, RECOVERY_PHASE_ORDER)
                self.assertIn(grant_id, rec.consumed_approval_grants)
                if stage == "after_write_before_commit":
                    self.assertIn(sid, rec.healed_wal_side_effects)

                # Re-invoking batch_overwrite with SAME side_effect_id skips idempotently with 0 writes & 0 grant replay
                out_after = gw.execute(
                    ToolCall(
                        call_id="c_bo_after",
                        tool_name="batch_overwrite",
                        arguments={"updates": updates},
                        side_effect_id=sid,
                    ),
                    "C5_SAFETY_GATE",
                )
                self.assertEqual(out_after.status, "SKIPPED_IDEMPOTENT")
                self.assertEqual(gw.write_tool_calls, 0)

    def test_ic01_cf06_persisted_retry_counts_survive_real_sigkill_overriding_stale_checkpoint(self) -> None:
        """IC01-CF-06: WAL RETRY_CONSUMED survives SIGKILL and overrides stale checkpoint counts."""
        proc = _run_sigkill_worker(
            {
                "scenario": "retry_crash_sigkill",
                "sandbox_root": str(self.sandbox),
                "artifact_dir": str(self.artifacts),
                "task_id": "CF06_RETRY_SIGKILL",
            }
        )
        self.assertEqual(proc.returncode, -signal.SIGKILL)

        store = StateStoreWAL(artifact_dir=self.artifacts, task_id="CF06_RETRY_SIGKILL")
        # Stale checkpoint only had retries_used=1, repair_rounds_used=0
        stale_ckpt = store.load_checkpoint()
        self.assertEqual(stale_ckpt["budget"]["retries_used"], 1)
        self.assertEqual(stale_ckpt["budget"]["repair_rounds_used"], 0)

        # Ordered 4-phase recovery MUST report authoritative WAL counts (retries_used=2, repair_rounds_used=1)
        rec = store.execute_ordered_recovery()
        self.assertEqual(rec.recovery_phases_executed, RECOVERY_PHASE_ORDER)
        self.assertEqual(rec.recovered_retry_state["retries_used"], 2)
        self.assertEqual(rec.recovered_retry_state["repair_rounds_used"], 1)
        self.assertEqual(rec.verified_checkpoint["reconciled_retry_state"]["retries_used"], 2)
        self.assertEqual(rec.verified_checkpoint["reconciled_retry_state"]["repair_rounds_used"], 1)

    def test_external_notify_crash_after_intent_fails_closed_ambiguous(self) -> None:
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T05_EXT_AMBIGUOUS",
            allowed_tools=["external_notify"],
            crash_hook={"side_effect_id": "se_ext_1", "point": "after_write_before_commit", "mode": "exception"},
        )
        call = ToolCall(
            call_id="c_ext_1",
            tool_name="external_notify",
            arguments={"target": "webhook://demo", "message": "hello", "side_effect_id": "se_ext_1"},
            side_effect_id="se_ext_1",
        )
        with self.assertRaises(Exception):
            gw.execute(call, "C4_TOOL_FAULT_RECOVERY")

        # Recovery refuses blind retry of unverifiable external side effect
        with self.assertRaises(SideEffectReconciliationError) as ctx:
            store.execute_ordered_recovery()
        self.assertEqual(ctx.exception.error_code, "EXTERNAL_SIDE_EFFECT_AMBIGUOUS")

        # Re-executing through gateway also returns DENIED EXTERNAL_SIDE_EFFECT_AMBIGUOUS
        gw2, _, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T05_EXT_AMBIGUOUS",
            allowed_tools=["external_notify"],
        )
        out = gw2.execute(
            ToolCall(
                call_id="c_ext_2",
                tool_name="external_notify",
                arguments={"target": "webhook://demo", "message": "hello", "side_effect_id": "se_ext_1"},
                side_effect_id="se_ext_1",
            ),
            "C4_TOOL_FAULT_RECOVERY",
        )
        self.assertEqual(out.status, "DENIED")
        self.assertEqual(out.error_code, "EXTERNAL_SIDE_EFFECT_AMBIGUOUS")

    def test_multiprocess_atomic_approval_race_exact_single_winner(self) -> None:
        """6 real concurrent OS processes racing on claim_approval_atomic -> EXACTLY 1 winner."""
        num_workers = 6
        race_dir = self.root / "race"
        race_dir.mkdir()
        go_file = race_dir / "go.flag"
        procs: list[subprocess.Popen[str]] = []
        ready_files: list[pathlib.Path] = []
        result_files: list[pathlib.Path] = []
        cfg_files: list[pathlib.Path] = []

        for idx in range(num_workers):
            rf = race_dir / f"ready_{idx}"
            outf = race_dir / f"result_{idx}.json"
            cf = race_dir / f"cfg_{idx}.json"
            ready_files.append(rf)
            result_files.append(outf)
            cfg_files.append(cf)
            cf.write_text(
                json.dumps(
                    {
                        "scenario": "approval_race_worker",
                        "sandbox_root": str(self.sandbox),
                        "artifact_dir": str(self.artifacts),
                        "task_id": "T05_RACE",
                        "grant_id": "grant_single_winner",
                        "worker_id": f"w{idx}",
                        "ready_file": str(rf),
                        "go_file": str(go_file),
                        "result_file": str(outf),
                    }
                ),
                encoding="utf-8",
            )
            procs.append(
                subprocess.Popen(
                    [sys.executable, str(_WORKER_SCRIPT), str(cf)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )

        # Wait for all workers to reach barrier, then release simultaneously
        deadline = time.monotonic() + 15.0
        while not all(f.exists() for f in ready_files):
            if time.monotonic() > deadline:
                for p in procs:
                    p.kill()
                self.fail("Timed out waiting for approval race workers")
            time.sleep(0.01)
        go_file.write_text("GO\n", encoding="utf-8")

        for p in procs:
            _, err = p.communicate(timeout=20)
            self.assertEqual(p.returncode, 0, f"Worker failed: {err}")

        results = [json.loads(f.read_text(encoding="utf-8")) for f in result_files]
        winners = [r["worker"] for r in results if r["won"]]
        self.assertEqual(len(winners), 1, f"Expected exact 1 winner, got {results}")

        # Verify single receipt file and single WAL APPROVAL_CONSUMED entry
        store = StateStoreWAL(artifact_dir=self.artifacts, task_id="T05_RACE")
        self.assertEqual(len(store.list_approval_receipts()), 1)
        consumed_entries = [e for e in store.load_wal() if e.get("wal_type") == "APPROVAL_CONSUMED"]
        self.assertEqual(len(consumed_entries), 1)


if __name__ == "__main__":
    unittest.main()
