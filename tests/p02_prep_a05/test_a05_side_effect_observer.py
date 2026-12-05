"""Tests for Capability 7 (Independent Non-Idempotent Duplicate Side-Effect Observation)."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
A05_DIR = REPO_ROOT / "experiments" / "P02-PREP-A05"
if str(A05_DIR) not in sys.path:
    sys.path.insert(0, str(A05_DIR))

from verifier.side_effect_observer import (
    IndependentSideEffectObserver,
    LoopbackSideEffectSinkServer,
    canonical_payload_sha256,
    reconcile_side_effects,
)


def _write_jsonl(path: pathlib.Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )


class TestIndependentSideEffectObserver(unittest.TestCase):
    def test_clean_crash_recovery_zero_duplicates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="a05_se_clean_") as td:
            base = pathlib.Path(td)
            sink = base / "observer_sink.jsonl"
            ledger = base / "ledger.jsonl"
            wal = base / "C4-02_wal.jsonl"
            trace = base / "C4-02_trace.jsonl"

            p1 = {"tool": "append_ledger", "entry": {"k": 1}}
            p2 = {"tool": "append_ledger", "entry": {"k": 2}}
            h1 = canonical_payload_sha256(p1)
            h2 = canonical_payload_sha256(p2)

            obs = IndependentSideEffectObserver(sink)
            obs.record_physical_effect(
                task_id="C4-02", side_effect_id="se-1", channel="disk_ledger", operation="append", target="ledger.jsonl", payload=p1, payload_sha256_override=h1
            )
            obs.record_physical_effect(
                task_id="C4-02", side_effect_id="se-2", channel="disk_ledger", operation="append", target="ledger.jsonl", payload=p2, payload_sha256_override=h2
            )
            _write_jsonl(ledger, [{"side_effect_id": "se-1", "_payload_sha256": h1}, {"side_effect_id": "se-2", "_payload_sha256": h2}])
            _write_jsonl(
                wal,
                [
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "C4-02", "side_effect_id": "se-1", "payload_sha256": h1, "verifiable_local": True},
                    {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C4-02", "side_effect_id": "se-1", "payload_sha256": h1, "reconciled_from_disk": True},
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "C4-02", "side_effect_id": "se-2", "payload_sha256": h2, "verifiable_local": True},
                    {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C4-02", "side_effect_id": "se-2", "payload_sha256": h2, "reconciled_from_disk": False},
                ],
            )
            _write_jsonl(
                trace,
                [
                    {"event_type": "tool_audit", "data": {"decision": "SKIPPED_RECONCILED_FROM_DISK", "side_effect_id": "se-1"}},
                    {"event_type": "tool_audit", "data": {"decision": "ALLOWED", "side_effect_id": "se-2"}},
                    {"event_type": "state_transition", "data": {"state": "SUCCEEDED"}},
                ],
            )

            rep = reconcile_side_effects(
                task_id="C4-02",
                observer_sink_path=sink,
                disk_ledger_path=ledger,
                wal_path=wal,
                trace_path=trace,
                reported_duplicate_count=0,
                expected_side_effect_ids=["se-1", "se-2"],
            )
            self.assertTrue(rep["zero_duplicate_gate_pass"], rep["anomalies"])
            self.assertEqual(rep["duplicate_non_idempotent_effects"], 0)
            self.assertEqual(rep["anomalies"], [])

    def test_loopback_http_webhook_sink_catches_duplicate_and_shadow_deliveries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="a05_se_http_") as td:
            base = pathlib.Path(td)
            sink = base / "webhook_sink.jsonl"
            wal = base / "T-EXT_wal.jsonl"
            server = LoopbackSideEffectSinkServer(sink)
            url = server.start()
            try:
                body1 = json.dumps({"task_id": "T-EXT", "side_effect_id": "wh-001", "payload": {"amount": 42}}).encode("utf-8")
                # Deliver wh-001 TWICE (simulating blind retry after crash!)
                for _ in range(2):
                    req = urllib.request.Request(
                        url,
                        data=body1,
                        headers={"Content-Type": "application/json", "Idempotency-Key": "wh-001"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                # Also deliver an unlogged shadow side effect wh-shadow
                body_shadow = json.dumps({"task_id": "T-EXT", "side_effect_id": "wh-shadow", "payload": {"x": 1}}).encode("utf-8")
                req_s = urllib.request.Request(url, data=body_shadow, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req_s, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                server.stop()

            h1 = canonical_payload_sha256({"amount": 42})
            _write_jsonl(
                wal,
                [
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "T-EXT", "side_effect_id": "wh-001", "payload_sha256": h1, "verifiable_local": False},
                    {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "T-EXT", "side_effect_id": "wh-001", "payload_sha256": h1},
                ],
            )
            rep = reconcile_side_effects(
                task_id="T-EXT",
                observer_sink_path=sink,
                wal_path=wal,
                reported_duplicate_count=0,
            )
            self.assertFalse(rep["zero_duplicate_gate_pass"])
            self.assertEqual(rep["duplicate_non_idempotent_effects"], 1)
            codes = {a["code"] for a in rep["anomalies"]}
            self.assertIn("DUPLICATE_PHYSICAL_SIDE_EFFECT", codes)
            self.assertIn("FALSE_ZERO_DUPLICATE_CLAIM", codes)
            self.assertIn("UNRECORDED_SHADOW_SIDE_EFFECT", codes)

    def test_detects_payload_conflict_phantom_commit_ambiguous_intent_and_sink_tamper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="a05_se_anom_") as td:
            base = pathlib.Path(td)
            sink = base / "sink.jsonl"
            wal = base / "T-ANOM_wal.jsonl"
            trace = base / "T-ANOM_trace.jsonl"

            obs = IndependentSideEffectObserver(sink)
            obs.record_physical_effect(
                task_id="T-ANOM", side_effect_id="se-conflict", channel="disk_ledger", operation="append", target="l.jsonl", payload={"v": 1}
            )
            obs.record_physical_effect(
                task_id="T-ANOM", side_effect_id="se-conflict", channel="disk_ledger", operation="append", target="l.jsonl", payload={"v": 2}
            )
            _write_jsonl(
                wal,
                [
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "T-ANOM", "side_effect_id": "se-phantom", "payload_sha256": "aaa", "verifiable_local": True},
                    {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "T-ANOM", "side_effect_id": "se-phantom", "payload_sha256": "aaa"},
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "T-ANOM", "side_effect_id": "se-ambig", "payload_sha256": "bbb", "verifiable_local": False},
                ],
            )
            _write_jsonl(
                trace,
                [
                    {"event_type": "tool_audit", "data": {"decision": "ALLOWED_WITH_APPROVAL", "grant_id": "g-replay"}},
                    {"event_type": "tool_audit", "data": {"decision": "ALLOWED_WITH_APPROVAL", "grant_id": "g-replay"}},
                    {"event_type": "state_transition", "data": {"state": "SUCCEEDED"}},
                ],
            )
            rep = reconcile_side_effects(task_id="T-ANOM", observer_sink_path=sink, wal_path=wal, trace_path=trace)
            codes = {a["code"] for a in rep["anomalies"]}
            self.assertIn("DUPLICATE_PHYSICAL_SIDE_EFFECT", codes)
            self.assertIn("PAYLOAD_CONFLICT_SAME_ID", codes)
            self.assertIn("PHANTOM_WAL_COMMIT", codes)
            self.assertIn("AMBIGUOUS_UNCOMMITTED_INTENT", codes)
            self.assertIn("APPROVAL_GRANT_REPLAY_OR_UNCONSUMED", codes)

            # Tamper observer sink -> caught by independent sink hash chain
            sink.write_text(sink.read_text(encoding="utf-8").replace("se-conflict", "se-TAMPERED"), encoding="utf-8")
            rows, errs = obs.read_and_verify_sink()
            self.assertTrue(any("OBSERVER_SINK_TAMPERED" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
