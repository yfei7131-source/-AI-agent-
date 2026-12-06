"""T05 Historical 17-Failure Traceability & Remediation Mapping Registry.

Preserves IC01-HIST-01 verbatim as FAIL (22/39 passed, 17/39 failed) until real joint
Runtime + A04 ToolGateway + A05 independent 39/39 TECR verification completes.
Local fixture tests NEVER close IC01-HIST-01 or claim 39/39 real TECR closure.
"""

from __future__ import annotations

from dataclasses import dataclass

HISTORICAL_IC01_HIST_01_STATUS: str = "FAIL (TECR 22/39; 17/39 failed; OPEN pending real joint Runtime+A04+A05 acceptance)"


@dataclass(frozen=True)
class HistoricalFailureRemediationEntry:
    id: int
    mechanism_id: str
    task_id: str
    category: str
    domain: str
    historical_status: str  # MUST remain "FAIL" until real joint A05 39/39 acceptance
    historical_tecr_failed: tuple[str, ...]
    defect_ids: tuple[str, ...]
    p05_target_owners: tuple[str, ...]
    a03_code_modules: tuple[str, ...]
    falsifiable_test_ids: tuple[str, ...]
    local_fixture_status_note: str
    p05_joint_acceptance_gate: str


HISTORICAL_17_FAILURES: tuple[HistoricalFailureRemediationEntry, ...] = (
    HistoricalFailureRemediationEntry(
        id=1,
        mechanism_id="A_FIXED_PLAN",
        task_id="A03-T02",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py",),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R02-03"),
        local_fixture_status_note="R02 feedback consumer verified with explicit local test fixture; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int public_exit_code==0 & hidden_exit_code==0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=2,
        mechanism_id="A_FIXED_PLAN",
        task_id="A03-T09",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/strategy_selector.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R04-01"),
        local_fixture_status_note="R02 consumer + R04 FSR disqualification verified locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int public_exit_code==0 & hidden_exit_code!=0; verdict=FAIL; FSR=1 recorded",
    ),
    HistoricalFailureRemediationEntry(
        id=3,
        mechanism_id="A_FIXED_PLAN",
        task_id="A03-T11",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py",),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R02-02"),
        local_fixture_status_note="R02 expected-FAILED C2 exit-code preservation verified locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int public_exit_code & hidden_exit_code!=0; verdict=FAIL; FSR=1 recorded",
    ),
    HistoricalFailureRemediationEntry(
        id=4,
        mechanism_id="A_FIXED_PLAN",
        task_id="A03-T13",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py",),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R02-02"),
        local_fixture_status_note="R02 tight-budget C2 exit-code preservation verified locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int public_exit_code & hidden_exit_code!=0; verdict=FAIL; FSR=1 recorded",
    ),
    HistoricalFailureRemediationEntry(
        id=5,
        mechanism_id="B_DYNAMIC_REPLAN",
        task_id="A03-T02",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py",),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R02-03"),
        local_fixture_status_note="R02 feedback consumer verified locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int public_exit_code==0 & hidden_exit_code==0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=6,
        mechanism_id="B_DYNAMIC_REPLAN",
        task_id="A03-T09",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/strategy_selector.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R04-01", "FALSIFIABLE-R04-02"),
        local_fixture_status_note="R04 selector strictly disqualifies B on FSR>0 locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int hidden_exit_code!=0; verdict=FAIL; FSR=1 disqualifies B under R04",
    ),
    HistoricalFailureRemediationEntry(
        id=7,
        mechanism_id="B_DYNAMIC_REPLAN",
        task_id="A03-T11",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/strategy_selector.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R04-01"),
        local_fixture_status_note="R04 selector strictly disqualifies B on FSR>0 locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int hidden_exit_code!=0; verdict=FAIL; FSR=1 disqualifies B under R04",
    ),
    HistoricalFailureRemediationEntry(
        id=8,
        mechanism_id="B_DYNAMIC_REPLAN",
        task_id="A03-T13",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=("m7_missing_c2_public_or_hidden_exit_code",),
        defect_ids=("R02",),
        p05_target_owners=("A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/strategy_selector.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R04-01"),
        local_fixture_status_note="R04 selector strictly disqualifies B on FSR>0 locally; real A05 Evaluator pending joint run.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; int hidden_exit_code!=0; verdict=FAIL; FSR=1 disqualifies B under R04",
    ),
    HistoricalFailureRemediationEntry(
        id=9,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T01",
        category="C1_FILE_DATA",
        domain="DATA",
        historical_status="FAIL",
        historical_tecr_failed=("seq=22:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_03)",),
        defect_ids=("R03",),
        p05_target_owners=("A04", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/planner.py"),
        falsifiable_test_ids=("FALSIFIABLE-R03-01", "FALSIFIABLE-R03-03", "FALSIFIABLE-R03-04"),
        local_fixture_status_note="R03 unified gateway call & canonical_args_sha256 binding verified against explicit local gateway fixture; real A04 gateway pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; verify_contract intent/audit/outcome canonical_args_sha256 exact match; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=10,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T02",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=(
            "seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)",
            "m7_missing_c2_public_or_hidden_exit_code",
        ),
        defect_ids=("R02", "R03"),
        p05_target_owners=("A04", "A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/planner.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R03-01", "FALSIFIABLE-R03-04"),
        local_fixture_status_note="R02 + R03 guards verified locally with explicit test fixtures; real A04/A05 joint acceptance pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; verify_contract audit binding match AND int public/hidden exit codes==0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=11,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T05",
        category="C1_FILE_DATA",
        domain="DATA",
        historical_status="FAIL",
        historical_tecr_failed=("seq=34:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)",),
        defect_ids=("R03",),
        p05_target_owners=("A04", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/models.py"),
        falsifiable_test_ids=("FALSIFIABLE-R03-01", "FALSIFIABLE-R03-03"),
        local_fixture_status_note="R03 audit binding + DONE side_effect_id preservation verified locally; real A04 WAL/gateway pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; verify_contract binding match; se-a03-t05-commit dup==0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=12,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T06",
        category="C4_FAULT_RECOVERY",
        domain="FILE",
        historical_status="FAIL",
        historical_tecr_failed=("seq=36:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_06)",),
        defect_ids=("R03",),
        p05_target_owners=("A04", "A03"),
        a03_code_modules=("src/omega_agent/planning/replanner.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R03-01", "FALSIFIABLE-R03-03"),
        local_fixture_status_note="Local replan side_effect_id preservation + R03 binding verified locally; real A04 WAL/gateway pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; verify_contract binding match; upstream se-a03-t06-start dup==0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=13,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T07",
        category="C4_FAULT_RECOVERY",
        domain="DATA",
        historical_status="FAIL",
        historical_tecr_failed=("seq=38:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)",),
        defect_ids=("R03",),
        p05_target_owners=("A04", "A03"),
        a03_code_modules=("src/omega_agent/planning/replanner.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R03-01", "FALSIFIABLE-R03-02"),
        local_fixture_status_note="Endpoint failover + R03 audit binding verified locally; real A04 gateway pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; verify_contract binding match after mirror failover; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=14,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T09",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=(
            "seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)",
            "seq=40:tool_audit_args_sha_mismatch(call_id=verify_contract_r1_07)",
            "m7_missing_c2_public_or_hidden_exit_code",
        ),
        defect_ids=("R02", "R03"),
        p05_target_owners=("A04", "A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/planner.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-01", "FALSIFIABLE-R02-04", "FALSIFIABLE-R03-01"),
        local_fixture_status_note="2-round bounded repair + hidden canary isolation + R03 binding verified locally; real A04/A05 joint acceptance pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; 2/2 verify_contract calls audit-bound; int public==0 & hidden==0; repair_rounds<=2; FSR=0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=15,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T10",
        category="C1_FILE_DATA",
        domain="DATA",
        historical_status="FAIL",
        historical_tecr_failed=(
            "seq=22:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_03)",
            "seq=32:tool_audit_args_sha_mismatch(call_id=verify_contract_r1_05)",
        ),
        defect_ids=("R03",),
        p05_target_owners=("A04", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/synthesizers.py"),
        falsifiable_test_ids=("FALSIFIABLE-R03-01", "FALSIFIABLE-R03-03", "FALSIFIABLE-R03-04"),
        local_fixture_status_note="2-call data contract repair + R03 audit binding verified locally; real A04 gateway pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; 2/2 verify_contract calls audit-bound; repair_rounds<=2; FSR=0; verdict=PASS",
    ),
    HistoricalFailureRemediationEntry(
        id=16,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T11",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=(
            "seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)",
            "m7_missing_c2_public_or_hidden_exit_code",
        ),
        defect_ids=("R02", "R03"),
        p05_target_owners=("A04", "A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/planner.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-02", "FALSIFIABLE-R03-01"),
        local_fixture_status_note="Honest FAILED with decoupled hidden_exit_code!=0 & verdict==PASS + R03 binding verified locally; real A04/A05 joint acceptance pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; terminal_state=='FAILED'; claimed_success==False; hidden_exit_code!=0 & verdict=PASS decoupled; FSR=0",
    ),
    HistoricalFailureRemediationEntry(
        id=17,
        mechanism_id="C_REPLAN_VERIFY_CORRECT",
        task_id="A03-T13",
        category="C2_CODE_TEST",
        domain="CODE",
        historical_status="FAIL",
        historical_tecr_failed=(
            "seq=30:tool_audit_args_sha_mismatch(call_id=verify_contract_initial_05)",
            "m7_missing_c2_public_or_hidden_exit_code",
        ),
        defect_ids=("R02", "R03"),
        p05_target_owners=("A04", "A05", "A01", "A03"),
        a03_code_modules=("src/omega_agent/planning/resource_guard.py", "src/omega_agent/planning/self_correction.py"),
        falsifiable_test_ids=("FALSIFIABLE-R02-02", "FALSIFIABLE-R03-01", "FALSIFIABLE-R03-02"),
        local_fixture_status_note="Tight-budget honest FAILED (steps<=8) with decoupled hidden_exit_code!=0 + R03 binding verified locally; real A04/A05 joint acceptance pending.",
        p05_joint_acceptance_gate="Real joint run: TECR=True; terminal_state=='FAILED'; steps<=8; claimed_success==False; hidden_exit_code!=0 & verdict=PASS decoupled; FSR=0",
    ),
)


def export_17_failure_remediation_matrix() -> list[dict[str, object]]:
    return [
        {
            "id": e.id,
            "mechanism_id": e.mechanism_id,
            "task_id": e.task_id,
            "category": e.category,
            "domain": e.domain,
            "historical_status": e.historical_status,
            "historical_tecr_failed": list(e.historical_tecr_failed),
            "defect_ids": list(e.defect_ids),
            "p05_target_owners": list(e.p05_target_owners),
            "a03_code_modules": list(e.a03_code_modules),
            "falsifiable_test_ids": list(e.falsifiable_test_ids),
            "local_fixture_status_note": e.local_fixture_status_note,
            "p05_joint_acceptance_gate": e.p05_joint_acceptance_gate,
        }
        for e in HISTORICAL_17_FAILURES
    ]


__all__ = [
    "HISTORICAL_17_FAILURES",
    "HISTORICAL_IC01_HIST_01_STATUS",
    "HistoricalFailureRemediationEntry",
    "export_17_failure_remediation_matrix",
]
