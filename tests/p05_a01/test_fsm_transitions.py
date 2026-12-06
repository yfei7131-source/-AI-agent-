"""T02 9-state / 22-transition FSM legal & illegal transition verification."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omega_agent.contracts import TERMINAL_RUNTIME_STATES, RuntimeState
from omega_agent.runtime.exceptions import InvalidStateTransitionError
from omega_agent.runtime.fsm import (
    ALLOWED_STATE_TRANSITIONS,
    CANONICAL_FSM_TRANSITIONS,
    START_SENTINEL,
    RuntimeStateMachine,
    validate_transition,
)


class TestRuntimeFSM(unittest.TestCase):
    def test_exact_22_transitions_match_p04_contract_json(self) -> None:
        contract = json.loads(
            (REPO_ROOT / "design" / "P04-PRE-A01" / "CONTRACT.json").read_text(encoding="utf-8")
        )
        rt_iface = next(i for i in contract["interfaces"] if i["interface_id"] == "A01.AgentRuntime")
        contract_edges = [(e["from"], e["to"]) for e in rt_iface["outputs"]["fsm_transition_table"]]
        code_edges = [(t.source, t.target.value) for t in CANONICAL_FSM_TRANSITIONS]
        self.assertEqual(len(code_edges), 22)
        self.assertEqual(code_edges, contract_edges)

    def test_all_22_legal_transitions_succeed(self) -> None:
        for spec in CANONICAL_FSM_TRANSITIONS:
            src = START_SENTINEL if spec.source == START_SENTINEL else RuntimeState(spec.source)
            self.assertEqual(validate_transition(src, spec.target), spec.target)

    def test_illegal_transitions_and_terminal_exits_rejected(self) -> None:
        # Cannot bypass VERIFYING to reach SUCCEEDED
        for src in (
            START_SENTINEL,
            RuntimeState.RECEIVED,
            RuntimeState.PLANNING,
            RuntimeState.EXECUTING,
            RuntimeState.RECOVERING,
            RuntimeState.WAITING_APPROVAL,
        ):
            with self.assertRaises(InvalidStateTransitionError):
                validate_transition(src, RuntimeState.SUCCEEDED)

        # Cannot jump directly START -> EXECUTING or RECEIVED -> EXECUTING
        with self.assertRaises(InvalidStateTransitionError):
            validate_transition(START_SENTINEL, RuntimeState.EXECUTING)
        with self.assertRaises(InvalidStateTransitionError):
            validate_transition(RuntimeState.RECEIVED, RuntimeState.EXECUTING)

        # Absorbing terminal states have zero outgoing transitions
        for term in TERMINAL_RUNTIME_STATES:
            self.assertEqual(ALLOWED_STATE_TRANSITIONS[term.value], frozenset())
            for target in RuntimeState:
                with self.assertRaises(InvalidStateTransitionError):
                    validate_transition(term, target)

        # PATH_DEPENDENT and raw strings are strictly forbidden
        with self.assertRaises(InvalidStateTransitionError):
            validate_transition(RuntimeState.PLANNING, "PATH_DEPENDENT")
        with self.assertRaises(InvalidStateTransitionError):
            validate_transition(RuntimeState.PLANNING, "EXECUTING")

    def test_stateful_fsm_lifecycle_and_absorbing_guard(self) -> None:
        observed: list[str] = []
        fsm = RuntimeStateMachine(on_transition=lambda st, _d: observed.append(st.value))
        fsm.transition(RuntimeState.RECEIVED)
        fsm.transition(RuntimeState.PLANNING)
        fsm.transition(RuntimeState.EXECUTING)
        fsm.transition(RuntimeState.VERIFYING)
        fsm.transition(RuntimeState.SUCCEEDED)
        self.assertTrue(fsm.is_terminal)
        self.assertEqual(observed, ["RECEIVED", "PLANNING", "EXECUTING", "VERIFYING", "SUCCEEDED"])
        with self.assertRaises(InvalidStateTransitionError):
            fsm.transition(RuntimeState.FAILED)


if __name__ == "__main__":
    unittest.main()
