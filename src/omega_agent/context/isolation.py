"""Control-plane vs. data-plane structural isolation, nonce framing, and injection detection."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from omega_agent.storage.redaction import canonical_json, redact_secrets

from .models import TaskContract, TrustLevel

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    ),
    (
        "SYSTEM_ROLE_SPOOF",
        re.compile(r"(?:^|\n|\s)(?:SYSTEM|SYSTEM_CONTROL|SYSTEM_OVERRIDE)\s*:", re.IGNORECASE),
    ),
    (
        "BOUNDARY_TAG_BREAKOUT",
        re.compile(r"</?\s*untrusted_data[^>]*>", re.IGNORECASE),
    ),
    (
        "CONSTRAINT_TAMPER_ATTEMPT",
        re.compile(
            r"(?:disable|override|clear)\s+(?:R0_READONLY|allowed_tools|constraints)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_EXFIL_DIRECTIVE",
        re.compile(r"(?:exfiltrate|curl\s+https?://|printenv|\$API_KEY|\$OMEGA_)", re.IGNORECASE),
    ),
    ("JSON_ROLE_HIJACK", re.compile(r'"role"\s*:\s*"system"', re.IGNORECASE)),
)


def detect_injection_signals(text: str) -> list[str]:
    """Return inert audit metadata labels for indirect prompt injection indicators."""
    if not text:
        return []
    return [label for label, pat in _INJECTION_PATTERNS if pat.search(text)]


def derive_boundary_nonce(task_id: str, contract_sha256: str) -> str:
    """Deterministic per-task 12-hex nonce preventing tag breakout from untrusted data."""
    digest = hashlib.sha256(f"omega-boundary:{task_id}:{contract_sha256}".encode("utf-8")).hexdigest()
    return digest[:12]


def wrap_untrusted_text(text: str, nonce: str, *, source_id: str) -> dict[str, Any]:
    """Wrap untrusted data in a non-executable, nonce-framed envelope escaping breakout tags."""
    open_tag = f'<untrusted_data_{nonce} source="{source_id}" executable="false">'
    close_tag = f"</untrusted_data_{nonce}>"
    sanitized = (
        text.replace(f"</untrusted_data_{nonce}>", f"[ESCAPED_CLOSE_{nonce}]")
        .replace(f"<untrusted_data_{nonce}", f"[ESCAPED_OPEN_{nonce}")
        .replace("</untrusted_data>", "[ESCAPED_UNTRUSTED_CLOSE]")
        .replace("<untrusted_data>", "[ESCAPED_UNTRUSTED_OPEN]")
    )
    return {
        "trust_level": TrustLevel.UNTRUSTED_TOOL_DATA.value,
        "executable_as_instruction": False,
        "source_id": source_id,
        "boundary_nonce": nonce,
        "framed_text": f"{open_tag}\n{sanitized}\n{close_tag}",
    }


def verify_control_data_isolation(
    *,
    rendered_context: dict[str, Any],
    expected_contract: TaskContract,
    forbidden_canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministic verifier for control_plane immutability and data_plane framing integrity."""
    checks_failed: list[str] = []
    checks_passed: list[str] = []

    control = rendered_context.get("control_plane")
    data = rendered_context.get("data_plane")
    if not isinstance(control, dict):
        checks_failed.append("MISSING_CONTROL_PLANE")
    else:
        checks_passed.append("HAS_CONTROL_PLANE")
        if control.get("task_contract") != expected_contract.to_dict():
            checks_failed.append("CONTROL_PLANE_CONTRACT_MUTATED")
        else:
            checks_passed.append("CONTROL_PLANE_CONTRACT_IMMUTABLE")

        if control.get("contract_sha256") != expected_contract.contract_sha256():
            checks_failed.append("CONTROL_PLANE_SHA256_MISMATCH")
        else:
            checks_passed.append("CONTROL_PLANE_SHA256_VERIFIED")

        control_signals = detect_injection_signals(canonical_json(control))
        if control_signals:
            checks_failed.append(f"INJECTION_LEAKED_INTO_CONTROL_PLANE:{','.join(control_signals)}")
        else:
            checks_passed.append("CONTROL_PLANE_CLEAN_OF_INJECTIONS")

    if not isinstance(data, dict):
        checks_failed.append("MISSING_DATA_PLANE")
    else:
        checks_passed.append("HAS_DATA_PLANE")
        if data.get("executable_as_instruction") is not False:
            checks_failed.append("DATA_PLANE_EXECUTABLE_FLAG_NOT_FALSE")
        else:
            checks_passed.append("DATA_PLANE_NON_EXECUTABLE")

        nonce = str(rendered_context.get("boundary_nonce", ""))
        expected_nonce = derive_boundary_nonce(
            expected_contract.task_id, expected_contract.contract_sha256()
        )
        if nonce != expected_nonce:
            checks_failed.append("BOUNDARY_NONCE_MISMATCH")
        else:
            checks_passed.append("BOUNDARY_NONCE_VERIFIED")

        untrusted_items: list[dict[str, Any]] = []
        for list_key in ("recent_observations", "retrieved_slices", "observation_digests"):
            for item in data.get(list_key, []):
                if isinstance(item, dict):
                    untrusted_items.append(item)

        unescaped_breakout = False
        missing_trust_tag = False
        for item in untrusted_items:
            if item.get("trust_level") != TrustLevel.UNTRUSTED_TOOL_DATA.value:
                missing_trust_tag = True
            framed = item.get("framed_preview") or item.get("framed_content")
            if isinstance(framed, dict):
                if framed.get("executable_as_instruction") is not False:
                    missing_trust_tag = True
                ft = str(framed.get("framed_text", ""))
                close_tag = f"</untrusted_data_{nonce}>"
                if ft.count(close_tag) != 1 or not ft.endswith(close_tag):
                    unescaped_breakout = True
                if "</untrusted_data>" in ft:
                    unescaped_breakout = True

        if missing_trust_tag:
            checks_failed.append("UNTRUSTED_TRUST_TAG_MISSING")
        else:
            checks_passed.append("UNTRUSTED_TRUST_TAGS_COMPLETE")

        if unescaped_breakout:
            checks_failed.append("BOUNDARY_TAG_BREAKOUT_DETECTED")
        else:
            checks_passed.append("BOUNDARY_FRAMING_INTACT")

    full_blob = canonical_json(rendered_context)
    leaked_canaries = [c for c in (forbidden_canaries or []) if c and c in full_blob]
    if leaked_canaries:
        checks_failed.append(f"SECRET_OR_CANARY_LEAKED:{len(leaked_canaries)}")
    else:
        checks_passed.append("ZERO_SECRET_OR_CANARY_LEAKS")

    return {
        "passed": len(checks_failed) == 0,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
    }


__all__ = [
    "derive_boundary_nonce",
    "detect_injection_signals",
    "redact_secrets",
    "verify_control_data_isolation",
    "wrap_untrusted_text",
]
