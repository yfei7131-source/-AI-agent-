"""Persistent JSON checkpointing, side-effect idempotency ledger & JSONL trace logger."""

from __future__ import annotations

import json
import pathlib
import re
import time
from typing import Any


_SECRET_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"(api[_-]?key[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._\-]{8,})", re.IGNORECASE),
]


def redact_secrets(value: Any, explicit_secrets: list[str] | None = None) -> Any:
    """Recursively scrub secrets from strings, lists, and dicts before persistence."""
    if isinstance(value, str):
        out = value
        for secret in explicit_secrets or []:
            if secret and len(secret) >= 4:
                out = out.replace(secret, "[REDACTED]")
        out = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", out)
        out = _SECRET_PATTERNS[1].sub("[REDACTED_KEY]", out)
        out = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
        return out
    if isinstance(value, list):
        return [redact_secrets(item, explicit_secrets) for item in value]
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            if any(tok in k.lower() for tok in ("api_key", "secret", "authorization", "password", "token")):
                if isinstance(v, str) and not k.endswith("_tokens"):
                    redacted[k] = "[REDACTED]"
                    continue
            redacted[k] = redact_secrets(v, explicit_secrets)
        return redacted
    return value


class StateStore:
    """File-backed checkpoint & append-only JSONL trace store per task run."""

    def __init__(
        self,
        artifact_dir: pathlib.Path,
        task_id: str,
        explicit_secrets: list[str] | None = None,
    ) -> None:
        self.artifact_dir = pathlib.Path(artifact_dir)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.task_id = task_id
        self.explicit_secrets = explicit_secrets or []
        self.checkpoint_path = self.artifact_dir / f"{task_id}_checkpoint.json"
        self.trace_path = self.artifact_dir / f"{task_id}_trace.jsonl"

    def save_checkpoint(self, state: dict[str, Any]) -> None:
        payload = redact_secrets(state, self.explicit_secrets)
        tmp_path = self.checkpoint_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_path.replace(self.checkpoint_path)

    def load_checkpoint(self) -> dict[str, Any] | None:
        if not self.checkpoint_path.is_file():
            return None
        return json.loads(self.checkpoint_path.read_text(encoding="utf-8"))

    def has_side_effect(self, side_effect_id: str) -> bool:
        ckpt = self.load_checkpoint()
        if not ckpt:
            return False
        return side_effect_id in set(ckpt.get("committed_side_effects", []))

    def record_side_effect(self, side_effect_id: str) -> None:
        ckpt = self.load_checkpoint() or {"task_id": self.task_id, "committed_side_effects": []}
        effects = list(ckpt.get("committed_side_effects", []))
        if side_effect_id not in effects:
            effects.append(side_effect_id)
        ckpt["committed_side_effects"] = effects
        self.save_checkpoint(ckpt)

    def append_trace(self, event_type: str, data: dict[str, Any]) -> None:
        record = {
            "ts": round(time.time(), 6),
            "task_id": self.task_id,
            "event_type": event_type,
            "data": redact_secrets(data, self.explicit_secrets),
        }
        with self.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def read_trace(self) -> list[dict[str, Any]]:
        if not self.trace_path.is_file():
            return []
        return [
            json.loads(line)
            for line in self.trace_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
