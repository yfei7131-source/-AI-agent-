"""P02-PREP-A04 Intra-Task Context & State Management Research Lab.

Research-only pure Python 3 standard library prototype comparing:
  - Mechanism A: Full historical context accumulation
  - Mechanism B: Bounded sliding window (W=6 baseline aligned with P02-01, W=4 sensitivity)
  - Mechanism C: Structured state, on-demand evidence retrieval, and controlled compaction

Epistemic boundaries:
  - UTF-8 byte counts are NEVER presented as real LLM token counts.
  - Deterministic compaction experiments NEVER claim real LLM reasoning improvement.
  - Strictly intra-task context & recovery only; NO cross-task long-term memory.
"""
