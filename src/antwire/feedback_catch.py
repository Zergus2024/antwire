"""Deterministic Feedback-Catch & Stagnation Guard for AntWire multi-agent retry loops.

Detects exact-repeat patches, A->B->A oscillation cycles, and single-family non-progress
in O(1) via canonical SHA-256 trajectory hashing (<0.1 ms, zero LLM judge calls),
transitioning stalled tasks deterministically to `EutState.HOLD` with an orthogonal
family-handoff recommendation.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from .types import EutState, sha256_canonical


def normalize_proposal_for_hash(proposal: Any, hash_mode: str = "normalized") -> Any:
    """Normalizes a proposal for deterministic stagnation hashing.

    Supported `hash_mode` values:
      - `"normalized"` (default): strips blank/comment lines and collapses whitespace in strings.
      - `"exact"`: hashes exact raw bytes/values without any whitespace normalization.
      - `"ast"`: canonicalizes valid Python source via `ast.dump()` (preserving string-literal whitespace
        like `"hello world"` vs `"helloworld"`), falling back to exact string on non-Python text.
    """
    if hash_mode not in ("normalized", "exact", "ast"):
        raise ValueError(f"Unsupported hash_mode: {hash_mode!r}; expected 'normalized', 'exact', or 'ast'.")
    if hash_mode == "exact":
        return proposal
    if isinstance(proposal, str):
        if hash_mode == "ast":
            try:
                return ast.dump(ast.parse(proposal), include_attributes=False)
            except SyntaxError:
                return proposal
        lines = []
        for ln in proposal.replace("\r\n", "\n").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            lines.append(re.sub(r"\s+", " ", s))
        return "\n".join(lines)
    if isinstance(proposal, dict):
        return {k: normalize_proposal_for_hash(v, hash_mode=hash_mode) for k, v in sorted(proposal.items())}
    if isinstance(proposal, (list, tuple)):
        return [normalize_proposal_for_hash(x, hash_mode=hash_mode) for x in proposal]
    return proposal


@dataclass(frozen=True)
class FeedbackDecision:
    task_id: str
    attempt: int
    status: str  # "PROGRESS" | "HOLD_STAGNATION"
    eut_state: EutState
    reason: str
    proposal_sha256: str
    duplicate_count: int
    switch_family_recommended: bool
    tried_families: tuple[str, ...]


@dataclass
class _TaskTrajectory:
    seen_hashes: dict[str, int] = field(default_factory=dict)
    history: list[str] = field(default_factory=list)
    family_attempts: dict[str, int] = field(default_factory=dict)
    tried_families: list[str] = field(default_factory=list)


class FeedbackCatchGuard:
    """Zero-LLM deterministic stagnation detector preventing infinite retry loops."""

    def __init__(
        self,
        max_duplicate_repeats: int = 2,
        max_attempts_per_family: int = 3,
        hash_mode: str = "normalized",
        max_tasks: int = 10_000,
    ) -> None:
        if max_duplicate_repeats < 2:
            raise ValueError("max_duplicate_repeats must be >= 2.")
        if max_attempts_per_family < 1:
            raise ValueError("max_attempts_per_family must be >= 1.")
        if hash_mode not in ("normalized", "exact", "ast"):
            raise ValueError(f"Unsupported hash_mode: {hash_mode!r}")
        if max_tasks < 1:
            raise ValueError("max_tasks must be >= 1.")
        self.max_duplicate_repeats = max_duplicate_repeats
        self.max_attempts_per_family = max_attempts_per_family
        self.hash_mode = hash_mode
        self.max_tasks = max_tasks
        self._tasks: dict[str, _TaskTrajectory] = {}

    def record_failure(
        self,
        task_id: str,
        producer_family: str,
        proposal: Any,
        error_signature: str = "",
    ) -> FeedbackDecision:
        """Records a failed attempt for `task_id` and returns whether to continue or force `EutState.HOLD`."""
        if task_id not in self._tasks and len(self._tasks) >= self.max_tasks:
            oldest_key = next(iter(self._tasks))
            del self._tasks[oldest_key]
        traj = self._tasks.setdefault(task_id, _TaskTrajectory())
        if producer_family not in traj.tried_families:
            traj.tried_families.append(producer_family)

        norm = normalize_proposal_for_hash(proposal, hash_mode=self.hash_mode)
        prop_hash = sha256_canonical({"norm_proposal": norm})
        traj.seen_hashes[prop_hash] = traj.seen_hashes.get(prop_hash, 0) + 1
        traj.history.append(prop_hash)
        traj.family_attempts[producer_family] = traj.family_attempts.get(producer_family, 0) + 1

        dup_count = traj.seen_hashes[prop_hash]
        fam_att = traj.family_attempts[producer_family]
        total_att = len(traj.history)

        # 1. Exact or cosmetic-only duplicate proposal
        if dup_count >= self.max_duplicate_repeats:
            return FeedbackDecision(
                task_id=task_id,
                attempt=total_att,
                status="HOLD_STAGNATION",
                eut_state=EutState.HOLD,
                reason=f"duplicate_proposal_detected(count={dup_count},err={error_signature[:48]})",
                proposal_sha256=prop_hash,
                duplicate_count=dup_count,
                switch_family_recommended=True,
                tried_families=tuple(traj.tried_families),
            )

        # 2. A -> B -> A oscillation cycle
        if len(traj.history) >= 3 and traj.history[-1] == traj.history[-3]:
            return FeedbackDecision(
                task_id=task_id,
                attempt=total_att,
                status="HOLD_STAGNATION",
                eut_state=EutState.HOLD,
                reason="oscillation_cycle_detected(A->B->A)",
                proposal_sha256=prop_hash,
                duplicate_count=dup_count,
                switch_family_recommended=True,
                tried_families=tuple(traj.tried_families),
            )

        # 3. Single-family non-progress budget exhausted
        if fam_att >= self.max_attempts_per_family:
            return FeedbackDecision(
                task_id=task_id,
                attempt=total_att,
                status="HOLD_STAGNATION",
                eut_state=EutState.HOLD,
                reason=f"family_stagnation_budget_exhausted(family={producer_family},attempts={fam_att})",
                proposal_sha256=prop_hash,
                duplicate_count=dup_count,
                switch_family_recommended=True,
                tried_families=tuple(traj.tried_families),
            )

        return FeedbackDecision(
            task_id=task_id,
            attempt=total_att,
            status="PROGRESS",
            eut_state=EutState.EXPANDING,
            reason="novel_attempt_within_budget",
            proposal_sha256=prop_hash,
            duplicate_count=dup_count,
            switch_family_recommended=False,
            tried_families=tuple(traj.tried_families),
        )

    def reset_task(self, task_id: str) -> None:
        self._tasks.pop(task_id, None)
