"""Total, decidable AntWire Policy DSL parser and deny-overrides evaluator (linear O(R * C) termination)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

DEFAULT_POLICY_DSL = """
# AntWire v0.1.1 Default Admission & Action Policy
# Semantics: total, decidable, guaranteed linear termination O(R * C).
# forbid ALWAYS overrides permit; default is DENY (fail-closed).

permit READ when expired == false and any_signer_revoked == false;
permit SANITIZE when stage == "UNTRUSTED" and expired == false and any_signer_revoked == false;
permit VERIFY when stage == "SANITIZED" and expired == false and any_signer_revoked == false;
permit ADMIT when stage == "ORTHOGONALLY_VERIFIED" and eut_state == "RESOLVED" and verifier_count >= 1 and has_evidence_certificate == true;
permit ACT_IRREVERSIBLE when stage == "ADMITTED" and eut_state == "RESOLVED" and verifier_count >= 2 and distinct_verifier_families >= 2 and has_evidence_certificate == true;

forbid ADMIT when same_family_verified == true;
forbid ADMIT when shared_source_overlap == true;
forbid ADMIT when any_verifier_dissent == true;
forbid ADMIT when expired == true;
forbid ADMIT when any_signer_revoked == true;
forbid ADMIT when eut_state == "EXPANDING";
forbid ADMIT when eut_state == "HOLD";
forbid ADMIT when eut_state == "FALSE_RESOLUTION";

forbid ACT_IRREVERSIBLE when same_family_verified == true;
forbid ACT_IRREVERSIBLE when shared_source_overlap == true;
forbid ACT_IRREVERSIBLE when any_verifier_dissent == true;
forbid ACT_IRREVERSIBLE when expired == true;
forbid ACT_IRREVERSIBLE when any_signer_revoked == true;
forbid ACT_IRREVERSIBLE when eut_state != "RESOLVED";
""".strip()

_VALID_ACTIONS = {"READ", "SANITIZE", "VERIFY", "ADMIT", "ACT_IRREVERSIBLE"}
_STMT_RE = re.compile(r"^(permit|forbid)\s+([A-Z_]+)\s+when\s+(.+);$")
_CLAUSE_RE = re.compile(r"^([a-z_][a-z0-9_]*)\s*(==|!=|>=|<=|>|<)\s*(.+)$")

# Static typed schema for AntWire Policy DSL: catches typos in forbid/permit rules and
# operator/type mismatches at parse time (so a typo can NEVER silently disable a forbid rule!).
POLICY_FIELD_TYPES: dict[str, type] = {
    "stage": str,
    "eut_state": str,
    "expired": bool,
    "any_signer_revoked": bool,
    "any_verifier_dissent": bool,
    "dissent_count": int,
    "same_family_verified": bool,
    "shared_source_overlap": bool,
    "has_evidence_certificate": bool,
    "verifier_count": int,
    "distinct_verifier_families": int,
    "has_encrypted_payload": bool,
}
_ORDERED_OPS = {">=", "<=", ">", "<"}


def _parse_literal(raw: str) -> Any:
    s = raw.strip()
    if s == "true":
        return True
    if s == "false":
        return False
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    try:
        return int(s) if "." not in s else float(s)
    except ValueError as exc:
        raise ValueError(f"Invalid policy literal: {raw!r}") from exc


def _split_and_clauses(cond_str: str) -> list[str]:
    """Splits a condition string on top-level ` and ` tokens while respecting double-quoted string literals."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    i = 0
    n = len(cond_str)
    while i < n:
        ch = cond_str[i]
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            i += 1
            continue
        if not in_quotes and cond_str[i : i + 5] == " and ":
            parts.append("".join(buf))
            buf = []
            i += 5
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


@dataclass(frozen=True)
class PolicyClause:
    field: str
    op: str
    value: Any

    def matches(self, ctx: dict[str, Any]) -> bool:
        if self.field not in ctx:
            return False
        lhs = ctx[self.field]
        rhs = self.value
        # Strict runtime type discipline (AW-06): never coerce bool/int or match `!=` on type mismatch!
        if isinstance(lhs, bool) != isinstance(rhs, bool):
            return False
        if isinstance(rhs, str) and not isinstance(lhs, str):
            return False
        if isinstance(rhs, (int, float)) and not isinstance(rhs, bool):
            if isinstance(lhs, bool) or not isinstance(lhs, (int, float)):
                return False
        if self.op == "==":
            return lhs == rhs
        if self.op == "!=":
            return lhs != rhs
        try:
            if self.op == ">=":
                return lhs >= rhs
            if self.op == "<=":
                return lhs <= rhs
            if self.op == ">":
                return lhs > rhs
            if self.op == "<":
                return lhs < rhs
        except TypeError:
            return False
        raise ValueError(f"Unsupported operator: {self.op}")


@dataclass(frozen=True)
class PolicyRule:
    effect: str  # "permit" | "forbid"
    action: str
    clauses: tuple[PolicyClause, ...]
    raw_text: str

    def matches(self, ctx: dict[str, Any]) -> bool:
        return all(c.matches(ctx) for c in self.clauses)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    action: str
    matched_permits: tuple[str, ...]
    matched_forbids: tuple[str, ...]
    reason: str


class PolicyEngine:
    """Guaranteed-terminating deny-overrides policy evaluator (inspired by AWS Cedar)."""

    def __init__(self, rules: list[PolicyRule]) -> None:
        self.rules = tuple(rules)

    @classmethod
    def from_dsl(cls, dsl_text: str) -> "PolicyEngine":
        rules: list[PolicyRule] = []
        for lineno, raw_line in enumerate(dsl_text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m = _STMT_RE.match(line)
            if not m:
                raise ValueError(f"AntWire Policy DSL syntax error on line {lineno}: {line!r}")
            effect, action, cond_str = m.group(1), m.group(2), m.group(3)
            if action not in _VALID_ACTIONS:
                raise ValueError(f"Unknown policy action on line {lineno}: {action!r}")
            clauses: list[PolicyClause] = []
            for part in _split_and_clauses(cond_str):
                cm = _CLAUSE_RE.match(part.strip())
                if not cm:
                    raise ValueError(f"Invalid clause on line {lineno}: {part!r}")
                field, op, lit = cm.group(1), cm.group(2), _parse_literal(cm.group(3))
                if field not in POLICY_FIELD_TYPES:
                    raise ValueError(f"Unknown policy field on line {lineno}: {field!r}")
                expected_t = POLICY_FIELD_TYPES[field]
                if expected_t is bool:
                    if not isinstance(lit, bool):
                        raise ValueError(f"Type mismatch on line {lineno}: field {field!r} requires bool, got {type(lit).__name__}")
                    if op in _ORDERED_OPS:
                        raise ValueError(f"Operator {op!r} is invalid for bool field {field!r} on line {lineno}")
                elif expected_t is int:
                    if isinstance(lit, bool) or not isinstance(lit, (int, float)):
                        raise ValueError(f"Type mismatch on line {lineno}: field {field!r} requires numeric literal, got {type(lit).__name__}")
                elif expected_t is str:
                    if not isinstance(lit, str):
                        raise ValueError(f"Type mismatch on line {lineno}: field {field!r} requires string literal, got {type(lit).__name__}")
                    if op in _ORDERED_OPS:
                        raise ValueError(f"Operator {op!r} is invalid for string field {field!r} on line {lineno}")
                clauses.append(PolicyClause(field, op, lit))
            rules.append(PolicyRule(effect=effect, action=action, clauses=tuple(clauses), raw_text=line))
        return cls(rules)

    def evaluate(self, action: str, ctx: dict[str, Any]) -> PolicyDecision:
        if action not in _VALID_ACTIONS:
            raise ValueError(f"Unknown action: {action!r}")
        # Strict runtime context schema validation (AW-06): any type mismatch fails closed immediately.
        for field, expected_t in POLICY_FIELD_TYPES.items():
            if field not in ctx:
                continue
            val = ctx[field]
            if expected_t is bool and not isinstance(val, bool):
                return PolicyDecision(False, action, (), (), f"invalid_context_type:{field}:expected_bool")
            if expected_t is int and (isinstance(val, bool) or not isinstance(val, (int, float))):
                return PolicyDecision(False, action, (), (), f"invalid_context_type:{field}:expected_numeric")
            if expected_t is str and not isinstance(val, str):
                return PolicyDecision(False, action, (), (), f"invalid_context_type:{field}:expected_str")
        permits: list[str] = []
        forbids: list[str] = []
        for r in self.rules:
            if r.action != action:
                continue
            if r.matches(ctx):
                if r.effect == "forbid":
                    forbids.append(r.raw_text)
                else:
                    permits.append(r.raw_text)
        if forbids:
            return PolicyDecision(False, action, tuple(permits), tuple(forbids), f"denied_by_forbid:{len(forbids)}")
        if permits:
            return PolicyDecision(True, action, tuple(permits), (), "allowed_by_permit")
        return PolicyDecision(False, action, (), (), "default_deny_fail_closed")
