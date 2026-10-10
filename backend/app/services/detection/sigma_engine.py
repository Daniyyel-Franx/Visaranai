"""Sigma detection engine."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, NamedTuple

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
)

from .ocsf_pipeline import get_ocsf_pipeline

RULES_DIR = Path(__file__).parent / "sigma_rules"


class SigmaEngineError(ValueError):
    """Raised when a Sigma rule fails to parse or encounters unsupported features."""
    pass


class Match(NamedTuple):
    rule_title: str
    rule_id: str
    technique_ids: list[str]
    evidence: dict[str, Any]
    tactics: tuple[str, ...] = ()


def _get_field(ev: dict[str, Any], path: str) -> Any:
    curr: Any = ev
    for p in path.split("."):
        if not isinstance(curr, dict) or p not in curr:
            return None
        curr = curr[p]
    return curr


def _to_number(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _match_single_value(sigma_val: Any, candidate: Any, field: str) -> tuple[bool, Any]:
    """Match one concrete field value against a typed pySigma value node."""
    if isinstance(sigma_val, SigmaNull):
        return (candidate is None), None

    if candidate is None:
        return False, None

    if isinstance(sigma_val, SigmaBool):
        if isinstance(candidate, bool):
            return (candidate is sigma_val.boolean), candidate
        return False, None

    if isinstance(sigma_val, SigmaNumber):
        num = _to_number(candidate)
        if num is None:
            return False, None
        return (num == float(sigma_val.number)), candidate

    if isinstance(sigma_val, SigmaCompareExpression):
        num = _to_number(candidate)
        if num is None:
            return False, None
        target = float(sigma_val.number.number)
        op = sigma_val.op
        if op == CompareOperators.LT:
            ok = num < target
        elif op == CompareOperators.LTE:
            ok = num <= target
        elif op == CompareOperators.GT:
            ok = num > target
        elif op == CompareOperators.GTE:
            ok = num >= target
        else:
            raise SigmaEngineError(f"Unsupported Sigma compare operator '{op}' for field '{field}'")
        return ok, candidate

    if isinstance(sigma_val, SigmaRegularExpression):
        pat = str(sigma_val.regexp)
        flags = 0
        if SigmaRegularExpressionFlag.IGNORECASE in sigma_val.flags:
            flags |= re.IGNORECASE
        if SigmaRegularExpressionFlag.MULTILINE in sigma_val.flags:
            flags |= re.MULTILINE
        if SigmaRegularExpressionFlag.DOTALL in sigma_val.flags:
            flags |= re.DOTALL
        try:
            if re.search(pat, str(candidate), flags):
                return True, str(candidate)
        except re.error as e:
            raise SigmaEngineError(f"Invalid regex pattern '{pat}' for field '{field}': {e}") from e
        return False, None

    if isinstance(sigma_val, SigmaString):
        pat = str(sigma_val.to_regex().regexp)
        flags = re.DOTALL
        if not isinstance(sigma_val, SigmaCasedString):
            flags |= re.IGNORECASE
        try:
            if re.fullmatch(pat, str(candidate), flags):
                return True, str(candidate)
        except re.error as e:
            raise SigmaEngineError(f"Invalid regex pattern '{pat}' for field '{field}': {e}") from e
        return False, None

    raise SigmaEngineError(
        f"Unsupported Sigma value type '{type(sigma_val).__name__}' for field '{field}'."
    )


def _evaluate_node(node: Any, event: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Evaluate a pySigma AST node against an event dictionary.

    Returns:
        (matched, evidence_dict)
    """
    if isinstance(node, ConditionAND):
        evidence: dict[str, Any] = {}
        for arg in node.args:
            matched, ev = _evaluate_node(arg, event)
            if not matched:
                return False, {}
            evidence.update(ev)
        return True, evidence

    if isinstance(node, ConditionOR):
        evidence = {}
        any_matched = False
        for arg in node.args:
            matched, ev = _evaluate_node(arg, event)
            if matched:
                any_matched = True
                evidence.update(ev)
        return any_matched, evidence

    if isinstance(node, ConditionNOT):
        # A NOT condition passes if its child fails (filter).
        matched, _ = _evaluate_node(node.args[0], event)
        if not matched:
            return True, {}
        return False, {}

    if isinstance(node, ConditionFieldEqualsValueExpression):
        val = _get_field(event, node.field)
        if isinstance(val, (list, tuple)) and not isinstance(node.value, SigmaNull):
            for item in val:
                ok, matched_val = _match_single_value(node.value, item, node.field)
                if ok:
                    return True, {node.field: matched_val}
            return False, {}

        ok, matched_val = _match_single_value(node.value, val, node.field)
        if ok:
            return True, {node.field: matched_val}
        return False, {}

    if isinstance(node, ConditionValueExpression):
        raise SigmaEngineError(
            "Keyword search without field name is not supported. Rules must specify field names."
        )

    raise SigmaEngineError(f"Unsupported Sigma condition node '{type(node).__name__}'")


class SigmaEngine:
    def __init__(self, rules_dir: Path | str | None = RULES_DIR, rule_yaml: str | None = None):
        self.rules: list[SigmaRule] = []
        pipeline = get_ocsf_pipeline()
        
        if rule_yaml:
            try:
                collection = SigmaCollection.from_yaml(rule_yaml)
                for rule in collection.rules:
                    pipeline.apply(rule)
                    self.rules.append(rule)
            except Exception as e:
                raise SigmaEngineError(f"Failed to parse rule: {e}") from e
            return

        if rules_dir:
            rules_dir = Path(rules_dir)
            if rules_dir.exists():
                for path in sorted(rules_dir.glob("*.yml")):
                    try:
                        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
                        for rule in collection.rules:
                            pipeline.apply(rule)
                            self.rules.append(rule)
                    except Exception as e:
                        raise SigmaEngineError(f"Failed to parse rule {path.name}: {e}") from e

    def evaluate(self, event: dict[str, Any]) -> list[Match]:
        matches = []
        for rule in self.rules:
            if not rule.detection.parsed_condition:
                continue
                
            node = rule.detection.parsed_condition[0].parsed
            matched, evidence = _evaluate_node(node, event)
            if matched:
                technique_ids = []
                tactics = []
                for t in rule.tags:
                    if t.namespace == "attack":
                        if re.match(r"^t\d+", t.name, re.IGNORECASE):
                            # Ensure uppercase technique ID format: "t1566.001" -> "T1566.001"
                            technique_ids.append("T" + t.name[1:].upper())
                        else:
                            tactics.append(t.name.replace("_", " ").title())

                matches.append(Match(
                    rule_title=rule.title,
                    rule_id=str(rule.id) if rule.id else "",
                    technique_ids=technique_ids,
                    evidence=evidence,
                    tactics=tuple(tactics),
                ))
        return matches

    def evaluate_batch(self, events: list[dict[str, Any]]) -> list[list[Match]]:
        return [self.evaluate(ev) for ev in events]


_default_engine = None


def evaluate(event: dict[str, Any]) -> list[Match]:
    global _default_engine
    if _default_engine is None:
        _default_engine = SigmaEngine()
    return _default_engine.evaluate(event)


def evaluate_batch(events: list[dict[str, Any]]) -> list[list[Match]]:
    global _default_engine
    if _default_engine is None:
        _default_engine = SigmaEngine()
    return _default_engine.evaluate_batch(events)
