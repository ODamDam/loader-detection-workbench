"""Apply rules to a Case's stored evidence with the unchanged Workbench engines.

Matching itself is ``yara_engine.scan`` and ``sigma_engine.matches``; this module
only adds the comparison status around them so that a missing log type, a
missing field, an unreadable evidence file or an unsupported rule is never
reported as an ordinary non-match.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from rc_project import CaseInfo, Evidence, ProjectReader
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import SigmaExists, SigmaNull

from loader_detection_workbench.detection import sigma_engine, yara_engine
from loader_detection_workbench.domain.errors import DomainError, DomainErrorCode
from loader_detection_workbench.sysmon.records import (
    MAX_RECORD_XML_BYTES,
    SysmonRecord,
    parse_sysmon_records,
)

MAX_SAMPLE_BYTES = 64 * 1024 * 1024  # detection.service.MAX_SAMPLE_BYTES
MAX_RECORD_REFS = 200

MATCH = "MATCH"
NO_MATCH = "NO_MATCH"
NOT_EVALUABLE = "NOT_EVALUABLE"
UNSUPPORTED = "UNSUPPORTED"
ERROR = "ERROR"
PARTIAL = "PARTIAL"
STATUSES = (MATCH, NO_MATCH, NOT_EVALUABLE, UNSUPPORTED, ERROR, PARTIAL)


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 3)


@dataclass(slots=True)
class CompiledRule:
    rule_key: str
    engine: str
    status: str  # compiled | UNSUPPORTED | ERROR
    reason: str | None
    compile_ms: float
    compiled: Any = None
    required_fields: frozenset[str] = frozenset()


def compile_rule(rule_key: str, engine: str, content: str) -> CompiledRule:
    start = time.perf_counter()
    try:
        if engine == "yara":
            compiled: Any = yara_engine.compile_rule(content)
            required: frozenset[str] = frozenset()
        else:
            compiled = sigma_engine.compile_rule(content)
            required = required_fields(compiled.conditions)
    except DomainError as exc:
        status = (
            UNSUPPORTED
            if exc.code is DomainErrorCode.UNSUPPORTED_SIGMA_FEATURE
            else ERROR
        )
        return CompiledRule(rule_key, engine, status, str(exc), _ms(start))
    return CompiledRule(
        rule_key, engine, "compiled", None, _ms(start), compiled, required
    )


def required_fields(conditions: Iterable[Any]) -> frozenset[str]:
    """Fields a rule tests positively (not under NOT, not null/exists checks).

    Used only to tell "the needed field was never logged" from a non-match.
    """
    found: set[str] = set()

    def walk(node: Any, negated: bool) -> None:
        if isinstance(node, ConditionNOT):
            for argument in node.args:
                walk(argument, not negated)
        elif isinstance(node, ConditionAND | ConditionOR):
            for argument in node.args:
                walk(argument, negated)
        elif (
            isinstance(node, ConditionFieldEqualsValueExpression)
            and not negated
            and not isinstance(node.value, SigmaNull | SigmaExists)
        ):
            found.add(str(node.field))

    for condition in conditions:
        walk(condition, False)
    return frozenset(found)


# -- per-Case evidence, loaded once ---------------------------------------------


@dataclass(slots=True)
class LoadedCase:
    case: CaseInfo
    samples: list[tuple[Evidence, bytes]] = field(default_factory=list)
    sample_errors: dict[str, str] = field(default_factory=dict)
    sysmon_ids: list[str] = field(default_factory=list)
    sysmon_errors: dict[str, str] = field(default_factory=dict)
    records: list[SysmonRecord] = field(default_factory=list)
    record_artifact: list[str] = field(default_factory=list)
    by_event: dict[int, list[int]] = field(default_factory=dict)
    fields_by_event: dict[int, set[str]] = field(default_factory=dict)
    load_ms: float = 0.0


def load_case(
    reader: ProjectReader, case: CaseInfo, *, yara: bool, sigma: bool
) -> LoadedCase:
    start = time.perf_counter()
    loaded = LoadedCase(case)
    if yara:
        for evidence in case.evidence_of("sample"):
            try:
                loaded.samples.append(
                    (evidence, reader.read_bytes(evidence, MAX_SAMPLE_BYTES))
                )
            except DomainError as exc:
                loaded.sample_errors[evidence.artifact_id] = str(exc)
    if sigma:
        for evidence in case.evidence_of("sysmon"):
            loaded.sysmon_ids.append(evidence.artifact_id)
            try:
                parsed = parse_sysmon_records(
                    reader.read_bytes(evidence, MAX_RECORD_XML_BYTES)
                )
            except DomainError as exc:
                loaded.sysmon_errors[evidence.artifact_id] = str(exc)
                continue
            for record in parsed:
                index = len(loaded.records)
                loaded.records.append(record)
                loaded.record_artifact.append(evidence.artifact_id)
                loaded.by_event.setdefault(record.event_id, []).append(index)
                loaded.fields_by_event.setdefault(record.event_id, set()).update(
                    record.fields
                )
    loaded.load_ms = _ms(start)
    return loaded


def _row(
    rule: CompiledRule, case: CaseInfo, status: str, reason: str | None
) -> dict[str, Any]:
    return {
        "rule_key": rule.rule_key,
        "engine": rule.engine,
        "case_id": case.case_id,
        "status": status,
        "reason": reason,
    }


def evaluate_yara(rule: CompiledRule, loaded: LoadedCase) -> dict[str, Any]:
    case = loaded.case
    if rule.status != "compiled":
        return _row(rule, case, rule.status, rule.reason) | {"eval_ms": 0.0}
    if not case.evidence_of("sample"):
        return _row(rule, case, NOT_EVALUABLE, "no sample evidence") | {"eval_ms": 0.0}
    start = time.perf_counter()
    scanned: list[str] = []
    matched: dict[str, list[str]] = {}
    errors = dict(loaded.sample_errors)
    for evidence, data in loaded.samples:
        try:
            hits = yara_engine.scan(rule.compiled, data)
        except DomainError as exc:
            errors[evidence.artifact_id] = str(exc)
            continue
        scanned.append(evidence.artifact_id)
        if hits:
            matched[evidence.artifact_id] = sorted({hit.rule for hit in hits})
    if matched:
        status, reason = MATCH, None
    elif not scanned:
        status, reason = ERROR, "no sample evidence could be scanned"
    elif errors:
        status, reason = PARTIAL, "some sample evidence could not be scanned"
    else:
        status, reason = NO_MATCH, None
    return _row(rule, case, status, reason) | {
        "scanned": scanned,
        "matched": matched,
        "errors": errors,
        "eval_ms": _ms(start),
    }


def evaluate_sigma(rule: CompiledRule, loaded: LoadedCase) -> dict[str, Any]:
    case = loaded.case
    if rule.status != "compiled":
        return _row(rule, case, rule.status, rule.reason) | {"eval_ms": 0.0}
    if not loaded.sysmon_ids:
        return _row(rule, case, NOT_EVALUABLE, "no sysmon evidence") | {"eval_ms": 0.0}
    if len(loaded.sysmon_errors) == len(loaded.sysmon_ids):
        return _row(rule, case, ERROR, "no sysmon evidence could be parsed") | {
            "errors": dict(loaded.sysmon_errors),
            "eval_ms": 0.0,
        }
    start = time.perf_counter()
    compiled = rule.compiled
    event_ids = (
        sorted(loaded.by_event)
        if compiled.event_ids is None
        else sorted(compiled.event_ids)
    )
    indexes = [i for eid in event_ids for i in loaded.by_event.get(eid, [])]
    base = {"errors": dict(loaded.sysmon_errors), "relevant_records": len(indexes)}
    if not indexes:
        return (
            _row(rule, case, NOT_EVALUABLE, f"log type absent (event ids {event_ids})")
            | base
            | {"eval_ms": _ms(start)}
        )
    try:
        hits = [i for i in indexes if sigma_engine.matches(compiled, loaded.records[i])]
    except DomainError as exc:
        return _row(rule, case, ERROR, str(exc)) | base | {"eval_ms": _ms(start)}
    available = {"EventID"}
    for eid in event_ids:
        available |= loaded.fields_by_event.get(eid, set())
    missing = sorted(rule.required_fields - available)
    if hits:
        status, reason = MATCH, None
    elif missing and len(missing) == len(rule.required_fields):
        status, reason = NOT_EVALUABLE, "referenced fields never logged"
    elif missing:
        status, reason = PARTIAL, "some referenced fields never logged"
    elif loaded.sysmon_errors:
        status, reason = PARTIAL, "some sysmon evidence could not be parsed"
    else:
        status, reason = NO_MATCH, None
    return (
        _row(rule, case, status, reason)
        | base
        | {
            "missing_fields": missing,
            "matched_total": len(hits),
            "matched_records": [
                {
                    "artifact": loaded.record_artifact[i],
                    "record_id": loaded.records[i].record_id,
                    "event_id": loaded.records[i].event_id,
                }
                for i in hits[:MAX_RECORD_REFS]
            ],
            "eval_ms": _ms(start),
        }
    )
