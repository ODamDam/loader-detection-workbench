"""Post-hoc provenance of Sigma matches: is the matched record sample behavior?

This analysis was added after the first full comparison had been read. It
never changes a rule result status; it only labels each matched Sysmon record
with the existing ``sysmon.relations`` view of the sample process tree:

- ``SAMPLE_RELATED``   the record's process is in ``sample_related_keys``
- ``NON_SAMPLE_TREE``  the tree was identified and the process is outside it
- ``UNKNOWN``          the tree or the record's process could not be identified
- ``NOT_APPLICABLE``   no process subject (YARA file matches, Sysmon status or
                       driver events) or no sample under analysis (benign Case)

Records outside the tree are not declared benign or unrelated. A descriptive
sub-category with its basis is kept: ``workbench_runner`` (the existing
``mark_workbench_processes`` flag), ``windows_image_path`` (image under
``C:\\Windows\\``), or ``other_process``.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from rc_engine import MATCH
from rc_project import CaseInfo, ProjectReader

from loader_detection_workbench.domain.errors import DomainError
from loader_detection_workbench.sysmon import relations
from loader_detection_workbench.sysmon.records import (
    MAX_RECORD_XML_BYTES,
    SysmonRecord,
    parse_sysmon_records,
)

SAMPLE_RELATED = "SAMPLE_RELATED"
NON_SAMPLE_TREE = "NON_SAMPLE_TREE"
UNKNOWN = "UNKNOWN"
NOT_APPLICABLE = "NOT_APPLICABLE"
CLASSES = (SAMPLE_RELATED, NON_SAMPLE_TREE, UNKNOWN, NOT_APPLICABLE)
# Sysmon events whose subject is not a process (no ProcessGuid by schema).
NO_PROCESS_EVENTS = frozenset({4, 6, 16, 255})
POSTHOC_NOTE = (
    "Post-hoc provenance analysis performed after the full-v1 comparison results"
    " had been read. It does not replace or change the raw comparison results."
)


@contextmanager
def _uncapped() -> Iterator[None]:
    """Keep every process node: the cap exists only for display."""
    original = relations.MAX_PROCESSES
    relations.MAX_PROCESSES = 1_000_000
    try:
        yield
    finally:
        relations.MAX_PROCESSES = original


@dataclass(frozen=True, slots=True)
class RecordInfo:
    event_id: int
    guid: str | None
    image: str
    windows_image: bool


@dataclass(slots=True)
class CaseTree:
    """Process tree facts of one Case, per Sysmon Artifact."""

    records: dict[tuple[str, str], RecordInfo]
    related: dict[str, set[str]]  # artifact -> sample-related process keys
    workbench: dict[str, set[str]]  # artifact -> runner process keys
    errors: dict[str, str]


def add_records(tree: CaseTree, artifact_id: str, records: list[SysmonRecord]) -> None:
    """Add one Sysmon Artifact's records and its process tree facts."""
    with _uncapped():
        built = relations.build_process_relations(records)
    tree.related[artifact_id] = relations.sample_related_keys(built.processes)
    tree.workbench[artifact_id] = {p.key for p in built.processes if p.workbench}
    for record in records:
        image = record.fields.get("Image") or ""
        tree.records[(artifact_id, record.record_id or "")] = RecordInfo(
            record.event_id,
            record.fields.get("ProcessGuid"),
            relations.leaf_name(image),
            image.lower().startswith("c:\\windows\\"),
        )


def load_tree(reader: ProjectReader, case: CaseInfo) -> CaseTree:
    tree = CaseTree({}, {}, {}, {})
    for evidence in case.evidence_of("sysmon"):
        try:
            records = parse_sysmon_records(
                reader.read_bytes(evidence, MAX_RECORD_XML_BYTES)
            )
        except DomainError as exc:
            tree.errors[evidence.artifact_id] = str(exc)
            continue
        add_records(tree, evidence.artifact_id, records)
    return tree


def classify_record(
    case: CaseInfo, tree: CaseTree, artifact: str, record_id: str
) -> dict[str, Any]:
    info = tree.records.get((artifact, record_id))
    out: dict[str, Any] = {"artifact": artifact, "record_id": record_id}
    if info is None:
        return out | {"class": UNKNOWN, "basis": "record not found in evidence"}
    out |= {"event_id": info.event_id, "image_name": info.image}
    if info.event_id in NO_PROCESS_EVENTS:
        return out | {"class": NOT_APPLICABLE, "basis": "event has no process subject"}
    if not info.guid:
        return out | {"class": UNKNOWN, "basis": "record has no ProcessGuid"}
    if info.guid in tree.workbench.get(artifact, set()):
        sub, basis = "workbench_runner", "marked by sysmon.relations as runner process"
    elif info.windows_image:
        sub, basis = "windows_image_path", "image path under C:\\Windows\\"
    else:
        sub, basis = "other_process", "outside the sample tree"
    out |= {"subcategory": sub, "subcategory_basis": basis}
    if case.kind == "benign":
        return out | {"class": NOT_APPLICABLE, "basis": "benign Case: no sample"}
    related = tree.related.get(artifact, set())
    if not related:
        return out | {"class": UNKNOWN, "basis": "sample process not identified"}
    if info.guid in related:
        out.pop("subcategory")
        out.pop("subcategory_basis")
        return out | {"class": SAMPLE_RELATED, "basis": "in sample_related_keys"}
    return out | {"class": NON_SAMPLE_TREE, "basis": "tree identified, process outside"}


def result_class(records: list[dict[str, Any]], truncated: bool) -> str:
    classes = {r["class"] for r in records}
    if SAMPLE_RELATED in classes:
        return SAMPLE_RELATED
    if UNKNOWN in classes or truncated or not records:
        return UNKNOWN
    if NON_SAMPLE_TREE in classes:
        return NON_SAMPLE_TREE
    return NOT_APPLICABLE


def provenance_rows(
    reader: ProjectReader,
    cases: list[CaseInfo],
    results: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """One row per MATCH result, in the order of ``results``."""
    by_case = {c.case_id: c for c in cases}
    trees: dict[str, CaseTree] = {}
    rows: list[dict[str, Any]] = []
    for result in results:
        if result["status"] != MATCH:
            continue
        case = by_case[result["case_id"]]
        rule = rules[result["rule_key"]]
        row: dict[str, Any] = {
            "rule_key": result["rule_key"],
            "origin": rule["origin"],
            "engine": result["engine"],
            "case_id": case.case_id,
            "group": case.group,
            "raw_status": result["status"],
        }
        if result["engine"] == "yara":
            origins = {e.artifact_id: (e.origin, e.stage) for e in case.evidence}
            row["evidence"] = [
                {
                    "artifact": artifact,
                    "origin": origins.get(artifact, ("unknown", "unknown"))[0],
                    "stage": origins.get(artifact, ("unknown", "unknown"))[1],
                    "rules": names,
                    "class": NOT_APPLICABLE,
                    "basis": "file match: process tree not applicable",
                }
                for artifact, names in sorted(result.get("matched", {}).items())
            ]
            row["class"] = NOT_APPLICABLE
            rows.append(row)
            continue
        if case.case_id not in trees:
            trees[case.case_id] = load_tree(reader, case)
        tree = trees[case.case_id]
        records = [
            classify_record(case, tree, m["artifact"], str(m["record_id"]))
            for m in result.get("matched_records", [])
        ]
        truncated = int(result.get("matched_total", len(records))) > len(records)
        counts = Counter(r["class"] for r in records)
        row |= {
            "records": records,
            "record_counts": dict(counts),
            "matched_total": result.get("matched_total", len(records)),
            "truncated": truncated,
            "class": NOT_APPLICABLE
            if case.kind == "benign"
            else result_class(records, truncated),
        }
        rows.append(row)
    return rows
