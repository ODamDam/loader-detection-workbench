"""Read-only collection of the stored records the policy simulation needs (T4).

Everything here is read from the analysis Project with ``mode=ro`` and
``PRAGMA query_only``; Sysmon XML is read through the verified Artifact store
in memory. Nothing is executed, written or sent.
"""

from __future__ import annotations

import json
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

from rc_project import ProjectReader, connect_read_only
from rc_provenance import NO_PROCESS_EVENTS, load_tree

# Tables whose presence would mean the project recorded a decision to skip a
# VM run or an LLM call. None exists in the schema used for this study.
SKIP_DECISION_TABLE_HINTS = ("skip", "decision", "policy")


def seconds_between(start: str | None, end: str | None) -> float | None:
    if not start or not end:
        return None
    parse = datetime.fromisoformat
    return (
        parse(end.replace("Z", "+00:00")) - parse(start.replace("Z", "+00:00"))
    ).total_seconds()


def _table_names(connection: Any) -> set[str]:
    return {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }


def _ai_input_summary(raw: str) -> dict[str, Any]:
    """Shape of the evidence an LLM analysis was given (no content)."""
    try:
        data = json.loads(raw)
    except ValueError:
        return {"readable": False}
    kinds: dict[str, int] = {}
    for artifact in data.get("artifacts") or []:
        kind = str(artifact.get("kind"))
        kinds[kind] = kinds.get(kind, 0) + 1
    sysmon = data.get("sysmon") or {}
    return {
        "readable": True,
        "stage": data.get("stage"),
        "artifact_kinds": kinds,
        "static_entries": len(data.get("static") or []),
        "sysmon_artifacts": int(sysmon.get("artifact_count") or 0),
        "sysmon_records": int(sysmon.get("record_total") or 0),
        "vm_runs": [str(v.get("id")) for v in data.get("vm_runs") or []],
        "recorded": data.get("recorded") or {},
    }


def load_records(db: Path) -> dict[str, Any]:
    """Stored Case, VM, LLM, finding and benchmark records, keyed by display IDs."""
    with closing(connect_read_only(db)) as c:
        tables = _table_names(c)

        def rows(table: str, sql: str) -> list[tuple[Any, ...]]:
            # A module that was never used leaves its tables absent.
            return c.execute(sql).fetchall() if table in tables else []

        case_id = dict(c.execute("SELECT internal_id, display_id FROM cases"))
        registered = dict(c.execute("SELECT display_id, created_at FROM cases"))
        artifact_display = dict(
            c.execute("SELECT internal_id, display_id FROM artifacts")
        )
        artifacts = {
            display: {"kind": kind, "case_id": case_id.get(cid), "created_at": created}
            for display, kind, cid, created in c.execute(
                "SELECT display_id, kind, case_id, created_at FROM artifacts"
            )
        }
        run_rows = rows(
            "execution_runs",
            "SELECT display_id, case_id, profile, status, started_at, finished_at,"
            " error_code, sysmon_artifact_id, event_count FROM execution_runs"
            " ORDER BY display_id",
        )
        runs = [
            {
                "run_id": run_id,
                "case_id": case_id.get(cid),
                "profile": profile,
                "status": status,
                "started_at": started,
                "finished_at": finished,
                "seconds": seconds_between(started, finished),
                "error_code": error,
                "sysmon_artifact": artifact_display.get(sysmon),
                "event_count": events,
            }
            for (
                run_id,
                cid,
                profile,
                status,
                started,
                finished,
                error,
                sysmon,
                events,
            ) in run_rows
        ]
        requests: dict[str, dict[str, Any]] = {}
        if "ai_translations" in tables:
            for analysis, items, request_count, first, last in c.execute(
                "SELECT analysis_display_id, COUNT(*), COUNT(DISTINCT request_sha256),"
                " MIN(created_at), MAX(created_at) FROM ai_translations GROUP BY 1"
            ):
                requests[analysis] = {
                    "translation_items": items,
                    "translation_requests": request_count,
                    "translated_from": first,
                    "translated_to": last,
                }
        analyses = [
            {
                "analysis_id": display,
                "case_id": case_id.get(cid),
                "provider": provider,
                "model": model,
                "input_scope": scope,
                "created_at": created,
                "input": _ai_input_summary(raw),
                **requests.get(
                    display,
                    {"translation_items": 0, "translation_requests": 0},
                ),
            }
            for display, cid, provider, model, scope, created, raw in rows(
                "ai_analyses",
                "SELECT display_id, case_id, provider, model, input_scope, created_at,"
                " input_json FROM ai_analyses ORDER BY display_id",
            )
        ]
        findings = []
        for display, cid, kind, state, source, content, confirmed in rows(
            "findings",
            "SELECT display_id, case_id, kind, state, source, content_json,"
            " confirmed_at FROM findings ORDER BY display_id",
        ):
            body = json.loads(content or "{}")
            findings.append(
                {
                    "finding_id": display,
                    "case_id": case_id.get(cid),
                    "kind": kind,
                    "state": state,
                    "source": source,
                    "evidence": [str(e) for e in body.get("evidence") or []],
                    "refs": [str(f) for f in body.get("findings") or []],
                    "confirmed_at": confirmed,
                }
            )
        memberships: dict[str, list[dict[str, Any]]] = {}
        for bmk, cid, role, frozen in rows(
            "detection_benchmark_members",
            "SELECT m.benchmark_display_id, m.case_id, m.role, b.frozen_at"
            " FROM detection_benchmark_members m JOIN detection_benchmarks b"
            " ON b.display_id = m.benchmark_display_id ORDER BY 1",
        ):
            memberships.setdefault(case_id.get(cid) or cid, []).append(
                {"benchmark": bmk, "role": role, "frozen_at": frozen}
            )
        cost_columns = sorted(
            f"{table}.{row[1]}"
            for table in ("ai_analyses", "ai_translations")
            if table in tables
            for row in c.execute(f"PRAGMA table_info({table})")
            if any(
                word in row[1].lower() for word in ("token", "cost", "price", "usage")
            )
        )
    return {
        "registered_at": registered,
        "artifacts": artifacts,
        "vm_runs": runs,
        "llm_analyses": analyses,
        "findings": findings,
        "benchmarks": memberships,
        "llm_cost_columns": cost_columns,
        "skip_decision_tables": sorted(
            t for t in tables if any(h in t.lower() for h in SKIP_DECISION_TABLE_HINTS)
        ),
    }


def sysmon_counts(
    reader: ProjectReader, case_ids: set[str]
) -> dict[str, dict[str, Any]]:
    """Per Sysmon Artifact: records, and records of the sample process tree."""
    out: dict[str, dict[str, Any]] = {}
    for case in reader.cases():
        if case.case_id not in case_ids:
            continue
        tree = load_tree(reader, case)
        for evidence in case.evidence_of("sysmon"):
            artifact = evidence.artifact_id
            if artifact in tree.errors:
                out[artifact] = {
                    "case_id": case.case_id,
                    "error": tree.errors[artifact],
                }
                continue
            related = tree.related.get(artifact, set())
            records = [info for (a, _), info in tree.records.items() if a == artifact]
            out[artifact] = {
                "case_id": case.case_id,
                "vm_run": evidence.vm_run,
                "records": len(records),
                "process_records": sum(
                    1 for r in records if r.event_id not in NO_PROCESS_EVENTS
                ),
                "sample_processes": len(related),
                "sample_related_records": sum(
                    1 for r in records if r.guid and r.guid in related
                ),
            }
    return out
