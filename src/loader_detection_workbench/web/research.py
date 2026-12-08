"""Read-only Research Evaluation snapshot for the UI.

The snapshot is a versioned JSON summary of stored evaluation results, produced
offline (``experiments/ruleset_compare ... snapshot``) and named by the local
operator when the UI starts. The browser can never choose a file. Missing values
stay ``None`` and are shown as "no record", never as zero.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

SNAPSHOT_FORMAT = "workbench-research-evaluation-snapshot"
SUPPORTED_SCHEMA_VERSIONS = frozenset({1})
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
REQUIRED_FIELDS = (
    "project.internal_id",
    "project.display_id",
    "generated_at",
    "dataset.cases_total",
    "dataset.kinds",
    "evaluations",
    "initial_evaluation",
    "own_rules",
    "comparison.raw",
    "comparison.provenance",
    "comparison.contribution_provenance",
    "comparison.public_yara",
    "policy.scenarios",
    "sources.tool_commits",
    "sources.manifest",
    "limitations",
)
_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|\\\\|/Users/|/home/|/tmp/")
MALWARE_GROUPS = ("dev_detailed", "dev_extra", "unseen")


class SnapshotState(StrEnum):
    NOT_CONFIGURED = "not_configured"
    LOADED = "loaded"
    UNSUPPORTED_SCHEMA = "unsupported_schema"
    INVALID = "invalid"
    PROJECT_MISMATCH = "project_mismatch"
    EMPTY = "empty"


STATE_MESSAGES = {
    SnapshotState.NOT_CONFIGURED: (
        "연구 평가 Snapshot이 설정되지 않았습니다. UI를 시작할 때"
        " --research-snapshot 옵션으로 지정합니다."
    ),
    SnapshotState.LOADED: "저장된 연구 평가 Snapshot을 읽었습니다.",
    SnapshotState.UNSUPPORTED_SCHEMA: "지원하지 않는 Snapshot schema_version입니다.",
    SnapshotState.INVALID: "Snapshot이 손상되었거나 필수 항목이 없습니다.",
    SnapshotState.PROJECT_MISMATCH: (
        "Snapshot이 현재 Project의 평가 결과가 아닙니다. 다른 Project의 결과는 표시하지"
        " 않습니다."
    ),
    SnapshotState.EMPTY: "Snapshot에 표시할 평가 결과가 없습니다.",
}


@dataclass(frozen=True, slots=True)
class ResearchSnapshot:
    state: SnapshotState
    data: dict[str, Any] | None = None
    # Field names only; never a file path or file content.
    detail: str | None = None

    @property
    def message(self) -> str:
        return STATE_MESSAGES[self.state]


def get(data: Any, dotted: str) -> Any:
    """Value at a dotted path, or ``None`` when any part is missing."""
    for key in dotted.split("."):
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def _has_path(data: Any) -> bool:
    if isinstance(data, dict):
        return any(_has_path(v) for v in data.values())
    if isinstance(data, list):
        return any(_has_path(v) for v in data)
    return isinstance(data, str) and bool(_PATH.search(data))


def load_research_snapshot(path: Path | None, project_id: str) -> ResearchSnapshot:
    if path is None:
        return ResearchSnapshot(SnapshotState.NOT_CONFIGURED)
    try:
        if path.stat().st_size > MAX_SNAPSHOT_BYTES:
            return ResearchSnapshot(SnapshotState.INVALID, detail="size limit")
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ResearchSnapshot(SnapshotState.INVALID, detail="file not found")
    except (OSError, UnicodeDecodeError):
        return ResearchSnapshot(SnapshotState.INVALID, detail="unreadable")
    except ValueError:
        return ResearchSnapshot(SnapshotState.INVALID, detail="not JSON")
    if not isinstance(data, dict) or data.get("format") != SNAPSHOT_FORMAT:
        return ResearchSnapshot(SnapshotState.INVALID, detail="format")
    version = data.get("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        return ResearchSnapshot(
            SnapshotState.UNSUPPORTED_SCHEMA,
            detail=f"schema_version {version!r}"[:40],
        )
    missing = [f for f in REQUIRED_FIELDS if get(data, f) is None]
    if missing:
        return ResearchSnapshot(
            SnapshotState.INVALID, detail="missing: " + ", ".join(missing)
        )
    if _has_path(data):
        return ResearchSnapshot(SnapshotState.INVALID, detail="file system path")
    if get(data, "project.internal_id") != project_id:
        return ResearchSnapshot(SnapshotState.PROJECT_MISMATCH)
    if not get(data, "dataset.cases_total") or not (
        get(data, "comparison.raw") or get(data, "policy.scenarios")
    ):
        return ResearchSnapshot(SnapshotState.EMPTY, data)
    return ResearchSnapshot(SnapshotState.LOADED, data)


# -- view model -----------------------------------------------------------------------


def count(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    return None


def frac(numerator: Any, denominator: Any) -> str | None:
    n, d = count(numerator), count(denominator)
    return None if n is None or d is None else f"{n}/{d}"


def short_ids(values: Any) -> str | None:
    if not isinstance(values, list):
        return None
    return ", ".join(str(v).replace("CASE-", "") for v in values) if values else "-"


def _merge_categories(per_group: dict[str, Any], groups: tuple[str, ...]) -> Any:
    out: dict[str, list[str]] = {}
    present = [per_group[g] for g in groups if isinstance(per_group.get(g), dict)]
    if not present:
        return None
    for entry in present:
        for name, cases in (entry.get("categories") or {}).items():
            out.setdefault(name, []).extend(cases)
    return {
        "targets": sum(count(e.get("targets")) or 0 for e in present),
        "static_evaluable": sum(count(e.get("static_evaluable")) or 0 for e in present),
        "categories": {k: sorted(v) for k, v in out.items()},
    }


FINDING_GROUPS = {
    "vm_dependent": ("dynamic_only", "derived_dynamic"),
    "input_only": ("static_only",),
    "undetermined": ("undetermined",),
}


def finding_groups(counts: Any) -> dict[str, int | None] | None:
    """Group recorded finding dependencies; ``None`` when nothing was recorded."""
    if not isinstance(counts, dict):
        return None
    values = {k: count(v) for k, v in counts.items()}
    if any(v is None for v in values.values()):
        return None
    # The recorded counts list only dependency kinds that occur: absent kinds are 0.
    known = {k: v for k, v in values.items() if v is not None}
    out: dict[str, int | None] = {
        name: sum(known.get(k, 0) for k in keys)
        for name, keys in FINDING_GROUPS.items()
    }
    out["total"] = sum(known.values())
    return out


def _policy_view(scenario: dict[str, Any], scope: str) -> dict[str, Any]:
    groups = ("unseen",) if scope == "unseen" else MALWARE_GROUPS
    policies = scenario.get("policies") or {}
    p0 = policies.get("P0") or {}
    rows: list[dict[str, Any]] = []
    for name in ("P1_family", "P1_broad", "P2"):
        p = policies.get(name)
        if not isinstance(p, dict):
            rows.append({"name": name, "missing": True})
            continue
        merged = _merge_categories(p.get("per_group") or {}, groups) or {}
        cats = merged.get("categories") or {}
        benign = (p.get("per_group") or {}).get("benign") or {}
        bound = p.get("vm_upper_bound") or {}
        static_bound = p.get("vm_upper_bound_static_only") or {}
        saved = p.get("verified_savings") or {}
        rows.append(
            {
                "name": name,
                "missing": False,
                "targets": merged.get("targets"),
                "static_evaluable": merged.get("static_evaluable"),
                "static": cats.get("STATIC_MATCH"),
                "reuse": cats.get("RECORD_REUSE"),
                "additional": cats.get("ADDITIONAL_ANALYSIS"),
                "not_evaluable": cats.get("NOT_EVALUABLE"),
                "temporal": p.get("temporal_of_static_matches"),
                "review": p.get("vm_review_candidates"),
                "bound_runs": count(bound.get("runs")),
                "bound_by_status": bound.get("runs_by_status"),
                "bound_seconds": bound.get("seconds_total"),
                "bound_seconds_succeeded": bound.get("seconds_succeeded"),
                "bound_seconds_failed": bound.get("seconds_failed"),
                "static_bound_runs": count(static_bound.get("runs")),
                "static_bound_seconds": static_bound.get("seconds_total"),
                "verified_status": saved.get("status"),
                "verified_records": saved.get("approved_skip_records"),
                "llm_review": p.get("llm_review_candidates"),
                "llm_linked": count(p.get("llm_analyses_linked")),
                "llm_cost": (p.get("llm_cost") or {}).get("status"),
                "benign_static": (p.get("benign") or {}).get("static_matches"),
                "benign_not_evaluable": (p.get("benign") or {}).get("not_evaluable"),
                "benign_targets": benign.get("targets"),
                "benign_evaluable": benign.get("static_evaluable"),
                "risk": p.get("evidence_at_risk_static_candidates"),
                "findings": finding_groups(
                    get(
                        p,
                        "evidence_at_risk_static_candidates.finding_dependency_counts",
                    )
                ),
                "scan_pairs": get(p, "scan_cost.yara_rule_case_pairs"),
                "scan_ms": get(p, "scan_cost.yara_eval_ms"),
            }
        )
    vm = p0.get("vm") or {}
    return {
        "definition": scenario.get("definition"),
        "cases": scenario.get("cases"),
        "p0": {
            "runs": count(vm.get("runs")),
            "by_status": vm.get("runs_by_status"),
            "seconds": vm.get("seconds_total"),
            "seconds_succeeded": vm.get("seconds_succeeded"),
            "seconds_failed": vm.get("seconds_failed"),
            "profiles": p0.get("vm_by_profile"),
            "llm": count(p0.get("llm_analyses")),
            "llm_cases": p0.get("llm_cases"),
            "translation_requests": p0.get("llm_translation_requests"),
        },
        "rows": rows,
    }


def research_view(data: dict[str, Any]) -> dict[str, Any]:
    """Display model; every number comes from the snapshot."""
    initial = data.get("initial_evaluation") or {}
    comparison = data.get("comparison") or {}
    raw = comparison.get("raw") or {}
    prov = comparison.get("provenance") or {}

    def raw_cell(name: str, view: str, group: str) -> dict[str, Any]:
        entry = get(raw, f"{name}.{view}.{group}") or {}
        return {
            "matched": entry.get("matched"),
            "evaluable": entry.get("evaluable"),
            "targets": entry.get("targets"),
            "not_evaluable_cases": entry.get("not_evaluable_cases"),
            "matched_cases": entry.get("matched_cases"),
        }

    sets = [s for s in ("A", "A_high", "B", "B_initial", "C", "A_plus") if s in raw]
    unseen = {
        s: get(prov, f"{s}.unseen") for s in ("A", "B", "C") if get(prov, f"{s}.unseen")
    }
    scenarios = get(data, "policy.scenarios") or {}
    return {
        "overview": {
            "cases_total": get(data, "dataset.cases_total"),
            "malware": get(data, "dataset.kinds.malware"),
            "benign": get(data, "dataset.kinds.benign"),
            "groups": get(data, "dataset.groups"),
            "families": get(data, "dataset.families"),
            "initial_unseen": frac(
                initial.get("unseen_detected"), initial.get("unseen_cases")
            ),
            "initial_unseen_cases": initial.get("unseen_detected"),
            "initial_benign_fp": frac(
                initial.get("benign_false_positive"), initial.get("benign_cases")
            ),
            "initial_runs": count(initial.get("runs")),
            "initial_benchmarks": initial.get("benchmarks"),
            "initial_at": (initial.get("run_window") or [None])[0],
            "initial_rules": initial.get("rules"),
            "later_post_hoc_runs": initial.get("later_post_hoc_runs"),
            "own_yara": get(data, "own_rules.yara"),
            "own_sigma": get(data, "own_rules.sigma"),
            "own_post_hoc": get(data, "own_rules.post_hoc"),
            "reproduction": frac(
                get(data, "reproduction.counts.same"), get(data, "reproduction.total")
            ),
            "evaluations": data.get("evaluations"),
        },
        "set_definitions": comparison.get("set_definitions") or {},
        "set_sizes": comparison.get("set_sizes") or {},
        "raw_rows": [
            {
                "set": s,
                "malware": {
                    v: raw_cell(s, v, "malware") for v in ("any", "yara_input", "sigma")
                },
                "benign": {
                    v: raw_cell(s, v, "benign") for v in ("any", "yara_input", "sigma")
                },
            }
            for s in sets
        ],
        "prov_rows": [
            {"set": s, "m": get(prov, f"{s}.malware") or {}}
            for s in ("A", "B", "C", "A_plus")
            if s in prov
        ],
        "contribution": get(comparison, "contribution_provenance.B_vs_A"),
        "contribution_plus": get(comparison, "contribution_provenance.B_vs_A_plus"),
        "match_counts": comparison.get("match_counts"),
        "confounders": comparison.get("confounders"),
        "public_yara": comparison.get("public_yara"),
        "unseen": unseen,
        "unseen_sigma_not_evaluable": get(prov, "A.unseen.sigma_not_evaluable"),
        "benign": {
            s: {
                "raw_any": raw_cell(s, "any", "benign"),
                "yara_input": raw_cell(s, "yara_input", "benign"),
                "sigma": raw_cell(s, "sigma", "benign"),
            }
            for s in ("A", "B")
            if s in raw
        },
        "initial_benign_cases": initial.get("benign_cases"),
        "s1": _policy_view(scenarios["S1"], "unseen") if "S1" in scenarios else None,
        "s2": _policy_view(scenarios["S2"], "malware") if "S2" in scenarios else None,
        "overlap": get(data, "policy.category_overlap"),
        "policy_definitions": get(data, "policy.policy_definitions") or {},
        "rule_timing": get(data, "policy.rule_timing"),
        "counts_semantics": get(data, "policy.counts_semantics"),
        "sources": data.get("sources") or {},
        "limitations": [
            *(data.get("limitations") or []),
            *(get(data, "policy.limitations") or []),
        ],
        "note": data.get("note"),
        "generated_at": data.get("generated_at"),
        "project": data.get("project"),
    }
