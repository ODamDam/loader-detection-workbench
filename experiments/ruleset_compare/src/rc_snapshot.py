"""Versioned UI snapshot of the research evaluation (T5).

Built only from verified T3/T4 outputs and read-only Project queries. It holds
aggregates, Case IDs and rule identifiers; never file system paths, sample
hashes, Artifact or log content, or external rule text. The Workbench UI reads
it to show the evaluation; it is runtime data and is not committed.
"""

from __future__ import annotations

import re
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

from rc_policy import POLICIES
from rc_project import connect_read_only

SNAPSHOT_FORMAT = "workbench-research-evaluation-snapshot"
SCHEMA_VERSION = 1
MALWARE_GROUPS = ("dev_detailed", "dev_extra", "unseen")
GROUPS = (*MALWARE_GROUPS, "benign")
RAW_VIEWS = ("any", "yara_input", "yara_collected", "sigma")
SETS = ("A", "A_high", "B", "B_initial", "C", "C_high", "A_plus", "C_plus")
SNAPSHOT_NOTE = (
    "Read-only summary of stored evaluation results. The rule comparison, its"
    " provenance analysis and the policy simulation are post-hoc analyses of"
    " stored data, performed after the initial frozen evaluation; no VM run or LLM"
    " call was skipped, and no saving is verified."
)
LIMITATIONS = [
    "Rule comparison, provenance analysis and policy simulation are post-hoc: they"
    " were made after the initial frozen evaluation and after its results were read.",
    "Public rules were acquired on 2026-12-07/08, after every Case; their"
    " availability at analysis time is not verified.",
    "Sample-related classification relies on the sysmon.relations process-tree"
    " heuristic; a match outside the tree is not declared benign (injection or"
    " unlinked processes are possible).",
    "Most benign-group matches come from the Workbench runner PowerShell; they are"
    " observed matches, not confirmed false positives.",
    "Dev and extra Cases were used to write and tune own rules; only the six Unseen"
    " Cases were evaluated independently, and the data set is small.",
    "Saving figures are hypothetical upper bounds from stored run durations,"
    " including failed attempts; verified savings: not validated.",
    "No LLM token or cost record exists; no monetary saving is computed.",
    "Sigma rules run without a field-mapping pipeline; Sysmon collection settings"
    " limit which events exist (unsigned image loads only, isolated network).",
]
_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|\\\\|/Users/|/home/|/tmp/")
_HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
# Hashes of evaluation outputs and of the frozen manifest are provenance; any
# other 64-hex value could be a sample hash and is refused.
_HASH_SECTIONS = ("sources",)


def merge_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Sum counts and join Case lists of several group entries."""
    out: dict[str, Any] = {}
    for entry in entries:
        for key, value in entry.items():
            if isinstance(value, bool):
                continue
            if isinstance(value, int | float):
                out[key] = out.get(key, 0) + value
            elif isinstance(value, list):
                out[key] = sorted({*out.get(key, []), *value})
    return out


def with_malware(per_group: dict[str, Any]) -> dict[str, Any]:
    groups = {g: per_group[g] for g in (*GROUPS, "all") if g in per_group}
    groups["malware"] = merge_entries(
        [per_group[g] for g in MALWARE_GROUPS if g in per_group]
    )
    return groups


def raw_view(
    raw: dict[str, Any], cases: list[dict[str, Any]], name: str, view: str
) -> dict[str, Any]:
    """Raw coverage of one set and view, with the Cases that were not evaluable."""
    status = raw["case_status"][name][view]
    groups = with_malware(raw["coverage"][name][view])
    for group, entry in groups.items():
        members = [
            c["case_id"]
            for c in cases
            if group == "all"
            or c["group"] == group
            or (group == "malware" and c["group"] in MALWARE_GROUPS)
        ]
        entry["not_evaluable_cases"] = sorted(
            c for c in members if status.get(c) not in ("MATCH", "NO_MATCH", "PARTIAL")
        )
    return groups


def initial_evaluation(db: Path, post_hoc_rules: set[str]) -> dict[str, Any]:
    """The stored Unseen evaluation of the rules frozen before it (read-only)."""
    with closing(connect_read_only(db)) as c:
        case_ids = dict(c.execute("SELECT internal_id, display_id FROM cases"))
        runs = c.execute(
            "SELECT display_id, rule_display_id, rule_version, benchmark_display_id,"
            " created_at FROM detection_validation_runs WHERE kind = 'evaluation'"
            " ORDER BY display_id"
        ).fetchall()
        initial = [r for r in runs if r[1] not in post_hoc_rules]
        later = [r for r in runs if r[1] in post_hoc_rules]
        benchmarks = sorted({r[3] for r in initial})
        frozen = dict(
            c.execute("SELECT display_id, frozen_at FROM detection_benchmarks")
        )
        outcomes: dict[str, dict[str, list[str]]] = {}
        roles: dict[str, str] = {}
        for run in initial:
            for cid, role, outcome in c.execute(
                "SELECT case_id, role, outcome FROM detection_validation_results"
                " WHERE run_display_id = ?",
                (run[0],),
            ):
                case = case_ids.get(cid, cid)
                roles[case] = role
                outcomes.setdefault(case, {}).setdefault(outcome, []).append(run[0])
    unseen = sorted(c for c, r in roles.items() if r == "unseen")
    benign = sorted(c for c, r in roles.items() if r != "unseen")
    return {
        "benchmarks": [
            {"display_id": b, "frozen_at": frozen.get(b)} for b in benchmarks
        ],
        "runs": [r[0] for r in initial],
        "rules": sorted({f"{r[1]}@v{r[2]}" for r in initial}),
        "run_window": [initial[0][4], initial[-1][4]] if initial else None,
        "later_post_hoc_runs": [r[0] for r in later],
        "unseen_cases": unseen,
        "unseen_detected": sorted(c for c in unseen if "TP" in outcomes.get(c, {})),
        "unseen_not_evaluable": sorted(
            c for c in unseen if set(outcomes.get(c, {})) == {"not_evaluable"}
        ),
        "benign_cases": benign,
        "benign_false_positive": sorted(
            c for c in benign if "FP" in outcomes.get(c, {})
        ),
        "benign_not_evaluable": sorted(
            c for c in benign if set(outcomes.get(c, {})) == {"not_evaluable"}
        ),
    }


def project_identity(db: Path) -> dict[str, str]:
    with closing(connect_read_only(db)) as c:
        row = c.execute("SELECT display_id, internal_id FROM projects").fetchone()
    return {"display_id": row[0], "internal_id": row[1]}


def _status_counts(results: list[dict[str, Any]], keys: set[str]) -> dict[str, Any]:
    rows = [r for r in results if r["rule_key"] in keys]
    return {
        "status_rows": len(rows),
        "by_status": dict(Counter(r["status"] for r in rows)),
        "matched_cases": sorted({r["case_id"] for r in rows if r["status"] == "MATCH"}),
    }


def build_snapshot(
    *,
    generated_at: str,
    tool_git_head: str | None,
    project: dict[str, str],
    manifest: dict[str, Any],
    manifest_sha: str,
    runs: list[dict[str, Any]],
    results: list[dict[str, Any]],
    primary: dict[str, Any],
    policy_meta: dict[str, Any],
    policy_summary: dict[str, Any],
    policy_decisions: list[dict[str, Any]],
    initial: dict[str, Any],
    sources: dict[str, dict[str, str]],
) -> dict[str, Any]:
    cases = runs[0]["cases"]
    raw, prov, meta = primary["raw"], primary["prov"], primary["meta"]
    rules = [r for r in manifest["rules"] if r["selected"]]
    own = [r for r in rules if r["origin"] == "own"]
    family = {r["rule_key"] for r in rules if "public_yara_family" in r["groups"]}
    broad = {r["rule_key"] for r in rules if "public_yara_broad" in r["groups"]}
    broad_run = next(
        (run for run in runs if run["run"]["groups"] == ["public_yara_broad"]), None
    )
    reproduction = next(
        (run["reproduction"] for run in runs if run.get("reproduction")), None
    )
    s2 = [d for d in policy_decisions if d["scenario"] == "S2"]
    overlap = sorted(
        d["case_id"]
        for d in s2
        if d["policy"]["P2"]["category"] == "STATIC_MATCH"
        and d["policy"]["P0"]["vm_runs_succeeded"] > 0
    )
    snapshot: dict[str, Any] = {
        "format": SNAPSHOT_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "note": SNAPSHOT_NOTE,
        "project": project,
        "dataset": {
            "cases_total": len(cases),
            "kinds": dict(Counter(c["kind"] for c in cases)),
            "groups": dict(Counter(c["group"] for c in cases)),
            "families": dict(
                Counter(c.get("family") for c in cases if c["kind"] == "malware")
            ),
        },
        "evaluations": [
            {
                "kind": "initial_frozen_evaluation",
                "at": (initial.get("run_window") or [None])[0],
                "post_hoc": False,
            },
            {
                "kind": "rule_comparison",
                "at": runs[0]["run"]["started_at"],
                "post_hoc": True,
            },
            {
                "kind": "provenance_analysis",
                "at": meta["generated_at"],
                "post_hoc": True,
            },
            {
                "kind": "policy_simulation",
                "at": policy_meta["generated_at"],
                "post_hoc": True,
            },
        ],
        "initial_evaluation": initial,
        "own_rules": {
            "yara": sum(1 for r in own if r["engine"] == "yara"),
            "sigma": sum(1 for r in own if r["engine"] == "sigma"),
            "initial": sorted(r["rule_key"] for r in own if not r.get("post_hoc")),
            "post_hoc": sorted(r["rule_key"] for r in own if r.get("post_hoc")),
        },
        "reproduction": None
        if reproduction is None
        else {
            "counts": reproduction["counts"],
            "total": len(reproduction["rows"]),
        },
        "comparison": {
            "set_definitions": raw["set_definitions"],
            "set_sizes": raw["set_sizes"],
            "raw": {
                s: {v: raw_view(raw, cases, s, v) for v in RAW_VIEWS}
                for s in SETS
                if s in raw["coverage"]
            },
            "provenance": {
                s: with_malware(prov["coverage"][s])
                for s in SETS
                if s in prov["coverage"]
            },
            "contribution_raw": raw["contribution"],
            "contribution_provenance": prov["contribution"],
            "match_counts": prov["match_counts"],
            "confounders": [
                {
                    "rule": c["rule_key"].rsplit("/", 1)[-1],
                    "origin": c.get("origin"),
                    "cases": c.get("cases"),
                    "record_subcategories": c.get("record_subcategories"),
                    "images": c.get("images"),
                }
                for c in prov.get("confounders", [])
            ],
            "public_yara": {
                "family": {
                    "files": len(family),
                    "rules": sum(
                        int(r.get("rule_count") or 0)
                        for r in rules
                        if r["rule_key"] in family
                    ),
                    **_status_counts(results, family),
                },
                "broad": {
                    "files": len(broad),
                    "rules": sum(
                        int(r.get("rule_count") or 0)
                        for r in rules
                        if r["rule_key"] in broad
                    ),
                    "cases": len(cases),
                    "wall_seconds": None
                    if broad_run is None
                    else round(broad_run["run"]["wall_ms"] / 1000, 1),
                    **_status_counts(results, broad),
                },
                "family_files_in_broad": sorted(family & broad),
                "family_files_not_in_broad": sorted(family - broad),
                "a_plus_note": policy_summary["counts_semantics"]["A_plus"],
            },
            "denominator_note": (
                "targets = Cases of the group; evaluable = Cases whose evidence the"
                " engine could read; not evaluable Cases are never counted as misses"
            ),
        },
        "policy": {
            "scenarios": policy_summary["scenarios"],
            "policy_definitions": dict(POLICIES),
            "rule_timing": policy_summary["rule_timing"],
            "counts_semantics": policy_summary["counts_semantics"],
            "category_overlap": {
                "note": (
                    "categories are exclusive per Case: STATIC_MATCH takes precedence;"
                    " these static candidates also have stored successful VM runs"
                ),
                "s2_static_match_with_stored_vm_runs": overlap,
            },
            "limitations": policy_summary["limitations"],
        },
        "sources": {
            "tool_commits": {
                **{run["dir"].name: run["run"]["tool_git_head"] for run in runs},
                meta.get("name", primary["dir"].name): meta["tool_git_head"],
                "policy-simulation": policy_meta["tool_git_head"],
                "snapshot": tool_git_head,
            },
            "manifest": {
                "sha256": manifest_sha,
                "frozen_at": manifest["frozen_at"],
                "criteria_version": manifest["criteria"]["version"],
                "public_repositories": [
                    {
                        k: r.get(k)
                        for k in ("id", "url", "commit", "commit_date", "license")
                    }
                    for r in manifest.get("repositories", [])
                ],
            },
            "engines": runs[0]["run"]["engines"],
            "project_db_sha256": policy_meta["project_db_sha256"],
            "files": sources,
            "integrity_checks": policy_meta["integrity_checks"]
            + [
                "snapshot inputs hashed again and equal to the policy inputs",
                "project database hash unchanged since the policy simulation",
            ],
            "inputs_unchanged_after_simulation": policy_meta[
                "inputs_unchanged_after_simulation"
            ],
            "posthoc_conflicting_pairs": len(meta["conflicting_pairs"]),
        },
        "limitations": LIMITATIONS,
    }
    problems = sensitive_values(snapshot)
    if problems:
        raise SystemExit("snapshot would expose: " + "; ".join(problems[:5]))
    return snapshot


def sensitive_values(data: Any, path: tuple[str, ...] = ()) -> list[str]:
    """File system paths anywhere, and 64-hex values outside provenance."""
    found: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            found += sensitive_values(value, (*path, str(key)))
    elif isinstance(data, list):
        for item in data:
            found += sensitive_values(item, path)
    elif isinstance(data, str):
        where = ".".join(path)
        if _PATH.search(data):
            found.append(f"path-like value at {where}")
        if _HEX64.search(data) and not (path and path[0] in _HASH_SECTIONS):
            found.append(f"64-hex value at {where}")
    return found
