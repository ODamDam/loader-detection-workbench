"""Offline staged-analysis policy simulation over stored records (T4).

Asks, per Case, what a static screen of the input file *would* have flagged
before the VM run, which stored VM runs and LLM analyses are linked to those
Cases, and which evidence a skipped VM run would not have produced. Nothing is
skipped, run, called or changed: a static match is neither a malware verdict nor
a sufficient reason to skip analysis, and every saving below is a theoretical
upper bound unless the project holds an approved skip record (it holds none).

Scenarios
- ``S1`` new input: only rules frozen before the first Unseen Case was
  registered (cut-off) are treated as available. Unseen Cases, with the benign
  comparison Cases evaluated by the same rule set. Public rules were acquired
  after every Case, so their results are marked post-hoc.
- ``S2`` re-analysis of stored data with the current frozen rules, all Cases.
  Cases used for rule development are flagged and never presented as an
  independent evaluation.

Policies
- ``P0`` stored VM runs and LLM analyses as they happened (baseline).
- ``P1_family`` / ``P1_broad`` public family / broad Elastic Windows YARA on the
  input file only.
- ``P2`` public (family and broad) and own YARA on the input file, plus, in S2,
  existing records as reuse candidates.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from rc_engine import MATCH, NO_MATCH, PARTIAL
from rc_summary import STAGE_VIEWS, _view_status, case_status

SIM_NOTE = (
    "Offline policy simulation over stored records, performed after the full-v1"
    " comparison and its post-hoc provenance analysis had been read. No VM run or"
    " LLM call was skipped, made or changed. A static match is neither a malware"
    " verdict nor a sufficient condition to skip analysis."
)
SCENARIOS = {
    "S1": (
        "new input: own rules frozen before the first Unseen Case was registered;"
        " Unseen Cases with the benign comparison Cases"
    ),
    "S2": (
        "re-analysis of stored data with the current frozen rules; all Cases;"
        " rule development Cases are not independent"
    ),
}
POLICIES = {
    "P0": "baseline: stored VM runs and LLM analyses as they happened",
    "P1_family": "public family YARA on the input file before any VM run",
    "P1_broad": "public broad Elastic Windows YARA on the input file before any VM run",
    "P2": (
        "public (family and broad) and own YARA on the input file;"
        " in S2 also existing records as reuse candidates"
    ),
}
SCREEN_POLICIES = ("P1_family", "P1_broad", "P2")
LIMITATIONS = [
    "Offline simulation over stored records; no operational skip was applied, so no"
    " saving is verified.",
    "VM upper bounds are stored run durations (including failed attempts caused by the"
    " environment), not the cost a skip would have avoided.",
    "Public rules were acquired after every Case; their initial-time availability is"
    " not verified, so their results are post-hoc in S1.",
    "Dev and extra Cases were used to write and tune own rules; S2 results on them are"
    " not an independent evaluation.",
    "LLM token and cost fields do not exist; only analysis and translation request"
    " counts are reported.",
    "Finding dependency uses recorded evidence links only; findings without links stay"
    " undetermined and no importance score is assigned.",
    "Six Unseen Cases and seven benign Cases are too few to generalise.",
]

STATIC_MATCH = "STATIC_MATCH"
RECORD_REUSE = "RECORD_REUSE"
ADDITIONAL_ANALYSIS = "ADDITIONAL_ANALYSIS"
STATIC_NOT_EVALUABLE = "NOT_EVALUABLE"
CATEGORIES = (STATIC_MATCH, RECORD_REUSE, ADDITIONAL_ANALYSIS, STATIC_NOT_EVALUABLE)
NO_RULES = "NO_RULES"
EVALUATED = frozenset({MATCH, NO_MATCH, PARTIAL})

VERIFIED_SAVINGS = {
    "status": "unverified",
    "approved_skip_records": 0,
    "vm_runs": 0,
    "vm_seconds": 0.0,
    "llm_analyses": 0,
    "basis": "no recorded decision to skip a VM run or LLM call exists",
}


# -- static screening --------------------------------------------------------------


def stage_ids(case: dict[str, Any]) -> dict[str, set[str]]:
    return {
        view: {e["artifact_id"] for e in case["evidence"] if e["origin"] in origins}
        for view, origins in STAGE_VIEWS.items()
    }


def screen(
    case: dict[str, Any],
    rule_keys: set[str],
    results: list[dict[str, Any]],
    view: str = "yara_input",
) -> dict[str, Any]:
    """Case status of YARA ``rule_keys`` through one evidence stage view.

    ``yara_input`` sees only files present before any VM run, so files collected
    by a VM run can never make a static candidate.
    """
    if not rule_keys:
        return {"status": NO_RULES, "matched_rules": [], "eval_ms": 0.0}
    ids = stage_ids(case)
    rows = [
        r
        for r in results
        if r["case_id"] == case["case_id"]
        and r["rule_key"] in rule_keys
        and r["engine"] == "yara"
    ]
    statuses = [_view_status(r, view, ids) for r in rows]
    return {
        "status": case_status([s for s in statuses if s != "skip"]),
        "matched_rules": sorted(
            r["rule_key"] for r, s in zip(rows, statuses, strict=True) if s == MATCH
        ),
        "eval_ms": round(sum(float(r.get("eval_ms") or 0) for r in rows), 3),
    }


def category(static_status: str, reuse_allowed: bool, records_exist: bool) -> str:
    if static_status == MATCH:
        return STATIC_MATCH
    if static_status not in EVALUATED:
        return STATIC_NOT_EVALUABLE
    if reuse_allowed and records_exist:
        return RECORD_REUSE
    return ADDITIONAL_ANALYSIS


# -- evidence a skipped VM run would not have produced -----------------------------


def artifact_stage(
    artifact: str, case: dict[str, Any], artifacts: dict[str, dict[str, Any]]
) -> str:
    """``static`` when available before any VM run, else ``dynamic``."""
    origin = {e["artifact_id"]: e["origin"] for e in case["evidence"]}.get(artifact)
    if origin in ("input", "benign_reference", "other_sample"):
        return "static"
    if origin in ("vm_collected", "sysmon"):
        return "dynamic"
    kind = (artifacts.get(artifact) or {}).get("kind")
    if kind == "static":  # static analysis report of the input file
        return "static"
    if kind in ("sysmon", "other"):  # Sysmon XML, VM run metadata
        return "dynamic"
    return "unknown"


def classify_findings(
    findings: list[dict[str, Any]],
    case: dict[str, Any],
    artifacts: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Dependency of each analyst finding on VM evidence, from recorded links only.

    Evidence findings follow the stage of the cited Artifacts; link and mechanism
    findings follow the findings they cite. Findings without any recorded link
    stay ``undetermined``: no importance score is invented.
    """
    by_id = {f["finding_id"]: f for f in findings}
    memo: dict[str, str] = {}

    def resolve(fid: str, seen: frozenset[str]) -> str:
        if fid in memo:
            return memo[fid]
        finding = by_id.get(fid)
        if finding is None or fid in seen:
            return "undetermined"
        if finding["evidence"]:
            stages = {
                artifact_stage(e.split(":", 1)[0], case, artifacts)
                for e in finding["evidence"]
            }
            if "unknown" in stages:
                result = "undetermined"
            elif stages == {"static"}:
                result = "static_only"
            elif stages == {"dynamic"}:
                result = "dynamic_only"
            else:
                result = "mixed"
        elif finding["refs"]:
            parts = {resolve(r, seen | {fid}) for r in finding["refs"]}
            if parts & {"dynamic_only", "mixed", "derived_dynamic"}:
                result = "derived_dynamic"
            elif parts <= {"static_only", "derived_static"}:
                result = "derived_static"
            else:
                result = "undetermined"
        else:
            result = "undetermined"
        memo[fid] = result
        return result

    return [
        {
            "finding_id": f["finding_id"],
            "kind": f["kind"],
            "state": f["state"],
            "dependency": resolve(f["finding_id"], frozenset()),
        }
        for f in findings
    ]


def evidence_at_risk(
    case: dict[str, Any],
    runs: list[dict[str, Any]],
    sysmon: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
    analyses: list[dict[str, Any]],
    artifacts: dict[str, dict[str, Any]],
    sigma_raw: dict[str, str],
    sigma_sample: dict[str, str],
    collected_yara: dict[str, str],
) -> dict[str, Any]:
    succeeded = [r for r in runs if r["status"] == "succeeded"]
    sysmon_ids = sorted(
        a for a, s in sysmon.items() if s.get("case_id") == case["case_id"]
    )
    classified = classify_findings(findings, case, artifacts)
    return {
        "vm_runs_succeeded": [r["run_id"] for r in succeeded],
        "vm_collected_files": sorted(
            e["artifact_id"] for e in case["evidence"] if e["origin"] == "vm_collected"
        ),
        "sysmon_artifacts": sysmon_ids,
        "sysmon_records": sum(int(sysmon[a].get("records") or 0) for a in sysmon_ids),
        "sysmon_event_count_recorded": sum(
            int(r.get("event_count") or 0) for r in succeeded
        ),
        "sample_related_records": sum(
            int(sysmon[a].get("sample_related_records") or 0) for a in sysmon_ids
        ),
        "sysmon_read_errors": sorted(a for a in sysmon_ids if "error" in sysmon[a]),
        "sigma_raw": sigma_raw,
        "sigma_sample": sigma_sample,
        "collected_file_yara": collected_yara,
        "findings": classified,
        "finding_dependency_counts": dict(Counter(f["dependency"] for f in classified)),
        "llm_analyses_with_vm_evidence": [
            a["analysis_id"]
            for a in analyses
            if (a.get("input") or {}).get("sysmon_artifacts", 0) > 0
        ],
    }


# -- per-Case decisions ------------------------------------------------------------


def _run_view(run: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "run_id",
        "profile",
        "status",
        "started_at",
        "finished_at",
        "seconds",
        "error_code",
    )
    return {k: run.get(k) for k in keys}


def _llm_view(analysis: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    finished = [
        r["finished_at"]
        for r in runs
        if r["status"] == "succeeded" and r["finished_at"]
    ]
    given = analysis.get("input") or {}
    return {
        "analysis_id": analysis["analysis_id"],
        "provider": analysis["provider"],
        "model": analysis["model"],
        "created_at": analysis["created_at"],
        "after_successful_vm_run": bool(finished)
        and min(finished) < analysis["created_at"],
        "evidence_at_call": {
            "static_entries": given.get("static_entries", 0),
            "sysmon_artifacts": given.get("sysmon_artifacts", 0),
            "sysmon_records": given.get("sysmon_records", 0),
            "vm_runs_listed": given.get("vm_runs", []),
        },
        "translation_requests": analysis.get("translation_requests", 0),
        "translation_items": analysis.get("translation_items", 0),
    }


def rule_pools(manifest: dict[str, Any]) -> dict[str, Any]:
    rules = [r for r in manifest["rules"] if r["selected"]]
    own = [r for r in rules if "own_yara" in r["groups"]]
    return {
        "family": {r["rule_key"] for r in rules if "public_yara_family" in r["groups"]},
        "broad": {r["rule_key"] for r in rules if "public_yara_broad" in r["groups"]},
        "own": {r["rule_key"]: r for r in own},
    }


def simulate(
    *,
    manifest: dict[str, Any],
    cases: list[dict[str, Any]],
    results: list[dict[str, Any]],
    raw: dict[str, Any],
    prov: dict[str, Any],
    records: dict[str, Any],
    sysmon: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    pools = rule_pools(manifest)
    public_snapshot = manifest.get("frozen_at") or ""
    registered = records["registered_at"]
    unseen = [c["case_id"] for c in cases if c["group"] == "unseen"]
    cutoff = min(registered[c] for c in unseen) if unseen else ""
    own_all = set(pools["own"])
    own_initial = {k for k, r in pools["own"].items() if not r.get("post_hoc")}
    own_s1 = {
        k for k, r in pools["own"].items() if r["frozen_at"] and r["frozen_at"] < cutoff
    }
    runs_by_case: dict[str, list[dict[str, Any]]] = {}
    for run in records["vm_runs"]:
        runs_by_case.setdefault(run["case_id"], []).append(run)
    llm_by_case: dict[str, list[dict[str, Any]]] = {}
    for analysis in records["llm_analyses"]:
        llm_by_case.setdefault(analysis["case_id"], []).append(analysis)
    findings_by_case: dict[str, list[dict[str, Any]]] = {}
    for finding in records["findings"]:
        findings_by_case.setdefault(finding["case_id"], []).append(finding)

    scopes = {
        "S1": [c for c in cases if c["group"] in ("unseen", "benign")],
        "S2": list(cases),
    }
    decisions: list[dict[str, Any]] = []
    for scenario, scope in scopes.items():
        own_set = own_s1 if scenario == "S1" else own_all
        sets = ("A", "B_initial") if scenario == "S1" else ("A", "B")
        for case in scope:
            cid = case["case_id"]
            reg = registered.get(cid, "")
            runs = runs_by_case.get(cid, [])
            analyses = llm_by_case.get(cid, [])
            findings = findings_by_case.get(cid, [])
            memberships = records["benchmarks"].get(cid, [])
            development = [m for m in memberships if not m["frozen_at"]]
            malware = case["kind"] == "malware"
            late_own = sorted(k for k in own_set if pools["own"][k]["frozen_at"] >= reg)
            if scenario == "S1" and case["group"] == "unseen":
                own_temporal = (
                    "verified_before_registration"
                    if not late_own
                    else "rule_after_registration"
                )
            elif scenario == "S1":
                own_temporal = "comparison_case_same_rule_set"
            else:
                own_temporal = "post_hoc_reanalysis"
            public_temporal = (
                "post_hoc_snapshot" if public_snapshot >= reg else "before_registration"
            )
            static = {
                "public_family": screen(case, pools["family"], results)
                | {"temporal": public_temporal},
                "public_broad": screen(case, pools["broad"], results)
                | {"temporal": public_temporal},
                "own": screen(case, own_set, results)
                | {"temporal": own_temporal, "rules": sorted(own_set)},
            }
            own_versions = {
                "initial": screen(case, own_initial, results)["status"],
                "current": screen(case, own_all, results)["status"],
            }
            own_versions["differs"] = own_versions["initial"] != own_versions["current"]
            succeeded = [r for r in runs if r["status"] == "succeeded"]
            records_exist = bool(succeeded)
            policy: dict[str, Any] = {
                "P0": {
                    "vm_runs": len(runs),
                    "vm_runs_succeeded": len(succeeded),
                    "vm_seconds": round(sum(r["seconds"] or 0 for r in runs), 1),
                    "llm_analyses": len(analyses),
                    "llm_translation_requests": sum(
                        a.get("translation_requests", 0) for a in analyses
                    ),
                }
            }
            for name, keys in (
                ("P1_family", pools["family"]),
                ("P1_broad", pools["broad"]),
                ("P2", pools["family"] | pools["broad"] | own_set),
            ):
                screened = screen(case, keys, results)
                reuse_allowed = name == "P2" and scenario == "S2"
                cat = category(screened["status"], reuse_allowed, records_exist)
                review = malware and cat in (STATIC_MATCH, RECORD_REUSE)
                matched = screened["matched_rules"]
                if name == "P2" and scenario == "S1" and matched:
                    temporal = (
                        own_temporal
                        if set(matched) <= own_set
                        else "includes_post_hoc_public_rules"
                    )
                elif name.startswith("P1"):
                    temporal = public_temporal
                else:
                    temporal = (
                        own_temporal if scenario == "S1" else "post_hoc_reanalysis"
                    )
                reasons = []
                if cat == STATIC_MATCH:
                    reasons.append(f"input-file YARA match: {', '.join(matched)}")
                elif cat == RECORD_REUSE:
                    reasons.append(
                        "stored successful VM run(s): "
                        + ", ".join(r["run_id"] for r in succeeded)
                    )
                elif cat == STATIC_NOT_EVALUABLE:
                    reasons.append(f"no input-file YARA result ({screened['status']})")
                else:
                    reasons.append("input file screened, no match")
                policy[name] = {
                    "static_status": screened["status"],
                    "matched_rules": matched,
                    "temporal": temporal,
                    "category": cat,
                    "records_exist": records_exist if reuse_allowed else None,
                    "reuse_sufficiency": "unverified"
                    if reuse_allowed and records_exist
                    else None,
                    "vm_review_candidate": review,
                    "llm_review_candidate": review and bool(analyses),
                    "benign_static_match": not malware and cat == STATIC_MATCH,
                    "reasons": reasons,
                }
            undetermined = []
            if public_temporal == "post_hoc_snapshot":
                undetermined.append(
                    "public rule snapshot acquired after this Case: initial-time"
                    " availability of these rules is not verified"
                )
            if records_exist and scenario == "S2":
                undetermined.append(
                    "whether stored records suffice to skip a re-run is not recorded"
                )
            if not analyses:
                undetermined.append("no LLM analysis recorded for this Case")
            decisions.append(
                {
                    "scenario": scenario,
                    "case_id": cid,
                    "kind": case["kind"],
                    "group": case["group"],
                    "family": case.get("family"),
                    "sample_id": case.get("sample_id"),
                    "registered_at": reg,
                    "rule_development": {
                        "used": bool(development),
                        "benchmarks": development,
                        "independent_evaluation": scenario == "S1"
                        and case["group"] == "unseen",
                    },
                    "static": static,
                    "own_initial_vs_current": own_versions,
                    "vm_runs": [_run_view(r) for r in runs],
                    "llm_analyses": [_llm_view(a, runs) for a in analyses],
                    "policy": policy,
                    "evidence_at_risk": evidence_at_risk(
                        case,
                        runs,
                        sysmon,
                        findings,
                        analyses,
                        records["artifacts"],
                        {s: raw["case_status"][s]["sigma"][cid] for s in sets},
                        {s: prov["case_status_sigma_sample"][s][cid] for s in sets},
                        {s: raw["case_status"][s]["yara_collected"][cid] for s in sets},
                    )
                    if malware
                    else None,
                    "undetermined": undetermined,
                }
            )
    summary = summarize_policies(
        decisions,
        records,
        results,
        pools,
        {"S1": own_s1, "S2": own_all},
        cases,
    )
    broad_rows = [r for r in results if r["rule_key"] in pools["broad"]]
    broad_rules = sum(
        int(r.get("rule_count") or 0)
        for r in manifest["rules"]
        if r["rule_key"] in pools["broad"]
    )
    summary["counts_semantics"] = {
        "broad_status_rows": (
            f"{len(broad_rows)} file-level statuses = {len(pools['broad'])} rule files"
            f" x {len(cases)} Cases; the files hold"
            f" {broad_rules}"
            " individual YARA rules"
        ),
        "A_plus": (
            "alternative set that replaces the family YARA files by the broad Elastic"
            " Windows files (plus public Sigma); not a superset of A: the"
            " signature-base family file is not a broad member"
        ),
        "static_view": (
            "YARA on files present before any VM run (input, benign reference)"
        ),
    }
    summary["denominators"] = {
        s: {
            g: {
                k: v
                for k, v in body.items()
                if k
                in (
                    "targets",
                    "sigma_evaluable",
                    "yara_input_evaluable",
                    "yara_collected_evaluable",
                )
            }
            for g, body in prov["coverage"][s].items()
        }
        for s in ("A", "A_plus", "B", "B_initial")
        if s in prov["coverage"]
    }
    summary["limitations"] = LIMITATIONS
    summary["rule_timing"] = {
        "public_repository_commit_dates": {
            r["id"]: r.get("commit_date") for r in manifest.get("repositories", [])
        },
        "s1_cutoff": cutoff,
        "s1_cutoff_basis": "earliest registration of an Unseen Case",
        "public_snapshot_at": public_snapshot,
        "own_yara": {
            k: {
                "frozen_at": r["frozen_at"],
                "post_hoc": r.get("post_hoc"),
                "in_s1": k in own_s1,
            }
            for k, r in sorted(pools["own"].items())
        },
    }
    return decisions, summary


# -- aggregation --------------------------------------------------------------------


def vm_bound(run_ids: set[str], runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Stored VM runs linked to candidate Cases; each run counted once."""
    linked = {r["run_id"]: r for r in runs if r["run_id"] in run_ids}
    by_status = Counter(r["status"] for r in linked.values())
    return {
        "label": (
            "theoretical upper bound: stored runs linked to candidates, not savings"
        ),
        "runs": sorted(linked),
        "runs_by_status": dict(by_status),
        "seconds_total": round(sum(r["seconds"] or 0 for r in linked.values()), 1),
        "seconds_succeeded": round(
            sum(
                r["seconds"] or 0 for r in linked.values() if r["status"] == "succeeded"
            ),
            1,
        ),
        "seconds_failed": round(
            sum(
                r["seconds"] or 0 for r in linked.values() if r["status"] != "succeeded"
            ),
            1,
        ),
    }


def _ids(values: list[str]) -> list[str]:
    return sorted(values)


def summarize_policies(
    decisions: list[dict[str, Any]],
    records: dict[str, Any],
    results: list[dict[str, Any]],
    pools: dict[str, Any],
    own_by_scenario: dict[str, set[str]],
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    out: dict[str, Any] = {"scenarios": {}}
    collected_cases = {
        c["case_id"]
        for c in cases
        if any(e["origin"] == "vm_collected" for e in c["evidence"])
    }
    for scenario in SCENARIOS:
        rows = [d for d in decisions if d["scenario"] == scenario]
        scope_ids = {d["case_id"] for d in rows}
        runs = [r for r in records["vm_runs"] if r["case_id"] in scope_ids]
        analyses = [a for a in records["llm_analyses"] if a["case_id"] in scope_ids]
        groups = sorted({d["group"] for d in rows})
        policies: dict[str, Any] = {
            "P0": {
                "cases": len(rows),
                "vm": vm_bound({r["run_id"] for r in runs}, runs)
                | {"label": "stored VM runs of the scenario Cases (baseline)"},
                "vm_by_profile": dict(Counter(r["profile"] for r in runs)),
                "llm_analyses": _ids([a["analysis_id"] for a in analyses]),
                "llm_cases": _ids(sorted({a["case_id"] for a in analyses})),
                "llm_translation_requests": sum(
                    a.get("translation_requests", 0) for a in analyses
                ),
                "llm_translation_items": sum(
                    a.get("translation_items", 0) for a in analyses
                ),
            }
        }
        for name in SCREEN_POLICIES:
            keys = {
                "P1_family": pools["family"],
                "P1_broad": pools["broad"],
                "P2": pools["family"] | pools["broad"] | own_by_scenario[scenario],
            }[name]
            per_group: dict[str, Any] = {}
            for group in [*groups, "all"]:
                members = [d for d in rows if group in ("all", d["group"])]
                cats: dict[str, list[str]] = {c: [] for c in CATEGORIES}
                for d in members:
                    cats[d["policy"][name]["category"]].append(d["case_id"])
                per_group[group] = {
                    "targets": len(members),
                    "static_evaluable": len(
                        [
                            d
                            for d in members
                            if d["policy"][name]["static_status"] in EVALUATED
                        ]
                    ),
                    "categories": cats,
                }
            review = [d for d in rows if d["policy"][name]["vm_review_candidate"]]
            review_ids = {d["case_id"] for d in review}
            static_review = [
                d for d in review if d["policy"][name]["category"] == STATIC_MATCH
            ]
            linked_runs = {r["run_id"] for r in runs if r["case_id"] in review_ids}
            static_runs = {
                r["run_id"]
                for r in runs
                if r["case_id"] in {d["case_id"] for d in static_review}
            }
            llm_review = [d for d in rows if d["policy"][name]["llm_review_candidate"]]
            risk = [
                d["evidence_at_risk"] for d in static_review if d["evidence_at_risk"]
            ]
            scenario_sets = ("A", "B_initial") if scenario == "S1" else ("A", "B")
            finding_counts: Counter[str] = Counter()
            for r in risk:
                finding_counts.update(r["finding_dependency_counts"])
            scan_pairs = [
                r
                for r in results
                if r["rule_key"] in keys
                and r["case_id"] in scope_ids
                and r["engine"] == "yara"
            ]
            temporal = Counter(
                d["policy"][name]["temporal"]
                for d in rows
                if d["policy"][name]["category"] == STATIC_MATCH
            )
            policies[name] = {
                "rule_files": len(keys),
                "per_group": per_group,
                "temporal_of_static_matches": dict(temporal),
                "vm_review_candidates": _ids([d["case_id"] for d in review]),
                "vm_review_by_category": {
                    c: _ids(
                        [
                            d["case_id"]
                            for d in review
                            if d["policy"][name]["category"] == c
                        ]
                    )
                    for c in (STATIC_MATCH, RECORD_REUSE)
                },
                "vm_upper_bound": vm_bound(linked_runs, runs),
                "vm_upper_bound_static_only": vm_bound(static_runs, runs),
                "verified_savings": dict(VERIFIED_SAVINGS),
                "llm_review_candidates": _ids([d["case_id"] for d in llm_review]),
                "llm_analyses_linked": _ids(
                    [a["analysis_id"] for d in llm_review for a in d["llm_analyses"]]
                ),
                "llm_cost": {
                    "status": "not_recorded",
                    "cost_columns": records.get("llm_cost_columns", []),
                },
                "evidence_at_risk_static_candidates": {
                    "cases": _ids([d["case_id"] for d in static_review]),
                    "vm_runs_succeeded": sum(len(r["vm_runs_succeeded"]) for r in risk),
                    "vm_collected_files": sum(
                        len(r["vm_collected_files"]) for r in risk
                    ),
                    "sysmon_artifacts": sum(len(r["sysmon_artifacts"]) for r in risk),
                    "sysmon_records": sum(r["sysmon_records"] for r in risk),
                    "sample_related_records": sum(
                        r["sample_related_records"] for r in risk
                    ),
                    "sigma_sample_match_cases": {
                        s: _ids(
                            [
                                d["case_id"]
                                for d in static_review
                                if d["evidence_at_risk"]
                                and d["evidence_at_risk"]["sigma_sample"].get(s)
                                == "SAMPLE_MATCH"
                            ]
                        )
                        for s in scenario_sets
                    },
                    "collected_yara_match_cases": {
                        s: _ids(
                            [
                                d["case_id"]
                                for d in static_review
                                if d["evidence_at_risk"]
                                and d["evidence_at_risk"]["collected_file_yara"].get(s)
                                == MATCH
                            ]
                        )
                        for s in scenario_sets
                    },
                    "finding_dependency_counts": dict(finding_counts),
                    "llm_analyses_with_vm_evidence": _ids(
                        [a for r in risk for a in r["llm_analyses_with_vm_evidence"]]
                    ),
                },
                "benign": {
                    "static_matches": _ids(
                        [
                            d["case_id"]
                            for d in rows
                            if d["policy"][name]["benign_static_match"]
                        ]
                    ),
                    "not_evaluable": _ids(
                        [
                            d["case_id"]
                            for d in rows
                            if d["kind"] == "benign"
                            and d["policy"][name]["category"] == STATIC_NOT_EVALUABLE
                        ]
                    ),
                },
                "scan_cost": {
                    "yara_rule_case_pairs": len(scan_pairs),
                    "yara_eval_ms": round(
                        sum(float(r.get("eval_ms") or 0) for r in scan_pairs), 1
                    ),
                    "yara_eval_ms_cases_without_collected_files": round(
                        sum(
                            float(r.get("eval_ms") or 0)
                            for r in scan_pairs
                            if r["case_id"] not in collected_cases
                        ),
                        1,
                    ),
                    "cases_with_collected_files": _ids(
                        sorted(collected_cases & scope_ids)
                    ),
                    "note": (
                        "eval time is per (rule file, Case) and also covers"
                        " VM-collected files of the listed Cases; compile time is"
                        " reported once per run"
                    ),
                },
            }
        out["scenarios"][scenario] = {
            "definition": SCENARIOS[scenario],
            "cases": _ids(sorted(scope_ids)),
            "policies": policies,
        }
    return out


# -- report ---------------------------------------------------------------------------


def _list(values: list[str]) -> str:
    return ", ".join(v.replace("CASE-", "") for v in values) if values else "-"


def _p0_line(p0: dict[str, Any]) -> str:
    vm = p0["vm"]
    return (
        f"- P0 기준선: VM 실행 {len(vm['runs'])}회 {vm['runs_by_status']},"
        f" 기록 시간 {vm['seconds_total']}초"
        f"(성공 {vm['seconds_succeeded']}, 실패 {vm['seconds_failed']});"
        f" 프로파일 {p0['vm_by_profile']};"
        f" LLM 분석 {len(p0['llm_analyses'])}건(Case {_list(p0['llm_cases'])}),"
        f" 번역 요청 {p0['llm_translation_requests']}건"
        f"(항목 {p0['llm_translation_items']})"
    )


def _group_row(name: str, group: str, g: dict[str, Any]) -> str:
    c = g["categories"]
    static, missing = c[STATIC_MATCH], c[STATIC_NOT_EVALUABLE]
    return (
        f"| {name} | {group} | {g['targets']} | {g['static_evaluable']} | "
        f"{len(static)} ({_list(static)}) | {len(c[RECORD_REUSE])} | "
        f"{len(c[ADDITIONAL_ANALYSIS])} | {len(missing)} ({_list(missing)}) |"
    )


def _policy_lines(scenario: str, name: str, p: dict[str, Any]) -> list[str]:
    ub, ubs = p["vm_upper_bound"], p["vm_upper_bound_static_only"]
    risk = p["evidence_at_risk_static_candidates"]
    by_cat = p["vm_review_by_category"]
    cost = p["scan_cost"]
    saved = p["verified_savings"]
    return [
        f"### {scenario} {name}",
        "",
        f"- 정적 매칭의 시간 관계: {p['temporal_of_static_matches'] or '-'}",
        f"- VM 검토 후보(악성): {len(p['vm_review_candidates'])}"
        f" ({_list(p['vm_review_candidates'])});"
        f" 정적 매칭 {_list(by_cat[STATIC_MATCH])},"
        f" 기존 기록 {len(by_cat[RECORD_REUSE])}",
        f"- 연결된 VM 실행(가상 상한, 중복 없음): {len(ub['runs'])}회"
        f" {ub['runs_by_status']}, {ub['seconds_total']}초"
        f"(성공 {ub['seconds_succeeded']}, 실패 {ub['seconds_failed']});"
        f" 정적 매칭만 {len(ubs['runs'])}회 {ubs['seconds_total']}초",
        f"- 검증된 절감: {saved['status']}"
        f" (승인된 생략 기록 {saved['approved_skip_records']})",
        f"- LLM 검토 후보: {len(p['llm_review_candidates'])}"
        f" ({_list(p['llm_review_candidates'])}),"
        f" 연결 분석 {len(p['llm_analyses_linked'])}건;"
        " 비용 기록 없음(토큰·비용 필드 없음)",
        "- 정적 후보 VM 생략 시 확보하지 못할 증거:"
        f" 성공 실행 {risk['vm_runs_succeeded']},"
        f" 회수 파일 {risk['vm_collected_files']},"
        f" Sysmon {risk['sysmon_artifacts']}개 {risk['sysmon_records']}레코드"
        f"(샘플 관련 {risk['sample_related_records']}),"
        f" 샘플 관련 Sigma 매칭 Case {risk['sigma_sample_match_cases']},"
        f" 회수 파일 YARA 매칭 Case {risk['collected_yara_match_cases']},"
        f" 확정 소견 의존성 {risk['finding_dependency_counts'] or '-'},"
        " VM 증거를 입력으로 쓴 LLM 분석"
        f" {_list(risk['llm_analyses_with_vm_evidence'])}",
        f"- 정상 비교군: 정적 매칭 {_list(p['benign']['static_matches'])},"
        f" 평가 불가 {_list(p['benign']['not_evaluable'])}",
        f"- 검사 비용: YARA (룰 파일, Case) {cost['yara_rule_case_pairs']}쌍,"
        f" 평가 시간 합 {cost['yara_eval_ms']} ms"
        " (회수 파일 없는 Case만"
        f" {cost['yara_eval_ms_cases_without_collected_files']} ms)",
        "",
    ]


def render_policy_md(summary: dict[str, Any], meta: dict[str, Any]) -> str:
    timing = summary["rule_timing"]
    s1_rules = ", ".join(
        k.split(":", 1)[1] for k, r in timing["own_yara"].items() if r["in_s1"]
    )
    lines = [
        "# 단계적 분석 정책 시뮬레이션 (T4, 오프라인)",
        "",
        f"> {meta['note']}",
        "> 저장된 기록에 대한 사후 시뮬레이션이다. VM 실행·LLM 호출을 생략하거나"
        " 새로 수행하지 않았고, 정적 매칭은 악성 확정이나 분석 생략의 충분조건이"
        " 아니다. 아래 절감 수치는 모두 가상 상한이며, 실제 생략 승인 기록이"
        " 없으므로 검증된 절감량은 0(미검증)이다.",
        "",
        f"- 생성: {meta['generated_at']}, 도구 커밋 `{meta['tool_git_head']}`",
        f"- manifest SHA-256 `{meta['manifest_sha256']}`",
        f"- 분석 Project DB SHA-256 `{meta['project_db_sha256']}`",
        "",
        "## 정의",
        "",
        *[f"- `{k}`: {v}" for k, v in SCENARIOS.items()],
        *[f"- `{k}`: {v}" for k, v in POLICIES.items()],
        "",
        f"- S1 기준 시각(최초 Unseen Case 등록): {timing['s1_cutoff']}."
        f" 그 전에 동결된 자체 YARA만 S1에서 사용한다: {s1_rules or '-'}",
        f"- 공개 룰 스냅숏 동결: {timing['public_snapshot_at']},"
        f" 저장소 커밋 시각 {timing['public_repository_commit_dates']}"
        " (모든 Case 이후 → 공개 룰 결과는 사후 비교)",
        "",
        "## 수치 의미",
        "",
        *[f"- {k}: {v}" for k, v in summary["counts_semantics"].items()],
    ]
    for scenario, body in summary["scenarios"].items():
        lines += [
            "",
            f"## {scenario} — {body['definition']}",
            "",
            f"- 대상 Case: {_list(body['cases'])}",
            _p0_line(body["policies"]["P0"]),
            "",
            "| 정책 | 군 | 대상 | 정적 평가 가능 | 정적 매칭"
            " | 기존 기록 재사용 | 추가 분석 | 평가 불가 |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for name in SCREEN_POLICIES:
            for group, g in body["policies"][name]["per_group"].items():
                lines.append(_group_row(name, group, g))
        lines.append("")
        for name in SCREEN_POLICIES:
            lines += _policy_lines(scenario, name, body["policies"][name])
    lines += ["## 한계", "", *[f"- {item}" for item in summary["limitations"]]]
    return "\n".join(lines) + "\n"
