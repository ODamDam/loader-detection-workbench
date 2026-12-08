"""Case-level aggregation of per-rule results into the comparison sets.

Union sets (C, C+) are computed from the same per-rule results, so their time
is a sum of component times, never a measured union run.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from rc_engine import ERROR, MATCH, NO_MATCH, NOT_EVALUABLE, PARTIAL, UNSUPPORTED

Rule = dict[str, Any]
Result = dict[str, Any]

SET_DEFINITIONS: dict[str, str] = {
    "A": "public_yara_family + public_sigma (medium|high|critical)",
    "A_high": "public_yara_family + public_sigma (high|critical)",
    "B": "own frozen rules (YARA 6 + Sigma 6)",
    "B_initial": "own frozen rules evaluated before BMK-0004 (excludes post-hoc rules)",
    "C": "A + B",
    "C_high": "A_high + B",
    "A_plus": "public_yara_broad + public_sigma (medium|high|critical)",
    "C_plus": "A_plus + B",
}
VIEWS = ("any", "yara_all", "yara_input", "yara_collected", "sigma")
# Files available before any VM run: the sample under analysis, or the files of a
# benign reference Case.
INPUT_ORIGINS = frozenset({"input", "benign_reference"})
# Files collected from the guest after a VM run (dynamic stage).
COLLECTED_ORIGINS = frozenset({"vm_collected"})
STAGE_VIEWS = {"yara_input": INPUT_ORIGINS, "yara_collected": COLLECTED_ORIGINS}
GROUP_ORDER = ("dev_detailed", "dev_extra", "unseen", "benign", "unclassified")


def set_members(rules: Iterable[Rule]) -> dict[str, set[str]]:
    by_group: dict[str, set[str]] = {}
    high: set[str] = set()
    own_initial: set[str] = set()
    for rule in rules:
        for group in rule["groups"]:
            by_group.setdefault(group, set()).add(rule["rule_key"])
        if rule.get("sigma_tier") == "high" and "public_sigma" in rule["groups"]:
            high.add(rule["rule_key"])
        if rule["origin"] == "own" and not rule.get("post_hoc"):
            own_initial.add(rule["rule_key"])
    family = by_group.get("public_yara_family", set())
    sigma = by_group.get("public_sigma", set())
    broad = by_group.get("public_yara_broad", set())
    own = by_group.get("own_yara", set()) | by_group.get("own_sigma", set())
    sets = {
        "A": family | sigma,
        "A_high": family | high,
        "B": own,
        "B_initial": own_initial,
        "A_plus": broad | sigma,
    }
    sets["C"] = sets["A"] | own
    sets["C_high"] = sets["A_high"] | own
    sets["C_plus"] = sets["A_plus"] | own
    return sets


def _view_status(result: Result, view: str, stage_ids: dict[str, set[str]]) -> str:
    """A rule result seen through one evidence view."""
    if view in STAGE_VIEWS:
        input_ids = stage_ids[view]
        if result["engine"] != "yara":
            return "skip"
        if result["status"] in (UNSUPPORTED,) or (
            result["status"] == ERROR and "scanned" not in result
        ):
            return str(result["status"])
        if not input_ids:
            return NOT_EVALUABLE
        if any(a in input_ids for a in result.get("matched", {})):
            return MATCH
        if any(a in input_ids for a in result.get("errors", {})):
            return ERROR
        return NO_MATCH
    if view == "yara_all" and result["engine"] != "yara":
        return "skip"
    if view == "sigma" and result["engine"] != "sigma":
        return "skip"
    return str(result["status"])


def case_status(statuses: list[str]) -> str:
    """Case-level status of one rule set: any match wins; a non-match is only
    NO_MATCH when every evaluated rule read all of its evidence."""
    if MATCH in statuses:
        return MATCH
    evaluated = [s for s in statuses if s in (NO_MATCH, PARTIAL)]
    if not evaluated:
        if ERROR in statuses:
            return ERROR
        if statuses and all(s == UNSUPPORTED for s in statuses):
            return UNSUPPORTED
        return NOT_EVALUABLE
    if NO_MATCH in evaluated:
        return NO_MATCH
    return PARTIAL


def summarize(
    manifest: dict[str, Any],
    cases: list[dict[str, Any]],
    results: list[Result],
    groups_run: Iterable[str] | None = None,
) -> dict[str, Any]:
    rules = {r["rule_key"]: r for r in manifest["rules"] if r["selected"]}
    sets = set_members(rules.values())
    if groups_run is not None and "public_yara_broad" not in set(groups_run):
        # Family files are also broad members; without the broad run these
        # sets would silently stand for something else.
        sets.pop("A_plus")
        sets.pop("C_plus")
    evaluated_keys = {r["rule_key"] for r in results}
    sets = {name: members & evaluated_keys for name, members in sets.items()}
    by_case: dict[str, list[Result]] = {}
    for result in results:
        by_case.setdefault(result["case_id"], []).append(result)
    stage_ids = {
        c["case_id"]: {
            view: {e["artifact_id"] for e in c["evidence"] if e["origin"] in origins}
            for view, origins in STAGE_VIEWS.items()
        }
        for c in cases
    }

    # status[set][view][case]
    status: dict[str, dict[str, dict[str, str]]] = {}
    detail: dict[str, dict[str, dict[str, Any]]] = {}
    for name, members in sets.items():
        status[name] = {}
        for view in VIEWS:
            status[name][view] = {}
            for case in cases:
                cid = case["case_id"]
                seen = [
                    _view_status(r, view, stage_ids[cid])
                    for r in by_case.get(cid, [])
                    if r["rule_key"] in members
                ]
                seen = [s for s in seen if s != "skip"]
                status[name][view][cid] = case_status(seen) if seen else "NO_RULES"
        detail[name] = {}
        for case in cases:
            cid = case["case_id"]
            mine = [r for r in by_case.get(cid, []) if r["rule_key"] in members]
            counter: dict[str, int] = {}
            for r in mine:
                counter[r["status"]] = counter.get(r["status"], 0) + 1
            detail[name][cid] = {
                "rule_status_counts": counter,
                "matching_rules": sorted(
                    r["rule_key"] for r in mine if r["status"] == MATCH
                ),
            }

    groups = [g for g in GROUP_ORDER if any(c["group"] == g for c in cases)]
    coverage: dict[str, Any] = {}
    for name in sets:
        coverage[name] = {}
        for view in VIEWS:
            coverage[name][view] = {}
            for group in [*groups, "all"]:
                members_ = [c for c in cases if group in ("all", c["group"])]
                states = [status[name][view][c["case_id"]] for c in members_]
                coverage[name][view][group] = {
                    "targets": len(members_),
                    "evaluable": sum(s in (MATCH, NO_MATCH, PARTIAL) for s in states),
                    "matched": sum(s == MATCH for s in states),
                    "no_match": sum(s == NO_MATCH for s in states),
                    "partial": sum(s == PARTIAL for s in states),
                    "not_evaluable": sum(s == NOT_EVALUABLE for s in states),
                    "error": sum(s == ERROR for s in states),
                    "unsupported": sum(s == UNSUPPORTED for s in states),
                    "no_rules": sum(s == "NO_RULES" for s in states),
                    "matched_cases": [
                        c["case_id"]
                        for c, s in zip(members_, states, strict=True)
                        if s == MATCH
                    ],
                }

    contribution: dict[str, Any] = {}
    for public, own in (
        ("A", "B"),
        ("A_high", "B"),
        ("A", "B_initial"),
        ("A_plus", "B"),
    ):
        if not sets.get(public) or not sets.get(own):
            continue
        key = f"{own}_vs_{public}"
        contribution[key] = {}
        for view in VIEWS:
            rows: dict[str, list[str]] = {
                "both": [],
                "public_only": [],
                "own_only_confirmed": [],
                "own_only_unconfirmed": [],
                "neither_evaluated": [],
                "neither_incomplete": [],
            }
            for case in cases:
                cid = case["case_id"]
                if case["group"] == "benign":
                    continue
                a = status[public][view][cid]
                b = status[own][view][cid]
                if a == MATCH and b == MATCH:
                    rows["both"].append(cid)
                elif a == MATCH:
                    rows["public_only"].append(cid)
                elif b == MATCH:
                    rows[
                        "own_only_confirmed"
                        if a == NO_MATCH
                        else "own_only_unconfirmed"
                    ].append(cid)
                elif a == NO_MATCH and b == NO_MATCH:
                    rows["neither_evaluated"].append(cid)
                else:
                    rows["neither_incomplete"].append(cid)
            contribution[key][view] = rows

    benign = {
        name: {
            c["case_id"]: detail[name][c["case_id"]]["matching_rules"]
            for c in cases
            if c["group"] == "benign" and detail[name][c["case_id"]]["matching_rules"]
        }
        for name in sets
    }

    own_evidence = _own_only_evidence(results, sets)
    timing = _timing(results, rules, sets)
    return {
        "set_definitions": {k: v for k, v in SET_DEFINITIONS.items() if k in sets},
        "set_members": {name: sorted(m) for name, m in sets.items()},
        "set_sizes": {
            name: {
                "files": len(m),
                "rules": sum(rules[k]["rule_count"] for k in m),
            }
            for name, m in sets.items()
        },
        "case_status": status,
        "coverage": coverage,
        "contribution": contribution,
        "benign_matches_unreviewed": benign,
        "own_only_evidence": own_evidence,
        "timing": timing,
        "rule_level": detail,
    }


def _matched_evidence(result: Result) -> set[str]:
    if result["engine"] == "yara":
        return {f"{a}" for a in result.get("matched", {})}
    return {
        f"{m['artifact']}#{m['record_id']}" for m in result.get("matched_records", [])
    }


def _own_only_evidence(
    results: list[Result], sets: dict[str, set[str]]
) -> dict[str, Any]:
    if "A" not in sets or "B" not in sets:
        return {}
    by_case: dict[str, dict[str, set[str]]] = {}
    rules_for: dict[tuple[str, str], set[str]] = {}
    for r in results:
        if r["status"] != MATCH:
            continue
        side = (
            "own"
            if r["rule_key"] in sets["B"]
            else "public"
            if r["rule_key"] in sets["A"]
            else None
        )
        if side is None:
            continue
        for item in _matched_evidence(r):
            by_case.setdefault(r["case_id"], {}).setdefault(side, set()).add(item)
            if side == "own":
                rules_for.setdefault((r["case_id"], item), set()).add(r["rule_key"])
    out: dict[str, Any] = {}
    for cid, sides in sorted(by_case.items()):
        only = sorted(sides.get("own", set()) - sides.get("public", set()))
        if only:
            out[cid] = [
                {"evidence": e, "rules": sorted(rules_for[(cid, e)])} for e in only
            ]
    return out


def _timing(
    results: list[Result], rules: dict[str, Rule], sets: dict[str, set[str]]
) -> dict[str, Any]:
    eval_ms: dict[str, float] = {}
    for name, members in sets.items():
        eval_ms[name] = round(
            sum(
                float(r.get("eval_ms", 0.0))
                for r in results
                if r["rule_key"] in members
            ),
            3,
        )
    return {
        "note": (
            "sums of measured per-rule evaluation times;"
            " union sets are not measured runs"
        ),
        "eval_ms_by_set": eval_ms,
    }


_OUTCOME_STATUS = {
    "TP": MATCH,
    "FP": MATCH,
    "TN": NO_MATCH,
    "FN": NO_MATCH,
    "not_evaluable": NOT_EVALUABLE,
}


def check_reproduction(
    results: list[Result],
    past: list[Any],
    cases: list[dict[str, Any]],
    rules: dict[str, Rule],
) -> dict[str, Any]:
    """Compare own-rule results with the newest stored run of the same rule
    version for each Case (read from the project, never written)."""
    newest: dict[tuple[str, int, str], Any] = {}
    for item in past:
        key = (item.rule_id, item.version, item.case_id)
        if key not in newest or item.run_id > newest[key].run_id:
            newest[key] = item
    latest_evidence = {
        c["case_id"]: max((e["created_at"] for e in c["evidence"]), default="")
        for c in cases
    }
    rows: list[dict[str, Any]] = []
    for r in results:
        rule = rules.get(r["rule_key"])
        if rule is None or rule["origin"] != "own":
            continue
        stored = newest.get((rule["own_rule_id"], rule["own_version"], r["case_id"]))
        if stored is None:
            continue
        expected = _OUTCOME_STATUS.get(stored.outcome, stored.outcome)
        if expected == r["status"]:
            verdict = "same"
        elif expected == NO_MATCH and r["status"] in (PARTIAL, NOT_EVALUABLE):
            verdict = "stricter_status"
        else:
            verdict = "different"
        rows.append(
            {
                "rule_key": r["rule_key"],
                "case_id": r["case_id"],
                "stored_run": stored.run_id,
                "stored_outcome": stored.outcome,
                "status": r["status"],
                "verdict": verdict,
                "evidence_added_after_run": latest_evidence.get(r["case_id"], "")
                > stored.created_at,
            }
        )
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    return {"counts": counts, "rows": rows}
