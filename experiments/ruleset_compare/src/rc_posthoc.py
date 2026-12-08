"""Aggregation of the post-hoc provenance labels next to the raw comparison.

The raw summary (``summarize``) stays the primary result. This module adds a
second, clearly post-hoc view: Sigma matches whose records belong to the
sample process tree, combined with YARA matches labelled by evidence stage.
Benign Case matches are kept as raw matches; provenance is only shown beside
them and never used to remove them.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from rc_engine import ERROR, MATCH, NO_MATCH, NOT_EVALUABLE, PARTIAL
from rc_provenance import (
    NON_SAMPLE_TREE,
    NOT_APPLICABLE,
    POSTHOC_NOTE,
    SAMPLE_RELATED,
    UNKNOWN,
)

SAMPLE_MATCH = "SAMPLE_MATCH"
NON_SAMPLE_ONLY = "NON_SAMPLE_ONLY"
UNCERTAIN = "UNCERTAIN"
BENIGN_RAW_MATCH = "BENIGN_RAW_MATCH"
SIGMA_CONFIRMED_MISS = frozenset({NO_MATCH, NON_SAMPLE_ONLY})
EVALUABLE = frozenset({MATCH, NO_MATCH, PARTIAL})


def sigma_sample_status(classes: list[str], raw: str, benign: bool) -> str:
    """Case status of one rule set's Sigma matches after provenance labels."""
    if benign:
        return BENIGN_RAW_MATCH if raw == MATCH else raw
    if SAMPLE_RELATED in classes:
        return SAMPLE_MATCH
    if UNKNOWN in classes:
        return UNCERTAIN
    if NON_SAMPLE_TREE in classes or NOT_APPLICABLE in classes:
        return NON_SAMPLE_ONLY
    return raw


def summarize_provenance(
    raw: dict[str, Any], cases: list[dict[str, Any]], rows: list[dict[str, Any]]
) -> dict[str, Any]:
    members = {name: set(keys) for name, keys in raw["set_members"].items()}
    status = raw["case_status"]
    groups = list(next(iter(next(iter(raw["coverage"].values())).values())).keys())
    benign = {c["case_id"] for c in cases if c["group"] == "benign"}

    by_case_rule: dict[tuple[str, str], dict[str, Any]] = {
        (r["case_id"], r["rule_key"]): r for r in rows
    }

    sample: dict[str, dict[str, str]] = {}
    for name, keys in members.items():
        sample[name] = {}
        for case in cases:
            cid = case["case_id"]
            classes = [
                by_case_rule[(cid, k)]["class"]
                for k in keys
                if (cid, k) in by_case_rule
                and by_case_rule[(cid, k)]["engine"] == "sigma"
            ]
            sample[name][cid] = sigma_sample_status(
                classes, status[name]["sigma"][cid], cid in benign
            )

    def combined(name: str, cid: str) -> str:
        if sample[name][cid] in (SAMPLE_MATCH, BENIGN_RAW_MATCH):
            return MATCH
        if status[name]["yara_all"][cid] == MATCH:
            return MATCH
        return sample[name][cid]

    coverage: dict[str, Any] = {}
    for name in members:
        coverage[name] = {}
        for group in groups:
            chosen = [c for c in cases if group in ("all", c["group"])]
            ids = [c["case_id"] for c in chosen]

            def pick(
                view: dict[str, str], wanted: str, ids: list[str] = ids
            ) -> list[str]:
                return [i for i in ids if view[i] == wanted]

            sigma_raw = status[name]["sigma"]
            coverage[name][group] = {
                "targets": len(ids),
                "sigma_evaluable": sum(sigma_raw[i] in EVALUABLE for i in ids),
                "sigma_not_evaluable": pick(sigma_raw, NOT_EVALUABLE),
                "sigma_raw_matched": pick(sigma_raw, MATCH),
                "sigma_sample_matched": pick(sample[name], SAMPLE_MATCH),
                "sigma_non_sample_only": pick(sample[name], NON_SAMPLE_ONLY),
                "sigma_uncertain": pick(sample[name], UNCERTAIN),
                "benign_raw_matched": pick(sample[name], BENIGN_RAW_MATCH),
                "yara_input_evaluable": sum(
                    status[name]["yara_input"][i] in EVALUABLE for i in ids
                ),
                "yara_input_matched": pick(status[name]["yara_input"], MATCH),
                "yara_collected_evaluable": sum(
                    status[name]["yara_collected"][i] in EVALUABLE for i in ids
                ),
                "yara_collected_matched": pick(status[name]["yara_collected"], MATCH),
                "sample_sigma_or_yara_matched": [
                    i for i in ids if i not in benign and combined(name, i) == MATCH
                ],
            }

    contribution: dict[str, Any] = {}
    for public, own in (
        ("A", "B"),
        ("A_high", "B"),
        ("A", "B_initial"),
        ("A_plus", "B"),
    ):
        if public not in members or own not in members:
            continue
        out: dict[str, list[str]] = {
            "both": [],
            "public_only": [],
            "own_only_confirmed": [],
            "own_only_uncertain": [],
            "neither": [],
        }
        for case in cases:
            cid = case["case_id"]
            if cid in benign:
                continue
            own_engines = []
            if sample[own][cid] == SAMPLE_MATCH:
                own_engines.append("sigma")
            if status[own]["yara_all"][cid] == MATCH:
                own_engines.append("yara")
            public_hit = combined(public, cid) == MATCH
            if own_engines and public_hit:
                out["both"].append(cid)
            elif public_hit:
                out["public_only"].append(cid)
            elif own_engines:
                confirmed = all(
                    (sample[public][cid] in SIGMA_CONFIRMED_MISS)
                    if engine == "sigma"
                    else (status[public]["yara_all"][cid] == NO_MATCH)
                    for engine in own_engines
                )
                out["own_only_confirmed" if confirmed else "own_only_uncertain"].append(
                    cid
                )
            else:
                out["neither"].append(cid)
        contribution[f"{own}_vs_{public}"] = out

    counts: dict[str, Any] = {}
    for origin in ("public", "own"):
        mine = [r for r in rows if r["origin"] == origin and r["engine"] == "sigma"]
        malware = [r for r in mine if r["case_id"] not in benign]
        counts[origin] = {
            "malware_results_by_class": dict(Counter(r["class"] for r in malware)),
            "malware_records_by_class": dict(
                Counter(x["class"] for r in malware for x in r["records"])
            ),
            "malware_non_sample_subcategories": dict(
                Counter(
                    x.get("subcategory", "-")
                    for r in malware
                    for x in r["records"]
                    if x["class"] != SAMPLE_RELATED
                )
            ),
            "benign_results": len([r for r in mine if r["case_id"] in benign]),
            "benign_record_subcategories": dict(
                Counter(
                    x.get("subcategory", "-")
                    for r in mine
                    if r["case_id"] in benign
                    for x in r["records"]
                )
            ),
        }

    confounders: list[dict[str, Any]] = []
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if (
            r["engine"] == "sigma"
            and r["case_id"] not in benign
            and r["class"] != SAMPLE_RELATED
        ):
            by_rule.setdefault(r["rule_key"], []).append(r)
    for key, items in sorted(by_rule.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        subs = Counter(
            x.get("subcategory", x["class"]) for r in items for x in r["records"]
        )
        example = next((x for r in items for x in r["records"]), None)
        confounders.append(
            {
                "rule_key": key,
                "origin": items[0]["origin"],
                "cases": [r["case_id"] for r in items],
                "classes": dict(Counter(r["class"] for r in items)),
                "record_subcategories": dict(subs),
                "images": dict(
                    Counter(
                        x.get("image_name", "?") for r in items for x in r["records"]
                    )
                ),
                "example": None
                if example is None
                else {
                    "case": items[0]["case_id"],
                    "evidence": f"{example['artifact']}#{example['record_id']}",
                    "image_name": example.get("image_name"),
                    "subcategory": example.get("subcategory"),
                },
            }
        )

    own_sample_evidence: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if r["origin"] != "own" or r["case_id"] in benign:
            continue
        if r["engine"] == "sigma":
            for x in r["records"]:
                if x["class"] == SAMPLE_RELATED:
                    own_sample_evidence.setdefault(r["case_id"], []).append(
                        {
                            "rule_key": r["rule_key"],
                            "evidence": f"{x['artifact']}#{x['record_id']}",
                            "event_id": x.get("event_id"),
                            "image_name": x.get("image_name"),
                        }
                    )
        else:
            for x in r["evidence"]:
                own_sample_evidence.setdefault(r["case_id"], []).append(
                    {
                        "rule_key": r["rule_key"],
                        "evidence": x["artifact"],
                        "origin": x["origin"],
                        "stage": x["stage"],
                    }
                )

    per_case = {
        c["case_id"]: [
            {
                "rule_key": r["rule_key"],
                "origin": r["origin"],
                "engine": r["engine"],
                "class": r["class"],
                "subcategories": dict(
                    Counter(
                        x.get("subcategory", x["class"])
                        for x in r.get("records", r.get("evidence", []))
                    )
                ),
                "evidence_stages": sorted({x["stage"] for x in r.get("evidence", [])}),
            }
            for r in rows
            if r["case_id"] == c["case_id"]
        ]
        for c in cases
    }
    return {
        "note": POSTHOC_NOTE,
        "classes": {
            SAMPLE_RELATED: "record process in sysmon.relations.sample_related_keys",
            NON_SAMPLE_TREE: (
                "sample tree identified; process outside it (not declared benign)"
            ),
            UNKNOWN: "tree or record process not identified, or matched list truncated",
            NOT_APPLICABLE: "YARA file match, non-process event, or benign Case",
        },
        "case_status_sigma_sample": sample,
        "coverage": coverage,
        "contribution": contribution,
        "match_counts": counts,
        "confounders": confounders,
        "own_sample_evidence": own_sample_evidence,
        "per_case": per_case,
        "error_states": [ERROR],
    }


def render_provenance_md(prov: dict[str, Any], meta: dict[str, Any]) -> str:
    lines = [
        "# 사후 출처 분석 (Sigma 매치의 샘플 프로세스 트리 여부)",
        "",
        f"> {prov['note']}",
        "> 원시 비교 결과(`summary-raw.*`, full-v1)를 대체하지 않는다."
        " 정상 비교군 매칭은 원시 결과를 유지한다.",
        "",
        f"- 생성: {meta['generated_at']}, 도구 커밋 `{meta['tool_git_head']}`",
        f"- manifest SHA-256 `{meta['manifest_sha256']}`",
        "- 원본 실행: "
        + ", ".join(
            f"{r['name']} (`{r['git_head'][:7]}`)" for r in meta["source_runs"]
        ),
        "",
        "## 판정 기준",
        "",
    ]
    lines += [f"- `{k}`: {v}" for k, v in prov["classes"].items()]
    groups = [g for g in next(iter(prov["coverage"].values())) if g != "all"] + ["all"]
    for name, per_group in prov["coverage"].items():
        lines += ["", f"## 평가군 {name}", ""]
        lines.append(
            "| 군 | 대상 | Sigma 평가 가능 | Sigma 원시 매칭 | 샘플 관련"
            " | 트리 외부만 | 불명"
            " | YARA 입력 | YARA 회수 | 샘플 Sigma∪YARA |"
        )
        lines.append("|---" * 11 + "|")
        for g in groups:
            x = per_group[g]

            def ids(values: list[str]) -> str:
                return f"{len(values)}" + (
                    f" ({','.join(v[5:] for v in values)})" if values else ""
                )

            lines.append(
                f"| {g} | {x['targets']} | {x['sigma_evaluable']} | "
                f"{ids(x['sigma_raw_matched'] or x['benign_raw_matched'])} | "
                f"{ids(x['sigma_sample_matched'])} | "
                f"{ids(x['sigma_non_sample_only'])} | "
                f"{ids(x['sigma_uncertain'])} | "
                f"{len(x['yara_input_matched'])}/{x['yara_input_evaluable']} | "
                f"{len(x['yara_collected_matched'])}/{x['yara_collected_evaluable']} | "
                f"{ids(x['sample_sigma_or_yara_matched'])} |"
            )
    lines += ["", "## 추가 기여 (샘플 관련 Sigma ∪ YARA, 정상 비교군 제외)", ""]
    for key, rows in prov["contribution"].items():
        lines.append(
            f"- {key}: "
            + "; ".join(
                f"{k} {','.join(v[5:] for v in vs) or '-'}" for k, vs in rows.items()
            )
        )
    lines += ["", "## 매치 수 (악성 Case, Sigma)", ""]
    for origin, x in prov["match_counts"].items():
        lines.append(
            f"- {origin}: 결과 {x['malware_results_by_class']},"
            f" 레코드 {x['malware_records_by_class']},"
            f" 트리 외부 세부 {x['malware_non_sample_subcategories']};"
            f" 정상군 결과 {x['benign_results']}건 {x['benign_record_subcategories']}"
        )
    lines += [
        "",
        "## 분석 환경·배경 교란 요인 상위 룰 (악성 Case에서 샘플 트리 외부 매칭)",
        "",
    ]
    for c in prov["confounders"][:10]:
        lines.append(
            f"- {c['rule_key']} ({c['origin']}): Case {len(c['cases'])}개, "
            f"세부 {c['record_subcategories']}, 이미지 {c['images']}, 예 {c['example']}"
        )
    lines += ["", "## 자체 룰의 샘플 관련 증거", ""]
    for cid, items in prov["own_sample_evidence"].items():
        lines.append(
            f"- {cid}: "
            + "; ".join(
                f"{i['rule_key']} {i['evidence']}"
                + (
                    f" ({i['origin']}/{i['stage']})"
                    if "stage" in i
                    else f" (EID {i['event_id']} {i['image_name']})"
                )
                for i in items[:8]
            )
            + (f" 외 {len(items) - 8}건" if len(items) > 8 else "")
        )
    lines += ["", "## Case별 매칭 출처", ""]
    for cid, items in prov["per_case"].items():
        if items:
            lines.append(
                f"- {cid}: "
                + "; ".join(
                    f"{i['rule_key'].split('/')[-1]}={i['class']}" for i in items
                )
            )
    return "\n".join(lines) + "\n"
