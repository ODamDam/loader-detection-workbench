"""Markdown rendering of summary.json (Korean, for review; no rule text)."""

from __future__ import annotations

from typing import Any

GROUP_TITLES = {
    "dev_detailed": "상세 분석·개발군",
    "dev_extra": "추가 개발·검증군",
    "unseen": "기존 Unseen 평가군",
    "benign": "정상 비교군",
    "unclassified": "미분류",
    "all": "전체",
}
VIEW_TITLES = {
    "any": "YARA+Sigma",
    "yara_all": "YARA(원본+회수 파일)",
    "yara_input": "YARA(최초 입력 파일만)",
    "yara_collected": "YARA(VM 회수 파일만)",
    "sigma": "Sigma",
}


def _cell(stats: dict[str, Any]) -> str:
    text = f"{stats['matched']}/{stats['evaluable']}"
    extra = []
    if stats["not_evaluable"]:
        extra.append(f"불가 {stats['not_evaluable']}")
    if stats["partial"]:
        extra.append(f"부분 {stats['partial']}")
    if stats["error"]:
        extra.append(f"오류 {stats['error']}")
    return (
        text
        + (f" ({', '.join(extra)})" if extra else "")
        + f" / 대상 {stats['targets']}"
    )


def render_markdown(
    summary: dict[str, Any], run_info: dict[str, Any], cases: list[dict[str, Any]]
) -> str:
    lines = [
        "# 공개·자체 탐지 룰 비교 결과",
        "",
        f"- 종류: {run_info['kind']}",
        f"- 실행: {run_info['started_at']} ~ {run_info['finished_at']}"
        f" (전체 {run_info['wall_ms'] / 1000:.1f}초)",
        f"- 부분 실행: {'예' if run_info['partial_run'] else '아니오'}"
        f" (그룹 {', '.join(run_info['groups'])},"
        f" 룰 제한 {run_info['rule_limit'] or '없음'})",
        f"- manifest SHA-256: `{run_info['manifest_sha256']}`",
        f"- 분석 Project DB SHA-256: `{run_info['project_db_sha256']}` (읽기 전용)",
        f"- 엔진: {run_info['engines']['yara']}; {run_info['engines']['sigma']}",
        "",
        "칸 표기: 매칭 Case/평가 가능 Case (평가 불가·부분·오류) / 대상 Case.",
        "정상 비교군의 매칭은 분석가 검토 전의 관측 매칭이며 확정 오탐이 아니다.",
        "",
        "## 평가군 정의와 크기",
        "",
        "| 평가군 | 정의 | 파일 | 룰 |",
        "|---|---|---|---|",
    ]
    for name, definition in summary["set_definitions"].items():
        size = summary["set_sizes"].get(name, {"files": 0, "rules": 0})
        lines.append(f"| {name} | {definition} | {size['files']} | {size['rules']} |")
    groups = list(next(iter(next(iter(summary["coverage"].values())).values())).keys())
    for view, title in VIEW_TITLES.items():
        lines += ["", f"## Case 단위 매칭 — {title}", ""]
        lines.append(
            "| 평가군 | " + " | ".join(GROUP_TITLES.get(g, g) for g in groups) + " |"
        )
        lines.append("|---" * (len(groups) + 1) + "|")
        for name, views in summary["coverage"].items():
            row = views[view]
            if all(row[g]["no_rules"] == row[g]["targets"] for g in groups):
                continue
            lines.append(
                f"| {name} | " + " | ".join(_cell(row[g]) for g in groups) + " |"
            )
    for key, views in summary["contribution"].items():
        lines += ["", f"## 추가 기여 {key} (정상 비교군 제외)", ""]
        lines.append(
            "| 보기 | 양쪽 | 공개만 | 자체만(확정) | 자체만(공개 미탐 미확정)"
            " | 둘 다 미탐 | 미확정 |"
        )
        lines.append("|---|---|---|---|---|---|---|")
        for view, rows in views.items():
            lines.append(
                f"| {VIEW_TITLES[view]} | "
                + " | ".join(
                    ", ".join(c[5:] for c in rows[k]) or "-"
                    for k in (
                        "both",
                        "public_only",
                        "own_only_confirmed",
                        "own_only_unconfirmed",
                        "neither_evaluated",
                        "neither_incomplete",
                    )
                )
                + " |"
            )
    lines += ["", "## 정상 비교군 매칭(검토 전)", ""]
    any_benign = False
    for name, per_case in summary["benign_matches_unreviewed"].items():
        for case_id, rules in per_case.items():
            any_benign = True
            lines.append(
                f"- {name} {case_id}: {len(rules)}개 룰 — "
                + ", ".join(rules[:10])
                + (" …" if len(rules) > 10 else "")
            )
    if not any_benign:
        lines.append("- 없음")
    lines += ["", "## 자체 룰만 식별한 증거 (A 대비)", ""]
    if summary["own_only_evidence"]:
        for case_id, items in summary["own_only_evidence"].items():
            lines.append(
                f"- {case_id}: "
                + "; ".join(
                    f"{i['evidence']} ({', '.join(i['rules'])})" for i in items[:10]
                )
                + (f" 외 {len(items) - 10}건" if len(items) > 10 else "")
            )
    else:
        lines.append("- 없음")
    timing = summary["timing"]
    lines += [
        "",
        "## 시간 (ms)",
        "",
        f"- 전체 실행 {timing['wall_ms']},"
        f" 증거 적재 합계 {timing['evidence_load_ms_total']}",
        f"- {timing['note']}",
        "",
        "| 평가군 | 컴파일 합계 | 검사 합계 |",
        "|---|---|---|",
    ]
    for name in timing["eval_ms_by_set"]:
        lines.append(
            f"| {name} | {timing['compile_ms_by_set'].get(name, 0)}"
            f" | {timing['eval_ms_by_set'][name]} |"
        )
    reproduction = summary.get("reproduction")
    if reproduction:
        lines += [
            "",
            "## 기존 평가 기록과의 재현성 (자체 룰)",
            "",
            f"- {reproduction['counts']}",
        ]
        for row in reproduction["rows"]:
            if row["verdict"] != "same":
                lines.append(
                    f"- {row['rule_key']} {row['case_id']}: 기존 {row['stored_run']} "
                    f"{row['stored_outcome']} → {row['status']} ({row['verdict']}, "
                    f"이후 증거 추가: {row['evidence_added_after_run']})"
                )
    lines += [
        "",
        "## Case 목록",
        "",
        "| Case | 분류 | 패밀리 | 증거 | VM 실행 | LLM 분석 |",
        "|---|---|---|---|---|---|",
    ]
    for case in cases:
        origins: dict[str, int] = {}
        for e in case["evidence"]:
            origins[e["origin"]] = origins.get(e["origin"], 0) + 1
        lines.append(
            f"| {case['case_id']} | {GROUP_TITLES.get(case['group'], case['group'])} | "
            f"{case['family'] or '-'} | "
            + ", ".join(f"{k} {v}" for k, v in sorted(origins.items()))
            + f" | {len(case['vm_runs'])} | {len(case['llm_analyses'])} |"
        )
    return "\n".join(lines) + "\n"
