"""Read-only Research Evaluation page, driven by a synthetic snapshot."""

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient

from loader_detection_workbench.case.service import CaseService
from loader_detection_workbench.project.service import ProjectService
from loader_detection_workbench.web import create_app
from loader_detection_workbench.web.research import (
    SnapshotState,
    finding_groups,
    load_research_snapshot,
    research_view,
)

BASE_URL = "http://127.0.0.1:8080"
PAGE = "/research-evaluation"
MISSING = "기록 없음"
OTHER_PROJECT = "01ZZZZZZZZZZZZZZZZZZZZZZZZ"


def _entry(targets: int, evaluable: int, matched: list[str]) -> dict[str, Any]:
    return {
        "targets": targets,
        "evaluable": evaluable,
        "matched": len(matched),
        "matched_cases": matched,
        "not_evaluable_cases": [],
    }


def _prov(targets: int, raw: list[str], sample: list[str]) -> dict[str, Any]:
    return {
        "targets": targets,
        "sigma_evaluable": targets - 1,
        "sigma_not_evaluable": ["CASE-0103"],
        "sigma_raw_matched": raw,
        "sigma_sample_matched": sample,
        "sigma_non_sample_only": [c for c in raw if c not in sample],
        "sigma_uncertain": [],
        "yara_input_evaluable": targets,
        "yara_input_matched": [],
        "sample_sigma_or_yara_matched": sample,
    }


def _policy(static: list[str], reuse: list[str], others: list[str]) -> dict[str, Any]:
    return {
        "per_group": {
            "unseen": {
                "targets": len(static) + len(reuse) + len(others),
                "static_evaluable": len(static) + len(reuse) + len(others),
                "categories": {
                    "STATIC_MATCH": static,
                    "RECORD_REUSE": reuse,
                    "ADDITIONAL_ANALYSIS": others,
                    "NOT_EVALUABLE": [],
                },
            },
            "benign": {"targets": 2, "static_evaluable": 1},
        },
        "temporal_of_static_matches": {"post_hoc_reanalysis": len(static)},
        "vm_review_candidates": static + reuse,
        "vm_upper_bound": {
            "runs": ["VMR-1", "VMR-2", "VMR-3"],
            "runs_by_status": {"succeeded": 3},
            "seconds_total": 777.5,
        },
        "vm_upper_bound_static_only": {"runs": ["VMR-1"], "seconds_total": 111.5},
        "verified_savings": {"status": "unverified", "approved_skip_records": 0},
        "llm_review_candidates": static,
        "llm_analyses_linked": ["AIA-0009"],
        "llm_cost": {"status": "no_record"},
        "evidence_at_risk_static_candidates": {
            "cases": static,
            "vm_runs_succeeded": 1,
            "vm_collected_files": 0,
            "sysmon_records": 4321,
            "sample_related_records": 87,
            "sigma_sample_match_cases": {"A": [], "B": static},
            "finding_dependency_counts": {"dynamic_only": 5, "static_only": 2},
            "llm_analyses_with_vm_evidence": ["AIA-0009"],
        },
    }


def synthetic_snapshot(project_id: str) -> dict[str, Any]:
    raw_set = {
        "any": {
            "malware": _entry(4, 4, ["CASE-0101", "CASE-0102"]),
            "benign": _entry(2, 2, ["CASE-0201"]),
        },
        "yara_input": {
            "malware": _entry(4, 4, ["CASE-0101"]),
            "benign": _entry(2, 1, []),
        },
        "sigma": {
            "malware": _entry(4, 3, ["CASE-0102"]),
            "benign": _entry(2, 2, ["CASE-0201"]),
        },
    }
    p0 = {
        "vm": {
            "runs": ["VMR-1", "VMR-2", "VMR-3", "VMR-4"],
            "runs_by_status": {"succeeded": 4},
            "seconds_total": 999.5,
        },
        "vm_by_profile": {"sample": 4},
        "llm_analyses": ["AIA-0009"],
        "llm_cases": ["CASE-0101"],
    }
    return {
        "format": "workbench-research-evaluation-snapshot",
        "schema_version": 1,
        "generated_at": "2026-01-02T03:04:05Z",
        "note": "synthetic",
        "project": {"display_id": "PRJ-0001", "internal_id": project_id},
        "dataset": {
            "cases_total": 7,
            "kinds": {"malware": 4, "benign": 3},
            "groups": {"unseen": 4, "benign": 3},
            "families": {"synthetic": 4},
        },
        "evaluations": [
            {
                "kind": "initial_frozen_evaluation",
                "at": "2026-01-01",
                "post_hoc": False,
            },
            {"kind": "rule_comparison", "at": "2026-01-02", "post_hoc": True},
        ],
        "initial_evaluation": {
            "benchmarks": [{"display_id": "BMK-0901", "frozen_at": "2026-01-01"}],
            "runs": ["RUN-0901", "RUN-0902"],
            "rules": ["RULE-0901@v1"],
            "run_window": ["2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z"],
            "later_post_hoc_runs": [],
            "unseen_cases": ["CASE-0101", "CASE-0102", "CASE-0103", "CASE-0104"],
            "unseen_detected": ["CASE-0101"],
            "benign_cases": ["CASE-0201", "CASE-0202", "CASE-0203"],
            "benign_false_positive": [],
        },
        "own_rules": {"yara": 9, "sigma": 8, "post_hoc": []},
        "reproduction": {"counts": {"same": 41}, "total": 43},
        "comparison": {
            "set_definitions": {"A": "public synthetic", "B": "own synthetic"},
            "raw": {"A": raw_set, "B": copy.deepcopy(raw_set)},
            "provenance": {
                "A": {
                    "malware": _prov(4, ["CASE-0101", "CASE-0102"], []),
                    "unseen": _prov(4, ["CASE-0101", "CASE-0102"], []),
                },
                "B": {
                    "malware": _prov(4, ["CASE-0102"], ["CASE-0102"]),
                    "unseen": _prov(4, ["CASE-0102"], ["CASE-0102"]),
                },
            },
            "contribution_provenance": {
                "B_vs_A": {
                    "both": [],
                    "public_only": [],
                    "own_only_confirmed": ["CASE-0102"],
                    "own_only_uncertain": [],
                    "neither": ["CASE-0101", "CASE-0103", "CASE-0104"],
                }
            },
            "confounders": [],
            "public_yara": {
                "family": {"files": 2, "rules": 5, "status_rows": 14},
                "broad": {"files": 31, "rules": 97, "status_rows": 217},
                "family_files_not_in_broad": [],
            },
        },
        "policy": {
            "scenarios": {
                "S1": {
                    "definition": "synthetic new input",
                    "cases": ["CASE-0101"],
                    "policies": {
                        "P0": p0,
                        "P2": _policy(["CASE-0101"], [], ["CASE-0103"]),
                    },
                },
                "S2": {
                    "definition": "synthetic re-analysis",
                    "cases": ["CASE-0101", "CASE-0102"],
                    "policies": {
                        "P0": p0,
                        "P2": _policy(["CASE-0101"], ["CASE-0102"], ["CASE-0104"]),
                    },
                },
            },
            "policy_definitions": {"P2": "synthetic own and public YARA"},
            "category_overlap": {"s2_static_match_with_stored_vm_runs": ["CASE-0101"]},
            "limitations": ["synthetic policy limitation"],
        },
        "sources": {
            "tool_commits": {"snapshot": "abcdef1234567890"},
            "manifest": {"sha256": "1" * 64, "frozen_at": "2026-01-02"},
            "files": {"run": {"results.jsonl": "2" * 64}},
        },
        "limitations": ["synthetic limitation"],
    }


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "project"
    ProjectService().create(path, "Research")
    CaseService(path).create("Open", "benign")
    return path


@pytest.fixture
def project_id(root: Path) -> str:
    return str(
        json.loads((root / "project.json").read_text())["project"]["internal_id"]
    )


def _write(tmp_path: Path, data: Any, name: str = "snapshot.json") -> Path:
    path = tmp_path / name
    text = data if isinstance(data, str) else json.dumps(data)
    path.write_text(text, encoding="utf-8")
    return path


def _app(root: Path, snapshot: Path | None) -> Flask:
    return create_app(
        root,
        secret_key=b"test-secret-key",
        test_config={"TESTING": True},
        research_snapshot=snapshot,
    )


def _page(root: Path, snapshot: Path | None, path: str = PAGE) -> str:
    client: FlaskClient = _app(root, snapshot).test_client()
    response = client.get(path, base_url=BASE_URL)
    assert response.status_code == 200
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    return response.get_data(as_text=True)


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_without_snapshot_page_and_existing_screens_work(root: Path) -> None:
    html = _page(root, None)
    assert "not_configured" in html
    assert "--research-snapshot" in html
    for path in ("/", "/validation", "/rules", "/cases"):
        assert _page(root, None, path)


def test_valid_snapshot_is_loaded_with_every_section(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    text = _text(_page(root, _write(tmp_path, synthetic_snapshot(project_id))))
    for heading in (
        "A. 연구",
        "B. 공개",
        "C. 기존 Unseen",
        "D. 단계적",
        "E. 증거",
        "F. 평가",
    ):
        assert heading in text
    assert "전체 Case 7 악성 4 · 정상 3" in text
    assert "Unseen 1/4" in text
    assert "YARA 9 · Sigma 8" in text
    assert "41/43" in text
    assert "synthetic limitation" in text and "synthetic policy limitation" in text


@pytest.mark.parametrize(
    ("content", "state"),
    [
        ("{not json", SnapshotState.INVALID),
        ('["a list"]', SnapshotState.INVALID),
        ({"format": "other", "schema_version": 1}, SnapshotState.INVALID),
        ("schema", SnapshotState.UNSUPPORTED_SCHEMA),
        ("missing", SnapshotState.INVALID),
        ("path", SnapshotState.INVALID),
        ("empty", SnapshotState.EMPTY),
    ],
)
def test_corrupt_unsupported_or_empty_snapshot_is_reported(
    root: Path, project_id: str, tmp_path: Path, content: Any, state: SnapshotState
) -> None:
    data: Any = content
    if content in ("schema", "missing", "path", "empty"):
        data = synthetic_snapshot(project_id)
        if content == "schema":
            data["schema_version"] = 99
        elif content == "missing":
            del data["comparison"]["provenance"]
        elif content == "path":
            data["note"] = "C:\\Users\\someone\\secret"
        else:
            data["dataset"]["cases_total"] = 0
    path = _write(tmp_path, data)
    assert load_research_snapshot(path, project_id).state is state
    html = _page(root, path)
    assert state.value in html
    assert "A. 연구" not in html
    assert "secret" not in html and "someone" not in html
    assert _page(root, path, "/validation")


def test_missing_file_is_invalid_without_showing_path(
    root: Path, tmp_path: Path
) -> None:
    path = tmp_path / "private-dir" / "absent.json"
    html = _page(root, path)
    assert "invalid" in html
    assert "private-dir" not in html and str(tmp_path) not in html


def test_snapshot_of_another_project_is_not_shown(root: Path, tmp_path: Path) -> None:
    data = synthetic_snapshot(OTHER_PROJECT)
    html = _page(root, _write(tmp_path, data))
    assert "project_mismatch" in html
    assert "41/43" not in html and "synthetic limitation" not in html
    # Display IDs repeat across Projects; only the internal ULID decides.
    assert data["project"]["display_id"] == "PRJ-0001"


def test_raw_and_provenance_tables_stay_separate(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    text = _text(_page(root, _write(tmp_path, synthetic_snapshot(project_id))))
    raw = text[text.index("원시 매칭 (Raw match)") : text.index("출처 기반 사후 분석")]
    prov = text[text.index("출처 기반 사후 분석") : text.index("공개 YARA 검사 규모")]
    assert "Sample-related match" not in raw
    assert "Raw match" in prov and "Sample-related match" in prov
    # Provenance row B: raw 1, sample-related 1, outside-tree only 0.
    assert "B 3/4 1 1 0 0 1/4" in prov
    assert "A 3/4 2 0 2 0 0/4" in prov
    assert "자체만(공개 미탐 확인) 1 (0102)" in prov


def test_denominators_and_not_evaluable_cases(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    text = _text(_page(root, _write(tmp_path, synthetic_snapshot(project_id))))
    # Sigma: 1 matched of 3 evaluable among 4 targets.
    assert "1/3 대상 4" in text
    assert "Sigma 평가 불가(Not evaluable): 0103" in text
    # Benign: YARA evaluable 1 of 2, observed matches are not confirmed FPs.
    assert "A 1/2 1/2 2/2 0201" in text
    assert "확정 오탐이 아닙니다" in text
    assert "매칭 수는 탐지율이 아닙니다" in text


def test_s1_and_s2_are_separate(root: Path, project_id: str, tmp_path: Path) -> None:
    text = _text(_page(root, _write(tmp_path, synthetic_snapshot(project_id))))
    s1 = text[text.index("S1 · 신규 입력") : text.index("S2 · 기존 데이터")]
    s2 = text[text.index("S2 · 기존 데이터") : text.index("E. 증거")]
    assert "synthetic new input" in s1 and "synthetic re-analysis" not in s1
    assert "synthetic re-analysis" in s2
    assert "공개 룰 결과는 사후 비교" in s1
    # S2 shows the reuse candidate; categories are exclusive and not summed.
    assert "1/3 (0101) 1 1" in s2
    assert "후보 수를 합산하지 않습니다" in s2
    # Missing P1 policies are shown as missing, not as zero.
    assert s1.count("결과 없음") == 2


def test_hypothetical_bound_is_not_verified_savings(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    text = _text(_page(root, _write(tmp_path, synthetic_snapshot(project_id))))
    assert "Hypothetical upper bound" in text
    assert "3회 · 777.5초" in text and "1회 · 111.5초" in text
    assert "not validated" in text
    assert "금액 절감은 계산하지 않습니다" in text
    risk = text[text.index("E. 증거") : text.index("F. 평가")]
    assert "기존 저장 증거는 그대로 남습니다" in risk
    assert "확정 소견 7건: VM 증거 의존 5 · 입력 파일만 2 · 연결 불명 0" in risk


def test_missing_values_are_never_shown_as_zero(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    data = synthetic_snapshot(project_id)
    del data["own_rules"]["yara"]
    del data["reproduction"]
    del data["policy"]["scenarios"]["S2"]["policies"]["P2"]["vm_upper_bound"]
    data["comparison"]["raw"]["A"]["sigma"]["malware"].pop("evaluable")
    text = _text(_page(root, _write(tmp_path, data)))
    assert f"YARA {MISSING} · Sigma 8" in text
    assert f"재현 {MISSING}" in text
    assert f"{MISSING} · {MISSING} 1회 · 111.5초" in text
    assert f"{MISSING} 대상 4" in text
    view = research_view(data)
    assert view["overview"]["reproduction"] is None
    assert finding_groups(None) is None
    assert finding_groups({"dynamic_only": "x"}) is None


def test_no_paths_hashes_or_sensitive_content_in_page(
    root: Path, project_id: str, tmp_path: Path
) -> None:
    snapshot = _write(tmp_path, synthetic_snapshot(project_id))
    html = _page(root, snapshot)
    assert str(tmp_path) not in html and "snapshot.json" not in html
    assert re.search(r"[0-9a-f]{64}", html) is None
    assert re.search(r"(?<![A-Za-z])[A-Za-z]:[\\/]", html) is None


def test_validation_and_dashboard_link_to_research_page(root: Path) -> None:
    validation = _page(root, None, "/validation")
    dashboard = _page(root, None, "/")
    assert f'href="{PAGE}"' in validation and f'href="{PAGE}"' in dashboard
    assert "eval(Unseen)" in validation
    research = _page(root, None)
    assert 'aria-current="page">연구 평가' in research


def test_research_page_is_get_only(root: Path, project_id: str, tmp_path: Path) -> None:
    client = _app(root, _write(tmp_path, synthetic_snapshot(project_id))).test_client()
    assert client.post(PAGE, base_url=BASE_URL).status_code in (400, 403, 405)
