"""Tests for the public vs own rule comparison (synthetic, harmless data only)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import pytest

_HERE = Path(__file__).resolve()
sys.path.insert(0, str(_HERE.parents[1] / "src"))
sys.path.insert(0, str(_HERE.parents[3] / "tests" / "integration"))

from analysis_fixture import build_workspace  # noqa: E402
from compare_rulesets import main  # noqa: E402
from rc_engine import (  # noqa: E402
    ERROR,
    MATCH,
    NO_MATCH,
    NOT_EVALUABLE,
    PARTIAL,
    UNSUPPORTED,
    LoadedCase,
    compile_rule,
    evaluate_sigma,
    evaluate_yara,
)
from rc_manifest import build_manifest, load_frozen, write_frozen  # noqa: E402
from rc_project import CaseInfo, Evidence, ProjectReader  # noqa: E402
from rc_summary import case_status, summarize  # noqa: E402

from loader_detection_workbench.detection.service import DetectionService  # noqa: E402
from loader_detection_workbench.sample.service import SampleService  # noqa: E402
from loader_detection_workbench.sample.sqlite_repository import (  # noqa: E402
    SQLiteSampleRepository,
)
from loader_detection_workbench.sysmon.records import SysmonRecord  # noqa: E402

SIGMA_PROC = r"""
title: Encoded PowerShell
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-enc'
  filter:
    ParentImage: null
  condition: sel and not filter
"""
SIGMA_TWO_WAYS = r"""
title: Either field
logsource:
  product: windows
  category: process_creation
detection:
  a:
    Image|endswith: '\cmd.exe'
  b:
    OriginalFileName: 'cmd.exe'
  condition: a or b
"""
SIGMA_REGISTRY = r"""
title: Run key
logsource:
  product: windows
  category: registry_set
detection:
  sel:
    TargetObject|contains: '\Run\'
  condition: sel
"""
SIGMA_PS_SCRIPT = r"""
title: Script block
logsource:
  product: windows
  category: ps_script
detection:
  sel:
    ScriptBlockText|contains: 'x'
  condition: sel
"""
YARA_MARK = 'rule mark { strings: $a = "MARKER" condition: $a }'


def _record(event_id: int, record_id: int, **fields: str) -> SysmonRecord:
    return SysmonRecord(event_id, str(record_id), None, fields)


def _case(**kinds: int) -> CaseInfo:
    case = CaseInfo("CASE-0001", "x", "malware", "n", "unseen", None, None)
    for kind, count in kinds.items():
        for i in range(count):
            case.evidence.append(
                Evidence(f"ART-{kind}{i}", kind, kind, "dynamic", "p", "s", 1, None)
            )
    return case


def _loaded(records: list[SysmonRecord], **kinds: int) -> LoadedCase:
    loaded = LoadedCase(_case(**kinds))
    loaded.sysmon_ids = [e.artifact_id for e in loaded.case.evidence_of("sysmon")]
    for index, record in enumerate(records):
        loaded.records.append(record)
        loaded.record_artifact.append("ART-sysmon0")
        loaded.by_event.setdefault(record.event_id, []).append(index)
        loaded.fields_by_event.setdefault(record.event_id, set()).update(record.fields)
    return loaded


PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


# -- engine statuses -------------------------------------------------------------


def test_required_fields_skip_negated_and_null_checks() -> None:
    rule = compile_rule("r", "sigma", SIGMA_PROC)
    assert rule.required_fields == {"Image", "CommandLine"}


def test_sigma_match_and_no_match() -> None:
    rule = compile_rule("r", "sigma", SIGMA_PROC)
    hit = _record(1, 1, Image=PS, CommandLine="powershell -enc AA", ParentImage="p")
    miss = _record(1, 2, Image=PS, CommandLine="powershell -File x", ParentImage="p")
    result = evaluate_sigma(rule, _loaded([hit, miss], sysmon=1))
    assert result["status"] == MATCH
    assert result["matched_records"] == [
        {"artifact": "ART-sysmon0", "record_id": "1", "event_id": 1}
    ]
    assert evaluate_sigma(rule, _loaded([miss], sysmon=1))["status"] == NO_MATCH


def test_sigma_not_evaluable_cases_are_not_misses() -> None:
    rule = compile_rule("r", "sigma", SIGMA_PROC)
    no_logs = evaluate_sigma(rule, _loaded([], sample=1))
    assert (no_logs["status"], no_logs["reason"]) == (
        NOT_EVALUABLE,
        "no sysmon evidence",
    )
    registry = compile_rule("r", "sigma", SIGMA_REGISTRY)
    absent = evaluate_sigma(registry, _loaded([_record(1, 1, Image=PS)], sysmon=1))
    assert absent["status"] == NOT_EVALUABLE
    assert absent["reason"].startswith("log type absent")
    no_fields = evaluate_sigma(rule, _loaded([_record(1, 1, User="u")], sysmon=1))
    assert no_fields["status"] == NOT_EVALUABLE
    assert no_fields["missing_fields"] == ["CommandLine", "Image"]


def test_sigma_partial_when_one_alternative_lacks_its_field() -> None:
    rule = compile_rule("r", "sigma", SIGMA_TWO_WAYS)
    result = evaluate_sigma(rule, _loaded([_record(1, 1, Image=PS)], sysmon=1))
    assert result["status"] == PARTIAL
    assert result["missing_fields"] == ["OriginalFileName"]


def test_sigma_partial_and_error_for_unreadable_evidence() -> None:
    rule = compile_rule("r", "sigma", SIGMA_PROC)
    loaded = _loaded([_record(1, 1, Image=PS, CommandLine="x")], sysmon=2)
    loaded.sysmon_errors = {"ART-sysmon1": "Sysmon XML is malformed"}
    assert evaluate_sigma(rule, loaded)["status"] == PARTIAL
    broken = _loaded([], sysmon=1)
    broken.sysmon_errors = {"ART-sysmon0": "Sysmon XML is malformed"}
    assert evaluate_sigma(rule, broken)["status"] == ERROR


def test_unsupported_and_failed_rules_are_reported_as_such() -> None:
    assert compile_rule("r", "sigma", SIGMA_PS_SCRIPT).status == UNSUPPORTED
    included = compile_rule("r", "yara", 'include "x.yar"\n' + YARA_MARK)
    assert included.status == ERROR
    row = evaluate_yara(included, LoadedCase(_case(sample=1)))
    assert row["status"] == ERROR


def test_yara_statuses() -> None:
    rule = compile_rule("r", "yara", YARA_MARK)
    loaded = LoadedCase(_case(sample=2))
    first, second = loaded.case.evidence_of("sample")
    loaded.samples = [(first, b"xxMARKERxx"), (second, b"clean")]
    result = evaluate_yara(rule, loaded)
    assert result["status"] == MATCH
    assert result["matched"] == {"ART-sample0": ["mark"]}
    loaded.samples = [(second, b"clean")]
    assert evaluate_yara(rule, loaded)["status"] == NO_MATCH
    loaded.sample_errors = {"ART-sample0": "too large"}
    assert evaluate_yara(rule, loaded)["status"] == PARTIAL
    loaded.samples = []
    assert evaluate_yara(rule, loaded)["status"] == ERROR
    empty = LoadedCase(_case(sysmon=1))
    assert evaluate_yara(rule, empty)["status"] == NOT_EVALUABLE


# -- aggregation -----------------------------------------------------------------


def test_case_status_rules() -> None:
    assert case_status([NO_MATCH, MATCH, ERROR]) == MATCH
    assert case_status([NO_MATCH, PARTIAL, NOT_EVALUABLE]) == NO_MATCH
    assert case_status([PARTIAL, NOT_EVALUABLE]) == PARTIAL
    assert case_status([NOT_EVALUABLE, UNSUPPORTED]) == NOT_EVALUABLE
    assert case_status([ERROR, NOT_EVALUABLE]) == ERROR
    assert case_status([UNSUPPORTED]) == UNSUPPORTED


def _rule(
    key: str, origin: str, engine: str, group: str, **extra: Any
) -> dict[str, Any]:
    return {
        "rule_key": key,
        "origin": origin,
        "engine": engine,
        "groups": [group],
        "selected": True,
        "rule_count": 1,
    } | extra


def _res(key: str, engine: str, case: str, status: str, **extra: Any) -> dict[str, Any]:
    return {
        "rule_key": key,
        "engine": engine,
        "case_id": case,
        "status": status,
    } | extra


def _case_row(case_id: str, group: str, inputs: list[str]) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "group": group,
        "evidence": [
            {
                "artifact_id": a,
                "origin": "benign_reference" if group == "benign" else "input",
            }
            for a in inputs
        ],
    }


def test_summarize_contribution_counts_only_cases_public_rules_missed() -> None:
    manifest = {
        "rules": [
            _rule("pub-y", "public", "yara", "public_yara_family"),
            _rule("pub-s", "public", "sigma", "public_sigma", sigma_tier="medium"),
            _rule("own-y", "own", "yara", "own_yara", post_hoc=False),
            _rule("own-late", "own", "yara", "own_yara", post_hoc=True),
        ]
    }
    cases = [
        _case_row("CASE-0001", "unseen", ["ART-1"]),
        _case_row("CASE-0002", "unseen", ["ART-2"]),
        _case_row("CASE-0003", "unseen", ["ART-3"]),
        _case_row("CASE-0004", "benign", ["ART-4"]),
    ]
    results = [
        # CASE-0001: both detect -> overlap, not a contribution
        _res("pub-y", "yara", "CASE-0001", MATCH, matched={"ART-1": ["p"]}),
        _res("own-y", "yara", "CASE-0001", MATCH, matched={"ART-1": ["o"]}),
        # CASE-0002: public evaluated and missed, own detects on a dropped file
        _res("pub-y", "yara", "CASE-0002", NO_MATCH, scanned=["ART-2", "ART-9"]),
        _res("pub-s", "sigma", "CASE-0002", NO_MATCH),
        _res("own-y", "yara", "CASE-0002", MATCH, matched={"ART-9": ["o"]}),
        # CASE-0003: public could not be evaluated -> unconfirmed; post-hoc only
        _res("pub-y", "yara", "CASE-0003", ERROR),
        _res("pub-s", "sigma", "CASE-0003", NOT_EVALUABLE),
        _res("own-late", "yara", "CASE-0003", MATCH, matched={"ART-3": ["l"]}),
        # benign match is reported, never counted as a contribution
        _res("own-y", "yara", "CASE-0004", MATCH, matched={"ART-4": ["o"]}),
    ]
    summary = summarize(manifest, cases, results)
    any_view = summary["contribution"]["B_vs_A"]["any"]
    assert any_view["both"] == ["CASE-0001"]
    assert any_view["own_only_confirmed"] == ["CASE-0002"]
    assert any_view["own_only_unconfirmed"] == ["CASE-0003"]
    initial = summary["contribution"]["B_initial_vs_A"]["any"]
    assert "CASE-0003" not in initial["own_only_unconfirmed"]
    # first-analysis view: only the input file counts, CASE-0002 hit was a dropped file
    assert summary["case_status"]["B"]["yara_input"]["CASE-0002"] == NO_MATCH
    assert summary["benign_matches_unreviewed"]["B"] == {"CASE-0004": ["own-y"]}
    assert summary["benign_matches_unreviewed"]["A"] == {}
    assert summary["own_only_evidence"]["CASE-0002"] == [
        {"evidence": "ART-9", "rules": ["own-y"]}
    ]
    unseen = summary["coverage"]["C"]["any"]["unseen"]
    assert (unseen["targets"], unseen["matched"]) == (3, 3)
    # benign reference files are scanned as first-analysis input
    assert summary["case_status"]["B"]["yara_input"]["CASE-0004"] == MATCH
    no_broad = summarize(manifest, cases, results, ["public_sigma"])
    assert "A_plus" not in no_broad["coverage"]


# -- project reader, manifest and end-to-end ---------------------------------------


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _project(tmp_path: Path) -> Path:
    root = build_workspace(tmp_path)
    detection = DetectionService(root)
    time.sleep(1.1)  # timestamps have one-second resolution
    detection.freeze_rule("RULE-0001")  # frozen after the evaluation run -> post-hoc
    # Label the CASE-0001 input as an unseen candidate sample (synthetic bytes).
    with sqlite3.connect(root / "project.db") as connection:
        sha = connection.execute(
            "SELECT sha256 FROM artifacts WHERE display_id = 'ART-000001'"
        ).fetchone()[0]
    SampleService(SQLiteSampleRepository(root / "project.db")).register(
        sha, source="synthetic", source_reference="test", reported_family="Synthetic"
    )
    with sqlite3.connect(root / "project.db") as connection:
        connection.execute(
            "UPDATE candidate_samples SET assigned_dataset_role = 'malware_eval'"
        )
    return root


def test_project_reader_classifies_without_writing(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = _sha(root / "project.db")
    reader = ProjectReader(root)
    cases = {c.case_id: c for c in reader.cases()}
    assert _sha(root / "project.db") == before
    assert (cases["CASE-0001"].group, cases["CASE-0001"].family) == (
        "unseen",
        "Synthetic",
    )
    origins = {e.artifact_id: e.origin for e in cases["CASE-0001"].evidence}
    assert origins == {"ART-000001": "input", "ART-000002": "sysmon"}
    assert cases["CASE-0001"].evidence[1].vm_run == "VMR-0001"
    assert cases["CASE-0002"].group == "benign"
    assert {e.origin for e in cases["CASE-0002"].evidence} == {
        "benign_reference",
        "sysmon",
    }
    assert cases["CASE-0003"].group == "unclassified"
    own = {r.rule_id: r for r in reader.own_frozen_rules()}
    assert (own["RULE-0001"].post_hoc, own["RULE-0002"].post_hoc) == (True, False)
    assert own["RULE-0002"].version == 2
    with pytest.raises(sqlite3.OperationalError), reader._connection() as connection:
        connection.execute("DELETE FROM cases")


def _fake_repo(root: Path, name: str, files: dict[str, str]) -> dict[str, str]:
    repo = root / "src" / name
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
    commit = hashlib.sha1(name.encode()).hexdigest()
    (repo / ".git" / "refs" / "heads" / "main").write_text(
        commit + "\n", encoding="ascii"
    )
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    return {
        "id": name,
        "url": f"https://example.invalid/{name}",
        "commit": commit,
        "commit_date": "2026-12-08T00:00:00Z",
        "license": "test",
        "local_dir": f"src/{name}",
    }


def _rules_root(tmp_path: Path) -> Path:
    root = tmp_path / "public"
    low = SIGMA_PROC.replace("level: high", "level: low")
    repos = [
        _fake_repo(
            root,
            "sigmahq",
            {
                "rules/windows/proc/a.yml": SIGMA_PROC,
                "rules/windows/proc/low.yml": low,
                "rules/windows/ps/s.yml": SIGMA_PS_SCRIPT,
                "rules/linux/x.yml": SIGMA_PROC,
            },
        ),
        _fake_repo(
            root,
            "elastic",
            {
                "yara/rules/Windows_Trojan_Amadey.yar": (
                    'rule Windows_Trojan_Amadey { meta: os = "windows" strings: '
                    '$a = "SYNTHETIC-LOADER-MARKER" condition: $a }'
                ),
                "yara/rules/Windows_Generic.yar": (
                    'rule Windows_Generic { meta: os = "windows" condition: false }'
                ),
                "yara/rules/Linux_Generic.yar": (
                    'rule Linux_Generic { meta: os = "linux" condition: false }'
                ),
            },
        ),
        _fake_repo(root, "signature-base", {"yara/inc.yar": 'include "a.yar"'}),
        _fake_repo(root, "yara-rules", {"x.yar": YARA_MARK}),
    ]
    (root / "manifest.json").write_text(
        json.dumps({"repositories": repos}), encoding="utf-8"
    )
    return root


def test_manifest_selection_freeze_and_tamper_check(tmp_path: Path) -> None:
    project = _project(tmp_path)
    rules_root = _rules_root(tmp_path)
    manifest = build_manifest(rules_root, project)
    selected = {r["rule_key"]: r["groups"] for r in manifest["rules"] if r["selected"]}
    assert selected == {
        "sigmahq:rules/windows/proc/a.yml": ["public_sigma"],
        "elastic:yara/rules/Windows_Trojan_Amadey.yar": [
            "public_yara_family",
            "public_yara_broad",
        ],
        "elastic:yara/rules/Windows_Generic.yar": ["public_yara_broad"],
        "own:RULE-0001@v1": ["own_yara"],
        "own:RULE-0002@v2": ["own_sigma"],
    }
    reasons = {r["rule_key"]: r["exclusion_reason"] for r in manifest["rules"]}
    assert reasons["sigmahq:rules/windows/proc/low.yml"] == "level low"
    assert reasons["sigmahq:rules/windows/ps/s.yml"] == "engine: UNSUPPORTED"
    assert reasons["signature-base:yara/inc.yar"] == "engine: ERROR"
    assert "sigmahq:rules/linux/x.yml" not in reasons
    assert manifest["counts"]["public_yara_broad"] == {"files": 2, "rules": 2}

    frozen = tmp_path / "frozen" / "manifest.json"
    write_frozen(manifest, frozen)
    with pytest.raises(FileExistsError):
        write_frozen(manifest, frozen)
    assert load_frozen(frozen)["counts"] == manifest["counts"]
    frozen.write_bytes(frozen.read_bytes().replace(b"public_sigma", b"public_sigmx", 1))
    with pytest.raises(ValueError, match="does not match"):
        load_frozen(frozen)


def test_manifest_rejects_moved_repository(tmp_path: Path) -> None:
    project = _project(tmp_path)
    rules_root = _rules_root(tmp_path)
    head = rules_root / "src" / "elastic" / ".git" / "refs" / "heads" / "main"
    head.write_text("0" * 40 + "\n", encoding="ascii")
    with pytest.raises(ValueError, match="elastic is at"):
        build_manifest(rules_root, project)


def test_end_to_end_run_is_read_only_and_reproduces_stored_runs(tmp_path: Path) -> None:
    project = _project(tmp_path)
    rules_root = _rules_root(tmp_path)
    frozen = tmp_path / "frozen" / "manifest.json"
    assert (
        main(
            [
                "freeze",
                "--rules-root",
                str(rules_root),
                "--project",
                str(project),
                "--output",
                str(frozen),
            ]
        )
        == 0
    )
    before = _sha(project / "project.db")
    with pytest.raises(SystemExit, match="outside"):
        main(
            [
                "run",
                "--manifest",
                str(frozen),
                "--rules-root",
                str(rules_root),
                "--project",
                str(project),
                "--output",
                str(project / "out"),
            ]
        )
    out = tmp_path / "out"
    assert (
        main(
            [
                "run",
                "--manifest",
                str(frozen),
                "--rules-root",
                str(rules_root),
                "--project",
                str(project),
                "--output",
                str(out),
            ]
        )
        == 0
    )
    assert _sha(project / "project.db") == before
    for name in (
        "run.json",
        "cases.json",
        "rules.json",
        "results.jsonl",
        "reproduction.json",
        "summary.json",
        "summary.md",
    ):
        assert (out / name).is_file()
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    # public family YARA and own RULE-0001 both match the CASE-0001 input file
    assert summary["case_status"]["A"]["yara_input"]["CASE-0001"] == MATCH
    assert summary["contribution"]["B_vs_A"]["any"]["both"] == ["CASE-0001"]
    # CASE-0004 has no evidence at all
    assert summary["case_status"]["C"]["any"]["CASE-0004"] == NOT_EVALUABLE
    reproduction = json.loads((out / "reproduction.json").read_text(encoding="utf-8"))
    assert set(reproduction["counts"]) == {"same"}  # RUN-0001, RUN-0005 rows
    rules = json.loads((out / "rules.json").read_text(encoding="utf-8"))
    assert all("content" not in r for r in rules)
    assert "SYNTHETIC-LOADER-MARKER" not in (out / "results.jsonl").read_text(
        encoding="utf-8"
    )
    # tampering with a public rule file after freezing stops the run
    target = rules_root / "src" / "sigmahq" / "rules" / "windows" / "proc" / "a.yml"
    target.write_text(SIGMA_PROC + "\n# changed\n", encoding="utf-8")
    with pytest.raises(ValueError, match="hash differs"):
        main(
            [
                "run",
                "--manifest",
                str(frozen),
                "--rules-root",
                str(rules_root),
                "--project",
                str(project),
                "--output",
                str(tmp_path / "out2"),
            ]
        )
