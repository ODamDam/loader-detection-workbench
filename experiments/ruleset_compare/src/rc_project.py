"""Read-only view of a Workbench analysis project for the rule-set comparison.

The project database is opened with SQLite ``mode=ro`` and Artifact bytes are
read through the existing ``ArtifactStore.read_verified`` (bounded, hash
checked, unsealed in memory). Nothing here writes to the project.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from loader_detection_workbench.artifact.store import ArtifactStore
from loader_detection_workbench.domain.paths import ProjectRelativePath

METADATA_FORMAT = "workbench-execution-run"  # execution.service.METADATA_FORMAT
MAX_METADATA_BYTES = 4 * 1024 * 1024

# candidate_samples.assigned_dataset_role -> comparison data group
GROUP_BY_SAMPLE_ROLE = {
    "malware_dev": "dev_detailed",
    "unassigned": "dev_extra",
    "malware_eval": "unseen",
}
GROUPS = ("dev_detailed", "dev_extra", "unseen", "benign", "unclassified")


@dataclass(frozen=True, slots=True)
class Evidence:
    artifact_id: str
    kind: str  # sample | sysmon
    origin: str  # input | vm_collected | benign_reference | other_sample | sysmon
    stage: str  # intake | dynamic | reference
    relative_path: str
    sha256: str
    size: int
    vm_run: str | None
    created_at: str = ""


@dataclass(slots=True)
class CaseInfo:
    case_id: str
    internal_id: str
    kind: str
    name: str
    group: str
    sample_id: str | None
    family: str | None
    evidence: list[Evidence] = field(default_factory=list)
    vm_runs: list[dict[str, Any]] = field(default_factory=list)
    llm_analyses: list[str] = field(default_factory=list)

    def evidence_of(self, kind: str) -> list[Evidence]:
        return [e for e in self.evidence if e.kind == kind]


@dataclass(frozen=True, slots=True)
class OwnRule:
    rule_id: str
    name: str
    engine: str
    version: int
    content: str
    sha256: str
    frozen_at: str
    post_hoc: bool


@dataclass(frozen=True, slots=True)
class PastResult:
    run_id: str
    rule_id: str
    version: int
    case_id: str
    kind: str
    outcome: str
    created_at: str


def connect_read_only(db: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    connection.execute("PRAGMA query_only = ON")
    return connection


class ProjectReader:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.db = root / "project.db"
        self._store = ArtifactStore(root)

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = connect_read_only(self.db)
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _has_table(connection: sqlite3.Connection, name: str) -> bool:
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone()
        return row is not None

    def read_bytes(self, evidence: Evidence, max_bytes: int) -> bytes:
        data: bytes = self._store.read_verified(
            ProjectRelativePath.parse(evidence.relative_path),
            (evidence.sha256, evidence.size),
            max_bytes=max_bytes,
        )
        return data

    # -- cases and evidence -----------------------------------------------------

    def cases(self) -> list[CaseInfo]:
        with self._connection() as c:
            artifacts = c.execute(
                "SELECT internal_id, display_id, case_id, kind, relative_path,"
                " sha256, size_bytes, created_at FROM artifacts ORDER BY display_id"
            ).fetchall()
            display = {row[0]: row[1] for row in artifacts}
            candidates: dict[str, tuple[str, str | None, str | None]] = {}
            if self._has_table(c, "candidate_samples"):
                for sample_id, sha, role, family in c.execute(
                    "SELECT sample_id, sha256, assigned_dataset_role, reported_family"
                    " FROM candidate_samples"
                ):
                    candidates[sha] = (sample_id, role, family)
            runs: list[tuple[Any, ...]] = []
            if self._has_table(c, "execution_runs"):
                runs = c.execute(
                    "SELECT display_id, case_id, status, sysmon_artifact_id,"
                    " metadata_artifact_id, started_at, finished_at"
                    " FROM execution_runs ORDER BY display_id"
                ).fetchall()
            analyses: list[tuple[str, str]] = []
            if self._has_table(c, "ai_analyses"):
                analyses = c.execute(
                    "SELECT display_id, case_id FROM ai_analyses ORDER BY display_id"
                ).fetchall()
            rows = c.execute(
                "SELECT internal_id, display_id, kind, name FROM cases"
                " ORDER BY display_id"
            ).fetchall()

        sysmon_run: dict[str, str] = {}
        dropped_run: dict[str, str] = {}
        runs_by_case: dict[str, list[dict[str, Any]]] = {}
        meta_rows = {row[0]: row for row in artifacts}
        for run_id, case_id, status, sysmon_id, meta_id, started, finished in runs:
            runs_by_case.setdefault(case_id, []).append(
                {
                    "run_id": run_id,
                    "status": status,
                    "started_at": started,
                    "finished_at": finished,
                    "sysmon_artifact": display.get(sysmon_id),
                }
            )
            if sysmon_id in display:
                sysmon_run[display[sysmon_id]] = run_id
            if meta_id in meta_rows:
                for artifact_id in self._dropped_ids(meta_rows[meta_id]):
                    dropped_run.setdefault(artifact_id, run_id)

        result: list[CaseInfo] = []
        for internal_id, case_id, kind, name in rows:
            own = [row for row in artifacts if row[2] == internal_id]
            primary = next(
                (row for row in own if row[3] == "sample" and row[5] in candidates),
                None,
            )
            sample_id = role = family = None
            if primary is not None:
                sample_id, role, family = candidates[primary[5]]
            if kind == "benign":
                group = "benign"
            else:
                group = GROUP_BY_SAMPLE_ROLE.get(role or "", "unclassified")
            info = CaseInfo(case_id, internal_id, kind, name, group, sample_id, family)
            for _, art_id, _, art_kind, rel, sha, size, created in own:
                if art_kind == "sysmon":
                    info.evidence.append(
                        Evidence(
                            art_id,
                            "sysmon",
                            "sysmon",
                            "dynamic",
                            rel,
                            sha,
                            size,
                            sysmon_run.get(art_id),
                            created,
                        )
                    )
                elif art_kind == "sample":
                    if primary is not None and art_id == primary[1]:
                        origin, stage, run = "input", "intake", None
                    elif art_id in dropped_run:
                        origin, stage = "vm_collected", "dynamic"
                        run = dropped_run[art_id]
                    elif kind == "benign":
                        origin, stage, run = "benign_reference", "reference", None
                    else:
                        origin, stage, run = "other_sample", "intake", None
                    info.evidence.append(
                        Evidence(
                            art_id,
                            "sample",
                            origin,
                            stage,
                            rel,
                            sha,
                            size,
                            run,
                            created,
                        )
                    )
            info.vm_runs = runs_by_case.get(internal_id, [])
            info.llm_analyses = [a for a, case in analyses if case == internal_id]
            result.append(info)
        return result

    def _dropped_ids(self, row: tuple[Any, ...]) -> list[str]:
        _, art_id, _, kind, rel, sha, size, _ = row
        if kind != "other":
            return []
        evidence = Evidence(
            art_id, "other", "metadata", "dynamic", rel, sha, size, None
        )
        try:
            payload = json.loads(self.read_bytes(evidence, MAX_METADATA_BYTES))
        except (ValueError, OSError):
            return []
        if not isinstance(payload, dict) or payload.get("format") != METADATA_FORMAT:
            return []
        files = (payload.get("dropped_files") or {}).get("files") or []
        return [str(f["artifact_id"]) for f in files if f.get("artifact_id")]

    # -- own rules and past runs -------------------------------------------------

    def own_frozen_rules(self) -> list[OwnRule]:
        """Each rule's newest frozen version; post_hoc when frozen after the
        first evaluation run of any benchmark that has unseen members."""
        with self._connection() as c:
            first_eval = c.execute(
                "SELECT MIN(created_at) FROM detection_validation_runs"
                " WHERE kind = 'evaluation'"
            ).fetchone()[0]
            rows = c.execute(
                "SELECT r.display_id, r.name, r.format, v.version, v.content,"
                " v.sha256, v.frozen_at FROM detection_rules r"
                " JOIN detection_rule_versions v ON v.rule_display_id = r.display_id"
                " WHERE v.status = 'frozen' ORDER BY r.display_id, v.version"
            ).fetchall()
        newest: dict[str, tuple[Any, ...]] = {}
        for row in rows:
            newest[row[0]] = row
        return [
            OwnRule(
                rule_id,
                name,
                fmt,
                version,
                content,
                sha,
                frozen_at,
                first_eval is not None and frozen_at > first_eval,
            )
            for rule_id, name, fmt, version, content, sha, frozen_at in newest.values()
        ]

    def past_results(self) -> list[PastResult]:
        with self._connection() as c:
            cases = dict(c.execute("SELECT internal_id, display_id FROM cases"))
            rows = c.execute(
                "SELECT r.display_id, r.rule_display_id, r.rule_version, x.case_id,"
                " r.kind, x.outcome, r.created_at FROM detection_validation_runs r"
                " JOIN detection_validation_results x ON x.run_display_id ="
                " r.display_id ORDER BY r.display_id"
            ).fetchall()
        return [
            PastResult(run, rule, version, cases.get(case, case), kind, outcome, at)
            for run, rule, version, case, kind, outcome, at in rows
        ]
