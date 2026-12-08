"""Build, freeze and verify the rule-set manifest (selection criteria v1).

The criteria are fixed in code and in SELECTION-CRITERIA.md before any
comparison result exists. Public rule text never leaves the rules directory;
the manifest keeps only identifiers, paths, hashes and metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import yaml
from rc_engine import compile_rule
from rc_project import ProjectReader

CRITERIA_VERSION = "ruleset-selection-v1"
SIGMA_REPO = "sigmahq"
SIGMA_PREFIX = "rules/windows/"
SIGMA_STATUSES = frozenset({"stable", "test"})
SIGMA_LEVELS = frozenset({"medium", "high", "critical"})
SIGMA_HIGH_LEVELS = frozenset({"high", "critical"})
YARA_REPOS = ("elastic", "signature-base", "yara-rules")
FAMILY_PATTERN = re.compile(r"amadey|purecrypter|hijack_?loader", re.IGNORECASE)
BROAD_REPO = "elastic"
BROAD_PREFIX = "yara/rules/Windows_"
_OS_META = re.compile(r'\bos\s*=\s*"([^"]*)"')

CRITERIA = {
    "version": CRITERIA_VERSION,
    "public_sigma": (
        "SigmaHQ rules/windows/**, compiles with the Workbench Sigma engine, "
        "status stable|test, level medium|high|critical (tier high = high|critical)"
    ),
    "public_yara_family": (
        "file name or declared rule name contains Amadey, PureCrypter or "
        "HijackLoader (elastic, signature-base, yara-rules); compiles"
    ),
    "public_yara_broad": (
        "elastic yara/rules/Windows_*.yar whose every os meta is windows; compiles"
    ),
    "own": "newest frozen version of every rule in the analysis project",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_head_commit(repo_dir: Path) -> str:
    """HEAD commit read from .git files (runs no git command or hook)."""
    git = repo_dir / ".git"
    head = (git / "HEAD").read_text(encoding="ascii").strip()
    if not head.startswith("ref: "):
        return head
    ref = head[5:]
    loose = git / ref
    if loose.is_file():
        return loose.read_text(encoding="ascii").strip()
    for line in (git / "packed-refs").read_text(encoding="ascii").splitlines():
        if line.endswith(" " + ref):
            return line.split(" ", 1)[0]
    raise ValueError(f"cannot resolve {ref} in {repo_dir.name}")


def _sigma_meta(text: str) -> dict[str, Any]:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        return {}
    if not isinstance(document, dict):
        return {}
    logsource = document.get("logsource") or {}
    return {
        "id": document.get("id"),
        "title": document.get("title"),
        "status": document.get("status"),
        "level": document.get("level"),
        "product": logsource.get("product"),
        "category": logsource.get("category"),
        "service": logsource.get("service"),
    }


def build_manifest(rules_root: Path, project_root: Path) -> dict[str, Any]:
    source = json.loads((rules_root / "manifest.json").read_text(encoding="utf-8"))
    repos = {repo["id"]: repo for repo in source["repositories"]}
    for repo in repos.values():
        actual = read_head_commit(rules_root / repo["local_dir"])
        if actual != repo["commit"]:
            raise ValueError(
                f"{repo['id']} is at {actual}, manifest says {repo['commit']}"
            )

    entries: list[dict[str, Any]] = []

    sigma_dir = rules_root / repos[SIGMA_REPO]["local_dir"]
    for path in sorted(sigma_dir.joinpath("rules", "windows").rglob("*.yml")):
        rel = path.relative_to(sigma_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        meta = _sigma_meta(text)
        compiled = compile_rule(rel, "sigma", text)
        reason: str | None = None
        if compiled.status != "compiled":
            reason = f"engine: {compiled.status}"
        elif meta.get("status") not in SIGMA_STATUSES:
            reason = f"status {meta.get('status')}"
        elif meta.get("level") not in SIGMA_LEVELS:
            reason = f"level {meta.get('level')}"
        sigma_groups = [] if reason else ["public_sigma"]
        entries.append(
            {
                "rule_key": f"{SIGMA_REPO}:{rel}",
                "origin": "public",
                "engine": "sigma",
                "repo": SIGMA_REPO,
                "path": rel,
                "file_sha256": sha256_file(path),
                "rule_names": [meta.get("title")] if meta.get("title") else [],
                "rule_count": 1,
                "sigma": meta,
                "sigma_tier": "high"
                if meta.get("level") in SIGMA_HIGH_LEVELS
                else "medium",
                "compile_status": compiled.status,
                "compile_reason": compiled.reason,
                "groups": sigma_groups,
                "selected": bool(sigma_groups),
                "exclusion_reason": reason,
            }
        )

    for repo_id in YARA_REPOS:
        repo_dir = rules_root / repos[repo_id]["local_dir"]
        files = [
            p
            for p in repo_dir.rglob("*")
            if p.suffix.lower() in (".yar", ".yara") and ".git" not in p.parts
        ]
        for path in sorted(files):
            rel = path.relative_to(repo_dir).as_posix()
            text = path.read_text(encoding="utf-8", errors="replace")
            compiled = compile_rule(rel, "yara", text)
            names = (
                sorted(rule.identifier for rule in compiled.compiled)
                if compiled.status == "compiled"
                else []
            )
            family = bool(FAMILY_PATTERN.search(path.name)) or any(
                FAMILY_PATTERN.search(name) for name in names
            )
            os_values = _OS_META.findall(text)
            broad = (
                repo_id == BROAD_REPO
                and rel.startswith(BROAD_PREFIX)
                and bool(os_values)
                and all(v.lower() == "windows" for v in os_values)
            )
            groups = []
            if compiled.status == "compiled":
                if family:
                    groups.append("public_yara_family")
                if broad:
                    groups.append("public_yara_broad")
            if compiled.status != "compiled":
                reason = f"engine: {compiled.status}"
            elif not groups:
                reason = "not a target family file" + (
                    ""
                    if repo_id != BROAD_REPO
                    else " and not a Windows-only Windows_* file"
                )
            else:
                reason = None
            entries.append(
                {
                    "rule_key": f"{repo_id}:{rel}",
                    "origin": "public",
                    "engine": "yara",
                    "repo": repo_id,
                    "path": rel,
                    "file_sha256": sha256_file(path),
                    "rule_names": names,
                    "rule_count": len(names),
                    "os_meta": sorted(set(os_values)),
                    "compile_status": compiled.status,
                    "compile_reason": compiled.reason,
                    "groups": groups,
                    "selected": bool(groups),
                    "exclusion_reason": reason,
                }
            )

    for rule in ProjectReader(project_root).own_frozen_rules():
        entries.append(
            {
                "rule_key": f"own:{rule.rule_id}@v{rule.version}",
                "origin": "own",
                "engine": rule.engine,
                "repo": None,
                "path": None,
                "own_rule_id": rule.rule_id,
                "own_version": rule.version,
                "content_sha256": rule.sha256,
                "frozen_at": rule.frozen_at,
                "post_hoc": rule.post_hoc,
                "rule_names": [rule.name],
                "rule_count": 1,
                "groups": [f"own_{rule.engine}"],
                "selected": True,
                "exclusion_reason": None,
            }
        )

    return {
        "format": "workbench-ruleset-manifest",
        "criteria": CRITERIA,
        "repositories": [
            {
                k: repo[k]
                for k in ("id", "url", "commit", "commit_date", "license", "local_dir")
            }
            for repo in repos.values()
        ],
        "counts": counts(entries),
        "rules": entries,
    }


def counts(entries: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for group in (
        "public_sigma",
        "public_yara_family",
        "public_yara_broad",
        "own_yara",
        "own_sigma",
    ):
        members = [e for e in entries if group in e["groups"]]
        result[group] = {
            "files": len(members),
            "rules": sum(e["rule_count"] for e in members),
        }
    result["public_sigma_high"] = {
        "files": sum(
            1
            for e in entries
            if "public_sigma" in e["groups"] and e.get("sigma_tier") == "high"
        )
    }
    result["public_sigma_high"]["rules"] = result["public_sigma_high"]["files"]
    result["excluded"] = {}
    for e in entries:
        if not e["selected"]:
            key = f"{e['repo']}: {e['exclusion_reason']}".split(" (")[0][:80]
            result["excluded"][key] = result["excluded"].get(key, 0) + 1
    return result


def write_frozen(manifest: dict[str, Any], destination: Path) -> str:
    if destination.exists():
        raise FileExistsError(
            f"{destination} already exists; frozen manifests are not overwritten"
        )
    data = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode(
        "utf-8"
    )
    digest = hashlib.sha256(data).hexdigest()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    destination.with_suffix(".sha256").write_text(
        f"{digest}  {destination.name}\n", encoding="ascii"
    )
    return digest


def load_frozen(path: Path) -> dict[str, Any]:
    expected = path.with_suffix(".sha256").read_text(encoding="ascii").split()[0]
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("frozen manifest does not match its .sha256 file")
    manifest: dict[str, Any] = json.loads(data)
    return manifest
