"""Public vs own detection rule comparison over stored Workbench evidence.

Commands (run with the project's Python environment):

  freeze     build the rule-set manifest from the pinned public repositories and
             the analysis project's frozen rules, and write it once
  run        evaluate the frozen manifest against the project's Cases (read-only)
  summarize  rebuild summary.json and summary.md from a run directory

The analysis project is only read: SQLite ``mode=ro`` and verified Artifact
reads. Results go to a new output directory outside the project.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rc_engine import (
    CompiledRule,
    compile_rule,
    evaluate_sigma,
    evaluate_yara,
    load_case,
)
from rc_manifest import build_manifest, load_frozen, sha256_file, write_frozen
from rc_policy import SIM_NOTE, render_policy_md, rule_pools, screen, simulate
from rc_policy_data import load_records, sysmon_counts
from rc_posthoc import render_provenance_md, summarize_provenance
from rc_project import ProjectReader
from rc_provenance import POSTHOC_NOTE, provenance_rows
from rc_report import render_markdown
from rc_snapshot import build_snapshot, initial_evaluation, project_identity
from rc_summary import check_reproduction, summarize

from loader_detection_workbench.detection import sigma_engine, yara_engine

DEFAULT_GROUPS = ("public_yara_family", "public_sigma", "own_yara", "own_sigma")
ALL_GROUPS = (*DEFAULT_GROUPS, "public_yara_broad")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git_head() -> str | None:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).parent,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
    except ValueError:
        return False
    return True


def cmd_freeze(args: argparse.Namespace) -> int:
    manifest = build_manifest(args.rules_root, args.project)
    manifest["frozen_at"] = _now()
    manifest["tool_git_head"] = _git_head()
    manifest["engines"] = {
        "yara": yara_engine.engine_label(),
        "sigma": sigma_engine.engine_label(),
    }
    digest = write_frozen(manifest, args.output)
    print(json.dumps(manifest["counts"], indent=1, ensure_ascii=False))
    print(f"frozen manifest sha256 {digest}")
    return 0


def _load_rule_content(
    rule: dict[str, Any], rules_root: Path, repos: dict[str, Any], own: dict[str, Any]
) -> str:
    if rule["origin"] == "own":
        own_rule = own[rule["own_rule_id"]]
        if (
            own_rule.version != rule["own_version"]
            or own_rule.sha256 != rule["content_sha256"]
        ):
            raise ValueError(
                f"{rule['rule_key']} changed in the project since freezing"
            )
        return str(own_rule.content)
    path = rules_root / repos[rule["repo"]]["local_dir"] / rule["path"]
    if sha256_file(path) != rule["file_sha256"]:
        raise ValueError(
            f"{rule['rule_key']} file hash differs from the frozen manifest"
        )
    return str(path.read_text(encoding="utf-8", errors="replace"))


def cmd_run(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    started_at = _now()
    if args.output.exists():
        raise SystemExit(f"output {args.output} already exists")
    repo_root = Path(__file__).resolve().parents[3]
    for forbidden in (args.project, repo_root, args.rules_root):
        if _inside(args.output, forbidden):
            raise SystemExit(f"output must be outside {forbidden}")
    manifest = load_frozen(args.manifest)
    groups = set(args.group or DEFAULT_GROUPS)
    selected = [
        r for r in manifest["rules"] if r["selected"] and groups & set(r["groups"])
    ]
    if args.rule_limit:
        limited: list[dict[str, Any]] = []
        for group in sorted(groups):
            limited += [r for r in selected if group in r["groups"]][: args.rule_limit]
        selected = list({r["rule_key"]: r for r in limited}.values())

    reader = ProjectReader(args.project)
    own = {rule.rule_id: rule for rule in reader.own_frozen_rules()}
    repos = {repo["id"]: repo for repo in manifest["repositories"]}
    compiled: list[CompiledRule] = [
        compile_rule(
            r["rule_key"],
            r["engine"],
            _load_rule_content(r, args.rules_root, repos, own),
        )
        for r in selected
    ]
    cases = reader.cases()
    if args.case:
        wanted = set(args.case)
        cases = [c for c in cases if c.case_id in wanted]
        if {c.case_id for c in cases} != wanted:
            raise SystemExit("unknown case id in --case")

    args.output.mkdir(parents=True)
    yara_rules = [c for c in compiled if c.engine == "yara"]
    sigma_rules = [c for c in compiled if c.engine == "sigma"]
    load_ms: dict[str, float] = {}
    results: list[dict[str, Any]] = []
    with (args.output / "results.jsonl").open("w", encoding="utf-8") as out:
        for case in cases:
            loaded = load_case(
                reader, case, yara=bool(yara_rules), sigma=bool(sigma_rules)
            )
            load_ms[case.case_id] = loaded.load_ms
            for rule in yara_rules:
                results.append(evaluate_yara(rule, loaded))
                out.write(json.dumps(results[-1], ensure_ascii=False) + "\n")
            for rule in sigma_rules:
                results.append(evaluate_sigma(rule, loaded))
                out.write(json.dumps(results[-1], ensure_ascii=False) + "\n")
            print(
                f"{case.case_id}: {len(compiled)} rules, load {loaded.load_ms:.0f} ms",
                file=sys.stderr,
            )
            del loaded

    case_rows = [
        asdict(c) | {"evidence": [asdict(e) for e in c.evidence]} for c in cases
    ]
    for row in case_rows:
        for e in row["evidence"]:
            e.pop("relative_path", None)
    (args.output / "cases.json").write_text(
        json.dumps(case_rows, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    rule_rows = []
    by_key = {r["rule_key"]: r for r in selected}
    for c in compiled:
        meta = by_key[c.rule_key]
        rule_rows.append(
            {
                k: meta.get(k)
                for k in (
                    "rule_key",
                    "origin",
                    "engine",
                    "repo",
                    "path",
                    "file_sha256",
                    "content_sha256",
                    "rule_names",
                    "rule_count",
                    "groups",
                    "sigma",
                    "sigma_tier",
                    "post_hoc",
                    "frozen_at",
                )
            }
            | {
                "compile_status": c.status,
                "compile_reason": c.reason,
                "compile_ms": c.compile_ms,
                "required_fields": sorted(c.required_fields),
            }
        )
    (args.output / "rules.json").write_text(
        json.dumps(rule_rows, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    run_info = {
        "format": "workbench-ruleset-comparison",
        "kind": (
            "post-hoc comparison over stored evidence (not a new unseen evaluation)"
        ),
        "started_at": started_at,
        "finished_at": _now(),
        "wall_ms": round((time.perf_counter() - started) * 1000, 1),
        "evidence_load_ms": load_ms,
        "tool_git_head": _git_head(),
        "manifest_sha256": args.manifest.with_suffix(".sha256")
        .read_text(encoding="ascii")
        .split()[0],
        "project_db_sha256": sha256_file(args.project / "project.db"),
        "engines": {
            "yara": yara_engine.engine_label(),
            "sigma": sigma_engine.engine_label(),
        },
        "groups": sorted(groups),
        "rule_limit": args.rule_limit,
        "cases": [c.case_id for c in cases],
        "partial_run": bool(args.rule_limit or args.case),
    }
    reproduction = check_reproduction(results, reader.past_results(), case_rows, by_key)
    (args.output / "reproduction.json").write_text(
        json.dumps(reproduction, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    (args.output / "run.json").write_text(
        json.dumps(run_info, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    _write_summary(args.output, manifest, case_rows, results, rule_rows, run_info)
    print(f"done in {run_info['wall_ms'] / 1000:.1f} s -> {args.output}")
    return 0


def _write_summary(
    output: Path,
    manifest: dict[str, Any],
    cases: list[dict[str, Any]],
    results: list[dict[str, Any]],
    rule_rows: list[dict[str, Any]],
    run_info: dict[str, Any],
) -> None:
    summary = summarize(manifest, cases, results, run_info["groups"])
    compile_ms = {
        name: round(
            sum(r["compile_ms"] for r in rule_rows if r["rule_key"] in set(members)), 3
        )
        for name, members in summary["set_members"].items()
    }
    summary["timing"]["compile_ms_by_set"] = compile_ms
    summary["timing"]["wall_ms"] = run_info["wall_ms"]
    summary["timing"]["evidence_load_ms_total"] = round(
        sum(run_info["evidence_load_ms"].values()), 1
    )
    reproduction_file = output / "reproduction.json"
    if reproduction_file.exists():
        summary["reproduction"] = json.loads(
            reproduction_file.read_text(encoding="utf-8")
        )
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    (output / "summary.md").write_text(
        render_markdown(summary, run_info, cases), encoding="utf-8"
    )


def cmd_summarize(args: argparse.Namespace) -> int:
    manifest = load_frozen(args.manifest)
    run_info = json.loads((args.run / "run.json").read_text(encoding="utf-8"))
    cases = json.loads((args.run / "cases.json").read_text(encoding="utf-8"))
    rule_rows = json.loads((args.run / "rules.json").read_text(encoding="utf-8"))
    with (args.run / "results.jsonl").open(encoding="utf-8") as stream:
        results = [json.loads(line) for line in stream if line.strip()]
    _write_summary(args.run, manifest, cases, results, rule_rows, run_info)
    return 0


RUN_FILES = ("run.json", "cases.json", "rules.json", "results.jsonl")


def _load_run(run_dir: Path) -> dict[str, Any]:
    hashes = {p.name: sha256_file(p) for p in sorted(run_dir.iterdir()) if p.is_file()}
    run_info = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    with (run_dir / "results.jsonl").open(encoding="utf-8") as stream:
        results = [json.loads(line) for line in stream if line.strip()]
    return {
        "dir": run_dir,
        "hashes": hashes,
        "run": run_info,
        "cases": json.loads((run_dir / "cases.json").read_text(encoding="utf-8")),
        "rules": json.loads((run_dir / "rules.json").read_text(encoding="utf-8")),
        "results": results,
    }


def merge_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Union of rule results from several runs over the same Cases.

    A (rule, Case) pair present in more than one run keeps the first run's row;
    pairs whose status or matched evidence differ are reported as conflicts.
    """
    case_ids = [c["case_id"] for c in runs[0]["cases"]]
    for run in runs[1:]:
        if [c["case_id"] for c in run["cases"]] != case_ids:
            raise SystemExit(f"{run['dir'].name} covers different Cases")
        if run["run"]["manifest_sha256"] != runs[0]["run"]["manifest_sha256"]:
            raise SystemExit(f"{run['dir'].name} used a different manifest")
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates = 0
    conflicts: list[dict[str, Any]] = []
    for run in runs:
        for row in run["results"]:
            key = (row["rule_key"], row["case_id"])
            if key in merged:
                duplicates += 1
                first = merged[key]
                same = (
                    first["status"],
                    first.get("matched"),
                    first.get("matched_records"),
                ) == (
                    row["status"],
                    row.get("matched"),
                    row.get("matched_records"),
                )
                if not same:
                    conflicts.append(
                        {"rule_key": key[0], "case_id": key[1], "run": run["dir"].name}
                    )
                continue
            merged[key] = row
    rules: dict[str, dict[str, Any]] = {}
    for run in runs:
        for rule in run["rules"]:
            rules.setdefault(rule["rule_key"], rule)
    groups = sorted({g for run in runs for g in run["run"]["groups"]})
    return {
        "results": list(merged.values()),
        "rules": rules,
        "groups": groups,
        "duplicates": duplicates,
        "conflicts": conflicts,
    }


def cmd_posthoc(args: argparse.Namespace) -> int:
    if args.output.exists():
        raise SystemExit(f"output {args.output} already exists")
    repo_root = Path(__file__).resolve().parents[3]
    for forbidden in (args.project, repo_root, *args.run):
        if _inside(args.output, forbidden):
            raise SystemExit(f"output must be outside {forbidden}")
    manifest = load_frozen(args.manifest)
    manifest_sha = (
        args.manifest.with_suffix(".sha256").read_text(encoding="ascii").split()[0]
    )
    runs = [_load_run(run_dir) for run_dir in args.run]
    for run in runs:
        if run["run"]["manifest_sha256"] != manifest_sha:
            raise SystemExit(f"{run['dir'].name} was not run with this manifest")
    merged = merge_runs(runs)
    cases = runs[0]["cases"]
    raw = summarize(manifest, cases, merged["results"], merged["groups"])
    raw["timing"]["wall_ms_by_run"] = {
        run["dir"].name: run["run"]["wall_ms"] for run in runs
    }
    raw["timing"]["compile_ms_by_set"] = {
        name: round(
            sum(
                merged["rules"][k]["compile_ms"]
                for k in members
                if k in merged["rules"]
            ),
            3,
        )
        for name, members in raw["set_members"].items()
    }

    reader = ProjectReader(args.project)
    live = {c.case_id: c for c in reader.cases()}
    for case in cases:
        stored = [e["artifact_id"] for e in case["evidence"]]
        if [e.artifact_id for e in live[case["case_id"]].evidence] != stored:
            raise SystemExit(f"{case['case_id']} evidence changed since the run")
    rows = provenance_rows(
        reader, [live[c["case_id"]] for c in cases], merged["results"], merged["rules"]
    )
    prov = summarize_provenance(raw, cases, rows)
    meta = {
        "format": "workbench-ruleset-posthoc",
        "note": POSTHOC_NOTE,
        "generated_at": _now(),
        "tool_git_head": _git_head(),
        "manifest_sha256": manifest_sha,
        "project_db_sha256": sha256_file(args.project / "project.db"),
        "source_runs": [
            {
                "name": run["dir"].name,
                "git_head": run["run"]["tool_git_head"],
                "groups": run["run"]["groups"],
                "wall_ms": run["run"]["wall_ms"],
                "file_sha256": run["hashes"],
            }
            for run in runs
        ],
        "groups": merged["groups"],
        "duplicate_pairs": merged["duplicates"],
        "conflicting_pairs": merged["conflicts"],
        "dedup_rule": (
            "first run wins for a (rule, Case) pair; differing duplicates are conflicts"
        ),
    }
    args.output.mkdir(parents=True)

    def write(name: str, data: str) -> None:
        (args.output / name).write_text(data, encoding="utf-8")

    write("posthoc.json", json.dumps(meta, ensure_ascii=False, indent=1))
    write("summary-raw.json", json.dumps(raw, ensure_ascii=False, indent=1))
    run_info = {
        "kind": (
            "raw comparison merged from the source runs (re-aggregated, not re-run)"
        ),
        "started_at": min(run["run"]["started_at"] for run in runs),
        "finished_at": max(run["run"]["finished_at"] for run in runs),
        "wall_ms": sum(run["run"]["wall_ms"] for run in runs),
        "partial_run": any(run["run"]["partial_run"] for run in runs),
        "groups": merged["groups"],
        "rule_limit": 0,
        "manifest_sha256": manifest_sha,
        "project_db_sha256": meta["project_db_sha256"],
        "engines": runs[0]["run"]["engines"],
    }
    raw["timing"]["wall_ms"] = run_info["wall_ms"]
    raw["timing"]["evidence_load_ms_total"] = round(
        sum(sum(run["run"]["evidence_load_ms"].values()) for run in runs), 1
    )
    write("summary-raw.md", render_markdown(raw, run_info, cases))
    with (args.output / "provenance.jsonl").open("w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    write("summary-provenance.json", json.dumps(prov, ensure_ascii=False, indent=1))
    write("summary-provenance.md", render_provenance_md(prov, meta))
    print(f"posthoc -> {args.output}")
    return 0


def _load_posthoc(posthoc_dir: Path) -> dict[str, Any]:
    def read(name: str) -> Any:
        return json.loads((posthoc_dir / name).read_text(encoding="utf-8"))

    return {
        "dir": posthoc_dir,
        "hashes": {
            p.name: sha256_file(p) for p in sorted(posthoc_dir.iterdir()) if p.is_file()
        },
        "meta": read("posthoc.json"),
        "raw": read("summary-raw.json"),
        "prov": read("summary-provenance.json"),
    }


def _input_hashes(dirs: list[Path], db: Path) -> dict[str, Any]:
    return {
        "dirs": {
            d.name: {p.name: sha256_file(p) for p in sorted(d.iterdir()) if p.is_file()}
            for d in dirs
        },
        "project_db": sha256_file(db),
    }


def check_policy_inputs(
    manifest_sha: str,
    db_sha: str,
    runs: list[dict[str, Any]],
    posthocs: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[str]]:
    """Pick the post-hoc output that holds every set; list integrity problems."""
    problems: list[str] = []
    run_hashes = {run["dir"].name: run["hashes"] for run in runs}
    for run in runs:
        if run["run"]["manifest_sha256"] != manifest_sha:
            problems.append(f"{run['dir'].name}: different manifest")
    for post in posthocs:
        meta = post["meta"]
        name = post["dir"].name
        if meta["manifest_sha256"] != manifest_sha:
            problems.append(f"{name}: different manifest")
        if meta["project_db_sha256"] != db_sha:
            problems.append(f"{name}: project database changed since it was made")
        for source in meta["source_runs"]:
            if source["name"] not in run_hashes:
                problems.append(f"{name}: source run {source['name']} not given")
            elif source["file_sha256"] != run_hashes[source["name"]]:
                problems.append(f"{name}: source run {source['name']} files changed")
    full = [p for p in posthocs if "public_yara_broad" in p["meta"]["groups"]]
    if not full:
        raise SystemExit("no post-hoc output covers the broad YARA run")
    primary = full[0]
    for post in posthocs:
        status = post["raw"]["case_status"]
        for name, views in status.items():
            for view, cases in views.items():
                if primary["raw"]["case_status"][name][view] != cases:
                    problems.append(f"{post['dir'].name}: {name}/{view} differs")
    return primary, problems


def cmd_policy(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    if args.output.exists():
        raise SystemExit(f"output {args.output} already exists")
    repo_root = Path(__file__).resolve().parents[3]
    for forbidden in (args.project, repo_root, *args.run, *args.posthoc):
        if _inside(args.output, forbidden):
            raise SystemExit(f"output must be outside {forbidden}")
    manifest = load_frozen(args.manifest)
    manifest_sha = (
        args.manifest.with_suffix(".sha256").read_text(encoding="ascii").split()[0]
    )
    db = args.project / "project.db"
    before = _input_hashes([*args.run, *args.posthoc], db)
    runs = [_load_run(run_dir) for run_dir in args.run]
    posthocs = [_load_posthoc(d) for d in args.posthoc]
    primary, problems = check_policy_inputs(
        manifest_sha, before["project_db"], runs, posthocs
    )
    merged = merge_runs(runs)
    if merged["conflicts"]:
        problems.append(f"{len(merged['conflicts'])} conflicting rule results")
    cases = runs[0]["cases"]
    reader = ProjectReader(args.project)
    live = {c.case_id: c for c in reader.cases()}
    for case in cases:
        stored = [e["artifact_id"] for e in case["evidence"]]
        if [e.artifact_id for e in live[case["case_id"]].evidence] != stored:
            problems.append(f"{case['case_id']} evidence changed since the run")
    # Per-rule screening must reproduce the stored set-level static statuses.
    pools = rule_pools(manifest)
    own_initial = {k for k, r in pools["own"].items() if not r.get("post_hoc")}
    stored = primary["raw"]["case_status"]
    for set_name, keys in (
        ("A", pools["family"]),
        ("A_plus", pools["broad"]),
        ("B", set(pools["own"])),
        ("B_initial", own_initial),
    ):
        for case in cases:
            got = screen(case, keys, merged["results"])["status"]
            want = stored[set_name]["yara_input"][case["case_id"]]
            if got != want:
                problems.append(f"{set_name} {case['case_id']}: {got} != {want}")
    if problems:
        raise SystemExit("input integrity check failed:\n" + "\n".join(problems))

    records = load_records(db)
    malware = {c["case_id"] for c in cases if c["kind"] == "malware"}
    sysmon = sysmon_counts(reader, malware)
    decisions, summary = simulate(
        manifest=manifest,
        cases=cases,
        results=merged["results"],
        raw=primary["raw"],
        prov=primary["prov"],
        records=records,
        sysmon=sysmon,
    )
    meta = {
        "format": "workbench-policy-simulation",
        "note": SIM_NOTE,
        "generated_at": _now(),
        "tool_git_head": _git_head(),
        "manifest_sha256": manifest_sha,
        "project_db_sha256": before["project_db"],
        "inputs": before["dirs"],
        "primary_posthoc": primary["dir"].name,
        "integrity_checks": [
            "manifest hash of every run and post-hoc output",
            "post-hoc source run file hashes equal the given run files",
            "project database hash equals the post-hoc outputs",
            "post-hoc outputs agree on every shared set, view and Case",
            "Case evidence unchanged since the runs",
            "per-rule input-file screening reproduces stored A, A_plus, B, B_initial"
            " yara_input statuses",
        ],
        "skip_decision_tables": records["skip_decision_tables"],
        "llm_cost_columns": records["llm_cost_columns"],
        "sysmon_read_errors": sorted(a for a, s in sysmon.items() if "error" in s),
    }
    summary = {
        "format": "workbench-policy-simulation-summary",
        "schema_version": 1,
        "note": SIM_NOTE,
        "generated_at": meta["generated_at"],
        "tool_git_head": meta["tool_git_head"],
        "manifest_sha256": manifest_sha,
        **summary,
    }
    args.output.mkdir(parents=True)

    def write(name: str, data: str) -> None:
        (args.output / name).write_text(data, encoding="utf-8")

    with (args.output / "case-decisions.jsonl").open("w", encoding="utf-8") as out:
        for row in decisions:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    write("summary.json", json.dumps(summary, ensure_ascii=False, indent=1))
    write("summary.md", render_policy_md(summary, meta))
    after = _input_hashes([*args.run, *args.posthoc], db)
    meta["inputs_unchanged_after_simulation"] = after == before
    meta["wall_ms"] = round((time.perf_counter() - started) * 1000, 1)
    write("simulation.json", json.dumps(meta, ensure_ascii=False, indent=1))
    if after != before:
        raise SystemExit("inputs changed during the simulation")
    print(f"policy -> {args.output}")
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    """Versioned UI snapshot from verified T3/T4 outputs (aggregates only)."""
    if args.output.exists():
        raise SystemExit(f"output {args.output} already exists")
    repo_root = Path(__file__).resolve().parents[3]
    for forbidden in (args.project, repo_root, *args.run, *args.posthoc, args.policy):
        if _inside(args.output, forbidden):
            raise SystemExit(f"output must be outside {forbidden}")
    manifest = load_frozen(args.manifest)
    manifest_sha = (
        args.manifest.with_suffix(".sha256").read_text(encoding="ascii").split()[0]
    )
    db = args.project / "project.db"
    before = _input_hashes([*args.run, *args.posthoc, args.policy], db)
    runs = [_load_run(run_dir) for run_dir in args.run]
    for run in runs:
        reproduction = run["dir"] / "reproduction.json"
        if reproduction.exists():
            run["reproduction"] = json.loads(reproduction.read_text(encoding="utf-8"))
    posthocs = [_load_posthoc(d) for d in args.posthoc]
    primary, problems = check_policy_inputs(
        manifest_sha, before["project_db"], runs, posthocs
    )
    policy_meta = json.loads(
        (args.policy / "simulation.json").read_text(encoding="utf-8")
    )
    policy_summary = json.loads(
        (args.policy / "summary.json").read_text(encoding="utf-8")
    )
    with (args.policy / "case-decisions.jsonl").open(encoding="utf-8") as stream:
        decisions = [json.loads(line) for line in stream if line.strip()]
    if policy_meta["manifest_sha256"] != manifest_sha:
        problems.append("policy simulation used a different manifest")
    if policy_meta["project_db_sha256"] != before["project_db"]:
        problems.append("project database changed since the policy simulation")
    for name, files in policy_meta["inputs"].items():
        if before["dirs"].get(name) != files:
            problems.append(f"policy input {name} differs from the given files")
    if not policy_meta.get("inputs_unchanged_after_simulation"):
        problems.append("policy simulation did not confirm unchanged inputs")
    merged = merge_runs(runs)
    if merged["conflicts"]:
        problems.append(f"{len(merged['conflicts'])} conflicting rule results")
    if problems:
        raise SystemExit("input integrity check failed:\n" + "\n".join(problems))

    post_hoc_rules = {
        r["rule_key"].split(":", 1)[1].split("@", 1)[0]
        for r in manifest["rules"]
        if r["origin"] == "own" and r.get("post_hoc")
    }
    snapshot = build_snapshot(
        generated_at=_now(),
        tool_git_head=_git_head(),
        project=project_identity(db),
        manifest=manifest,
        manifest_sha=manifest_sha,
        runs=runs,
        results=merged["results"],
        primary=primary,
        policy_meta=policy_meta,
        policy_summary=policy_summary,
        policy_decisions=decisions,
        initial=initial_evaluation(db, post_hoc_rules),
        sources=before["dirs"],
    )
    if _input_hashes([*args.run, *args.posthoc, args.policy], db) != before:
        raise SystemExit("inputs changed while the snapshot was built")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(f"snapshot -> {args.output}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    freeze = sub.add_parser("freeze")
    freeze.add_argument("--rules-root", type=Path, required=True)
    freeze.add_argument("--project", type=Path, required=True)
    freeze.add_argument("--output", type=Path, required=True)
    freeze.set_defaults(func=cmd_freeze)
    run = sub.add_parser("run")
    run.add_argument("--manifest", type=Path, required=True)
    run.add_argument("--rules-root", type=Path, required=True)
    run.add_argument("--project", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--group", action="append", choices=ALL_GROUPS)
    run.add_argument("--case", action="append", help="limit to these Case IDs")
    run.add_argument(
        "--rule-limit", type=int, default=0, help="first N rules per group"
    )
    run.set_defaults(func=cmd_run)
    summ = sub.add_parser("summarize")
    summ.add_argument("--manifest", type=Path, required=True)
    summ.add_argument("--run", type=Path, required=True)
    summ.set_defaults(func=cmd_summarize)
    post = sub.add_parser("posthoc")
    post.add_argument("--manifest", type=Path, required=True)
    post.add_argument("--project", type=Path, required=True)
    post.add_argument("--run", type=Path, action="append", required=True)
    post.add_argument("--output", type=Path, required=True)
    post.set_defaults(func=cmd_posthoc)
    policy = sub.add_parser("policy")
    policy.add_argument("--manifest", type=Path, required=True)
    policy.add_argument("--project", type=Path, required=True)
    policy.add_argument("--run", type=Path, action="append", required=True)
    policy.add_argument("--posthoc", type=Path, action="append", required=True)
    policy.add_argument("--output", type=Path, required=True)
    policy.set_defaults(func=cmd_policy)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--manifest", type=Path, required=True)
    snap.add_argument("--project", type=Path, required=True)
    snap.add_argument("--run", type=Path, action="append", required=True)
    snap.add_argument("--posthoc", type=Path, action="append", required=True)
    snap.add_argument("--policy", type=Path, required=True)
    snap.add_argument("--output", type=Path, required=True)
    snap.set_defaults(func=cmd_snapshot)
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
