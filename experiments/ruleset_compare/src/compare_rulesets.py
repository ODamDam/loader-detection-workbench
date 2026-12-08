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
from rc_project import ProjectReader
from rc_report import render_markdown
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
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
