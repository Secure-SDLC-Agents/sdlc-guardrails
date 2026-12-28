#!/usr/bin/env python3
"""Install a Node application from its lockfile, then run lint, type check and unit tests (TEST-001).

Usage: node_quality.py --project DIR [--lint NAME] [--typecheck NAME] [--test NAME]

  * The lockfile decides the package manager: package-lock.json (npm), pnpm-lock.yaml or yarn.lock.
    pnpm and yarn also need `packageManager` in package.json, because that pins their version.
  * The install never changes the lockfile.
  * NAME is a script in package.json (default: lint, typecheck, test). A missing script is a
    failure, not a skip: otherwise the check would be green and prove nothing.
  * Without a type check script, `tsc --noEmit` runs when there is a tsconfig.json. A project with
    neither has no types to check, and only then the step is skipped.
  * All checks run, also after one fails, so one run shows every problem.

Exit codes: 0 all pass, 1 a check failed, 2 the project is not set up for it.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

LOCKFILES = {"package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn"}


class SetupError(Exception):
    """The project lacks something these checks need."""


def read_manifest(project: Path) -> Dict[str, Any]:
    try:
        data = json.loads((project / "package.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SetupError("package.json not found; set working-directory to the folder that has it") from None
    except ValueError as problem:
        raise SetupError(f"package.json is not valid JSON: {problem}") from None
    if not isinstance(data, dict) or not isinstance(data.get("scripts", {}), dict):
        raise SetupError("package.json must be an object, and so must its scripts")
    return data


def package_manager(project: Path, manifest: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """The command prefix of the package manager and its install arguments."""
    found = [name for name in LOCKFILES if (project / name).is_file()]
    if not found:
        raise SetupError(f"no lockfile; commit one of {', '.join(LOCKFILES)}")
    if len(found) > 1:
        raise SetupError(f"more than one lockfile ({', '.join(found)}); keep the one you use")
    manager = LOCKFILES[found[0]]
    if manager == "npm":
        return ["npm"], ["ci", "--no-audit", "--no-fund"]
    pinned = str(manifest.get("packageManager") or "")
    if not pinned.startswith(f"{manager}@"):
        raise SetupError(f'{found[0]} needs "packageManager": "{manager}@<version>" in package.json, which pins its version')
    old_yarn = pinned.startswith("yarn@1.")
    return ["corepack", manager], ["install", "--frozen-lockfile" if manager == "pnpm" or old_yarn else "--immutable"]


def plan(project: Path, manifest: Dict[str, Any], names: Dict[str, str]) -> List[Tuple[str, Optional[List[str]]]]:
    """(check, command) in order. A command of None means that there is nothing to check."""
    prefix, _ = package_manager(project, manifest)
    scripts = manifest.get("scripts", {})
    checks: List[Tuple[str, Optional[List[str]]]] = []
    missing = []
    for check in ("lint", "typecheck", "test"):
        name = names[check]
        if name in scripts:
            checks.append((check, [*prefix, "run", name]))
        elif check == "typecheck" and name == "typecheck" and (project / "tsconfig.json").is_file():
            run = ["npx", "--no-install"] if prefix == ["npm"] else [*prefix, "exec"]
            checks.append((check, [*run, "tsc", "--noEmit"]))
        elif check == "typecheck" and name == "typecheck":
            checks.append((check, None))
        else:
            missing.append(name)
    if missing:
        raise SetupError(f"package.json has no script named {', '.join(missing)}; add it, or name yours in the workflow inputs")
    return checks


def execute(command: List[str], project: Path) -> Tuple[bool, float]:
    print(f"\n$ {' '.join(command)}", flush=True)
    started = time.monotonic()
    env = {**os.environ, "CI": "true", "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0"}
    try:
        code = subprocess.run(command, cwd=project, env=env, check=False).returncode
    except FileNotFoundError:
        raise SetupError(f"{command[0]} is not installed") from None
    return code == 0, round(time.monotonic() - started, 1)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="node-quality", description="Lint, type check and unit tests from a lockfile.")
    parser.add_argument("--project", type=Path, required=True)
    for check in ("lint", "typecheck", "test"):
        parser.add_argument(f"--{check}", default=check, help=f"package.json script (default: {check})")
    args = parser.parse_args(argv)
    project = args.project.resolve()
    rows: List[Tuple[str, str, float]] = []
    problem = ""
    try:
        manifest = read_manifest(project)
        checks = plan(project, manifest, {"lint": args.lint, "typecheck": args.typecheck, "test": args.test})
        prefix, install = package_manager(project, manifest)
        done, seconds = execute([*prefix, *install], project)
        rows.append(("install", "pass" if done else "**fail**", seconds))
        for check, command in checks if done else []:
            if command is None:
                rows.append((check, "nothing to check: no tsconfig.json", 0.0))
                continue
            passed, seconds = execute(command, project)
            rows.append((check, "pass" if passed else "**fail**", seconds))
    except SetupError as error:
        problem = str(error)
    lines = ["## Node quality", ""]
    if rows:
        lines += ["| Check | Result | Seconds |", "|---|---|---|"] + [f"| {name} | {result} | {seconds} |" for name, result, seconds in rows]
    if problem:
        lines.append(f"- ❌ {problem}")
    text = "\n".join(lines) + "\n"
    print("\n" + text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(text)
    if problem:
        return 2
    return 1 if any(result == "**fail**" for _, result, _ in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
