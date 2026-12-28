#!/usr/bin/env python3
"""Run the fast-tier scanners on a repository and decide whether its pull request may pass.

Usage: scan.py --project DIR --core DIR --out DIR [--only NAME ...]

  --project  the linked application, a full git clone (gitleaks reads the history)
  --core     a checkout of sdlc-core; its sdlc-gate decides which findings block
  --out      a folder outside the project for the SARIF files and result.json
  --only     run only these scanners (local use; CI always runs all of them)

Steps:
  1. Run the scanners of scanners/Dockerfile side by side, each in its own container. The project is
     mounted read-only, and only the scanners that need online data get a network.
  2. Convert each SARIF report to <project>/.sdlc/findings/ci-<scanner>.json.
  3. Ask sdlc-gate which findings block. It applies the app's assurance level and the exceptions in
     .sdlc/exceptions.yaml, so CI and /sdlc:gate always agree.

The scanners' own ways to hide a finding (ignore files, ignore comments, config files) are switched
off, because a pull request could use them on itself. Only .sdlc/exceptions.yaml accepts a risk: it
has an owner and an end date. Where a scanner has no option for that, our own file is mounted over
the project's.

Public repositories have public logs, so there the output holds counts only.

Exit codes: 0 nothing blocks, 1 blocked, 2 a scanner or the setup failed. A scanner that did not
run is never a pass. Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
SCANNERS_DIR = ROOT / "scanners"
CONVERTER = ROOT / "scripts" / "sarif_to_findings.py"
SEVERITIES = ("critical", "high", "medium", "low", "info")
TIMEOUT_SECONDS = 600
MAX_LISTED = 50
IMAGE_RE = re.compile(r"^FROM (\S+:\S+@sha256:[0-9a-f]{64}) AS ([a-z0-9-]+)$", re.M)
# The project is owned by another user than the one in the container; git refuses to read it otherwise.
GIT_ENV = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "/src"}
# Ignore files that no scanner option switches off -> the file in scanners/config mounted over them.
MASKS = {".gitleaksignore": "empty", ".semgrepignore": "semgrepignore"}


class ScanError(Exception):
    """A scanner or the setup failed, so there is no result to rely on."""


def actionlint_to_sarif(text: str) -> Dict[str, Any]:
    """actionlint has no SARIF output. Its errors mean a broken workflow; shell style is a note."""
    results = []
    errors = json.loads(text) or []
    if not isinstance(errors, list) or not all(isinstance(error, dict) for error in errors):
        raise ScanError("the actionlint report is not a list of errors")
    for error in errors:
        kind = str(error.get("kind") or "actionlint")
        results.append({
            "ruleId": f"actionlint/{kind}",
            "level": "note" if kind in ("shellcheck", "pyflakes") else "error",
            "message": {"text": str(error.get("message") or kind)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(error.get("filepath") or ".github/workflows")},
                "region": {"startLine": max(1, int(error.get("line") or 1))},
            }}],
        })
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "actionlint", "rules": []}}, "results": results}]}


def relative(value: Any) -> Any:
    """The report with paths relative to the project instead of the container's /src folder."""
    if isinstance(value, dict):
        return {key: relative(item) for key, item in value.items()}
    if isinstance(value, list):
        return [relative(item) for item in value]
    if isinstance(value, str) and value.startswith("file:///src/"):
        return value[len("file:///src/"):]
    return value


@dataclass(frozen=True)
class Scanner:
    name: str
    domain: str
    args: Sequence[str]
    ok_codes: Tuple[int, ...] = (0,)
    network: bool = False
    needs: str = ""  # a folder in the project; without it there is nothing to scan
    to_sarif: Callable[[str], Dict[str, Any]] = json.loads


SCANNERS = (
    Scanner("gitleaks", "APPSEC", (
        "git", "/src", "--config=/config/gitleaks.toml", "--gitleaks-ignore-path=/config", "--ignore-gitleaks-allow",
        "--redact", "--no-banner", "--exit-code=0", "--report-format=sarif", "--report-path=-",
    )),
    Scanner("semgrep", "APPSEC", (
        "semgrep", "scan", "--config=p/default", "--sarif", "--metrics=off", "--disable-version-check",
        "--disable-nosem", "--quiet", ".",
    ), network=True),
    Scanner("osv-scanner", "APPSEC", (
        "scan", "source", "--recursive", "--format=sarif", "--config=/config/osv-scanner.toml",
        "--allow-no-lockfiles", "--no-ignore", "/src",
    ), ok_codes=(0, 1), network=True),
    Scanner("zizmor", "CICD", (
        "--offline", "--no-config", "--no-ignores", "--no-progress", "--format=sarif", ".",
    ), needs=".github/workflows"),
    Scanner("actionlint", "CICD", (
        "-config-file=/config/actionlint.yaml", "-format", "{{json .}}",
        # GitHub documents these properties of the job context; actionlint 1.7.12 does not know them yet.
        "-ignore", r'^property "workflow_(ref|sha|repository|file_path)" is not defined in object type \{check_run_id: ',
    ), ok_codes=(0, 1), needs=".github/workflows", to_sarif=actionlint_to_sarif),
)


@dataclass
class Result:
    name: str
    seconds: float = 0.0
    skipped: str = ""
    error: str = ""
    counts: Dict[str, int] = field(default_factory=dict)


def images(path: Path = SCANNERS_DIR / "Dockerfile") -> Dict[str, str]:
    return {name: image for image, name in IMAGE_RE.findall(path.read_text(encoding="utf-8"))}


def masked(project: Path) -> Dict[str, str]:
    """The committed ignore files, at any depth, and the file to mount over each."""
    done = subprocess.run(["git", "ls-files", "-z"], cwd=project, stdout=subprocess.PIPE, check=True)
    names = [name for name in done.stdout.decode("utf-8", "surrogateescape").split("\0") if name]
    found = {name: MASKS[name.rsplit("/", 1)[-1]] for name in names if name.rsplit("/", 1)[-1] in MASKS}
    odd = [name for name in found if ":" in name]  # ":" separates the parts of a Docker volume
    if odd:
        raise ScanError(f"cannot scan a repository with an ignore file in a folder named with a colon: {odd[0]}")
    return found


def docker_command(scanner: Scanner, image: str, project: Path, masks: Dict[str, str]) -> List[str]:
    command = ["docker", "run", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges"]
    if not scanner.network:
        command.append("--network=none")
    for key, value in GIT_ENV.items():
        command += ["--env", f"{key}={value}"]
    command += [
        "--volume", f"{project}:/src:ro", "--volume", f"{SCANNERS_DIR / 'config'}:/config:ro", "--workdir", "/src",
    ]
    for name, replacement in sorted(masks.items()):
        command += ["--volume", f"{SCANNERS_DIR / 'config' / replacement}:/src/{name}:ro"]
    return command + [image, *scanner.args]


def run_scanner(scanner: Scanner, image: str, project: Path, out: Path, masks: Dict[str, str]) -> Result:
    result = Result(scanner.name)
    if scanner.needs and not (project / scanner.needs).is_dir():
        result.skipped = f"no {scanner.needs} folder"
        return result
    started = time.monotonic()
    try:
        done = subprocess.run(
            docker_command(scanner, image, project, masks), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=TIMEOUT_SECONDS, check=False,
        )
        if done.returncode not in scanner.ok_codes:
            tail = done.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            raise ScanError(f"exit code {done.returncode}: {' / '.join(tail) or 'no message'}")
        report = scanner.to_sarif(done.stdout.decode("utf-8"))
        if not isinstance(report, dict) or not report.get("runs"):
            raise ScanError("the report is not SARIF")
        sarif = out / f"{scanner.name}.sarif"
        sarif.write_text(json.dumps(relative(report)), encoding="utf-8")
        result.counts = convert(scanner, sarif, project)
    except subprocess.TimeoutExpired:
        result.error = f"no result after {TIMEOUT_SECONDS} seconds"
    except (ScanError, OSError, ValueError) as problem:
        result.error = str(problem)
    result.seconds = round(time.monotonic() - started, 1)
    return result


def convert(scanner: Scanner, sarif: Path, project: Path) -> Dict[str, int]:
    """Write the findings file and return the number of findings per severity."""
    target = Path(".sdlc") / "findings" / f"ci-{scanner.name}.json"
    done = subprocess.run(
        [
            sys.executable, str(CONVERTER), "--domain", scanner.domain, "--producer", f"ci-{scanner.name}",
            "--control-map", str(SCANNERS_DIR / "control-maps" / f"{scanner.name}.json"),
            "--base-dir", "/src", "--output", str(target), str(sarif),
        ],
        cwd=project, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if done.returncode != 0:
        raise ScanError(done.stderr.decode("utf-8", "replace").strip() or "the converter failed")
    findings = json.loads((project / target).read_text(encoding="utf-8"))["findings"]
    return {severity: sum(1 for item in findings if item["severity"] == severity) for severity in SEVERITIES}


def run_gate(core: Path, project: Path) -> Dict[str, Any]:
    script = core / "scripts" / "sdlc_gate.py"
    if not script.is_file():
        raise ScanError(f"no sdlc-gate in {core}")
    done = subprocess.run(
        [sys.executable, str(script), "--project", str(project)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    try:
        gate = json.loads(done.stdout.decode("utf-8"))
    except ValueError:
        raise ScanError(f"sdlc-gate gave no report (exit code {done.returncode})") from None
    if "findings" not in gate:  # not linked, or a profile, state or catalog it cannot read
        raise ScanError("sdlc-gate: " + "; ".join(gate.get("errors") or [gate.get("message") or "no findings in its report"]))
    return gate


def _plain(value: Any) -> str:
    """Text from the repository or a scanner, safe in a Markdown table and in a workflow log."""
    text = " ".join(str(value).split()).replace("::", ": :")
    return re.sub(r"([\\`|<>\[\]*_])", r"\\\1", text)


def _place(location: Any) -> str:
    if isinstance(location, dict):
        return f"{location.get('path', '')}:{location.get('line', '')}".rstrip(":")
    return str(location or "")


def summary(results: List[Result], gate: Optional[Dict[str, Any]], problems: List[str], masks: Dict[str, str], details: bool) -> str:
    lines = ["## SDLC scan", "", "| Scanner | Critical | High | Medium | Low | Info | Seconds |", "|---|---|---|---|---|---|---|"]
    for item in results:
        if item.error or item.skipped:
            cells = ["**failed**" if item.error else "skipped"] + ["–"] * 4
        else:
            cells = [str(item.counts[severity]) for severity in SEVERITIES]
        lines.append(f"| {item.name} | " + " | ".join(cells) + f" | {item.seconds} |")
    lines.append("")
    lines += [f"- {item.name} skipped: {_plain(item.skipped)}" for item in results if item.skipped]
    lines += [f"- ❌ {_plain(problem)}" for problem in problems]
    if masks:
        lines.append("- Not used, because only `.sdlc/exceptions.yaml` accepts a risk: " + ", ".join(_plain(name) for name in sorted(masks)))
    if gate:
        found, policy = gate["findings"], gate["policy"]
        lines.append(
            f"- Policy `{policy['assurance_level']}`: {found['blocking_total']} blocking, "
            f"{found['accepted_total']} accepted by an exception."
        )
        if details and found["blocking"]:
            lines += ["", "| Blocking finding | Severity | Control | Where | Title |", "|---|---|---|---|---|"]
            for entry in found["blocking"][:MAX_LISTED]:
                lines.append("| " + " | ".join(_plain(cell) for cell in (
                    entry["id"], entry["severity"], entry["control"] or "", _place(entry["location"]), entry["title"],
                )) + " |")
            if found["blocking_total"] > MAX_LISTED:
                lines.append(f"\n…and {found['blocking_total'] - MAX_LISTED} more in the findings files.")
        elif found["blocking_total"]:
            lines.append("- This log is public, so it shows counts only. See the Security tab, or run the scan on your machine.")
        if found["blocking_total"]:
            lines.append("\nFix each finding, or accept the risk in `.sdlc/exceptions.yaml` with an owner and an end date.")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="scan", description="Run the fast-tier scanners and apply the gate policy.")
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", nargs="+", choices=[scanner.name for scanner in SCANNERS], default=None)
    args = parser.parse_args(argv)
    project, out = args.project.resolve(), args.out.resolve()
    if not (project / ".git").exists():
        print(f"error: {project} is not a git repository", file=sys.stderr)
        return 2
    if out == project or project in out.parents:
        print("error: --out must be outside the project", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)

    pinned = images()
    chosen = [scanner for scanner in SCANNERS if not args.only or scanner.name in args.only]
    missing = [scanner.name for scanner in chosen if scanner.name not in pinned]
    if missing:
        print(f"error: no pinned image for {', '.join(missing)} in scanners/Dockerfile", file=sys.stderr)
        return 2
    try:
        masks = masked(project)
    except (ScanError, OSError, subprocess.CalledProcessError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(chosen)) as pool:
        results = list(pool.map(lambda scanner: run_scanner(scanner, pinned[scanner.name], project, out, masks), chosen))

    problems = [f"{item.name} failed: {item.error}" for item in results if item.error]
    gate: Optional[Dict[str, Any]] = None
    try:
        gate = run_gate(args.core.resolve(), project)
    except ScanError as problem:
        problems.append(str(problem))

    # On GitHub only a repository that says it is private may show details. Locally nobody else reads them.
    visibility = os.environ.get("REPO_VISIBILITY", "public" if os.environ.get("GITHUB_ACTIONS") else "local")
    details = visibility in ("private", "internal", "local") and (gate or {}).get("report_detail") != "counts-only"
    if visibility == "local":
        details = True
    text = summary(results, gate, problems, masks, details)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(text)
    blocking = gate["findings"]["blocking_total"] if gate else None
    code = 2 if problems else (1 if blocking else 0)
    (out / "result.json").write_text(json.dumps({
        "exit_code": code, "blocking": blocking, "problems": problems,
        "scanners": [item.__dict__ for item in results],
    }, indent=2) + "\n", encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
