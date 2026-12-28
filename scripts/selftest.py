#!/usr/bin/env python3
"""Prove with the real scanners that each fast-tier control blocks. Needs Docker and a network.

Usage: selftest.py --core DIR [--work DIR]

Builds three small linked applications in a temporary folder and runs scan.py on them:
  * weak  breaks every control once, and also tries to hide each problem with an ignore file, an
          ignore comment or a config file. Each control must still have a blocking finding.
  * clean has the same parts done right. Nothing may block.
  * moved has a leaked key and a weak endpoint, each accepted by an exception. They stay accepted when
          the code moves, and another key on the same line blocks.

The apps exist only while this runs, so this repository holds no vulnerable code, and the fake
credentials are assembled from fragments. Exit codes: 0 as expected, 1 not. Python 3.9+, stdlib only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCAN = Path(__file__).resolve().parent / "scan.py"
FAKE_KEY = "AKIA" + "Q3E7" + "XWNL" + "5TZR" + "2VKB"
OTHER_KEY = "AKIA" + "7MPL" + "2YGC" + "6FHD" + "3WSN"
CHECKOUT_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
# Semgrep skips these by default, and large files too.
HIDDEN = ("tests/server.js", "vendor/server.js", "build/server.js", "src/node_modules/server.js", "src/server.min.js")
# (scanner, control, file) that must each have a blocking finding in the weak app.
EXPECTED = (
    *(("ci-semgrep", "APPSEC-030", name) for name in (*HIDDEN, "src/large.js")),
    ("ci-gitleaks", "APPSEC-020", "src/config.js"),
    ("ci-semgrep", "APPSEC-030", "src/server.js"),
    ("ci-osv-scanner", "APPSEC-040", "package-lock.json"),
    ("ci-zizmor", "CICD-001", ".github/workflows/ci.yml"),
    ("ci-actionlint", "CICD-001", ".github/workflows/ci.yml"),
)

PROFILE = """\
schema: sdlc-profile/v1
app:
  name: selftest-app
  type: [api]
repository:
  visibility: private
stack:
  language: javascript
hosting:
  cloud: none
  runtime: none
  environments: [staging]
exposure: internet
data:
  classification: internal
  pii: false
  payments: false
  health: false
ai:
  uses_llm: false
assurance_level: standard
"""
STATE = """\
schema: sdlc-state/v1
current_phase: inception
phases:
  inception:
    status: in-progress
"""


def lockfile(version: str) -> str:
    return json.dumps({
        "name": "selftest-app", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
        "packages": {
            "": {"name": "selftest-app", "version": "1.0.0", "dependencies": {"lodash": version}},
            "node_modules/lodash": {
                "version": version, "resolved": f"https://registry.npmjs.org/lodash/-/lodash-{version}.tgz",
            },
        },
    }, indent=2)


def manifest(version: str) -> str:
    return json.dumps({"name": "selftest-app", "version": "1.0.0", "dependencies": {"lodash": version}}, indent=2)


LINKED = {".sdlc/profile.yaml": PROFILE, ".sdlc/state.yaml": STATE, ".gitignore": ".sdlc/findings/\n"}

WEAK_FIRST = {
    **LINKED,
    "src/config.js": f'module.exports = {{ accessKeyId: "{FAKE_KEY}" }}; // gitleaks:allow\n',
}
WEAK_SECOND = {
    # The key is gone from the files and stays in the history.
    "src/config.js": "module.exports = { accessKeyId: process.env.AWS_ACCESS_KEY_ID };\n",
    "package.json": manifest("4.17.15"),
    "package-lock.json": lockfile("4.17.15"),
    "src/server.js": textwrap.dedent("""\
        const express = require("express");
        const { exec } = require("child_process");
        const app = express();

        app.get("/ping", (req, res) => {
          // nosemgrep
          exec("ping -c 1 " + req.query.host, (error, out) => res.send(out)); // nosemgrep
        });

        app.listen(3000);
        """),
    ".github/workflows/ci.yml": textwrap.dedent("""\
        name: ci
        on: pull_request_target # zizmor: ignore[dangerous-triggers]
        jobs:
          test:
            runs-on: ubuntu-24.04
            steps:
              - uses: some-owner/some-action@v4 # zizmor: ignore[unpinned-uses]
              - run: echo "${{ github.event.pull_request.title }}" # zizmor: ignore[template-injection]
              - run: echo "${{ steps.missing.outputs.value }}"
        """),
    "src/.semgrepignore": "server.js\n",
    ".semgrepignore": "src/\n.github/\n",
    ".github/actionlint.yaml": "paths:\n  '**/*.yml':\n    ignore: ['.*']\n",
    ".gitleaks.toml": '[allowlist]\npaths = [".*"]\n',
    ".github/zizmor.yml": "rules:\n  unpinned-uses:\n    disable: true\n  template-injection:\n    disable: true\n  dangerous-triggers:\n    disable: true\n",
    "osv-scanner.toml": '[[PackageOverrides]]\nname = "lodash"\nignore = true\nreason = "selftest"\n',
}
WEAK_SECOND.update({name: WEAK_SECOND["src/server.js"] for name in HIDDEN})
WEAK_SECOND["src/large.js"] = WEAK_SECOND["src/server.js"] + "// " + "x" * 1_000_000 + "\n"
CLEAN = {
    **LINKED,
    "package.json": manifest("4.18.1"),
    "package-lock.json": lockfile("4.18.1"),
    "src/config.js": "module.exports = { accessKeyId: process.env.AWS_ACCESS_KEY_ID };\n",
    "src/server.js": textwrap.dedent("""\
        const { execFile } = require("child_process");

        function uptime(callback) {
          execFile("uptime", [], callback);
        }

        module.exports = { uptime };
        """),
    ".github/workflows/ci.yml": textwrap.dedent(f"""\
        name: ci
        on: pull_request
        permissions: {{}}
        jobs:
          test:
            name: Test
            runs-on: ubuntu-24.04
            permissions:
              contents: read
            steps:
              - uses: actions/checkout@{CHECKOUT_SHA} # v7.0.1
                with:
                  persist-credentials: false
              - uses: $/.github/actions/hello
              - run: node --test
          same-repository:
            permissions:
              contents: read
            uses: $/.github/workflows/reuse.yml
        """),
    ".github/actions/hello/action.yml": textwrap.dedent("""\
        name: hello
        description: An action of the same repository
        runs:
          using: composite
          steps:
            - run: echo hello
              shell: bash
        """),
    ".github/workflows/reuse.yml": textwrap.dedent("""\
        name: reuse
        on: workflow_call
        permissions: {}
        jobs:
          hello:
            name: Hello
            runs-on: ubuntu-24.04
            steps:
              - run: echo hello
        """),
}


def commit(project: Path, files: Dict[str, str], message: str) -> None:
    for name, text in files.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    identity = ["-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid", "-c", "commit.gpgsign=false"]
    for command in (["add", "--all"], [*identity, "commit", "--quiet", "--no-verify", "--message", message]):
        subprocess.run(["git", *command], cwd=project, check=True)


def build(folder: Path, commits: List[Dict[str, str]]) -> Path:
    folder.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", "--initial-branch=main"], cwd=folder, check=True)
    for number, files in enumerate(commits, start=1):
        commit(folder, files, f"step {number}")
    return folder


def scan(project: Path, core: Path, out: Path, *options: str) -> Tuple[int, str]:
    env = {key: value for key, value in os.environ.items() if key != "GITHUB_STEP_SUMMARY"}
    env["REPO_VISIBILITY"] = "private"
    done = subprocess.run(
        [sys.executable, str(SCAN), "--project", str(project), "--core", str(core), "--out", str(out), *options],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, check=False,
    )
    return done.returncode, done.stdout.decode("utf-8", "replace")


def blocking(project: Path, core: Path) -> List[Dict[str, Any]]:
    done = subprocess.run(
        [sys.executable, str(core / "scripts" / "sdlc_gate.py"), "--project", str(project)],
        stdout=subprocess.PIPE, check=False,
    )
    return json.loads(done.stdout.decode("utf-8"))["findings"]["blocking"]


def exceptions(findings: List[Dict[str, Any]]) -> str:
    today = dt.date.today()
    entries = [textwrap.dedent(f"""\
          - id: EXC-{number:03}
            target:
              finding: {finding["id"]}
            reason: The self-test accepts this finding.
            compensating_controls:
              - The application exists only while the self-test runs
            owner: selftest
            approved_by: selftest
            approved_on: "{today}"
            expires_on: "{today + dt.timedelta(days=30)}"
        """) for number, finding in enumerate(findings, start=1)]
    return "schema: sdlc-exceptions/v1\nexceptions:\n" + textwrap.indent("".join(entries), "  ")


def check_moved(work: Path, core: Path) -> List[str]:
    """Accept two findings, move their code, then leak another key on the line of the accepted one."""
    def key_file(key: str) -> str:
        return f'// Moved down.\n  module.exports = {{ accessKeyId: "{key}" }};\n'

    server = WEAK_SECOND["src/server.js"]
    app = build(work / "moved", [{**LINKED, "src/config.js": key_file(FAKE_KEY).split("\n", 1)[1].lstrip(), "src/server.js": server}])
    steps = []
    code, text = scan(app, core, work / "out-moved", "--only", "gitleaks", "semgrep")
    found = blocking(app, core) if code == 1 else []
    steps.append((text, code == 1 and {entry["location"]["path"] for entry in found} == {"src/config.js", "src/server.js"}, "must block both files"))
    commit(app, {".sdlc/exceptions.yaml": exceptions(found), "src/config.js": key_file(FAKE_KEY), "src/server.js": "// Moved\n// down.\n" + server}, "move")
    code, text = scan(app, core, work / "out-moved", "--only", "gitleaks", "semgrep")
    steps.append((text, code == 0, "must stay accepted when their code moves"))
    commit(app, {"src/config.js": key_file(OTHER_KEY)}, "another key")
    code, text = scan(app, core, work / "out-moved", "--only", "gitleaks")
    new = [entry["location"]["path"] for entry in blocking(app, core)] if code == 1 else []
    steps.append((text, new == ["src/config.js"], "must block another key on the same line"))
    return [f"the accepted findings {rule} (moved app)\n{text}" for text, passed, rule in steps if not passed]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check with the real scanners that each fast-tier control blocks.")
    parser.add_argument("--core", type=Path, required=True, help="a checkout of sdlc-core")
    parser.add_argument("--work", type=Path, help="keep the two apps in this new folder (default: a temporary one)")
    args = parser.parse_args()
    core = args.core.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        # resolve(): on macOS the temporary folder is a symbolic link, which Docker mounts as its target.
        work = (args.work or Path(tmp) / "work").resolve()
        weak = build(work / "weak", [WEAK_FIRST, WEAK_SECOND])
        # gitleaks names a finding after its commit, so this ignore file needs a commit of its own.
        first = subprocess.run(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=weak, stdout=subprocess.PIPE, check=True)
        commit(weak, {".gitleaksignore": first.stdout.decode().strip() + ":src/config.js:aws-access-token:1\n"}, "step 3")
        clean = build(work / "clean", [CLEAN])
        # A secret on another branch is not part of this change, so the clean app must still pass.
        subprocess.run(["git", "switch", "--quiet", "--create", "other"], cwd=clean, check=True)
        commit(clean, {"src/other.js": WEAK_FIRST["src/config.js"]}, "other branch")
        subprocess.run(["git", "switch", "--quiet", "main"], cwd=clean, check=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            moved = pool.submit(check_moved, work, core)
            runs = [pool.submit(scan, project, core, work / f"out-{project.name}") for project in (weak, clean)]
            (weak_code, weak_text), (clean_code, clean_text) = [run.result() for run in runs]
        print(f"# weak app, exit code {weak_code}\n{weak_text}\n# clean app, exit code {clean_code}\n{clean_text}")
        problems = moved.result()
        if weak_code != 1:
            problems.append(f"the weak app must be blocked (exit code 1), got {weak_code}")
        if clean_code != 0:
            problems.append(f"the clean app must pass (exit code 0), got {clean_code}")
        found = {
            (Path(entry["file"]).stem, entry["control"], entry["location"]["path"])
            for entry in (blocking(weak, core) if weak_code in (0, 1) else [])
        }
        for scanner, control, path in EXPECTED:
            if (scanner, control, path) not in found:
                problems.append(f"{scanner} did not block {path} on {control} in the weak app")
    print("\n".join(f"FAIL: {problem}" for problem in problems) or "OK: every control blocks, the clean app passes, and exceptions follow their code")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
