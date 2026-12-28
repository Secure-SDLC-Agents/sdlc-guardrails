"""Tests for scan.py with a stand-in for Docker and for sdlc-gate. selftest.py uses the real ones."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import scan  # noqa: E402

NAMES = [scanner.name for scanner in scan.SCANNERS]
EMPTY = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "stub"}}, "results": []}]})
# Answers with the file named after the scanner in $STUB_DIR: first line exit code, the rest standard output.
DOCKER = """\
#!{python}
import os, sys
image = next(part for part in sys.argv if "@sha256:" in part)
name = next(name for name in {names!r} if name in image)
with open(os.path.join(os.environ["STUB_DIR"], name + ".args"), "w") as handle:
    handle.write("\\n".join(sys.argv[1:]))
source = next(part for part in sys.argv if part.endswith(":/src:ro"))[:-len(":/src:ro")]
with open(os.path.join(os.environ["STUB_DIR"], name + ".mode"), "w") as handle:
    handle.write(oct(os.stat(source).st_mode & 0o777))
code, _, text = open(os.path.join(os.environ["STUB_DIR"], name)).read().partition("\\n")
sys.stdout.write(text)
sys.stderr.write("stub message")
sys.exit(int(code))
"""


def result(rule: str, path: str = "src/a.js", level: str = "error") -> str:
    """A report with one result."""
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "stub"}}, "results": [{
        "ruleId": rule, "level": level, "message": {"text": f"message of {rule}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 3}}}],
    }]}]})


class ScanTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.stub, self.core, self.out = self.root / "stub", self.root / "core", self.root / "out"
        self.project = self.root / "app"
        for folder in (self.stub, self.core / "scripts", self.project / ".github" / "workflows"):
            folder.mkdir(parents=True)
        docker = self.stub / "docker"
        docker.write_text(DOCKER.format(python=sys.executable, names=NAMES), encoding="utf-8")
        docker.chmod(0o755)
        for name in NAMES:
            self.answer(name, "[]" if name == "actionlint" else EMPTY)
        self.gate()
        subprocess.run(["git", "init", "--quiet"], cwd=self.project, check=True)

    def answer(self, name: str, text: str, code: int = 0) -> None:
        (self.stub / name).write_text(f"{code}\n{text}", encoding="utf-8")

    def gate(self, blocking: Tuple[Dict[str, Any], ...] = (), report: Optional[Dict[str, Any]] = None, detail: str = "full") -> None:
        report = report or {
            "policy": {"assurance_level": "standard"}, "report_detail": detail,
            "findings": {"blocking_total": len(blocking), "blocking": list(blocking), "accepted_total": 0},
        }
        script = f"print({json.dumps(report)!r})\n"
        (self.core / "scripts" / "sdlc_gate.py").write_text(script, encoding="utf-8")

    def run_scan(self, *extra: str, **env: str) -> Tuple[int, str]:
        clean = {key: value for key, value in os.environ.items() if key not in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "REPO_VISIBILITY")}
        clean.update({"PATH": f"{self.stub}{os.pathsep}{os.environ['PATH']}", "STUB_DIR": str(self.stub)}, **env)
        output = io.StringIO()
        options = ["--project", str(self.project), "--core", str(self.core), "--out", str(self.out), *extra]
        with mock.patch.dict(os.environ, clean, clear=True), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = scan.main(options)
        return code, output.getvalue()

    def commit(self, name: str) -> None:
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
        subprocess.run(["git", "add", "--force", name], cwd=self.project, check=True)

    def arguments(self, name: str) -> list:
        return (self.stub / f"{name}.args").read_text(encoding="utf-8").splitlines()

    BLOCKING = {
        "id": "APPSEC-F-0123456789ab", "severity": "high", "confidence": "low", "control": "APPSEC-030",
        "title": "Bad | <b>title</b>", "location": {"path": "src/a.js", "line": 3}, "file": ".sdlc/findings/ci-semgrep.json",
    }

    def test_nothing_found_passes(self) -> None:
        code, text = self.run_scan()
        self.assertEqual(code, 0, text)
        self.assertEqual(json.loads((self.out / "result.json").read_text())["exit_code"], 0)
        self.assertEqual(
            sorted(path.name for path in (self.project / ".sdlc" / "findings").iterdir()), sorted(f"ci-{name}.json" for name in NAMES)
        )

    def test_the_gate_decides_what_blocks(self) -> None:
        self.answer("semgrep", result("r1"))
        self.assertEqual(self.run_scan()[0], 0)
        self.gate((self.BLOCKING,))
        self.assertEqual(self.run_scan()[0], 1)

    def test_findings_carry_the_control_and_severity_of_the_map(self) -> None:
        self.leak((self.save("src/a.js", "x"), "src/a.js", 1))
        self.run_scan()
        found = json.loads((self.project / ".sdlc/findings/ci-gitleaks.json").read_text())["findings"][0]
        self.assertEqual((found["control"], found["severity"]), ("APPSEC-020", "critical"))

    def test_md5_for_passwords_is_high(self) -> None:
        # Semgrep rates it "warning", which would pass a standard gate.
        self.answer("semgrep", result("javascript.lang.security.audit.md5-used-as-password.md5-used-as-password", level="warning"))
        self.run_scan()
        found = json.loads((self.project / ".sdlc/findings/ci-semgrep.json").read_text())["findings"][0]
        self.assertEqual((found["control"], found["severity"]), ("APPSEC-030", "high"))

    def test_a_scanner_that_fails_is_never_a_pass(self) -> None:
        for name in NAMES:
            for text, code in (("", 2), ("", 0), ("not json", 0), ('{"runs": []}', 0), ("[1]", 0)):
                with self.subTest(name, text=text, code=code):
                    self.answer(name, text, code)
                    self.assertEqual(self.run_scan()[0], 2)
            self.answer(name, "[]" if name == "actionlint" else EMPTY)

    def test_only_scanners_that_use_it_may_exit_with_1(self) -> None:
        for name in NAMES:
            with self.subTest(name):
                empty = "[]" if name == "actionlint" else EMPTY
                self.answer(name, empty, 1)
                self.assertEqual(self.run_scan()[0], 0 if name in ("osv-scanner", "actionlint") else 2)
                self.answer(name, empty)

    def test_a_project_that_is_not_linked_fails_with_the_reason(self) -> None:
        self.gate(report={"linked": False, "message": "not linked: run /sdlc:init"})
        code, text = self.run_scan()
        self.assertEqual(code, 2)
        self.assertIn("run /sdlc:init", text)

    def test_a_gate_without_a_report_fails(self) -> None:
        (self.core / "scripts" / "sdlc_gate.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
        self.assertEqual(self.run_scan()[0], 2)
        (self.core / "scripts" / "sdlc_gate.py").unlink()
        self.assertEqual(self.run_scan()[0], 2)

    def test_details_are_shown_only_where_the_log_is_not_public(self) -> None:
        self.gate((self.BLOCKING,))
        for env, shown in (
            ({}, True), ({"REPO_VISIBILITY": "private"}, True), ({"REPO_VISIBILITY": "internal"}, True),
            ({"REPO_VISIBILITY": "public"}, False), ({"REPO_VISIBILITY": ""}, False), ({"GITHUB_ACTIONS": "true"}, False),
        ):
            with self.subTest(env):
                code, text = self.run_scan(**env)
                self.assertEqual(code, 1)
                self.assertEqual("src/a.js" in text, shown)
                self.assertIn("1 blocking", text)

    def test_a_public_profile_hides_details_in_a_private_repository(self) -> None:
        self.gate((self.BLOCKING,), detail="counts-only")
        self.assertNotIn("src/a.js", self.run_scan(REPO_VISIBILITY="private")[1])

    def test_text_from_the_repository_cannot_change_the_summary(self) -> None:
        self.gate((self.BLOCKING,))
        self.assertIn("Bad \\| \\<b\\>title\\</b\\>", self.run_scan()[1])
        self.assertEqual(scan._plain("a\n::error::b"), "a : :error: :b")

    def test_the_summary_file_is_written(self) -> None:
        path = self.root / "summary.md"
        self.run_scan(GITHUB_STEP_SUMMARY=str(path))
        self.assertIn("## SDLC scan", path.read_text(encoding="utf-8"))

    def test_containers_are_locked_down(self) -> None:
        self.run_scan()
        for scanner in scan.SCANNERS:
            with self.subTest(scanner.name):
                arguments = self.arguments(scanner.name)
                self.assertTrue(any(part.endswith(":/src:ro") for part in arguments))
                self.assertEqual(f"{self.project}:/src:ro" in arguments, scanner.name != "semgrep")
                self.assertIn("--cap-drop=ALL", arguments)
                self.assertEqual("--network=none" in arguments, scanner.name not in ("semgrep", "osv-scanner"))

    def test_a_gitleaks_ignore_file_is_covered_by_an_empty_one(self) -> None:
        self.commit(".gitleaksignore")
        self.run_scan()
        empty = scan.SCANNERS_DIR / "config" / "empty"
        self.assertEqual(empty.read_bytes(), b"")
        self.assertIn(f"{empty}:/src/.gitleaksignore:ro", self.arguments("gitleaks"))

    def test_semgrep_gets_every_file_and_no_ignore_file(self) -> None:
        for name in ("tests/a.js", "vendor/b.min.js", "src/node_modules/c.js", "a:b/d.js", "deep/.semgrepignore", "deep/.gitignore"):
            self.commit(name)
        (self.project / ".gitignore").write_text("tests/\nlocal.js\n", encoding="utf-8")
        (self.project / "local.js").write_text("x", encoding="utf-8")
        (self.project / "link.js").symlink_to("/etc/hosts")
        target = self.root / "copy"
        target.mkdir()
        scan.copy_for_semgrep(self.project, target)
        found = {str(path.relative_to(target)) for path in target.rglob("*") if path.is_file()}
        self.assertEqual(found, {"tests/a.js", "vendor/b.min.js", "src/node_modules/c.js", "a:b/d.js", ".semgrepignore"})
        self.assertEqual((target / ".semgrepignore").read_bytes(), b"")

    def test_the_container_can_read_the_copy(self) -> None:
        # Without capabilities, root in the container cannot open another user's private folder on Linux.
        self.run_scan()
        self.assertEqual((self.stub / "semgrep.mode").read_text(encoding="utf-8"), "0o755")

    def test_a_source_file_too_large_for_semgrep_is_a_finding(self) -> None:
        for name in ("src/big file.JS", "data.json", "src/small.js"):
            self.commit(name)
        for name in ("src/big file.JS", "data.json"):
            (self.project / name).write_text("x" * (scan.MAX_SOURCE_BYTES + 1), encoding="utf-8")
        self.run_scan()
        found = json.loads((self.project / ".sdlc/findings/ci-semgrep.json").read_text())["findings"]
        self.assertEqual([(item["location"]["path"], item["severity"], item["control"]) for item in found], [("src/big file.JS", "high", "APPSEC-030")])

    def ids(self, name: str) -> list:
        """The ids that a scan writes for the scanner `name`."""
        self.assertEqual(self.run_scan("--only", name)[0], 0)
        return [item["id"] for item in json.loads((self.project / f".sdlc/findings/ci-{name}.json").read_text())["findings"]]

    def test_an_exception_for_a_large_file_covers_only_that_version(self) -> None:
        self.commit("bundle.js")
        first = "x" * (scan.MAX_SOURCE_BYTES + 1)
        (self.project / "bundle.js").write_text(first, encoding="utf-8")
        before = self.ids("semgrep")
        self.assertEqual(self.ids("semgrep"), before)
        (self.project / "bundle.js").write_text(first + "\nanother version", encoding="utf-8")
        self.assertNotEqual(self.ids("semgrep"), before)

    def leak(self, *places: Tuple[str, str, int]) -> None:
        """A Gitleaks report with a secret at each (commit, file, line)."""
        report = json.loads(EMPTY)
        report["runs"][0]["tool"]["driver"]["rules"] = [{"id": "aws-access-token", "shortDescription": {"text": "An AWS key"}}]
        report["runs"][0]["results"] = [{
            "ruleId": "aws-access-token", "message": {"text": f"a secret in {name} at commit {commit}"},
            "partialFingerprints": {"commitSha": commit},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": name}, "region": {"startLine": line, "endLine": line}}}],
        } for commit, name, line in places]
        self.answer("gitleaks", json.dumps(report))

    def save(self, name: str, text: str) -> str:
        """Commit `text` as `name` and return the commit."""
        self.commit(name)
        (self.project / name).write_text(text, encoding="utf-8")
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "add", "--all"], cwd=self.project, check=True)
        subprocess.run(["git", *identity, "commit", "--quiet", "--no-verify", "--message", "x"], cwd=self.project, check=True)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.project, stdout=subprocess.PIPE, check=True).stdout.decode().strip()

    def test_the_id_of_a_secret_stands_for_that_secret(self) -> None:
        name = "src/100% ä.js"
        first = self.save(name, "key = FAKE-ONE\n")
        moved = self.save(name, "// a line\n  key = FAKE-ONE\n")
        other = self.save(name, "// a line\n  key = FAKE-TWO\n")
        self.leak((first, name, 1))
        accepted = self.ids("gitleaks")
        self.assertEqual(len(accepted), 1)
        self.leak((moved, name, 2), (first, name, 1))
        self.assertEqual(self.ids("gitleaks"), accepted)
        self.leak((moved, name, 2), (other, name, 2))  # another secret on the same line of a later commit
        found = self.ids("gitleaks")
        self.assertEqual(len(found), 2)
        self.assertIn(accepted[0], found)
        for file in [self.out / "gitleaks.sarif", self.project / ".sdlc/findings/ci-gitleaks.json"]:
            self.assertNotIn("FAKE-", file.read_text(encoding="utf-8"))
        location = json.loads((self.project / ".sdlc/findings/ci-gitleaks.json").read_text())["findings"][0]["location"]
        self.assertEqual(location["path"], name)

    def test_a_secret_whose_text_cannot_be_read_still_has_an_id(self) -> None:
        commit = self.save("a.js", "one\n")
        self.leak((commit, "gone.js", 1), (commit, "a.js", 9), ("0" * 40, "a.js", 9))
        self.assertEqual(len(set(self.ids("gitleaks"))), 3)

    def test_a_secret_without_its_place_is_an_error(self) -> None:
        report = json.loads(result("aws-access-token"))
        self.answer("gitleaks", json.dumps(report))
        code, text = self.run_scan()
        self.assertEqual(code, 2)
        self.assertIn("does not name its commit", text)

    def notify(self, kind: str, text: str) -> None:
        report = json.loads(EMPTY)
        report["runs"][0]["invocations"] = [{"toolExecutionNotifications": [{"descriptor": {"id": kind}, "message": {"text": text}}] * 3}]
        self.answer("semgrep", json.dumps(report))

    def test_a_semgrep_timeout_is_a_finding(self) -> None:
        self.notify("Timeout", "Timeout when running a.b.rule on src/a b.js:\n ")
        self.run_scan()
        found = json.loads((self.project / ".sdlc/findings/ci-semgrep.json").read_text())["findings"]
        self.assertEqual([(item["location"]["path"], item["severity"]) for item in found], [("src/a b.js", "high")])

    def test_semgrep_without_enough_memory_is_an_error(self) -> None:
        self.notify("Out of memory", "Memory limit exceeded")
        self.assertEqual(self.run_scan()[0], 2)

    def test_code_semgrep_cannot_read_is_reported(self) -> None:
        self.notify("Syntax error", "Syntax error at line src/a.js:1")
        code, text = self.run_scan()
        self.assertEqual(code, 0)
        self.assertIn("semgrep could not read some code: 3 warnings", text)
        self.assertNotIn("src/a.js", text)

    def test_a_folder_in_place_of_the_ignore_file_is_an_error(self) -> None:
        self.commit(".semgrepignore/a.js")
        code, text = self.run_scan()
        self.assertEqual(code, 2)
        self.assertIn("rename it", text)

    def test_without_workflows_their_scanners_are_skipped(self) -> None:
        (self.project / ".github" / "workflows").rmdir()
        code, text = self.run_scan()
        self.assertEqual(code, 0)
        self.assertEqual(text.count("skipped: no .github/workflows folder"), 2)

    def test_container_paths_become_relative(self) -> None:
        self.answer("osv-scanner", result("CVE-1", "file:///src/package-lock.json"), 1)
        self.run_scan()
        self.assertNotIn("file:///src", (self.out / "osv-scanner.sarif").read_text())
        found = json.loads((self.project / ".sdlc/findings/ci-osv-scanner.json").read_text())["findings"][0]
        self.assertEqual(found["location"]["path"], "package-lock.json")

    def test_wrong_folders_are_refused(self) -> None:
        self.out = self.project / "out"
        self.assertEqual(self.run_scan()[0], 2)
        self.out, self.project = self.root / "out", self.stub
        self.assertEqual(self.run_scan()[0], 2)

    def test_a_linked_findings_folder_is_refused(self) -> None:
        (self.project / ".sdlc").mkdir()
        (self.project / ".sdlc" / "findings").symlink_to(self.stub)
        self.assertEqual(self.run_scan()[0], 2)


class PartsTests(unittest.TestCase):
    def test_every_scanner_has_a_pinned_image_and_a_control_map(self) -> None:
        self.assertEqual(sorted(scan.images()), sorted(NAMES))
        for scanner in scan.SCANNERS:
            path = scan.SCANNERS_DIR / "control-maps" / f"{scanner.name}.json"
            self.assertIn("*", json.loads(path.read_text(encoding="utf-8"))["rules"])

    def test_an_image_without_a_digest_is_not_used(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text("FROM some/image:1.0 AS semgrep\n", encoding="utf-8")
            self.assertEqual(scan.images(path), {})

    def test_actionlint_report(self) -> None:
        report = scan.actionlint_to_sarif(json.dumps([
            {"message": "m1", "filepath": ".github/workflows/a.yml", "line": 4, "kind": "expression"},
            {"message": "m2", "filepath": ".github/workflows/a.yml", "line": 5, "kind": "shellcheck"},
        ]))
        self.assertEqual([item["level"] for item in report["runs"][0]["results"]], ["error", "note"])
        self.assertEqual(scan.actionlint_to_sarif("null")["runs"][0]["results"], [])


class WorkflowTests(unittest.TestCase):
    """The workflow files are not run here, so check what the scripts and the README rely on."""

    def test_actions_and_repositories_are_pinned(self) -> None:
        files = sorted((scan.ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertEqual([path.name for path in files], ["ci.yml", "node-quality.yml", "scan.yml"])
        for path in files:
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                if "uses:" in line and "uses: $/.github/" not in line:
                    self.assertRegex(line, r"@[0-9a-f]{40} # v\d", path.name)
            self.assertEqual(text.count("actions/checkout@"), text.count("persist-credentials: false"), path.name)

    def test_both_workflows_use_the_same_sdlc_core(self) -> None:
        texts = [(scan.ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8") for name in ("ci.yml", "scan.yml")]
        refs = {line.strip() for text in texts for line in text.splitlines() if "# sdlc--v" in line}
        self.assertEqual(len(refs), 1)


if __name__ == "__main__":
    unittest.main()
