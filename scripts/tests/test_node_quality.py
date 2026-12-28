"""Tests for node_quality.py with stand-ins for npm, npx and corepack."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, List, Tuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import node_quality  # noqa: E402

# Logs its arguments and fails when one of them is listed in $STUB_FAIL.
STUB = """\
#!{python}
import os, sys
words = [os.path.basename(sys.argv[0]), *sys.argv[1:]]
with open(os.environ["STUB_LOG"], "a") as handle:
    handle.write(" ".join(words) + "\\n")
sys.exit(1 if set(words) & set(os.environ["STUB_FAIL"].split()) else 0)
"""
SCRIPTS = {"lint": "eslint .", "typecheck": "tsc --noEmit", "test": "vitest run"}


class NodeQualityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.bin, self.project, self.log = root / "bin", root / "app", root / "log"
        self.bin.mkdir()
        self.project.mkdir()
        for name in ("npm", "npx", "corepack"):
            (self.bin / name).write_text(STUB.format(python=sys.executable), encoding="utf-8")
            (self.bin / name).chmod(0o755)

    def app(self, lockfile: str = "package-lock.json", scripts: Any = None, **manifest: Any) -> None:
        manifest["scripts"] = SCRIPTS if scripts is None else scripts
        (self.project / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
        if lockfile:
            (self.project / lockfile).write_text("", encoding="utf-8")

    def check(self, *options: str, fail: str = "") -> Tuple[int, str, List[str]]:
        self.log.write_text("", encoding="utf-8")
        env = {"PATH": str(self.bin), "STUB_LOG": str(self.log), "STUB_FAIL": fail}
        output = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(output):
            code = node_quality.main(["--project", str(self.project), *options])
        return code, output.getvalue(), self.log.read_text(encoding="utf-8").splitlines()

    def test_npm(self) -> None:
        self.app()
        code, _, commands = self.check()
        self.assertEqual(code, 0)
        self.assertEqual(commands, ["npm ci --no-audit --no-fund", "npm run lint", "npm run typecheck", "npm run test"])

    def test_pnpm_and_yarn_run_the_pinned_version_with_a_frozen_lockfile(self) -> None:
        for lockfile, pinned, install in (
            ("pnpm-lock.yaml", "pnpm@11.1.0", "corepack pnpm install --frozen-lockfile"),
            ("yarn.lock", "yarn@4.12.0", "corepack yarn install --immutable"),
            ("yarn.lock", "yarn@1.22.22", "corepack yarn install --frozen-lockfile"),
        ):
            with self.subTest(pinned):
                self.app(lockfile, packageManager=pinned)
                code, _, commands = self.check()
                self.assertEqual((code, commands[0]), (0, install))
                (self.project / lockfile).unlink()

    def test_a_failing_check_does_not_hide_the_next_one(self) -> None:
        self.app()
        code, text, commands = self.check(fail="lint test")
        self.assertEqual(code, 1)
        self.assertEqual(len(commands), 4)
        self.assertEqual(text.count("**fail**"), 2)

    def test_nothing_runs_after_a_failed_install(self) -> None:
        self.app()
        code, _, commands = self.check(fail="ci")
        self.assertEqual((code, len(commands)), (1, 1))

    def test_missing_scripts_fail_before_the_install(self) -> None:
        for scripts in ({}, {"lint": "x"}, {"test": "x"}):
            with self.subTest(scripts):
                self.app(scripts=scripts)
                code, text, commands = self.check()
                self.assertEqual((code, commands), (2, []))
                self.assertIn("has no script named", text)

    def test_type_check_without_a_script(self) -> None:
        scripts = {"lint": "x", "test": "x"}
        self.app(scripts=scripts)
        code, text, commands = self.check()
        self.assertEqual((code, len(commands)), (0, 3))
        self.assertIn("nothing to check: no tsconfig.json", text)
        (self.project / "tsconfig.json").write_text("{}", encoding="utf-8")
        self.assertIn("npx --no-install tsc --noEmit", self.check()[2])
        self.assertEqual(self.check(fail="tsc")[0], 1)

    def test_other_script_names(self) -> None:
        self.app(scripts={"lint:ci": "x", "types": "x", "test:unit": "x"})
        code, _, commands = self.check("--lint", "lint:ci", "--typecheck", "types", "--test", "test:unit")
        self.assertEqual((code, commands[1:]), (0, ["npm run lint:ci", "npm run types", "npm run test:unit"]))
        # A name that somebody chose must exist.
        self.assertEqual(self.check("--lint", "lint:ci", "--typecheck", "typo", "--test", "test:unit")[0], 2)

    def test_projects_that_are_not_set_up(self) -> None:
        self.assertEqual(self.check()[0], 2)  # no package.json
        for lockfile, manifest, reason in (
            ("", {}, "no lockfile"),
            ("pnpm-lock.yaml", {}, "packageManager"),
            ("pnpm-lock.yaml", {"packageManager": "npm@11.0.0"}, "packageManager"),
        ):
            with self.subTest(lockfile=lockfile, manifest=manifest):
                self.app(lockfile, **manifest)
                code, text, commands = self.check()
                self.assertEqual((code, commands), (2, []))
                self.assertIn(reason, text)
        (self.project / "yarn.lock").write_text("", encoding="utf-8")
        self.assertIn("more than one lockfile", self.check()[1])
        for text in ("{", "[]", '{"scripts": []}'):
            with self.subTest(text):
                (self.project / "package.json").write_text(text, encoding="utf-8")
                self.assertEqual(self.check()[0], 2)

    def test_a_missing_package_manager_is_a_setup_error(self) -> None:
        self.app()
        (self.bin / "npm").unlink()
        self.assertEqual(self.check()[0], 2)


if __name__ == "__main__":
    unittest.main()
