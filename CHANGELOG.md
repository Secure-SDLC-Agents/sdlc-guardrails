# Changelog

All notable changes to this repository are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-29

### Added
- `scan.yml`: Gitleaks, Semgrep CE, OSV-Scanner, zizmor and actionlint in one job. `sdlc-gate` decides what blocks.
- `node-quality.yml`: lint, type check and unit tests with npm, pnpm or yarn.
- `scripts/selftest.py`: proves with the real scanners that every control blocks, that a clean application passes, and that an exception follows its code and covers nothing else.
- A finding's id contains the flagged code, not its line number (sdlc-hub decision D23). For a secret, the text comes from the commit that leaked it. For a file that Semgrep did not scan, the id stands for that version of the file.

[Unreleased]: https://github.com/Secure-SDLC-Agents/sdlc-guardrails/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Secure-SDLC-Agents/sdlc-guardrails/releases/tag/v0.1.0
