# Changelog

All notable changes to this repository are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `scan.yml`: Gitleaks, Semgrep CE, OSV-Scanner, zizmor and actionlint in one job. `sdlc-gate` decides what blocks.
- `node-quality.yml`: lint, type check and unit tests with npm, pnpm or yarn.
- `scripts/selftest.py`: proves with the real scanners that every control blocks and that a clean application passes.
