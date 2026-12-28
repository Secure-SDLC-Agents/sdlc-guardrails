# sdlc-guardrails

Reusable GitHub Actions workflows that run the fast security and quality checks of [SDLC Agents](https://github.com/Secure-SDLC-Agents) on every pull request. They need no API key and no paid service, and they never call an AI model.

| Workflow | Checks | Controls |
|---|---|---|
| `scan.yml` | Secrets in the full history of the change (Gitleaks), static analysis (Semgrep CE), known-vulnerable dependencies (OSV-Scanner), workflow security (zizmor, actionlint) | APPSEC-020, APPSEC-030, APPSEC-040, CICD-001 |
| `node-quality.yml` | Lint, type check and unit tests of a Node application | TEST-001 |

Version 0.1 is the fast tier. The deep and release tiers (CodeQL, image and IaC scans, SBOM, DAST) come later. Its design and open risks are in the [spec](https://github.com/Secure-SDLC-Agents/sdlc-hub/blob/main/docs/specs/sdlc-guardrails.md).

## Use it

1. Link the application with `/sdlc:init` from [`sdlc-core`](https://github.com/Secure-SDLC-Agents/sdlc-core). The scan reads the assurance level from `.sdlc/profile.yaml` and fails without it.
2. Copy [`examples/ci.yml`](examples/ci.yml) to `.github/workflows/ci.yml` and replace `<commit-sha>` with the full commit of a release.
3. Make the two checks required in the branch rules: `scan / Scan` and `node-quality / Lint, types and tests`.

A repository without Node code uses only the `scan` job.

## What blocks a pull request

The scan does not decide this itself. It writes findings and asks `sdlc-gate` from `sdlc-core`, so CI and `/sdlc:gate` always agree:

| Assurance level | Blocks |
|---|---|
| `baseline` | critical |
| `standard` | critical, high |
| `high` | critical, high, and medium with high confidence |

A leaked secret is always critical.

**Accepting a risk.** Only `.sdlc/exceptions.yaml` does that, with an owner and an end date. An exception names one finding by its id, and the id stands for the flagged code: it stays the same when the code moves, and changed code or another secret on the same line is a new finding. Ignore comments (`nosemgrep`, `gitleaks:allow`, `zizmor: ignore`), ignore files (`.gitleaksignore`, `.semgrepignore`) and the scanners' config files in the application are not used, because a pull request could use them to hide its own problem.

Review every change under `.sdlc/` with care: a pull request can add an exception or lower the assurance level, and this scan then uses the new values.

**A scanner that fails is not a pass.** The job then ends with an error and names the scanner. A source file that Semgrep could not finish (above 1 MB, or a timeout) is a high finding: split it, remove it, or accept it with an exception. A project that commits its Yarn release (`.yarn/releases/`) needs such an exception, or can use Corepack.

## Where the results are

| Repository | Log and summary | Details |
|---|---|---|
| Public | Counts only, because everybody can read them | Security tab (code scanning) |
| Private | Counts and every blocking finding | `sdlc-findings` artifact, kept for 14 days |

Pull requests from forks get no token for code scanning, so they show counts only.

## Node checks

The lockfile decides the package manager: npm, pnpm or yarn. pnpm and yarn also need `packageManager` in `package.json`, because that pins their version. The scripts are called `lint`, `typecheck` and `test`; the workflow inputs can name others. A missing script is an error, not a skip. Without a `typecheck` script, `tsc --noEmit` runs when there is a `tsconfig.json`.

| Input | Default |
|---|---|
| `working-directory` | `.` |
| `node-version` | `24` |
| `lint-script`, `typecheck-script`, `test-script` | `lint`, `typecheck`, `test` |

pnpm and yarn run through corepack, which Node.js 25 and later no longer include. Use Node.js 24 for them.

## Cost

GitHub does not charge for standard runners in public repositories. In a private repository it rounds each job up to a whole minute of your plan, so all scanners share one job, and the example cancels a run when a newer commit arrives.

## Run it on your machine

Needs Docker, git and Python 3.9 or later.

```bash
git clone https://github.com/Secure-SDLC-Agents/sdlc-core ../sdlc-core
python3 scripts/scan.py --project ../my-app --core ../sdlc-core --out /tmp/sdlc-scan
```

It scans what is committed for secrets, and the working folder for everything else. It writes `.sdlc/findings/ci-*.json` in the application, which `/sdlc:gate` also reads.

## Develop

```bash
python3 -m unittest discover -s scripts/tests       # with stand-ins for Docker and npm
python3 scripts/selftest.py --core ../sdlc-core     # with the real scanners
```

The self-test builds small applications in a temporary folder. A weak one breaks every control and tries to hide it with each ignore file and comment. Every control must still block, and a clean one must pass. A third application checks that an exception follows its code and covers nothing else.

- **Scanner versions** are in [`scanners/Dockerfile`](scanners/Dockerfile), pinned by digest. Dependabot updates them.
- **Severity and control per rule** are in [`scanners/control-maps/`](scanners/control-maps/).
- **`scripts/sarif_to_findings.py`** comes from `sdlc-plugin-template` ([`scripts/SOURCE`](scripts/SOURCE)). Change it there first.
- **Semgrep's rules** (`p/default`) are downloaded at every run, so a new rule can block a pull request that did not cause it.
