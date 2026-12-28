# Controls these workflows enforce

The control texts are in the [`sdlc-core` catalog](https://github.com/Secure-SDLC-Agents/sdlc-core/blob/main/docs/CONTROLS.md). `enforced_in` there names the check; this table says which job runs it.

| Control | Check in the catalog | Job | Tool |
|---|---|---|---|
| APPSEC-020 | `ci:secrets` | `scan.yml` / Scan | Gitleaks, full history of the checked-out commit |
| APPSEC-030 | `ci:sast` | `scan.yml` / Scan | Semgrep CE, `p/default` |
| APPSEC-040 | `ci:sca` | `scan.yml` / Scan | OSV-Scanner |
| CICD-001 | `ci:workflow-security` | `scan.yml` / Scan | zizmor, actionlint |
| TEST-001 | `ci:node-quality` | `node-quality.yml` / Lint, types and tests | The application's own tools |

APPSEC-040 also asks for automatic updates (Dependabot or Renovate). These workflows do not check that.
