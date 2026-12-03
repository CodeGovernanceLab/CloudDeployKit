# CloudDeployKit AGENTS.md

## What this repository is

Shared, zero-local-credential GitHub Actions deployment kit for Cloudflare Workers/Pages, Google Cloud Run/Jobs (WIF/OIDC), and Azure (OIDC) across organizations.

## Stack

- Reusable GitHub Actions workflows (`workflow_call`)
- Python 3.13 standard-library validation and HTTP probe helpers

## Layout

- `.github/workflows/` — Reusable multi-cloud deployment workflows and repository CI
- `scripts/` — Wrangler config validator (JSONC/TOML) and declarative HTTP probe runner
- `tests/` — Unit tests for validation and probe helpers

## Local checks

```bash
python3 -m unittest discover -s tests -v
actionlint .github/workflows/*.yml
```

## Do not

- Do not hardcode environment names in reusable workflows; keep `environment` optional so GitHub Free private repositories work without Environment secrets.
- Do not add automatic retries to non-idempotent provenance deployments (`provenance-script`).
- Do not pin third-party actions to mutable tags; always use full commit SHAs.

<!-- content-boundary:begin -->
- Public repository: NEVER commit real account IDs, D1/KV/R2 IDs, personal info, custom domains, or credentials.
- All deployment tokens and config payloads enter exclusively via GitHub Secrets or OIDC.
<!-- content-boundary:end -->

## Commits and pull requests

- Use imperative Conventional Commits (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`) within 72 characters.
- Run local unit tests and `actionlint` before pushing.
