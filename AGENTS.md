# CloudDeployKit

Shared, zero-local-credential GitHub Actions deployment kit for Cloudflare Workers/Pages, Google Cloud Run/Jobs (WIF/OIDC), and Azure (OIDC).

## Rules
- Public repository: NEVER commit real account IDs, D1/KV/R2 IDs, personal info, custom domains, or credentials.
- Every reusable workflow must enforce `workflow_dispatch` + `refs/heads/main` (unless explicitly documented), `concurrency`, and least-privilege `permissions`.
- Keep `environment` optional (default `""`) so both public repos (`web-production`) and GitHub Free private repos (repository secrets) work identically.
- Every third-party action must be pinned to a full commit SHA.
- Never auto-retry non-idempotent provenance deployments (e.g. `provenance-script` strategy).

## Verification
- Run `python3 -m unittest discover -s tests -v`
- Run `actionlint` on `.github/workflows/*.yml`
