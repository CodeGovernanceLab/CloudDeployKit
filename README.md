# CloudDeployKit

Reusable, zero-local-credential GitHub Actions deployment workflows shared across organizations.

## Design
- **Template Method + Strategy**: Common safety guards (`workflow_dispatch`, `refs/heads/main`, `dry_run` default `true`, concurrency lock, account mismatch check, runtime-secret guard, post-deploy version/binding readback, HTTP probes) live here once.
- **Releases undo themselves** (`cloudflare-worker-deploy.yml`): the live version is remembered before a release. When the release, its readback or its probes fail, the Worker returns to that version and the run stays red. Limits: the first release of a Worker has no earlier version, and data or secrets that changed meanwhile do not return.
- **Public + GitHub Free Private compatibility**: Pass `environment: web-production` for public repos; omit `environment` for GitHub Free private repos so repository secrets are used automatically.
- **Unified secret naming**:
  - `CLOUDFLARE_ACCOUNT_ID`
  - `CLOUDFLARE_API_TOKEN` (scoped to a single account with least privilege)
  - `CLOUDFLARE_WRANGLER_CONFIG` (when `materialize_config: true`)

## Caller Example

```yaml
name: Cloudflare Workers Deploy
on:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: true
        required: true
permissions: {}
jobs:
  deploy:
    uses: CodeGovernanceLab/CloudDeployKit/.github/workflows/cloudflare-worker-deploy.yml@<FULL_COMMIT_SHA>
    permissions:
      contents: read
    with:
      dry_run: ${{ inputs.dry_run }}
      runtime: node-worker
      environment: web-production
      test_command: npm test
      build_command: npm run build
      config_url_var: APP_ORIGIN
      probes_json: '[{"path":"/","status":200},{"path":"/api/overview","status":401}]'
    secrets:
      CLOUDFLARE_ACCOUNT_ID: ${{ secrets.CLOUDFLARE_ACCOUNT_ID }}
      CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
      CLOUDFLARE_WRANGLER_CONFIG: ${{ secrets.CLOUDFLARE_WRANGLER_CONFIG }}
```

## Live Read-Only UI Audit (`live-readonly-verify.yml`)

Reusable credential-free real-data browser audit for CI using a short-lived HMAC read-only session (`VERIFY_SESSION_SECRET`, `<= 300s` TTL). For interactive VPS verification, use `AgentOpsBroker`'s Ed25519-signed `readonly-session` flow instead of holding `VERIFY_SESSION_SECRET` on the host:
- Checks every route in `pages_json`, verifies the write-guard `POST` returns `403`, and records per-page console errors, page errors, failed network requests, empty/placeholder sections, and newest rendered data timestamp vs `max_data_age_hours`.
- Captures desktop (`1280x800`) + mobile (`390x844`) full-page screenshots and writes a redacted JSON report (scrubbing account IDs, emails, tokens, and currency amounts).
- **Private-repo boundary**: screenshots and the JSON report are uploaded as GitHub Actions artifacts **only when the calling repository is private** (`github.event.repository.private == true`). Public callers receive only pass/fail and redacted aggregate counts.

### How to Onboard a New Project (5 Steps)
1. **Add a target entry** in your organization's private ops repository config file (e.g. `config/live-ui-audit-targets.json`) naming the base URL repository variable, `write_guard_path`, `pages` list (every route + optional per-page `max_data_age_hours`), and default freshness limit.
2. **Create a protected environment** (or repository secret on GitHub Free private repos) holding only that target's `VERIFY_SESSION_SECRET` (set manually by the Owner; never echoed or committed) and set the target's base URL variable.
3. **Add a thin `workflow_dispatch`-only caller workflow** in the private ops repo pinned to a full 40-char `CodeGovernanceLab/CloudDeployKit` commit SHA (`uses:` + `kit_ref:`), with `permissions: contents: read`, `ttl_seconds <= 300`, and `upload_screenshots: true`.
4. **Allowlist the workflow** in `.github/governance/autoland.json` (`ops_dispatch`) so the Coordinator VPS can dispatch audits on demand and download the private artifacts without local credentials.
5. **Run a baseline audit** via `workflow_dispatch` or `ops_dispatch`, confirm the write-guard `403` and zero runtime/freshness errors, and inspect the private screenshot + JSON report artifacts.

## Governance & Architecture Docs
- [Cloud Resource Naming, Least-Privilege IAM & FinOps Standard](docs/cloud-governance-standard.md)
- [Credential-Free Control-Plane Operations Architecture](docs/credential-free-operations.md)
