# CloudDeployKit

Reusable, zero-local-credential GitHub Actions deployment workflows shared across organizations.

## Design
- **Template Method + Strategy**: Common safety guards (`workflow_dispatch`, `refs/heads/main`, `dry_run` default `true`, concurrency lock, account mismatch check, runtime-secret guard, post-deploy version/binding readback, HTTP probes) live here once.
- **Public + GitHub Free Private compatibility**: Pass `environment: web-production` for public repos; omit `environment` for GitHub Free private repos so repository secrets are used automatically.
- **Unified secret naming**:
  - `CLOUDFLARE_ACCOUNT_ID`
  - `CLOUDFLARE_API_TOKEN` (Worker deployment only, scoped to the target account)
  - `CLOUDFLARE_READ_TOKEN` (separate read-only access to Worker versions and deployments in that account)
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
      CLOUDFLARE_READ_TOKEN: ${{ secrets.CLOUDFLARE_READ_TOKEN }}
      CLOUDFLARE_WRANGLER_CONFIG: ${{ secrets.CLOUDFLARE_WRANGLER_CONFIG }}
```

## Deployment and verification boundaries

Worker dry runs need account and config inputs but can omit both API tokens. Real deployments require distinct deploy and readback tokens. Verify readback access before switching callers. A failed readback may follow a successful deployment. Inspect the live version before retrying. Use trusted builds on the release branch because steps share a runner.

Container releases require a manual dispatch from the protected default branch. Configure cloud trust for the intended repository and ref or environment. A skipped release is not evidence of a deployment.

Live verification summaries contain case numbers, statuses, timing and counts. Selectors, URLs and raw browser errors stay out of the summary. To request viewport screenshots, use a private repository and set the trusted variable `VERIFY_SYNTHETIC_BASE_URL` to the exact base URL of a dedicated site containing only synthetic data. Never point it at production. Only successful runs upload screenshots, with one day of retention.
