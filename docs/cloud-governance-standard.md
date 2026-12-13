# Cloud Resource Naming, Least-Privilege IAM & FinOps Standard

Standard reference for Cloudflare and Google Cloud (GCP) resources deployed through `CloudDeployKit`.

## 1. Resource Naming Convention

Format: `<domain>-<app>-<component>[-<env>]` (lowercase ASCII, digits, hyphens only; max 48 chars).

### Cloudflare
- **Worker**: `<domain>-<app>[-<role>]` (e.g. `example-api`, `example-cron`)
- **Pages**: `<domain>-<app>-web`
- **D1 Database**: `<domain>-<app>-db[-<env>]`
- **KV Namespace**: `<domain>-<app>-kv-<purpose>`
- **R2 Bucket**: `<domain>-<app>-r2-<purpose>`
- **API Token Name**:
  - CI/CD: `gha-<domain>-<repo>-<scope>`
  - Service / Runtime: `<domain>-<service>-<ro|writer>`
  - Personal Interactive Diagnostics: `<domain>-<tool>-ro`

### Google Cloud (GCP)
- **Project**: `<domain>-<tier>-<suffix>` (e.g. `example-prod-01`)
- **Cloud Run Service**: `<domain>-<app>-svc`
- **Cloud Run Job**: `<domain>-<app>-job-<task>`
- **Artifact Registry**: `<domain>-<app>-images` (single-region)
- **GCS Bucket**: `<domain>-<app>-<purpose>-<region>`
- **Service Accounts**: `sa-deploy-<app>` (CI deployer) and `sa-run-<app>` (runtime)
- **Required Labels**: `domain`, `repo`, `env`, `managed-by`

## 2. Least-Privilege Boundaries

### Cloudflare
- **Account vs. User API Tokens**: Create all CI/CD (`gha-*`), service/runtime, and unattended automation tokens as **Account API Tokens** (`/<account_id>/api-tokens`), not User API Tokens (`/profile/api-tokens`), so credentials are bound to the account lifecycle rather than a personal login. Reserve **User API Tokens** strictly for personal interactive CLI or read-only diagnostic tools (`*-ro`).
- Scope every CI API token to a **single account** (`Include -> Specific account`) and only the exact resource types used (`Workers Scripts: Edit`, `Cloudflare Pages: Edit`, `D1: Edit`, etc.).
- Public repositories must store `CLOUDFLARE_*` secrets in a protected GitHub Environment (e.g. `web-production`) restricted to `main`/`master`; repository-level `CLOUDFLARE_*` secrets must be empty.
- Unattended-operation policy: do NOT store high-privilege org admin keys in CI solely for auto-rotation, and do NOT impose manual 90-day rotation chores. Rely on single-account/project isolation, restricted scopes, and hard spend caps; rotate manually only on incident or scope change.
- For **Gemini**, prefer Vertex AI via WIF OIDC / Runtime SA (zero API key), or use `.github/workflows/gemini-apikey-rotate.yml` for fully unattended WIF OIDC dual-key rotation of `generativelanguage.googleapis.com`-restricted API keys.

### AI Provider Keys: Centralize vs. Separate Matrix
- **Centralize (avoid multi-copy sprawl)** within the **same trust domain**:
  - Route routine text/structured-output business repositories through that domain's unified AI gateway (`PersonalAIService` for personal/govops workloads; `QuantAIService` for quant workloads). Business repos hold only per-project caller tokens, never upstream provider API keys.
  - When synchronous latency or payload size (e.g., >3 MiB multimodal contact sheets) prevents async gateway routing within one GitHub organization, store one Org Secret with `visibility: selected` limited strictly to repositories that actually reference it.
- **Separate (never merge across boundaries)**:
  - **Cross-domain**: never share upstream provider keys across independent trust domains (`QuantStrategyLab` vs. `Pigbibi`/`PigbibiGovOps` vs. `CodeGovernanceLab`).
  - **Privilege tier**: keep billing/usage audit keys (e.g., monthly ops read/admin keys) separate from online inference keys, and keep autonomous code-fixing keys (`ai-fixer`, `builder-autofix`) separate from online AI gateway keys so each can be revoked independently.
  - **Caller identity**: issue one isolated project/caller token per business repository on the gateway (never reuse one caller token across unrelated repos).
  - **Canonical names**: use provider-explicit names (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENCODE_API_KEY`); forbid generic aliases such as `AI_API_KEY`.

### Google Cloud (GCP)
- **Zero long-lived Service Account JSON keys**. Authenticate via Workload Identity Federation (OIDC) with an `attribute_condition` pinned to both `assertion.repository` and `assertion.ref == 'refs/heads/main'`.
- Separate **Deployer SA** (`roles/run.developer` + `roles/artifactregistry.writer` + `roles/iam.serviceAccountUser` on the runtime SA) from **Runtime SA** (resource-level bindings only; never use the default `-compute@developer.gserviceaccount.com` SA).

## 3. Performance & Cost (FinOps) Guardrails

- **Cloudflare**: Cache hot read endpoints, index all D1 queries, and set R2 Lifecycle Rules (7–30 day expiration for temp/incomplete uploads).
- **GCP Cloud Run**: Keep `minInstanceCount=0` unless explicitly approved (`allow_always_on=true`), cap `maxInstanceCount <= 10`, enable CPU throttling (`--cpu-throttling`), and enable `enforce_finops: true` in `cloud-container-release.yml`.
- **GCP Artifact Registry & GCS**: Configure Cleanup Policies (keep latest 3–5 tagged images, expire untagged images after 7 days) and Billing Budget Alerts (\$1 / \$5 / \$10).
- **Reusable Workflow Security**: Pin both `uses: ...@<40-char-sha>` and `kit_ref: <40-char-sha>` whenever a reusable workflow binds sensitive secrets such as `VERIFY_SESSION_SECRET`.
