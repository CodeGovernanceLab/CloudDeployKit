# Cloud Resource Naming, Least-Privilege IAM & FinOps Standard

Standard reference for Cloudflare, Google Cloud (GCP), and Microsoft Azure resources deployed through `CloudDeployKit`.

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

### Microsoft Azure
- **Subscription**: `sub-<domain>-<env>` (isolation boundary equivalent to a GCP Project when multiple domains host Azure workloads)
- **Resource Group**: `rg-<domain>-<env>` (or `rg-<app>-<env>`)
- **App Service Plan**: `asp-<app>-<sku>`
- **Key Vault**: `kv-<domain>-<env>` (3–24 chars, lowercase ASCII, digits, and hyphens only; no date suffixes)
  - Map `UPPER_SNAKE_CASE` environment variable names 1-to-1 to lowercase `kebab-case` Key Vault secret names (e.g. `DB_PASSWORD` -> `db-password`).
- **Budget**: `budget-<domain>-monthly`
- **Required Tags**: `domain`, `repo`, `env`, `managed-by`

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

### Microsoft Azure & Container Registries (GHCR)
- **Tenant vs. Subscription / RG Isolation**:
  - When two independent trust domains deploy hosted Azure resources (App Service, Key Vault, Storage, etc.), isolate them in separate **Subscriptions** under the same Entra ID Tenant (equivalent to separate GCP Projects for billing, quotas, budgets, and IAM), or at minimum separate **Resource Groups** with RG-scoped RBAC and `domain` tags.
  - Tenant-level Entra ID OAuth App Registrations (with zero hosted Azure subscription resources) do not require creating separate Entra Tenants; avoid multi-tenant sprawl that complicates login and OAuth consent.
- **Managed Identity + RBAC Key Vault**:
  - Do not store plaintext database passwords, signing secrets, or API keys in App Service App Settings.
  - Enable **System-assigned Managed Identity** on the Web App, provision a Key Vault Standard with Azure RBAC (`enableRbacAuthorization=true`), grant the Web App identity strictly **`Key Vault Secrets User`** (read-only) at the Key Vault scope, and bind App Settings via `@Microsoft.KeyVault(VaultName=<vault>;SecretName=<secret>)`.
  - Free-tier (`F1`) App Service Plans do not support VNet Integration; rely on Key Vault RBAC + Managed Identity rather than network firewall rules that block the app.
- **Transport, Auth & Interactive Ops Hardening**:
  - Enforce `HTTPS Only`, minimum TLS `1.2` (app and SCM), disable `SCM Basic Auth`, `FTP Basic Auth`, and `FTPS` (`ftpsState=Disabled`).
  - Run one-off interactive Azure CLI maintenance inside ephemeral **Azure Cloud Shell** (`No storage account required`) instead of leaving persistent local `az` credentials on workstations, and migrate secrets in-memory without echoing plaintext values.
- **GHCR Public Images vs. GitHub Classic PATs**:
  - GitHub Fine-grained PATs do **not** support GHCR (`read:packages`). For container images built strictly from public repositories with zero baked secrets, enable organization public package creation, set the GHCR package visibility to **`Public`** for anonymous pull, and eliminate GitHub Classic PATs completely (verify anonymous pull and app health before revoking the legacy PAT).

## 3. Performance & Cost (FinOps) Guardrails

- **Cloudflare**: Cache hot read endpoints, index all D1 queries, and set R2 Lifecycle Rules (7–30 day expiration for temp/incomplete uploads).
- **GCP Cloud Run**: Keep `minInstanceCount=0` unless explicitly approved (`allow_always_on=true`), cap `maxInstanceCount <= 10`, enable CPU throttling (`--cpu-throttling`), and enable `enforce_finops: true` in `cloud-container-release.yml`.
- **GCP Artifact Registry & GCS**: Configure Cleanup Policies (keep latest 3–5 tagged images, expire untagged images after 7 days) and Billing Budget Alerts (\$1 / \$5 / \$10).
- **Microsoft Azure**: Configure free monthly Cost Management Budget alerts (\$1 / \$5 / \$10), delete unused Static Web Apps or orphaned resources, select `No storage account required` when launching ephemeral Cloud Shell sessions, and use `JAVA_TOOL_OPTIONS=-XX:TieredStopAtLevel=1` on low-traffic JVM F1 containers to reduce cold-start overhead when appropriate.
- **Reusable Workflow Security**: Pin both `uses: ...@<40-char-sha>` and `kit_ref: <40-char-sha>` whenever a reusable workflow binds sensitive secrets such as `VERIFY_SESSION_SECRET`.
