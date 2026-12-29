# Cloud Resource Naming, Least-Privilege IAM & FinOps Standard

Standard reference for Cloudflare, Google Cloud (GCP), and Microsoft Azure resources deployed through `CloudDeployKit`.

## 0. Five Rules

This file is the only place for these rules. Other documents link here. `scripts/audit_repo_secrets.py` checks what GitHub shows; the rest is checked when a resource is created or changed.

1. **One trust level per cloud account.** A permission such as `Workers Scripts: Edit` covers every Worker of the account, whatever the token is called. Control-plane services (approvals, identity broker, AI gateway) therefore never share an account with product or personal sites.
2. **One purpose per identity.** One workload has one token, environment or service account. Two workflows of the same workload may share it; two workloads never do.
3. **One mechanism per task.** Before adding a schedule, a monitor or a secret, look for the existing one and extend it. A replacement removes the old one in the same task.
4. **Names say what is true now.** A name contains the domain, workload and scope, and never a host that can change. Rename when the thing is changed anyway; a rename alone does not justify an outage.
5. **Free by default.** A resource that costs money while idle needs a recorded reason.

### Schedules
| Need | Mechanism |
| --- | --- |
| Start a cloud job at an exact time | The cloud's own scheduler |
| Start a GitHub workflow on time or more often than daily | AgentOps `timers` |
| Report a workflow that did not start or hangs | AgentOps `run_watch` |
| Report a machine that went offline | A dead-man switch outside that machine and outside GitHub |
| Daily or weekly work that may start hours late | GitHub `schedule` |

GitHub's own schedule often starts hours late. A workflow whose result depends on the time of day must not rely on it. Jobs on GitHub-hosted runners in private repositories use paid minutes, so frequent checks belong in the router or on an own runner.

## 1. Resource Naming Convention

New resources follow this format. Existing resources keep their name until they are replaced.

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
- **Project**: `<domain>-<app>`, one workload per project (e.g. `example-api`)
- **Cloud Run Service**: `<domain>-<app>-svc`
- **Cloud Run Job**: `<domain>-<app>-job-<task>`
- **Artifact Registry**: `<domain>-<app>-images` (single-region)
- **GCS Bucket**: `<domain>-<app>-<purpose>-<region>`
- **Service Accounts**: `gh-<repo>-<role>` (used by GitHub Actions) and `sa-run-<app>` (runtime)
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

### GitHub Actions Secret Scope (All Repositories)
- **Credentials live in default-branch-restricted Environments**: Every credential — tokens (`*_TOKEN`), passwords (`*_PASSWORD`, `*_PWD`), API keys (`*_API_KEY`, paired `*_API_KEY_ID`), private keys (`*_PRIVATE_KEY`), and signing secrets (`*_SECRET`, `*_SECRET_KEY`) — MUST be stored as a GitHub Environment secret restricted to the repository's default branch (`main`/`master`). Never create new credentials at repository or organization level, because workflows pushed to non-default branches run before PR gates and can read repository-level and visible organization-level secrets.
- **Branch restriction mandatory on every Environment with secrets**: Any GitHub Environment that holds secrets MUST enable a deployment branch policy (`custom_branch_policies` limited to the default branch, or `protected_branches` when only the default branch is protected). Environments used by scheduled or unattended jobs omit `required_reviewers` and wait timers while keeping the default-branch restriction.
- **Explicit configuration exception**: Non-credential configuration values (such as project IDs, bucket URIs, service names, target JSON, chat IDs, WIF provider resource names, and service account emails) may remain at repository level (or in plaintext repository Variables where appropriate).
- **Plan boundary**: Paid accounts (`Pro` personal accounts and `Team`/`Enterprise` organizations) and all public repositories enforce Environment deployment branch policies. Private repositories on `GitHub Free` organizations do not enforce Environment branch policies; record them explicitly and avoid placing high-privilege credentials there without mitigating controls.

### Cloudflare
- **Account vs. User API Tokens**: Create all CI/CD (`gha-*`), service/runtime, and unattended automation tokens as **Account API Tokens** (`/<account_id>/api-tokens`), not User API Tokens (`/profile/api-tokens`), so credentials are bound to the account lifecycle rather than a personal login. Reserve **User API Tokens** strictly for personal interactive CLI or read-only diagnostic tools (`*-ro`).
- Scope every CI API token to a **single account** (`Include -> Specific account`) and only the exact resource types used (`Workers Scripts: Edit`, `Cloudflare Pages: Edit`, `D1: Edit`, etc.).
- Store `CLOUDFLARE_*` secrets in a default-branch-restricted GitHub Environment (e.g. `web-production`); repository-level `CLOUDFLARE_*` credentials must be empty.
- Unattended-operation policy: do NOT store high-privilege org admin keys in CI solely for auto-rotation, and do NOT impose manual 90-day rotation chores. Rely on single-account/project isolation, restricted scopes, and hard spend caps; rotate manually only on incident or scope change.
- For **Gemini**, prefer Vertex AI via WIF OIDC / Runtime SA (zero API key), or use `.github/workflows/gemini-apikey-rotate.yml` for fully unattended WIF OIDC dual-key rotation of `generativelanguage.googleapis.com`-restricted API keys.

### AI Provider Keys: Centralize vs. Separate Matrix
- **Centralize (single vendor key per provider, zero business-repo sprawl)**:
  - Route routine text, vision, review, audit, and autonomous code-fixing workflows (`builder-autofix`) through the single unified central AI gateway (`CodeGovernanceLab/AiTaskService`, Cloudflare Worker `cgl-ai-gateway`).
  - Store upstream vendor API keys strictly in the protected `gateway-production` environment (`main`-only) hosted in the public `CodeGovernanceLab/AgentOpsBroker` repository (migrating from private `AgentOpsRecords` so GitHub enforces Environment branch policies on Free organizations, per the plan boundary above), synced to the gateway Worker during deployment. Business and automation repositories hold **zero** upstream LLM API keys.
  - Authenticate GitHub Actions callers via GitHub Actions OIDC (`id-token: write`, `refs/heads/main`, pinned workflow identity) to mint short-lived gateway tokens; authenticate same-account Cloudflare Workers via Cloudflare Service Bindings (no bearer secret).
- **Isolate via gateway registry & explicit exceptions**:
  - **Caller identity & budgets**: register each caller independently in `config/gateway-callers.json` with explicit scenario allowlists, daily request caps, and monthly USD caps (never share a caller identity across unrelated repos or workflows).
  - **Privilege tier**: keep billing/usage read-only admin keys (if ever needed) separate from online inference keys.
  - **Intentionally direct services (`managed: false`)**: external runtimes that cannot use Cloudflare Service Bindings or GitHub OIDC (for example standalone backend services or legacy Workers not yet migrated) must be explicitly recorded in `config/gateway-callers.json` with `managed: false` and a documented reason, holding their own isolated key rather than sharing the gateway key.
  - **Provider console naming & lifecycle**: name central gateway vendor keys `ai-gateway-prod` (`No expiry`) inside dedicated project/workspace containers (e.g., `cgl-aitaskservice` / `cgl-ai-gateway`); name intentionally direct service keys `<service-id>-prod` (`No expiry`). Avoid artificial 30-day/90-day expiries that break unattended operations; rely on gateway per-caller caps, provider spend limits, and incident-driven rotation.
  - **Canonical GitHub Secret names**: use provider-explicit names (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `OPENCODE_API_KEY`, `DEEPSEEK_API_KEY`); forbid generic aliases such as `AI_API_KEY`.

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
