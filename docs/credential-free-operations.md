# Credential-Free Control-Plane Operations Architecture

Status: **Phase 1 Read Coverage & `agentops-builder ops` Workflow-Toggle Live** — Remaining Phase 2/3 cloud-write operations stay gated by Section 6 rollout criteria.  
Last updated: `2026-12-28`  
Scope: Cross-organization operations across `CodeGovernanceLab`, `QuantStrategyLab`, `GdeiAssistant`, `Pigbibi`, and `PigbibiGovOps`.

This document defines a credential-free control-plane operating model that keeps routine cloud deployment and verification credentials off development hosts and personal workstations (`gcloud`, `wrangler`, provider API keys, and local authenticated browser sessions) while preserving Owner control over high-risk changes, least-privilege IAM, and zero-secret-exposure guarantees defined in [`cloud-governance-standard.md`](./cloud-governance-standard.md).

### Current Host Split
- **Owner's personal Mac**: Retains full Owner `gh` login for GitHub governance, Owner approvals, and rare break-glass actions, while staying free of routine cloud deployment credentials (`gcloud`, `wrangler`, upstream LLM keys).
- **VPS development hosts**: Remain strictly credential-free, accessing GitHub and allowlisted operational actions exclusively through the `AgentOpsBroker` Unix socket proxy (holding no personal PATs, cloud CLI credentials, or `VERIFY_SESSION_SECRET`).

---

## 1. Operation Categories & Target Control-Plane Paths

Routine operational actions fall into four security categories. VPS development hosts remain strictly credential-free via the Broker Unix socket proxy; the Owner's personal Mac retains full Owner `gh` login for GitHub governance and rare break-glass actions while staying free of routine cloud deploy credentials.

| Category | Examples | Legacy Workstation Pattern | Target Control-Plane Path |
| --- | --- | --- | --- |
| `approval` | Apply `owner-approved` labels; approve protected GitHub Environment deployments | Local `gh pr edit` scripts or workstation web sessions | Telegram one-tap two-step confirmation (`AgentOps` router, head-SHA bound) and GitHub Mobile / Web Environment approval gates |
| `read` | Inspect Cloud Run services/jobs, Cloud Scheduler, IAM/WIF bindings, Cloud Monitoring policies, 14-day logs, GCS observation state, GitHub repo/secret metadata, and live authenticated UI | Local `gcloud`, `gh api`, or local browser Playwright | **Live**: Read-only OIDC workflows (`ops-audit-readonly`, `ops-cloud-runtime-snapshot.yml`, `ops-free-tier-guard.yml`, `watch-deadman.yml`), scheduled secret/config metadata snapshots, CI `CloudDeployKit/live-readonly-verify.yml` (HMAC `VERIFY_SESSION_SECRET`), and interactive VPS verification via Broker Ed25519 `readonly-session` |
| `cloud write` | Toggle non-governance GitHub Actions workflows (**live**); pause/resume non-trading Cloud Scheduler jobs, prune orphaned 0-channel alert policies, re-pin reviewed container digests, sync bot webhooks | Ad-hoc local `gcloud` / `gh` / `curl` commands | **Live**: `agentops-builder ops` workflow-toggle over the Broker Unix socket proxy. **Gated (Phase 2/3)**: Allowlisted `ops-change-*.yml` workflows (`workflow_dispatch`, `refs/heads/main`, `dry_run: true` default, `ops-change-approved` Environment with Owner reviewer) |
| `secret value` | Create/rotate GitHub Environment secrets, Cloudflare Worker secrets, GitHub Apps, Fine-Grained PATs | Local `gh secret set` / `wrangler secret put` | Owner enters secret values directly in GitHub or Cloudflare Web/Mobile UI (or ephemeral Cloud Shell for one-time bootstrap); agents never receive, print, or store plaintext values |

---

## 2. Target Architecture by Category

### 2.1 `approval` — Zero-Terminal Owner Decisions
- **PR Governance Approvals (`RED` / `YELLOW` escalated)**:
  - Handled via **Telegram one-tap two-step confirmation** (`AgentOps` router), backed by per-org Fine-Grained PATs (`OWNER_APPROVAL_PAT_<ORG>`).
  - Security invariants enforced in code: only `OWNER_TELEGRAM_USER_ID` is accepted; two-step confirmation expires in 5 minutes; bound to exact 40-char `head_sha` (refuses stale heads); add-only `owner-approved` label (never merges or removes labels).
  - Non-urgent `RED` items batch into the daily digest; urgent `RED` (funds-path switches/limits, secrets/IAM, production deploys, rule loosening, incidents) sends an immediate card.
- **Deployment / Change Gate Approvals**:
  - Handled via **GitHub Protected Environments** (`Required reviewers: Owner`, `Deployment branches: main` only). The Owner approves from any mobile or web client without terminal access.

### 2.2 `read` — Credential-Free Diagnostics & Config Snapshots (Phase 1 — Live)
- **Cloud runtime & health reads**: Run through `workflow_dispatch` and scheduled workflows in each domain's private ops repository (e.g., `ops-cloud-runtime-snapshot.yml`, `ops-free-tier-guard.yml`, `watch-deadman.yml`), authenticated via narrow read-only GCP OIDC (`ops-audit-readonly` / `ops-watch`).
- **GitHub & WIF configuration metadata**: Collected by a scheduled read-only audit workflow (metadata names and policies only, never secret values) and published to a private location readable by development hosts, eliminating workstation round-trips for routine governance verification.
- **Authenticated UI verification**:
  - **CI**: Runs through `CodeGovernanceLab/CloudDeployKit/.github/workflows/live-readonly-verify.yml` (pinned 40-char SHA + `kit_ref`) using a short-lived HMAC `VERIFY_SESSION_SECRET` session (`<= 300s` TTL, enforced write-guard `403`).
  - **Interactive VPS**: Uses `AgentOpsBroker`'s dedicated `verifier`-role **Ed25519-signed `readonly-session`** endpoint (`<= 300s` TTL, enforced write-guard `403`, asymmetric public-key verification on the target app so VPS hosts never hold `VERIFY_SESSION_SECRET`).
- **Rule**: VPS development hosts hold zero cloud or GitHub credentials and operate strictly through the Broker Unix socket proxy; the Owner's personal Mac keeps full Owner `gh` login for governance while staying free of routine cloud deploy credentials.

### 2.3 `cloud write` — Workflow-Toggle Live; Remaining `ops-change` Workflows Gated (Phase 2/3)
- **Live (`workflow-toggle`)**: Non-governance GitHub Actions workflow enable/disable runs via `agentops-builder ops` through the Broker Unix socket proxy, enforcing the allowlist and refusing governance/security workflows.
- **Gated (Phase 2/3 cloud mutations)**: Every `ops-change` workflow MUST enforce:
  1. `on: workflow_dispatch` only (never `pull_request` or `schedule`), restricted to `github.ref == 'refs/heads/main'`.
  2. `dry_run: true` by default — run `dry_run=true` first to produce a redacted plan artifact before requesting Owner approval for `dry_run=false`.
  3. Protected GitHub Environment `ops-change-approved` with `Required reviewers: Owner` and `Deployment branches: main`.
  4. Dedicated OIDC/WIF Service Account (`gh-<org>-ops-change`) pinned to `repository_id`, `refs/heads/main`, and `environment == 'ops-change-approved'`, with narrow custom roles and hard deny boundaries (Section 4).
  5. Strict input allowlists validated against a PR-reviewed manifest (`config/ops-change-allowlist.json`) — arbitrary raw CLI arguments or shell strings are forbidden.
  6. Post-change readback verification written to a redacted JSON summary artifact.

### 2.4 `secret value` — Owner-Direct Entry & Default-Branch Environments
- Every credential (tokens, passwords, API keys, private keys, signing secrets) MUST live in a default-branch-restricted GitHub Environment rather than repository or organization level (see [`cloud-governance-standard.md`](./cloud-governance-standard.md)).
- Human-managed secret values are entered **only by the Owner** directly in the GitHub or Cloudflare Web/Mobile UI (or ephemeral Cloud Shell during break-glass bootstrap).
- Agents **never** receive, echo, print, paste, commit, or pass secret values in CLI `argv`.
- Routine AI inference and review traffic routes through the central AI gateway (`CodeGovernanceLab/AiTaskService`, `cgl-ai-gateway`) using GitHub OIDC (`id-token: write`, `refs/heads/main`) or Cloudflare Service Bindings, keeping business repositories free of upstream LLM API keys.

---

## 3. Allowlist of Future `ops-change` Operations (Phase 2/3 Scope)

Only the operations below are eligible when Phases 2 and 3 are approved. Any mutation outside this table is denied by default and requires a reviewed design amendment or Owner break-glass.

| Operation ID | Workflow / Mode | Allowed Mutation | Input Constraints | Dry-Run & Verification | Rollback |
| --- | --- | --- | --- | --- | --- |
| `scheduler-state` | `ops-change-scheduler.yml` | `pause` or `resume` an existing Cloud Scheduler job | Target alias + scheduler name MUST exist in reviewed `config/ops-change-allowlist.json`; **funds-path live trading schedulers excluded** | `dry_run=true` prints current + planned state; apply verifies resulting `state` (`PAUSED`/`ENABLED`) | Dispatch inverse action (`resume` ↔ `pause`) |
| `monitoring-policy-prune` | `ops-change-monitoring.yml` | Delete an orphaned/0-channel Cloud Monitoring alert policy, or attach an existing declared notification channel | Policy ID / display name MUST match a PR-reviewed manifest entry; refuses deletion if `notificationChannels` is non-empty unless explicitly authorized in merged PR | `dry_run=true` prints policy summary + channel count; apply verifies absence or updated channel count | Recreate from recorded redacted pre-delete snapshot |
| `workflow-toggle` | **`agentops-builder ops` (Live)** / `ops-change-gh-workflow.yml` | `disable` or `enable` a GitHub Actions workflow in an allowlisted org repo | Repo + workflow file MUST be in allowlist; **cannot disable governance/security workflows** (`pr-governance`, `autoland`, `gitleaks`, `broker-policy-deploy`) | Prints current workflow `state`; verifies `active` / `disabled_manually` | Run inverse action (`enable` ↔ `disable`) |
| `cloudrun-image-repin` | Existing per-repo deploy workflows | Update an existing Cloud Run job/service to a reviewed immutable digest | Pinned by `main` SHA + `@sha256:` image digest; never creates jobs or modifies schedulers | Printed image digest + live revision readback | Re-dispatch with prior known-good digest |
| `webhook-sync` | `ops-change-webhook.yml` | Re-register a bot webhook using an Environment secret | Endpoint URL from repo variable; secret read strictly from protected Environment, passed via stdin/config without echo | `dry_run=true` calls `getWebhookInfo` (redacted); apply verifies `ok: true` | Re-run with previous URL or `deleteWebhook` |

> [!IMPORTANT]
> **Explicitly Excluded from `ops-change` (Owner Break-Glass Only)**:
> 1. Creating or deleting cloud projects, billing accounts, or Cloud Organization policies.
> 2. Creating or modifying WIF pools, WIF providers, or any IAM policy binding for `gh-<org>-ops-change` itself.
> 3. Granting project-level `roles/owner`, `roles/editor`, `roles/iam.*Admin`, `roles/run.admin`, or `roles/secretmanager.secretAccessor`.
> 4. Modifying live trading switches, risk limits, approval files, or funds-path state buckets.
> 5. Reading, exporting, or printing any secret payload.

---

## 4. Service Account Roles & Hard Deny Boundaries

### 4.1 Identity Separation (Three Distinct Identities)

| Identity | Trust Mechanism | Scope | Allowed Capabilities | Hard Deny |
| --- | --- | --- | --- | --- |
| `ops-audit-readonly` | GCP WIF OIDC (`refs/heads/main`, `environment == 'ops-audit-readonly'`) | Read-only across approved targets | `roles/run.viewer`, `roles/cloudscheduler.viewer`, `roles/logging.viewer`, `roles/artifactregistry.reader`, `roles/secretmanager.viewer`, `roles/iam.securityReviewer` (metadata only) | Zero write permissions; zero `secretmanager.versions.access` |
| `gh-<org>-ops-change` | GCP WIF OIDC (`repository_id`, `refs/heads/main`, `environment == 'ops-change-approved'`) | Narrow, per-operation resource-level or custom roles on approved non-funds targets only | Custom roles limited strictly to non-trading scheduler pause/resume and monitoring policy maintenance | **NO** `setIamPolicy`; **NO** `iam.serviceAccounts.*`; **NO** `storage.objects.*`; **NO** `secretmanager.versions.access`; **NO** `run.jobs.*` on live trading jobs |
| GitHub `ops-change` App (Phase 3 optional) | Short-lived App installation token inside `ops-change-approved` env | Selected non-trust-root repos only | `Actions: Read and write` (workflow toggle only), `Metadata: Read` | **NO** `Contents`, `Secrets`, `Administration`, `Environments`, or trust-root repo installation |

### 4.2 Mandatory WIF Attribute Condition (`ops-change`)
Every GCP WIF provider binding for `gh-<org>-ops-change` MUST pin all three assertions:
```cel
assertion.repository_id == '<NUMERIC_REPO_ID>' &&
assertion.ref == 'refs/heads/main' &&
assertion.environment == 'ops-change-approved'
```
Both the provider `attributeCondition` and the Service Account `roles/iam.workloadIdentityUser` member binding should enforce the protected environment (`attribute.environment/ops-change-approved` or `subject/repo:...:environment:ops-change-approved`) for defense in depth.

### 4.3 Self-Escalation Prevention
- `gh-<org>-ops-change` MUST NOT hold `setIamPolicy` at project, folder, or service-account scope.
- Adding a new target or operation to `config/ops-change-allowlist.json` requires a PR to the private ops repository (`RED` card requiring Owner approval before merge).
- Every live execution (`dry_run=false`) still requires a fresh Owner approval click on the `ops-change-approved` Environment gate.

---

## 5. Immutable Audit Trail

Every control-plane operation leaves a tamper-evident trail across four independent systems:

1. **Git History (Declarative Intent)**: Every allowlist or manifest change is a reviewed commit on `main` linked to a PR with `owner-approved` bound to the exact `head_sha`.
2. **GitHub Actions & Environment Approvals (Authorization Record)**: Records triggering actor, workflow SHA, exact inputs, Owner Environment approval timestamp/identity, and conclusion.
3. **Redacted Execution Artifact (Before/After Proof)**: Every `ops-change` workflow uploads a redacted JSON receipt (`operation`, `target_alias`, `resource_name`, `dry_run`, `before_state`, `after_state`, `verified`, `timestamp_utc`, `run_id`) scrubbed of project IDs, account IDs, URLs, and secrets.
4. **Cloud Provider Audit Logs (Execution Proof)**: Cloud Audit Logs correlate every API call with the OIDC subject and GitHub Actions `run_id`.

---

## 6. Rollout Sequence & Gates

1. **Design sign-off**: Complete.
2. **Phase 1 (Read coverage — LIVE)**: Read-only audit workflows (`ops-audit-readonly` + cross-account GitHub/WIF config metadata snapshots), CI `live-readonly-verify.yml` (HMAC `VERIFY_SESSION_SECRET`), and Broker Ed25519 `readonly-session` interactive VPS verification are live.
3. **Targeted GitHub ops (`workflow-toggle` — LIVE)**: Non-governance GitHub Actions workflow toggling is live via `agentops-builder ops` through the Broker Unix socket proxy.
4. **Phase 2 (First cloud `ops-change` workflows — GATED)**: Requires explicit Owner sign-off. Bootstrap `gh-<org>-ops-change` + `ops-change-approved` once, starting with the two lowest-risk operations (`scheduler-state` for non-trading jobs and `monitoring-policy-prune`).
5. **Phase 3 (Expand allowlist gradually — GATED)**: Add `webhook-sync` and any remaining cloud mutations only after Phase 2 completes at least two verified end-to-end control-plane changes with zero incidents.
6. **Steady-state host split**: Owner's personal Mac keeps full Owner `gh` login for governance and rare break-glass tasks while holding no routine cloud deploy credentials; VPS development hosts remain strictly credential-free via the Broker Unix socket proxy.
