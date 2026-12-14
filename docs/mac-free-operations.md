# Mac-Free Operations Design

Status: **Proposed Design (Review Only — Do Not Implement Until Approved)**  
Scope: Cross-organization operations across `CodeGovernanceLab`, `QuantStrategyLab`, `GdeiAssistant`, `Pigbibi`, and `PigbibiGovOps`.

This document defines how to eliminate routine dependency on a local Mac workstation (`gcloud`, `wrangler`, `gh secret`, ad-hoc label scripts, and local browser sessions) while preserving Owner control over high-risk changes, least-privilege IAM, and zero-secret-exposure guarantees defined in [`cloud-governance-standard.md`](./cloud-governance-standard.md).

---

## 1. Inventory of Mac-Dependent Actions (Last 2 Weeks)

Every operation executed from the Owner's Mac or an agent Mac session over the past two weeks falls into one of four categories:

| # | Observed Action (Last 2 Weeks) | Previous Mechanism | Category | Target Mac-Free Path |
| --- | --- | --- | --- | --- |
| 1 | Apply `owner-approved` labels in batches (`owner-batch*.sh`) | Local `gh pr edit` script on Mac | `approval` | Telegram one-tap two-step approval (`AgentOps #114`) or GitHub Mobile label UI |
| 2 | Approve protected GitHub Environment deployments (`v2-s4-deploy`, `ops-change`) | GitHub Web on Mac | `approval` | GitHub Mobile / Web Environment review notification |
| 3 | Inspect GCP projects, Cloud Run jobs/services, Cloud Scheduler, IAM bindings, and Cloud Monitoring policies | Local `gcloud` read commands on Mac | `read` | `ops-audit-readonly` WIF workflows (`ops-cloud-runtime-snapshot.yml`, `ops-free-tier-guard.yml`) triggered via `agentops-builder ops run` |
| 4 | Inspect Cloud Run 14-day execution logs and failure root causes | Local `gcloud logging read` on Mac | `read` | Extended `ops-cloud-runtime-snapshot.yml` / scheduled Cloud Run health workflow using `ops-audit-readonly` WIF |
| 5 | Inspect V2-S4 EOD head/archive GCS objects (`clock_started`, `orders_placed`) | Local `gcloud storage cat` on Mac | `read` | Read-only observation verifier workflow (`workflow_dispatch`, redacted summary output) |
| 6 | Live UI verification against authenticated console | Local browser / Mac Playwright | `read` | `CloudDeployKit/live-readonly-verify.yml` via `ops_dispatch` + broker `readonly-session` on Coordinator VPS |
| 7 | Pause / resume Cloud Scheduler jobs (e.g. V2-S4 start, maintenance windows) | Local `gcloud scheduler jobs pause/resume` | `cloud write` | Allowlisted `ops-change` workflow (`scheduler-state`) behind Owner-approved environment |
| 8 | Delete or update orphaned Cloud Monitoring alert policies (e.g. 0-channel LongBridge policy) | Local `gcloud monitoring policies delete` | `cloud write` | Allowlisted `ops-change` workflow (`monitoring-policy-prune`) behind Owner-approved environment |
| 9 | Update `OPS_AUDIT_TARGETS_JSON` coverage & bind narrow read-only IAM on a research project | Local `gcloud projects add-iam-policy-binding` + `gh secret set` | `cloud write` | Declarative PR + `ops-change` workflow (`readonly-audit-onboard`) for non-privileged viewer bindings; break-glass only for first-time project WIF bootstrap |
| 10 | Enable / disable GitHub Actions workflows (e.g. pause/drain `builder-autofix.yml` during App split) | Local `gh workflow disable/enable` | `cloud write` | Allowlisted `ops-change` workflow (`workflow-toggle`) or GitHub Mobile Actions UI |
| 11 | One-time Cloud Run job / Scheduler / Bucket / AR / WIF bootstrap (`v2-s4` 10-command batch) | Local `gcloud` + `gh api` on Mac | `cloud write` | Rare **Break-Glass** (Cloud Shell or one-time bootstrap); steady-state deploys already run via WIF (`v2-s4-deploy.yml`) |
| 12 | Register Telegram console webhook (`setWebhook` with `TELEGRAM_WEBHOOK_SECRET`) | Local `curl --config -` on Mac | `cloud write` + `secret value` | Workflow using Environment secret (`workflow_dispatch`, Owner-approved, never echoes token/secret) |
| 13 | Set / rotate GitHub Environment secrets (`VERIFY_SESSION_SECRET`, `AUTOFIX_APP_PRIVATE_KEY`) | Local `gh secret set` / browser upload | `secret value` | Owner enters directly in GitHub Web/Mobile Environment Settings (never via agents) |
| 14 | Set / rotate Cloudflare Worker secrets (`OWNER_APPROVAL_PAT_*`, `READONLY_VERIFY_SECRET_*`, `VERIFY_SESSION_SECRET`) | Local `wrangler secret put` / Cloudflare UI | `secret value` | Owner enters directly in Cloudflare Dashboard on any device (never via agents) |
| 15 | Create / refresh GitHub Apps (`agentops-autofix`) and Fine-Grained PATs (`*-tg-approval-rw`) | Local browser session on Mac | `secret value` | Rare **Break-Glass** in GitHub Web UI by Owner (no-expiration policy already eliminates 90-day churn) |

---

## 2. Target Mac-Free Architecture by Category

### 2.1 `approval` — Zero-Terminal Owner Decisions
- **PR Governance Approvals (`RED` / `YELLOW` escalated)**:
  - Use **Telegram one-tap two-step confirmation** (`AgentOps` router, shipped in `#114`), backed by per-org Fine-Grained PATs (`OWNER_APPROVAL_PAT_<ORG>`).
  - Security invariants enforced in code: only `OWNER_TELEGRAM_USER_ID` is accepted; two-step confirm expires in 5 minutes; bound to exact 40-char `head_sha` (refuses stale heads); add-only `owner-approved` label (never merges or removes labels).
  - Non-urgent `RED` items batch into one daily digest with links; urgent `RED` (money/trading, secrets/IAM, production deploys, rule loosening, incidents) sends immediately.
- **Deployment / Change Gate Approvals**:
  - Use **GitHub Protected Environments** (`Required reviewers: Owner`, `Deployment branches: main` only). The Owner approves directly from GitHub Mobile or mobile browser.

### 2.2 `read` — Credential-Free Diagnostics via `ops-audit-readonly`
- All cloud inventory, execution history, scheduler state, and redacted ERROR log inspection runs through `workflow_dispatch` (or scheduled) workflows in each org's private ops repo (e.g. `QuantStrategyLab/QuantInternalOps`), authenticated via GCP OIDC (`ops-audit-readonly`).
- The Coordinator VPS triggers allowlisted read workflows via `agentops-builder ops run` (`ops_dispatch` allowlist in `.github/governance/autoland.json`) and downloads redacted JSON artifacts.
- Interactive real-data UI checks run through `CodeGovernanceLab/CloudDeployKit/.github/workflows/live-readonly-verify.yml` (pinned 40-char SHA + `kit_ref`) or the Broker's dedicated `verifier`-role `readonly-session` endpoint (`<= 300s` HMAC cookie, verified write-guard `403`).
- **Rule**: No agent or workstation holds persistent `gcloud` credentials for routine reads.

### 2.3 `cloud write` — Allowlisted `ops-change` Workflows
- Replace ad-hoc local `gcloud` / `gh` mutation commands with a **small, explicit set of `ops-change` workflows** hosted in the org's private ops repository (e.g. `QuantStrategyLab/QuantInternalOps/.github/workflows/ops-change-*.yml`).
- Every `ops-change` workflow MUST enforce:
  1. `on: workflow_dispatch` only (never `pull_request` or `schedule`), restricted to `github.ref == 'refs/heads/main'`.
  2. `dry_run: true` by default — the Coordinator runs `dry_run=true` first to produce a redacted plan artifact before requesting Owner approval for `dry_run=false`.
  3. Protected GitHub Environment `ops-change-approved` with `Required reviewers: Owner` and `Deployment branches: main`.
  4. Dedicated OIDC/WIF Service Account (`gh-<org>-ops-change`) with strictly allowlisted, narrow permissions and hard deny boundaries (Section 4).
  5. Strict input allowlists (target aliases, job/scheduler/policy names validated against a reviewed manifest in the repo — arbitrary raw CLI arguments or shell strings are forbidden).
  6. Post-change readback verification written to a redacted JSON summary artifact.

### 2.4 `secret value` — Owner-Direct Web Entry Only
- Human-managed secret values (GitHub Environment secrets, Cloudflare Worker secrets, broker/exchange API keys, GitHub App private keys, PATs) are entered **only by the Owner** directly in the GitHub or Cloudflare Web/Mobile UI.
- Agents **never** receive, echo, print, paste, store in files, or pass secret values in CLI `argv`.
- Where a machine-generated shared opaque verification token (e.g. `VERIFY_SESSION_SECRET`) must stay synchronized across two targets, prefer one-time Owner entry via Web UI, or (only if approved separately) an isolated zero-echo OIDC rotation workflow modeled on `gemini-apikey-rotate.yml` that never prints or stores plaintext.

---

## 3. Allowlist of `ops-change` Operations

Only the operations below are permitted in Phase 1 of `ops-change`. Any mutation outside this table is denied by default and requires a reviewed design amendment or human break-glass.

| Operation ID | Workflow / Mode | Allowed Mutation | Input Constraints | Dry-Run & Verification | Rollback |
| --- | --- | --- | --- | --- | --- |
| `scheduler-state` | `ops-change-scheduler.yml` | `pause` or `resume` an existing Cloud Scheduler job | Target alias + scheduler name MUST exist in reviewed `config/ops-change-allowlist.json`; **funds-path live trading schedulers excluded** (must stay manual or dedicated trading workflow) | `dry_run=true` prints current state + planned state; apply verifies resulting `state` (`PAUSED`/`ENABLED`) | Dispatch inverse action (`resume` ↔ `pause`) |
| `monitoring-policy-prune` | `ops-change-monitoring.yml` | Delete an orphaned/0-channel Cloud Monitoring alert policy, or attach an existing notification channel declared in repo config | Policy ID / display name MUST match a PR-reviewed manifest entry; refuses deletion if `notificationChannels` is non-empty unless explicitly marked `allow_active_delete` in merged PR | `dry_run=true` prints policy summary + channel count; apply verifies policy absence or updated channel count | Recreate from recorded pre-delete JSON snapshot artifact (redacted) |
| `workflow-toggle` | `ops-change-gh-workflow.yml` | `disable` or `enable` a GitHub Actions workflow in an allowlisted org repo | Repo + workflow file MUST be in allowlist; **cannot disable governance/security workflows** (`pr-governance`, `autoland`, `gitleaks`, `broker-policy-deploy`) | `dry_run=true` prints current workflow `state`; apply verifies `active` / `disabled_manually` | Dispatch inverse action (`enable` ↔ `disable`) |
| `cloudrun-image-repin` | Existing per-repo deploy workflows (e.g. `v2-s4-deploy.yml`) | Update an existing Cloud Run job/service to a reviewed digest | Pinned by `main` SHA + image digest; never creates jobs or touches schedulers | Printed image digest + in-image manifest digest | Re-dispatch with prior known-good digest |
| `webhook-sync` | `ops-change-webhook.yml` | Re-register a bot webhook (e.g. Telegram `setWebhook`) using Environment secret | Endpoint URL from repo variable; secret read strictly from protected Environment (`TELEGRAM_WEBHOOK_SECRET`), passed via stdin/config without echo | `dry_run=true` calls `getWebhookInfo` (redacted); apply calls `setWebhook` and verifies `ok: true` | Re-run with previous URL or `deleteWebhook` |

> [!IMPORTANT]
> **Explicitly Excluded from `ops-change` (Break-Glass Only)**:
> 1. Creating or deleting GCP projects, billing accounts, or Cloud Organization policies.
> 2. Creating or modifying WIF pools, WIF providers, or any IAM policy binding for `gh-<org>-ops-change` itself.
> 3. Granting project-level `roles/owner`, `roles/editor`, `roles/iam.*Admin`, `roles/run.admin`, or `roles/secretmanager.secretAccessor`.
> 4. Modifying live trading switches, risk limits, approval files, or funds-path buckets (`genesis.json`, live ledger/state buckets).
> 5. Reading, exporting, or printing any secret payload.

---

## 4. Service Account Roles & Hard Deny Boundaries

### 4.1 Identity Separation (Three Distinct Identities)

| Identity | Trust Mechanism | Scope | Allowed Capabilities | Hard Deny |
| --- | --- | --- | --- | --- |
| `ops-audit-readonly` (`ops-free-tier-guard`) | GCP WIF OIDC (`QuantInternalOps`, `refs/heads/main`, `environment == 'ops-audit-readonly'`) | Read-only across approved targets | `roles/run.viewer`, `roles/cloudscheduler.viewer`, `roles/logging.viewer` (plus `roles/artifactregistry.reader`, `roles/secretmanager.viewer`, `roles/iam.securityReviewer` for free-tier guard — metadata only) | Zero write permissions; zero `secretmanager.versions.access` |
| `gh-<org>-ops-change` | GCP WIF OIDC (`QuantInternalOps`, `refs/heads/main`, `environment == 'ops-change-approved'`, pinned to numeric `repository_id`) | Narrow, per-operation resource-level or custom roles on approved non-funds targets only | Custom role `opsChangeSchedulerToggler` (`cloudscheduler.jobs.get`, `cloudscheduler.jobs.pause`, `cloudscheduler.jobs.resume` on non-trading jobs); custom role `opsChangeMonitoringMaintainer` (`monitoring.alertPolicies.get`, `monitoring.alertPolicies.list`, `monitoring.alertPolicies.delete`, `monitoring.alertPolicies.update`) | **NO** `resourcemanager.projects.setIamPolicy`; **NO** `iam.serviceAccounts.*`; **NO** `storage.objects.*`; **NO** `secretmanager.versions.access`; **NO** `run.jobs.*` on live trading jobs |
| GitHub `ops-change` App (optional, only for `workflow-toggle`) | Short-lived GitHub App installation token inside `ops-change-approved` env | Selected non-trust-root repos only | `Actions: Read and write` (for workflow enable/disable only), `Metadata: Read` | **NO** `Contents`, `Secrets`, `Administration`, `Environments`, or trust-root repo installation (`AgentOps`, `PrGovernance`, `AgentOpsBroker`, `AgentOpsRecords`) |

### 4.2 WIF Attribute Condition (Mandatory)
Every GCP WIF provider binding for `gh-<org>-ops-change` MUST pin all three assertions:
```cel
assertion.repository_id == '<NUMERIC_REPO_ID>' &&
assertion.ref == 'refs/heads/main' &&
assertion.environment == 'ops-change-approved'
```
This guarantees that no PR branch, fork, tag, or unapproved workflow run can ever exchange an OIDC token for `gh-<org>-ops-change`.

### 4.3 Self-Escalation Prevention
- `gh-<org>-ops-change` MUST NOT hold `setIamPolicy` at project, folder, or service-account scope.
- Adding a new target or operation to `config/ops-change-allowlist.json` requires a PR to `QuantInternalOps` (which is a protected repo / `RED` card requiring Owner approval before merge).
- Even after a manifest PR merges, every live execution (`dry_run=false`) requires a fresh Owner approval click on the `ops-change-approved` GitHub Environment gate.

---

## 5. Approval Flow & Operational Lifecycle

```text
1. Diagnose (Mac-free, read-only)
   Coordinator VPS -> `agentops-builder ops run ops-cloud-runtime-snapshot.yml`
                   -> downloads redacted snapshot artifact -> identifies required change

2. Plan / Declare (if manifest update needed)
   Coordinator / Builder opens PR updating `config/ops-change-allowlist.json`
   -> AgentOps classifies as RED -> Telegram card sent to Owner
   -> Owner approves via Telegram one-tap (two-step, head_sha-bound) -> Autoland merges

3. Dry-Run (Mac-free, zero mutation)
   Coordinator VPS -> `agentops-builder ops run ops-change-<op>.yml -f dry_run=true ...`
                   -> Workflow validates inputs against allowlist, outputs redacted diff/plan artifact

4. Owner Approval & Apply (Mac-free, phone-friendly)
   Coordinator dispatches `ops-change-<op>.yml -f dry_run=false ...`
   -> GitHub pauses job at `ops-change-approved` Environment gate
   -> Owner reviews plan summary on GitHub Mobile and clicks "Approve and deploy"
   -> WIF exchanges short-lived OIDC token -> applies single allowlisted change
   -> Readback verification runs -> redacted result artifact uploaded

5. Independent Verification
   Next `ops-cloud-runtime-snapshot.yml` run confirms steady-state convergence.
```

---

## 6. Immutable Audit Trail

Every Mac-free operation leaves a complete, tamper-evident trail across four independent systems (replacing unlogged local terminal history):

1. **Git History (Declarative Intent)**: Every allowlist or manifest change is a signed/reviewed commit on `main` linked to a PR with `owner-approved` bound to the exact `head_sha`.
2. **GitHub Actions & Environment Approvals (Authorization Record)**: GitHub records the triggering actor, workflow SHA, exact inputs, the Owner's Environment approval timestamp and identity, and the job conclusion.
3. **Redacted Execution Artifact (Before/After Proof)**: Every `ops-change` workflow uploads a redacted JSON receipt (`operation`, `target_alias`, `resource_name`, `dry_run`, `before_state`, `after_state`, `verified`, `timestamp_utc`, `run_id`) — strictly scrubbed of project IDs, numbers, account IDs, URLs, and secrets.
4. **Cloud Provider Audit Logs (Execution Proof)**: GCP Cloud Audit Logs record every API call authenticated by `gh-<org>-ops-change` along with the OIDC subject (`repo:...:environment:ops-change-approved`), correlating 1-to-1 with the GitHub Actions `run_id`.

---

## 7. Rollout Sequence (After Coordinator Approval)

1. **Design sign-off**: Coordinator and Owner review and approve this document (this PR).
2. **Phase 1 (Read coverage first)**: Finish onboarding all targets (including the research project) to `ops-audit-readonly` and verify scheduled Cloud Run health checks run green.
3. **Phase 2 (First `ops-change` workflow)**: Bootstrap `gh-qsl-ops-change` + `ops-change-approved` environment once, starting with the two lowest-risk operations (`scheduler-state` for non-trading jobs and `monitoring-policy-prune`).
4. **Phase 3 (Expand allowlist gradually)**: Add `workflow-toggle` and `webhook-sync` only after Phase 2 completes at least two verified end-to-end phone-only changes with zero incidents.
5. **Steady state**: Local Mac `gcloud` / `wrangler` credentials are revoked or logged out; Mac is used only for rare break-glass tasks listed in Section 3.
