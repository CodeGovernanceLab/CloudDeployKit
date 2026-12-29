# Credential-Free Control-Plane Operations Architecture

Status: complete. No further phase is planned.  
Last updated: `2026-12-29`  
Scope: Cross-organization operations across `CodeGovernanceLab`, `QuantStrategyLab`, `GdeiAssistant`, `Pigbibi`, and `PigbibiGovOps`.

This document defines a credential-free control-plane operating model that keeps routine cloud deployment and verification credentials off development hosts and personal workstations (`gcloud`, `wrangler`, provider API keys, and local authenticated browser sessions) while preserving Owner control over high-risk changes, least-privilege IAM, and zero-secret-exposure guarantees defined in [`cloud-governance-standard.md`](./cloud-governance-standard.md).

### Hosts
- **Development hosts** hold no credentials. Agents work with the short-lived builder identity of `AgentOpsBroker`.
- **Approval-gated account**: a separate account on one development host holds the Owner's sign-ins. It is locked by default. One Telegram approval opens it for one described task and at most one hour; agents never copy credentials out of it.
- **Owner's personal computer** keeps the Owner's own `gh` login. No scheduled job depends on this computer.

---

## 1. Operation Categories & Target Control-Plane Paths

Choose the first path that can do the work.

| Category | Examples | Legacy Workstation Pattern | Target Control-Plane Path |
| --- | --- | --- | --- |
| `approval` | Apply `owner-approved` labels; approve protected GitHub Environment deployments | Local `gh pr edit` scripts or workstation web sessions | Telegram one-tap two-step confirmation (`AgentOps` router, head-SHA bound) and GitHub Mobile / Web Environment approval gates |
| `read` | Inspect Cloud Run services/jobs, Cloud Scheduler, IAM/WIF bindings, Cloud Monitoring policies, 14-day logs, GCS observation state, GitHub repo/secret metadata, and live authenticated UI | Local `gcloud`, `gh api`, or local browser Playwright | **Live**: Read-only OIDC workflows (`ops-audit-readonly`, `ops-cloud-runtime-snapshot.yml`, `ops-free-tier-guard.yml`, `watch-deadman.yml`), scheduled secret/config metadata snapshots, CI `CloudDeployKit/live-readonly-verify.yml` (HMAC `VERIFY_SESSION_SECRET`), and interactive VPS verification via Broker Ed25519 `readonly-session` |
| `cloud write` | Deploy, toggle a workflow, change a cloud resource | Ad-hoc local `gcloud` / `gh` / `curl` commands | Repeated work: a deployment workflow with OIDC or an Environment secret. Workflow toggles and starts: `agentops-builder ops`. One-off work: the approval-gated account |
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

### 2.3 `cloud write` — Workflow First, Approval-Gated Account for the Rest
- **Workflow toggle and start**: `agentops-builder ops`, with an allowlist; it refuses governance and security workflows.
- **Repeated changes** belong in a workflow on the default branch with its own narrow identity.
- **One-off changes** use the approval-gated account. The request names the action, the target and the worst case. The agent checks the current state first, does only what the request says, reads the result back and closes the task.
- **Never through either path**: brokers, banks, the main mailbox, password managers, or reading a secret value back.

### 2.4 `secret value` — Owner-Direct Entry & Default-Branch Environments
- Every credential (tokens, passwords, API keys, private keys, signing secrets) MUST live in a default-branch-restricted GitHub Environment rather than repository or organization level (see [`cloud-governance-standard.md`](./cloud-governance-standard.md)).
- Human-managed secret values are entered **only by the Owner** directly in the GitHub or Cloudflare Web/Mobile UI (or ephemeral Cloud Shell during break-glass bootstrap).
- Agents **never** receive, echo, print, paste, commit, or pass secret values in CLI `argv`.
- Routine AI inference and review traffic routes through the central AI gateway (`CodeGovernanceLab/AiTaskService`, `cgl-ai-gateway`) using GitHub OIDC (`id-token: write`, `refs/heads/main`) or Cloudflare Service Bindings, keeping business repositories free of upstream LLM API keys.

---

## 3. Credential Lifecycle

- A credential has one owner workload. When the workload is archived, replaced or moved, its credential is revoked in the same task.
- A credential for a migration or a test is revoked when that task ends. It never becomes permanent.
- Unattended credentials have no forced expiry (see the standard). Revoke by use: a token without any use for 30 days is checked, then revoked or its reason recorded.
- Disable a cloud identity first and delete it later, so a mistake can be undone.

## 4. Evidence

Approvals are recorded in Telegram and GitHub, changes in the pull request or the cloud provider's audit log. No separate receipt format is needed.

The earlier plan for `ops-change-*.yml` workflows, an `ops-change-approved` Environment and a `gh-<org>-ops-change` service account is withdrawn. The approval-gated account covers these rare changes without another standing identity.
