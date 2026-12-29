#!/usr/bin/env python3
"""Read-only audit of GitHub repository, environment, and org secret scope drift."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from typing import Callable
from urllib.parse import quote

FORBIDDEN_CREDENTIAL_PATTERNS = (
    re.compile(r"^CLOUDFLARE_"),
    re.compile(r"^(GCP_SA_KEY|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS)$"),
    re.compile(r"^(AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)$"),
    re.compile(r"^(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)$"),
    re.compile(r"_TOKEN$"),
    re.compile(r"_PASSWORD$"),
    re.compile(r"_PWD$"),
    re.compile(r"_SECRET$"),
    re.compile(r"_SECRET_KEY$"),
    re.compile(r"_API_KEY$"),
    re.compile(r"_PRIVATE_KEY$"),
    # Session logins, password lists and vendor keys that the endings above miss. A bare
    # `_KEY` is left out: identifiers such as `..._ACCOUNT_KEY` use it too.
    re.compile(r"(?:^|_)(?:SESSION_STRING|API_HASH|PASSWORDS|APPCODE|WEB_KEY|ATTACHMENT_KEY|AUTH_CODE)$"),
    re.compile(r"(?:^|_)(?:SIGNING_KEYS?|PEM)$"),
)

PAIRED_KEY_ID_SUFFIX = "_API_KEY_ID"

# Explicit allowlist for known non-credential configuration names that may live at
# repository level (never credentials, tokens, passwords, or private keys).
DEFAULT_CONFIG_ALLOWLIST: frozenset[str] = frozenset({
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_WORKER_NAME",
    "CLOUDFLARE_WRANGLER_CONFIG",
    "GITHUB_TOKEN",
})

FORBIDDEN_SECRET_ALIASES = frozenset({
    "TG_TOKEN",
    "CLAUDE_KEY",
    "GPT_TOKEN",
    "AI_API_KEY",
})

Runner = Callable[..., subprocess.CompletedProcess]


class AuditReadError(RuntimeError):
    """Raised when a required GitHub metadata read fails (fail-closed)."""


def _is_credential_name(
    name: str,
    all_names: set[str],
    allowlist: frozenset[str] = DEFAULT_CONFIG_ALLOWLIST,
) -> bool:
    if name in allowlist:
        return False
    if any(pat.search(name) for pat in FORBIDDEN_CREDENTIAL_PATTERNS):
        return True
    if name.endswith(PAIRED_KEY_ID_SUFFIX):
        prefix = name[: -len(PAIRED_KEY_ID_SUFFIX)]
        paired_candidates = {
            f"{prefix}_API_SECRET_KEY",
            f"{prefix}_SECRET_KEY",
            f"{prefix}_API_SECRET",
            f"{prefix}_SECRET",
        }
        if paired_candidates & all_names:
            return True
    return False


def find_repo_secret_drift(
    repo: str,
    is_private: bool,
    repo_secret_names: list[str],
    *,
    allowlist: frozenset[str] = DEFAULT_CONFIG_ALLOWLIST,
) -> list[str]:
    """Return forbidden repo-level credential secret names on public or private repos."""
    del is_private  # Policy applies to both public and private repositories.
    name_set = set(repo_secret_names)
    violations: list[str] = []
    for name in sorted(name_set):
        if _is_credential_name(name, name_set, allowlist=allowlist):
            violations.append(
                f"{repo}: repo-level credential secret '{name}' must be moved to a default-branch-restricted GitHub Environment"
            )
    return violations


def find_public_repo_secret_drift(
    repo: str,
    is_private: bool,
    repo_secret_names: list[str],
    *,
    allowlist: frozenset[str] = DEFAULT_CONFIG_ALLOWLIST,
) -> list[str]:
    """Backward-compatible wrapper for find_repo_secret_drift."""
    return find_repo_secret_drift(repo, is_private, repo_secret_names, allowlist=allowlist)


def _protected_mode_gap(protected_branches: set[str], default_branch: str) -> str:
    """Explain why protected_branches mode is not default-branch-only; "" when it is."""
    extra = sorted(protected_branches - {default_branch})
    if extra:
        return f"protected_branches mode also permits non-default protected branch(es): {', '.join(extra)}"
    if default_branch not in protected_branches:
        # GitHub lets every branch deploy in this mode when the repository protects none.
        return "protected_branches mode while the default branch is not protected"
    return ""


def _environment_restricts_to_default_branch(
    env: dict,
    *,
    default_branch: str,
    protected_branches: set[str] | None,
) -> tuple[bool, str]:
    policy = env.get("deployment_branch_policy")
    if not isinstance(policy, dict):
        return False, "no branch restriction"
    if policy.get("custom_branch_policies"):
        raw_policies = env.get("custom_branch_policies")
        if raw_policies is None:
            return False, "custom branch policies not verified"
        non_default: list[str] = []
        for bp in raw_policies:
            if isinstance(bp, str):
                btype, bname = "branch", bp
            else:
                btype = str(bp.get("type") or "branch")
                bname = str(bp.get("name") or "")
            if btype != "branch" or bname != default_branch:
                non_default.append(f"{btype}:{bname}")
        if non_default:
            return False, f"custom branch policy permits non-default ref(s): {', '.join(sorted(non_default))}"
        return True, ""
    if policy.get("protected_branches"):
        if protected_branches is None:
            return False, "protected branches list not verified"
        reason = _protected_mode_gap(protected_branches, default_branch)
        return not reason, reason
    return False, "no branch restriction"


def find_unrestricted_environment_secret_drift(
    repo: str,
    environments: list[dict],
    *,
    default_branch: str = "main",
    protected_branches: set[str] | None = None,
) -> list[str]:
    """Flag any GitHub Environment that holds secrets without default-branch-only restriction."""
    violations: list[str] = []
    for env in sorted(environments, key=lambda item: str(item.get("name") or "")):
        env_name = str(env.get("name") or "")
        secret_names = sorted(str(s) for s in (env.get("secret_names") or []) if s)
        if not secret_names:
            continue
        ok, reason = _environment_restricts_to_default_branch(
            env,
            default_branch=default_branch,
            protected_branches=protected_branches,
        )
        if not ok:
            violations.append(
                f"{repo}: environment '{env_name}' holds {len(secret_names)} secret(s) with {reason} "
                f"({', '.join(secret_names)})"
            )
    return violations


def find_open_environment_drift(repo: str, environments: list[dict]) -> list[str]:
    """Flag an Environment without secrets that any branch may use; one with secrets is reported above."""
    return [
        f"{repo}: environment '{env['name']}' has no branch restriction; restrict it or delete it"
        for env in sorted(environments, key=lambda item: str(item.get("name") or ""))
        if env.get("name") and not env.get("secret_names") and not env.get("deployment_branch_policy")
    ]


def find_org_credential_secret_drift(
    org: str,
    org_secrets: list[dict],
    *,
    allowlist: frozenset[str] = DEFAULT_CONFIG_ALLOWLIST,
) -> list[str]:
    """Flag org-level credential secrets that are visible to repositories."""
    all_names = {str(item.get("name") or "") for item in org_secrets if item.get("name")}
    violations: list[str] = []
    for item in sorted(org_secrets, key=lambda s: str(s.get("name") or "")):
        name = str(item.get("name") or "")
        if not name or not _is_credential_name(name, all_names, allowlist=allowlist):
            continue
        visibility = str(item.get("visibility") or "all").lower()
        selected_repos = list(item.get("selected_repos") or [])
        if visibility == "selected" and not selected_repos:
            continue
        violations.append(
            f"{org}: org-level credential secret '{name}' (visibility={visibility}) is readable from non-default branches; "
            f"move to default-branch-restricted repository environments"
        )
    return violations


def find_secret_naming_and_collision_drift(
    repo: str,
    repo_secret_names: list[str],
    repo_var_names: list[str] | None = None,
) -> list[str]:
    """Return non-standard secret aliases and secret/variable name collisions."""
    violations: list[str] = []
    secret_set = set(repo_secret_names)
    for name in sorted(secret_set):
        if name in FORBIDDEN_SECRET_ALIASES:
            violations.append(f"{repo}: non-standard secret alias '{name}' must use canonical naming")
    var_set = set(repo_var_names or [])
    for dup in sorted(secret_set & var_set):
        violations.append(f"{repo}: '{dup}' exists in both Secrets and plaintext Variables")
    return violations


def _gh_json(args: list[str], *, context: str, runner: Runner = subprocess.run) -> object:
    proc = runner(["gh", *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AuditReadError(f"{context}: gh exited {proc.returncode}")
    if not proc.stdout.strip():
        raise AuditReadError(f"{context}: empty JSON response")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AuditReadError(f"{context}: invalid JSON response") from exc


def _gh_paginated_items(
    endpoint: str,
    *,
    key: str | None,
    context: str,
    runner: Runner = subprocess.run,
) -> list[dict]:
    payload = _gh_json(["api", "--paginate", "--slurp", endpoint], context=context, runner=runner)
    if not isinstance(payload, list):
        raise AuditReadError(f"{context}: expected paginated list payload")
    items: list[dict] = []
    for page in payload:
        if key is None:
            if isinstance(page, list):
                items.extend(page)
            elif isinstance(page, dict):
                items.append(page)
            else:
                raise AuditReadError(f"{context}: unexpected page type")
        else:
            if not isinstance(page, dict) or key not in page or not isinstance(page[key], list):
                raise AuditReadError(f"{context}: missing '{key}' list in paginated page")
            items.extend(page[key])
    return items


def fetch_repo_audit_data(
    repo: str,
    *,
    runner: Runner = subprocess.run,
) -> tuple[bool, str, set[str], list[str], list[str], list[dict]]:
    meta = _gh_json(["api", f"repos/{repo}"], context=f"{repo} metadata", runner=runner)
    if not isinstance(meta, dict) or "private" not in meta:
        raise AuditReadError(f"{repo} metadata: unexpected payload")
    is_private = bool(meta["private"])
    default_branch = str(meta.get("default_branch") or "main")

    sec_items = _gh_json(["secret", "list", "-R", repo, "--json", "name"], context=f"{repo} repo secrets", runner=runner)
    if not isinstance(sec_items, list):
        raise AuditReadError(f"{repo} repo secrets: expected list")
    names = [str(item["name"]) for item in sec_items if isinstance(item, dict) and item.get("name")]

    var_items = _gh_json(["variable", "list", "-R", repo, "--json", "name"], context=f"{repo} repo variables", runner=runner)
    if not isinstance(var_items, list):
        raise AuditReadError(f"{repo} repo variables: expected list")
    var_names = [str(item["name"]) for item in var_items if isinstance(item, dict) and item.get("name")]

    env_items = _gh_paginated_items(
        f"repos/{repo}/environments?per_page=100",
        key="environments",
        context=f"{repo} environments",
        runner=runner,
    )

    needs_protected_branches = any(
        isinstance(e.get("deployment_branch_policy"), dict)
        and bool(e["deployment_branch_policy"].get("protected_branches"))
        for e in env_items
        if isinstance(e, dict)
    )
    protected_branches: set[str] = set()
    if needs_protected_branches:
        prot_items = _gh_paginated_items(
            f"repos/{repo}/branches?protected=true&per_page=100",
            key=None,
            context=f"{repo} protected branches",
            runner=runner,
        )
        protected_branches = {str(b["name"]) for b in prot_items if isinstance(b, dict) and b.get("name")}
    environments: list[dict] = []
    for env in env_items:
        ename = str(env.get("name") or "")
        if not ename:
            continue
        es_items = _gh_json(
            ["secret", "list", "-R", repo, "--env", ename, "--json", "name"],
            context=f"{repo} env '{ename}' secrets",
            runner=runner,
        )
        if not isinstance(es_items, list):
            raise AuditReadError(f"{repo} env '{ename}' secrets: expected list")
        es_names = [str(item["name"]) for item in es_items if isinstance(item, dict) and item.get("name")]

        policy = env.get("deployment_branch_policy")
        custom_policies: list[dict] | None = None
        if isinstance(policy, dict) and policy.get("custom_branch_policies"):
            encoded = quote(ename, safe="")
            custom_policies = _gh_paginated_items(
                f"repos/{repo}/environments/{encoded}/deployment-branch-policies?per_page=100",
                key="branch_policies",
                context=f"{repo} env '{ename}' branch policies",
                runner=runner,
            )
        environments.append({
            "name": ename,
            "deployment_branch_policy": policy,
            "custom_branch_policies": custom_policies,
            "secret_names": es_names,
        })
    return is_private, default_branch, protected_branches, names, var_names, environments


def fetch_org_audit_data(org: str, *, runner: Runner = subprocess.run) -> list[dict]:
    items = _gh_paginated_items(
        f"orgs/{org}/actions/secrets?per_page=100",
        key="secrets",
        context=f"org:{org} actions secrets",
        runner=runner,
    )
    result: list[dict] = []
    for item in items:
        name = str(item.get("name") or "")
        vis = str(item.get("visibility") or "all").lower()
        if not name:
            continue
        selected_repos: list[str] = []
        if vis == "selected":
            encoded = quote(name, safe="")
            sel_items = _gh_paginated_items(
                f"orgs/{org}/actions/secrets/{encoded}/repositories?per_page=100",
                key="repositories",
                context=f"org:{org} secret '{name}' repositories",
                runner=runner,
            )
            selected_repos = [str(r.get("full_name") or "") for r in sel_items if r.get("full_name")]
        result.append({"name": name, "visibility": vis, "selected_repos": selected_repos})
    return result


def main(argv: list[str] | None = None, *, runner: Runner = subprocess.run) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", default="", help="Comma-separated list of owner/repo targets")
    parser.add_argument("--orgs", default="", help="Comma-separated list of organization targets")
    parser.add_argument("--allowlist", default="", help="Comma-separated extra non-credential secret names to allowlist")
    args = parser.parse_args(argv)

    repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    orgs = [o.strip() for o in args.orgs.split(",") if o.strip()]
    if not repos and not orgs:
        print("ERROR: at least one of --repos or --orgs must be provided", file=sys.stderr)
        return 2

    extra_allow = frozenset(a.strip() for a in args.allowlist.split(",") if a.strip())
    allowlist = DEFAULT_CONFIG_ALLOWLIST | extra_allow

    all_violations: list[str] = []
    read_errors: list[str] = []

    for repo in repos:
        try:
            is_private, default_branch, protected_branches, names, var_names, environments = fetch_repo_audit_data(
                repo, runner=runner
            )
        except AuditReadError as exc:
            print(f"[INCOMPLETE] {repo}")
            read_errors.append(str(exc))
            continue
        violations = [
            *find_repo_secret_drift(repo, is_private, names, allowlist=allowlist),
            *find_unrestricted_environment_secret_drift(
                repo,
                environments,
                default_branch=default_branch,
                protected_branches=protected_branches,
            ),
            *find_open_environment_drift(repo, environments),
            *find_secret_naming_and_collision_drift(repo, names, var_names),
        ]
        status = "DRIFT" if violations else "OK"
        print(f"[{status}] {repo}")
        all_violations.extend(violations)

    for org in orgs:
        try:
            org_secrets = fetch_org_audit_data(org, runner=runner)
        except AuditReadError as exc:
            print(f"[INCOMPLETE] org:{org}")
            read_errors.append(str(exc))
            continue
        violations = find_org_credential_secret_drift(org, org_secrets, allowlist=allowlist)
        status = "DRIFT" if violations else "OK"
        print(f"[{status}] org:{org}")
        all_violations.extend(violations)

    if read_errors:
        print("\nAudit incomplete (fail-closed):", file=sys.stderr)
        for err in read_errors:
            print(f"  - {err}", file=sys.stderr)
    if all_violations:
        print("\nDetected secret-scope drift:", file=sys.stderr)
        for v in all_violations:
            print(f"  - {v}", file=sys.stderr)
    if read_errors or all_violations:
        return 1
    print("\nAudit passed: 0 secret-scope drift issues.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
