#!/usr/bin/env python3
"""Read-only audit of GitHub repository, environment, and org secret scope drift."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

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


def find_unrestricted_environment_secret_drift(
    repo: str,
    environments: list[dict],
) -> list[str]:
    """Flag any GitHub Environment that holds secrets without a branch restriction."""
    violations: list[str] = []
    for env in sorted(environments, key=lambda item: str(item.get("name") or "")):
        env_name = str(env.get("name") or "")
        secret_names = sorted(str(s) for s in (env.get("secret_names") or []) if s)
        if not secret_names:
            continue
        policy = env.get("deployment_branch_policy")
        restricted = isinstance(policy, dict) and bool(
            policy.get("protected_branches") or policy.get("custom_branch_policies")
        )
        if not restricted:
            violations.append(
                f"{repo}: environment '{env_name}' holds {len(secret_names)} secret(s) with no branch restriction "
                f"({', '.join(secret_names)})"
            )
    return violations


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


def _gh_json(args: list[str]) -> tuple[int, object]:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return proc.returncode, None
    return 0, json.loads(proc.stdout)


def fetch_repo_audit_data(repo: str) -> tuple[bool, list[str], list[str], list[dict]]:
    meta = subprocess.run(
        ["gh", "api", f"repos/{repo}", "--jq", ".private"],
        capture_output=True,
        text=True,
        check=True,
    )
    is_private = meta.stdout.strip().lower() == "true"
    sec = subprocess.run(
        ["gh", "secret", "list", "-R", repo, "--json", "name"],
        capture_output=True,
        text=True,
        check=True,
    )
    names = [item["name"] for item in json.loads(sec.stdout or "[]")]
    var_proc = subprocess.run(
        ["gh", "variable", "list", "-R", repo, "--json", "name"],
        capture_output=True,
        text=True,
        check=False,
    )
    var_names = [item["name"] for item in json.loads(var_proc.stdout or "[]")] if var_proc.returncode == 0 else []
    env_rc, env_payload = _gh_json(["api", f"repos/{repo}/environments"])
    environments: list[dict] = []
    if env_rc == 0 and isinstance(env_payload, dict):
        for env in env_payload.get("environments") or []:
            ename = str(env.get("name") or "")
            if not ename:
                continue
            es_proc = subprocess.run(
                ["gh", "secret", "list", "-R", repo, "--env", ename, "--json", "name"],
                capture_output=True,
                text=True,
                check=False,
            )
            es_names = [item["name"] for item in json.loads(es_proc.stdout or "[]")] if es_proc.returncode == 0 else []
            environments.append({
                "name": ename,
                "deployment_branch_policy": env.get("deployment_branch_policy"),
                "secret_names": es_names,
            })
    return is_private, names, var_names, environments


def fetch_org_audit_data(org: str) -> list[dict]:
    rc, payload = _gh_json(["api", f"orgs/{org}/actions/secrets?per_page=100"])
    if rc != 0 or not isinstance(payload, dict):
        return []
    result: list[dict] = []
    for item in payload.get("secrets") or []:
        name = str(item.get("name") or "")
        vis = str(item.get("visibility") or "all").lower()
        if not name:
            continue
        selected_repos: list[str] = []
        if vis == "selected":
            s_rc, s_payload = _gh_json(["api", f"orgs/{org}/actions/secrets/{name}/repositories?per_page=100"])
            if s_rc == 0 and isinstance(s_payload, dict):
                selected_repos = [str(r.get("full_name") or "") for r in (s_payload.get("repositories") or []) if r.get("full_name")]
        result.append({"name": name, "visibility": vis, "selected_repos": selected_repos})
    return result


def main(argv: list[str] | None = None) -> int:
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
    for repo in repos:
        is_private, names, var_names, environments = fetch_repo_audit_data(repo)
        violations = [
            *find_repo_secret_drift(repo, is_private, names, allowlist=allowlist),
            *find_unrestricted_environment_secret_drift(repo, environments),
            *find_secret_naming_and_collision_drift(repo, names, var_names),
        ]
        status = "DRIFT" if violations else "OK"
        print(f"[{status}] {repo}")
        all_violations.extend(violations)

    for org in orgs:
        org_secrets = fetch_org_audit_data(org)
        violations = find_org_credential_secret_drift(org, org_secrets, allowlist=allowlist)
        status = "DRIFT" if violations else "OK"
        print(f"[{status}] org:{org}")
        all_violations.extend(violations)

    if all_violations:
        print("\nDetected secret-scope drift:", file=sys.stderr)
        for v in all_violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("\nAudit passed: 0 secret-scope drift issues.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
