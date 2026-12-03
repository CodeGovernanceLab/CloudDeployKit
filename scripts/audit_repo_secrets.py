#!/usr/bin/env python3
"""Read-only audit of GitHub repository secret scope drift on public repositories."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

FORBIDDEN_PUBLIC_REPO_PATTERNS = (
    re.compile(r"^CLOUDFLARE_"),
    re.compile(r"^(GCP_SA_KEY|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS)$"),
    re.compile(r"^(AZURE_CREDENTIALS|AZURE_CLIENT_SECRET)$"),
    re.compile(r"^(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)$"),
)


def find_public_repo_secret_drift(repo: str, is_private: bool, repo_secret_names: list[str]) -> list[str]:
    """Return forbidden repo-level secret names on a public repository."""
    if is_private:
        return []
    violations: list[str] = []
    for name in sorted(repo_secret_names):
        if any(pat.search(name) for pat in FORBIDDEN_PUBLIC_REPO_PATTERNS):
            violations.append(f"{repo}: repo-level secret '{name}' must be moved to a protected GitHub Environment")
    return violations


def fetch_repo_audit_data(repo: str) -> tuple[bool, list[str]]:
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
    return is_private, names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", required=True, help="Comma-separated list of owner/repo targets")
    args = parser.parse_args(argv)

    repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    if not repos:
        print("ERROR: --repos must contain at least one owner/repo", file=sys.stderr)
        return 2

    all_violations: list[str] = []
    for repo in repos:
        is_private, names = fetch_repo_audit_data(repo)
        violations = find_public_repo_secret_drift(repo, is_private, names)
        status = "PRIVATE (skipped repo-scope check)" if is_private else ("DRIFT" if violations else "OK")
        print(f"[{status}] {repo}")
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
