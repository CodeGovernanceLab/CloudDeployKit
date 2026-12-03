#!/usr/bin/env python3
"""Unattended dual-key rotation for Gemini Developer API keys via GCP API Keys v2 (OIDC)."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

APIKEYS_BASE = "https://apikeys.googleapis.com/v2"
GEMINI_MODELS_PROBE = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"
SAFE_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")


def _gcp_request(url: str, token: str, method: str = "GET", body: dict | None = None) -> dict:
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    data = None if body is None else json.dumps(body).encode("utf-8")
    try:
        with urlopen(Request(url, data=data, headers=headers, method=method), timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except HTTPError as exc:
        raise RuntimeError(f"GCP API {method} {url} failed with HTTP {exc.code}") from None


def _wait_operation(op_name: str, token: str, timeout_seconds: int = 120) -> dict:
    url = f"{APIKEYS_BASE}/{op_name.lstrip('/')}"
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        op = _gcp_request(url, token)
        if op.get("done"):
            if "error" in op:
                msg = op["error"].get("message", "unknown operation error")
                raise RuntimeError(f"GCP API Keys operation failed: {msg}")
            return op.get("response", {})
        time.sleep(2)
    raise TimeoutError("Timed out waiting for GCP API Keys operation")


def verify_gemini_key_live(api_key: str) -> None:
    req = Request(GEMINI_MODELS_PROBE, headers={"x-goog-api-key": api_key}, method="GET")
    try:
        with urlopen(req, timeout=20) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Gemini probe returned HTTP {resp.status}")
    except HTTPError as exc:
        raise RuntimeError(f"Gemini live key probe failed with HTTP {exc.code}") from None


def select_keys_to_delete(
    managed_keys: list[dict],
    *,
    keep_names: set[str],
    now_utc: dt.datetime,
    grace_hours: int,
) -> list[dict]:
    """Select expired managed keys older than grace_hours while preserving keep_names."""
    cutoff = now_utc - dt.timedelta(hours=max(grace_hours, 0))
    to_delete: list[dict] = []
    for key in managed_keys:
        name = key.get("name", "")
        if not name or name in keep_names or key.get("deleteTime"):
            continue
        created_raw = key.get("createTime", "")
        if not created_raw:
            continue
        created = dt.datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
        if created <= cutoff:
            to_delete.append(key)
    return to_delete


def list_managed_keys(project_id: str, prefix: str, token: str) -> list[dict]:
    parent = f"projects/{project_id}/locations/global/keys"
    data = _gcp_request(f"{APIKEYS_BASE}/{parent}", token)
    keys = data.get("keys", [])
    matched = [
        k for k in keys
        if str(k.get("displayName", "")).startswith(f"{prefix}-") and not k.get("deleteTime")
    ]
    matched.sort(key=lambda k: k.get("createTime", ""), reverse=True)
    return matched


def create_restricted_gemini_key(project_id: str, display_name: str, token: str) -> tuple[str, str]:
    parent = f"projects/{project_id}/locations/global/keys"
    body = {
        "displayName": display_name,
        "restrictions": {
            "apiTargets": [
                {"service": "generativelanguage.googleapis.com"},
            ]
        },
    }
    op = _gcp_request(f"{APIKEYS_BASE}/{parent}", token, method="POST", body=body)
    created = _wait_operation(op["name"], token)
    key_name = created["name"]
    key_string = _gcp_request(f"{APIKEYS_BASE}/{key_name}/keyString", token)["keyString"]
    return key_name, key_string


def write_github_secret(repo: str, secret_name: str, secret_value: str, environment: str = "") -> None:
    cmd = ["gh", "secret", "set", secret_name, "-R", repo]
    if environment:
        cmd.extend(["--env", environment])
    subprocess.run(cmd, input=secret_value, text=True, check=True, capture_output=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--key-prefix", required=True)
    parser.add_argument("--target-repo", required=True)
    parser.add_argument("--target-environment", default="")
    parser.add_argument("--target-secret-name", default="GEMINI_API_KEY")
    parser.add_argument("--grace-hours", type=int, default=24)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if not SAFE_PREFIX_RE.fullmatch(args.key_prefix):
        print(f"ERROR: key-prefix '{args.key_prefix}' must match {SAFE_PREFIX_RE.pattern}", file=sys.stderr)
        return 2

    token = os.environ.get("GOOGLE_ACCESS_TOKEN", "").strip()
    if not token:
        print("ERROR: GOOGLE_ACCESS_TOKEN is required (minted via WIF OIDC)", file=sys.stderr)
        return 2

    now_utc = dt.datetime.now(dt.timezone.utc)
    existing = list_managed_keys(args.project_id, args.key_prefix, token)
    print(f"Found {len(existing)} active managed key(s) with prefix '{args.key_prefix}-'.")

    if args.dry_run:
        keep = {existing[0]["name"]} if existing else set()
        deletable = select_keys_to_delete(existing, keep_names=keep, now_utc=now_utc, grace_hours=args.grace_hours)
        print(f"[DRY-RUN] Would create 1 new restricted key for generativelanguage.googleapis.com,")
        print(f"[DRY-RUN] write verified key to {args.target_repo} secret '{args.target_secret_name}' (env='{args.target_environment or 'repo'}'),")
        print(f"[DRY-RUN] and delete {len(deletable)} expired key(s) older than {args.grace_hours}h.")
        return 0

    display_name = f"{args.key_prefix}-{now_utc.strftime('%Y%m%d-%H%M%S')}"
    new_key_name, new_key_string = create_restricted_gemini_key(args.project_id, display_name, token)
    # Mask immediately before any further work so the key never appears in Actions logs.
    print(f"::add-mask::{new_key_string}", flush=True)

    # Probe live Gemini API before touching GitHub Secrets.
    verify_gemini_key_live(new_key_string)
    print(f"Created and live-verified restricted Gemini key '{display_name}'.")

    write_github_secret(args.target_repo, args.target_secret_name, new_key_string, args.target_environment)
    print(f"Updated secret '{args.target_secret_name}' in {args.target_repo} (env='{args.target_environment or 'repo'}').")

    # Keep the newly created key AND the most recent previous key (for dual-key overlap).
    keep_names = {new_key_name}
    if existing:
        keep_names.add(existing[0]["name"])

    deletable = select_keys_to_delete(existing, keep_names=keep_names, now_utc=now_utc, grace_hours=args.grace_hours)
    for old_key in deletable:
        op = _gcp_request(f"{APIKEYS_BASE}/{old_key['name']}", token, method="DELETE")
        if "name" in op:
            _wait_operation(op["name"], token)
        print(f"Deleted expired previous key '{old_key.get('displayName', old_key['name'])}'.")

    print(f"Rotation complete. Active managed keys preserved for grace overlap: {len(keep_names)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
