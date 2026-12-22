#!/usr/bin/env python3
"""Read-only Cloudflare API token health and expiration checker (never echoes token values)."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any

API_BASE = "https://api.cloudflare.com/client/v4"


def verify_url(account_id: str = "") -> str:
    """Account API tokens verify under their account; the user endpoint only accepts user tokens."""
    cleaned = (account_id or "").strip()
    if not cleaned:
        return f"{API_BASE}/user/tokens/verify"
    if not re.fullmatch(r"[0-9a-f]{32}", cleaned):
        raise ValueError("CLOUDFLARE_ACCOUNT_ID must be 32 lowercase hex characters.")
    return f"{API_BASE}/accounts/{cleaned}/tokens/verify"


def parse_iso_utc(raw: str) -> dt.datetime:
    text = (raw or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def evaluate_token_payload(
    payload: dict[str, Any],
    *,
    warn_days: int = 14,
    now: dt.datetime | None = None,
) -> tuple[bool, str]:
    """Evaluate a Cloudflare token verify response payload."""
    if not isinstance(payload, dict) or not payload.get("success"):
        errors = payload.get("errors") if isinstance(payload, dict) else None
        return False, f"Cloudflare token verification failed: {errors or 'unsuccessful response'}"

    result = payload.get("result") or {}
    status = str(result.get("status") or "").strip().lower()
    if status != "active":
        return False, f"Cloudflare token is not active (status={status or 'unknown'})"

    expires_raw = str(result.get("expires_on") or "").strip()
    if not expires_raw:
        return True, "Cloudflare token is active (no expiration date)."

    ref_now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    expires_at = parse_iso_utc(expires_raw)
    remaining_days = (expires_at - ref_now).total_seconds() / 86400.0
    if remaining_days <= 0:
        return False, f"Cloudflare token expired at {expires_at.isoformat()}."
    if remaining_days <= float(warn_days):
        return (
            False,
            f"Cloudflare token expires in {remaining_days:.1f} days ({expires_at.date().isoformat()}), "
            f"within warn_days={warn_days}.",
        )
    return (
        True,
        f"Cloudflare token is active (expires {expires_at.date().isoformat()}, {remaining_days:.1f} days remaining).",
    )


def verify_cloudflare_token(
    token: str,
    *,
    account_id: str = "",
    warn_days: int = 14,
    timeout_seconds: float = 15.0,
    opener=urllib.request.urlopen,
) -> tuple[bool, str]:
    cleaned = (token or "").strip()
    if not cleaned:
        return False, "CLOUDFLARE_API_TOKEN is empty."
    try:
        url = verify_url(account_id)
    except ValueError as exc:
        return False, str(exc)
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {cleaned}",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with opener(req, timeout=timeout_seconds) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        return False, f"Cloudflare token verification HTTP {exc.code}"
    except Exception as exc:
        return False, f"Cloudflare token verification error: {type(exc).__name__}"
    return evaluate_token_payload(data, warn_days=warn_days)


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Cloudflare API token health check")
    ap.add_argument("--warn-days", type=int, default=14)
    args = ap.parse_args()
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    ok, msg = verify_cloudflare_token(token, account_id=account_id, warn_days=args.warn_days)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
