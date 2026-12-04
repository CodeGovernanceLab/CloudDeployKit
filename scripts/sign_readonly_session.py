#!/usr/bin/env python3
"""Issue and verify short-lived HMAC-SHA256 read-only verification tokens."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time

MAX_TTL_SECONDS = 600


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def issue_readonly_token(
    secret: str,
    *,
    ttl_seconds: int = 300,
    audience: str = "",
    now: int | None = None,
) -> str:
    key = secret.strip().encode("utf-8")
    if len(key) < 16:
        raise ValueError("VERIFY_SESSION_SECRET must be at least 16 bytes")
    if not 30 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be between 30 and {MAX_TTL_SECONDS}")
    issued_at = int(time.time() if now is None else now)
    payload = {
        "iss": "cloud-deploy-kit",
        "role": "readonly_verify",
        "aud": audience.strip(),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    body = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_readonly_token(
    token: str,
    secret: str,
    *,
    expected_audience: str = "",
    now: int | None = None,
) -> dict:
    if "." not in token:
        raise ValueError("Invalid token format")
    body, sig = token.split(".", 1)
    expected_sig = _b64url_encode(
        hmac.new(secret.strip().encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Invalid token signature")
    payload = json.loads(_b64url_decode(body).decode("utf-8"))
    if payload.get("role") != "readonly_verify" or payload.get("iss") != "cloud-deploy-kit":
        raise ValueError("Token is not a valid readonly_verify session")
    current = int(time.time() if now is None else now)
    iat = payload.get("iat")
    exp = payload.get("exp")
    if not isinstance(iat, int) or isinstance(iat, bool) or not isinstance(exp, int) or isinstance(exp, bool):
        raise ValueError("Invalid token timestamps")
    if iat > current + 60:
        raise ValueError("Token issued in the future")
    if exp <= current:
        raise ValueError("Token expired")
    if exp - iat <= 0 or exp - iat > MAX_TTL_SECONDS:
        raise ValueError("Token TTL out of bounds")
    if expected_audience and payload.get("aud") != expected_audience:
        raise ValueError("Token audience mismatch")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ttl-seconds", type=int, default=300)
    parser.add_argument("--audience", default="")
    args = parser.parse_args(argv)
    secret = os.environ.get("VERIFY_SESSION_SECRET", "")
    try:
        token = issue_readonly_token(secret, ttl_seconds=args.ttl_seconds, audience=args.audience)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
