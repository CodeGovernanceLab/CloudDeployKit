#!/usr/bin/env python3
"""Validate a materialized Wrangler config (JSONC or TOML) without leaking values."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path

DEFAULT_PLACEHOLDERS = (
    "REPLACE_WITH_YOUR_D1_DATABASE_ID",
    "REPLACE_WITH_KV_NAMESPACE_ID",
    "YOUR_GITHUB_USERNAME",
    "your-subdomain.workers.dev",
)

FORBIDDEN_VAR_PATTERNS = (
    re.compile(r"(?:^|_)SECRET$"),
    re.compile(r"(?:^|_)TOKEN$"),
    re.compile(r"(?:^|_)PRIVATE_KEY$"),
    re.compile(r"(?:^|_)APP_KEY$"),
    re.compile(r"(?:^|_)PASSWORD$"),
    re.compile(r"^GITHUB_CLIENT_ID$"),
)


def strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments and trailing commas from JSONC safely."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escaped = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_config(path: Path) -> tuple[str, dict]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        return raw, tomllib.loads(raw)
    return raw, json.loads(strip_jsonc(raw))


def is_forbidden_var(key: str, extra_forbidden: set[str]) -> bool:
    upper = key.strip().upper()
    if upper in extra_forbidden:
        return True
    return any(pat.search(upper) for pat in FORBIDDEN_VAR_PATTERNS)


def validate_config(
    path: Path,
    *,
    expected_account_id: str,
    extra_placeholders: tuple[str, ...] = (),
    extra_forbidden_vars: set[str] | None = None,
) -> dict:
    if not expected_account_id.strip():
        raise ValueError("Missing expected CLOUDFLARE_ACCOUNT_ID")
    raw, cfg = load_config(path)
    for placeholder in (*DEFAULT_PLACEHOLDERS, *extra_placeholders):
        if placeholder and placeholder in raw:
            raise ValueError(f"{path.name} still contains placeholder: {placeholder}")

    cfg_account_id = cfg.get("account_id")
    if cfg_account_id and cfg_account_id != expected_account_id:
        raise ValueError(f"{path.name} account_id does not match CLOUDFLARE_ACCOUNT_ID")

    vars_map = cfg.get("vars") or {}
    if not isinstance(vars_map, dict):
        raise ValueError(f"{path.name} vars must be an object/table")
    extra_set = {k.strip().upper() for k in (extra_forbidden_vars or set()) if k.strip()}
    leaked = sorted(k for k in vars_map.keys() if is_forbidden_var(k, extra_set))
    if leaked:
        raise ValueError(
            f"Runtime secret keys must stay in Cloudflare Secrets, not {path.name} vars: {leaked}"
        )

    return {
        "name": cfg.get("name"),
        "vars_keys": sorted(vars_map.keys()),
        "d1_bindings": [d.get("binding") for d in cfg.get("d1_databases", []) if isinstance(d, dict)],
        "r2_bindings": [r.get("binding") for r in cfg.get("r2_buckets", []) if isinstance(r, dict)],
        "kv_bindings": [k.get("binding") for k in cfg.get("kv_namespaces", []) if isinstance(k, dict)],
        "ratelimits": [r.get("name") for r in cfg.get("ratelimits", []) if isinstance(r, dict)],
        "assets_binding": (cfg.get("assets") or {}).get("binding")
        if isinstance(cfg.get("assets"), dict)
        else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--expected-account-id", default=os.environ.get("CLOUDFLARE_ACCOUNT_ID", ""))
    parser.add_argument("--extra-forbidden-vars", default="")
    parser.add_argument("--print-var", default="", help="Optional single safe var key to print (e.g. APP_ORIGIN)")
    args = parser.parse_args(argv)

    extra = {item.strip() for item in args.extra_forbidden_vars.split(",") if item.strip()}
    try:
        summary = validate_config(
            args.config,
            expected_account_id=args.expected_account_id,
            extra_forbidden_vars=extra,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.print_var:
        from urllib.parse import urlsplit
        _, cfg = load_config(args.config)
        vars_map = cfg.get("vars") or {}
        for candidate in (k.strip() for k in args.print_var.split(",") if k.strip()):
            val = vars_map.get(candidate, "")
            if isinstance(val, str) and val.strip():
                parsed = urlsplit(val.strip())
                if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
                    print(f"ERROR: {candidate} must be an HTTPS URL without credentials", file=sys.stderr)
                    return 1
                print(f"{parsed.scheme}://{parsed.netloc}")
                return 0
        print("")
        return 0

    print("Sanitized config summary:", json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
