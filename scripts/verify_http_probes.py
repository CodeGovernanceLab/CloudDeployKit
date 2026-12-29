#!/usr/bin/env python3
"""Run declarative HTTP status probes against a deployed base URL."""

from __future__ import annotations

import argparse
import json
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe_url(url: str, timeout: int = 20) -> int:
    opener = build_opener(_NoRedirect())
    req = Request(url, method="GET", headers={"User-Agent": "CloudDeployKit-Probe/1.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status)
    except HTTPError as err:
        return int(err.code)
    except URLError as err:
        raise RuntimeError(f"Network error probing {url}: {err.reason}") from None
    except TimeoutError:
        raise RuntimeError(f"Network error probing {url}: timed out") from None


def _probe(url: str, expected: int, fetch_fn, wait_fn) -> int | None:
    """The status, after two more tries when it is not the expected one: a new release needs a moment to spread."""
    for pause in (5, 15, None):
        try:
            actual = int(fetch_fn(url))
        except RuntimeError:
            if pause is None:
                raise
            actual = None
        if actual == expected or pause is None:
            return actual
        wait_fn(pause)
    return None


def run_probes(base_url: str, probes: list[dict], *, fetch_fn=probe_url, wait_fn=time.sleep) -> list[dict]:
    base = base_url.strip().rstrip("/")
    if not base.startswith(("https://", "http://")):
        raise ValueError("base_url must start with http:// or https://")
    if not probes:
        raise ValueError("probes list must not be empty")

    results = []
    for item in probes:
        path = str(item["path"])
        if not path.startswith("/"):
            path = "/" + path
        expected = int(item["status"])
        actual = _probe(base + path, expected, fetch_fn, wait_fn)
        results.append({"path": path, "expected": expected, "actual": actual})
        print(f"HTTP {path} -> {actual} (expected {expected})")
        if actual != expected:
            raise RuntimeError(f"Unexpected status for {path}: got {actual}, expected {expected}")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--probes-json", required=True)
    args = parser.parse_args(argv)

    try:
        probes = json.loads(args.probes_json)
        if not isinstance(probes, list):
            raise ValueError("probes-json must be a JSON array")
        run_probes(args.base_url, probes)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
