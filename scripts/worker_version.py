#!/usr/bin/env python3
"""Remember the live version of a Worker before a release, and return to it when the release fails.

`remember` writes the version that serves the traffic to a file, or an empty file for a Worker that
does not exist yet. `restore` returns to that version. Both need wrangler and its token.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

VERSION_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
NEW_WORKER_RE = re.compile(r"\bcode: (?:10007|10090)\b")


def run_wrangler(command: list[str]) -> tuple[int, str, str]:
    done = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    return done.returncode, done.stdout, done.stderr


def live_version(wrangler: str, config: str, *, run=run_wrangler) -> str:
    """The version with the most traffic in the newest deployment, or "" for a new Worker."""
    code, out, err = run([wrangler, "deployments", "list", "--config", config, "--json"])
    if code:
        if NEW_WORKER_RE.search(out + err):
            return ""
        raise RuntimeError("wrangler could not list the deployments")
    data = json.loads(out)
    deployments = data if isinstance(data, list) else data.get("items") or data.get("deployments") or []
    if not deployments:
        return ""
    newest = max(deployments, key=lambda item: item["created_on"])
    version = max(newest["versions"], key=lambda item: item.get("percentage", 100))["version_id"]
    if not VERSION_RE.fullmatch(version):
        raise RuntimeError("wrangler returned an unknown version format")
    return version


def restore(wrangler: str, config: str, previous: str, *, run=run_wrangler) -> str:
    """Return to `previous`, read the live version again, and say what happened."""
    if not previous:
        raise RuntimeError("this was the first release of the Worker, so there is no version to return to")
    if not VERSION_RE.fullmatch(previous):
        raise RuntimeError("the remembered version has an unknown format")
    if live_version(wrangler, config, run=run) == previous:
        return "The previous version is still live. Nothing to undo."
    code, _, _ = run([wrangler, "rollback", previous, "--config", config, "--yes",
                      "--message", "Release failed its checks"])
    if code:
        raise RuntimeError("wrangler could not return to the previous version")
    if live_version(wrangler, config, run=run) != previous:
        raise RuntimeError("the previous version is not live after the rollback")
    return "Returned to the previous version."


def main(argv: list[str] | None = None, *, run=run_wrangler) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("remember", "restore"))
    parser.add_argument("--wrangler", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "remember":
            version = live_version(args.wrangler, args.config, run=run)
            args.state.write_text(version, encoding="utf-8")
            print("Remembered the live version." if version else "The Worker is new. A failed release cannot be undone.")
        else:
            print(restore(args.wrangler, args.config, args.state.read_text(encoding="utf-8"), run=run))
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        # The output of wrangler can contain account details, so only the kind of error is shown.
        print(f"ERROR: {exc if isinstance(exc, RuntimeError) else type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
