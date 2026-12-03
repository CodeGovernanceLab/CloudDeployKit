#!/usr/bin/env python3
"""Dry-run Cloudflare D1 SQL schema/migration files against in-memory SQLite."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path


def check_sql_files(files: list[Path], *, idempotent: bool = True) -> dict:
    if not files:
        raise ValueError("At least one SQL file must be provided")
    for p in files:
        if not p.is_file():
            raise FileNotFoundError(f"SQL file not found: {p}")

    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        passes = 2 if idempotent else 1
        for pass_idx in range(1, passes + 1):
            for p in files:
                sql = p.read_text(encoding="utf-8")
                try:
                    conn.executescript(sql)
                except sqlite3.Error as exc:
                    raise RuntimeError(f"SQL failed on pass {pass_idx} ({p}): {exc}") from None
        tables = sorted(
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        )
        return {"files": [str(p) for p in files], "passes": passes, "tables": tables}
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", required=True, help="Comma-separated SQL file paths")
    parser.add_argument("--no-idempotent", action="store_true", help="Run only once instead of verifying idempotency")
    args = parser.parse_args(argv)

    paths = [Path(item.strip()) for item in args.files.split(",") if item.strip()]
    try:
        res = check_sql_files(paths, idempotent=not args.no_idempotent)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"D1 SQL check passed ({len(res['files'])} file(s), {res['passes']} pass(es), tables={res['tables']}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
