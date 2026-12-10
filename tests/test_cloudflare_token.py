"""Unit tests for read-only Cloudflare API token health checker."""
from __future__ import annotations

import datetime as dt
import unittest

from scripts.check_cloudflare_token import evaluate_token_payload


class CloudflareTokenHealthTests(unittest.TestCase):
    def test_active_no_expiry_passes(self) -> None:
        ok, msg = evaluate_token_payload({"success": True, "result": {"status": "active"}})
        self.assertTrue(ok)
        self.assertIn("active", msg)

    def test_inactive_status_fails(self) -> None:
        ok, msg = evaluate_token_payload({"success": True, "result": {"status": "disabled"}})
        self.assertFalse(ok)
        self.assertIn("disabled", msg)

    def test_expiring_within_warn_window_fails(self) -> None:
        now = dt.datetime(2026, 12, 10, 0, 0, tzinfo=dt.timezone.utc)
        ok, msg = evaluate_token_payload(
            {"success": True, "result": {"status": "active", "expires_on": "2026-12-20T00:00:00Z"}},
            warn_days=14,
            now=now,
        )
        self.assertFalse(ok)
        self.assertIn("within warn_days=14", msg)

    def test_expiring_outside_warn_window_passes(self) -> None:
        now = dt.datetime(2026, 12, 10, 0, 0, tzinfo=dt.timezone.utc)
        ok, msg = evaluate_token_payload(
            {"success": True, "result": {"status": "active", "expires_on": "2027-03-10T00:00:00Z"}},
            warn_days=14,
            now=now,
        )
        self.assertTrue(ok)
        self.assertIn("2027-03-10", msg)


if __name__ == "__main__":
    unittest.main()
