"""Unit tests for read-only Cloudflare API token health checker."""
from __future__ import annotations

import datetime as dt
import io
import unittest
import urllib.error

from scripts.check_cloudflare_token import evaluate_token_payload, verify_cloudflare_token, verify_url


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

    def test_account_tokens_use_the_account_endpoint(self) -> None:
        account = "0" * 32
        seen = []

        def opener(req, timeout):
            seen.append(req.full_url)
            return io.BytesIO(b'{"success": true, "result": {"status": "active"}}')

        self.assertTrue(verify_cloudflare_token("t", account_id=account, opener=opener)[0])
        self.assertTrue(verify_cloudflare_token("t", opener=opener)[0])
        self.assertTrue(seen[0].endswith(f"/accounts/{account}/tokens/verify"))
        self.assertTrue(seen[1].endswith("/user/tokens/verify"))

    def test_bad_account_id_fails_without_a_request_or_echo(self) -> None:
        def opener(req, timeout):
            raise AssertionError("no request expected")

        ok, msg = verify_cloudflare_token("t", account_id="../user", opener=opener)
        self.assertFalse(ok)
        self.assertNotIn("../user", msg)
        with self.assertRaises(ValueError):
            verify_url("abc")

    def test_rejected_token_fails(self) -> None:
        def opener(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)

        ok, msg = verify_cloudflare_token("t", account_id="0" * 32, opener=opener)
        self.assertFalse(ok)
        self.assertEqual(msg, "Cloudflare token verification HTTP 401")


if __name__ == "__main__":
    unittest.main()
