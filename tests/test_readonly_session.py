import unittest

from scripts.sign_readonly_session import issue_readonly_token, verify_readonly_token


class ReadonlySessionTests(unittest.TestCase):
    def test_issue_and_verify_roundtrip(self):
        secret = "test-readonly-secret-key-32-bytes!"
        token = issue_readonly_token(secret, ttl_seconds=300, audience="https://example.workers.dev", now=1000)
        payload = verify_readonly_token(token, secret, expected_audience="https://example.workers.dev", now=1200)
        self.assertEqual(payload["role"], "readonly_verify")
        self.assertEqual(payload["exp"], 1300)

    def test_rejects_expired_token(self):
        secret = "test-readonly-secret-key-32-bytes!"
        token = issue_readonly_token(secret, ttl_seconds=60, now=1000)
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_readonly_token(token, secret, now=1061)

    def test_rejects_tampered_signature(self):
        secret = "test-readonly-secret-key-32-bytes!"
        token = issue_readonly_token(secret, ttl_seconds=60, now=1000)
        tampered = token[:-4] + "AAAA"
        with self.assertRaisesRegex(ValueError, "signature"):
            verify_readonly_token(tampered, secret, now=1010)

    def test_rejects_excessive_ttl(self):
        with self.assertRaisesRegex(ValueError, "ttl_seconds"):
            issue_readonly_token("test-readonly-secret-key-32-bytes!", ttl_seconds=301)
        with self.assertRaisesRegex(ValueError, "ttl_seconds"):
            issue_readonly_token("test-readonly-secret-key-32-bytes!", ttl_seconds=3600)

    def test_rejects_future_iat(self):
        secret = "test-readonly-secret-key-32-bytes!"
        token = issue_readonly_token(secret, ttl_seconds=300, now=2000)
        with self.assertRaisesRegex(ValueError, "future"):
            verify_readonly_token(token, secret, now=1000)


if __name__ == "__main__":
    unittest.main()
