import tempfile
import unittest
from pathlib import Path

from scripts.validate_wrangler_config import validate_config
from scripts.verify_http_probes import run_probes


class ValidateWranglerConfigTests(unittest.TestCase):
    def _write(self, name: str, content: str) -> Path:
        tmp = Path(tempfile.mkdtemp())
        path = tmp / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_valid_jsonc_config_returns_sanitized_summary(self):
        cfg = self._write(
            "wrangler.local.jsonc",
            """{
              // comment with https://example.com
              "name": "example-worker",
              "vars": { "APP_ORIGIN": "https://example.workers.dev", "ALLOWED_USERS": "alice", },
              "d1_databases": [{ "binding": "DB", "database_id": "11111111-2222-3333-4444-555555555555" }],
              "r2_buckets": [{ "binding": "MEDIA_BUCKET", "bucket_name": "example-media" }],
              "assets": { "binding": "ASSETS" },
            }""",
        )
        summary = validate_config(cfg, expected_account_id="a" * 32)
        self.assertEqual(summary["name"], "example-worker")
        self.assertEqual(summary["vars_keys"], ["ALLOWED_USERS", "APP_ORIGIN"])
        self.assertEqual(summary["d1_bindings"], ["DB"])
        self.assertEqual(summary["r2_bindings"], ["MEDIA_BUCKET"])
        self.assertEqual(summary["assets_binding"], "ASSETS")

    def test_rejects_placeholder(self):
        cfg = self._write(
            "wrangler.local.jsonc",
            '{"name":"demo","d1_databases":[{"binding":"DB","database_id":"REPLACE_WITH_YOUR_D1_DATABASE_ID"}]}',
        )
        with self.assertRaisesRegex(ValueError, "placeholder"):
            validate_config(cfg, expected_account_id="a" * 32)

    def test_rejects_mismatched_account_id(self):
        cfg = self._write("wrangler.local.jsonc", '{"name":"demo","account_id":"wrong"}')
        with self.assertRaisesRegex(ValueError, "account_id"):
            validate_config(cfg, expected_account_id="a" * 32)

    def test_rejects_runtime_secret_keys_including_app_key(self):
        for key in ("SESSION_SECRET", "PROCESSOR_TOKEN", "SCREEN_RESUME_APP_KEY", "DB_PASSWORD"):
            cfg = self._write("wrangler.local.jsonc", f'{{"name":"demo","vars":{{"{key}":"x"}}}}')
            with self.assertRaisesRegex(ValueError, "Runtime secret"):
                validate_config(cfg, expected_account_id="a" * 32)

    def test_valid_toml_config(self):
        cfg = self._write(
            "wrangler.toml",
            'name = "invoice"\n[[kv_namespaces]]\nbinding = "MARKS"\nid = "abc"\n[vars]\nCAMPAIGN_ENDED = "true"\n',
        )
        summary = validate_config(cfg, expected_account_id="a" * 32)
        self.assertEqual(summary["kv_bindings"], ["MARKS"])
        self.assertEqual(summary["vars_keys"], ["CAMPAIGN_ENDED"])


class VerifyHttpProbesTests(unittest.TestCase):
    def test_probes_pass(self):
        mapping = {
            "https://example.workers.dev/": 200,
            "https://example.workers.dev/api/overview": 401,
        }
        results = run_probes(
            "https://example.workers.dev/",
            [{"path": "/", "status": 200}, {"path": "/api/overview", "status": 401}],
            fetch_fn=lambda url: mapping[url],
        )
        self.assertEqual(len(results), 2)

    def test_probes_fail_on_mismatch(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected status"):
            run_probes(
                "https://example.workers.dev",
                [{"path": "/api/overview", "status": 401}],
                fetch_fn=lambda _: 200,
                wait_fn=lambda _: None,
            )

    def test_probes_wait_for_a_release_to_spread(self):
        answers, waits = [500, RuntimeError("Network error"), 200], []

        def fetch(_):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        run_probes("https://example.workers.dev", [{"path": "/", "status": 200}], fetch_fn=fetch, wait_fn=waits.append)
        self.assertEqual(waits, [5, 15])
        answers = [RuntimeError("Network error")] * 3
        with self.assertRaisesRegex(RuntimeError, "Network error"):
            run_probes("https://example.workers.dev", [{"path": "/", "status": 200}], fetch_fn=fetch, wait_fn=waits.append)


if __name__ == "__main__":
    unittest.main()
