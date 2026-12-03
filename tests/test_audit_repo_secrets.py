import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from audit_repo_secrets import find_public_repo_secret_drift


class AuditRepoSecretsTests(unittest.TestCase):
    def test_public_repo_flags_cloud_and_ai_repo_secrets(self):
        violations = find_public_repo_secret_drift(
            "ExampleOrg/PublicApp",
            is_private=False,
            repo_secret_names=[
                "CLOUDFLARE_API_TOKEN",
                "OPENAI_API_KEY",
                "GCP_SA_KEY",
                "BENIGN_NON_CLOUD_FLAG",
            ],
        )
        self.assertEqual(len(violations), 3)
        self.assertTrue(any("CLOUDFLARE_API_TOKEN" in v for v in violations))
        self.assertTrue(any("OPENAI_API_KEY" in v for v in violations))
        self.assertTrue(any("GCP_SA_KEY" in v for v in violations))

    def test_private_repo_allows_repo_level_secrets(self):
        violations = find_public_repo_secret_drift(
            "ExampleOrg/PrivateApp",
            is_private=True,
            repo_secret_names=["CLOUDFLARE_API_TOKEN", "OPENAI_API_KEY"],
        )
        self.assertEqual(violations, [])

    def test_clean_public_repo_passes(self):
        violations = find_public_repo_secret_drift(
            "ExampleOrg/CleanApp",
            is_private=False,
            repo_secret_names=["CODECOV_TOKEN"],
        )
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
