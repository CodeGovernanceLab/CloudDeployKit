import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from audit_repo_secrets import (
    DEFAULT_CONFIG_ALLOWLIST,
    find_org_credential_secret_drift,
    find_public_repo_secret_drift,
    find_repo_secret_drift,
    find_secret_naming_and_collision_drift,
    find_unrestricted_environment_secret_drift,
)


class AuditRepoSecretsTests(unittest.TestCase):
    def test_flags_all_credential_patterns_on_public_and_private_repos(self):
        secrets = [
            "CLOUDFLARE_API_TOKEN",
            "OPENAI_API_KEY",
            "GCP_SA_KEY",
            "MODEL_REFRESH_APP_PRIVATE_KEY",
            "SYNC_TOKEN",
            "SMTP_PASSWORD",
            "SSO_PWD",
            "WEBHOOK_SECRET",
            "BROKER_API_SECRET_KEY",
            "BROKER_API_KEY_ID",
            "CUSTOM_API_KEY",
            "GCP_PROJECT_ID",
            "DEPLOY_WIF_PROVIDER",
            "DEPLOY_SERVICE_ACCOUNT",
            "CLOUDFLARE_ACCOUNT_ID",
            "STANDALONE_API_KEY_ID",
        ]
        for is_private in (False, True):
            violations = find_repo_secret_drift("ExampleOrg/App", is_private=is_private, repo_secret_names=secrets)
            flagged = "\n".join(violations)
            for expected in (
                "CLOUDFLARE_API_TOKEN",
                "OPENAI_API_KEY",
                "GCP_SA_KEY",
                "MODEL_REFRESH_APP_PRIVATE_KEY",
                "SYNC_TOKEN",
                "SMTP_PASSWORD",
                "SSO_PWD",
                "WEBHOOK_SECRET",
                "BROKER_API_SECRET_KEY",
                "BROKER_API_KEY_ID",
                "CUSTOM_API_KEY",
            ):
                self.assertIn(expected, flagged)
            for allowed in (
                "GCP_PROJECT_ID",
                "DEPLOY_WIF_PROVIDER",
                "DEPLOY_SERVICE_ACCOUNT",
                "CLOUDFLARE_ACCOUNT_ID",
                "STANDALONE_API_KEY_ID",
            ):
                self.assertNotIn(allowed, flagged)

    def test_would_have_flagged_quant_platform_kit_app_key_and_broker_pair(self):
        violations = find_repo_secret_drift(
            "ExampleOrg/PlatformKit",
            is_private=False,
            repo_secret_names=[
                "BROKER_API_KEY_ID",
                "BROKER_API_SECRET_KEY",
                "ORG_GITHUB_APP_ID",
                "ORG_GITHUB_APP_PRIVATE_KEY",
            ],
        )
        self.assertEqual(len(violations), 3)
        joined = "\n".join(violations)
        self.assertIn("ORG_GITHUB_APP_PRIVATE_KEY", joined)
        self.assertIn("BROKER_API_KEY_ID", joined)
        self.assertIn("BROKER_API_SECRET_KEY", joined)
        self.assertNotIn("ORG_GITHUB_APP_ID", joined)

    def test_custom_config_allowlist_exempts_known_config_names(self):
        violations = find_repo_secret_drift(
            "ExampleOrg/App",
            is_private=False,
            repo_secret_names=["LEGACY_CONFIG_TOKEN"],
            allowlist=DEFAULT_CONFIG_ALLOWLIST | frozenset({"LEGACY_CONFIG_TOKEN"}),
        )
        self.assertEqual(violations, [])

    def test_backward_compatible_public_wrapper(self):
        violations = find_public_repo_secret_drift(
            "ExampleOrg/App",
            is_private=False,
            repo_secret_names=["SYNC_TOKEN", "GCP_PROJECT_ID"],
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("SYNC_TOKEN", violations[0])

    def test_flags_unrestricted_environment_holding_secrets(self):
        violations = find_unrestricted_environment_secret_drift(
            "ExampleOrg/App",
            environments=[
                {"name": "open-env", "deployment_branch_policy": None, "secret_names": ["DEPLOY_TOKEN"]},
                {
                    "name": "empty-open-env",
                    "deployment_branch_policy": None,
                    "secret_names": [],
                },
                {
                    "name": "main-only",
                    "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
                    "secret_names": ["DEPLOY_TOKEN"],
                },
                {
                    "name": "protected-only",
                    "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False},
                    "secret_names": ["API_SECRET"],
                },
            ],
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("open-env", violations[0])
        self.assertIn("DEPLOY_TOKEN", violations[0])

    def test_flags_visible_org_level_credential_secrets(self):
        violations = find_org_credential_secret_drift(
            "ExampleOrg",
            org_secrets=[
                {"name": "ALERT_BOT_TOKEN", "visibility": "selected", "selected_repos": ["ExampleOrg/App"]},
                {"name": "UNUSED_TOKEN", "visibility": "selected", "selected_repos": []},
                {"name": "SHARED_SSO_PWD", "visibility": "all", "selected_repos": []},
                {"name": "GLOBAL_CHAT_ID", "visibility": "all", "selected_repos": []},
            ],
        )
        self.assertEqual(len(violations), 2)
        joined = "\n".join(violations)
        self.assertIn("ALERT_BOT_TOKEN", joined)
        self.assertIn("SHARED_SSO_PWD", joined)
        self.assertNotIn("UNUSED_TOKEN", joined)
        self.assertNotIn("GLOBAL_CHAT_ID", joined)

    def test_flags_forbidden_aliases_and_secret_var_collisions(self):
        violations = find_secret_naming_and_collision_drift(
            "ExampleOrg/App",
            repo_secret_names=["TG_TOKEN", "AI_API_KEY", "SHARED_CONTACT_LIST"],
            repo_var_names=["SHARED_CONTACT_LIST", "PUBLIC_ORIGIN"],
        )
        self.assertEqual(len(violations), 3)
        self.assertTrue(any("TG_TOKEN" in v for v in violations))
        self.assertTrue(any("AI_API_KEY" in v for v in violations))
        self.assertTrue(any("SHARED_CONTACT_LIST" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
