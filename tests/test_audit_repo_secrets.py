import json
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from audit_repo_secrets import (
    AuditReadError,
    DEFAULT_CONFIG_ALLOWLIST,
    fetch_org_audit_data,
    fetch_repo_audit_data,
    find_open_environment_drift,
    find_org_credential_secret_drift,
    find_public_repo_secret_drift,
    find_repo_secret_drift,
    find_secret_naming_and_collision_drift,
    find_unrestricted_environment_secret_drift,
    main,
)


def _proc(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=["gh"], returncode=returncode, stdout=stdout, stderr=stderr)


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

    def test_flags_session_logins_and_vendor_keys_but_not_identifiers(self):
        credentials = ["SESSION_STRING", "TG_SESSION_STRING", "API_HASH", "PORTAL_PASSWORDS", "MARKET_APPCODE",
                       "MAP_WEB_KEY", "CLAIM_ATTACHMENT_KEY", "SMTP_AUTH_CODE"]
        identifiers = ["REPORT_ACCOUNT_KEY", "DAILY_TARGET_KEY", "ROTATION_PUBLIC_KEY", "API_ID", "PORTAL_USERNAMES"]
        flagged = find_repo_secret_drift("ExampleOrg/App", is_private=True, repo_secret_names=credentials + identifiers)
        self.assertEqual(len(flagged), len(credentials))
        self.assertFalse([name for name in identifiers if name in "\n".join(flagged)])

    def test_flags_signing_keys_and_pem_secrets(self):
        credentials = ["GATEWAY_SIGNING_KEYS", "READONLY_SIGNING_KEY", "APP_PRIVATE_PEM"]
        violations = find_repo_secret_drift("ExampleOrg/App", is_private=False, repo_secret_names=credentials)
        self.assertEqual(len(violations), len(credentials))
        joined = "\n".join(violations)
        for name in credentials:
            self.assertIn(name, joined)

    def test_would_have_flagged_platform_kit_app_key_and_broker_pair(self):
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

    def test_validates_environment_custom_and_protected_branch_policies_against_default_branch(self):
        violations = find_unrestricted_environment_secret_drift(
            "ExampleOrg/App",
            default_branch="main",
            protected_branches={"main", "release"},
            environments=[
                {"name": "open-env", "deployment_branch_policy": None, "secret_names": ["DEPLOY_TOKEN"]},
                {"name": "empty-open-env", "deployment_branch_policy": None, "secret_names": []},
                {
                    "name": "main-only",
                    "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
                    "custom_branch_policies": [{"type": "branch", "name": "main"}],
                    "secret_names": ["DEPLOY_TOKEN"],
                },
                {
                    "name": "wildcard-custom",
                    "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
                    "custom_branch_policies": [{"type": "branch", "name": "main"}, {"type": "branch", "name": "feat/*"}],
                    "secret_names": ["DEPLOY_TOKEN"],
                },
                {
                    "name": "unverified-custom",
                    "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
                    "secret_names": ["DEPLOY_TOKEN"],
                },
                {
                    "name": "protected-with-extra-branch",
                    "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False},
                    "secret_names": ["API_SECRET"],
                },
            ],
        )
        joined = "\n".join(violations)
        self.assertEqual(len(violations), 4)
        self.assertIn("open-env", joined)
        self.assertIn("wildcard-custom", joined)
        self.assertIn("feat/*", joined)
        self.assertIn("unverified-custom", joined)
        self.assertIn("protected-with-extra-branch", joined)
        self.assertIn("release", joined)
        self.assertNotIn("main-only", joined)
        self.assertNotIn("empty-open-env", joined)

    def test_protected_branches_mode_fails_when_no_branch_is_protected(self):
        violations = find_unrestricted_environment_secret_drift(
            "org/repo",
            [
                {
                    "name": "production",
                    "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False},
                    "secret_names": ["DEPLOY_TOKEN"],
                }
            ],
            default_branch="main",
            protected_branches=set(),
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("default branch is not protected", violations[0])

    def test_protected_branches_passes_when_only_default_branch_is_protected(self):
        violations = find_unrestricted_environment_secret_drift(
            "ExampleOrg/App",
            default_branch="main",
            protected_branches={"main"},
            environments=[
                {
                    "name": "prod",
                    "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False},
                    "secret_names": ["API_SECRET"],
                }
            ],
        )
        self.assertEqual(violations, [])

    def test_flags_an_empty_environment_that_any_branch_may_use(self):
        found = find_open_environment_drift("org/repo", [
            {"name": "open", "deployment_branch_policy": None, "secret_names": []},
            {"name": "limited", "deployment_branch_policy": {"custom_branch_policies": True}, "secret_names": []},
            {"name": "holds-secrets", "deployment_branch_policy": None, "secret_names": ["A_TOKEN"]},
        ])
        self.assertEqual(
            found, ["org/repo: environment 'open' has no branch restriction; restrict it or delete it"]
        )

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

    def test_incomplete_api_reads_fail_closed(self):
        def failing_runner(cmd, **_kwargs):
            return _proc(returncode=1, stderr="HTTP 403")

        with self.assertRaises(AuditReadError):
            fetch_org_audit_data("ExampleOrg", runner=failing_runner)
        with self.assertRaises(AuditReadError):
            fetch_repo_audit_data("ExampleOrg/App", runner=failing_runner)
        self.assertEqual(main(["--orgs", "ExampleOrg"], runner=failing_runner), 1)
        self.assertEqual(main(["--repos", "ExampleOrg/App"], runner=failing_runner), 1)

    def test_paginates_environments_and_org_secrets(self):
        def fake_runner(cmd, **_kwargs):
            joined = " ".join(cmd)
            if "orgs/ExampleOrg/actions/secrets?per_page=100" in joined:
                pages = [
                    {"secrets": [{"name": "BOT_TOKEN", "visibility": "selected"}]},
                    {"secrets": [{"name": "SSO_PWD", "visibility": "all"}]},
                ]
                return _proc(0, json.dumps(pages))
            if "orgs/ExampleOrg/actions/secrets/BOT_TOKEN/repositories" in joined:
                pages = [
                    {"repositories": [{"full_name": "ExampleOrg/A"}]},
                    {"repositories": [{"full_name": "ExampleOrg/B"}]},
                ]
                return _proc(0, json.dumps(pages))
            raise AssertionError(f"unexpected command: {cmd}")

        secrets = fetch_org_audit_data("ExampleOrg", runner=fake_runner)
        self.assertEqual(len(secrets), 2)
        self.assertEqual(secrets[0]["selected_repos"], ["ExampleOrg/A", "ExampleOrg/B"])


if __name__ == "__main__":
    unittest.main()
