import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from scripts import worker_version

OLD = "11111111-1111-4111-8111-111111111111"
NEW = "22222222-2222-4222-8222-222222222222"


class Wrangler:
    """A Worker with a history of versions. A rollback makes a version live again."""

    def __init__(self, *versions, refuse_rollback=False, rollback_ignored=False, error=""):
        self.live, self.error, self.calls = list(versions), error, []
        self.refuse_rollback, self.rollback_ignored = refuse_rollback, rollback_ignored

    def __call__(self, command):
        self.calls.append(command[1])
        if command[1] == "rollback":
            if self.refuse_rollback:
                return 1, "", "account 123"
            if not self.rollback_ignored:
                self.live.append(command[2])
            return 0, "", ""
        if self.error:
            return 1, "", self.error
        listed = [{"created_on": f"2027-01-0{n}T00:00:00Z", "versions": [{"version_id": v, "percentage": 100}]}
                  for n, v in enumerate(self.live, 1)]
        return 0, json.dumps(listed[::-1]), ""


class LiveVersionTests(unittest.TestCase):
    def test_newest_deployment_and_largest_share_count(self):
        self.assertEqual(worker_version.live_version("w", "c", run=Wrangler(OLD, NEW)), NEW)
        split = json.dumps({"deployments": [{"created_on": "2027-01-01", "versions": [
            {"version_id": NEW, "percentage": 10}, {"version_id": OLD, "percentage": 90}]}]})
        self.assertEqual(worker_version.live_version("w", "c", run=lambda _: (0, split, "")), OLD)

    def test_only_a_new_worker_has_no_version(self):
        new = Wrangler(error="This Worker does not exist on your account. [code: 10007]")
        self.assertEqual(worker_version.live_version("w", "c", run=new), "")
        self.assertEqual(worker_version.live_version("w", "c", run=Wrangler()), "")
        with self.assertRaises(RuntimeError):
            worker_version.live_version("w", "c", run=Wrangler(error="Authentication error [code: 10000]"))


class RestoreTests(unittest.TestCase):
    def test_returns_to_the_remembered_version(self):
        wrangler = Wrangler(OLD, NEW)
        self.assertIn("Returned", worker_version.restore("w", "c", OLD, run=wrangler))
        self.assertEqual(wrangler.live[-1], OLD)

    def test_does_nothing_when_the_release_never_went_live(self):
        wrangler = Wrangler(OLD)
        self.assertIn("Nothing to undo", worker_version.restore("w", "c", OLD, run=wrangler))
        self.assertNotIn("rollback", wrangler.calls)

    def test_reports_every_failure(self):
        for wrangler, previous in [(Wrangler(NEW), ""), (Wrangler(NEW), "--all"),
                                   (Wrangler(OLD, NEW, refuse_rollback=True), OLD),
                                   (Wrangler(OLD, NEW, rollback_ignored=True), OLD)]:
            with self.subTest(previous=previous), self.assertRaises(RuntimeError):
                worker_version.restore("w", "c", previous, run=wrangler)


class CommandTests(unittest.TestCase):
    def test_remembers_and_restores_without_showing_wrangler_output(self):
        with tempfile.TemporaryDirectory() as folder:
            state = str(Path(folder) / "version")
            options = ["--wrangler", "w", "--config", "c", "--state", state]
            wrangler, shown = Wrangler(OLD), io.StringIO()
            with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
                self.assertEqual(worker_version.main(["remember", *options], run=wrangler), 0)
                wrangler.live.append(NEW)
                wrangler.refuse_rollback = True
                self.assertEqual(worker_version.main(["restore", *options], run=wrangler), 1)
                wrangler.refuse_rollback = False
                self.assertEqual(worker_version.main(["restore", *options], run=wrangler), 0)
            self.assertEqual(wrangler.live[-1], OLD)
            self.assertNotIn("123", shown.getvalue())
            self.assertNotIn(OLD, shown.getvalue())


if __name__ == "__main__":
    unittest.main()
