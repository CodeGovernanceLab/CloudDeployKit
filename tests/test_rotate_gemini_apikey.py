import datetime as dt
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from rotate_gemini_apikey import select_keys_to_delete


class RotateGeminiApiKeyTests(unittest.TestCase):
    def test_select_keys_to_delete_preserves_new_and_previous_within_grace(self):
        now = dt.datetime(2026, 12, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
        managed = [
            {
                "name": "projects/p/locations/global/keys/k-new",
                "displayName": "pb-gemini-20261204-120000",
                "createTime": "2026-12-04T12:00:00Z",
            },
            {
                "name": "projects/p/locations/global/keys/k-prev-recent",
                "displayName": "pb-gemini-20261204-060000",
                "createTime": "2026-12-04T06:00:00Z",
            },
            {
                "name": "projects/p/locations/global/keys/k-old-1",
                "displayName": "pb-gemini-20261101-000000",
                "createTime": "2026-11-01T00:00:00Z",
            },
            {
                "name": "projects/p/locations/global/keys/k-already-deleted",
                "displayName": "pb-gemini-20261001-000000",
                "createTime": "2026-10-01T00:00:00Z",
                "deleteTime": "2026-11-15T00:00:00Z",
            },
        ]
        keep = {
            "projects/p/locations/global/keys/k-new",
            "projects/p/locations/global/keys/k-prev-recent",
        }
        deletable = select_keys_to_delete(managed, keep_names=keep, now_utc=now, grace_hours=24)
        self.assertEqual([k["name"] for k in deletable], ["projects/p/locations/global/keys/k-old-1"])

    def test_select_keys_to_delete_respects_grace_window_even_if_not_in_keep(self):
        now = dt.datetime(2026, 12, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
        managed = [
            {
                "name": "projects/p/locations/global/keys/k-10h-ago",
                "displayName": "pb-gemini-20261204-020000",
                "createTime": "2026-12-04T02:00:00Z",
            },
        ]
        deletable = select_keys_to_delete(managed, keep_names=set(), now_utc=now, grace_hours=24)
        self.assertEqual(deletable, [])


if __name__ == "__main__":
    unittest.main()
