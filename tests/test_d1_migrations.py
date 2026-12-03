import tempfile
import unittest
from pathlib import Path

from scripts.check_d1_migrations import check_sql_files


class CheckD1MigrationsTests(unittest.TestCase):
    def _write(self, name: str, sql: str) -> Path:
        tmp = Path(tempfile.mkdtemp())
        p = tmp / name
        p.write_text(sql, encoding="utf-8")
        return p

    def test_valid_idempotent_schema_passes_two_passes(self):
        p = self._write("0001_init.sql", "CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, val TEXT);")
        res = check_sql_files([p], idempotent=True)
        self.assertEqual(res["tables"], ["items"])
        self.assertEqual(res["passes"], 2)

    def test_invalid_sql_syntax_fails(self):
        p = self._write("broken.sql", "CREAT TABLE broken (id TEXT);")
        with self.assertRaisesRegex(RuntimeError, "pass 1"):
            check_sql_files([p], idempotent=True)

    def test_non_idempotent_schema_fails_on_second_pass(self):
        p = self._write("non_idem.sql", "CREATE TABLE dup (id TEXT PRIMARY KEY);")
        with self.assertRaisesRegex(RuntimeError, "pass 2"):
            check_sql_files([p], idempotent=True)


if __name__ == "__main__":
    unittest.main()
