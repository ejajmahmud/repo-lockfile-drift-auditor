import contextlib
import io
import json
import unittest
from repo_lockfile_drift_auditor import LockfileDriftAuditor, SpecSyntaxError
from repo_lockfile_drift_auditor.cli import main


class TestRepoLockfileDriftAuditor(unittest.TestCase):
    def test_catches_version_conflict_and_pep503_normalization(self):
        reqs = "PyYAML~=6.0\nrequests>=2.31.0\n"
        lock = "pyyaml==5.4.1\nrequests==2.32.0\n"
        rep = LockfileDriftAuditor().audit_texts(reqs, lock)
        self.assertFalse(rep.passed)
        self.assertTrue(any(f.kind == "version_conflict" and f.package == "pyyaml" for f in rep.findings))

    def test_catches_duplicates_unpinned_lock_and_missing(self):
        reqs = "httpx>=0.27\nhttpx>=0.26\nrich\n"
        lock = "httpx==0.27.0\nurllib3>=2.0\n"
        rep = LockfileDriftAuditor().audit_texts(reqs, lock)
        self.assertFalse(rep.passed)
        kinds = {f.kind for f in rep.findings}
        self.assertIn("duplicate_spec", kinds)
        self.assertIn("unpinned_lock", kinds)
        self.assertIn("missing_from_lock", kinds)
        self.assertIn("unpinned_manifest", kinds)

    def test_parses_pyproject_dependencies(self):
        toml = """
[project]
name = "demo"
dependencies = [
  "pydantic>=2.5,<3.0",
  "uvicorn[standard]~=0.30.0",
]
"""
        lock = "pydantic==2.8.2\nuvicorn==0.30.5\n"
        rep = LockfileDriftAuditor().audit_texts(toml, lock, manifest_format="pyproject")
        self.assertTrue(rep.passed)
        self.assertEqual(rep.manifest_count, 2)

        with self.assertRaises(SpecSyntaxError):
            LockfileDriftAuditor().parse_requirements("bad_pkg ???")

    def test_cli_main_default(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["passed"])
        self.assertEqual(data["lock_count"], 3)


if __name__ == "__main__":
    unittest.main()
