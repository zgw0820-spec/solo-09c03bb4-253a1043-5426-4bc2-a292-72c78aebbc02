import hashlib
import tempfile
import unittest
from pathlib import Path

from tests import _bootstrap  # noqa: F401
from artrepo.fixtures import build_anomaly_sample
from artrepo.recovery import recover_repo


class RecoverySampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "sample"
        self.manifest = build_anomaly_sample(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_recovery_keeps_only_good_committed_txs_and_is_repeatable(self):
        r1 = recover_repo(self.root)
        rep1 = r1.report.to_dict()
        self.assertEqual(rep1["revision"], 4)
        self.assertEqual([a["txid"] for a in rep1["accepted"]],
                         ["tx-base-1", "tx-util-2", "tx-app-3", "tx-tool-4"])
        reasons = {(t["rev"], t["reason"]) for t in rep1["rejected_transactions"]}
        self.assertIn((5, "package_checksum_failed"), reasons)
        self.assertTrue(any(rev == 6 and reason.endswith("CLOSURE_VIOLATION")
                           for rev, reason in reasons))
        self.assertGreaterEqual(len(rep1["frame_anomalies"]), 5)

        # Expected good blobs present and verifiable.
        for sha in self.manifest["kept_blobs"]:
            p = self.root / "packages" / sha[:2] / sha
            self.assertTrue(p.exists())
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sha)
        # Bad / orphan / rejected-tx blobs and residuals gone.
        for sha in self.manifest["removed_blob_shas"]:
            self.assertFalse((self.root / "packages" / sha[:2] / sha).exists())
        for rel in self.manifest["removed_residuals"]:
            self.assertFalse((self.root / rel).exists())
        self.assertTrue((self.root / "index" / "seg-000001.idx").exists())
        self.assertTrue((self.root / "wal" / "quarantine" / "wal.log.original").exists())

        # Second recovery is a no-op repair with identical outcomes.
        r2 = recover_repo(self.root)
        rep2 = r2.report.to_dict()
        self.assertEqual(rep2["revision"], 4)
        self.assertEqual([a["txid"] for a in rep2["accepted"]],
                         [a["txid"] for a in rep1["accepted"]])
        self.assertEqual(rep2["frame_anomalies"], [])
        self.assertEqual(rep2["rejected_transactions"], [])
        wal1 = (self.root / "wal" / "wal.log").read_bytes()
        r3 = recover_repo(self.root)
        wal3 = (self.root / "wal" / "wal.log").read_bytes()
        self.assertEqual(wal1, wal3)
        self.assertEqual(r3.report.revision, 4)


if __name__ == "__main__":
    unittest.main()
