import base64
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path

from tests import _bootstrap  # noqa: F401
from artrepo.engine import Engine


def b64(body: bytes) -> str:
    return base64.b64encode(body).decode()


class EngineLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.engine = Engine(self.root)

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def tx(self, publishes, withdraws=None, tx_id=None):
        wds = []
        for w in withdraws or []:
            if isinstance(w, tuple):
                wds.append({"name": w[0], "version": w[1]})
            else:
                wds.append(w)
        return self.engine.submit_transaction(
            {"tx_id": tx_id, "publishes": publishes, "withdraws": wds})

    def pub(self, name, version, body=b"body", deps=None):
        return {"name": name, "version": version,
                "dependencies": [{"name": n, "version": v} for n, v in (deps or [])],
                "body_base64": b64(body if isinstance(body, bytes) else body.encode())}

    def test_commit_reject_revision_and_snapshot_isolation_gc(self):
        old_lib = b"old-lib" * 10
        old_app = b"old-app" * 10
        new_lib = b"new-lib" * 10
        new_app = b"new-app" * 10
        sha_old_lib = hashlib.sha256(old_lib).hexdigest()
        sha_old_app = hashlib.sha256(old_app).hexdigest()

        r = self.tx([self.pub("oldlib", "1.0.0", old_lib),
                     self.pub("oldapp", "1.0.0", old_app, [("oldlib", "1.0.0")])],
                    tx_id="old")
        self.assertEqual(r["revision"], 1)

        # Bad batch: missing dependency -> 422 via engine exception, rev unchanged.
        from artrepo.model import BatchRejected
        with self.assertRaises(BatchRejected):
            self.tx([self.pub("x", "1", b"x", [("nope", "1")])], tx_id="bad")
        self.assertEqual(self.engine.state.rev, 1)

        snap = self.engine.create_snapshot("pin-old")
        self.assertEqual(snap.revision, 1)
        self.assertEqual(len(snap.manifest["packages"]), 2)

        # Cutover batch at rev2.
        r = self.tx([self.pub("newlib", "1.0.0", new_lib),
                      self.pub("newapp", "1.0.0", new_app, [("newlib", "1.0.0")])],
                     withdraws=[("oldapp", "1.0.0"), ("oldlib", "1.0.0")],
                     tx_id="cutover")
        self.assertEqual(r["revision"], 2)

        # Compaction while snapshot open must retain pinned old bytes.
        comp = self.engine.compact()
        self.assertTrue((self.root / "packages" / sha_old_lib[:2] / sha_old_lib).exists())
        self.assertTrue((self.root / "packages" / sha_old_app[:2] / sha_old_app).exists())
        removed = {b["sha256"] for b in comp["gc"]["removed_blobs"]}
        self.assertNotIn(sha_old_lib, removed)

        # Snapshot still serves the old closure and bytes.
        resolved = self.engine.resolve_snapshot(snap.id, "oldapp", "1.0.0")
        self.assertEqual([(p["name"], p["version"]) for p in resolved["order"]],
                         [("oldlib", "1.0.0"), ("oldapp", "1.0.0")])
        rec = self.engine.snapshot_record(snap.id, "oldapp", "1.0.0")
        self.assertEqual(self.engine.blob_path_for(rec).read_bytes(), old_app)

        # Close + compact -> old records/bytes reclaimed.
        self.engine.close_snapshot(snap.id)
        comp = self.engine.compact()
        removed = {b["sha256"] for b in comp["gc"]["removed_blobs"]}
        self.assertIn(sha_old_lib, removed)
        self.assertIn(sha_old_app, removed)
        self.assertFalse((self.root / "packages" / sha_old_lib[:2] / sha_old_lib).exists())
        self.assertTrue((self.root / "packages" / hashlib.sha256(new_lib).hexdigest()[:2]
                         / hashlib.sha256(new_lib).hexdigest()).exists())

    def test_concurrent_commits_all_serialize_and_close(self):
        errors = []

        def worker(t):
            try:
                for i in range(8):
                    body = f"tick-{t}-{i}".encode() * 3
                    pubs = [self.pub(f"tick{t}", f"1.0.{i}", body)]
                    wds = [{"name": f"tick{t}", "version": f"1.0.{i - 1}"}] if i else []
                    r = self.engine.submit_transaction(
                        {"tx_id": f"w{t}-{i}", "publishes": pubs, "withdraws": wds})
                    self.assertTrue(r["ok"])
                    self.assertGreaterEqual(r["revision"], 1)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errors, [])
        # 32 tick transactions plus none else in this fresh engine.
        self.assertEqual(self.engine.state.rev, 32)
        active = self.engine.state.active()
        self.assertEqual(len(active), 4)  # one latest version per thread


if __name__ == "__main__":
    unittest.main()
