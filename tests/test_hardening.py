"""Regression tests for the hardened compaction-checkpoint / recovery chain.

These tests encode the contracts from the hardening task:

* same ``tx_id`` with different content -> 409 TXID_CONFLICT, repo unchanged;
* a verbatim retry of an adopted transaction returns the original idempotent
  receipt (200 semantics) after compaction, withdrawal reclamation, restart
  and recovery -- no revision bump and no resurrection of withdrawn packages;
* bad newer base segments (truncated / unclosed dependency / damaged blob) are
  removed and recovery falls back to the newest intact base and replays the
  available WAL; with no intact base it replays the whole log;
* anomalous snapshots (corrupt manifest, revision beyond recovery, catalog
  mismatch, package damage) are purged while intact historical snapshots and
  their pinned old blobs survive;
* two consecutive recoveries on one directory are a fixed point and the
  revision / catalog / snapshots / receipts / package bytes stay consistent.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from artrepo.engine import Engine
from artrepo.model import Dep, PackageRecord, TxIdConflict
from artrepo.recovery import recover_repo
from artrepo.storage import atomic_write_json
from artrepo.state import fingerprint_request
from artrepo.wal import encode_envelope, scan_file

ROOT = Path(_bootstrap.ROOT)


def b64(body: bytes) -> str:
    return base64.b64encode(body).decode("ascii")


def sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


# Fixed bodies (distinct and deterministic).
OLD_LIB = b"OLD-LIB-BYTES-" + b"abcdefgh" * 64
OLD_APP = b"OLD-APP-BYTES-" + b"zyxwvuts" * 64
NEW_LIB = b"NEW-LIB-BYTES-" + b"12345678" * 64
NEW_APP = b"NEW-APP-BYTES-" + b"87654321" * 64
TOOL_B = b"TOOL-PACKAGE-BYTES-v1" * 20
FUTURE_B = b"FUTURE-UNCOLOSED-BASE-BODY" * 10
INTRUDER_B = b"INTRUDER-MISMATCH-SNAP-BODY" * 10
BADPKG_B = b"BAD-SNAP-PACKAGE-ORIGINAL" * 10
GHOST_SNAP_B = b"FUTURISTIC-SNAP-GHOST-BODY" * 10
ORPHAN_B = b"ORPHAN-UNREFERENCED-BLOB" * 10

SHA_OLD_LIB = sha(OLD_LIB)
SHA_OLD_APP = sha(OLD_APP)
SHA_NEW_LIB = sha(NEW_LIB)
SHA_NEW_APP = sha(NEW_APP)
SHA_TOOL = sha(TOOL_B)
SHA_FUTURE = sha(FUTURE_B)
SHA_INTRUDER = sha(INTRUDER_B)
SHA_BADPKG = sha(BADPKG_B)
SHA_GHOST_SNAP = sha(GHOST_SNAP_B)
SHA_ORPHAN = sha(ORPHAN_B)

OLD_TX = {
    "tx_id": "old-chain",
    "publishes": [
        {"name": "oldlib", "version": "1.0.0", "dependencies": [],
         "body_base64": b64(OLD_LIB)},
        {"name": "oldapp", "version": "1.0.0",
         "dependencies": [{"name": "oldlib", "version": "1.0.0"}],
         "body_base64": b64(OLD_APP)},
    ],
    "withdraws": [],
}
CUT_TX = {
    "tx_id": "cutover",
    "publishes": [
        {"name": "newlib", "version": "1.0.0", "dependencies": [],
         "body_base64": b64(NEW_LIB)},
        {"name": "newapp", "version": "1.0.0",
         "dependencies": [{"name": "newlib", "version": "1.0.0"}],
         "body_base64": b64(NEW_APP)},
    ],
    "withdraws": [
        {"name": "oldapp", "version": "1.0.0"},
        {"name": "oldlib", "version": "1.0.0"},
    ],
}
TOOL_TX = {
    "tx_id": "tool-tx",
    "publishes": [
        {"name": "tool", "version": "1.0.0", "dependencies": [],
         "body_base64": b64(TOOL_B)},
    ],
    "withdraws": [],
}


def write_blob(root: Path, digest: str, body: bytes) -> Path:
    p = root / "packages" / digest[:2] / digest
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(body)
    return p


def corrupt_blob(root: Path, digest: str, payload: bytes = b"CORRUPT-BYTES" * 30) -> Path:
    return write_blob(root, digest, payload)


def tree_fingerprint(root: Path) -> tuple[str, list[tuple[str, str, int]]]:
    h = hashlib.sha256()

    def add(rel: str, data: bytes) -> None:
        h.update(rel.encode())
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")

    for rel in ("meta/state.json", "wal/wal.log"):
        p = root / rel
        add(rel, p.read_bytes() if p.exists() else b"<missing>")
    for p in sorted((root / "index").glob("*.idx")):
        add("index/" + p.name, p.read_bytes())
    snap_root = root / "snapshots"
    if snap_root.exists():
        for sd in sorted(p for p in snap_root.iterdir() if p.is_dir()):
            for f in sorted(sd.rglob("*")):
                if f.is_file():
                    add(str(f.relative_to(root)), f.read_bytes())
    blobs: list[tuple[str, str, int]] = []
    pkg_root = root / "packages"
    if pkg_root.exists():
        for p in sorted(pkg_root.rglob("*")):
            if p.is_file() and "tmp" not in p.relative_to(pkg_root).parts:
                blobs.append((str(p.relative_to(pkg_root)),
                              hashlib.sha256(p.read_bytes()).hexdigest(),
                              p.stat().st_size))
    h.update(json.dumps(blobs, sort_keys=True).encode("utf-8"))
    return h.hexdigest(), blobs


def build_lifecycle_root(root: Path, reclaim_old: bool = False):
    """Commit the old chain + pinned snapshot, cut over and compact twice.

    When ``reclaim_old`` is true the old historical snapshot is closed and a
    final compaction garbage-collects the withdrawn old bytes, exercising the
    full "withdrawal reclamation" path for idempotent retries.
    """
    root.mkdir(parents=True, exist_ok=True)
    eng = Engine(root)
    try:
        r_old = eng.submit_transaction(OLD_TX)
        self_snap = eng.create_snapshot("old-pin")
        sid_old = self_snap.id
        r_cut = eng.submit_transaction(CUT_TX)
        eng.compact()  # rev2 base; S_old (in memory) pins the old bytes
        r_tool = eng.submit_transaction(TOOL_TX)
        snap_cur = eng.create_snapshot("current")
        sid_cur = snap_cur.id
        comp = eng.compact()  # rev3 base with the full tx ledger
        base_name = comp["index"]["segment"]
        if reclaim_old:
            eng.close_snapshot(sid_old)
            comp = eng.compact()  # old pins released -> old blobs reclaimed
            base_name = comp["index"]["segment"]
        return {
            "sid_old": sid_old, "sid_cur": sid_cur, "base": base_name,
            "r_old": r_old, "r_cut": r_cut, "r_tool": r_tool,
            "old_reclaimed": reclaim_old,
        }
    finally:
        eng.close()


def inject_mixed_anomalies(root: Path, ctx: dict) -> None:
    """Add a bad newer base + WAL frame and four anomalous snapshots/blasts."""
    # Bad newer base B4: fully parseable but its catalog has an unclosed dep.
    bad_base = root / "index" / "seg-base-000004-badbase01.idx"
    future_rec = PackageRecord(
        "future", "1.0.0", (Dep("ghost", "9.9.9"),), SHA_FUTURE, len(FUTURE_B))
    tx_env = {
        "fmt": "artrepo-wal/1", "kind": "tx", "committed": True,
        "txid": "future-tx", "rev": 4, "ts": 1700000004,
        "ops": [{"op": "publish", **future_rec.to_dict()}],
        "fp": fingerprint_request([future_rec], []),
    }
    lines = [
        {"fmt": "artrepo-index/1", "type": "base-meta", "rev": 4,
         "created_at": "2026-01-01T00:00:00Z", "package_count": 1, "tx_count": 1},
        {"fmt": "artrepo-index/1", "type": "package", "rev": 4,
         "record": future_rec.to_dict()},
        {"fmt": "artrepo-index/1", "type": "tx", "rev": 4, "txid": "future-tx",
         "fp": tx_env["fp"], "env": tx_env},
    ]
    bad_base.write_text(
        "\n".join(json.dumps(o, sort_keys=True) for o in lines) + "\n",
        encoding="utf-8")
    write_blob(root, SHA_FUTURE, FUTURE_B)
    (root / "wal" / "wal.log").write_bytes(encode_envelope(1, tx_env))

    # 1) Corrupt manifest bytes.
    d = root / "snapshots" / "snap-000099-corrupt"
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.json").write_bytes(b'{"revision": 99, "packages": [')
    (d / "meta.json").write_text("{}", encoding="utf-8")

    # 2) Revision beyond the recovered result.
    d = root / "snapshots" / "snap-000099-future"
    d.mkdir(parents=True, exist_ok=True)
    ghost_rec = PackageRecord("ghostsnap", "1.0.0", (), SHA_GHOST_SNAP, len(GHOST_SNAP_B))
    atomic_write_json(d / "manifest.json", {
        "fmt": "artrepo-snapshot/1", "snapshot_id": d.name, "revision": 99,
        "label": "", "created_at": "x", "packages": [ghost_rec.to_dict()]})
    atomic_write_json(d / "meta.json",
                       {"snapshot_id": d.name, "revision": 99})
    write_blob(root, SHA_GHOST_SNAP, GHOST_SNAP_B)

    # 3) Manifest catalog does not match the committed revision-2 catalog.
    d = root / "snapshots" / "snap-000002-mismatch"
    d.mkdir(parents=True, exist_ok=True)
    intruder = PackageRecord("intruder", "1.0.0", (), SHA_INTRUDER, len(INTRUDER_B))
    nl = PackageRecord("newlib", "1.0.0", (), SHA_NEW_LIB, len(NEW_LIB))
    na = PackageRecord("newapp", "1.0.0", (Dep("newlib", "1.0.0"),),
                       SHA_NEW_APP, len(NEW_APP))
    atomic_write_json(d / "manifest.json", {
        "fmt": "artrepo-snapshot/1", "snapshot_id": d.name, "revision": 2,
        "label": "", "created_at": "x",
        "packages": [nl.to_dict(), na.to_dict(), intruder.to_dict()]})
    atomic_write_json(d / "meta.json",
                       {"snapshot_id": d.name, "revision": 2})
    write_blob(root, SHA_INTRUDER, INTRUDER_B)

    # 4) Snapshot whose package blob is corrupt.
    d = root / "snapshots" / "snap-000001-badpkg"
    d.mkdir(parents=True, exist_ok=True)
    bad_rec = PackageRecord("badpkg", "1.0.0", (), SHA_BADPKG, len(BADPKG_B))
    ol = PackageRecord("oldlib", "1.0.0", (), SHA_OLD_LIB, len(OLD_LIB))
    oa = PackageRecord("oldapp", "1.0.0", (Dep("oldlib", "1.0.0"),),
                        SHA_OLD_APP, len(OLD_APP))
    atomic_write_json(d / "manifest.json", {
        "fmt": "artrepo-snapshot/1", "snapshot_id": d.name, "revision": 1,
        "label": "", "created_at": "x",
        "packages": [ol.to_dict(), oa.to_dict(), bad_rec.to_dict()]})
    atomic_write_json(d / "meta.json",
                       {"snapshot_id": d.name, "revision": 1})
    corrupt_blob(root, SHA_BADPKG)

    # Unreferenced orphan blob.
    write_blob(root, SHA_ORPHAN, ORPHAN_B)


class TxIdConflictTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.engine = Engine(self.root)

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def test_same_txid_different_content_is_409_and_state_unchanged(self):
        body_a = b"CONFLICT-A-BODY" * 8
        tx = {"tx_id": "conflict-1",
              "publishes": [{"name": "cfgpkg", "version": "1.0.0",
                             "dependencies": [], "body_base64": b64(body_a)}],
              "withdraws": []}
        first = self.engine.submit_transaction(tx)
        self.assertEqual(first["revision"], 1)
        sha_a = first["publishes"][0]["sha256"]

        changed = json.loads(json.dumps(tx))
        changed["publishes"][0]["body_base64"] = b64(b"CONFLICT-B-DIFFERENT" * 8)
        with self.assertRaises(TxIdConflict) as ctx:
            self.engine.submit_transaction(changed)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "TXID_CONFLICT")

        # Repository state is untouched.
        self.assertEqual(self.engine.state.rev, 1)
        self.assertEqual(sorted(self.engine.state.txids), ["conflict-1"])
        cat = self.engine.catalog()
        self.assertEqual([(p["name"], p["version"], p["sha256"])
                          for p in cat["packages"]],
                         [("cfgpkg", "1.0.0", sha_a)])
        frames = scan_file(self.root / "wal" / "wal.log").frames
        self.assertEqual([f.envelope.get("txid") for f in frames], ["conflict-1"])
        # The different body was never staged/written.
        self.assertTrue((self.root / "packages" / sha_a[:2] / sha_a).exists())
        self.assertEqual(
            {p.name for p in (self.root / "packages").rglob("*") if p.is_file()
             and len(p.name) == 64},
            {sha_a},
        )

    def test_identical_retry_still_idempotent_in_same_process(self):
        tx = {"tx_id": "idem-1",
              "publishes": [{"name": "idem", "version": "1.0.0",
                             "dependencies": [], "body_base64": b64(b"IDEM" * 10)}],
              "withdraws": []}
        first = self.engine.submit_transaction(tx)
        second = self.engine.submit_transaction(json.loads(json.dumps(tx)))
        self.assertTrue(second["idempotent"])
        self.assertEqual(second["revision"], first["revision"])
        self.assertEqual(second["publishes"], first["publishes"])
        self.assertEqual(self.engine.state.rev, 1)


class IdempotencySurvivalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        # Old snapshot is closed and its withdrawn bytes are GC-reclaimed.
        self.ctx = build_lifecycle_root(self.root, reclaim_old=True)

    def tearDown(self):
        self.tmp.cleanup()

    def _open_engine(self) -> Engine:
        return Engine(self.root)

    def test_retry_after_compaction_gc_restart_and_recovery(self):
        # The builder's Engine is closed; reopen (startup recovery anchors on
        # the ledger-bearing base) and exercise verbatim retries.
        eng = self._open_engine()
        try:
            self.assertEqual(eng.health()["snapshot_count"], 1)  # only S_cur
            self.assertEqual(eng.state.rev, 3)
            self.assertEqual(set(eng.state.txids),
                             {"old-chain", "cutover", "tool-tx"})
            for tx, receipt, rev in (
                (OLD_TX, self.ctx["r_old"], 1),
                (CUT_TX, self.ctx["r_cut"], 2),
                (TOOL_TX, self.ctx["r_tool"], 3),
            ):
                resp = eng.submit_transaction(json.loads(json.dumps(tx)))
                self.assertTrue(resp["idempotent"], tx["tx_id"])
                self.assertEqual(resp["revision"], rev, tx["tx_id"])
                self.assertEqual(resp["publishes"], receipt["publishes"], tx["tx_id"])
                self.assertEqual(resp["withdraws"], receipt["withdraws"], tx["tx_id"])
                self.assertEqual(resp["package_count"], receipt["package_count"],
                                 tx["tx_id"])
            self.assertEqual(eng.state.rev, 3)
            active = sorted(c for c in eng.state.active())
            self.assertEqual(active, [("newapp", "1.0.0"),
                                      ("newlib", "1.0.0"),
                                      ("tool", "1.0.0")])
            self.assertIsNone(eng.state.active_record(("oldlib", "1.0.0")))
            self.assertIsNone(eng.state.active_record(("oldapp", "1.0.0")))

            # Withdrawn + GC'd bytes are not recreated by the idempotent retry.
            self.assertFalse((self.root / "packages" / SHA_OLD_LIB[:2] / SHA_OLD_LIB).exists())
            self.assertFalse((self.root / "packages" / SHA_OLD_APP[:2] / SHA_OLD_APP).exists())
            self.assertFalse((self.root / "snapshots" / self.ctx["sid_old"]).exists())

            # Same tx_id with different content still conflicts after restart.
            changed = json.loads(json.dumps(OLD_TX))
            changed["publishes"][0]["body_base64"] = b64(b"CHANGED-AFTER-RESTART" * 8)
            with self.assertRaises(TxIdConflict):
                eng.submit_transaction(changed)
            self.assertEqual(eng.state.rev, 3)
        finally:
            eng.close()

        # Run recovery twice on the directory (as the operator/CLI would) and
        # prove the idempotent contract still holds afterwards.
        r1 = recover_repo(self.root)
        self.assertEqual(r1.report.revision, 3)
        r2 = recover_repo(self.root)
        self.assertFalse(r2.report.anomalies_found)
        self.assertEqual(r2.report.invalid_snapshots, [])
        self.assertEqual(r2.report.invalid_base_segments, [])

        eng = self._open_engine()
        try:
            resp = eng.submit_transaction(json.loads(json.dumps(OLD_TX)))
            self.assertTrue(resp["idempotent"])
            self.assertEqual(resp["revision"], 1)
            self.assertEqual(resp["publishes"], self.ctx["r_old"]["publishes"])
            self.assertEqual(eng.state.rev, 3)
            # Retry still does not resurrect the reclaimed bytes/packages.
            self.assertIsNone(eng.state.active_record(("oldlib", "1.0.0")))
            self.assertFalse((self.root / "packages" / SHA_OLD_LIB[:2] / SHA_OLD_LIB).exists())
        finally:
            eng.close()


class BadBaseFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        eng = Engine(self.root)
        try:
            eng.submit_transaction({
                "tx_id": "t1",
                "publishes": [{"name": "base", "version": "1.0.0",
                              "dependencies": [], "body_base64": b64(OLD_LIB)}],
                "withdraws": []})
            eng.submit_transaction({
                "tx_id": "t2",
                "publishes": [{"name": "app", "version": "1.0.0",
                               "dependencies": [{"name": "base", "version": "1.0.0"}],
                               "body_base64": b64(OLD_APP)}],
                "withdraws": []})
            self.good_base = eng.compact()["index"]["segment"]
        finally:
            eng.close()

    def tearDown(self):
        self.tmp.cleanup()

    def _write_wal(self, envs):
        (self.root / "wal" / "wal.log").write_bytes(
            b"".join(encode_envelope(i + 1, e) for i, e in enumerate(envs)))

    def _env(self, txid, rev, rec):
        return {"fmt": "artrepo-wal/1", "kind": "tx", "committed": True,
                "txid": txid, "rev": rev, "ts": 1700000000 + rev,
                "ops": [{"op": "publish", **rec.to_dict()}],
                "fp": fingerprint_request([rec], [])}

    def test_truncated_incomplete_newer_base_falls_back_and_keeps_blobs(self):
        rec_base = PackageRecord("base", "1.0.0", (), SHA_OLD_LIB, len(OLD_LIB))
        bad = self.root / "index" / "seg-base-000003-trunc.idx"
        meta = {"fmt": "artrepo-index/1", "type": "base-meta", "rev": 3,
                "package_count": 2}
        # Clean complete base line for `base`, then a cut-off partial app line.
        good_line = {"fmt": "artrepo-index/1", "type": "package", "rev": 3,
                     "record": rec_base.to_dict()}
        bad.write_text(
            json.dumps(meta, sort_keys=True) + "\n"
            + json.dumps(good_line, sort_keys=True) + "\n"
            + '{"fmt":"artrepo-index/1","type":"package","rev":3,"record":{"name":"app"',
            encoding="utf-8")
        # WAL still holds the original rev1/rev2 frames (log not checkpointed
        # by the injected newer base).
        rec_app = PackageRecord("app", "1.0.0",
                                (Dep("base", "1.0.0"),), SHA_OLD_APP, len(OLD_APP))
        self._write_wal([self._env("t1", 1, rec_base), self._env("t2", 2, rec_app)])

        result = recover_repo(self.root)
        rep = result.report
        self.assertEqual(rep.mode, "base+wal")
        self.assertEqual(rep.base_segment, self.good_base)
        self.assertEqual(rep.revision, 2)
        self.assertFalse(bad.exists(), "truncated bad base is cleared")
        self.assertTrue((self.root / "index" / self.good_base).exists())
        self.assertIsNotNone(result.state.active_record(("base", "1.0.0")))
        self.assertIsNotNone(result.state.active_record(("app", "1.0.0")))
        # The intact app blob must not be GC'd as an unreferenced package.
        self.assertTrue((self.root / "packages" / SHA_OLD_APP[:2] / SHA_OLD_APP).exists())
        self.assertEqual(rep.gc["removed_blobs"], [])

        # Second recovery is a clean fixed point.
        r2 = recover_repo(self.root)
        self.assertFalse(r2.report.anomalies_found)
        self.assertEqual(r2.report.invalid_base_segments, [])

    def test_unclosed_dependency_newer_base_is_rejected_and_fallback_replays_log(self):
        rec_base = PackageRecord("base", "1.0.0", (), SHA_OLD_LIB, len(OLD_LIB))
        rec_app = PackageRecord("app", "1.0.0",
                                (Dep("base", "1.0.0"),), SHA_OLD_APP, len(OLD_APP))
        # Newer B4 carries `future` whose dependency is absent from the catalog.
        future = PackageRecord("future", "1.0.0",
                               (Dep("ghost", "9.9.9"),), SHA_FUTURE, len(FUTURE_B))
        write_blob(self.root, SHA_FUTURE, FUTURE_B)
        bad = self.root / "index" / "seg-base-000004-unclosed.idx"
        lines = [
            {"fmt": "artrepo-index/1", "type": "base-meta", "rev": 4,
             "package_count": 1},
            {"fmt": "artrepo-index/1", "type": "package", "rev": 4,
             "record": future.to_dict()},
        ]
        bad.write_text("\n".join(json.dumps(o, sort_keys=True) for o in lines) + "\n",
                       encoding="utf-8")
        # Post-fallback WAL frame at rev4 replays and fails closure.
        self._write_wal([self._env("future-tx", 4, future)])

        result = recover_repo(self.root)
        rep = result.report
        self.assertEqual(rep.base_segment, self.good_base)
        self.assertEqual(rep.revision, 2)
        self.assertFalse(bad.exists())
        codes = [p["code"] for b in rep.invalid_base_segments
                 for p in b["problems"]]
        self.assertIn("base_dependency_unclosed", codes)
        self.assertIn((4, "DEPENDENCY_CLOSURE_VIOLATION"),
                      {(t["rev"], t["reason"]) for t in rep.rejected_transactions})
        # The rejected future tx is not in the committed ledger.
        self.assertNotIn("future-tx", [e["txid"] for e in result.committed])
        # Its blob is now unreferenced and reclaimed.
        self.assertFalse((self.root / "packages" / SHA_FUTURE[:2] / SHA_FUTURE).exists())
        # Fallback catalog blobs intact.
        self.assertTrue((self.root / "packages" / SHA_OLD_LIB[:2] / SHA_OLD_LIB).exists())
        self.assertTrue((self.root / "packages" / SHA_OLD_APP[:2] / SHA_OLD_APP).exists())


class SnapshotReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "mixed"
        self.ctx = build_lifecycle_root(self.root)
        inject_mixed_anomalies(self.root, self.ctx)

    def tearDown(self):
        self.tmp.cleanup()

    def test_purges_anomalous_snapshots_preserves_good_and_is_repeatable(self):
        r1 = recover_repo(self.root)
        rep1 = r1.report.to_dict()

        self.assertEqual(rep1["mode"], "base+wal")
        self.assertEqual(rep1["base_segment"], self.ctx["base"])
        self.assertEqual(rep1["revision"], 3)
        self.assertEqual([e["txid"] for e in r1.committed],
                         ["old-chain", "cutover", "tool-tx"])

        reasons = {s["snapshot_id"]: s["reason"] for s in rep1["invalid_snapshots"]}
        self.assertEqual(reasons.get("snap-000099-corrupt"), "manifest_corrupt")
        self.assertEqual(reasons.get("snap-000099-future"),
                         "snapshot_revision_beyond_recovery")
        self.assertEqual(reasons.get("snap-000002-mismatch"),
                         "snapshot_catalog_mismatch")
        self.assertEqual(reasons.get("snap-000001-badpkg"),
                         "snapshot_package_damaged")
        for sid in reasons:
            self.assertFalse((self.root / "snapshots" / sid).exists())

        self.assertEqual(set(rep1["snapshots_pinned"]),
                         {self.ctx["sid_old"], self.ctx["sid_cur"]})
        self.assertTrue((self.root / "snapshots" / self.ctx["sid_old"] /
                          "manifest.json").exists())
        self.assertTrue((self.root / "snapshots" / self.ctx["sid_cur"] /
                          "manifest.json").exists())

        # Pinned historical bytes and current bytes survive.
        for digest, body in ((SHA_OLD_LIB, OLD_LIB), (SHA_OLD_APP, OLD_APP),
                             (SHA_NEW_LIB, NEW_LIB), (SHA_NEW_APP, NEW_APP),
                             (SHA_TOOL, TOOL_B)):
            p = self.root / "packages" / digest[:2] / digest
            self.assertTrue(p.exists(), digest)
            self.assertEqual(p.read_bytes(), body)
        # Bad / unreferenced blobs are reclaimed.
        for digest in (SHA_FUTURE, SHA_GHOST_SNAP, SHA_INTRUDER,
                       SHA_BADPKG, SHA_ORPHAN):
            self.assertFalse((self.root / "packages" / digest[:2] / digest).exists(),
                             digest)

        fp1, blobs1 = tree_fingerprint(self.root)
        r2 = recover_repo(self.root)
        rep2 = r2.report.to_dict()
        self.assertFalse(rep2["anomalies_found"])
        self.assertEqual(rep2["frame_anomalies"], [])
        self.assertEqual(rep2["rejected_transactions"], [])
        self.assertEqual(rep2["invalid_snapshots"], [])
        self.assertEqual(rep2["invalid_base_segments"], [])
        self.assertEqual(rep2["removed_files"], [])
        self.assertEqual(rep2["revision"], 3)
        fp2, blobs2 = tree_fingerprint(self.root)
        self.assertEqual(fp1, fp2)
        self.assertEqual(blobs1, blobs2)
        r3 = recover_repo(self.root)
        fp3, blobs3 = tree_fingerprint(self.root)
        self.assertEqual(fp2, fp3)
        self.assertEqual(blobs2, blobs3)

        # The repaired root is directly servable with consistent receipts.
        eng = Engine(self.root)
        try:
            self.assertEqual(eng.health()["revision"], 3)
            resp = eng.submit_transaction(json.loads(json.dumps(OLD_TX)))
            self.assertTrue(resp["idempotent"])
            self.assertEqual(resp["revision"], 1)
            self.assertEqual(resp["publishes"], self.ctx["r_old"]["publishes"])
            self.assertEqual(eng.state.rev, 3)
            snap = eng.resolve_snapshot(self.ctx["sid_old"], "oldapp", "1.0.0")
            self.assertEqual([(p["name"], p["version"]) for p in snap["order"]],
                             [("oldlib", "1.0.0"), ("oldapp", "1.0.0")])
        finally:
            eng.close()

    def test_cli_double_recover_is_clean_on_dirty_root(self):
        # Build a second independent dirty root for the subprocess CLI path.
        cli_work = Path(tempfile.mkdtemp(prefix="harden-cli-"))
        cli_root = cli_work / "mixed"
        try:
            ctx = build_lifecycle_root(cli_root)
            inject_mixed_anomalies(cli_root, ctx)
            for run in (1, 2):
                proc = subprocess.run(
                    [sys.executable, "-m", "artrepo.cli", "recover",
                     "--data-dir", str(cli_root), "--json"],
                    cwd=str(ROOT), capture_output=True, text=True,
                    env={**os.environ, "PYTHONPATH": str(ROOT)})
                self.assertEqual(proc.returncode, 0, proc.stderr)
                report = json.loads(proc.stdout)
                self.assertEqual(report["revision"], 3)
                self.assertEqual(report["mode"], "base+wal")
                if run == 2:
                    self.assertFalse(report["anomalies_found"])
                    self.assertEqual(report["invalid_snapshots"], [])
                    self.assertEqual(report["invalid_base_segments"], [])
        finally:
            shutil.rmtree(cli_root.parent, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
