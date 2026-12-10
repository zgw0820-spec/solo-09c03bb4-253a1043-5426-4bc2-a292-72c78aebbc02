"""Engine: thread-safe facade over WAL, index segments and the package store."""
from __future__ import annotations

import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .model import (
    ArtRepoError,
    BatchRejected,
    Coord,
    NotFound,
    PackageRecord,
    TxIdConflict,
    parse_publish_with_body,
    parse_withdraw_item,
    transitive_closure,
    valid_txid,
)
from .recovery import recover_repo
from .state import (
    RepoState,
    fingerprint_request,
    ops_from_plan,
)
from .storage import (
    IndexLog,
    PackageStore,
    RepoLock,
    RepoPaths,
    SnapshotStore,
    atomic_write_bytes,
    atomic_write_json,
    garbage_collect,
)
from .wal import append_envelope, make_envelope, scan_file


@dataclass
class Snapshot:
    id: str
    manifest: dict[str, Any]
    pins: set[str] = field(default_factory=set)

    @property
    def revision(self) -> int:
        return int(self.manifest["revision"])

    def descriptor(self) -> dict[str, Any]:
        return {
            "snapshot_id": self.id,
            "revision": self.revision,
            "label": self.manifest.get("label", ""),
            "created_at": self.manifest.get("created_at"),
            "package_count": len(self.manifest.get("packages", [])),
        }


class Engine:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.paths = RepoPaths.create(self.root)
        self.repo_lock = RepoLock(self.paths).acquire()
        self._lock = threading.RLock()
        self.packages = PackageStore(self.paths)
        self.index = IndexLog(self.paths)
        self.snap_store = SnapshotStore(self.paths)
        self.snapshots: dict[str, Snapshot] = {}
        self.tx_envelopes: dict[str, dict[str, Any]] = {}
        # Ordered adopted-transaction ledger entries ({rev, txid, fp, env}).
        # The compaction base persists the full ledger; recovery rebuilds it.
        self.tx_ledger: list[dict[str, Any]] = []
        self._wal_seq = 1
        self._tx_count = 0

        try:
            result = recover_repo(self.root, lock=self.repo_lock)
        except Exception:
            self.repo_lock.release()
            raise
        self.state: RepoState = result.state
        self._wal_seq = result.report.next_wal_seq
        self._tx_count = result.report.tx_count
        self.tx_ledger = list(getattr(result, "committed", []))
        self._rebuild_tx_indexes()
        self._reload_snapshots()

    def _rebuild_tx_indexes(self) -> None:
        """Rebuild tx_id -> revision/fingerprint/envelope maps from the ledger.

        Recovery's committed stream covers both checkpointed base ledger
        entries and freshly replayed WAL frames, so idempotent replay and the
        same-txid/different-content 409 check survive compaction + restart.
        """
        self.tx_envelopes = {}
        self.state.txids = {}
        self.state.tx_fingerprints = {}
        for entry in self.tx_ledger:
            txid = str(entry.get("txid") or "")
            env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
            if not txid:
                continue
            self.tx_envelopes[txid] = env
            try:
                self.state.txids[txid] = int(entry.get("rev", self.state.rev))
            except (TypeError, ValueError):
                self.state.txids[txid] = self.state.rev
            fp = entry.get("fp") or env.get("fp") or ""
            if fp:
                self.state.tx_fingerprints[txid] = str(fp)

    # ------------------------------------------------------------------ lifecycle

    def close(self) -> None:
        self.repo_lock.release()

    def _reload_snapshots(self) -> None:
        self.snapshots.clear()
        for sid in self.snap_store.list_snapshot_ids():
            try:
                manifest = self.snap_store.load_manifest(sid)
                pins = {
                    p["sha256"]
                    for p in manifest.get("packages", [])
                    if isinstance(p.get("sha256"), str)
                }
                self.snapshots[sid] = Snapshot(sid, manifest, pins)
            except Exception:
                # A broken snapshot manifest must not prevent the service from
                # starting; its directory is reported via storage stats.
                continue

    def health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": "ok",
                "service": "artrepo",
                "version": __version__,
                "revision": self.state.rev,
                "package_count": len(self.state.active()),
                "snapshot_count": len(self.snapshots),
            }

    # ------------------------------------------------------------------ catalog

    def catalog(self) -> dict[str, Any]:
        with self._lock:
            records = sorted(self.state.active_records(), key=lambda r: r.coord)
            return {
                "revision": self.state.rev,
                "package_count": len(records),
                "packages": [r.to_dict() for r in records],
            }

    def get_current_record(self, name: str, version: str) -> PackageRecord:
        with self._lock:
            rec = self.state.active_record((name, version))
            if rec is None:
                raise NotFound(f"package {name}@{version} is not in the active set")
            return rec

    def resolve_current(self, name: str, version: str) -> dict[str, Any]:
        with self._lock:
            rev = self.state.rev
            graph = {r.coord: r for r in self.state.active_records()}
        root = (name, version)
        closure = transitive_closure(graph, root)
        return {
            "revision": rev,
            "scope": "current",
            "root": {"name": name, "version": version},
            "package_count": len(closure),
            "order": [{"name": r.name, "version": r.version} for r in closure],
            "packages": [r.to_dict() for r in closure],
        }

    def blob_path_for(self, rec: PackageRecord) -> Path:
        path = self.paths.blob_path(rec.sha256)
        if not path.exists():
            raise ArtRepoError(
                f"package body blob for {rec.name}@{rec.version} is missing on disk",
                code="PACKAGE_BLOB_MISSING",
                status=500,
                details={"sha256": rec.sha256, "path": str(path)},
            )
        return path

    # ------------------------------------------------------------------ transactions

    def submit_transaction(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ArtRepoError("request body must be a JSON object", code="BAD_REQUEST",
                                status=400)
        tx_id = valid_txid(payload.get("tx_id")) or f"tx-{uuid.uuid4().hex}"
        pubs_raw = payload.get("publishes", [])
        wds_raw = payload.get("withdraws", [])
        if not isinstance(pubs_raw, list) or not isinstance(wds_raw, list):
            raise ArtRepoError("'publishes' and 'withdraws' must be lists",
                               code="BAD_REQUEST", status=400)

        parsed: list[tuple[PackageRecord, bytes]] = []
        for item in pubs_raw:
            parsed.append(parse_publish_with_body(item))
        records = [rec for rec, _ in parsed]
        withdraws: list[Coord] = [parse_withdraw_item(item) for item in wds_raw]
        fp = fingerprint_request(records, withdraws)

        with self._lock:
            # Idempotent retry with a client-supplied tx_id.  The tx map is
            # rebuilt from the compaction ledger + WAL by recovery, so this
            # branch also works after compaction, restart and recovery.
            if tx_id in self.state.txids:
                old_rev = self.state.txids[tx_id]
                old_fp = self.state.tx_fingerprints.get(tx_id)
                if old_fp is not None and old_fp != fp:
                    raise TxIdConflict(
                        f"tx_id {tx_id!r} was already used with different content",
                        {"tx_id": tx_id, "committed_revision": old_rev,
                         "expected_fingerprint": old_fp,
                         "submitted_fingerprint": fp},
                    )
                return self._idempotent_response(tx_id, old_rev)

            # Atomic validation against the post-batch valid set.  A rejection
            # raises before any disk mutation and before the revision advances.
            plan = self.state.plan(records, withdraws, txid=tx_id, fingerprint=fp)
            rev = self.state.rev + 1

            # The exact receipt fields are embedded in the commit frame so a
            # later idempotent replay (even after WAL checkpoint + GC of the
            # published bytes) can reproduce the original 201 payload as 200.
            receipt_publishes = [
                {"name": r.name, "version": r.version, "sha256": r.sha256,
                 "size": r.size, "dependencies": [d.as_dict() for d in r.deps]}
                for r in plan.publishes
            ]
            receipt_withdraws = [
                {"name": c[0], "version": c[1]} for c in plan.withdraws
            ]
            receipt_package_count = len(plan.candidate)
            receipt = {
                "publishes": receipt_publishes,
                "withdraws": receipt_withdraws,
                "package_count": receipt_package_count,
            }

            # 1) Persist package bodies (staging -> content-addressed rename + fsync).
            for rec, body in parsed:
                sha, size, _path = self.packages.write_body(body)
                if sha != rec.sha256 or size != rec.size:
                    raise ArtRepoError(
                        "internal checksum mismatch while writing package body",
                        code="STORAGE_ERROR", status=500,
                    )

            # 2) Append the single commit frame to the WAL and fsync it.
            ops = ops_from_plan(plan)
            env = make_envelope(
                txid=tx_id, rev=rev, ops=ops, ts=time.time(), fingerprint=fp,
                extra={"rcpt": receipt},
            )
            append_envelope(self.paths.wal_file, self._wal_seq, env)
            self._wal_seq += 1
            self.tx_envelopes[tx_id] = env
            self.tx_ledger.append(
                {"rev": rev, "txid": tx_id, "fp": fp, "env": env}
            )

            # 3) Append immutable index records, then apply to memory state.
            self.index.append_ops(rev, tx_id, ops)
            self.state.apply(plan, rev=rev, txid=tx_id, fingerprint=fp)
            self._tx_count += 1
            atomic_write_json(
                self.paths.state_file,
                {"rev": rev, "tx_count": self._tx_count, "format": "artrepo-state/1"},
            )

            return {
                "ok": True,
                "idempotent": False,
                "txid": tx_id,
                "revision": rev,
                "publishes": receipt_publishes,
                "withdraws": receipt_withdraws,
                "package_count": receipt_package_count,
            }

    def _idempotent_response(self, tx_id: str, rev: int) -> dict[str, Any]:
        env = self.tx_envelopes.get(tx_id)
        if env is not None:
            rcpt = env.get("rcpt")
            if isinstance(rcpt, dict):
                # Reproduce the original commit receipt verbatim; only the
                # idempotent flag/status change on replay.
                return {
                    "ok": True,
                    "idempotent": True,
                    "txid": tx_id,
                    "revision": rev,
                    "publishes": rcpt.get("publishes", []),
                    "withdraws": rcpt.get("withdraws", []),
                    "package_count": rcpt.get(
                        "package_count", len(self.state.active())),
                }
        pubs: list[dict[str, Any]] = []
        wds: list[dict[str, Any]] = []
        if env:
            for op in env.get("ops", []):
                if op.get("op") == "publish":
                    pubs.append(
                        {"name": op["name"], "version": op["version"],
                         "sha256": op["sha256"], "size": op["size"],
                         "dependencies": op.get("dependencies", [])}
                    )
                else:
                    wds.append({"name": op["name"], "version": op["version"]})
        return {
            "ok": True,
            "idempotent": True,
            "txid": tx_id,
            "revision": rev,
            "publishes": pubs,
            "withdraws": wds,
            "package_count": len(self.state.active()),
        }

    # ------------------------------------------------------------------ snapshots

    def create_snapshot(self, label: str | None = None) -> Snapshot:
        with self._lock:
            rev = self.state.rev
            records = self.state.active_records()
            sid = f"snap-{rev:06d}-{secrets.token_hex(4)}"
            manifest = self.snap_store.create(sid, rev, records, label or "")
            pins = {p["sha256"] for p in manifest["packages"]}
            snap = Snapshot(sid, manifest, pins)
            self.snapshots[sid] = snap
            return snap

    def list_snapshots(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.descriptor() for s in sorted(
                self.snapshots.values(), key=lambda s: s.id)]

    def get_snapshot(self, sid: str) -> Snapshot:
        with self._lock:
            snap = self.snapshots.get(sid)
        if snap is None:
            raise NotFound(f"snapshot {sid!r} does not exist or was closed")
        return snap

    def _snapshot_graph(self, snap: Snapshot) -> dict[Coord, PackageRecord]:
        graph: dict[Coord, PackageRecord] = {}
        for p in snap.manifest.get("packages", []):
            rec = PackageRecord.from_dict(p)
            graph[rec.coord] = rec
        return graph

    def resolve_snapshot(self, sid: str, name: str, version: str) -> dict[str, Any]:
        snap = self.get_snapshot(sid)
        graph = self._snapshot_graph(snap)
        root = (name, version)
        closure = transitive_closure(graph, root)
        return {
            "snapshot_id": sid,
            "revision": snap.revision,
            "root": {"name": name, "version": version},
            "package_count": len(closure),
            "order": [{"name": r.name, "version": r.version} for r in closure],
            "packages": [r.to_dict() for r in closure],
        }

    def snapshot_record(self, sid: str, name: str, version: str) -> PackageRecord:
        snap = self.get_snapshot(sid)
        graph = self._snapshot_graph(snap)
        rec = graph.get((name, version))
        if rec is None:
            raise NotFound(
                f"package {name}@{version} is not visible in snapshot {sid} "
                f"(revision {snap.revision})"
            )
        return rec

    def close_snapshot(self, sid: str) -> dict[str, Any]:
        with self._lock:
            snap = self.snapshots.pop(sid, None)
            if snap is None:
                raise NotFound(f"snapshot {sid!r} does not exist or was closed")
            self.snap_store.delete(sid)
            return {"closed": sid, "revision": snap.revision}

    # ------------------------------------------------------------------ maintenance

    def compact(self) -> dict[str, Any]:
        with self._lock:
            rev = self.state.rev
            records = self.state.active_records()
            wal_before = (self.paths.wal_file.stat().st_size
                          if self.paths.wal_file.exists() else 0)
            # The base checkpoint carries the full adopted-tx ledger so the
            # idempotency map and original receipts survive WAL truncation.
            index_report = self.index.compact(
                records, rev, ledger=list(self.tx_ledger))

            # Checkpoint the WAL: the new immutable base segment durably
            # materialises revision `rev`, and the lock serialises all commits,
            # so every frame still in the WAL is covered by that base.  Rewrite
            # an empty WAL and reset the frame sequence.
            atomic_write_bytes(self.paths.wal_file, b"",
                               tmp_prefix="wal.checkpoint")
            self._wal_seq = 1

            pinned: set[str] = set()
            pin_map: dict[str, list[str]] = {}
            for sid, snap in self.snapshots.items():
                pinned |= snap.pins
                pin_map[sid] = sorted(snap.pins)
            referenced = {r.sha256 for r in records} | pinned
            gc_report = garbage_collect(self.paths, referenced)
            return {
                "ok": True,
                "revision": rev,
                "open_snapshots": len(self.snapshots),
                "pinned_sha_count": len(pinned),
                "wal_checkpointed": True,
                "wal_bytes_before_checkpoint": wal_before,
                "index": index_report,
                "gc": gc_report,
            }

    def recover_live(self) -> dict[str, Any]:
        with self._lock:
            result = recover_repo(self.root, lock=self.repo_lock)
            self.state = result.state
            self._wal_seq = result.report.next_wal_seq
            self._tx_count = result.report.tx_count
            self.tx_ledger = list(getattr(result, "committed", []))
            self._rebuild_tx_indexes()
            self._reload_snapshots()
            return result.report.to_dict()

    def storage_stats(self) -> dict[str, Any]:
        with self._lock:
            records = self.state.active_records()
            current_shas = {r.sha256 for r in records}
            pinned_by_sha: dict[str, list[str]] = {}
            for sid, snap in self.snapshots.items():
                for sha in snap.pins:
                    pinned_by_sha.setdefault(sha, []).append(sid)
            pinned = set(pinned_by_sha)

            blobs = []
            blob_bytes = 0
            for sha, path, size in self.packages.iter_blobs():
                blob_bytes += size
                blobs.append({
                    "sha256": sha,
                    "size": size,
                    "path": str(path.relative_to(self.paths.root)),
                    "referenced_by_current": sha in current_shas,
                    "pinned_by_snapshots": pinned_by_sha.get(sha, []),
                    "unreferenced": sha not in current_shas and sha not in pinned,
                })

            wal_stat = self.paths.wal_file.stat() if self.paths.wal_file.exists() else None
            scan = scan_file(self.paths.wal_file)
            return {
                "root": str(self.root),
                "revision": self.state.rev,
                "wal": {
                    "path": str(self.paths.wal_file.relative_to(self.paths.root)),
                    "bytes": wal_stat.st_size if wal_stat else 0,
                    "frames": len(scan.frames),
                    "anomalies": len(scan.anomalies),
                },
                "index_segments": self.index.list_segments(),
                "packages": {
                    "blob_count": len(blobs),
                    "bytes": blob_bytes,
                    "blobs": sorted(blobs, key=lambda b: b["sha256"]),
                },
                "snapshots": [s.descriptor() for s in sorted(
                    self.snapshots.values(), key=lambda s: s.id)],
            }
