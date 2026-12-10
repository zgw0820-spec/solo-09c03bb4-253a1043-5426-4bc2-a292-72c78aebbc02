"""Crash / anomaly recovery with a compacted-base + WAL protocol.

Recovery inputs under a repository root:

* ``wal/wal.log`` -- append-only binary frames (one committed tx per frame),
  possibly containing interleaved uncommitted transactions, shuffled frames or
  half-written/truncated/corrupt frames in anomaly samples;
* ``index/seg-base-<rev>-<nonce>.idx`` -- an immutable compacted base segment
  materialising the active catalog at a checkpoint revision (written by
  compaction); when present, frames with ``rev <= base_rev`` are already
  incorporated and are skipped (crash-window duplicate replay);
* ``index/seg-*.idx`` / ``active.idx`` -- derived event index segments;
* ``packages/<aa>/<sha>`` -- content-addressed bodies with checksum names.

Recovery rules (deterministic, repeatable):

1. Magic-anchored WAL scan with resynchronisation; collect intact CRC-valid
   committed transaction frames; record every framing anomaly.
2. If a valid base segment exists, load its active catalog as the starting
   state and only replay WAL frames newer than the base revision.  Otherwise
   start empty and replay every committed frame in (rev, offset) order.
3. For each replayed transaction: verify all referenced package blobs
   (existence/size/SHA-256), then run the same atomic closure validator used
   at commit.  Only transactions that are complete, checksum-valid and
   semantically applicable are kept.
4. Canonicalise the WAL to exactly the kept frames (byte-stable encoding),
   rebuild/keep the index deterministically, sweep temp residuals and
   garbage-collect blobs unreachable from the recovered active set or from
   on-disk snapshot manifests.
5. Write ``meta/state.json`` and ``recovery/report.json``.  Running recovery
   again on the repaired root reproduces revision, catalog and bytes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import BatchRejected, PackageRecord, coord_key
from .state import Generation, RepoState, fingerprint_request, intents_from_envelope
from .storage import (
    IndexLog,
    PackageStore,
    RepoLock,
    RepoPaths,
    SnapshotStore,
    atomic_write_bytes,
    atomic_write_json,
    clean_temp_files,
    garbage_collect,
)
from .wal import encode_envelope, scan_frames


@dataclass
class RecoveryReport:
    root: str
    ok: bool
    revision: int
    tx_count: int
    next_wal_seq: int
    anomalies_found: bool
    mode: str = "wal-only"  # "wal-only" | "base+wal"
    base_segment: str | None = None
    base_revision: int = 0
    accepted: list[dict[str, Any]] = field(default_factory=list)
    frame_anomalies: list[dict[str, Any]] = field(default_factory=list)
    ignored_frames: list[dict[str, Any]] = field(default_factory=list)
    covered_frames: list[dict[str, Any]] = field(default_factory=list)
    rejected_transactions: list[dict[str, Any]] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)
    gc: dict[str, Any] = field(default_factory=dict)
    snapshots_pinned: list[str] = field(default_factory=list)
    quarantine: str | None = None
    canonicalized_wal: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "root": self.root,
            "revision": self.revision,
            "tx_count": self.tx_count,
            "next_wal_seq": self.next_wal_seq,
            "anomalies_found": self.anomalies_found,
            "mode": self.mode,
            "base_segment": self.base_segment,
            "base_revision": self.base_revision,
            "accepted": self.accepted,
            "frame_anomalies": self.frame_anomalies,
            "ignored_frames": self.ignored_frames,
            "covered_frames": self.covered_frames,
            "rejected_transactions": self.rejected_transactions,
            "removed_files": self.removed_files,
            "gc": self.gc,
            "snapshots_pinned": self.snapshots_pinned,
            "quarantine": self.quarantine,
            "canonicalized_wal": self.canonicalized_wal,
        }


@dataclass
class RecoveryResult:
    report: RecoveryReport
    state: RepoState
    envelopes: list[dict[str, Any]] = field(default_factory=list)


def _load_snapshot_pins(paths: RepoPaths) -> tuple[list[str], set[str], list[dict[str, Any]]]:
    ids: list[str] = []
    pins: set[str] = set()
    invalid: list[dict[str, Any]] = []
    store = SnapshotStore(paths)
    for sid in store.list_snapshot_ids():
        try:
            manifest = store.load_manifest(sid)
            for p in manifest.get("packages", []):
                sha = p.get("sha256")
                if isinstance(sha, str):
                    pins.add(sha)
            ids.append(sid)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            invalid.append({"snapshot_id": sid, "error": str(exc)})
    return ids, pins, invalid


def _find_latest_base(paths: RepoPaths) -> tuple[Path, int, list[PackageRecord]] | None:
    """Return (path, base_rev, records) for the newest valid compacted base."""
    candidates = []
    for p in paths.index_dir.glob("seg-base-*.idx"):
        if not p.is_file():
            continue
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
            meta = json.loads(lines[0])
            if meta.get("type") != "base-meta":
                continue
            rev = int(meta["rev"])
            records = [
                PackageRecord.from_dict(json.loads(line)["record"])
                for line in lines[1:]
                if line.strip() and json.loads(line).get("type") == "package"
            ]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        candidates.append((rev, p.stat().st_mtime_ns, p, records))
    if not candidates:
        return None
    candidates.sort(key=lambda t: (t[0], t[1]))
    _rev, _mt, path, records = candidates[-1]
    return path, _rev, records


def recover_repo(
    root: str | Path,
    *,
    lock: RepoLock | None = None,
) -> RecoveryResult:
    paths = RepoPaths.create(root)
    owns_lock = lock is None
    if owns_lock:
        lock = RepoLock(paths).acquire()
    try:
        return _recover_locked(paths)
    finally:
        if owns_lock and lock is not None:
            lock.release()


def _recover_locked(paths: RepoPaths) -> RecoveryResult:
    root_str = str(paths.root)

    # 1) Scan the WAL image.
    original = paths.wal_file.read_bytes() if paths.wal_file.exists() else b""
    scan = scan_frames(original)
    frame_anomalies = [a.to_dict() for a in scan.anomalies]

    candidates: list[tuple[int, int, dict[str, Any]]] = []
    ignored: list[dict[str, Any]] = []
    for f in scan.frames:
        env = f.envelope
        kind = env.get("kind", "tx")
        committed = env.get("committed", False)
        if kind == "tx" and committed is True:
            try:
                rev = int(env.get("rev", 0))
            except (TypeError, ValueError):
                rev = 0
            candidates.append((rev, f.offset, env))
        else:
            ignored.append({
                "offset": f.offset, "kind": kind, "committed": committed,
                "txid": env.get("txid"), "rev": env.get("rev"),
            })
    candidates.sort(key=lambda t: (t[0], t[1]))

    snap_ids, pinned_shas, invalid_snaps = _load_snapshot_pins(paths)

    # 2) Anchor on a compacted base segment when one exists.
    base = _find_latest_base(paths)
    state = RepoState()
    base_segment_name: str | None = None
    base_rev = 0
    mode = "wal-only"
    covered: list[dict[str, Any]] = []
    if base is not None:
        base_path, base_rev, base_records = base
        mode = "base+wal"
        base_segment_name = base_path.name
        for rec in sorted(base_records, key=lambda r: r.coord):
            state.generations.setdefault(rec.coord, []).append(
                Generation(rec=rec, added_rev=base_rev, txid="base")
            )
        state.rev = base_rev
        for rev, offset, env in candidates:
            if rev <= base_rev:
                covered.append({"offset": offset, "rev": rev,
                                "txid": env.get("txid")})

    pending = [(rev, off, env) for rev, off, env in candidates
               if not (base is not None and rev <= base_rev)]

    # 3) Replay pending transactions with checksum + closure validation.
    package_store = PackageStore(paths)
    accepted_envs: list[dict[str, Any]] = []
    accepted_summaries: list[dict[str, Any]] = []
    rejected_tx: list[dict[str, Any]] = []
    seen_revs: set[int] = set()

    for rev, offset, env in pending:
        txid = str(env.get("txid") or f"rev-{rev}-off-{offset}")
        if rev in seen_revs:
            rejected_tx.append({"rev": rev, "txid": txid, "offset": offset,
                                "reason": "duplicate_revision",
                                "details": {"code": "DUPLICATE_REVISION"}})
            continue
        seen_revs.add(rev)

        try:
            publishes, withdraws = intents_from_envelope(env)
        except Exception as exc:
            rejected_tx.append({"rev": rev, "txid": txid, "offset": offset,
                                "reason": "malformed_envelope",
                                "details": {"error": str(exc)}})
            continue

        bad_packages: list[dict[str, Any]] = []
        for rec in publishes:
            ok, problem = package_store.verify(rec.sha256, rec.size)
            if not ok:
                bad_packages.append({"coordinate": coord_key(rec.coord),
                                      "sha256": rec.sha256, "size": rec.size,
                                      "problem": problem})
        if bad_packages:
            rejected_tx.append({
                "rev": rev, "txid": txid, "offset": offset,
                "reason": "package_checksum_failed",
                "details": {"code": "PACKAGE_CHECKSUM_FAILED", "packages": bad_packages},
            })
            continue

        try:
            plan = state.plan(publishes, withdraws, txid=txid)
        except BatchRejected as exc:
            rejected_tx.append({"rev": rev, "txid": txid, "offset": offset,
                                "reason": exc.details.get("code", "SEMANTIC_REJECTION"),
                                "details": exc.to_dict()})
            continue

        apply_rev = rev if rev > 0 else state.rev + 1
        fp = env.get("fp") or fingerprint_request(publishes, withdraws)
        state.apply(plan, rev=apply_rev, txid=txid, fingerprint=str(fp))
        accepted_envs.append(env)
        accepted_summaries.append({
            "rev": apply_rev, "txid": txid,
            "publishes": [coord_key(r.coord) for r in publishes],
            "withdraws": [coord_key(c) for c in withdraws],
            "package_count": len(publishes),
        })

    # 4) Canonical WAL = kept pending frames in replay order.
    canonical_bytes = b"".join(
        encode_envelope(seq, env) for seq, env in enumerate(accepted_envs, start=1)
    )
    canonicalized = original != canonical_bytes
    quarantine_name: str | None = None
    if canonicalized and original:
        qdir = paths.quarantine_dir
        qdir.mkdir(parents=True, exist_ok=True)
        qpath = qdir / "wal.log.original"
        if qpath.exists():
            i = 2
            while (qdir / f"wal.log.original.{i}").exists():
                i += 1
            qpath = qdir / f"wal.log.original.{i}"
        qpath.write_bytes(original)
        quarantine_name = str(qpath.relative_to(paths.root))
    atomic_write_bytes(paths.wal_file, canonical_bytes, tmp_prefix="wal.log.rebuild")

    # 5) Deterministic index handling.
    removed_files: list[str] = []
    index = IndexLog(paths)
    if mode == "wal-only":
        # Rebuild one sealed event segment from every accepted transaction and
        # drop all other index files (including half-written temp segments).
        rebuilt_records: list[dict[str, Any]] = []
        op_seq = 0
        for env in accepted_envs:
            for op in env.get("ops", []):
                op_seq += 1
                rebuilt_records.append({
                    "fmt": "artrepo-index/1", "type": "op", "seq": op_seq,
                    "rev": env.get("rev"), "txid": env.get("txid"), "op": op,
                })
        index.write_event_segment("seg-000001.idx", rebuilt_records)
        keep = {"seg-000001.idx"}
        for p in sorted(paths.index_dir.iterdir()):
            if p.is_file() and p.name not in keep:
                try:
                    p.unlink()
                    removed_files.append(str(p.relative_to(paths.root)))
                except FileNotFoundError:
                    pass
    else:
        # Base mode: keep the chosen base; remove obsolete bases, event segments
        # and the live segment (its post-base ops are canonicalised in the WAL).
        keep = {base_segment_name}
        for p in sorted(paths.index_dir.iterdir()):
            if p.is_file() and p.name not in keep:
                try:
                    p.unlink()
                    removed_files.append(str(p.relative_to(paths.root)))
                except FileNotFoundError:
                    pass

    removed_files.extend(clean_temp_files(paths))

    # 6) Pin-aware GC.
    referenced: set[str] = {g.rec.sha256 for g in state.active().values()}
    referenced |= pinned_shas
    gc = garbage_collect(paths, referenced, clean_tmp=True)
    removed_blobs = gc.pop("removed_blobs")
    removed_tmp = gc.pop("removed_tmp")
    for rel in removed_tmp:
        if rel not in removed_files:
            removed_files.append(rel)

    # 7) Pointers + deterministic report.  Revision == number of committed
    #    revisions represented (every commit advances the revision by one).
    atomic_write_json(paths.state_file,
                      {"rev": state.rev, "tx_count": state.rev,
                       "format": "artrepo-state/1", "mode": mode,
                       "base_segment": base_segment_name})

    anomalies_found = bool(
        frame_anomalies or rejected_tx or ignored or removed_files
        or (canonicalized and bool(original)) or invalid_snaps
    )
    report = RecoveryReport(
        root=root_str, ok=True, revision=state.rev,
        tx_count=state.rev,
        next_wal_seq=len(accepted_envs) + 1,
        anomalies_found=anomalies_found, mode=mode,
        base_segment=base_segment_name, base_revision=base_rev,
        accepted=accepted_summaries, frame_anomalies=frame_anomalies,
        ignored_frames=ignored, covered_frames=covered,
        rejected_transactions=rejected_tx,
        removed_files=sorted(set(removed_files)),
        gc={**gc, "removed_blobs": removed_blobs},
        snapshots_pinned=snap_ids, quarantine=quarantine_name,
        canonicalized_wal=canonicalized,
    )
    report_dict = report.to_dict()
    if invalid_snaps:
        report_dict["invalid_snapshots"] = invalid_snaps
    atomic_write_json(paths.report_file, report_dict)

    return RecoveryResult(report=report, state=state, envelopes=accepted_envs)


def load_report(root: str | Path) -> dict[str, Any] | None:
    p = RepoPaths(root).report_file
    if not p.exists():
        return None
    return read_json_safe(p)


def read_json_safe(p: Path) -> Any:
    from .storage import read_json

    return read_json(p)
