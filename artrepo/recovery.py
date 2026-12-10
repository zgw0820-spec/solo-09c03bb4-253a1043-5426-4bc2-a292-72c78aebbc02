"""Crash / anomaly recovery with a compacted-base + WAL protocol.

Recovery inputs under a repository root:

* ``wal/wal.log`` -- append-only binary frames (one committed tx per frame),
  possibly containing interleaved uncommitted transactions, shuffled frames or
  half-written/truncated/corrupt frames in anomaly samples;
* ``index/seg-base-<rev>-<nonce>.idx`` -- an immutable compacted base segment
  materialising the active catalog at a checkpoint revision (written by
  compaction).  Newer bases additionally carry a ``type:"tx"`` idempotency
  ledger so ``tx_id`` replay receipts survive WAL checkpointing; older bases
  contain only ``base-meta`` + ``package`` lines and keep the legacy path;
* ``index/seg-*.idx`` / ``active.idx`` -- derived event index segments;
* ``packages/<aa>/<sha>`` -- content-addressed bodies with checksum names;
* ``snapshots/<id>/manifest.json`` -- self-contained read views.

Recovery rules (deterministic, repeatable):

1. Magic-anchored WAL scan with resynchronisation; collect intact CRC-valid
   committed transaction frames; record every framing anomaly.
2. Every compacted base is validated *as a checkpoint*: JSONL structural
   integrity, meta revision/count, valid package records, a closed dependency
   graph, and SHA-256/size integrity of every referenced blob.  A new-format
   ledger is replayed metadata-only and must reproduce the package section.
   Bad base segments are deleted; recovery anchors on the newest intact base
   and replays WAL frames newer than its revision.  With no intact base it
   starts empty and replays every committed frame in (rev, offset) order.
3. For each replayed transaction: verify all referenced package blobs
   (existence/size/SHA-256), then run the same atomic closure validator used
   at commit.  Only transactions that are complete, checksum-valid and
   semantically applicable are kept; excluded transactions are never recorded
   as committed.
4. Snapshot manifests are validated against the recovered revision ceiling,
   the reconstructed catalog at their revision, closure and blob integrity.
   Valid historical snapshots (and the old packages they pin) are preserved;
   corrupt / over-revision / catalog-mismatched / package-damaged snapshots
   are removed together with their unreferenced bad blobs.
5. Canonicalise the WAL to exactly the kept frames (byte-stable encoding),
   rebuild/keep the index deterministically, sweep temp residuals and
   garbage-collect blobs unreachable from the recovered active set or from
   *valid* snapshot manifests.
6. Write ``meta/state.json`` and ``recovery/report.json``.  Running recovery
   again on the repaired root reproduces revision, catalog, snapshots,
   idempotency records and package bytes with zero anomalies.
"""
from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import BatchRejected, Coord, PackageRecord, coord_key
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
    invalid_snapshots: list[dict[str, Any]] = field(default_factory=list)
    invalid_base_segments: list[dict[str, Any]] = field(default_factory=list)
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
            "invalid_snapshots": self.invalid_snapshots,
            "invalid_base_segments": self.invalid_base_segments,
            "quarantine": self.quarantine,
            "canonicalized_wal": self.canonicalized_wal,
        }


@dataclass
class RecoveryResult:
    report: RecoveryReport
    state: RepoState
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    # Ordered adopted-transaction ledger entries (base checkpoint ledger plus
    # newly replayed accepted frames).  Each: {rev, txid, fp, env}.
    committed: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Base segment discovery and strict validation
# ---------------------------------------------------------------------------


@dataclass
class BaseInfo:
    path: Path
    rev: int
    mtime_ns: int
    records: list[PackageRecord]
    ledger: list[dict[str, Any]]
    catalogs_at: dict[int, dict[Coord, PackageRecord]]
    ok: bool
    problems: list[dict[str, Any]]


def _discover_base_paths(paths: RepoPaths) -> list[Path]:
    if not paths.index_dir.exists():
        return []
    return sorted(p for p in paths.index_dir.glob("seg-base-*.idx") if p.is_file())


def _load_base(path: Path, store: PackageStore) -> BaseInfo:
    """Parse and fully validate one compacted base segment.

    A base is intact only when its JSONL is structurally sound, its meta agrees
    with the package lines, its catalog is closure-closed, every blob verifies,
    and -- for new-format bases -- the transaction ledger replays to exactly the
    materialised catalog.  Any failure makes the base ineligible as an anchor.
    """
    try:
        st = path.stat()
        raw = path.read_bytes()
        mtime_ns = st.st_mtime_ns
    except OSError as exc:
        return BaseInfo(path, 0, 0, [], [], {}, False,
                        [{"code": "base_unreadable", "error": str(exc)}])

    problems: list[dict[str, Any]] = []
    if not raw.strip():
        return BaseInfo(path, 0, mtime_ns, [], [], {}, False,
                        [{"code": "base_empty"}])

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        problems.append({"code": "base_bad_encoding", "error": str(exc)})
        text = None

    objs: list[tuple[int, dict[str, Any]]] = []
    if text is not None:
        for lineno, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                problems.append({"code": "base_bad_json", "line": lineno,
                                 "error": exc.msg, "offset": exc.pos})
                continue
            if not isinstance(obj, dict):
                problems.append({"code": "base_line_not_object", "line": lineno})
                continue
            objs.append((lineno, obj))

    meta_obj: dict[str, Any] | None = None
    for _lineno, obj in objs:
        if obj.get("type") == "base-meta":
            meta_obj = obj
            break
    if meta_obj is None:
        problems.append({"code": "base_meta_missing"})
        return BaseInfo(path, 0, mtime_ns, [], [], {}, False, problems)

    rev = meta_obj.get("rev")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 0:
        problems.append({"code": "base_bad_revision", "value": rev})
        rev = 0

    package_objs = [o for _l, o in objs if o.get("type") == "package"]
    tx_objs = [o for _l, o in objs if o.get("type") == "tx"]

    records: list[PackageRecord] = []
    seen_coords: set[Coord] = set()
    for obj in package_objs:
        try:
            rec = PackageRecord.from_dict(obj.get("record"))
        except Exception as exc:  # malformed record / bad coordinate / sha
            problems.append({"code": "base_bad_package", "error": str(exc)})
            continue
        if rec.coord in seen_coords:
            problems.append({"code": "base_duplicate_coordinate",
                             "coordinate": coord_key(rec.coord)})
        seen_coords.add(rec.coord)
        records.append(rec)

    declared_count = meta_obj.get("package_count")
    if (isinstance(declared_count, int) and not isinstance(declared_count, bool)
            and declared_count != len(records)):
        problems.append({"code": "base_package_count_mismatch",
                         "declared": declared_count, "actual": len(records)})

    # The materialised catalog is the post-commit valid set: exact deps close.
    graph = {r.coord: r for r in records}
    for rec in records:
        for dep in rec.deps:
            if dep.coord() not in graph:
                problems.append({
                    "code": "base_dependency_unclosed",
                    "package": coord_key(rec.coord),
                    "missing": coord_key(dep.coord()),
                })

    # Every associated package body must exist and match name/size/checksum.
    for rec in records:
        ok, problem = store.verify(rec.sha256, rec.size)
        if not ok:
            problems.append({
                "code": "base_package_damaged",
                "coordinate": coord_key(rec.coord),
                "sha256": rec.sha256, "size": rec.size, "problem": problem,
            })

    # New-format idempotency ledger.
    ledger: list[dict[str, Any]] = []
    seen_rev: set[int] = set()
    seen_tx: set[str] = set()
    for obj in tx_objs:
        try:
            trev = obj.get("rev")
            if not isinstance(trev, int) or isinstance(trev, bool) or trev <= 0:
                raise ValueError(f"bad ledger revision: {trev!r}")
            txid = str(obj.get("txid") or "")
            env = obj.get("env")
            if not isinstance(env, dict):
                raise ValueError("ledger entry is missing an env object")
            intents_from_envelope(env)  # validates ops / records
            fp = str(obj.get("fp") or env.get("fp") or "")
        except Exception as exc:
            problems.append({"code": "base_ledger_bad", "error": str(exc)})
            continue
        if trev in seen_rev:
            problems.append({"code": "base_ledger_duplicate_rev", "rev": trev})
        if txid and txid in seen_tx:
            problems.append({"code": "base_ledger_duplicate_txid", "txid": txid})
        seen_rev.add(trev)
        if txid:
            seen_tx.add(txid)
        ledger.append({"rev": trev, "txid": txid, "fp": fp, "env": env})

    catalogs_at: dict[int, dict[Coord, PackageRecord]] = {
        rev: dict(graph),
    }
    if ledger:
        hist = RepoState()
        replay_failed = False
        for entry in sorted(ledger, key=lambda e: (e["rev"], e["txid"])):
            try:
                pubs, wds = intents_from_envelope(entry["env"])
                plan = hist.plan(pubs, wds, txid=entry["txid"],
                                 fingerprint=entry["fp"])
                hist.apply(plan, rev=entry["rev"], txid=entry["txid"],
                           fingerprint=entry["fp"])
                catalogs_at[entry["rev"]] = {
                    c: g.rec for c, g in hist.active().items()
                }
            except BatchRejected as exc:
                replay_failed = True
                problems.append({
                    "code": "base_ledger_replay_rejected",
                    "rev": entry["rev"], "txid": entry["txid"],
                    "reason": exc.details.get("code", "SEMANTIC_REJECTION"),
                    "details": exc.to_dict(),
                })
            except Exception as exc:  # noqa: BLE001 - malformed ledger metadata
                replay_failed = True
                problems.append({
                    "code": "base_ledger_replay_error",
                    "rev": entry["rev"], "txid": entry["txid"],
                    "error": str(exc),
                })
        if not replay_failed:
            final = {c: g.rec for c, g in hist.active().items()}
            if hist.rev != rev:
                problems.append({"code": "base_revision_mismatch",
                                 "meta_rev": rev, "ledger_rev": hist.rev})
            if set(final) != set(graph):
                problems.append({
                    "code": "base_catalog_mismatch",
                    "missing": sorted(coord_key(c) for c in graph.keys() - final.keys()),
                    "extra": sorted(coord_key(c) for c in final.keys() - graph.keys()),
                })
            else:
                changed = [
                    coord_key(c) for c, er in graph.items()
                    if final[c].sha256 != er.sha256
                    or final[c].size != er.size
                    or sorted(d.coord() for d in final[c].deps)
                    != sorted(d.coord() for d in er.deps)
                ]
                if changed:
                    problems.append({"code": "base_catalog_mismatch",
                                     "changed": sorted(changed)})

    return BaseInfo(
        path=path, rev=rev, mtime_ns=mtime_ns, records=records,
        ledger=sorted(ledger, key=lambda e: e["rev"]),
        catalogs_at=catalogs_at, ok=not problems, problems=problems,
    )


# ---------------------------------------------------------------------------
# Snapshot validation / reconciliation
# ---------------------------------------------------------------------------


def _find_latest_base(
    paths: RepoPaths,
) -> tuple[Path, int, list[PackageRecord]] | None:
    """Backward-compatible helper: newest *intact* base as (path, rev, records).

    The recovery flow itself uses :func:`_load_base` for the full validation and
    fallback policy; this wrapper keeps the historical helper signature for any
    external callers.
    """
    store = PackageStore(paths)
    infos = [_load_base(p, store) for p in _discover_base_paths(paths)]
    valid = [b for b in infos if b.ok]
    if not valid:
        return None
    chosen = max(valid, key=lambda b: (b.rev, b.mtime_ns, b.path.name))
    return chosen.path, chosen.rev, chosen.records


def _snapshot_problem(
    sid: str,
    manifest: Any,
    store: PackageStore,
    state_rev: int,
    catalogs_at: dict[int, dict[Coord, PackageRecord]],
) -> dict[str, Any] | None:
    """Return a structured anomaly if the snapshot must be purged, else None."""
    if not isinstance(manifest, dict):
        return {"reason": "manifest_invalid", "error": "manifest is not a JSON object"}

    msid = manifest.get("snapshot_id")
    if msid is not None and msid != sid:
        return {"reason": "snapshot_identity_mismatch",
                "details": {"dir": sid, "manifest_snapshot_id": msid}}

    rev = manifest.get("revision")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 0:
        return {"reason": "snapshot_revision_invalid", "details": {"revision": rev}}
    if rev > state_rev:
        return {
            "reason": "snapshot_revision_beyond_recovery",
            "details": {"snapshot_revision": rev, "recovered_revision": state_rev},
        }

    raw_packages = manifest.get("packages")
    if not isinstance(raw_packages, list):
        return {"reason": "snapshot_packages_invalid",
                "details": {"field": "packages"}}

    records: list[PackageRecord] = []
    for item in raw_packages:
        try:
            records.append(PackageRecord.from_dict(item))
        except Exception as exc:  # noqa: BLE001
            return {"reason": "snapshot_manifest_invalid", "error": str(exc)}

    graph = {r.coord: r for r in records}
    for rec in records:
        for dep in rec.deps:
            if dep.coord() not in graph:
                return {
                    "reason": "snapshot_closure_unclosed",
                    "details": {"package": coord_key(rec.coord),
                                "missing": coord_key(dep.coord())},
                }

    bad_packages: list[dict[str, Any]] = []
    for rec in records:
        ok, problem = store.verify(rec.sha256, rec.size)
        if not ok:
            bad_packages.append({
                "coordinate": coord_key(rec.coord), "sha256": rec.sha256,
                "size": rec.size, "problem": problem,
            })
    if bad_packages:
        return {"reason": "snapshot_package_damaged",
                "details": {"code": "SNAPSHOT_PACKAGE_DAMAGED",
                            "packages": bad_packages}}

    # Reconcile against the committed catalog at this revision when history is
    # reconstructable from the checkpoint ledger / replayed WAL.
    expected = catalogs_at.get(rev)
    if expected is not None:
        if set(expected) != set(graph):
            return {
                "reason": "snapshot_catalog_mismatch",
                "details": {
                    "revision": rev,
                    "missing_in_manifest": sorted(
                        coord_key(c) for c in expected.keys() - graph.keys()),
                    "extra_in_manifest": sorted(
                        coord_key(c) for c in graph.keys() - expected.keys()),
                },
            }
        changed = [
            coord_key(c) for c, er in expected.items()
            if graph[c].sha256 != er.sha256
            or graph[c].size != er.size
            or sorted(d.coord() for d in graph[c].deps)
            != sorted(d.coord() for d in er.deps)
        ]
        if changed:
            return {"reason": "snapshot_catalog_mismatch",
                    "details": {"revision": rev, "changed": sorted(changed)}}

    return None


def _validate_snapshots(
    paths: RepoPaths,
    store: PackageStore,
    state_rev: int,
    catalogs_at: dict[int, dict[Coord, PackageRecord]],
    removed_files: list[str],
) -> tuple[list[str], set[str], list[dict[str, Any]]]:
    """Partition on-disk snapshots into valid (pinned) and anomalous (purged)."""
    valid_ids: list[str] = []
    pins: set[str] = set()
    invalid: list[dict[str, Any]] = []
    snap_store = SnapshotStore(paths)

    # Snapshot directories without a manifest are residuals (a snapshot is only
    # ever created atomically with manifest.json); clear them so a repeat
    # recovery cannot keep reporting the same anomaly.
    if paths.snap_dir.exists():
        for d in sorted(p for p in paths.snap_dir.iterdir() if p.is_dir()):
            if not (d / "manifest.json").exists():
                sid = d.name
                invalid.append({"snapshot_id": sid, "reason": "manifest_missing"})
                shutil.rmtree(d, ignore_errors=True)
                removed_files.append(str(d.relative_to(paths.root)))

    for sid in snap_store.list_snapshot_ids():
        snap_dir = paths.snap_dir / sid
        manifest_path = snap_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            problem = {"reason": "manifest_corrupt", "error": str(exc)}
            invalid.append({"snapshot_id": sid, **problem})
            shutil.rmtree(snap_dir, ignore_errors=True)
            removed_files.append(str(snap_dir.relative_to(paths.root)))
            continue

        problem = _snapshot_problem(sid, manifest, store, state_rev, catalogs_at)
        if problem is not None:
            invalid.append({"snapshot_id": sid, **problem})
            shutil.rmtree(snap_dir, ignore_errors=True)
            removed_files.append(str(snap_dir.relative_to(paths.root)))
            continue

        valid_ids.append(sid)
        for pkg in manifest.get("packages", []):
            sha = pkg.get("sha256") if isinstance(pkg, dict) else None
            if isinstance(sha, str):
                pins.add(sha)

    return valid_ids, pins, invalid


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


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

    package_store = PackageStore(paths)

    # 2) Validate every base segment; purge bad ones; anchor on the newest
    #    intact base (legacy bases without a ledger follow the old path).
    base_infos = [_load_base(p, package_store) for p in _discover_base_paths(paths)]
    invalid_bases = [b for b in base_infos if not b.ok]
    valid_bases = [b for b in base_infos if b.ok]

    removed_files: list[str] = []
    invalid_base_report: list[dict[str, Any]] = []
    for info in invalid_bases:
        invalid_base_report.append({
            "segment": info.path.name, "rev": info.rev, "problems": info.problems,
        })
        try:
            info.path.unlink()
            removed_files.append(str(info.path.relative_to(paths.root)))
        except FileNotFoundError:
            pass

    chosen: BaseInfo | None = (
        max(valid_bases, key=lambda b: (b.rev, b.mtime_ns, b.path.name))
        if valid_bases else None
    )

    state = RepoState()
    base_segment_name: str | None = None
    base_rev = 0
    mode = "wal-only"
    covered: list[dict[str, Any]] = []
    catalogs_at: dict[int, dict[Coord, PackageRecord]] = {}
    committed: list[dict[str, Any]] = []

    if chosen is not None:
        mode = "base+wal"
        base_segment_name = chosen.path.name
        base_rev = chosen.rev
        for rec in sorted(chosen.records, key=lambda r: r.coord):
            state.generations.setdefault(rec.coord, []).append(
                Generation(rec=rec, added_rev=base_rev, txid="base")
            )
        state.rev = base_rev
        catalogs_at.update(chosen.catalogs_at)

        # Restore the checkpointed idempotency ledger (tx_id -> revision/fp/env)
        # so verbatim retries keep returning the original receipt even though
        # the WAL was checkpointed and old generations may have been GC'd.
        for entry in chosen.ledger:
            txid = entry["txid"]
            state.txids[txid] = entry["rev"]
            if entry["fp"]:
                state.tx_fingerprints[txid] = entry["fp"]
            committed.append({"rev": entry["rev"], "txid": txid,
                              "fp": entry["fp"], "env": entry["env"]})

        for rev, offset, env in candidates:
            if rev <= base_rev:
                covered.append({"offset": offset, "rev": rev,
                                "txid": env.get("txid")})

    pending = [
        (rev, offset, env) for rev, offset, env in candidates
        if chosen is None or rev > base_rev
    ]

    # 3) Replay pending transactions with checksum + closure validation.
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
        except Exception as exc:  # noqa: BLE001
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
        committed.append({"rev": apply_rev, "txid": txid,
                          "fp": str(fp), "env": env})
        catalogs_at[apply_rev] = {c: g.rec for c, g in state.active().items()}
        accepted_summaries.append({
            "rev": apply_rev, "txid": txid,
            "publishes": [coord_key(r.coord) for r in publishes],
            "withdraws": [coord_key(c) for c in withdraws],
            "package_count": len(publishes),
        })

    # 4) Validate snapshots against the recovered history; purge anomalous
    #    ones and collect pins only from intact manifests.
    snap_ids, pinned_shas, invalid_snaps = _validate_snapshots(
        paths, package_store, state.rev, catalogs_at, removed_files,
    )

    # 5) Canonical WAL = kept pending frames in replay order.  Base-covered
    #    frames are already represented by the anchor (catalog + ledger).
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

    # 6) Deterministic index handling.
    index = IndexLog(paths)
    if mode == "wal-only":
        # Rebuild one sealed event segment from every accepted transaction and
        # drop all other index files (including half-written temp segments and
        # any base segment that failed validation).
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
        # Base mode: keep the chosen intact base; remove obsolete bases, event
        # segments and the live segment (post-base ops are canonicalised WAL).
        keep = {base_segment_name}
        for p in sorted(paths.index_dir.iterdir()):
            if p.is_file() and p.name not in keep:
                try:
                    p.unlink()
                    removed_files.append(str(p.relative_to(paths.root)))
                except FileNotFoundError:
                    pass

    removed_files.extend(clean_temp_files(paths))

    # 7) Pin-aware GC: current active set plus shas pinned by *valid* snapshots.
    referenced: set[str] = {g.rec.sha256 for g in state.active().values()}
    referenced |= pinned_shas
    gc = garbage_collect(paths, referenced, clean_tmp=True)
    removed_blobs = gc.pop("removed_blobs")
    removed_tmp = gc.pop("removed_tmp")
    for rel in removed_tmp:
        if rel not in removed_files:
            removed_files.append(rel)

    # 8) Pointers + deterministic report.  Revision == the latest adopted
    #    revision represented after replay.
    atomic_write_json(paths.state_file,
                      {"rev": state.rev, "tx_count": state.rev,
                       "format": "artrepo-state/1", "mode": mode,
                       "base_segment": base_segment_name})

    anomalies_found = bool(
        frame_anomalies or rejected_tx or removed_files
        or (canonicalized and bool(original))
        or invalid_snaps or invalid_base_report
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
        snapshots_pinned=snap_ids,
        invalid_snapshots=invalid_snaps,
        invalid_base_segments=invalid_base_report,
        quarantine=quarantine_name,
        canonicalized_wal=canonicalized,
    )
    atomic_write_json(paths.report_file, report.to_dict())

    return RecoveryResult(report=report, state=state,
                          envelopes=accepted_envs, committed=committed)


def load_report(root: str | Path) -> dict[str, Any] | None:
    p = RepoPaths(root).report_file
    if not p.exists():
        return None
    return read_json_safe(p)


def read_json_safe(p: Path) -> Any:
    from .storage import read_json

    return read_json(p)
