"""On-disk layout and low-level storage operations.

Layout under ``<root>``::

    wal/wal.log                 append-only binary WAL frames (one tx per frame)
    wal/quarantine/             original logs salvaged during anomaly recovery
    index/active.idx            live append-only JSONL index segment
    index/seg-000001.idx        sealed immutable event segments
    index/seg-base-<rev>-<n>.idx  compacted immutable base segment
    index/*.tmp                 compaction / rebuild residuals (cleaned by recovery)
    packages/<aa>/<sha256>      content-addressed package bodies
    packages/tmp/               staging bodies before atomic rename
    snapshots/<snap-id>/
        manifest.json           full pinned catalog at the snapshot revision
        meta.json               snapshot metadata
    meta/state.json             convenience pointer to current revision
    meta/repo.lock              process lock (flock)
    recovery/report.json        latest recovery report
"""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import INDEX_FORMAT, SNAPSHOT_FORMAT
from .model import PackageRecord, sha256_file, sha256_hex


# ---------------------------------------------------------------------------
# Paths and locking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RepoPaths:
    root: Path
    wal_dir: Path
    wal_file: Path
    quarantine_dir: Path
    index_dir: Path
    active_index: Path
    pkg_dir: Path
    blob_shard_root: Path
    pkg_tmp_dir: Path
    snap_dir: Path
    meta_dir: Path
    state_file: Path
    lock_file: Path
    recovery_dir: Path
    report_file: Path

    @classmethod
    def create(cls, root: str | Path) -> "RepoPaths":
        root = Path(root)
        wal_dir = root / "wal"
        index_dir = root / "index"
        pkg_dir = root / "packages"
        snap_dir = root / "snapshots"
        meta_dir = root / "meta"
        recovery_dir = root / "recovery"
        for d in (
            root,
            wal_dir,
            wal_dir / "quarantine",
            index_dir,
            pkg_dir,
            pkg_dir / "tmp",
            snap_dir,
            meta_dir,
            recovery_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        return cls(
            root=root,
            wal_dir=wal_dir,
            wal_file=wal_dir / "wal.log",
            quarantine_dir=wal_dir / "quarantine",
            index_dir=index_dir,
            active_index=index_dir / "active.idx",
            pkg_dir=pkg_dir,
            blob_shard_root=pkg_dir,
            pkg_tmp_dir=pkg_dir / "tmp",
            snap_dir=snap_dir,
            meta_dir=meta_dir,
            state_file=meta_dir / "state.json",
            lock_file=meta_dir / "repo.lock",
            recovery_dir=recovery_dir,
            report_file=recovery_dir / "report.json",
        )

    def blob_path(self, sha: str) -> Path:
        return self.blob_shard_root / sha[:2] / sha


class RepoLock:
    """Exclusive advisory lock guarding one repository root across processes."""

    def __init__(self, paths: RepoPaths):
        self.path = paths.lock_file
        self.fd: int | None = None

    def acquire(self) -> "RepoLock":
        self.fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o644)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def release(self) -> None:
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None

    def __enter__(self) -> "RepoLock":
        return self.acquire()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Atomic JSON / file helpers
# ---------------------------------------------------------------------------


def fsync_dir(path: str | Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: str | Path, data: bytes, *, tmp_prefix: str = ".tmp") -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f"{tmp_prefix}-{secrets.token_hex(8)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))
    fsync_dir(path.parent)
    return path


def atomic_write_json(path: str | Path, obj: Any) -> Path:
    data = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
    return atomic_write_bytes(path, data, tmp_prefix=f".{Path(path).name}.tmp")


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_bytes().decode("utf-8"))


# ---------------------------------------------------------------------------
# Package body store (content-addressed)
# ---------------------------------------------------------------------------


class PackageStore:
    def __init__(self, paths: RepoPaths):
        self.paths = paths

    def stage(self, body: bytes) -> Path:
        name = f"stage-{secrets.token_hex(12)}.part"
        tmp = self.paths.pkg_tmp_dir / name
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            view = memoryview(body)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        return tmp

    def commit_staged(self, staged: Path, sha: str) -> Path:
        final = self.paths.blob_path(sha)
        final.parent.mkdir(parents=True, exist_ok=True)
        os.replace(str(staged), str(final))
        fsync_dir(final.parent)
        return final

    def write_body(self, body: bytes) -> tuple[str, int, Path]:
        sha = sha256_hex(body)
        staged = self.stage(body)
        path = self.commit_staged(staged, sha)
        return sha, len(body), path

    def verify(self, sha: str, size: int) -> tuple[bool, str | None]:
        path = self.paths.blob_path(sha)
        if not path.exists():
            return False, "missing"
        try:
            st = path.stat()
            if st.st_size != size:
                return False, f"size mismatch: file={st.st_size} expected={size}"
            actual = sha256_file(path)
            if actual != sha:
                return False, f"sha256 mismatch: file={actual} expected={sha}"
        except OSError as exc:
            return False, f"unreadable: {exc}"
        return True, None

    def iter_blobs(self) -> Iterable[tuple[str, Path, int]]:
        root = self.paths.blob_shard_root
        if not root.exists():
            return
        for shard in sorted(root.iterdir()):
            if not shard.is_dir() or len(shard.name) != 2:
                continue
            for blob in sorted(shard.iterdir()):
                if blob.is_file() and len(blob.name) == 64:
                    yield blob.name, blob, blob.stat().st_size


# ---------------------------------------------------------------------------
# Index segments (append-only JSONL) and compaction
# ---------------------------------------------------------------------------


def _jsonl_line(record: dict[str, Any]) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


class IndexLog:
    SEGMENT_MAX_BYTES = 4 * 1024 * 1024  # rotate event segments at 4 MiB

    def __init__(self, paths: RepoPaths):
        self.paths = paths

    def append_ops(self, rev: int, txid: str, ops: list[dict[str, Any]]) -> list[str]:
        """Append one index record per transaction op to the active segment."""
        lines = b"".join(
            _jsonl_line(
                {
                    "fmt": INDEX_FORMAT,
                    "type": "op",
                    "seq": i + 1,
                    "rev": rev,
                    "txid": txid,
                    "op": op,
                }
            )
            for i, op in enumerate(ops)
        )
        p = self.paths.active_index
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            view = memoryview(lines)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        rotated: list[str] = []
        try:
            if p.stat().st_size >= self.SEGMENT_MAX_BYTES:
                rotated.append(self.rotate_active())
        except OSError:
            pass
        return rotated

    def next_segment_number(self) -> int:
        best = 0
        for p in self.paths.index_dir.glob("seg-*.idx"):
            # seg-000001.idx -> 1 ; seg-base-... is excluded by the prefix split.
            stem = p.stem
            parts = stem.split("-")
            if len(parts) == 2 and parts[0] == "seg" and parts[1].isdigit():
                best = max(best, int(parts[1]))
        return best + 1

    def rotate_active(self) -> str:
        n = self.next_segment_number()
        target = self.paths.index_dir / f"seg-{n:06d}.idx"
        os.replace(str(self.paths.active_index), str(target))
        fsync_dir(self.paths.index_dir)
        return target.name

    def write_event_segment(self, name: str, records: list[dict[str, Any]]) -> Path:
        """Atomically write a sealed event segment (used by recovery rebuild)."""
        target = self.paths.index_dir / name
        data = b"".join(_jsonl_line(r) for r in records)
        atomic_write_bytes(target, data, tmp_prefix=".segment")
        return target

    def compact(
        self,
        records: list[PackageRecord],
        rev: int,
        *,
        nonce: str | None = None,
        ledger: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Merge the index into one immutable base segment of the current catalog.

        All previous event segments, the active segment and older base segments
        are removed.  The WAL remains the durable transaction history until the
        caller checkpoints it; snapshots are self-contained manifests so index
        reclamation cannot break reads.

        When ``ledger`` is supplied (ordered adopted transactions, each with at
        least ``rev``/``txid``/``env``), the base also materialises the full
        idempotency ledger.  That ledger is what lets a restart/recovery answer a
        verbatim ``tx_id`` replay with the original receipt after the WAL has been
        checkpointed and withdrawn generations have been garbage-collected.
        """
        nonce = nonce or secrets.token_hex(4)
        name = f"seg-base-{rev:06d}-{nonce}.idx"
        target = self.paths.index_dir / name
        body: list[dict[str, Any]] = [
            {"fmt": INDEX_FORMAT, "type": "base-meta", "rev": rev,
             "created_at": _utc_now(), "package_count": len(records),
             "tx_count": len(ledger or [])}
        ]
        for rec in sorted(records, key=lambda r: r.coord):
            body.append({"fmt": INDEX_FORMAT, "type": "package",
                         "rev": rev, "record": rec.to_dict()})
        for entry in ledger or []:
            line = {"fmt": INDEX_FORMAT, "type": "tx",
                    "rev": entry.get("rev"), "txid": entry.get("txid"),
                    "fp": entry.get("fp", ""), "env": entry.get("env", {})}
            body.append(line)
        data = b"".join(_jsonl_line(r) for r in body)
        tmp = self.paths.index_dir / f"compact-{nonce}.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(target))
        fsync_dir(self.paths.index_dir)

        removed: list[str] = []
        for p in sorted(self.paths.index_dir.iterdir()):
            if p.is_file() and p.name != name:
                try:
                    p.unlink()
                    removed.append(p.name)
                except FileNotFoundError:
                    pass
        fsync_dir(self.paths.index_dir)
        return {
            "segment": name,
            "records": len(records) + 1,
            "bytes": target.stat().st_size,
            "removed_segments": removed,
        }

    def list_segments(self) -> list[dict[str, Any]]:
        out = []
        for p in sorted(self.paths.index_dir.iterdir()):
            if not p.is_file() or not p.name.endswith(".idx"):
                continue
            lines = 0
            try:
                with open(p, "rb") as fh:
                    for _ in fh:
                        lines += 1
            except OSError:
                pass
            kind = "base" if p.name.startswith("seg-base-") else (
                "active" if p.name == "active.idx" else "event"
            )
            out.append({"name": p.name, "kind": kind, "bytes": p.stat().st_size,
                        "records": lines})
        return out


# ---------------------------------------------------------------------------
# Snapshots (pinned, self-contained read views)
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class SnapshotStore:
    def __init__(self, paths: RepoPaths):
        self.paths = paths

    def create(
        self,
        snap_id: str,
        rev: int,
        records: list[PackageRecord],
        label: str = "",
    ) -> dict[str, Any]:
        d = self.paths.snap_dir / snap_id
        d.mkdir(parents=True, exist_ok=True)
        created_at = _utc_now()
        manifest = {
            "fmt": SNAPSHOT_FORMAT,
            "snapshot_id": snap_id,
            "revision": rev,
            "label": label or "",
            "created_at": created_at,
            "packages": [r.to_dict() for r in sorted(records, key=lambda r: r.coord)],
        }
        meta = {
            "snapshot_id": snap_id,
            "revision": rev,
            "label": label or "",
            "created_at": created_at,
            "package_count": len(records),
        }
        atomic_write_json(d / "manifest.json", manifest)
        atomic_write_json(d / "meta.json", meta)
        return manifest

    def manifest_path(self, snap_id: str) -> Path:
        # Guard against path traversal via snapshot id.
        if "/" in snap_id or ".." in snap_id or not snap_id.startswith("snap-"):
            raise FileNotFoundError(snap_id)
        return self.paths.snap_dir / snap_id / "manifest.json"

    def load_manifest(self, snap_id: str) -> dict[str, Any]:
        p = self.manifest_path(snap_id)
        if not p.exists():
            raise FileNotFoundError(snap_id)
        return read_json(p)

    def list_snapshot_ids(self) -> list[str]:
        if not self.paths.snap_dir.exists():
            return []
        out = []
        for d in sorted(self.paths.snap_dir.iterdir()):
            if d.is_dir() and (d / "manifest.json").exists():
                out.append(d.name)
        return out

    def delete(self, snap_id: str) -> bool:
        d = self.paths.snap_dir / snap_id
        if not d.is_dir():
            return False
        shutil.rmtree(d)
        return True


# ---------------------------------------------------------------------------
# Garbage collection
# ---------------------------------------------------------------------------


def garbage_collect(
    paths: RepoPaths,
    referenced_shas: set[str],
    *,
    clean_tmp: bool = True,
) -> dict[str, Any]:
    """Delete content blobs not reachable from the current set or open snapshots.

    Also removes staging leftovers in packages/tmp.  Callers must hold the
    engine lock so no blob is staged concurrently.
    """
    store = PackageStore(paths)
    removed_blobs: list[dict[str, Any]] = []
    bytes_reclaimed = 0
    kept = 0
    for sha, blob, size in store.iter_blobs():
        if sha in referenced_shas:
            kept += 1
            continue
        try:
            blob.unlink()
            removed_blobs.append({"sha256": sha, "size": size,
                                  "path": str(blob.relative_to(paths.root))})
            bytes_reclaimed += size
        except FileNotFoundError:
            pass
        # Remove now-empty shard directory.
        try:
            blob.parent.rmdir()
        except OSError:
            pass

    removed_tmp: list[str] = []
    if clean_tmp and paths.pkg_tmp_dir.exists():
        for p in sorted(paths.pkg_tmp_dir.iterdir()):
            try:
                if p.is_file() or p.is_symlink():
                    size = p.stat().st_size
                    p.unlink()
                    removed_tmp.append(str(p.relative_to(paths.root)))
                    bytes_reclaimed += size
                elif p.is_dir():
                    shutil.rmtree(p)
                    removed_tmp.append(str(p.relative_to(paths.root)))
            except FileNotFoundError:
                pass

    return {
        "kept_blobs": kept,
        "removed_blobs": removed_blobs,
        "removed_tmp": removed_tmp,
        "bytes_reclaimed": bytes_reclaimed,
    }


def _is_temp_residual(name: str) -> bool:
    """Recognise every atomic-write / compaction / staging leftover naming."""
    if name.endswith(".tmp"):
        return True
    if ".tmp-" in name:  # atomic_write_bytes tmp names: ``<prefix>.tmp-<hex>``
        return True
    if name.startswith(".segment-"):  # write_event_segment atomic temp
        return True
    if name.startswith("wal.log.rebuild-") or name.startswith("wal.checkpoint-"):
        return True
    if name.startswith("stage-") and name.endswith(".part"):
        return True
    return False


def clean_temp_files(paths: RepoPaths) -> list[str]:
    """Remove *.tmp / hidden atomic-write leftovers across the repo (recovery)."""
    removed: list[str] = []
    targets = [paths.wal_dir, paths.index_dir, paths.meta_dir, paths.snap_dir,
               paths.pkg_dir]
    for base in targets:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            try:
                if p.is_file() and _is_temp_residual(p.name):
                    p.unlink()
                    removed.append(str(p.relative_to(paths.root)))
            except FileNotFoundError:
                pass
    return removed
