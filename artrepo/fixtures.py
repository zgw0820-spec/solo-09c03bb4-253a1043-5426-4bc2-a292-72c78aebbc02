"""Deterministic generator for repeatable anomaly recovery samples.

The generated root contains, in a single sample:

* six well-formed committed transactions (T1..T6) whose WAL frames are written
  in shuffled file order (out-of-order revisions);
* uncommitted / interleaved transactions (valid frames with committed=false and
  a byte-interleaved pair of split frames);
* a bad-CRC frame, a mid-stream half frame and a tail-truncated frame;
* one committed transaction whose package blob is corrupt (checksum failure) and
  a later transaction depending on it (cascade semantic rejection);
* orphan/staged package bytes;
* stale compaction temp segments and a stale meta/state.json.

All bytes are fixed (no randomness), so the sample is reproducible.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .model import Dep, PackageRecord, coord_key, sha256_hex
from .state import fingerprint_request
from .storage import RepoPaths, atomic_write_json
from .wal import encode_envelope


# Fixed payloads (deliberately small but distinct).
BASE_BODY = b"BASE-PACKAGE-BODY-v1.0.0\n" * 12
UTIL_BODY = b"UTIL-PACKAGE-BODY-v1.0.0-dep-base\n" * 12
APP_BODY = b"APP-PACKAGE-BODY-v1.0.0-dep-util-base\n" * 16
TOOL_BODY = b"TOOL-PACKAGE-BODY-v2.0.0-no-deps\n" * 12
BROKEN_GOOD_BODY = b"BROKEN-PACKAGE-GOOD-CONTENT-v1.0.0\n" * 12
BROKEN_ON_DISK = b"CORRUPT-HALF-WRITTEN-PACKAGE-BYTES-" * 37
DOWN_BODY = b"DOWNSTREAM-PACKAGE-BODY-dep-broken\n" * 12
GHOST_BODY = b"GHOST-UNCOMMITTED-STAGED-BODY\n" * 12
ORPHAN_BODY = b"ORPHAN-NO-TRANSACTION-REFERENCE\n" * 8
TRAILER_BODY = b"TRAILER-MID-FRAME-BODY\n" * 8
TAIL_BODY = b"TAIL-TRUNC-FRAME-BODY\n" * 8
GHOST_A_BODY = b"GHOST-A-INTERLEAVED-BODY\n" * 6
GHOST_B_BODY = b"GHOST-B-INTERLEAVED-BODY\n" * 6
CRC_BAD_BODY = b"CRC-BAD-FRAME-BODY\n" * 6


def _rec(name: str, version: str, deps: list[tuple[str, str]], body: bytes) -> PackageRecord:
    return PackageRecord(
        name=name,
        version=version,
        deps=tuple(Dep(n, v) for n, v in deps),
        sha256=sha256_hex(body),
        size=len(body),
    )


def _publish_op(rec: PackageRecord) -> dict[str, Any]:
    return {"op": "publish", **rec.to_dict()}


def _env(txid: str, rev: int, ops: list[dict[str, Any]], ts: int | None = None,
         committed: bool = True, kind: str = "tx", fp_records: list[PackageRecord] | None = None,
         fp_withdraws: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    if ts is None:
        ts = 1700000000 + rev
    env: dict[str, Any] = {
        "fmt": "artrepo-wal/1",
        "kind": kind,
        "committed": committed,
        "txid": txid,
        "rev": rev,
        "ts": ts,
        "ops": ops,
    }
    if fp_records is not None:
        env["fp"] = fingerprint_request(fp_records, fp_withdraws or [])
    return env


def _write_blob(root: Path, sha: str, body: bytes) -> Path:
    p = root / "packages" / sha[:2] / sha
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(body)
    return p


def build_anomaly_sample(out: str | Path) -> dict[str, Any]:
    root = Path(out)
    paths = RepoPaths.create(root)

    # ---- canonical good transactions -------------------------------------
    base = _rec("base", "1.0.0", [], BASE_BODY)
    util = _rec("util", "1.0.0", [("base", "1.0.0")], UTIL_BODY)
    app = _rec("app", "1.0.0", [("util", "1.0.0"), ("base", "1.0.0")], APP_BODY)
    tool = _rec("tool", "2.0.0", [], TOOL_BODY)
    broken = _rec("broken", "1.0.0", [], BROKEN_GOOD_BODY)
    downstream = _rec("downstream", "1.0.0", [("broken", "1.0.0")], DOWN_BODY)

    t1 = _env("tx-base-1", 1, [_publish_op(base)], fp_records=[base])
    t2 = _env("tx-util-2", 2, [_publish_op(util)], fp_records=[util])
    t3 = _env("tx-app-3", 3, [_publish_op(app)], fp_records=[app])
    t4 = _env("tx-tool-4", 4, [_publish_op(tool)], fp_records=[tool])
    t5 = _env("tx-broken-5", 5, [_publish_op(broken)], fp_records=[broken])
    t6 = _env("tx-downstream-6", 6, [_publish_op(downstream)], fp_records=[downstream])

    # ---- uncommitted / interleaved ghosts --------------------------------
    ghost = _rec("ghostpkg", "1.0.0", [], GHOST_BODY)
    u1 = _env("ghost-uncommitted-1", 70, [_publish_op(ghost)],
              committed=False, fp_records=[ghost])
    u2 = _env("ghost-begin-2", 71, [], committed=False, kind="begin")

    ghost_a = _rec("gha", "1.0.0", [], GHOST_A_BODY)
    ghost_b = _rec("ghb", "1.0.0", [], GHOST_B_BODY)
    ga = _env("ghost-interleave-a", 73, [_publish_op(ghost_a)], committed=False)
    gb = _env("ghost-interleave-b", 74, [_publish_op(ghost_b)], committed=False)

    crc_bad_rec = _rec("crcbad", "1.0.0", [], CRC_BAD_BODY)
    crc_bad_env = _env("tx-crc-corrupt-72", 72, [_publish_op(crc_bad_rec)])

    trailer = _rec("trailer", "1.0.0", [], TRAILER_BODY)
    trailer_mid = _env("tx-trailer-mid-75", 75, [_publish_op(trailer)])
    tail_pkg = _rec("tailpkg", "1.0.0", [], TAIL_BODY)
    tail_trunc = _env("tx-tail-trunc-76", 76, [_publish_op(tail_pkg)])

    # ---- assemble the chaotic WAL byte stream -----------------------------
    f_t3 = encode_envelope(30, t3)
    f_u1 = encode_envelope(700, u1)
    f_t1 = encode_envelope(10, t1)
    f_t5 = encode_envelope(50, t5)
    f_t2 = encode_envelope(20, t2)
    f_t6 = encode_envelope(60, t6)
    f_t4 = encode_envelope(40, t4)
    f_u2 = encode_envelope(710, u2)

    f_crc_bad = bytearray(encode_envelope(900, crc_bad_env))
    # Flip a payload byte -> CRC mismatch (and likely invalid JSON).
    f_crc_bad[24 + 3] ^= 0xFF
    f_crc_bad = bytes(f_crc_bad)

    f_ga = encode_envelope(901, ga)
    f_gb = encode_envelope(902, gb)
    k = 20  # split inside the fixed header region
    interleaved = f_ga[:k] + f_gb[:k] + f_ga[k:] + f_gb[k:]

    f_tm = encode_envelope(903, trailer_mid)
    mid_half = f_tm[: len(f_tm) // 2]

    f_tt = encode_envelope(904, tail_trunc)
    tail_cut = f_tt[:40]  # header complete, payload truncated -> tail frame

    stream = b"".join([
        b"\x00\x01\x02GARBAGE-PREFIX-WITH-NO-MAGIC-BYTES\n",
        f_t3,            # good frame for rev 3, appearing first (out of order)
        f_u1,            # valid-CRC but uncommitted
        f_t1,            # rev 1
        f_crc_bad,       # bad CRC frame
        f_t5,            # rev 5, package on disk is corrupt
        interleaved,     # byte-interleaved uncommitted pair
        f_t2,            # rev 2
        f_t6,            # rev 6, depends on rejected broken
        mid_half,        # half frame mid-stream
        f_t4,            # rev 4
        f_u2,            # begin marker (not a committed tx)
        tail_cut,        # half-written truncated tail frame
    ])
    paths.wal_file.write_bytes(stream)

    # ---- index segment residuals -----------------------------------------
    (paths.index_dir / "seg-000001.idx").write_text(
        json.dumps({"fmt": "artrepo-index/1", "type": "op", "rev": 0,
                    "op": {"op": "publish", "name": "stale", "version": "0.1.0",
                           "dependencies": [], "sha256": "0" * 64, "size": 1}}) + "\n"
        + json.dumps({"fmt": "artrepo-index/1", "type": "op", "rev": 0,
                      "op": {"op": "withdraw", "name": "stale", "version": "0.1.0"}}) + "\n",
        encoding="utf-8",
    )
    (paths.active_index).write_text(
        json.dumps({"type": "op", "rev": 0, "op": {"op": "publish",
                    "name": "active-stale", "version": "1.0.0",
                    "dependencies": [], "sha256": "1" * 64, "size": 1}}) + "\n",
        encoding="utf-8",
    )
    (paths.index_dir / "seg-000009.idx.tmp").write_bytes(
        b'{"fmt":"artrepo-index/1","type":"op","rev":9,"op":{"op":"publish",'
        b'"name":"half-segment","version":"1.0.0","dependencies":['
    )
    (paths.index_dir / "compact-000003.tmp").write_bytes(
        b'{"type":"base-meta","rev":3,"package_count":2,'
        b'"packages":[{"name":"partial-compact"'
    )

    # ---- package directory ------------------------------------------------
    _write_blob(root, base.sha256, BASE_BODY)
    _write_blob(root, util.sha256, UTIL_BODY)
    _write_blob(root, app.sha256, APP_BODY)
    _write_blob(root, tool.sha256, TOOL_BODY)
    _write_blob(root, downstream.sha256, DOWN_BODY)
    # Corrupt body stored under the SHA the committed frame expects.
    _write_blob(root, broken.sha256, BROKEN_ON_DISK)
    # Orphans / staged residuals for uncommitted transactions.
    _write_blob(root, ghost.sha256, GHOST_BODY)
    orphan_sha = sha256_hex(ORPHAN_BODY)
    _write_blob(root, orphan_sha, ORPHAN_BODY)
    (paths.pkg_tmp_dir / "stage-leftover-0001.part").write_bytes(
        b"half-written staging body from a lost commit\n"
    )

    # ---- stale state pointer ---------------------------------------------
    atomic_write_json(paths.state_file, {"rev": 99, "tx_count": 99,
                                         "format": "artrepo-state/1"})

    expected = {
        "sample": "anomaly-mix",
        "generator": "artrepo.fixtures.build_anomaly_sample",
        "root": str(root),
        "expected_revision": 4,
        "expected_accepted": [
            coord_key(base.coord), coord_key(util.coord),
            coord_key(app.coord), coord_key(tool.coord),
        ],
        "expected_closure": {
            "app@1.0.0": ["base@1.0.0", "util@1.0.0", "app@1.0.0"],
        },
        "expected_rejected": [
            {"rev": 5, "txid": "tx-broken-5", "reason": "package_checksum_failed"},
            {"rev": 6, "txid": "tx-downstream-6",
             "reason": "DEPENDENCY_CLOSURE_VIOLATION"},
        ],
        "kept_blobs": [base.sha256, util.sha256, app.sha256, tool.sha256],
        "removed_blob_shas": [
            broken.sha256, downstream.sha256, ghost.sha256, orphan_sha,
        ],
        "removed_residuals": [
            "index/seg-000009.idx.tmp",
            "index/compact-000003.tmp",
            "packages/tmp/stage-leftover-0001.part",
        ],
        "wal_bytes": len(stream),
    }
    atomic_write_json(root / "sample-manifest.json", expected)
    return expected
