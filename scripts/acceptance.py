#!/usr/bin/env python3
"""End-to-end acceptance for the artifact repository.

Runs three verification phases:

  A. Repeatable anomaly samples: generate the deterministic chaotic sample,
     recover twice in-process (plus the CLI), and assert revision / catalog /
     package bytes are stable and residuals are gone.
  B. Real HTTP service via ``python -m artrepo.cli serve`` (the Docker Compose
     entrypoint): atomic batch publish/withdraw, rejection without revision
     bump, idempotency, read-only snapshots with transitive resolution and
     byte downloads, concurrent churn + compaction while a snapshot is open,
     pin-aware GC after snapshot close, restart persistence and live recovery.
  C. Prints a final verdict. Exit code 0 only if every check passes.

Run:  python3 scripts/acceptance.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from artrepo.fixtures import build_anomaly_sample  # noqa: E402
from artrepo.recovery import recover_repo  # noqa: E402

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"  ✓ {msg}")
    else:
        FAILURES.append(msg)
        print(f"  ✗ {msg}")


def section(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------


class Client:
    def __init__(self, base: str):
        self.base = base.rstrip("/")

    def request(self, method: str, path: str, obj=None):
        data = None
        headers = {}
        if obj is not None:
            data = json.dumps(obj).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(body), resp.headers
                return resp.status, body, resp.headers
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body), exc.headers
            except (json.JSONDecodeError, ValueError):
                return exc.code, body, exc.headers

    def get(self, path: str):
        return self.request("GET", path)[:2]

    def post(self, path: str, obj=None):
        return self.request("POST", path, obj)[:2]

    def delete(self, path: str):
        return self.request("DELETE", path)[:2]


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_server(data_dir: Path, port: int, log_path: Path) -> subprocess.Popen:
    log_fh = open(log_path, "ab")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env.get("PYTHONPATH", "") if env.get("PYTHONPATH") else "")
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-m", "artrepo.cli", "serve",
         "--host", "127.0.0.1", "--port", str(port),
         "--data-dir", str(data_dir)],
        cwd=str(ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT,
    )
    return proc


def wait_health(client: Client, timeout: float = 40.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            st, body = client.get("/healthz")
            if st == 200 and isinstance(body, dict):
                return body
            last = (st, body)
        except (urllib.error.URLError, ConnectionError, OSError) as exc:
            last = exc
        time.sleep(0.25)
    raise RuntimeError(f"server did not become healthy: {last}")


def stop_server(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def fingerprint_recovered_root(root: Path) -> tuple[str, list[tuple[str, str, int]]]:
    h = hashlib.sha256()
    state = root / "meta" / "state.json"
    h.update(b"state.json:")
    h.update(state.read_bytes() if state.exists() else b"<missing>")
    for rel in ("wal/wal.log", "index/seg-000001.idx"):
        p = root / rel
        h.update(rel.encode())
        h.update(p.read_bytes() if p.exists() else b"<missing>")
    blobs = []
    pkg_root = root / "packages"
    if pkg_root.exists():
        for p in sorted(pkg_root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(pkg_root)
            if rel.parts and rel.parts[0] == "tmp":
                continue
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            blobs.append((str(rel), digest, p.stat().st_size))
    h.update(json.dumps(blobs, sort_keys=True).encode())
    return h.hexdigest(), blobs


# ---------------------------------------------------------------------------
# Phase A — anomaly samples and repeatable recovery
# ---------------------------------------------------------------------------


def phase_a(tmp: Path) -> None:
    section("PHASE A — repeatable anomaly samples & recovery")

    sample = tmp / "anomaly-mix"
    manifest = build_anomaly_sample(sample)
    check(manifest["expected_revision"] == 4, "fixture builds the anomaly sample")

    r1 = recover_repo(sample)
    rep1 = r1.report.to_dict()
    fp1, blobs1 = fingerprint_recovered_root(sample)

    check(rep1["revision"] == 4, f"first recovery keeps revision 4 (got {rep1['revision']})")
    check([a["txid"] for a in rep1["accepted"]] ==
          ["tx-base-1", "tx-util-2", "tx-app-3", "tx-tool-4"],
          "only the four complete good transactions survive, in revision order "
          "despite shuffled frame order")
    rej = {(t["rev"], t["reason"]) for t in rep1["rejected_transactions"]}
    check((5, "package_checksum_failed") in rej, "corrupt-package transaction T5 rejected")
    check(any(r[0] == 6 and r[1].endswith("CLOSURE_VIOLATION") for r in rej),
          "T6 depending on rejected T5 fails closure and is rejected")
    check(len(rep1["frame_anomalies"]) >= 5,
          f"framing anomalies detected (got {len(rep1['frame_anomalies'])}): "
          "bad-crc/truncated/bad-header/garbage")
    check(len(rep1["ignored_frames"]) == 2, "uncommitted/interleaved frames ignored")

    kept_shas = {b[1] for b in blobs1}
    for sha in manifest["kept_blobs"]:
        check(sha in kept_shas, f"good package blob retained: {sha[:12]}")
    for sha in manifest["removed_blob_shas"]:
        p = sample / "packages" / sha[:2] / sha
        check(not p.exists(), f"rejected/orphan blob removed from disk: {sha[:12]}")
    for rel in manifest["removed_residuals"]:
        check(not (sample / rel).exists(), f"residual removed: {rel}")
    check((sample / "wal" / "quarantine" / "wal.log.original").exists(),
          "original anomalous WAL quarantined")
    check((sample / "index" / "seg-000001.idx").exists(),
          "rebuilt immutable index segment present")
    check(json.loads((sample / "meta" / "state.json").read_text())["rev"] == 4,
          "stale state.json revision 99 corrected to 4")

    # Second recovery on the repaired root.
    r2 = recover_repo(sample)
    rep2 = r2.report.to_dict()
    fp2, blobs2 = fingerprint_recovered_root(sample)
    check(rep2["revision"] == rep1["revision"] == 4, "second recovery revision identical")
    check([a["txid"] for a in rep2["accepted"]] ==
          [a["txid"] for a in rep1["accepted"]], "second recovery accepted tx set identical")
    check(rep2["frame_anomalies"] == [] and rep2["rejected_transactions"] == [],
          "second recovery finds no anomalies (root is clean)")
    check(fp1 == fp2, "recovery fingerprint (state+WAL+index+package bytes) identical on repeat")
    check(blobs1 == blobs2, "package bytes identical across repeated recovery")

    # The recovered repository is directly servable and closure resolves.
    from artrepo.engine import Engine
    from artrepo.model import PackageRecord, transitive_closure

    engine = Engine(sample)
    try:
        check(engine.health()["revision"] == 4, "Engine opens recovered sample at rev 4")
        cat = engine.catalog()
        coords = sorted((p["name"], p["version"]) for p in cat["packages"])
        check(coords == [("app", "1.0.0"), ("base", "1.0.0"),
                         ("tool", "2.0.0"), ("util", "1.0.0")],
              f"recovered catalog exact: {coords}")
        graph = {(p["name"], p["version"]): PackageRecord.from_dict(p)
                 for p in cat["packages"]}
        closure = transitive_closure(graph, ("app", "1.0.0"))
        check([(r.name, r.version) for r in closure] ==
              [("base", "1.0.0"), ("util", "1.0.0"), ("app", "1.0.0")],
              "recovered transitive dependency closure correct")
        for rec in closure:
            ok, problem = engine.packages.verify(rec.sha256, rec.size)
            check(ok, f"recovered blob verify {rec.name}@{rec.version}: {problem or 'ok'}")
    finally:
        engine.close()

    # CLI path (same entrypoint style as the container CMD) on a fresh sample.
    cli_sample = tmp / "cli-sample"
    gen = subprocess.run([sys.executable, "-m", "artrepo.cli", "fixtures",
                         "--out", str(cli_sample)], cwd=str(ROOT),
                        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
    check(gen.returncode == 0, "CLI fixtures command succeeds")
    rec = subprocess.run([sys.executable, "-m", "artrepo.cli", "recover",
                         "--data-dir", str(cli_sample), "--json"],
                        cwd=str(ROOT), capture_output=True, text=True,
                        env={**os.environ, "PYTHONPATH": str(ROOT)})
    check(rec.returncode == 0, "CLI recover exits 0")
    try:
        cli_report = json.loads(rec.stdout)
        check(cli_report["revision"] == 4 and cli_report["tx_count"] == 4,
              "CLI recovery reports revision 4 / 4 txs")
    except json.JSONDecodeError:
        check(False, f"CLI recover emitted JSON report: {rec.stdout[:200]} {rec.stderr[:200]}")


# ---------------------------------------------------------------------------
# Phase B — live HTTP service, snapshots, concurrency, GC lifecycle, restart
# ---------------------------------------------------------------------------


def phase_b(tmp: Path) -> None:
    section("PHASE B — HTTP API, snapshots, concurrency & compaction lifecycle")

    live = tmp / "live-repo"
    live.mkdir(parents=True)
    log_path = tmp / "server.log"
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    client = Client(base)
    proc = start_server(live, port, log_path)
    try:
        health = wait_health(client)
        check(health["revision"] == 0 and health["package_count"] == 0,
              f"fresh server starts at revision 0: {health}")

        def post_tx(tx):
            st, body = client.post("/api/v1/transactions", tx)
            return st, body

        # --- idempotent client tx_id -------------------------------------
        idem_body = b"IDEM-PACKAGE-BODY-v1\n" * 4
        idem_tx = {"tx_id": "idem-001",
                   "publishes": [{"name": "idem", "version": "1.0.0",
                                  "dependencies": [], "body_base64": b64(idem_body)}],
                   "withdraws": []}
        st, r = post_tx(idem_tx)
        check(st == 201 and r.get("revision") == 1, f"idempotent tx commit rev1 (status {st})")
        st, r2 = post_tx(idem_tx)
        check(st == 200 and r2.get("idempotent") is True and r2.get("revision") == 1,
              "same tx_id retry returns the original result without a new revision")
        st, h = client.get("/healthz")
        check(h["revision"] == 1, "revision still 1 after retry")

        # --- rejection: missing dependency -------------------------------
        st, r = post_tx({"publishes": [{"name": "ghostapp", "version": "1.0.0",
                                        "dependencies": [{"name": "missingdep", "version": "7.7.7"}],
                                        "body_base64": b64(b"ghost")}], "withdraws": []})
        check(st == 422 and r["error"]["details"]["code"] == "DEPENDENCY_CLOSURE_VIOLATION",
              f"missing dependency rejects whole batch (status {st})")
        check(any(m["name"] == "missingdep" for m in r["error"]["details"]["missing"]),
              "error details identify the missing exact coordinate")

        # --- old chain (will be pinned by S_old) --------------------------
        old_lib = b"OLD-LIB-BYTES-" + b"abcdefgh" * 64
        old_app = b"OLD-APP-BYTES-" + b"zyxwvuts" * 64
        sha_old_lib, sha_old_app = sha(old_lib), sha(old_app)
        old_tx = {"tx_id": "old-chain", "publishes": [
            {"name": "oldlib", "version": "1.0.0", "dependencies": [],
             "body_base64": b64(old_lib)},
            {"name": "oldapp", "version": "1.0.0",
             "dependencies": [{"name": "oldlib", "version": "1.0.0"}],
             "body_base64": b64(old_app)},
        ], "withdraws": []}
        st, r = post_tx(old_tx)
        check(st == 201 and r["revision"] == 2, f"old chain batch commits at rev2 (status {st})")

        # --- rejection: withdraw a package still depended upon -----------
        st, r = post_tx({"withdraws": [{"name": "oldlib", "version": "1.0.0"}]})
        check(st == 422 and r["error"]["details"]["code"] == "DEPENDENCY_CLOSURE_VIOLATION",
              "withdrawing oldlib while oldapp depends on it rejects the batch")
        check("oldlib@1.0.0" in r["error"]["details"].get("withdraw_related", []),
              "rejection details flag the withdrawal-induced missing dependency")
        st, r = post_tx({"publishes": [{"name": "oldlib", "version": "1.0.0",
                                        "dependencies": [], "body_base64": b64(b"different")}]})
        check(st == 422 and r["error"]["details"]["code"] == "VERSION_ALREADY_EXISTS",
              "re-publishing an active immutable version is rejected")
        st, h = client.get("/healthz")
        check(h["revision"] == 2, "all rejected batches left revision at 2")

        # --- snapshot S_old at revision 2 ---------------------------------
        st, snap_old = client.post("/api/v1/snapshots", {"label": "old-pin"})
        check(st == 201 and snap_old["revision"] == 2 and snap_old["package_count"] == 3,
              f"snapshot created at current revision 2 and pins all 3 active packages "
              f"(idem + old chain): status={st} count={snap_old.get('package_count')}")
        check({p["name"] for p in snap_old["manifest"]["packages"]}
              == {"idem", "oldlib", "oldapp"},
              "snapshot manifest is the complete revision-2 catalog")
        sid_old = snap_old["snapshot_id"]
        check(sid_old.startswith("snap-000002-"), f"snapshot id encodes revision: {sid_old}")

        # --- new chain + withdraw old chain in ONE atomic batch (rev3) ----
        new_lib = b"NEW-LIB-BYTES-" + b"12345678" * 64
        new_app = b"NEW-APP-BYTES-" + b"87654321" * 64
        sha_new_lib, sha_new_app = sha(new_lib), sha(new_app)
        new_tx = {"tx_id": "new-chain-cutover", "publishes": [
            {"name": "newlib", "version": "1.0.0", "dependencies": [],
             "body_base64": b64(new_lib)},
            {"name": "newapp", "version": "1.0.0",
             "dependencies": [{"name": "newlib", "version": "1.0.0"}],
             "body_base64": b64(new_app)},
        ], "withdraws": [
            {"name": "oldapp", "version": "1.0.0"},
            {"name": "oldlib", "version": "1.0.0"},
        ]}
        st, r = post_tx(new_tx)
        check(st == 201 and r["revision"] == 3 and r["package_count"] == 3,
              f"cutover batch (publish new + withdraw old) commits atomically at rev3 "
              f"(status {st}, rev {r.get('revision')})")

        old_lib_path = live / "packages" / sha_old_lib[:2] / sha_old_lib
        old_app_path = live / "packages" / sha_old_app[:2] / sha_old_app
        new_lib_path = live / "packages" / sha_new_lib[:2] / sha_new_lib
        new_app_path = live / "packages" / sha_new_app[:2] / sha_new_app
        check(old_lib_path.exists() and old_app_path.exists(),
              "old package bytes still on disk while S_old is open")

        # --- concurrent churn + repeated compaction while snapshot open ----
        churn_iters = 10
        n_churn_threads = 4
        expected_rev = 3 + n_churn_threads * churn_iters  # idem(1)+old(1)+cutover(1)+churn
        churn_errors: list = []
        compaction_count = 0
        compaction_errors: list = []
        stop_compactor = threading.Event()

        def churn(thread_id: int) -> None:
            try:
                for i in range(churn_iters):
                    body = f"tick-{thread_id}-{i}".encode() * 4
                    item = {"name": f"tick{thread_id}", "version": f"1.0.{i}",
                            "dependencies": [], "body_base64": b64(body)}
                    wds = [{"name": f"tick{thread_id}", "version": f"1.0.{i - 1}"}] if i else []
                    st, resp = client.post("/api/v1/transactions",
                                           {"tx_id": f"churn-t{thread_id}-i{i}",
                                            "publishes": [item], "withdraws": wds})
                    if st != 201:
                        churn_errors.append((thread_id, i, st, resp))
            except Exception as exc:  # noqa: BLE001
                churn_errors.append(("exc", thread_id, repr(exc)))

        def compactor() -> None:
            nonlocal compaction_count
            while not stop_compactor.is_set():
                try:
                    st, comp = client.post("/api/v1/admin/compact")
                    if st == 200:
                        compaction_count += 1
                        removed = {b["sha256"] for b in comp.get("gc", {}).get("removed_blobs", [])}
                        if sha_old_lib in removed or sha_old_app in removed:
                            compaction_errors.append("pinned old blob GCed during open snapshot")
                    else:
                        compaction_errors.append((st, comp))
                except Exception as exc:  # noqa: BLE001
                    compaction_errors.append(repr(exc))
                stop_compactor.wait(0.03)

        churn_threads = [threading.Thread(target=churn, args=(t,), daemon=True)
                         for t in range(n_churn_threads)]
        compactor_thread = threading.Thread(target=compactor, daemon=True)
        for th in churn_threads:
            th.start()
        compactor_thread.start()

        # Sustained snapshot reads for the whole overlap window.
        isolation_failures = 0
        read_rounds = 25
        for round_i in range(read_rounds):
            st, res = client.get(
                f"/api/v1/snapshots/{sid_old}/resolve?name=oldapp&version=1.0.0")
            order = [f"{p['name']}@{p['version']}" for p in res.get("order", [])] if st == 200 else []
            if st != 200 or order != ["oldlib@1.0.0", "oldapp@1.0.0"]:
                isolation_failures += 1
            for name, ver, expected in (("oldlib", "1.0.0", old_lib),
                                        ("oldapp", "1.0.0", old_app)):
                st, data = client.get(
                    f"/api/v1/snapshots/{sid_old}/packages/{name}/{ver}/body")
                if st != 200 or data != expected:
                    isolation_failures += 1
            time.sleep(0.02)

        for th in churn_threads:
            th.join(timeout=90)
        # Keep compacting briefly after churn so compaction definitely overlaps
        # the tail of commits, then stop the compactor.
        time.sleep(0.3)
        stop_compactor.set()
        compactor_thread.join(timeout=10)

        check(not churn_errors, f"all {n_churn_threads * churn_iters} concurrent churn "
                                f"transactions commit (errors: {churn_errors[:3]})")
        check(not compaction_errors, f"concurrent compactor stays correct "
                                     f"(errors: {compaction_errors[:3]})")
        check(isolation_failures == 0,
              f"Snapshot S_old always reads revision-2 dependencies and exact bytes "
              f"during concurrent commits/compactions ({isolation_failures} violations)")
        check(compaction_count >= 5,
              f"compaction ran repeatedly in parallel with publishes "
              f"({compaction_count} compactions)")

        st, h = client.get("/healthz")
        check(h["revision"] == expected_rev,
              f"revision is {expected_rev} = 3 base txs + {n_churn_threads}x{churn_iters} "
              f"churn (got {h['revision']})")

        # Snapshot reads after the storm.
        st, res = client.get(f"/api/v1/snapshots/{sid_old}/resolve?name=oldapp&version=1.0.0")
        check(st == 200 and [p["version"] for p in res["order"]] == ["1.0.0", "1.0.0"]
              and [p["name"] for p in res["order"]] == ["oldlib", "oldapp"],
              "S_old still resolves the original revision-2 closure after the storm")
        st, data = client.get(f"/api/v1/snapshots/{sid_old}/packages/oldapp/1.0.0/body")
        check(st == 200 and data == old_app, "S_old package bytes unchanged after storm")

        # Compact once more with the snapshot still open: pinned bytes survive.
        st, comp_open = client.post("/api/v1/admin/compact")
        check(st == 200 and comp_open["wal_checkpointed"] is True,
              "compaction checkpoints the WAL into the base segment")
        check(old_lib_path.exists() and old_app_path.exists(),
              "pinned old blobs survive compaction while S_old is open")
        removed_open = {b["sha256"] for b in comp_open["gc"]["removed_blobs"]}
        check(sha_old_lib not in removed_open and sha_old_app not in removed_open,
              "GC does not remove blobs referenced by an open snapshot")
        st, stats = client.get("/api/v1/admin/storage")
        old_entries = {b["sha256"]: b for b in stats["packages"]["blobs"]
                       if b["sha256"] in (sha_old_lib, sha_old_app)}
        check(all(e["pinned_by_snapshots"] == [sid_old] for e in old_entries.values()),
              "storage stats report old blobs as pinned by S_old")

        # --- close the old snapshot, then compact -> reclamation ----------
        st, closed = client.delete(f"/api/v1/snapshots/{sid_old}")
        check(st == 200 and closed["closed"] == sid_old, "S_old closed")
        st, comp = client.post("/api/v1/admin/compact")
        check(st == 200, "post-close compaction succeeds")
        removed_after = {b["sha256"]: b for b in comp["gc"]["removed_blobs"]}
        check(sha_old_lib in removed_after and sha_old_app in removed_after,
              "after S_old close + compact, withdrawn old packages are GC-reclaimed")
        check(not old_lib_path.exists() and not old_app_path.exists(),
              "old package files physically removed from the package directory")
        check(new_lib_path.exists() and new_app_path.exists(), "current new-chain bytes retained")
        for t in range(n_churn_threads):
            tick_sha = sha(f"tick-{t}-{churn_iters - 1}".encode() * 4)
            check((live / "packages" / tick_sha[:2] / tick_sha).exists(),
                  f"latest tick{t} version {churn_iters - 1} bytes retained")

        idx_files = sorted((live / "index").glob("*.idx"))
        check(len(idx_files) == 1 and idx_files[0].name.startswith("seg-base-"),
              f"index compacted to a single immutable base segment: "
              f"{[p.name for p in idx_files]}")
        base_coords = set()
        for line in idx_files[0].read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("type") == "package":
                    base_coords.add((rec["record"]["name"], rec["record"]["version"]))
        check(("newapp", "1.0.0") in base_coords and ("newlib", "1.0.0") in base_coords,
              "compacted base segment contains current catalog records")
        check(not any(n == "oldapp" or n == "oldlib" for n, _ in base_coords),
              "compacted base segment no longer contains withdrawn old records")
        check(not list((live / "index").glob("*.tmp")), "no compaction temp segments remain")

        # --- fresh snapshot at the current revision -----------------------
        st, snap_new = client.post("/api/v1/snapshots", {"label": "current"})
        sid_new = snap_new["snapshot_id"]
        check(st == 201 and snap_new["revision"] == expected_rev and snap_new["package_count"] == 7,
              f"new snapshot at rev{expected_rev} sees 7 active packages "
              f"(idem + new chain + {n_churn_threads} latest ticks): {snap_new.get('package_count')}")
        st, res = client.get(f"/api/v1/snapshots/{sid_new}/resolve?name=newapp&version=1.0.0")
        check(st == 200 and [f"{p['name']}@{p['version']}" for p in res["order"]]
              == ["newlib@1.0.0", "newapp@1.0.0"],
              "new snapshot resolves the complete transitive dependency chain")
        st, data = client.get(f"/api/v1/snapshots/{sid_new}/packages/newapp/1.0.0/body")
        check(st == 200 and data == new_app, "new snapshot downloads exact package bytes")

        # Current-revision resolve endpoint (no snapshot pin).
        st, cur = client.get("/api/v1/resolve?name=newapp&version=1.0.0")
        check(st == 200 and [f"{p['name']}@{p['version']}" for p in cur.get("order", [])]
              == ["newlib@1.0.0", "newapp@1.0.0"],
              "current-revision /api/v1/resolve returns the same transitive closure")
        st, _ = client.get("/api/v1/resolve?name=newapp")
        check(st == 400, "resolve without version -> 400")

        # --- API error surface --------------------------------------------
        st, _ = client.get("/api/v1/snapshots/snap-does-not-exist")
        check(st == 404, "unknown snapshot -> 404")
        st, _ = client.get("/api/v1/packages/does-not-exist/1.0.0")
        check(st == 404, "unknown current package -> 404")
        req = urllib.request.Request(base + "/api/v1/transactions",
                                     data=b"{not json", method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            bad_status = 200
        except urllib.error.HTTPError as exc:
            bad_status = exc.code
        check(bad_status == 400, f"malformed JSON -> 400 (got {bad_status})")

        # --- restart: persistence of revision + snapshot pins -------------
        stop_server(proc)
        proc = start_server(live, port, log_path)
        health = wait_health(client)
        check(health["revision"] == expected_rev,
              f"restart replays checkpointed state to rev{expected_rev} "
              f"(got {health['revision']})")
        st, snap = client.get(f"/api/v1/snapshots/{sid_new}")
        check(st == 200 and snap["revision"] == expected_rev, "snapshot manifest survives restart")
        st, res = client.get(f"/api/v1/snapshots/{sid_new}/resolve?name=newapp&version=1.0.0")
        check(st == 200 and len(res["packages"]) == 2, "snapshot closure survives restart")
        st, data = client.get(f"/api/v1/snapshots/{sid_new}/packages/newapp/1.0.0/body")
        check(st == 200 and data == new_app, "snapshot package bytes survive restart")

        # --- live admin recovery on the checkpointed repo -----------------
        st, rr = client.post("/api/v1/admin/recover")
        check(st == 200 and rr["ok"] is True, "live admin recovery endpoint succeeds")
        rec = rr["recovery"]
        check(rec["revision"] == expected_rev and rec["mode"] == "base+wal",
              f"live recovery anchors on compacted base (mode={rec.get('mode')}, "
              f"rev={rec.get('revision')})")
        st, data = client.get(f"/api/v1/snapshots/{sid_new}/packages/newapp/1.0.0/body")
        check(st == 200 and data == new_app, "reads unchanged after live recovery")
        st, cat = client.get("/api/v1/catalog")
        check(st == 200 and cat["revision"] == expected_rev and cat["package_count"] == 7,
              "catalog consistent after live recovery")
        st, comp = client.post("/api/v1/admin/compact")
        check(st == 200, "compaction still works after live recovery")
        st, h = client.get("/healthz")
        check(h["revision"] == expected_rev, f"final health revision stable at {expected_rev}")

    except Exception:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        FAILURES.append("phase B raised an unexpected exception (see traceback)")
    finally:
        stop_server(proc)
        try:
            log_text = log_path.read_text(errors="replace")
            if FAILURES:
                print("\n--- server log tail ---")
                print("\n".join(log_text.splitlines()[-40:]))
        except OSError:
            pass


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="artrepo-accept-"))
    print(f"acceptance workspace: {tmp}")
    phase_a(tmp)
    phase_b(tmp)
    section(f"RESULT: {CHECKS} checks, {len(FAILURES)} failures")
    if FAILURES:
        print("FAILURES:")
        for f in FAILURES:
            print(f" - {f}")
        return 1
    print("ALL ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
