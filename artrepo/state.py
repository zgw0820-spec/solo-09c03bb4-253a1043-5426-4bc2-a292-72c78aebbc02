"""In-memory materialized repository state and atomic transaction planning.

A coordinate (name, version) is immutable once published: republishing an
active coordinate is rejected.  After a withdrawal the coordinate has a closed
generation and may be published again as a new generation (used by recovery
replay and future revisions).  Every committed batch is validated as a whole
against the *post-batch* valid set, so the invariant
"all active packages' exact dependencies are active" holds after every commit
and after recovery replay.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .model import BatchRejected, Coord, PackageRecord, coord_key, valid_coord


@dataclass
class Generation:
    rec: PackageRecord
    added_rev: int
    removed_rev: int | None = None
    txid: str = ""


@dataclass
class PlannedBatch:
    publishes: list[PackageRecord]
    withdraws: list[Coord]
    candidate: dict[Coord, Generation]


class RepoState:
    def __init__(self) -> None:
        self.rev: int = 0
        # coord -> generations in commit order; the last generation is open
        # iff the coordinate is currently valid.
        self.generations: dict[Coord, list[Generation]] = {}
        self.txids: dict[str, int] = {}
        self.tx_fingerprints: dict[str, str] = {}

    # -- views -------------------------------------------------------------

    def active(self) -> dict[Coord, Generation]:
        out: dict[Coord, Generation] = {}
        for c, gens in self.generations.items():
            if gens and gens[-1].removed_rev is None:
                out[c] = gens[-1]
        return out

    def active_records(self) -> list[PackageRecord]:
        return [g.rec for g in self.active().values()]

    def active_record(self, c: Coord) -> PackageRecord | None:
        g = self.active().get(c)
        return g.rec if g else None

    def is_known(self, c: Coord) -> bool:
        return c in self.generations

    # -- planning -----------------------------------------------------------

    def plan(
        self,
        publishes: list[PackageRecord],
        withdraws: list[Coord],
        *,
        txid: str = "",
        fingerprint: str = "",
    ) -> PlannedBatch:
        """Validate the whole batch against the post-batch valid set.

        Raises BatchRejected (HTTP 422) with structured details on any
        violation.  The state is not mutated.
        """
        if not publishes and not withdraws:
            raise BatchRejected(
                "transaction is empty: provide publishes and/or withdraws",
                {"code": "EMPTY_TRANSACTION"},
            )

        pub_coords: list[Coord] = []
        seen_pub: set[Coord] = set()
        for rec in publishes:
            c = rec.coord
            if c in seen_pub:
                raise BatchRejected(
                    f"duplicate publish of {coord_key(c)} in the same transaction",
                    {"code": "DUPLICATE_PUBLISH", "coordinate": coord_key(c)},
                )
            seen_pub.add(c)
            pub_coords.append(c)

        wd_coords: list[Coord] = []
        seen_wd: set[Coord] = set()
        for c in withdraws:
            if c in seen_wd:
                raise BatchRejected(
                    f"duplicate withdrawal of {coord_key(c)} in the same transaction",
                    {"code": "DUPLICATE_WITHDRAW", "coordinate": coord_key(c)},
                )
            seen_wd.add(c)
            wd_coords.append(c)
            if c in seen_pub:
                raise BatchRejected(
                    f"{coord_key(c)} is both published and withdrawn in one transaction",
                    {"code": "PUBLISH_AND_WITHDRAW", "coordinate": coord_key(c)},
                )

        candidate = self.active()

        for rec in publishes:
            c = rec.coord
            if c in candidate:
                raise BatchRejected(
                    f"{coord_key(c)} is already published and active; versions are immutable",
                    {"code": "VERSION_ALREADY_EXISTS", "coordinate": coord_key(c)},
                )
            # added_rev is stamped when the batch is applied.
            candidate[c] = Generation(rec=rec, added_rev=0, txid=txid)

        for c in withdraws:
            if c not in candidate:
                raise BatchRejected(
                    f"cannot withdraw {coord_key(c)}: it is not in the active set",
                    {"code": "WITHDRAW_TARGET_MISSING", "coordinate": coord_key(c)},
                )
            del candidate[c]

        # Closure check over the resulting valid set.  Every exact dependency
        # coordinate must resolve to an active package.
        required_by: dict[Coord, list[Coord]] = {}
        for c, gen in candidate.items():
            for dep in gen.rec.deps:
                dc = dep.coord()
                if dc not in candidate:
                    required_by.setdefault(dc, []).append(c)

        if required_by:
            missing = []
            for dc in sorted(required_by):
                referrers = sorted(required_by[dc])
                missing.append(
                    {
                        "name": dc[0],
                        "version": dc[1],
                        "required_by": [
                            {"name": r[0], "version": r[1]} for r in referrers
                        ],
                    }
                )
            # Distinguish withdrawals that orphaned a dependency from genuinely
            # absent dependencies (published in neither this batch nor history).
            withdrawn = {c for c in withdraws}
            caused = []
            for m in missing:
                dc = (m["name"], m["version"])
                if dc in withdrawn or any(
                    (r["name"], r["version"]) in {w for w in withdraws}
                    for r in m["required_by"]
                ):
                    caused.append(m["name"] + "@" + m["version"])
            raise BatchRejected(
                "batch would leave the valid set with unmet exact dependencies; "
                "the entire transaction is rejected and revision is not advanced",
                {
                    "code": "DEPENDENCY_CLOSURE_VIOLATION",
                    "missing": missing,
                    "withdraw_related": sorted(set(caused)),
                },
            )

        return PlannedBatch(publishes=list(publishes), withdraws=list(withdraws),
                            candidate=candidate)

    # -- mutation ------------------------------------------------------------

    def apply(
        self,
        plan: PlannedBatch,
        *,
        rev: int,
        txid: str,
        fingerprint: str = "",
    ) -> None:
        for rec in plan.publishes:
            c = rec.coord
            self.generations.setdefault(c, []).append(
                Generation(rec=rec, added_rev=rev, txid=txid)
            )
        for c in plan.withdraws:
            gens = self.generations[c]
            # The planner guaranteed the latest generation is open.
            gens[-1].removed_rev = rev
        self.rev = rev
        if txid:
            self.txids[txid] = rev
            if fingerprint:
                self.tx_fingerprints[txid] = fingerprint

    def reset(self) -> None:
        self.rev = 0
        self.generations.clear()
        self.txids.clear()
        self.tx_fingerprints.clear()


# ---------------------------------------------------------------------------
# Envelope <-> intents helpers (used by the commit path and recovery replay)
# ---------------------------------------------------------------------------

def ops_from_plan(plan: PlannedBatch) -> list[dict[str, Any]]:
    ops: list[dict[str, Any]] = [
        {"op": "publish", **rec.to_dict()} for rec in plan.publishes
    ]
    ops.extend({"op": "withdraw", "name": c[0], "version": c[1]} for c in plan.withdraws)
    return ops


def intents_from_envelope(env: dict[str, Any]) -> tuple[list[PackageRecord], list[Coord]]:
    """Extract validated publish records and withdraw coordinates from a WAL frame."""
    if not isinstance(env, dict):
        raise ValueError("envelope is not an object")
    ops = env.get("ops")
    if not isinstance(ops, list) or not ops:
        raise ValueError("envelope has no ops list")
    publishes: list[PackageRecord] = []
    withdraws: list[Coord] = []
    for op in ops:
        if not isinstance(op, dict):
            raise ValueError("op is not an object")
        kind = op.get("op")
        if kind == "publish":
            publishes.append(PackageRecord.from_dict(op))
        elif kind == "withdraw":
            withdraws.append(
                (
                    valid_coord(op.get("name"), "withdraw.name"),
                    valid_coord(op.get("version"), "withdraw.version"),
                )
            )
        else:
            raise ValueError(f"unknown op kind: {kind!r}")
    return publishes, withdraws


def fingerprint_request(publishes: list[PackageRecord], withdraws: list[Coord]) -> str:
    """Stable fingerprint of a transaction's semantic content (tx_id excluded)."""
    import hashlib

    parts = []
    for rec in sorted(publishes, key=lambda r: r.coord):
        deps = ",".join(f"{d.name}@{d.version}" for d in sorted(rec.deps, key=lambda d: d.coord()))
        parts.append(
            f"P {rec.name}@{rec.version} sha={rec.sha256} size={rec.size} deps=[{deps}]"
        )
    for c in sorted(withdraws):
        parts.append(f"W {c[0]}@{c[1]}")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
