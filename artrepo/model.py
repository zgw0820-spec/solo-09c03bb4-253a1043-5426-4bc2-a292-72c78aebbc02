"""Domain model, coordinate rules, dependency closure and error types."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import sys
from dataclasses import dataclass
from typing import Any, Iterable

# Package coordinates are used in URL paths and in JSON; keep them filesystem/URL safe.
COORD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TXID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

MAX_BODY_BYTES = 256 * 1024 * 1024  # 256 MiB per package body
MAX_REQUEST_BYTES = 512 * 1024 * 1024

sys.setrecursionlimit(10000)


class ArtRepoError(Exception):
    """Base class for all expected API/domain errors."""

    code = "INTERNAL_ERROR"
    status = 500

    def __init__(
        self,
        message: str,
        details: dict[str, Any] | None = None,
        *,
        code: str | None = None,
        status: int | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.details = details or {}
        # Allow call sites to keep using the concise ``ArtRepoError(msg, code=...,
        # status=...)`` form; subclass defaults remain when overrides are absent.
        if code is not None:
            self.code = code
        if status is not None:
            self.status = status

    def to_dict(self) -> dict[str, Any]:
        out = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


class BadRequest(ArtRepoError):
    code = "BAD_REQUEST"
    status = 400


class BatchRejected(ArtRepoError):
    """A transaction batch failed atomic validation; nothing is committed."""

    code = "BATCH_REJECTED"
    status = 422


class NotFound(ArtRepoError):
    code = "NOT_FOUND"
    status = 404


class Conflict(ArtRepoError):
    code = "CONFLICT"
    status = 409


class TxIdConflict(Conflict):
    """A client-supplied tx_id was already adopted with different content."""

    code = "TXID_CONFLICT"
    status = 409


class PayloadTooLarge(ArtRepoError):
    code = "PAYLOAD_TOO_LARGE"
    status = 413


def valid_coord(value: Any, what: str) -> str:
    if not isinstance(value, str) or not COORD_RE.match(value):
        raise BadRequest(
            f"invalid {what}: must match {COORD_RE.pattern} and be 1..128 chars",
            {"field": what, "value": value if isinstance(value, str) else type(value).__name__},
        )
    return value


def valid_txid(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or not TXID_RE.match(value):
        raise BadRequest(f"invalid tx_id: must match {TXID_RE.pattern}")
    return value


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_body_b64(value: Any, field: str = "body_base64") -> bytes:
    if not isinstance(value, str) or not value:
        raise BadRequest(f"{field} must be a non-empty base64 string")
    compact = "".join(value.split())
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadRequest(f"{field} is not valid base64: {exc}") from exc
    if not raw:
        raise BadRequest(f"{field} decodes to an empty package body")
    if len(raw) > MAX_BODY_BYTES:
        raise PayloadTooLarge(
            f"package body exceeds {MAX_BODY_BYTES} bytes",
            {"size": len(raw), "max": MAX_BODY_BYTES},
        )
    return raw


Coord = tuple[str, str]


@dataclass(frozen=True)
class Dep:
    name: str
    version: str

    @classmethod
    def parse(cls, data: Any) -> "Dep":
        if not isinstance(data, dict):
            raise BadRequest("dependency must be an object with name and version")
        name = valid_coord(data.get("name"), "dependency.name")
        version = valid_coord(data.get("version"), "dependency.version")
        return cls(name, version)

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version}

    def coord(self) -> Coord:
        return (self.name, self.version)


@dataclass(frozen=True)
class PackageRecord:
    """Immutable metadata for one published (name, version) generation."""

    name: str
    version: str
    deps: tuple[Dep, ...]
    sha256: str
    size: int

    @property
    def coord(self) -> Coord:
        return (self.name, self.version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "dependencies": [d.as_dict() for d in self.deps],
            "sha256": self.sha256,
            "size": self.size,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PackageRecord":
        if not isinstance(data, dict):
            raise BadRequest("package record must be an object")
        name = valid_coord(data.get("name"), "package.name")
        version = valid_coord(data.get("version"), "package.version")
        raw_deps = data.get("dependencies", [])
        if not isinstance(raw_deps, list):
            raise BadRequest("dependencies must be a list")
        deps: list[Dep] = []
        seen: set[Coord] = set()
        for d in raw_deps:
            dep = Dep.parse(d)
            if dep.coord() in seen:
                raise BadRequest(
                    f"duplicate dependency {dep.name}@{dep.version} on {name}@{version}"
                )
            seen.add(dep.coord())
            deps.append(dep)
        sha = data.get("sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise BadRequest(f"invalid sha256 for {name}@{version}")
        size = data.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise BadRequest(f"invalid size for {name}@{version}")
        return cls(name, version, tuple(deps), sha, size)


def parse_publish_with_body(item: Any) -> tuple[PackageRecord, bytes]:
    """Parse one publish item and return (record with computed checksum, body)."""
    if not isinstance(item, dict):
        raise BadRequest("each publish item must be an object")
    name = valid_coord(item.get("name"), "publish.name")
    version = valid_coord(item.get("version"), "publish.version")
    deps_raw = item.get("dependencies", [])
    if not isinstance(deps_raw, list):
        raise BadRequest("publish.dependencies must be a list")
    deps: list[Dep] = []
    seen: set[Coord] = set()
    for d in deps_raw:
        dep = Dep.parse(d)
        if dep.coord() == (name, version):
            raise BadRequest(f"package {name}@{version} cannot depend on itself")
        if dep.coord() in seen:
            raise BadRequest(f"duplicate dependency {dep.name}@{dep.version}")
        seen.add(dep.coord())
        deps.append(dep)
    body = decode_body_b64(item.get("body_base64"))
    sha = sha256_hex(body)
    expected = item.get("sha256")
    if expected is not None:
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise BadRequest("publish.sha256 must be a 64 hex char string")
        if expected != sha:
            raise BatchRejected(
                "package body checksum does not match supplied sha256",
                {
                    "code": "CHECKSUM_MISMATCH",
                    "coordinate": f"{name}@{version}",
                    "expected": expected,
                    "actual": sha,
                },
            )
    return PackageRecord(name, version, tuple(deps), sha, len(body)), body


def parse_publish_item(item: Any) -> PackageRecord:
    """Parse one publish item carrying body_base64 into a PackageRecord."""
    return parse_publish_with_body(item)[0]


def parse_withdraw_item(item: Any) -> Coord:
    if isinstance(item, str):
        # Convenience: "name@version" is accepted too.
        if "@" not in item:
            raise BadRequest("withdraw item must be {name,version} or 'name@version'")
        name, version = item.rsplit("@", 1)
        return (valid_coord(name, "withdraw.name"), valid_coord(version, "withdraw.version"))
    if not isinstance(item, dict):
        raise BadRequest("each withdraw item must be an object")
    return (
        valid_coord(item.get("name"), "withdraw.name"),
        valid_coord(item.get("version"), "withdraw.version"),
    )


def transitive_closure(graph: dict[Coord, PackageRecord], root: Coord) -> list[PackageRecord]:
    """Return root plus every transitive dependency, dependency-first.

    Cycles are tolerated (the repository only requires closure, not acyclicity).
    The returned order is a deterministic DFS postorder.
    """
    if root not in graph:
        raise NotFound(f"root package {root[0]}@{root[1]} is not in the snapshot")
    seen: set[Coord] = set()
    on_stack: set[Coord] = set()
    order: list[PackageRecord] = []

    def visit(c: Coord) -> None:
        if c in seen or c in on_stack:
            return
        rec = graph[c]
        on_stack.add(c)
        for dep in rec.deps:
            dc = dep.coord()
            if dc not in graph:
                raise NotFound(
                    f"dependency {dc[0]}@{dc[1]} of {c[0]}@{c[1]} is missing from snapshot"
                )
            visit(dc)
        on_stack.discard(c)
        seen.add(c)
        order.append(rec)

    visit(root)
    return order


def coord_key(c: Coord) -> str:
    return f"{c[0]}@{c[1]}"
