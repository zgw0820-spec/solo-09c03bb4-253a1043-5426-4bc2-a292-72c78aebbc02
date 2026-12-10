"""Write-ahead log framing.

Every committed transaction is stored as ONE self-contained frame (all metadata
and package checksums; package bytes live in the content-addressed package dir).

Frame layout (little-endian):

    MAGIC      8 bytes  b"ARTWAL01"
    total      u32      total frame length including magic and CRC
    seq        u64      frame sequence number (monotonic in a clean log)
    plen       u32      payload length
    payload    plen     UTF-8 JSON envelope
    crc32      u32      CRC-32 over everything before the CRC field

The scanner is magic-anchored and resynchronises after corrupt / truncated
candidates, so anomalous samples with interleaved, shuffled or half-written
frames still yield every intact, CRC-valid frame.
"""
from __future__ import annotations

import json
import os
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import WAL_FORMAT

MAGIC = b"ARTWAL01"
MAGIC_LEN = len(MAGIC)
_HEADER = struct.Struct("<IQI")  # total, seq, payload_len
_CRC = struct.Struct("<I")
HEADER_LEN = MAGIC_LEN + _HEADER.size  # 24
CRC_LEN = _CRC.size
MIN_FRAME_LEN = HEADER_LEN + CRC_LEN  # 28
# Metadata-only frames are small; cap defensively so a garbage length cannot
# make the scanner allocate/claim absurd ranges.
MAX_PAYLOAD_LEN = 32 * 1024 * 1024
MAX_FRAME_LEN = MIN_FRAME_LEN + MAX_PAYLOAD_LEN


@dataclass
class Frame:
    offset: int
    end: int
    seq: int
    payload: bytes
    envelope: dict[str, Any]


@dataclass
class Anomaly:
    offset: int
    kind: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "kind": self.kind, **self.detail}


@dataclass
class ScanResult:
    frames: list[Frame]
    anomalies: list[Anomaly]

    @property
    def envelopes(self) -> list[dict[str, Any]]:
        return [f.envelope for f in self.frames]


def encode_frame(seq: int, payload: bytes) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    plen = len(payload)
    if plen > MAX_PAYLOAD_LEN:
        raise ValueError("WAL payload too large")
    total = HEADER_LEN + plen + CRC_LEN
    prefix = MAGIC + _HEADER.pack(total, seq & 0xFFFFFFFFFFFFFFFF, plen)
    body = prefix + bytes(payload)
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + _CRC.pack(crc)


def encode_envelope(seq: int, envelope: dict[str, Any]) -> bytes:
    # Canonical JSON so a repaired/re-encoded log is byte-stable across runs.
    payload = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return encode_frame(seq, payload)


def make_envelope(
    *,
    txid: str,
    rev: int,
    ops: list[dict[str, Any]],
    ts: float | int,
    fingerprint: str = "",
    committed: bool = True,
    kind: str = "tx",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "fmt": WAL_FORMAT,
        "kind": kind,
        "committed": committed,
        "txid": txid,
        "rev": rev,
        "ts": ts,
        "ops": ops,
    }
    if fingerprint:
        env["fp"] = fingerprint
    if extra:
        env.update(extra)
    return env


def scan_frames(data: bytes) -> ScanResult:
    """Scan a WAL byte image, resyncing on magic after every bad candidate."""
    frames: list[Frame] = []
    anomalies: list[Anomaly] = []
    n = len(data)
    pos = 0

    while pos < n:
        magic_at = data.find(MAGIC, pos)
        if magic_at < 0:
            gap = n - pos
            if gap > 0:
                anomalies.append(Anomaly(pos, "garbage_bytes", {"size": gap}))
            break
        if magic_at > pos:
            anomalies.append(
                Anomaly(pos, "garbage_gap", {"start": pos, "end": magic_at,
                                             "size": magic_at - pos})
            )

        # Not enough bytes for the fixed header yet -> tail truncation.
        if magic_at + HEADER_LEN > n:
            anomalies.append(
                Anomaly(magic_at, "truncated_header",
                        {"available": n - magic_at, "needed": HEADER_LEN})
            )
            break

        total, seq, plen = _HEADER.unpack_from(data, magic_at + MAGIC_LEN)
        if total < MIN_FRAME_LEN or total > MAX_FRAME_LEN or plen != total - MIN_FRAME_LEN:
            anomalies.append(
                Anomaly(magic_at, "bad_header",
                        {"total": total, "seq": seq, "payload_len": plen})
            )
            pos = magic_at + 1
            continue

        end = magic_at + total
        if end > n:
            anomalies.append(
                Anomaly(magic_at, "truncated_frame",
                        {"total": total, "seq": seq,
                         "available": n - magic_at, "missing": end - n})
            )
            # Resync in case another intact frame follows the torn candidate.
            pos = magic_at + 1
            continue

        raw = data[magic_at:end]
        (stored_crc,) = _CRC.unpack_from(raw, total - CRC_LEN)
        actual_crc = zlib.crc32(raw[: total - CRC_LEN]) & 0xFFFFFFFF
        if stored_crc != actual_crc:
            anomalies.append(
                Anomaly(magic_at, "bad_crc", {"seq": seq, "total": total})
            )
            pos = magic_at + 1
            continue

        payload_start = HEADER_LEN
        payload_end = total - CRC_LEN
        payload = raw[payload_start:payload_end]
        try:
            envelope = json.loads(payload.decode("utf-8"))
            if not isinstance(envelope, dict):
                raise ValueError("envelope is not a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            anomalies.append(
                Anomaly(magic_at, "bad_json", {"seq": seq, "error": str(exc)})
            )
            pos = magic_at + 1
            continue

        frames.append(Frame(magic_at, end, seq, payload, envelope))
        pos = end

    return ScanResult(frames=frames, anomalies=anomalies)


def scan_file(path: str | Path) -> ScanResult:
    p = Path(path)
    if not p.exists():
        return ScanResult([], [])
    return scan_frames(p.read_bytes())


def max_seq(frames: Iterable[Frame]) -> int:
    best = 0
    for f in frames:
        if f.seq > best:
            best = f.seq
    return best


def append_envelope(path: str | Path, seq: int, envelope: dict[str, Any]) -> None:
    """Durably append one canonical frame (single write + fsync)."""
    frame = encode_envelope(seq, envelope)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        view = memoryview(frame)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write to WAL")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def iter_envelope_frames(path: str | Path) -> Iterator[Frame]:
    yield from scan_file(path).frames
