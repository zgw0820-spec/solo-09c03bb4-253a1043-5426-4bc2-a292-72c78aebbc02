import unittest

from tests import _bootstrap  # noqa: F401
from artrepo.wal import MAGIC, encode_envelope, encode_frame, scan_frames


class WalFrameTests(unittest.TestCase):
    def test_roundtrip_single_frame(self):
        env = {"kind": "tx", "committed": True, "txid": "t1", "rev": 1, "ops": []}
        frame = encode_envelope(7, env)
        self.assertTrue(frame.startswith(MAGIC))
        result = scan_frames(frame)
        self.assertEqual(len(result.frames), 1)
        self.assertEqual(result.frames[0].seq, 7)
        self.assertEqual(result.frames[0].envelope["txid"], "t1")
        self.assertEqual(result.anomalies, [])

    def test_scan_resyncs_after_bad_crc_and_truncation(self):
        good1 = encode_envelope(1, {"txid": "g1", "rev": 1, "ops": []})
        bad = bytearray(encode_envelope(2, {"txid": "bad", "rev": 2, "ops": []}))
        bad[30] ^= 0xFF  # flip a payload byte -> CRC failure
        bad = bytes(bad)
        good2 = encode_envelope(3, {"txid": "g2", "rev": 3, "ops": []})
        truncated = encode_envelope(4, {"txid": "tail", "rev": 4, "ops": []})[:40]
        blob = b"GARBAGE-PREFIX" + good1 + bad + good2 + b"\x00\x01junk" + truncated

        result = scan_frames(blob)
        txids = [f.envelope["txid"] for f in result.frames]
        self.assertEqual(txids, ["g1", "g2"])  # good frames salvaged around corruption
        kinds = [a.kind for a in result.anomalies]
        self.assertIn("bad_crc", kinds)
        self.assertIn("truncated_frame", kinds)

    def test_interleaved_split_frames_do_not_hide_good_frames(self):
        a = encode_envelope(10, {"txid": "A", "rev": 10, "ops": []})
        b = encode_envelope(11, {"txid": "B", "rev": 11, "ops": []})
        good = encode_envelope(12, {"txid": "GOOD", "rev": 12, "ops": []})
        k = 20
        interleaved = a[:k] + b[:k] + a[k:] + b[k:]
        result = scan_frames(interleaved + good)
        self.assertEqual([f.envelope["txid"] for f in result.frames], ["GOOD"])
        self.assertTrue(result.anomalies)


if __name__ == "__main__":
    unittest.main()
