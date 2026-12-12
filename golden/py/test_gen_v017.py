"""Tests of gen_v017.py: ristretto255, the VOPRF, the decoding rules of the connectivity v2 objects
and the Appendix A generators.

Run from ANetCore: python3 -B golden/py/test_gen_v017.py (-B keeps __pycache__ out of the tree).
"""

import hashlib
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import gen_v016 as g16  # noqa: E402  (registers gen_v017's generators)
import gen_v017 as g  # noqa: E402


class Ristretto255(unittest.TestCase):
    def test_known_answers(self):
        g.selftest()

    def test_group_law(self):
        b = g.GENERATOR
        self.assertEqual((b + b).encode(), b.mul(2).encode())
        self.assertEqual((b.mul(5) + b.mul(7)).encode(), b.mul(12).encode())
        self.assertEqual((b + -b).encode(), bytes(32))
        self.assertTrue(b.mul(g.L).is_identity())
        self.assertEqual(b.mul(g.L + 3).encode(), b.mul(3).encode())

    def test_decode_round_trip(self):
        for k in (1, 2, 3, 1000, g.L - 1, int.from_bytes(hashlib.sha512(b"x").digest(), "little") % g.L):
            e = g.GENERATOR.mul(k).encode()
            p = g.decode(e)
            self.assertIsNotNone(p, k)
            self.assertEqual(p.encode(), e)
            self.assertEqual(p, g.GENERATOR.mul(k))

    def test_decode_refuses(self):
        # RFC 9496 §4.3.1: s at or above p, and a negative (odd) s; and the wrong length.
        p = (2**255 - 19).to_bytes(32, "little")
        for name, b in [
            ("p", p),
            ("p + 6", (2**255 - 13).to_bytes(32, "little")),
            ("2^255 - 1", (2**255 - 1).to_bytes(32, "little")),
            ("1 (odd)", (1).to_bytes(32, "little")),
            ("the encoding of B with its low bit set", bytes([g.GENERATOR.encode()[0] | 1]) + g.GENERATOR.encode()[1:]),
            ("31 bytes", g.GENERATOR.encode()[:31]),
            ("33 bytes", g.GENERATOR.encode() + b"\x00"),
        ]:
            self.assertIsNone(g.decode(b), name)

    def test_identity_decodes(self):
        # The identity is a valid encoding; peertoken refuses it on its own (second review N-11).
        self.assertTrue(g.decode(bytes(32)).is_identity())

    def test_scalars(self):
        self.assertIsNone(g.scalar_from(g.L.to_bytes(32, "little")))
        self.assertEqual(g.scalar_from((g.L - 1).to_bytes(32, "little")), g.L - 1)
        self.assertIsNone(g.scalar_from(bytes(31)))


class VOPRF(unittest.TestCase):
    def setUp(self):
        v = g.RFC9497_VOPRF
        self.sk, self.pk = g.derive_key_pair(bytes.fromhex(v["seed"]), bytes.fromhex(v["key_info"]))
        t = v["vectors"][2]
        self.blinded = [g.decode(bytes.fromhex(x)) for x in t["blinded"]]
        self.evaluated = [g.decode(bytes.fromhex(x)) for x in t["evaluated"]]
        self.proof = bytes.fromhex(t["proof"])

    def test_proof_verifies(self):
        self.assertTrue(g.verify_proof(g.GENERATOR, self.pk, self.blinded, self.evaluated, self.proof))

    def test_proof_refusals(self):
        bad = bytearray(self.proof)
        bad[5] ^= 1
        self.assertFalse(g.verify_proof(g.GENERATOR, self.pk, self.blinded, self.evaluated, bytes(bad)))
        other = g.GENERATOR.mul(12345)
        self.assertFalse(g.verify_proof(g.GENERATOR, other, self.blinded, self.evaluated, self.proof))
        self.assertFalse(g.verify_proof(g.GENERATOR, self.pk, self.blinded[::-1], self.evaluated[::-1], self.proof))
        self.assertFalse(g.verify_proof(g.GENERATOR, self.pk, self.blinded, self.evaluated, self.proof[:63]))
        # s replaced by s + L: the same value, not a canonical scalar.
        s = int.from_bytes(self.proof[32:], "little") + g.L
        if s < 2**256:
            self.assertFalse(g.verify_proof(g.GENERATOR, self.pk, self.blinded, self.evaluated, self.proof[:32] + s.to_bytes(32, "little")))

    def test_mode_is_part_of_the_key(self):
        v = g.RFC9497_VOPRF
        base, _ = g.derive_key_pair(bytes.fromhex(v["seed"]), bytes.fromhex(v["key_info"]), mode=0x00)
        self.assertNotEqual(base, self.sk)


class PeerCred(unittest.TestCase):
    def test_relay_urls(self):
        for u, pinned, ok in [
            ("https://hub.agentnetwork.org.cn/", False, True),
            ("https://hub.agentnetwork.org.cn:8443/", False, True),
            ("https://[2001:db8::7]:7842/", True, True),
            ("https://203.0.113.7:7842/", True, True),
            ("https://203.0.113.7:7842/", False, False),
            ("https://[2001:db8::7]:7842/", False, False),
            ("https://[2001:DB8::7]/", True, False),
            ("https://[2001:db8:0::7]/", True, False),
            ("https://[::ffff:203.0.113.7]/", True, False),
            ("https://1.2.3.04/", True, False),
            ("https://hub.agentnetwork.org.cn:0/", False, False),
            ("https://hub.agentnetwork.org.cn:65536/", False, False),
            ("https://hub.agentnetwork.org.cn/?q", False, False),
            ("https://hub.agentnetwork.org.cn/#f", False, False),
            ("https://hub-.agentnetwork.org.cn/", False, False),
            ("https://hub..cn/", False, False),
            ("https://hub.123/", False, False),
        ]:
            self.assertEqual(g.relay_url_ok(u, pinned), ok, (u, pinned))

    def test_small_order(self):
        self.assertTrue(g._small_order(bytes([1]) + bytes(31)))  # the identity
        self.assertTrue(g._small_order(bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")))  # order 2
        self.assertTrue(g._small_order(bytes(32)))  # y = 0: order 4
        self.assertFalse(g._small_order(g.endpoint_id()))

    def test_vectors_decode(self):
        for vid in ("PEERCRED-1", "PEERCRED-2"):
            out = g16.GENERATORS[vid].fn()
            for v in out.get("valid", [out]):
                self.assertIsNotNone(g.decode_peercred(bytes.fromhex(v["hex"])), (vid, v.get("name")))
            for v in out.get("invalid", []):
                self.assertIsNone(g.decode_peercred(bytes.fromhex(v["hex"])), v["name"])


class GrantV4(unittest.TestCase):
    def test_valid_aid(self):
        self.assertTrue(g.valid_aid(g.AGENT_AID))
        for bad in ("", g.AGENT_AID.upper(), g.AGENT_AID[:-1], g.AGENT_AID + "a", "c" + g.AGENT_AID[1:],
                    g.AGENT_AID[:-1] + "b"):  # the last character's two spare bits set
            self.assertFalse(g.valid_aid(bad), bad)

    def test_p2p_addr(self):
        for a, ok in (("192.0.2.10:4710", True), ("[2001:db8::7]:4710", True), ("host.example:1", True),
                      ("host.example:65535", True), ("host.example:65536", False), ("host.example:0", False),
                      (":4710", False), ("192.0.2.10", False), ("2001:db8::7:4710", False), ("[2001:db8::7]", False),
                      ("host.example:+1", False), (4710, False)):
            self.assertEqual(g.p2p_addr_ok(a), ok, a)

    def test_cases_cover_every_new_step(self):
        out = g16.GENERATORS["GRANT-2"].fn()
        self.assertEqual({c["step"] for c in out["cases"]} >= {"", "decode", "p2p", "pay", "peer", "mbox", "ix", "sig"}, True)


class Link(unittest.TestCase):
    def test_answers(self):
        self.assertIsNotNone(g.decode_link_answer(g.cbor({1: 0})))
        self.assertIsNotNone(g.decode_link_answer(g.cbor({1: 3, 3: "bad"})))
        self.assertIsNone(g.decode_link_answer(g.cbor({1: 4, 3: "x"})))
        self.assertIsNone(g.decode_link_answer(g.cbor({1: True})))
        self.assertIsNone(g.decode_link_answer(g.cbor({1: 1, 3: "a\x00b"})))

    def test_frame_bounds(self):
        with self.assertRaises(g.GoldenError):
            g._frame(b"")
        with self.assertRaises(g.GoldenError):
            g._frame(bytes(4097))
        self.assertEqual(g._frame(bytes(4096))[:2], b"\x10\x00")


class Knock(unittest.TestCase):
    def test_hour_and_key_share_bind(self):
        ep = g.endpoint_id()
        k = g.knock(ep, 1767225600, b"ks")
        self.assertEqual(k, g.knock(ep, 1767225600 + 3599, b"ks"))
        self.assertNotEqual(k, g.knock(ep, 1767225600 + 3600, b"ks"))
        self.assertNotEqual(k, g.knock(ep, 1767225600, b"kt"))
        self.assertTrue(k.endswith(".anet.invalid") and len(k) == 26 + len(".anet.invalid"))
        self.assertRegex(k[:26], "^[0-9a-v]{26}$")


class Generators(unittest.TestCase):
    IDS = ("PUSH-1", "TOKEN-1", "PEERADMIT-1", "PEERWITHDRAW-1", "FEDADMIT-1", "FEDBAN-1", "FEDSTANDBY-1",
           "STANDBY-1", "PEERCRED-1", "PEERCRED-2", "GRANT-KEY8-1", "GRANT-KEY8-2", "PEERKEY-1", "LINK-1",
           "ROSTER-1", "HUBREC-1", "KNOCK-1", "GRANT-2")

    def test_registered_with_their_files(self):
        for vid in self.IDS:
            gen = g16.GENERATORS[vid]
            self.assertEqual(gen.paths, ("ANetCore/golden/testdata/vec-%s.json" % vid.lower(),))

    def test_files_match(self):
        ws = g16.Workspace()
        for vid in self.IDS:
            for path, data in g16.render(g16.GENERATORS[vid]).items():
                self.assertEqual(ws.file(path).read_bytes(), data, vid)

    def test_a_wrong_literal_fails(self):
        with self.assertRaises(g.GoldenError):
            g._expect("x", "a", "b")
        real = g.ROSTER_1
        try:
            g.ROSTER_1 = real.replace('"seq":1', '"seq":2')
            with self.assertRaises(g.GoldenError):
                g16.GENERATORS["ROSTER-1"].fn()
        finally:
            g.ROSTER_1 = real


if __name__ == "__main__":
    unittest.main()
