#!/usr/bin/env python3
"""The independent cross-check of the connectivity v2 vectors (ANetCore v0.17, anet 0.4.0).

Every vector of Appendix A of the connectivity v2 design is computed here from its published
inputs, with code that shares nothing with the Go implementation, and compared with the literal
values the design prints; the result is written to golden/testdata/vec-<id>.json, which the Go test
golden/v017_test.go reproduces with the Go packages. What this file implements from the RFC texts:

  - ristretto255 (RFC 9496): field arithmetic, decoding, encoding, the one-way map, the group law;
  - expand_message_xmd with SHA-512 and hash-to-ristretto255 (RFC 9380 §5.3.1, Appendix B);
  - the VOPRF of RFC 9497 in mode 0x01 for ristretto255-SHA512: DeriveKeyPair, Blind,
    BlindEvaluate with the batched DLEQ proof, VerifyProof, Finalize, checked against the
    RFC 9497 Appendix A.1.1.2 test vectors before any vector is generated;
  - the PeerCred, Grant key 8, peer key file and peer link encodings and their decoding rules
    (connectivity v2 §4.1.7, §4.2.1, §4.2.2, §3.5.2), with CoreDet-CBOR from gen_v016.py;
  - the roster and hub record signatures (§3.4.2, §3.4.3), the push and federation request
    preimages (relayauth PreimageV2 from gen_v016.py), the proofs of possession (§4.3.2) and the
    SNI knock (§4.1.1 F7).

Ed25519, SHA-256, SHA-512 and HMAC come from the cryptography package and hashlib, as in
gen_v016.py. The generators register with gen_v016.py, so `gen_v016.py check` and
`gen_v016.py write <id>` cover these vectors too; this file is imported by gen_v016.py and is not
run on its own (test_gen_v017.py tests it).

Nothing here is a real key: every secret is derived from a public label.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_v016 as g  # noqa: E402  (gen_v016.py registers itself under this name before importing us)

GoldenError = g.GoldenError
b16 = g.b16
cbor = g.cbor
vector = g.vector


def _h(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


def _expect(name: str, got, want):
    if got != want:
        raise GoldenError("%s: computed %r, the design or the RFC says %r" % (name, got, want))


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha512(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def label_seed(label: str) -> bytes:
    """Appendix A convention: an Ed25519 key "with label L" has seed SHA-256(L)."""
    return sha256(label.encode("ascii"))


# =============================================================================================
# ristretto255 (RFC 9496)
# =============================================================================================

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # the group order
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752
SQRT_AD_MINUS_ONE = 25063068953384623474111414158702152701244531502492656460079210482610430750235
INVSQRT_A_MINUS_D = 54469307008909316920995813868745141605393597292927456921205312896311721017578
ONE_MINUS_D_SQ = 1159843021668779879193775521855586647937357759715417654439879720876111806838
D_MINUS_ONE_SQ = 40440834346308536858101042469323190826248399146238708352240133220865137265952


def _check_constants():
    """The constants of RFC 9496 §4.1, checked against their definitions."""
    _expect("SQRT_M1^2", SQRT_M1 * SQRT_M1 % P, P - 1)
    _expect("SQRT_AD_MINUS_ONE^2", SQRT_AD_MINUS_ONE * SQRT_AD_MINUS_ONE % P, (-D - 1) % P)
    _expect("INVSQRT_A_MINUS_D^2 * (a - d)", INVSQRT_A_MINUS_D * INVSQRT_A_MINUS_D * ((-1 - D) % P) % P, 1)
    _expect("ONE_MINUS_D_SQ", ONE_MINUS_D_SQ, (1 - D * D) % P)
    _expect("D_MINUS_ONE_SQ", D_MINUS_ONE_SQ, (D - 1) * (D - 1) % P)


def _neg(x: int) -> bool:
    """IS_NEGATIVE: the low bit of the canonical encoding."""
    return (x % P) & 1 == 1


def _abs(x: int) -> int:
    x %= P
    return (P - x) % P if _neg(x) else x


def _sqrt_ratio_m1(u: int, v: int):
    """SQRT_RATIO_M1(u, v) of RFC 9496 §4.2: (was_square, the non-negative root)."""
    u %= P
    v %= P
    v3 = v * v % P * v % P
    v7 = v3 * v3 % P * v % P
    r = u * v3 % P * pow(u * v7 % P, (P - 5) // 8, P) % P
    check = v * r % P * r % P
    correct = check == u
    flipped = check == (-u) % P
    flipped_i = check == (-u) % P * SQRT_M1 % P
    if flipped or flipped_i:
        r = r * SQRT_M1 % P
    return correct or flipped, _abs(r)


class Point:
    """An Edwards point in extended coordinates (X:Y:Z:T), a representative of a ristretto255
    element."""

    __slots__ = ("x", "y", "z", "t")

    def __init__(self, x, y, z, t):
        self.x, self.y, self.z, self.t = x % P, y % P, z % P, t % P

    def __add__(self, o: "Point") -> "Point":
        # add-2008-hwcd-3, a = -1: complete for the twisted Edwards curve of Curve25519.
        a = (self.y - self.x) * (o.y - o.x) % P
        b = (self.y + self.x) * (o.y + o.x) % P
        c = self.t * 2 * D % P * o.t % P
        d = self.z * 2 * o.z % P
        e, f, gg, h = b - a, d - c, d + c, b + a
        return Point(e * f, gg * h, f * gg, e * h)

    def __neg__(self) -> "Point":
        return Point(-self.x, self.y, self.z, -self.t)

    def mul(self, k: int) -> "Point":
        k %= L
        out, add = IDENTITY, self
        while k:
            if k & 1:
                out = out + add
            add = add + add
            k >>= 1
        return out

    def __eq__(self, o) -> bool:
        # RFC 9496 §4.3.3.
        return (self.x * o.y - self.y * o.x) % P == 0 or (self.y * o.y - self.x * o.x) % P == 0

    def is_identity(self) -> bool:
        return self == IDENTITY

    def encode(self) -> bytes:
        # RFC 9496 §4.3.2.
        x0, y0, z0, t0 = self.x, self.y, self.z, self.t
        u1 = (z0 + y0) * (z0 - y0) % P
        u2 = x0 * y0 % P
        _, invsqrt = _sqrt_ratio_m1(1, u1 * u2 % P * u2 % P)
        den1 = invsqrt * u1 % P
        den2 = invsqrt * u2 % P
        z_inv = den1 * den2 % P * t0 % P
        ix0 = x0 * SQRT_M1 % P
        iy0 = y0 * SQRT_M1 % P
        enchanted = den1 * INVSQRT_A_MINUS_D % P
        rotate = _neg(t0 * z_inv)
        x, y = (iy0, ix0) if rotate else (x0, y0)
        den_inv = enchanted if rotate else den2
        if _neg(x * z_inv):
            y = (-y) % P
        s = _abs(den_inv * (z0 - y))
        return s.to_bytes(32, "little")


IDENTITY = Point(0, 1, 1, 0)
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 4 * pow(5, P - 2, P) % P
GENERATOR = Point(_BX, _BY, 1, _BX * _BY)


def decode(b: bytes) -> Point | None:
    """RFC 9496 §4.3.1: the element encoded by b, or None for a non-canonical or invalid encoding.
    The identity decodes (all-zero bytes); callers that refuse it check is_identity()."""
    if len(b) != 32:
        return None
    s = int.from_bytes(b, "little")
    if s >= P or _neg(s):
        return None
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 % P * u1) - u2_sqr) % P
    was_square, invsqrt = _sqrt_ratio_m1(1, v * u2_sqr % P)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x % P * v % P
    x = _abs(2 * s * den_x)
    y = u1 * den_y % P
    t = x * y % P
    if not was_square or _neg(t) or y == 0:
        return None
    return Point(x, y, 1, t)


def _map(t: int) -> Point:
    """The one-way map of RFC 9496 §4.3.4."""
    r = SQRT_M1 * t % P * t % P
    u = (r + 1) * ONE_MINUS_D_SQ % P
    v = (-1 - r * D) * (r + D) % P
    was_square, s = _sqrt_ratio_m1(u, v)
    s_prime = (-_abs(s * t)) % P
    if not was_square:
        s = s_prime
    c = (P - 1) if was_square else r
    n = (c * (r - 1) % P * D_MINUS_ONE_SQ - v) % P
    w0 = 2 * s * v % P
    w1 = n * SQRT_AD_MINUS_ONE % P
    w2 = (1 - s * s) % P
    w3 = (1 + s * s) % P
    return Point(w0 * w3, w2 * w1, w1 * w3, w0 * w2)


def from_uniform_bytes(b: bytes) -> Point:
    """RFC 9496 §4.3.4: two 255-bit halves, each mapped, added."""
    if len(b) != 64:
        raise GoldenError("from_uniform_bytes: %d bytes" % len(b))
    mask = (1 << 255) - 1
    r0 = (int.from_bytes(b[:32], "little") & mask) % P
    r1 = (int.from_bytes(b[32:], "little") & mask) % P
    return _map(r0) + _map(r1)


def expand_message_xmd(msg: bytes, dst: bytes, n: int) -> bytes:
    """RFC 9380 §5.3.1 with SHA-512 (b_in_bytes 64, s_in_bytes 128)."""
    ell = -(-n // 64)
    if ell > 255 or n > 65535 or len(dst) > 255:
        raise GoldenError("expand_message_xmd: out of range")
    dst_prime = dst + bytes([len(dst)])
    b0 = sha512(bytes(128) + msg + n.to_bytes(2, "big") + b"\x00" + dst_prime)
    bi = sha512(b0 + b"\x01" + dst_prime)
    out = bi
    for i in range(2, ell + 1):
        bi = sha512(bytes(x ^ y for x, y in zip(b0, bi)) + bytes([i]) + dst_prime)
        out += bi
    return out[:n]


def hash_to_group(msg: bytes, dst: bytes) -> Point:
    """ristretto255_XMD:SHA-512_R255MAP_RO_ (RFC 9380 Appendix B)."""
    return from_uniform_bytes(expand_message_xmd(msg, dst, 64))


def hash_to_scalar(msg: bytes, dst: bytes) -> int:
    """RFC 9497 §4.1: 64 uniform bytes, little-endian, reduced mod L."""
    return int.from_bytes(expand_message_xmd(msg, dst, 64), "little") % L


def scalar_bytes(k: int) -> bytes:
    return (k % L).to_bytes(32, "little")


def scalar_from(b: bytes) -> int | None:
    """A canonical scalar: 32 bytes, little-endian, below L."""
    if len(b) != 32:
        return None
    k = int.from_bytes(b, "little")
    return k if k < L else None


# =============================================================================================
# VOPRF, RFC 9497, mode 0x01, ristretto255-SHA512
# =============================================================================================

MODE_VOPRF = 0x01
SUITE_ID = b"ristretto255-SHA512"


def context_string(mode: int = MODE_VOPRF) -> bytes:
    return b"OPRFV1-" + bytes([mode]) + b"-" + SUITE_ID


def _i2osp2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _len_prefixed(b: bytes) -> bytes:
    return _i2osp2(len(b)) + b


def derive_key_pair(seed: bytes, info: bytes, mode: int = MODE_VOPRF) -> tuple[int, Point]:
    """RFC 9497 §3.2.1 DeriveKeyPair."""
    derive_input = seed + _len_prefixed(info)
    dst = b"DeriveKeyPair" + context_string(mode)
    for counter in range(256):
        sk = hash_to_scalar(derive_input + bytes([counter]), dst)
        if sk != 0:
            return sk, GENERATOR.mul(sk)
    raise GoldenError("DeriveKeyPair: no non-zero scalar")


def voprf_blind(inp: bytes, blind: int) -> Point:
    element = hash_to_group(inp, b"HashToGroup-" + context_string())
    if element.is_identity():
        raise GoldenError("Blind: the input hashes to the identity")
    return element.mul(blind)


def _composites(k: int | None, b: Point, cs: list[Point], ds: list[Point]):
    """ComputeComposites (k None) or ComputeCompositesFast (k given), RFC 9497 §2.2.1."""
    bm = b.encode()
    seed_dst = b"Seed-" + context_string()
    seed = sha512(_len_prefixed(bm) + _len_prefixed(seed_dst))
    m, z = IDENTITY, IDENTITY
    for i, (c, d) in enumerate(zip(cs, ds)):
        transcript = (_len_prefixed(seed) + _i2osp2(i) + _len_prefixed(c.encode()) + _len_prefixed(d.encode())
                      + b"Composite")
        di = hash_to_scalar(transcript, b"HashToScalar-" + context_string())
        m = c.mul(di) + m
        if k is None:
            z = d.mul(di) + z
    if k is not None:
        z = m.mul(k)
    return m, z


def _challenge(bm: Point, m: Point, z: Point, t2: Point, t3: Point) -> int:
    transcript = b"".join(_len_prefixed(e.encode()) for e in (bm, m, z, t2, t3)) + b"Challenge"
    return hash_to_scalar(transcript, b"HashToScalar-" + context_string())


def generate_proof(k: int, a: Point, b: Point, cs: list[Point], ds: list[Point], r: int) -> bytes:
    """RFC 9497 §2.2.1 GenerateProof: c || s."""
    m, z = _composites(k, b, cs, ds)
    c = _challenge(b, m, z, a.mul(r), m.mul(r))
    s = (r - c * k) % L
    return scalar_bytes(c) + scalar_bytes(s)


def verify_proof(a: Point, b: Point, cs: list[Point], ds: list[Point], proof: bytes) -> bool:
    """RFC 9497 §2.2.2 VerifyProof."""
    if len(proof) != 64:
        return False
    c, s = scalar_from(proof[:32]), scalar_from(proof[32:])
    if c is None or s is None:
        return False
    m, z = _composites(None, b, cs, ds)
    t2 = a.mul(s) + b.mul(c)
    t3 = m.mul(s) + z.mul(c)
    return _challenge(b, m, z, t2, t3) == c


def voprf_evaluate(sk: int, pk: Point, blinded: list[Point], r: int) -> tuple[list[Point], bytes]:
    """BlindEvaluate (batched): the evaluated elements and one proof."""
    evaluated = [e.mul(sk) for e in blinded]
    return evaluated, generate_proof(sk, GENERATOR, pk, blinded, evaluated, r)


def voprf_finalize(inp: bytes, blind: int, evaluated: Point) -> bytes:
    """RFC 9497 §3.3.2 Finalize, without the proof check."""
    unblinded = evaluated.mul(pow(blind, L - 2, L)).encode()
    return sha512(_len_prefixed(inp) + _len_prefixed(unblinded) + b"Finalize")


def voprf_full_evaluate(sk: int, inp: bytes) -> bytes:
    element = hash_to_group(inp, b"HashToGroup-" + context_string())
    return sha512(_len_prefixed(inp) + _len_prefixed(element.mul(sk).encode()) + b"Finalize")


# RFC 9497 Appendix A.1.1.2: OPRF(ristretto255, SHA-512), VOPRF mode.
RFC9497_VOPRF = {
    "seed": "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
    "key_info": "74657374206b6579",
    "skSm": "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
    "pkSm": "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
    "vectors": [
        {"input": ["00"], "blind": ["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"],
         "blinded": ["863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945"],
         "evaluated": ["aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e"],
         "proof": "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
         "r": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
         "output": ["b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"]},
        {"input": ["5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"],
         "blind": ["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"],
         "blinded": ["cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c"],
         "evaluated": ["60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468"],
         "proof": "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
         "r": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
         "output": ["8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"]},
        {"input": ["00", "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"],
         "blind": ["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                   "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e"],
         "blinded": ["863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
                     "90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654"],
         "evaluated": ["aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
                       "cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"],
         "proof": "cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08",
         "r": "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
         "output": ["b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
                    "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"]},
    ],
}

# RFC 9496 Appendix A.1: the encodings of 0, B, 2B, ..., 15B (the first four here).
RFC9496_MULTIPLES = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
    "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
]


def selftest():
    """Known-answer tests of the primitives; nothing is generated if one fails."""
    _check_constants()
    for i, want in enumerate(RFC9496_MULTIPLES):
        got = GENERATOR.mul(i).encode() if i else IDENTITY.encode()
        _expect("RFC 9496 %dB" % i, got.hex(), want)
        p = decode(bytes.fromhex(want))
        if p is None or p.encode().hex() != want:
            raise GoldenError("RFC 9496 %dB does not decode and re-encode" % i)
    for bad in ("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # s >= p
                "0100000000000000000000000000000000000000000000000000000000000000",  # negative
                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"):  # s = p
        if decode(bytes.fromhex(bad)) is not None:
            raise GoldenError("RFC 9496: the invalid encoding %s decodes" % bad)
    v = RFC9497_VOPRF
    sk, pk = derive_key_pair(_h(v["seed"]), _h(v["key_info"]))
    _expect("RFC 9497 skSm", scalar_bytes(sk).hex(), v["skSm"])
    _expect("RFC 9497 pkSm", pk.encode().hex(), v["pkSm"])
    for t in v["vectors"]:
        blinds = [int.from_bytes(_h(b), "little") for b in t["blind"]]
        blinded = [voprf_blind(_h(i), b) for i, b in zip(t["input"], blinds)]
        _expect("RFC 9497 blinded", [e.encode().hex() for e in blinded], t["blinded"])
        ev, proof = voprf_evaluate(sk, pk, blinded, int.from_bytes(_h(t["r"]), "little"))
        _expect("RFC 9497 evaluated", [e.encode().hex() for e in ev], t["evaluated"])
        _expect("RFC 9497 proof", proof.hex(), t["proof"])
        if not verify_proof(GENERATOR, pk, blinded, ev, proof):
            raise GoldenError("RFC 9497: the proof does not verify")
        outs = [voprf_finalize(_h(i), b, e).hex() for i, b, e in zip(t["input"], blinds, ev)]
        _expect("RFC 9497 output", outs, t["output"])
        _expect("RFC 9497 full evaluation", [voprf_full_evaluate(sk, _h(i)).hex() for i in t["input"]], t["output"])


# =============================================================================================
# Appendix A of the connectivity v2 design
# =============================================================================================

TS = 1767225600000
AGENT_AID = "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"
HUB_AID = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
HUB2_AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
WEEK_MS = 604800000
SOURCE = ("Generated by golden/py/gen_v017.py from the inputs of connectivity v2 Appendix A; every value "
          "is also compared there with the literal the design prints.")

PUSH_AGENT = "anet-golden/v017/PUSH-1/agent"
ENDPOINT = "anet-golden/v017/PEERCRED-1/endpoint"
FED_PEER = "anet-golden/v017/FEDADMIT-1/peer-hub"


def endpoint_id() -> bytes:
    pub = g.ed25519_public(label_seed(ENDPOINT))
    _expect("endpoint ID", pub.hex(), "44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504")
    _expect("endpoint ID b64url", b64u(pub), "RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ")
    return pub


def signed_request(vid: str, signer_label: str, signer_pub: str, action: str, aid: str, hub: str, method: str,
                   path: str, body: bytes, preimage: str, sig: str, ts: int = TS) -> dict:
    pub = g.ed25519_public(label_seed(signer_label))
    _expect(vid + " signer", pub.hex(), signer_pub)
    pre = g.relayauth_preimage(action, aid, hub, ts, method, path, body)
    _expect(vid + " preimage", pre, preimage)
    s = g.ed25519_sign(label_seed(signer_label), pre.encode("ascii"))
    _expect(vid + " signature", s.hex(), sig)
    return {"signer_label": signer_label, "signer_pub": pub.hex(), "action": action, "aid": aid, "hub_aid": hub,
            "ts": ts, "method": method, "path": path, "body_hex": body.hex(), "preimage": pre, "sig": s.hex(),
            "sig_b64url": b64u(s)}


@vector("PUSH-1", "ANetCore/golden/testdata/vec-push-1.json")
def gen_push_1():
    nonce = bytes(range(32))
    authority = "hub.agentnetwork.org.cn:8443"
    body = nonce + b"\x00" + authority.encode("ascii")
    _expect("PUSH-1 body", body.hex(), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00"
            "6875622e6167656e746e6574776f726b2e6f72672e636e3a38343433")
    r = signed_request("PUSH-1", PUSH_AGENT, "ded518b7dc65d3b9c5e2aefd02e5f184426cfa98e88b3b9be118f5e3f7530a6e",
                       "push", AGENT_AID, HUB_AID, "GET", "/v4/push", body,
                       "anet-relay/v2/push/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/"
                       "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/"
                       "U048_b358hr2OhFEY0XWv3Pqmb8uTd0dEgk4QIukhfw",
                       "fba9181e1372710f0969f8d7ff3b2e9ded3bbdc3e02db4aec7b9a897964ff427ff33a6840d85b4bbbe5d34c6c200"
                       "172717573965622cacb5755f5e6109e5b20e")
    _expect("PUSH-1 sig member", r["sig_b64url"], "-6kYHhNycQ8JafjX_zsune07vcPgLbSux7mol5ZP9Cf_M6aEDYW0u75dNMbCABcnF1c5ZWIsrLV1X15hCeWyDg")
    _expect("PUSH-1 body length", len(body), 61)
    _expect("PUSH-1 nonce b64url", b64u(nonce), "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
    sub = ('{"t":"sub","aid":"%s","seq":0,"ts":%d,"authority":"%s","sig":"%s","after":0}'
           % (AGENT_AID, TS, authority, r["sig_b64url"]))
    _expect("PUSH-1 sub frame (3.1.4)", sub, '{"t":"sub","aid":"bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay",'
            '"seq":0,"ts":1767225600000,"authority":"hub.agentnetwork.org.cn:8443","sig":"-6kYHhNycQ8JafjX_zsune07vcPgLb'
            'Sux7mol5ZP9Cf_M6aEDYW0u75dNMbCABcnF1c5ZWIsrLV1X15hCeWyDg","after":0}')
    return {"id": "PUSH-1", "about": "The sub frame signature of the push channel (connectivity v2 3.1.3). " + SOURCE,
            "nonce": nonce.hex(), "nonce_b64url": b64u(nonce), "authority": authority, "dialled_url": "wss://hub.agentnetwork.org.cn:8443/v4/push",
            **r, "sub_frame": sub}


@vector("FEDADMIT-1", "ANetCore/golden/testdata/vec-fedadmit-1.json")
def gen_fedadmit_1():
    body = b'{"items":[{"endpoint":"' + b64u(endpoint_id()).encode() + b'","exp":1767830400000}]}'
    r = signed_request("FEDADMIT-1", FED_PEER, "9f5b233ff0972195e518042affeb65933b398847625bcfc0e5dfaed4462d3dbb",
                       "fed_peer_admit", HUB2_AID, HUB_AID, "POST", "/fed/v4/peer-admit", body,
                       "anet-relay/v2/fed_peer_admit/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/"
                       "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/"
                       "Xy9sNcs7QKtvIAT8T3ciwOQZQr9NUkZy0HiDF19LVRk",
                       "aeb45d734ccdda6c09a6675b07a0837a23d9917c45aed338f9f9e647d784d74e1a1eae275355308a498e508dcc66"
                       "981e4a6d8e758209ceec0ce4e4268f9ab003")
    return {"id": "FEDADMIT-1", "about": "POST /fed/v4/peer-admit signed by a peer hub (4.3.3). " + SOURCE, **r}


@vector("FEDBAN-1", "ANetCore/golden/testdata/vec-fedban-1.json")
def gen_fedban_1():
    body = b'{"items":[{"endpoint":"' + b64u(endpoint_id()).encode() + b'","until":1769817600000}]}'
    r = signed_request("FEDBAN-1", FED_PEER, "9f5b233ff0972195e518042affeb65933b398847625bcfc0e5dfaed4462d3dbb",
                       "fed_peer_ban", HUB2_AID, HUB_AID, "POST", "/fed/v4/peer-ban", body,
                       "anet-relay/v2/fed_peer_ban/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/"
                       "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/"
                       "OD6FTJ9PFFHA7IMLDkgzBDyHWgfgqQJW1u_oE7UhXD0",
                       "161aa26236013bd393f1e95bab52641e0f550688ee19e2d46bfdfaefa1d6ea0548fa457dea0d157e60e9e3307469"
                       "597d7a48b33950ac6ec02b02b07ac3e71203")
    return {"id": "FEDBAN-1", "about": "POST /fed/v4/peer-ban signed by a peer hub (4.3.3, an advisory report). " + SOURCE, **r}


@vector("FEDSTANDBY-1", "ANetCore/golden/testdata/vec-fedstandby-1.json")
def gen_fedstandby_1():
    r = signed_request("FEDSTANDBY-1", FED_PEER, "9f5b233ff0972195e518042affeb65933b398847625bcfc0e5dfaed4462d3dbb",
                       "fed_standby_bucket", HUB2_AID, HUB_AID, "POST", "/fed/v4/standby:bucket", b'{"prefix":"8A","bits":4}',
                       "anet-relay/v2/fed_standby_bucket/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/"
                       "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/"
                       "9VrEBnWOgTLr1WsB4hgqxs4IHlQxHGtXHCznRQ6PDjY",
                       "1e285ce938ba7c10c8d1557991be78610fd0746c19aff44685fa451b9fa718f7b8c94e4d15add5735a9173cc2a4a"
                       "81932026d368c6c475fde7db5e413b2c7d01")
    return {"id": "FEDSTANDBY-1", "about": "POST /fed/v4/standby:bucket signed by a peer hub (3.3.6). " + SOURCE, **r}


@vector("STANDBY-1", "ANetCore/golden/testdata/vec-standby-1.json")
def gen_standby_1():
    body = ('{"aid":"%s","kel":"oA","keys":"oA","notice":"oA","prev_seq":0}' % AGENT_AID).encode()
    r = signed_request("STANDBY-1", PUSH_AGENT, "ded518b7dc65d3b9c5e2aefd02e5f184426cfa98e88b3b9be118f5e3f7530a6e",
                       "standby", AGENT_AID, HUB2_AID, "POST", "/v4/mailbox/standby", body,
                       "anet-relay/v2/standby/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/"
                       "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/1767225600000/"
                       "u_lCQY9chhIZ2mINQ5pDR4gxQshiV9MBS2Ppfjex6U4",
                       "92d9b1bf31af9f37079fac74af5e0fe71c9880f4d697c06e7085b8b84465ae75064266b8b2996f84ecfbf18d06a8"
                       "79d195248e2f01b174be55aab4f4ff7c0e04")
    return {"id": "STANDBY-1", "about": ("POST /v4/mailbox/standby (3.3.6), preimage and signature only; kel, keys "
                                         "and notice are placeholders. " + SOURCE), **r}


# --- tokens (4.3.2) ----------------------------------------------------------------------------

TOKEN_LABEL = b"anet-peer-token/1"


def token_key(master: bytes, kid: int) -> tuple[int, Point]:
    seed = _hmac.new(master, TOKEN_LABEL + b"\x00" + str(kid).encode(), hashlib.sha256).digest()
    return derive_key_pair(seed, TOKEN_LABEL)


def token_input(nonce: bytes) -> bytes:
    return TOKEN_LABEL + b"\x00" + nonce


@vector("TOKEN-1", "ANetCore/golden/testdata/vec-token-1.json")
def gen_token_1():
    master = sha256(b"anet-golden/v017/TOKEN-1/hub-master")
    _expect("TOKEN-1 master", master.hex(), "2a4c2f0b2c905cff32372dc4854784e6633cf59e080659d7c36ada0aa0a70716")
    kid = TS // WEEK_MS
    _expect("TOKEN-1 kid", (kid, TS % WEEK_MS), (2922, 0))
    sk, pk = token_key(master, kid)
    _expect("TOKEN-1 skS", scalar_bytes(sk).hex(), "1a32a2833691581a6665a71244fe0303b844899bc4351cea222ee2c72615310f")
    _expect("TOKEN-1 pkS", pk.encode().hex(), "30cbc66749f337c167df32c949b714a0423048dc793fe9132e079a4937794a4e")
    _expect("TOKEN-1 pkS b64url", b64u(pk.encode()), "MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4")
    sk2, pk2 = token_key(master, kid + 1)
    _expect("TOKEN-1 pkS 2923", pk2.encode().hex(), "fa6ba2c6e602858802cb004d07220e402f5dcea7dc0d5fcf14a2b77e0b69bf42")
    _expect("TOKEN-1 pkS 2923 b64url", b64u(pk2.encode()), "-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I")
    # The mode is part of the key: base mode derives another one.
    if derive_key_pair(_hmac.new(master, TOKEN_LABEL + b"\x002922", hashlib.sha256).digest(), TOKEN_LABEL, 0x00)[0] == sk:
        raise GoldenError("TOKEN-1: base mode derives the same key")
    nonce = bytes(range(0x40, 0x60))
    _expect("TOKEN-1 nonce", b64u(nonce), "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8")
    inp = token_input(nonce)
    _expect("TOKEN-1 input", inp.hex(), "616e65742d706565722d746f6b656e2f3100404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
    blind = hash_to_scalar(b"anet-golden/v017/TOKEN-1/blind", b"anet-golden")
    _expect("TOKEN-1 blind", scalar_bytes(blind).hex(), "bf2f0ad285be647569d62453bcfb81d71a5d963709bd441ab9857fecc3bd9501")
    blinded = voprf_blind(inp, blind)
    _expect("TOKEN-1 blinded", blinded.encode().hex(), "667a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d8845f")
    _expect("TOKEN-1 blinded b64url", b64u(blinded.encode()), "ZnopGLRPQAsQV15NUTB9OBFWsr8bdr4iUAM7qTjYhF8")
    r = hash_to_scalar(b"anet-golden/v017/TOKEN-1/proof", b"anet-golden")
    _expect("TOKEN-1 proof randomness", scalar_bytes(r).hex(), "123cce39125a98237e60531c9ece1d16e943c70d1546a3c0cd35f2536f286f0b")
    ev, proof = voprf_evaluate(sk, pk, [blinded], r)
    _expect("TOKEN-1 evaluated", ev[0].encode().hex(), "aa9e5d4711dd7583d26323b77a0b1f34a7e11d8de79eb9672181cd6ff3c69a01")
    _expect("TOKEN-1 evaluated b64url", b64u(ev[0].encode()), "qp5dRxHddYPSYyO3egsfNKfhHY3nnrlnIYHNb_PGmgE")
    _expect("TOKEN-1 proof", proof.hex(), "52da0c35db52cacb35fc2c7c1a745f3d7d54c44894905a7ae3a5709dbd1ba501d25e30bb79b8ba00c535b90a65d5fdb7e29512af67b70115727ef1f5cb906a04")
    if not verify_proof(GENERATOR, pk, [blinded], ev, proof) or verify_proof(GENERATOR, pk2, [blinded], ev, proof):
        raise GoldenError("TOKEN-1: the proof verifies under the wrong key or not under the right one")
    out = voprf_finalize(inp, blind, ev[0])
    _expect("TOKEN-1 out", out.hex(), "ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204")
    _expect("TOKEN-1 out b64url", b64u(out), "7CCYpwYDScLQDrf3tetBwbbqK9UH-9H7W-VfHYFbF9sM3atlcWrdAuucBbGe1MV6ohrMbYLsknEqUkD2IOeiBA")
    _expect("TOKEN-1 VerifyFinalize", voprf_full_evaluate(sk, inp), out)
    if voprf_full_evaluate(sk2, inp) == out:
        raise GoldenError("TOKEN-1: the next week's key gives the same output")
    body = ('{"kid":%d,"blinded":["%s"]}' % (kid, b64u(blinded.encode()))).encode()
    req = signed_request("TOKEN-1", PUSH_AGENT, "ded518b7dc65d3b9c5e2aefd02e5f184426cfa98e88b3b9be118f5e3f7530a6e",
                         "peer_token", AGENT_AID, HUB_AID, "POST", "/v4/peer/tokens", body,
                         "anet-relay/v2/peer_token/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/"
                         "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/"
                         "AGZD3nvLB334BQ7FjzOLTbONZ1E5mcEwcsosLu6HXbI",
                         "0cdfea027f22a067e387388e6c76a5953d7f6d033eb79d55da0744e7af658457a8a5127fefb3e312c515a5ad4744"
                         "b1f706f6a791bd8ab73abad721f10a705402")
    answer = '{"kid":%d,"evaluated":["%s"],"proof":"%s"}' % (kid, b64u(ev[0].encode()), b64u(proof))
    _expect("TOKEN-1 answer", answer, '{"kid":2922,"evaluated":["qp5dRxHddYPSYyO3egsfNKfhHY3nnrlnIYHNb_PGmgE"],'
            '"proof":"UtoMNdtSyss1_Cx8GnRfPX1UxEiUkFp646Vwnb0bpQHSXjC7ebi6AMU1uQpl1f234pUSr2e3ARVyfvH1y5BqBA"}')
    # Refusals a client must make (second review N-11) and the elements a server must refuse.
    identity = bytes(32)
    if decode(identity) is None or not decode(identity).is_identity():
        raise GoldenError("TOKEN-1: the identity encoding does not decode to the identity")
    bad_elements = [
        {"name": "the identity", "hex": identity.hex()},
        {"name": "s = p (not canonical)", "hex": "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
        {"name": "negative s", "hex": (bytes([blinded.encode()[0] | 1]) + blinded.encode()[1:]).hex()},
        {"name": "31 bytes", "hex": blinded.encode()[:31].hex()},
    ]
    for b in bad_elements:
        e = decode(bytes.fromhex(b["hex"]))
        if e is not None and not e.is_identity() and e.encode().hex() == b["hex"]:
            raise GoldenError("TOKEN-1: %s is a valid element" % b["name"])
    return {
        "id": "TOKEN-1",
        "about": ("RFC 9497 VOPRF ristretto255-SHA512, mode 0x01: the per-week key, blinding, evaluation under a "
                  "fixed proof randomness, the batched DLEQ proof, finalisation and the server's check "
                  "(connectivity v2 4.3.2). " + SOURCE),
        "master": master.hex(), "ts": TS, "kid": kid,
        "seed_2922": _hmac.new(master, TOKEN_LABEL + b"\x002922", hashlib.sha256).hexdigest(),
        "sk": scalar_bytes(sk).hex(), "pk": pk.encode().hex(), "pk_next": pk2.encode().hex(),
        "nonce": nonce.hex(), "input": inp.hex(), "blind": scalar_bytes(blind).hex(), "blinded": blinded.encode().hex(),
        "blinded_b64url": b64u(blinded.encode()),
        "proof_randomness": scalar_bytes(r).hex(), "evaluated": ev[0].encode().hex(), "proof": proof.hex(),
        "out": out.hex(), "issue_request": req, "issue_answer": answer, "bad_elements": bad_elements,
    }


def pop_message(label: bytes, hub: str, ts: int, tail: bytes) -> bytes:
    return label + b"\x00" + hub.encode() + b"\x00" + str(ts).encode() + b"\x00" + tail


@vector("PEERADMIT-1", "ANetCore/golden/testdata/vec-peeradmit-1.json")
def gen_peeradmit_1():
    ep = endpoint_id()
    nonce = bytes(range(0x40, 0x60))
    ts = 1767229200000
    msg = pop_message(b"anet-peer-admit/1", HUB_AID, ts, ep + nonce)
    _expect("PEERADMIT-1 length", len(msg), 156)
    _expect("PEERADMIT-1 message", msg.hex(), "616e65742d706565722d61646d69742f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393230303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
    pop = g.ed25519_sign(label_seed(ENDPOINT), msg)
    _expect("PEERADMIT-1 pop", pop.hex(), "1af4385dc0cafc848bf51538a9e6e557e48ae25133945e0a3d5f4e7d0f9e21ac07ae4297f9ce88b7677d9712dc879bddcac5c5d404eeca30f944c10b4eb5dc02")
    out = _h("ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204")
    body = ('{"endpoint":"%s","ts":%d,"kid":2922,"nonce":"%s","out":"%s","pop":"%s"}'
            % (b64u(ep), ts, b64u(nonce), b64u(out), b64u(pop)))
    _expect("PEERADMIT-1 body", body, '{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229200000,"kid":2922,"nonce":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","out":"7CCYpwYDScLQDrf3tetBwbbqK9UH-9H7W-VfHYFbF9sM3atlcWrdAuucBbGe1MV6ohrMbYLsknEqUkD2IOeiBA","pop":"GvQ4XcDK_ISL9RU4qeblV-SK4lEzlF4KPV9OfQ-eIawHrkKX-c6It2d9lxLch5vdysXF1ATuyjD5RMELTrXcAg"}')
    return {"id": "PEERADMIT-1", "about": "POST /v4/peer/admit: the anonymous redemption of the TOKEN-1 token (4.3.2). " + SOURCE,
            "endpoint_label": ENDPOINT, "endpoint": ep.hex(), "hub_aid": HUB_AID, "ts": ts, "kid": 2922,
            "nonce": nonce.hex(), "out": out.hex(), "message": msg.hex(), "pop": pop.hex(), "body": body}


@vector("PEERWITHDRAW-1", "ANetCore/golden/testdata/vec-peerwithdraw-1.json")
def gen_peerwithdraw_1():
    ep = endpoint_id()
    ts = 1767229260000
    msg = pop_message(b"anet-peer-withdraw/1", HUB_AID, ts, ep)
    _expect("PEERWITHDRAW-1 length", len(msg), 127)
    _expect("PEERWITHDRAW-1 message", msg.hex(), "616e65742d706565722d77697468647261772f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393236303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504")
    pop = g.ed25519_sign(label_seed(ENDPOINT), msg)
    _expect("PEERWITHDRAW-1 pop", pop.hex(), "2252fadfca01e18bde44ddb9cc6c0bb7325e5ed1fca7f18e7f8a7fa2ad4f7f6a240f6a5709162fdd405e589e7c3a4132e9a31e837a96969d90ac6171f48a8905")
    body = '{"endpoint":"%s","ts":%d,"pop":"%s"}' % (b64u(ep), ts, b64u(pop))
    _expect("PEERWITHDRAW-1 body", body, '{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229260000,"pop":"IlL638oB4YveRN25zGwLtzJeXtH8p_GOf4p_oq1Pf2okD2pXCRYv3UBeWJ58OkEy6aMeg3qWlp2QrGFx9IqJBQ"}')
    return {"id": "PEERWITHDRAW-1", "about": "POST /v4/peer/withdraw (4.3.2). " + SOURCE,
            "endpoint_label": ENDPOINT, "endpoint": ep.hex(), "hub_aid": HUB_AID, "ts": ts, "message": msg.hex(),
            "pop": pop.hex(), "body": body}


# --- PeerCred and Grant key 8 (4.2.1, 4.2.2) -----------------------------------------------------

PEERCRED_MAX = 262


def _dns_name(h: str) -> bool:
    if not h or len(h) > 253:
        return False
    labels = h.split(".")
    for lab in labels:
        if not lab or len(lab) > 63 or lab[0] == "-" or lab[-1] == "-":
            return False
        if any(not (c.isascii() and (c.islower() or c.isdigit() or c == "-")) for c in lab):
            return False
    return not labels[-1].isdigit()


def _canonical_ip(h: str, v6: bool) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(h)
    except ValueError:
        return False
    if v6:
        return a.version == 6 and a.ipv4_mapped is None and str(a) == h and "%" not in h
    return a.version == 4 and str(a) == h


def relay_url_ok(u: str, pinned: bool) -> bool:
    """4.2.2 key 3, in the strict reading of the reference: https://, a lowercase DNS name (an IP
    literal, in canonical form, only with key 6), optional :port (1-65535, no leading zero), path /,
    nothing else, at most 96 bytes."""
    if len(u.encode()) > 96 or not u.startswith("https://") or not u.endswith("/"):
        return False
    auth = u[len("https://"):-1]
    if not auth or any(c in auth for c in "/?#@"):
        return False
    port = None
    if auth.startswith("["):
        end = auth.find("]")
        if end < 0:
            return False
        host, rest = auth[1:end], auth[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return False
            port = rest[1:]
        if not pinned or not _canonical_ip(host, True):
            return False
    else:
        host = auth
        if ":" in auth:
            host, port = auth.rsplit(":", 1)
        if _canonical_ip(host, False):
            if not pinned:
                return False
        elif not _dns_name(host):
            return False
    if port is not None:
        if not port or len(port) > 5 or port[0] == "0" or not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
    return True


def direct_ok(e) -> bool:
    if not isinstance(e, bytes) or len(e) not in (6, 18) or e[-2:] == b"\x00\x00":
        return False
    return not (len(e) == 18 and e[:12] == bytes(10) + b"\xff\xff")


def decode_peercred(b: bytes):
    """4.2.2: the PeerCred as a dict, or None. CoreDet (canonical), keys 1-6, v = 1, id 32 bytes
    not of small order, at least one of 3 and 4, pin only with relay."""
    if len(b) > PEERCRED_MAX:
        return None
    try:
        m = g.uncbor(b)
    except GoldenError:
        return None
    if not isinstance(m, dict) or not set(m) <= set(range(1, 7)) or not {1, 2, 5} <= set(m):
        return None
    if m[1] != 1 or isinstance(m[1], bool) or not isinstance(m[2], bytes) or len(m[2]) != 32 or _small_order(m[2]):
        return None
    if 3 not in m and 4 not in m:
        return None
    if not isinstance(m[5], int) or isinstance(m[5], bool) or m[5] < 0:
        return None
    if 6 in m and (3 not in m or not isinstance(m[6], bytes) or len(m[6]) != 32):
        return None
    if 3 in m and (not isinstance(m[3], str) or not relay_url_ok(m[3], 6 in m)):
        return None
    if 4 in m:
        d = m[4]
        if not isinstance(d, list) or not 1 <= len(d) <= 4 or not all(direct_ok(e) for e in d) or len(set(d)) != len(d):
            return None
    return m


def _small_order(k: bytes) -> bool:
    """Whether k decodes (RFC 8032 §5.1.3, a y of p or more reduced as most implementations do) to
    a point of order 1, 2, 4 or 8. An encoding that is not a point is not of small order; the
    Ed25519 verifier refuses it on its own."""
    if len(k) != 32:
        return True
    y = (int.from_bytes(k, "little") & ((1 << 255) - 1)) % P
    x_sign = k[31] >> 7
    ok, x = _sqrt_ratio_m1((y * y - 1) % P, (D * y * y + 1) % P)
    if not ok or (x == 0 and x_sign):
        return False
    if (x & 1) != x_sign:
        x = P - x
    pt = Point(x, y, 1, x * y)
    for _ in range(3):
        pt = pt + pt
    return pt.x == 0 and (pt.y - pt.z) % P == 0  # 8P is the neutral element


def peercred_bytes(relay: str | None, direct: list[bytes], exp: int, pin: bytes | None = None) -> bytes:
    m = {1: 1, 2: endpoint_id(), 5: exp}
    if relay is not None:
        m[3] = relay
    if direct:
        m[4] = direct
    if pin is not None:
        m[6] = pin
    return cbor(m)


def _negatives(base: dict, mutations: list[tuple[str, dict, tuple]]) -> list[dict]:
    out = []
    for name, over, drop in mutations:
        m = {k: v for k, v in base.items() if k not in drop}
        m.update(over)
        b = cbor(m)
        if decode_peercred(b) is not None:
            raise GoldenError("PEERCRED-1 negative %r: the reference accepts it" % name)
        out.append({"name": name, "hex": b.hex()})
    return out


@vector("PEERCRED-1", "ANetCore/golden/testdata/vec-peercred-1.json")
def gen_peercred_1():
    d6 = bytes.fromhex("20010db8000000000000000000000007a2a9")
    d4 = bytes.fromhex("cb007107a2a9")
    b = peercred_bytes("https://hub.agentnetwork.org.cn:8443/", [d6, d4], 1767830400000)
    _expect("PEERCRED-1", b.hex(), "a5010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad5040378256874"
            "7470733a2f2f6875622e6167656e746e6574776f726b2e6f72672e636e3a383434332f04825220010db800000000000000000000"
            "0007a2a946cb007107a2a9051b0000019b9ae72c00")
    _expect("PEERCRED-1 size", len(b), 116)
    if decode_peercred(b) is None:
        raise GoldenError("PEERCRED-1: the reference refuses it")
    # The largest PeerCred the rules allow: 96-byte URL, four IPv6 entries, pin: 260 bytes.
    host = "a" * 40 + "." + "a" * 46
    big = peercred_bytes("https://" + host + "/", [bytes.fromhex("20010db8000000000000000000000003") + i.to_bytes(2, "big")
                                                   for i in range(1000, 1004)], 2**64 - 1, b"\x07" * 32)
    _expect("largest PeerCred", len(big), 260)
    if decode_peercred(big) is None:
        raise GoldenError("PEERCRED-1: the largest PeerCred is refused")
    base = g.uncbor(b)
    small = bytes([1]) + bytes(31)
    negatives = _negatives(base, [
        ("v 2", {1: 2}, ()),
        ("id of small order", {2: small}, ()),
        ("id of 31 bytes", {2: base[2][:31]}, ()),
        ("neither relay nor direct", {}, (3, 4)),
        ("direct IPv4-mapped (SR-17)", {4: [bytes(10) + b"\xff\xff" + d4]}, ()),
        ("direct port 0", {4: [d4[:4] + b"\x00\x00"]}, ()),
        ("direct repeated", {4: [d4, d4]}, ()),
        ("direct five entries", {4: [d4[:3] + bytes([i]) + d4[4:] for i in range(1, 6)]}, ()),
        ("direct empty", {4: []}, ()),
        ("direct of 7 bytes", {4: [d4 + b"\x00"]}, ()),
        ("relay with a path", {3: "https://hub.agentnetwork.org.cn/x/"}, ()),
        ("relay without the slash", {3: "https://hub.agentnetwork.org.cn"}, ()),
        ("relay over http", {3: "http://hub.agentnetwork.org.cn/"}, ()),
        ("relay with user info", {3: "https://u@hub.agentnetwork.org.cn/"}, ()),
        ("relay with a query", {3: "https://hub.agentnetwork.org.cn/?x=1"}, ()),
        ("relay in upper case", {3: "https://HUB.agentnetwork.org.cn/"}, ()),
        ("relay IP literal without pin", {3: "https://203.0.113.7:7842/"}, ()),
        ("relay port with a leading zero", {3: "https://hub.agentnetwork.org.cn:08443/"}, ()),
        ("relay of 97 bytes", {3: "https://" + "a" * 40 + "." + "a" * 47 + "/"}, ()),
        ("pin without relay", {6: b"\x01" * 32}, (3,)),
        ("pin of 31 bytes", {6: b"\x01" * 31}, ()),
        ("exp missing", {}, (5,)),
        ("unregistered key 7", {7: 0}, ()),
    ])
    # Other spellings of an accepted value: CoreDet allows one.
    ep, relay, exp = base[2], base[3], base[5]
    head = b"\xa5" + cbor(1) + cbor(1) + cbor(2) + cbor(ep) + cbor(3) + cbor(relay)
    tail = cbor(5) + cbor(exp)
    spellings = [
        ("trailing byte", b + b"\x00"),
        ("indefinite-length direct array", head + b"\x04\x9f" + cbor(d6) + cbor(d4) + b"\xff" + tail),
        ("v in two bytes", b"\xa5\x01\x18\x01" + b[3:]),
        ("relay with a two-byte length", head[:-len(cbor(relay))] + b"\x79" + len(relay).to_bytes(2, "big")
         + relay.encode() + cbor(4) + cbor([d6, d4]) + tail),
        ("keys out of order", b"\xa5" + cbor(2) + cbor(ep) + cbor(1) + cbor(1) + cbor(3) + cbor(relay)
         + cbor(4) + cbor([d6, d4]) + tail),
        ("263 bytes", bytes(PEERCRED_MAX + 1)),
    ]
    for name, raw in spellings:
        if decode_peercred(raw) is not None:
            raise GoldenError("PEERCRED-1 %r: the reference accepts it" % name)
        negatives.append({"name": name, "hex": raw.hex()})
    return {"id": "PEERCRED-1", "about": ("Grant key 7 values (connectivity v2 4.2.2): PEERCRED-1 of Appendix A, the "
                                          "largest PeerCred the rules allow, and values a decoder must refuse. " + SOURCE),
            "endpoint_label": ENDPOINT, "endpoint": endpoint_id().hex(),
            "valid": [{"name": "PEERCRED-1: relay and two direct addresses", "hex": b.hex(),
                       "relay": "https://hub.agentnetwork.org.cn:8443/", "direct": [d6.hex(), d4.hex()],
                       "direct_addrs": ["[2001:db8::7]:41641", "203.0.113.7:41641"], "exp": 1767830400000},
                      {"name": "the largest PeerCred (260 bytes)", "hex": big.hex(), "relay": "https://" + host + "/",
                       "direct": [e.hex() for e in g.uncbor(big)[4]], "pin": (b"\x07" * 32).hex(), "exp": 2**64 - 1}],
            "invalid": negatives}


@vector("PEERCRED-2", "ANetCore/golden/testdata/vec-peercred-2.json")
def gen_peercred_2():
    b = peercred_bytes("https://hub2.agentnetwork.org.cn:8443/", [], 1767830400000)
    _expect("PEERCRED-2", b.hex(), "a4010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad5040378266874"
            "7470733a2f2f687562322e6167656e746e6574776f726b2e6f72672e636e3a383434332f051b0000019b9ae72c00")
    _expect("PEERCRED-2 size", len(b), 89)
    if decode_peercred(b) is None:
        raise GoldenError("PEERCRED-2: the reference refuses it")
    return {"id": "PEERCRED-2", "about": "Grant key 7 value, relay only (connectivity v2 4.2.2). " + SOURCE,
            "endpoint": endpoint_id().hex(), "hex": b.hex(), "relay": "https://hub2.agentnetwork.org.cn:8443/",
            "exp": 1767830400000}


@vector("GRANT-KEY8-1", "ANetCore/golden/testdata/vec-grant-key8-1.json")
def gen_grant_key8_1():
    b = cbor([HUB2_AID])
    _expect("GRANT-KEY8-1", b.hex(), "81783b6261667972656964326a7262357564647a70336b6e34647267337868746871726675793377697262"
            "766a6c686e70646a357271346a7a6d34783779")
    _expect("GRANT-KEY8-1 size", len(b), 62)
    return {"id": "GRANT-KEY8-1", "about": "Grant key 8 value with one standby hub (connectivity v2 4.2.1). " + SOURCE,
            "hex": b.hex(), "aids": [HUB2_AID]}


@vector("GRANT-KEY8-2", "ANetCore/golden/testdata/vec-grant-key8-2.json")
def gen_grant_key8_2():
    b = cbor([])
    _expect("GRANT-KEY8-2", b.hex(), "80")
    return {"id": "GRANT-KEY8-2", "about": ("Grant key 8 value, the empty array: the issuer parses keys 7 and 8 "
                                            "(connectivity v2 4.2.1, SR-4). " + SOURCE), "hex": b.hex(), "aids": []}


# --- peer key file and peer link (3.5.2, 4.1.7) ---------------------------------------------------

@vector("PEERKEY-1", "ANetCore/golden/testdata/vec-peerkey-1.json")
def gen_peerkey_1():
    seed = label_seed(ENDPOINT)
    b = cbor({1: 1, 2: seed, 3: TS})
    _expect("PEERKEY-1", b.hex(), "a30101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000019b76daa800")
    _expect("PEERKEY-1 size", len(b), 48)
    return {"id": "PEERKEY-1", "about": "<home>/node/peer.key (connectivity v2 3.5.2). " + SOURCE,
            "hex": b.hex(), "seed": seed.hex(), "created": TS, "endpoint": endpoint_id().hex()}


def _frame(m: bytes) -> bytes:
    if not 1 <= len(m) <= 4096:
        raise GoldenError("frame of %d bytes" % len(m))
    return len(m).to_bytes(2, "big") + m


def decode_link_deliver(b: bytes):
    try:
        m = g.uncbor(b)
    except GoldenError:
        return None
    if not isinstance(m, dict) or set(m) != {1, 2} or not isinstance(m[1], str) or not m[1].startswith("b"):
        return None
    if not isinstance(m[2], int) or isinstance(m[2], bool) or not 1 <= m[2] <= 96 * 2**20:
        return None
    return m


def decode_link_answer(b: bytes):
    try:
        m = g.uncbor(b)
    except GoldenError:
        return None
    if not isinstance(m, dict) or not set(m) <= {1, 2, 3} or 1 not in m:
        return None
    c = m[1]
    if not isinstance(c, int) or isinstance(c, bool) or not 0 <= c <= 4:
        return None
    if 2 in m and (c != 0 or not isinstance(m[2], bytes) or len(m[2]) != 80):
        return None
    if 3 in m and (c not in (1, 2, 3) or not isinstance(m[3], str) or not m[3] or len(m[3].encode()) > 64 or "\x00" in m[3]):
        return None
    return m


@vector("LINK-1", "ANetCore/golden/testdata/vec-link-1.json")
def gen_link_1():
    deliver = cbor({1: AGENT_AID, 2: 1234})
    _expect("LINK-1 deliver size", len(deliver), 67)
    fd = _frame(deliver)
    _expect("LINK-1 deliver", fd.hex(), "0043a201783b62616679726569686e6e6f6f656f6d7369357769646177356f63327869697369766d7569707a"
            "616c79787862376d796271777534756a3769706179021904d2")
    ack = cbor({1: 0, 2: b"\xd0" * 80})
    _expect("LINK-1 ack size", len(ack), 86)
    fa = _frame(ack)
    _expect("LINK-1 ack", fa.hex(), "0056a20100025850" + "d0" * 80)
    nack = cbor({1: 1, 3: "later"})
    _expect("LINK-1 nack", nack.hex(), "a2010103656c61746572")
    busy = cbor({1: 2, 3: "busy"})
    _expect("LINK-1 busy", busy.hex(), "a20102036462757379")
    for x in (deliver,):
        if decode_link_deliver(x) is None:
            raise GoldenError("LINK-1: the reference refuses the deliver header")
    for x in (ack, nack, busy):
        if decode_link_answer(x) is None:
            raise GoldenError("LINK-1: the reference refuses an answer")
    bad_deliver = []
    for name, m in (("size 0", {1: AGENT_AID, 2: 0}), ("size 96 MiB + 1", {1: AGENT_AID, 2: 96 * 2**20 + 1}),
                    ("key 3", {1: AGENT_AID, 2: 1, 3: 0}), ("to missing", {2: 1}), ("to as bytes", {1: AGENT_AID.encode(), 2: 1})):
        b = cbor(m)
        if decode_link_deliver(b) is not None:
            raise GoldenError("LINK-1 %r accepted" % name)
        bad_deliver.append({"name": name, "hex": b.hex()})
    bad_deliver.append({"name": "size in a longer head", "hex": (deliver[:-3] + b"\x1a" + (1234).to_bytes(4, "big")).hex()})
    bad_answer = []
    for name, m in (("code 5", {1: 5}), ("dack with nack", {1: 1, 2: b"\xd0" * 80}), ("dack of 79 bytes", {1: 0, 2: b"\xd0" * 79}),
                    ("reason with ack", {1: 0, 3: "x"}), ("reason with unknown_to", {1: 4, 3: "x"}),
                    ("reason of 65 bytes", {1: 1, 3: "r" * 65}), ("key 4", {1: 0, 4: 0}), ("code missing", {3: "x"})):
        b = cbor(m)
        if decode_link_answer(b) is not None:
            raise GoldenError("LINK-1 %r accepted" % name)
        bad_answer.append({"name": name, "hex": b.hex()})
    return {"id": "LINK-1", "about": "The peer link header and answers (connectivity v2 4.1.7). " + SOURCE,
            "deliver": {"to": AGENT_AID, "size": 1234, "framed": fd.hex()},
            "answers": [{"name": "ack with an 80-byte dack of 0xd0", "code": 0, "dack": ("d0" * 80), "framed": fa.hex()},
                        {"name": "nack", "code": 1, "reason": "later", "hex": nack.hex()},
                        {"name": "busy", "code": 2, "reason": "busy", "hex": busy.hex()}],
            "invalid_deliver": bad_deliver, "invalid_answer": bad_answer}


# --- roster and hub record (3.4.2, 3.4.3) -------------------------------------------------------------

ROSTER_1 = ('{"format":"anet-roster/1","seq":1,"issued":1767225600000,"expires":1769817600000,"hubs":[{"aid":"'
            + HUB_AID + '","api":"https://hub.agentnetwork.org.cn","relay":"https://hub.agentnetwork.org.cn:8443/",'
            '"qad_port":7842,"region":"cn-east","roles":["mailbox","relay","seed"]},{"aid":"' + HUB2_AID
            + '","api":"https://hub2.agentnetwork.org.cn","relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,'
            '"region":"cn-north","roles":["mailbox","relay","seed"]}],"next_key":""}')

HUBREC_1 = ('{"format":"anet-hub-record/1","aid":"' + HUB_AID + '","seq":7,"ts":1767225600000,"exp":1767232800000,'
            '"wire":[3,4],"api":"https://hub.agentnetwork.org.cn","push":["wss://hub.agentnetwork.org.cn:8443/v4/push",'
            '"wss://hub.agentnetwork.org.cn/v4/push"],"relay":{"url":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,'
            '"state":"up"},"mailbox":{"register":"open","standby":"open"},"tokens":[{"kid":2922,"pub":"'
            'MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},{"kid":2923,"pub":"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}]}')


def _signed_doc(vid: str, label: str, signer_label: str, pub_hex: str, doc: str, size: int, hash_hex: str, sig_hex: str) -> dict:
    b = doc.encode("utf-8")
    _expect(vid + " size", len(b), size)
    h = sha256(b)
    _expect(vid + " hash", h.hex(), hash_hex)
    msg = label.encode() + b"\x00" + h
    pub = g.ed25519_public(label_seed(signer_label))
    _expect(vid + " signer", pub.hex(), pub_hex)
    s = g.ed25519_sign(label_seed(signer_label), msg)
    _expect(vid + " signature", s.hex(), sig_hex)
    return {"signer_label": signer_label, "signer_pub": pub.hex(), "document": doc, "sha256": h.hex(),
            "message": msg.hex(), "sig": s.hex()}


@vector("ROSTER-1", "ANetCore/golden/testdata/vec-roster-1.json")
def gen_roster_1():
    r = _signed_doc("ROSTER-1", "anet-roster/1", "anet-golden/v017/ROSTER-1/federation",
                    "b5c0fd402014ad591befe179fed4e027b4a26539a6b2a64b21c8dc5a5dc11d57", ROSTER_1, 563,
                    "39b18d7e3fc04e155c1be609ec6fe72ab911ee4824193d23a27b95f98d04b64e",
                    "8e8fa1dacbdc4e2b8f4a66a3a63e4ddc8a62dc4fb9bb76b77353185afed96422b7185b1fbf52d08f2e149e6bc3bef030"
                    "d1a037a30e864cad5266e6820065270f")
    return {"id": "ROSTER-1", "about": ("The federation roster (connectivity v2 3.4.2): the exact document bytes, their "
                                        "hash, the signed message anet-roster/1 || 0x00 || SHA-256, the signature. " + SOURCE),
            "now": TS, **r}


@vector("HUBREC-1", "ANetCore/golden/testdata/vec-hubrec-1.json")
def gen_hubrec_1():
    r = _signed_doc("HUBREC-1", "anet-hub-record/1", "anet-golden/v017/HUBREC-1/hub",
                    "f5bbc9cf98377a274040748ee5b9a3a2e439eb8e5e38be0295572e3a5fbc3b9e", HUBREC_1, 565,
                    "c6b018cbc2c647b9bd11714b2649b9ae5eb5431871193750915c4ca7822a1341",
                    "09e7ad1340d06828c62c8c1f5de5d9ac58691fd6bde18cce9869c68b0afe8e1b6268a05f98bad14bf258d459aa87c19c"
                    "4977ceaf9f225367f283427db3ec2309")
    # The token keys it lists are TOKEN-1's.
    master = sha256(b"anet-golden/v017/TOKEN-1/hub-master")
    for kid, want in ((2922, "MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"), (2923, "-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I")):
        _expect("HUBREC-1 token key %d" % kid, b64u(token_key(master, kid)[1].encode()), want)
    return {"id": "HUBREC-1", "about": ("A hub record (connectivity v2 3.4.3) consistent with ROSTER-1, listing the "
                                        "TOKEN-1 keys of weeks 2922 and 2923. " + SOURCE), "now": TS + 3600000, **r}


# --- SNI knock (4.1.1 F7, rev 3) -----------------------------------------------------------------

def knock(endpoint: bytes, unix_s: int, key_share: bytes) -> str:
    msg = b"anet/1 sni\x00" + str(unix_s // 3600).encode() + b"\x00" + sha256(key_share)
    mac = _hmac.new(endpoint, msg, hashlib.sha256).digest()
    b32 = base64.b32hexencode(mac).decode("ascii").rstrip("=").lower()
    return b32[:26] + ".anet.invalid"


@vector("KNOCK-1", "ANetCore/golden/testdata/vec-knock-1.json")
def gen_knock_1():
    ep = endpoint_id()
    ks = bytes.fromhex("04c411ec04c0") + bytes(i % 256 for i in range(1216))
    _expect("KNOCK-1 key share size", len(ks), 1222)
    _expect("KNOCK-1 key share hash", sha256(ks).hex(), "808bfabe26f7e357847a05e37de4dd2d9e62ee38ee5dd448eabf3b726ee4527d")
    hour = 1767225600 // 3600
    _expect("KNOCK-1 hour", hour, 490896)
    msg = b"anet/1 sni\x00" + str(hour).encode() + b"\x00" + sha256(ks)
    _expect("KNOCK-1 message", msg.hex(), "616e65742f3120736e690034393038393600808bfabe26f7e357847a05e37de4dd2d9e62ee38ee5dd448eabf3b726ee4527d")
    mac = _hmac.new(ep, msg, hashlib.sha256).digest()
    _expect("KNOCK-1 HMAC", mac.hex(), "5d0b39be03c442a1d945337582ef2cb1eace4a466621032a303fa9d74ee4b07d")
    b32 = base64.b32hexencode(mac).decode("ascii").rstrip("=").lower()
    _expect("KNOCK-1 base32hex", b32, "bk5jjfg3oh1a3ma56dqo5rpcm7lcsii6cogg6ahg7uktejn4m1ug")
    sni = knock(ep, 1767225600, ks)
    _expect("KNOCK-1 SNI", sni, "bk5jjfg3oh1a3ma56dqo5rpcm7.anet.invalid")
    other = knock(ep, 1767225600, ks[:-1] + b"\x00")
    if other == sni:
        raise GoldenError("KNOCK-1: another key share gives the same knock")
    return {"id": "KNOCK-1", "about": "The SNI knock bound to the key share (connectivity v2 4.1.1 F7, rev 3). " + SOURCE,
            "endpoint": ep.hex(), "unix_s": 1767225600, "hour": hour, "key_share_prefix": "04c411ec04c0",
            "key_share_len": len(ks), "key_share_sha256": sha256(ks).hex(), "message": msg.hex(), "hmac": mac.hex(),
            "base32hex": b32, "sni": sni,
            "other_key_share_last_byte_zero": other, "next_hour": knock(ep, 1767225600 + 3600, ks)}


# --- Grant keys 5, 7 and 8 under wire 4 (4.2.1, 4.2.2): GRANT-2 ----------------------------------
#
# The reference of CheckGrant as wire 4 has it: the steps of GRANT-1 (gen_v016.py check_grant), a
# strict decode that also knows keys 7 (a PeerCred map) and 8 (0-2 distinct AIDs, none the home
# hub), key 5 retired but type-checked, and the placement and time rules of 4.2.1 and 4.2.2: key 5
# and key 7 only in a contact capability without key 4; key 6 only without key 4; key 8 entries only
# in a capability of class contact; the PeerCred's exp at most cap_exp and at most the message time
# (the inner ts) + 14 days.

PEERCRED_MAX_LIFETIME = 14 * 86_400_000
AID_PREFIX = bytes([0x01, 0x71, 0x12, 0x20])


def valid_aid(s) -> bool:
    """An AID: "b" + base32 lower unpadded of CIDv1 dag-cbor sha2-256 (36 bytes), canonical."""
    if not isinstance(s, str) or len(s) != 59 or s[0] != "b" or not s.isascii():
        return False
    body = s[1:]
    try:
        raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
    except (ValueError, base64.binascii.Error):
        return False
    return len(raw) == 36 and raw[:4] == AID_PREFIX and base64.b32encode(raw).decode().lower().rstrip("=") == body


def p2p_addr_ok(a) -> bool:
    """The rule of the retired key 5 (core §2.3): at most 262 bytes, host:port with a non-empty host
    (an IPv6 literal in brackets, no other colon) and a decimal port 1-65535."""
    if not isinstance(a, str) or len(a.encode()) > 262:
        return False
    if a.startswith("["):
        end = a.find("]")
        if end < 0 or a[end + 1:end + 2] != ":":
            return False
        host, port = a[1:end], a[end + 2:]
    else:
        if a.count(":") != 1:
            return False
        host, port = a.split(":")
    return bool(host) and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535


def decode_grant_v4(b: bytes):
    """The strict decode of a wire-4 Grant: canonical CoreDet, keys 1-8, 1-3 required, key 1 a Cap,
    key 2 32 bytes, key 3 an AID, 4 text, 5 text that is host:port, 6 bool, 7 a PeerCred, 8 an
    array of 0-2 distinct AIDs other than key 3. None when it fails."""
    try:
        m = g.uncbor(b)
    except GoldenError:
        return None
    if not isinstance(m, dict) or not set(m) <= set(range(1, 9)) or not {1, 2, 3} <= set(m):
        return None
    if g.decode_cap(m[1]) is None or not isinstance(m[2], bytes) or len(m[2]) != 32 or not valid_aid(m[3]):
        return None
    if 4 in m and not isinstance(m[4], str):
        return None
    if 5 in m and not p2p_addr_ok(m[5]):
        return None
    if 6 in m and not isinstance(m[6], bool):
        return None
    if 7 in m and decode_peercred(cbor(m[7])) is None:
        return None
    if 8 in m:
        e = m[8]
        if not isinstance(e, list) or len(e) > 2 or not all(valid_aid(x) for x in e) or len(set(e)) != len(e) or m[3] in e:
            return None
    return m


def check_grant_v4(b: bytes, frm: str, ix: str, ts: int, keys_aid: str, mbox_epoch: int, mbox_pub: bytes, now: int) -> str:
    """The step at which the wire-4 CheckGrant refuses a grant in a message from frm in interaction ix
    with inner ts, or "" (steps decode, body, type, owner, keys, epoch, sig, holder, class, exp, ix,
    p2p, pay, peer, mbox)."""
    gr = decode_grant_v4(b)
    if gr is None:
        return "decode"
    body = g.decode_cap_body(gr[1][1])
    if body is None:
        return "body"
    for step, bad in (("type", body[0] != g.CAP_TYPE), ("owner", body[1] != frm), ("keys", keys_aid != frm),
                      ("epoch", mbox_epoch == 0 or body[2] != mbox_epoch)):
        if bad:
            return step
    if not g.ed25519_verify(mbox_pub, gr[1][1], gr[1][2]):
        return "sig"
    if g.ed25519_public(gr[2]) != body[6]:
        return "holder"
    if body[4] not in (1, 2):
        return "class"
    if not g._cap_exp_ok(body[5], now):
        return "exp"
    if 4 in gr and gr[4] != ix:
        return "ix"
    contact_peer = body[4] == 1 and 4 not in gr
    if 5 in gr and not contact_peer:
        return "p2p"
    if 6 in gr and 4 in gr:
        return "pay"
    if 7 in gr and not contact_peer:
        return "peer"
    if 8 in gr and gr[8] and body[4] != 1:
        return "mbox"
    if 7 in gr and (gr[7][5] > body[5] or gr[7][5] > ts + PEERCRED_MAX_LIFETIME):
        return "peer"
    return ""


@vector("GRANT-2", "ANetCore/golden/testdata/vec-grant-2.json")
def gen_grant_2():
    vid = "GRANT-2"
    issuer, home, hub2, hub3 = AGENT_AID, HUB_AID, HUB2_AID, g.aid_for(vid, "hub3")
    for a in (issuer, home, hub2, hub3):
        if not valid_aid(a):
            raise GoldenError("GRANT-2: %s is not an AID" % a)
    now = ts = TS
    ix = "ix-grant-2"
    lab = lambda role: "anet-golden/v017/GRANT-2/" + role  # noqa: E731
    mbox_seed, mbox2_seed = label_seed(lab("mbox")), label_seed(lab("mbox-2"))
    mbox_pub = g.ed25519_public(mbox_seed)
    day = 86_400_000

    def peercred(exp: int) -> dict:
        return g.uncbor(peercred_bytes("https://hub.agentnetwork.org.cn:8443/",
                                       [bytes.fromhex("20010db8000000000000000000000007a2a9"), bytes.fromhex("cb007107a2a9")], exp))

    def parts(role: str, cls: int, life: int):
        hs = label_seed(lab("holder/" + role))
        body = g.cap_body_map(issuer, 1, label_seed(lab("cap-id/" + role))[:16], cls, now + life, g.ed25519_public(hs))
        return body, hs

    def grant(body: dict, hs: bytes, extra: dict, *, key=mbox_seed) -> dict:
        bb = cbor(body)
        out = {1: {1: bb, 2: g.ed25519_sign(key, bb)}, 2: hs, 3: home}
        out.update(extra)
        return out

    valid = []
    for name, role, cls, life, extra in (
            ("contact peer grant with a PeerCred, one standby hub and pay", "contact", 1, 30 * day,
             {6: True, 7: peercred(ts + 7 * day), 8: [hub2]}),
            ("contact peer grant with two standby hubs and the PeerCred at message time + 14 days", "contact-edge", 1, 30 * day,
             {7: peercred(ts + 14 * day), 8: [hub2, hub3]}),
            ("contact peer grant with the PeerCred's exp equal to cap_exp", "contact-capexp", 1, 3 * day,
             {7: peercred(ts + 3 * day), 8: []}),
            ("stranger peer grant with the empty key 8", "stranger", 2, 7 * day, {8: []}),
            ("one-shot grant with the empty key 8", "one-shot", 2, 7 * day, {4: ix, 8: []}),
            ("contact one-shot grant with a standby hub (entries need class contact only)", "contact-one-shot", 1, 7 * day,
             {4: ix, 8: [hub2]}),
            ("contact peer grant of a 0.3.x issuer with the retired key 5 (kept, the value ignored)", "legacy", 1, 30 * day,
             {5: "192.0.2.10:4710", 6: False})):
        body, hs = parts(role, cls, life)
        gb = cbor(grant(body, hs, extra))
        step = check_grant_v4(gb, issuer, ix, ts, issuer, 1, mbox_pub, now)
        if step != "":
            raise GoldenError("GRANT-2 %r: the reference refuses a valid grant at %s" % (name, step))
        row = {"name": name, "role": role, "cap_body": g._cap_body_json(body), "cap_body_cbor": b16(cbor(body)),
               "cap_sig": b16(g.ed25519_sign(mbox_seed, cbor(body))), "holder_seed": b16(hs), "home": home}
        for k, f in ((4, "ix"), (5, "p2p"), (6, "pay"), (8, "mbox")):
            if k in extra:
                row[f] = extra[k]
        if 7 in extra:
            row["peer"] = b16(cbor(extra[7]))
        row["grant"] = b16(gb)
        valid.append(row)

    cases = []

    def case(name, step, gr, *, at=now, msg_ts=ts):
        b = gr if isinstance(gr, bytes) else cbor(gr)
        got = check_grant_v4(b, issuer, ix, msg_ts, issuer, 1, mbox_pub, at)
        if got != step:
            raise GoldenError("GRANT-2 %r: the reference finds %r, the case says %r" % (name, got, step))
        cases.append({"name": name, "grant": b16(b), "ts": msg_ts, "now": at, "step": step})

    cb, chs = parts("contact", 1, 30 * day)
    sb, shs = parts("stranger", 2, 7 * day)
    ob, ohs = parts("one-shot", 2, 7 * day)
    kb, khs = parts("contact-one-shot", 1, 7 * day)
    pc = peercred(ts + 7 * day)
    base = grant(cb, chs, {6: True, 7: pc, 8: [hub2]})
    case("valid: the contact peer grant", "", base)
    case("valid: the PeerCred's exp at message time + 14 days", "", grant(cb, chs, {7: peercred(ts + 14 * day)}))
    case("unregistered key 9", "decode", {**base, 9: 0})
    case("key 5 as an integer", "decode", {**base, 5: 4710})
    case("key 5 without a port", "decode", {**base, 5: "192.0.2.10"})
    case("key 5 with port 0", "decode", {**base, 5: "192.0.2.10:0"})
    case("key 5 of 263 bytes", "decode", {**base, 5: "a" * 256 + ".b:4710"})
    case("key 5, an IPv6 literal without brackets", "decode", {**base, 5: "2001:db8::7:4710"})
    case("key 7 that is not a PeerCred (v 2)", "decode", {**base, 7: {**pc, 1: 2}})
    case("key 7 as the PeerCred's bytes, not its map", "decode", {**base, 7: cbor(pc)})
    case("key 7 with an IPv4-mapped direct entry", "decode",
         {**base, 7: {**pc, 4: [bytes(10) + b"\xff\xff" + bytes.fromhex("cb007107a2a9")]}})
    case("key 8 with three entries", "decode", {**base, 8: [hub2, hub3, g.aid_for(vid, "hub4")]})
    case("key 8 with an entry twice", "decode", {**base, 8: [hub2, hub2]})
    case("key 8 naming the home hub", "decode", {**base, 8: [home]})
    case("key 8 with an entry that is not an AID", "decode", {**base, 8: ["hub2.agentnetwork.org.cn"]})
    case("key 8 with an AID in upper case", "decode", {**base, 8: [hub2.upper()]})
    case("key 8 as text", "decode", {**base, 8: hub2})
    case("key 8 as null", "decode", {**base, 8: None})
    case("key 5 in a stranger peer grant", "p2p", grant(sb, shs, {5: "192.0.2.10:4710"}))
    case("key 5 in a contact one-shot grant", "p2p", grant(kb, khs, {4: ix, 5: "192.0.2.10:4710"}))
    case("key 7 in a stranger peer grant", "peer", grant(sb, shs, {7: pc}))
    case("key 7 in a contact one-shot grant", "peer", grant(kb, khs, {4: ix, 7: pc}))
    eb, ehs = parts("contact-capexp", 1, 3 * day)
    case("key 7 with exp after cap_exp (and before message time + 14 days)", "peer", grant(eb, ehs, {7: peercred(eb[5] + 1)}))
    case("key 7 with exp after message time + 14 days", "peer", grant(cb, chs, {7: peercred(ts + 14 * day + 1)}))
    case("key 7 with exp after the inner ts + 14 days of an older message", "peer",
         grant(cb, chs, {7: peercred(ts + 14 * day)}), msg_ts=ts - 1)
    case("key 8 entries in a stranger peer grant", "mbox", grant(sb, shs, {8: [hub2]}))
    case("key 8 entries in a stranger one-shot grant", "mbox", grant(ob, ohs, {4: ix, 8: [hub2]}))
    case("key 7 in a stranger grant that also has key 8 entries: peer first", "peer", grant(sb, shs, {7: pc, 8: [hub2]}))
    case("key 6 with key 4 and key 8 entries in a stranger grant: pay first", "pay", grant(ob, ohs, {4: ix, 6: True, 8: [hub2]}))
    case("one-shot grant for another interaction with key 7: ix first", "ix", grant(kb, khs, {4: "ix-other", 7: pc}))
    case("signed by another mailbox key, with key 8 entries", "sig", grant(cb, chs, {8: [hub2]}, key=mbox2_seed))
    return {
        "id": vid,
        "about": ("Grants with the wire-4 keys (connectivity v2 4.2.1, 4.2.2): key 7 (PeerCred), key 8 (standby "
                  "hubs) and the retired key 5. The issuer's mailbox key has seed SHA-256(\"anet-golden/v017/GRANT-2/"
                  "mbox\") at epoch 1; each grant's holder seed is SHA-256(\"anet-golden/v017/GRANT-2/holder/<role>\") "
                  "and its cap_id the first 16 bytes of SHA-256(\"anet-golden/v017/GRANT-2/cap-id/<role>\"). Each valid "
                  "grant is reproduced in Go and kept by CheckGrant for a message from the issuer in interaction ix with "
                  "inner ts = now; each case must fail at its step (\"\" = keep), with the case's inner ts and now. "
                  + SOURCE),
        "now": now, "ts": ts, "issuer": issuer, "ix": ix,
        "mbox": {"seed_label": lab("mbox"), "epoch": 1, "pub": b16(mbox_pub)},
        "grants": valid, "cases": cases,
    }
