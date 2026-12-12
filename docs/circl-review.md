# Review note: CIRCL in package `peertoken`

Package `peertoken` (connectivity v2 §4.3.2) uses the RFC 9497 VOPRF of Cloudflare CIRCL for the
relay admission tokens. This note records the pinned version, the APIs used, what was checked in
their source and what `peertoken` adds on top. It is a scoped review of the code paths used, not an
audit of the library.

## Version

| Module | Version | go.sum `h1:` |
|---|---|---|
| `github.com/cloudflare/circl` | v1.6.5 | `O64F26HEqNhznd/hrC5KZXVKYuKM2rx4deZDTc4ihQA=` |
| `github.com/bwesterb/go-ristretto` | v1.2.4 (required by CIRCL) | `8HUl/bYdUaLakTdT2mfYomzPego+qjs5dOrYgAo3+J0=` |

Both hashes match the Go checksum database. An upgrade is a change of its own: it repeats this
review for the paths below and must leave TOKEN-1 and the Python cross-check
(`golden/py/gen_v017.py`) unchanged.

## Suite and mode

Suite `oprf.SuiteRistretto255` (ristretto255, SHA-512), mode `oprf.VerifiableMode` (0x01). The mode
is part of every domain separation tag (`contextString = "OPRFV1-" || 0x01 || "-ristretto255-SHA512"`),
so key derivation, hash-to-group, the DLEQ proof and finalisation all depend on it: base mode or POPRF
mode give other keys and outputs. TOKEN-1 pins the result.

## APIs used and findings

| API | Use | Checked in the source | Added by `peertoken` |
|---|---|---|---|
| `oprf.DeriveKey(suite, VerifiableMode, seed, info)` | per-week key from `HMAC-SHA256(master, label \|\| 0x00 \|\| kid)`, info `anet-peer-token/1` | RFC 9497 §3.2.1 DeriveKeyPair: input `seed \|\| I2OSP(len(info), 2) \|\| info \|\| counter`, DST `"DeriveKeyPair" \|\| contextString`, retry on a zero scalar; the seed must be 32 bytes | master secret length checked (32 bytes) |
| `oprf.NewVerifiableServer(...).Evaluate` | issuance | evaluates every element and proves with `dleq.Prover.ProveBatchRFC9497`, proof randomness from `crypto/rand` (go-ristretto `Scalar.Rand` reads 64 bytes and reduces; the `io.Reader` argument of `RandomScalar` is ignored) | **does not refuse the identity element** (second review N-11): every blinded element is decoded strictly first (32 bytes, canonical encoding, not the identity); batch of 1 to 4 |
| `oprf.VerifiableServer.VerifyFinalize` | redemption | recomputes the output with `FullEvaluate` and compares with `crypto/subtle.ConstantTimeCompare` | nonce 32 bytes and output 64 bytes checked first |
| `oprf.NewVerifiableClient(...).DeterministicBlind` | client blinding (random blinds from `RandomNonZeroScalar` in production, fixed blinds for vectors) | refuses a zero blind, an identity hash-to-group result and an identity blinded element | nonce length; batch size |
| `oprf.VerifiableClient.Finalize` | proof check and output | `validate` refuses mismatched counts and identity elements; `dleq.Verifier.VerifyBatchRFC9497` with the fixed generator; finalisation hash `I2OSP(len(input),2) \|\| input \|\| I2OSP(len(element),2) \|\| element \|\| "Finalize"` with SHA-512 | the answer's `kid` and element count must match the request (N-11); every evaluated element decoded strictly |
| `dleq.Proof.UnmarshalBinary` | proof decoding | exactly 64 bytes; both scalars decoded with go-ristretto `SetBytesStrict` (canonical, below the group order) | none needed |
| `dleq.Prover.ProveBatchWithRandomnessRFC9497` | vectors only (fixed proof randomness) | the RFC 9497 transcript (`ProveBatchRFC9497` calls it with a random scalar) | not reachable from production code |
| `oprf.PublicKey.UnmarshalBinary` | hub record token keys | refuses the identity; its comment notes that several encodings of one point may be accepted (this concerns the NIST curves; ristretto255 decoding is canonical) | the key is decoded strictly and re-encoded first (`ParsePublicKey`) |
| `group.Ristretto255` element decoding | every element | go-ristretto `SetRistretto` implements RFC 9496 decoding: refuses `s >= p`, negative `s`, non-square, negative `t` and `y = 0`; it **accepts the identity** (all-zero bytes) | identity refused; re-encoding compared with the input |
| `group.Ristretto255.HashToElement`, `HashToScalar` | hash-to-group of token inputs; test blinds | `expand_message_xmd` with SHA-512 to 64 bytes, two Elligator maps added (RFC 9380 Appendix B); `HashToScalar` reduces 64 bytes mod the group order | cross-checked by the independent Python implementation |

Not used: base mode, POPRF mode, the NIST suites, `GenerateKey`, `Client.Blind` (its blinds come
from `RandomScalar`, which may return zero with negligible probability; `peertoken` draws
`RandomNonZeroScalar` itself and calls `DeterministicBlind`).

Not re-audited in this review: the constant-time behaviour of go-ristretto's field and scalar
arithmetic and of its scalar multiplication. The server's secret is used in `Mul` on attacker-chosen
elements; a timing leak there would be a finding for the library, not for this package.

## Cross-check

`golden/py/gen_v017.py` implements ristretto255 (RFC 9496), `expand_message_xmd`, hash-to-group
(RFC 9380) and the VOPRF (RFC 9497) from the RFC texts without CIRCL, checks them against the
RFC 9497 Appendix A.1.1 test vectors (ristretto255-SHA512, VOPRF mode) and regenerates TOKEN-1 bit
for bit.
