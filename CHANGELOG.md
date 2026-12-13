# Changelog

## v0.17.4 - 2026-12-13

Large messages are sealed, opened and parsed with far fewer copies of the payload, and the wire
registry describes the payload storage of the daemon's schema 4 and 5. No wire byte, golden
vector or refusal changes; the Python cross-check reproduces every vector.

### Changed

- **Sealing, opening and parsing a large envelope copy the payload once at most.** The field
  maps of the outer envelope, the Wrap and the inner went through the general CoreDet decoder
  and encoder at every step, which copied a large byte string several times (decode, canonical
  re-encode, and `coredet.Marshal`'s own decode of what it wrote). A field-map codec
  (`seal/fastcodec.go`) now reads large byte strings in place and writes each encoding once into
  a buffer of its exact size; Seal writes the inner straight into the Wrap and the body straight
  into the inner. Every check is still made by the general path, on a skeleton of the map in
  which each large byte string is replaced by the empty one (a definite-length byte string has
  no rule on its content), and any input the fast path cannot classify goes to the general path,
  which decides. For the body of a 4 MiB call (5.59 MB, a 5.64 MB envelope), measured on the
  build host, median of five alternating runs:

  | Step | v0.17.3 | v0.17.4 | Allocated |
  |---|---|---|---|
  | `Seal` | 128.6 ms | 54.3 ms | 94.9 MB to 17.0 MB |
  | `Open` | 141.8 ms | 41.0 ms | 123.7 MB to 5.7 MB |
  | `ParseOuter` | 25.8 ms | 0.03 ms | 33.9 MB to 0 |
  | `EnvDigest` | 55.9 ms | 31.0 ms | 28.2 MB to 0 |
  | `SetAccess` | 52.7 ms | 6.3 ms | 62.1 MB to 5.7 MB |
  | One call as ANet makes it (sender: `Seal`, `SetAccess` twice, `EnvDigest`; receiver: `ParseOuter`, `Open`, `EnvDigest`) | 514.6 ms | 166.5 ms | 433.2 MB to 33.9 MB |

  Most of what remains is the four SHA-256 passes the wire format requires (the body digest of
  the signature preimage on each side, and env_digest on each side); this host has no SHA
  instructions, so they cost about 31 ms each here and a fraction of that on hardware that has
  them.
- **`SealedEnvelope.CT` from `ParseOuter` and `Open` may share memory with the envelope passed
  in, and `Opened.Inner.Body`, `KEL` and `Keys` may share memory with the decrypted plaintext.**
  They do when the value is large enough for the fast path. A caller that changes the envelope
  bytes after parsing copies `CT` first; a kept `SealedEnvelope` or `CT` keeps the whole envelope
  reachable, and a kept `Body`, `KEL` or `Keys` keeps the whole plaintext (body and pad) reachable,
  so a caller that keeps one long copies it. `Inner.MID` and `Inner.Sig`, which callers keep, are
  copies, as are `KID`, `Enc` and every other decoded value.
- **`Seal` reads the body once.** It writes `inner.Body` into the inner encoding and signs over
  the digest of that copy, so the signed body is the body sent even if the caller's slice changes
  while the signer runs; the inner must still not change until `Seal` returns. This costs no copy:
  the call above measured 168.5 ms after the change (median of five runs).
- **The registry describes the daemon's payload storage (connectivity v2 section 4.4.5).** The
  storage section lists `outbox_blob(row_id, part, data)`, which keeps only part 2 (the current
  version's envelope) from schema 5; `ix_blob(id, ix, digest, refs, data)` with its segment
  lists, reference counts and migration; the nine `_ref` columns (`interaction.goal_ref`,
  `request_doc_ref`, `result_ref`, `message.body_ref`, `attachment.data_ref`,
  `outbox.body_ref`, `pending.delegate_ref`, `attachments_ref`, `followups_ref`), whose replaced
  columns hold NULL or the empty value; and `outbox.body` and `outbox.envelope` as NULL from
  schema 4. Version row V16 gives `user_version` 5 for `interactions.db` and 4 for `hub.db`.
- **`PeerAdmission` key 4 is the admission request's `ts` rounded down to the full hour**, so
  that `admit.cbor` dates a redemption no more finely than `exp` does.

### Added

- **Benchmarks of the large-message path** (`seal/bench_test.go`: `BenchmarkLargeSeal`,
  `BenchmarkLargeOpen`, `BenchmarkLargeParse`, `BenchmarkLargeCall` at 4, 5.59 and 6 MB).
- **Tests that the fast codec takes the general path's decisions.** Large envelopes, Wraps and
  inners and some thirty variants of each (non-canonical and indefinite heads, keys out of order
  or repeated, trailing or missing bytes, text that is not UTF-8, nested repeated keys, tags,
  deep nesting) are decided alike by both paths; `marshalFields` writes the bytes of
  `coredet.Marshal` and fails when it fails; the one-pass Wrap is the padded Wrap; `EnvDigest`
  is the general digest; a large message seals and opens on one layer and on two; a signer that
  changes the caller's body still yields the body it signed; an opened `MID` and `Sig` share no
  memory with the plaintext. The fuzz
  target `FuzzFastFieldsAgree` checks the same agreement (1.7 million inputs before release).
  The registry tests cover the payload storage and the admission `ts`.

## v0.17.3 - 2026-12-13

The wire registry lists the token client's timing file, which ANet 0.4.0 writes under
`<home>/node/`. No existing key, reason or golden vector changes.

### Added

- **`<home>/node/tokenplan.cbor` (`PeerTokenPlanFile`, `PeerTokenPlan`).** The token client's
  timing state per relay hub across restarts (connectivity v2 section 4.3.2, N-4, N-9), so that a
  restart neither repeats the weekly issuance request, nor redeems within 10 to 60 minutes of an
  issuance, nor draws the re-admission time anew: `{1: v = 1, 2: plans}`, where each plan is
  `{1: hub tstr (AID), 2: issued_kid uint, 3: planned_kid uint, 4: issue_at uint ms,
  5: redeem_after uint ms, 6: readmit uint ms, 7: readmit_exp uint ms}`; keys 6 and 7 are present
  together or not at all, and 0 means none. Mode 0600; at most one entry per hub in increasing
  byte order; a damaged file reads as empty, a damaged entry is ignored and a repeated hub takes
  the later entry. The file holds no AID of a hosted identity, no endpoint ID, no token and no
  mark of which identity signed for a week's tokens, and it keeps no past time: `issue_at` is
  written as 0 once that week's issuance has been made or refused, `redeem_after` as 0 once it has
  passed, and keys 6 and 7 are omitted once the planned re-admission has been made.
- **Tests.** The two objects and their keys; the bytes ANet writes pass the registry-driven strict
  check, and an entry with only one of keys 6 and 7, a missing or extra key, or an empty hub is
  refused; the path cache, admission and token plan entries hold no identity AID, signer mark or
  token (SR-5), and the token plan states its clearing rule. The golden index lists both objects
  as covered by no vector. `docs/wire-keys.md` is regenerated.

### Changed

- **`PeerKeyFile` describes the endpoint keys kept for withdrawal.** After a rotation the node
  keeps each old endpoint key as `<home>/node/peer.key.withdraw-<h>` (`<h>`: lowercase hex of the
  first 8 bytes of its public key), mode 0600, in the encoding of `peer.key`, until no admission
  names its endpoint. Only the description changes.

## v0.17.2 - 2026-12-12

The wire registry lists the node's two remaining peer files, which ANet 0.4.0 writes under
`<home>/node/`. No existing object, key, reason or golden vector changes.

### Added

- **`<home>/node/paths.cbor` (`PeerPathFile`, `PeerPath`).** The direct-path cache of
  connectivity v2 section 4.4.2: `{1: v = 1, 2: paths}`, where each path is
  `{1: endpoint bstr 32, 2: addr bstr, 3: at uint ms, 4: rtt_ms uint}`; `addr` is encoded as an
  entry of PeerCred key 4 and `rtt_ms` is optional on read. At most 1,000 entries, one per
  endpoint in increasing byte order, none older than 24 hours.
- **`<home>/node/admit.cbor` (`PeerAdmitFile`, `PeerAdmission`).** The relay admission state of
  section 4.3.2: `{1: v = 1, 2: admissions}`, where each admission is
  `{1: hub tstr (AID), 2: endpoint bstr 32, 3: exp uint ms, 4: ts uint ms}`, at most one per hub
  in increasing byte order.
- **Tests.** The four objects are closed, local and owned by CORE with the keys above; the bytes
  that ANet's `internal/peerlink` writes pass a registry-driven strict check, and a missing
  required key, an extra key, a wrong size or a wrong type is refused. The golden index lists the
  objects as covered by no vector, as for the node's other local files. `docs/wire-keys.md` is
  regenerated.

## v0.17.1 - 2026-12-12

Registry corrections and additions from the implementations of the hub push and watch channels
and of the node process (connectivity v2 revision 5: Appendix B.4, sections 3.2 and 3.5.1): one
hub storage table and the node's service names. No reason status, frame, field, key or
`wire/wsframe` behaviour changes, and no golden vector changes a byte. ANetHub 0.4.0 tests its
push and watch routes against this version.

### Changed

- **The upgrade refusals of `/v4/push` and `/v4/watch` carry the status of their reason.** The
  answer text of both routes stated 426 for a request without an upgrade. A reason code has one
  status everywhere: 426 is only `wire_too_old` (an older or absent `X-ANet-Wire`), a newer wire is
  400 `wire_too_new`, and a request that is not a WebSocket upgrade or does not offer the
  subprotocol is 400 `bad_request`, so that a proxy that strips `Upgrade` never tells a node to
  update. On push, any of `X-ANet-AID/TS/Seq/Sig` on the upgrade is also 400 `bad_request`. Both
  routes now list `bad_request` in `reasons`, and their notes state that a method other than GET is
  404 `not_found` before any other check.
- **The close-code notes state when a close asks for back-off.** On push, close 4503 always
  follows `bye` `overloaded` or `shutdown`, and a 4503 without a preceding `bye` is treated as a
  `bye` without `retry_after`; close 4000 asks for no back-off, is not used on push by hub 0.4.0
  and never follows `bye`. On watch, which has no `bye`, close 4503 also ends a watch whose first
  answer for its `via_hub` row cannot be given; no `status` is sent and the node uses
  `POST /relay/status`. The hub reasons `overloaded` and `shutdown` note that close 4503 follows
  the `bye`. `docs/wire-keys.md` is regenerated.

### Added

- **The hub table `relay_dack_via`.** The watching hub's custody copy of a peer's dack for a
  `via_hub` row (connectivity v2 section 3.2, H1 review M-3):
  `relay_dack_via(handle, via_hub, dack, exp) PK(handle, via_hub)`. A copy is saved only on the
  watch path, for an item the watch connection asked about, and committed before the `status` frame
  that carries it. It is insert only and lives `DAckTTL` (7 days); `got`, or a later
  `POST /relay/status` that answers the item done, cuts it to `DAckFetchedTTL` (10 minutes). Only
  a query that names that `via_hub` reads it. The table is separate from `relay_dack` and does not
  count against `MaxDAckRows`: each peer hub has a quota of 100,000 rows, past which only that
  peer's oldest rows are evicted and the counter `dack_via_evicted` for that peer hub is raised.
  It holds no rid, no address and nothing of the connection, and is in the hub storage tables and
  in the backup `never` list. `docs/wire-keys.md` is regenerated.
- **The node's service names `anet-node` and `anet-node-`.** `anet-node` names the node of the
  account's `~/.anet`; any other home is `anet-node-<h>`, where `<h>` is the lowercase hex of the
  first 8 bytes (16 hex digits) of SHA-256 over the bytes of the resolved home path (made
  absolute, cleaned, symbolic links evaluated). The service managers use the name as the systemd
  user unit `<name>.service`, the launchd label `org.anet0.<name>` and the scheduled task
  `\ANet\<name>`; a standalone node installs no service. Both are registered strings of class
  `name`, so the scan accepts them in ANet. `docs/wire-keys.md` is regenerated.
- **Registry tests for reason statuses, close codes, hub storage and service names.** A reason code that carries
  an HTTP status has the same status in every namespace, and no text of the register names a
  reason with another status; the push and watch routes list the upgrade refusals and name each
  error status with its reason; the push and watch close notes keep the back-off rules above;
  `relay_dack_via` is declared with its key and its own bound per peer hub, and every `relay_`
  table of the hub is outside the backup; both service names are registered with their hash input and manager forms.

## v0.17.0 - 2026-12-12

The kernel of connectivity v2: hub wire 4, the federation roster and hub records, the peer link,
and unlinkable relay admission tokens. ANet 0.4.0 and ANetHub 0.4.0 require this version. Hub
wire 3 remains: its objects keep their encodings, identities are kept, and no golden vector of
v0.16 changed a byte.

### Added

- **Wire registry 0.4.0.** Hub wire 4 with a side (`signed`, `anonymous`, `by-access`,
  `peer-hub`) on every route; the routes `/v4/push`, `/v4/watch`, `/v4/mailbox/standby`,
  `/v4/hubs`, `/v4/hub/record`, `/v4/relays`, `/v4/peer/tokens`, `/v4/peer/admit`,
  `/v4/peer/withdraw` and the `/fed/v4` routes; the WebSocket frames of the push, watch and
  federation event channels with their close codes (`ws_frames`); new hub reasons, signing
  labels and relayauth actions (`push`, `peer_token`, `standby`, `standby_leave`,
  `fed_peer_admit`, `fed_peer_ban`, `fed_standby_bucket`, `fed_roster`, `fed_events`).
  `docs/wire-keys.md` is regenerated.
- **Grant keys 7 and 8, and `seal.PeerCred`.** Key 7 carries the issuer's peer credential
  (endpoint ID, relay URL, up to four direct addresses, expiry, optional relay pin) and only in a
  contact peer capability; its expiry is at most `cap_exp` and the message time plus 14 days. Key
  8 lists up to two standby mailbox hubs, with entries only in a capability of class contact.
  Key 5 is retired: never written, still type-checked and placed, then ignored. IPv4-mapped
  direct addresses are refused.
- **`relayauth.PushBody`, `PushPreimage` and `Authority`** for the signed `sub` frame of the push
  channel, bound to the authority the node dialled.
- **`identity.CheckStandbyNotice`** and the standby time helpers (`NoticeHour`, `StandbyStale`,
  `StandbyExpDay`, `StandbyExpired`).
- **Package `fedroster`.** The federation roster with federation key state, key transitions,
  chains of key-changing rosters, expiry and grace, and the promotion window of a `next_key`
  (void 7 days after its introducing roster expires, `ErrRosterKeyVoid`) with a key epoch for
  recovery (`StartKeyState`). Hub records verified against the roster, the hub's KEL and the
  token-key log: a token key is immutable per hub and week (`ErrEquivocation`), and
  `TokenKeyLog.Confirmed` is the second-source test a node applies before it requests tokens.
- **Package `peerwire`.** The peer link header and answer (`LinkDeliver`, `LinkAnswer`) with
  their framing, the node's peer key file, and the SNI knock bound to the ClientHello key share.
- **Package `peertoken`.** Relay admission tokens with the RFC 9497 VOPRF (ristretto255-SHA512,
  verifiable mode): per-week key derivation, batched issuance with a DLEQ proof, the client's
  blinding, verification and finalisation, the server's redemption check, the proofs of
  possession of admission and withdrawal, the request bodies and the token file.
- **Package `wire/wsframe`.** Strict validation of push, watch and federation event frames
  against the registry.
- **Dependency `github.com/cloudflare/circl` v1.6.5** (with `github.com/bwesterb/go-ristretto`
  v1.2.4), pinned and reviewed in `docs/circl-review.md`; `docs/scope.md` lists it.

### Changed

- **The seal field decoders accept only canonical scalar values.** `rawUint`, `rawText` and
  `rawBytes` re-encode each value and refuse a longer-than-needed head or an indefinite-length
  string, closing the gap that `decodeFields` left for values inside a canonical map (found by
  fuzzing the PeerCred decoder). A conforming writer never produces such a value.
- **Grant key 8 entries require class contact only**, as connectivity v2 4.2.1 states.

### Golden vectors

- Every vector of Appendix A of the connectivity v2 design (PUSH-1, TOKEN-1, PEERADMIT-1,
  PEERWITHDRAW-1, FEDADMIT-1, FEDBAN-1, FEDSTANDBY-1, STANDBY-1, PEERCRED-1, PEERCRED-2,
  GRANT-KEY8-1, GRANT-KEY8-2, PEERKEY-1, LINK-1, ROSTER-1, HUBREC-1, KNOCK-1), with GRANT-2 for
  Grant keys 5, 7 and 8, is reproduced bit for bit in Go and by `golden/py/gen_v017.py`, an
  independent Python implementation of ristretto255 (RFC 9496), hash-to-group (RFC 9380) and the
  VOPRF (RFC 9497) checked against the RFC test vectors. `golden/testdata/ws-frames-v4.json`
  holds a valid and an invalid example of every frame and reason.

### Known limits

- **A party offline across a federation key transition for more than 37 days cannot follow it.**
  It sees `ErrRosterKeyVoid` and recovers through a binary of a higher key epoch, which discards
  its key state; its roster `seq` floor then restarts, a rollback staying bounded by the 30-day
  expiry.
- **The token-key rules depend on the caller.** `VerifyRecord` must be given the roster hub of the
  authenticated connection that carried a record as its source, never a value from the answer;
  two colluding roster hubs defeat the second-source rule by design.

## v0.16.2 - 2026-10-23

### Changed

- **The wire registry lists the additions of ANet 0.3.9.** `wire/registry.json`
  gains the local metadata key `anet.admitted` (a provider-side backend learns
  that the node's service admitted the peer) and 12 user reasons:
  `not_agent_tool`, `runner_unsupported`, `runner_agent_not_allowed`,
  `runner_job_invalid`, `model_proxy_unauthorized`, `model_budget_spent`,
  `turn_unauthorized`, `turn_tool_unknown`, `turn_call_invalid`,
  `turn_calls_spent`, `turn_service_failed` and `turn_tools_none`. Release 0.3.9
  of ANet requires them. `docs/wire-keys.md` is regenerated.

## v0.16.1 - 2026-10-17

### Changed

- **The wire registry lists the reason codes of coding-agent registration.**
  `wire/registry.json` (user reasons) gains 22 codes with the prefix `wire_`,
  used by `anet agents wire` and `anet agents unwire` (for example
  `wire_unknown_tool`, `wire_conflict`, `wire_io_failed`). Release 0.3.3 of
  ANet and ANetHub requires them. `docs/wire-keys.md` is regenerated.
- **The `coredet` source comments are in English.** No behaviour change.

## v0.16.0 - 2026-10-16

### Changed

- **The seal field decoder accepts only the canonical encoding.** The outer
  envelope, the access credential and every other field map read through it
  were taken in any spelling the CBOR decoder understood: an
  indefinite-length map, keys in another order, a longer-than-needed integer
  head. The first two left `EnvDigest` unchanged, so a third party could
  re-spell a sealed message without breaking its proof. `ParseOuter`,
  `EnvDigest` and `Open` now re-encode the fields and refuse a difference
  (bad-outer).
- **A KEL key of small order is refused.** An `icp`, `rot` or `dip` whose
  key is one of the 14 small-order Ed25519 encodings no longer replays;
  under such a key anyone can sign for the AID. The list moved to
  `identity.SmallOrderKey`; `seal` uses it for mailbox and holder keys as
  before.
- **`payment.ParseAmount` reads canonical decimal only, up to
  `math.MaxInt64`.** A leading zero or a value the ledger cannot hold is an
  error, so a caller can no longer forget the range check.
- **`relayauth.PreimageV2` percent-escapes `/` and `%` in action, aid and
  hub AID.** Valid values are unchanged; a caller that breaks the
  precondition can no longer shift a byte between two fields.

### Known limit

- **Evidence objects are judged at their own time.** `identity.VerifyObject`
  and `evidence.CheckV2` check a receipt against the key state in force on
  `completed_day`. Whoever holds a retired key can sign a receipt, and
  through its review key a review, for a past day, even after the key was
  rotated away (an emergency rotation included). The core has no
  arrival-time anchor for receipts. A consumer that relies on a receipt
  must anchor it to the time it first stored it, and refuse one whose
  `completed_day` falls before a key-state change it already knew of.

## v0.16.0-rc.4 — 2026-10-16

The fourth release candidate of the kernel of anet 0.3.0 and hub wire 3.
anet 0.3.0 and ANetHub 0.3.0 require this version in their `go.mod`.
No golden vector changed a byte: the strict decoder refuses more input,
the register follows what the hub and the daemon now send, and the
identity controller can drop a witness designation a hub refused.

### Changed

- **`coredet.UnmarshalStrict` refuses a CBOR null or undefined where a
  value must be.** The decoder takes both into the zero value without a
  word, so `81 f7` decoded into a list of one empty entry, and an object
  with a null member decoded as if the member were zero. No canonical
  encoder writes either. `UnmarshalStrict` now refuses an undefined
  anywhere, and a null wherever it would go into anything but a pointer,
  an interface or a `cbor.RawMessage`; the refusal is a `*NullError`
  (`errors.Is(err, ErrNullOrUndefined)`) naming the path. A type with its
  own `UnmarshalCBOR` is still given its bytes as they are and answers for
  itself. `coredet/coredettest` lists the decode sites of every registered
  object so that a test in each package can check that all of them refuse
  null and undefined.
- `wire.Negatives` still builds its negatives with a null for the added
  key; a strict decoder that still has a field for the key now refuses
  with `ErrNullOrUndefined` instead of for the key, and the negative test
  tells the two apart.

### Added

- `identity.Controller.DiscardPending` drops a pending witness
  designation that its hub refused for good: no hub accepted it, so
  dropping it forks nothing, and the identity can join another hub. Every
  other pending event (a rot, a dip, material without an event) may have
  reached a witness and is refused with `identity.ErrDiscardRefused`.

### Register

- User code `hub_publication_blocked`: a registration this node's own
  publication screen kept back; it is not retried.
- Local object `EvidenceQueueRecord`: one line of the daemon's evidence
  queue, a record written while a key event of the identity is pending,
  signed and chained once the event is adopted or dropped.
- Local projection key `anet.next`: the one command to copy and run, the
  `next` of the `anet.reason` row, on the tasks this node projects; the
  same source as the control-plane error body's `next`.
- Control-plane error body: `task_id` and `state`, for `message_id_reused`
  only (the task the message id already names, and its A2A state).
- Hub reason `source_rate` (429) on `POST /fed/v3/directory:bucket`,
  `POST /fed/v3/relay-status`, `POST /fed/v3/settle` and
  `POST /fed/v3/clear`, as on every `/fed/v3` POST (`/fed/v3/forward`
  already had it).
- `GET /agents/{aid}/keys` answers `not_found` also when the stored KEL
  is over the replay limit.
- Golden `FRAME-3` also covers a p2p frame with an unregistered member or
  a missing one.
- Transition list: the entries for `anet.final` and the retired relayauth
  action `p2p` are gone.

## v0.16.0-rc.3 — 2026-10-10

The third release candidate of the kernel of anet 0.3.0 and hub wire 3.
anet 0.3.0 and ANetHub 0.3.0 require this version in their `go.mod`.
Nothing rc.2 pinned changed a byte: LOCAL-1's file gained its client
member and is otherwise as it was. The KEL decoder refuses an entry
that carries no event, the register follows what the hub and the daemon
now send, and the Python generator reproduces the client's retry key and
digest.

### Changed

- **A KEL entry without an event does not decode.** `identity.UnmarshalKEL`
  returned no error for a null or undefined entry, an empty map or a map
  holding only the signature: such an entry decoded to a zero
  `SignedEvent` without the event's own decoder running, so a caller that
  only decoded took it for a KEL of that length, and `Replay` refused it
  later for the wrong reason (as a v0.2 KEL). Every entry must now carry
  its event; one that does not is a KEL that does not decode. The
  two-byte input that showed it is kept as a fuzz seed.

### Register

- `GET /agents/{aid}/keys` is registered: no authentication, answered
  only for agents registered at that hub, with `aid` and the key set and
  KEL in base64url (`keys`, `kel`); `unknown_aid`, and `not_found` while
  the agent has no key set to serve yet.
- Publishing a key set may be refused with `kel_invalid`, when the key
  history the hub holds cannot verify the new set; `keys_rollback` also
  covers a set whose `seq` is not above the stored one.
- Hub operator codes `hub_passphrase_too_short` and
  `hub_passphrase_not_utf8`, for the hub's own recovery passphrase.
- The daemon signs inner messages in `sealMessage` (the signer list named
  `sealWithOpts`).
- Storage: the hub's restore tables `restore_released` and `kel_hwm` and
  the agent row's `tip_seq` and `tip_head` are listed with what the hub
  keeps (descriptive; no wire value changes).
- Transition list: the hub's copy of evidence v1 (receipts and reviews,
  eight entries) is gone, as the hub now takes and serves evidence v2
  reviews only. The daemon's evidence v1 entries stay until it does too.

### Golden vectors

- LOCAL-1 gains its client part: the client key and client digest of a
  text message, a capability call whose args hold 9007199254740993, a
  message with two files and a payment decision, and two pairs of one
  message ID with two contents (9007199254740993 and 9007199254740992; 1
  and 1.0) whose digests differ. `gen_v016.py` writes the canon itself
  (member order and escapes of RFC 8785, the client's number literals
  kept as written) and reproduces the daemon's file byte for byte. The
  index has no open row left.

## v0.16.0-rc.2 — 2026-10-09

The second release candidate of the kernel of anet 0.3.0 and hub wire 3.
anet 0.3.0 and ANetHub 0.3.0 require this version in their `go.mod`. No
golden vector of rc.1 changed a byte. What changed is that decoders and
checks refuse values rc.1 let through, the register follows what the
daemon and the hub now send, one more vector pins the module objects,
and the `adp` package is gone.

### Changed

- **Keys of small order are refused.** An Ed25519 public key of small
  order is no key at all: anyone can make a signature that verifies under
  it. A key set whose mailbox signing key is one fails its structure
  check; a capability whose holder key is one is neither issued
  (`SignCap`) nor decoded; and `VerifyAccess` and `CheckGrant` refuse such
  a mailbox key at the signature step. Every key made from a seed passes.
- **Grant bounds.** A grant's `home` must be an AID (`identity.ValidAID`).
  Its `p2p`, when present, must be `host:port` with a host, a port from 1
  to 65535 and at most 262 bytes; a port too large to be a number is
  refused, not wrapped. `seal.ValidP2PAddr` lets an issuer leave out an
  address a grant could not carry.
- **Recovery files.** A passphrase that is not valid UTF-8 is refused
  with `identity.ErrPassphraseNotUTF8` by `CheckPassphrase`,
  `SealRecoveryFile` and `OpenRecoveryFile`: such bytes could not be typed
  again in a UTF-8 terminal. The AID in a recovery file's header and block
  must be an AID (`ValidAID`).
- **Preview frames.** `ValidatePreview` refuses a `msg_id` or `answers`
  longer than `delegation.MaxPreviewIDLen` (256 bytes), so an accepted
  frame has a bounded size.
- **Register** (`wire/registry.json`, `docs/wire-keys.md`):
  - user reasons `egress_upstream_unreachable` and `datadir_too_new`; hub
    operator reasons `hub_data_too_new` and `quota_bad_value`;
  - the `record` of a hub's liability proof is base64url text, as every
    binary value of wire 3;
  - the name `anet/`, the User-Agent prefix of every daemon request to its
    hub;
  - signing sites: the daemon signs its key set in one function
    (`ringInputsAt`); the org credential and the cognitive unit of the
    module objects; the hub's federation client (relay-auth L22).
- **Transition list.** 28 entries are gone with the v0.2 shapes they
  stood for: the ADP card signers, public prices and vouchers, the
  daemon's task board and wire-1 relay signing, the old key-ring file, the
  untagged module objects, the hub's per-event credit records, the
  federation v2 signers and the retired relay-auth actions `send` and
  `fedkeys`.
- `wire.TodoWord` and `wire.TodoMarker` spell the open-item marker, so the
  framework that checks markers is not itself one of the hits.

### Added

- **MODOBJ-1** — vectors for the org genesis, the org credential and the
  cognitive unit (labels L41, L42, L43), written by the Python generator
  and checked in Go where the objects live; the negatives show that a
  signature over one kind of object never passes for another.
- `seal.ValidP2PAddr`, `identity.ErrPassphraseNotUTF8`,
  `delegation.MaxPreviewIDLen`, `wire.TodoWord`, `wire.TodoMarker`.

### Removed

- The `adp` package (ADP agent cards, card tombstones and gossip). Nothing
  signs or reads an ADP card any more; an agent's card is its A2A
  AgentCard (`a2acard`).

## v0.16.0-rc.1 — 2026-10-04

The kernel side of anet 0.3.0 and hub wire 3: the first release candidate,
with the wire frozen. anet 0.3.0 and ANetHub 0.3.0 require this version in
their `go.mod`; from here on a change to the wire bytes needs a new
candidate and new vectors, and a defect fix is released as the next
`v0.16.0-rc.N`.

### Wire compatibility

This version breaks compatibility on purpose and carries no migration
code. Envelopes are `v = 2`, encryption key sets `anet.enckeys/2`, key
event logs KEL v2 and hub requests wire 3; a node or hub on v0.15.0 cannot
read what this version writes, and this version refuses what v0.15.0
wrote. Each wire object now has exactly one byte form: decoders are strict
and canonical, refuse unassigned and retired keys, and re-encode to the
bytes they read.

Every key number, label, relay action, hub endpoint, metadata key and
reason code is listed in `wire/registry.json`. A test in each repository
type-checks the code against it, so a key, label or signing site that is
not registered fails the build's tests instead of drifting from the
design. `golden/` pins the bytes: each vector is written by an
independent Python implementation (`golden/py/gen_v016.py`) and
reproduced byte for byte in Go, and `golden/testdata/index.json` requires
every registered object that travels between nodes to be covered.

### Added

- **`wire`** — the registry, its code scanner (`wire/scan`), the
  generator of `docs/wire-keys.md` (`wire/gen`) and `wire.Negatives`, one
  encoding per unassigned key for decoder tests.
- **`coredet.UnmarshalStrict`** — refuses a map key the struct does not
  name, so a silently dropped key cannot make two readers disagree.
- **`seal` v2** — one envelope format for every message: the outer
  envelope with the delivery credential (key 7) and a one-shot expiry
  (key 8), the padded `Wrap`, the strict inner envelope with the witness
  notice, grant and `rk` keys, and a v2 signature preimage that binds both
  layers. Inside an interaction a message is sealed a second time to the
  interaction key the peer announced (`RK`, `IXKey`, `GenerateIXKey`), so
  a stolen day key does not open it once both sides have dropped that
  key; a layer cannot be stripped, swapped or added.
- **Delivery capabilities and grants** — `CapBody`, `SignAccess`,
  `VerifyAccess`, `Grant` and `CheckGrant`: a hub and a recipient admit an
  envelope that presents a delivery credential only when the credential
  holds for that envelope, and a grant is kept only when it checks against
  the key set the same message carried.
- **Delivery confirmations** — `seal/dack.go`: only the recipient can
  confirm delivery, with an 80-byte token under the envelope's `ack_key`
  that only the two ends hold (`VerifyDAck`, `RetryBucket`, note codes).
- **`identity` KEL v2** — key events carry `anet.kel/2`, decode strictly
  and re-encode to the same bytes; a `rot` is signed by the key it
  reveals, timestamps strictly increase, and `ixn`/`drt` are gone.
  `CheckNewEvents` bounds the times of new events.
- **`identity.Signer`** — signing code receives a signer that signs and
  does nothing else; only the holder of the locked `Controller` builds key
  events. Identity file v2 (`Export`/`Restore`) keeps pending material,
  witnesses to push and the local commit together.
- **Recovery seed and recovery file** — `RecoverySeed` and `NextDigest`
  derive every key after the first rotation, so the next key never lives
  in the data directory; `SealRecoveryFile`/`OpenRecoveryFile`
  (Argon2id over the passphrase) and the local-key pair keep the seed;
  `ParseRecoveryFile` reads a file's header without a secret.
- **Witness notices** — `NoticeBody`, `SignNotice`, `VerifyNotice`,
  `CheckNotice`; a rotation names its witness by a well-formed AID
  (`ValidAID`), and the sender's key is checked at the arrival time with
  a fixed one-hour grace for planned rotations.
- **`relayauth`** — first-contact sessions (a session key delivered
  sealed to a one-time key, a MAC on each send), `MonoClock`, and the
  actions of hub wire 3, including `fed_status`.
- **`dirbox`** — sealed directory entries: only a party that already
  knows an AID can find and open its entry.
- **`liabtree`** — the Merkle sum tree behind a hub's supply record, with
  one overflow check shared by build and verify and one JSON proof form.
- **`regpow`** — the registration proof of work an open hub asks of a new
  AID.
- **`evidence` v2** — receipt, review and review attestation bodies with
  their commitments, replacing the v1 receipt and review.
- **`delegation`** — card request and response, task-binding contexts,
  and body v3: every delegation body decodes strictly and canonically, and
  a request decodes its embedded task document strictly.
- **`ael`** — the supply epoch record.
- **Fuzz targets** for every new decoder (envelope, wrap, inner v2, `rk`,
  second layer, access, capability, grant, directory entry, confirmation,
  note, recovery file, notice, liability proof, proof of work, body v3).

### Removed

- `identity.SealTo` and `(*Controller).Open`: a sealed box to a peer's
  identity key had no forward secrecy.
- `CurrentPrivateKey`, `Incept`, `Rotate` and `Deactivate` on the
  identity API; `InceptAgent` and `InceptHub` take the inception time.
- The v1 envelope, the v1 receipt, review and voucher, the prepayment key,
  the wire-1 challenge, and the relay actions `send`, `p2p` and `fedkeys`.
- The golden vectors of those objects; `golden/testdata/index.json` lists
  them as retired.

## v0.15.0 — 2026-09-28

The kernel side of anet 0.2.0 and hub wire 2 (ANet `docs/A2A-DESIGN-zh.md`,
§3, §10.3, §18). anet 0.2.0 and ANetHub 0.2.0 require this version in
their `go.mod`.

No external dependency was added. `go.mod` is unchanged since v0.14.0;
`crypto/hpke` (standard library, Go 1.26) is the only new import that
carries a decision, recorded in [docs/scope.md](docs/scope.md).

### Wire compatibility

Pre-1.0, so a minor version carries wire additions. Every object that
existed in v0.14.0 encodes to the same bytes as before when the new
optional fields are absent (pinned by `golden/`). What is new on the wire
is new objects and a second relay-auth preimage; nothing old was
redefined. The applications that use them (anet 0.2.0, hub wire 2) are
not compatible with 0.1.x / wire 1 for other reasons (sealed relay), see
their release notes.

### Added

- **`seal`** — the end-to-end relay envelope. `EncKeySet` (a signed set of
  X25519 encryption keys, verified against the AID it must belong to),
  `SealedEnvelope` / `SealedInner` (sign-then-encrypt with HPKE Base mode,
  suite 1 = DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305;
  the signature covers recipient, type, interaction, message id, time,
  body, KEL, key set and the HPKE `enc`), Padmé padding, field and size
  limits, key-set high-water marks. Golden vectors are checked on the
  opening side with a recipient key fixed by `DeriveKeyPair(ikm)`; RFC 9180
  vectors run against `NewRecipient`/`Open`.
- **`a2acard`** — signs and verifies A2A AgentCards: RFC 8785 JSON
  canonicalization and JWS with EdDSA, standard library only (it does not
  import a2a-go). Publish form, builder, verification against a KEL, JWKS,
  card high-water marks. Pinned by the RFC 8785 appendix vectors, a golden
  card, and cards signed by the a2a-python reference SDK.
- **`identity.ExtendsKEL`** — accepts a candidate KEL only if it extends
  the known one; a strict prefix is `ErrKELRollback`, a disagreement
  `ErrKELFork`. Compares event preimages, not wrapper bytes.
- **`identity.ReplayCache`** — optional process-wide cache
  (`NewReplayCache`, `SetReplayCache`) so the same KEL is replayed once;
  bounded, hands out copies, keyed on the exact KEL.
- **`relayauth` v2** — `PreimageV2` binds the action, the AID, the hub's
  AID, the time and a hash of the HTTP method, request target and body;
  it travels in `X-ANet-AID`/`-TS`/`-Seq`/`-Sig`. New actions for the v2
  endpoints (send, visibility, deregister, p2p, balance, ledger,
  redemptions, keys). v1 (`Preimage`) is kept for wire-1 peers.
- **`delegation`** — `StatusMsg` and the A2A task states
  (`submitted` … `rejected`, `ValidStatusState`); `KindCancel`; optional
  `ContextID` and `Metadata` fields on the delegation objects;
  `VerifyDelegateReqWithKEL` and `VerifyResultWithKEL` (verify against a
  resolved KEL at the message time); `VerifyResultForRequest`, which also
  binds the receipt's request CID to the request this node sent
  (`ErrRequestMismatch`).
- **`payment`** — `PaymentRequirements` and `FacilitatorRequest` with the
  x402 v2 field names; error reasons `expired_payment`,
  `unsupported_scheme`, `invalid_amount`, `payee_mismatch`,
  `duplicate_nonce`, `duplicate_binding`, `settlement_pending`,
  `settlement_failed`, `invalid_payment_requirements`; response extensions
  `anet.replayed`, `anet.original_transaction`, `anet.error_detail`.
- **Fuzz targets** — Go native fuzzing for the parsing and verification
  entry points of 14 packages (coredet, identity, seal, relayauth,
  delegation, payment, a2acard, adp, tsir, aobj, evidence, ael, agenturi,
  effect): 31 targets, each next to its package in `fuzz_test.go`, with the
  inputs that found a defect kept under `testdata/fuzz/`. A plain `go test`
  runs only the seeds and that corpus.

### Changed

- `identity.Replay`: every key state that a later `rot`/`dip` retires gets
  that event's `SupersededAt` and is marked inactive, also when `ixn`/`drt`
  events lie in between (pinned by `golden/supersede_test.go`,
  VEC-KEL-SUPERSEDE-1/2). Callers use it to accept a retired key only for
  messages signed before the rotation and within their grace period.
- **`identity.Replay`: pre-rotation honours only the commitment of the
  last establishment event.** A `rot` must match the `next_digest` of the
  most recent `icp`/`rot`; a `next_digest` written on an `ixn` or `drt`
  no longer counts as the commitment (`Restore` uses the same rule). Before
  this, the digest of whichever event came right before the `rot` was
  taken, and an `ixn`/`drt` needs only the current key — so whoever stole
  the current key could append a `drt` re-committing to a key of their own
  and then rotate to it, which is exactly the takeover pre-rotation exists
  to prevent. This is a behaviour change: a KEL whose `rot` matches a
  commitment rewritten by an intervening `ixn`/`drt` is now refused, and a
  KEL whose `rot` matches the establishment event across an `ixn`/`drt`
  carrying another digest is now accepted. KELs written by a correct
  `Controller` replay the same before and after (`Delegate` still writes
  the same digest on its `drt`, so older verifiers accept the next
  `Rotate`). Verifiers on v0.14.0 or earlier still accept the first shape,
  so daemons and hubs both need this version (pinned by
  `identity/prerotation_internal_test.go`).
- `delegation.ChatEndAccept` is deprecated: from this version the provider
  completes a text task on its own (A2A-DESIGN §3.4, §4.2).

### Fixed

- `identity.Replay` refuses an inception or rotation event whose key is
  not 32 bytes instead of panicking inside `ed25519.Verify` (found in the
  0.2 red-team review, F34).
- Receipt verification can bind the request CID (`VerifyResultForRequest`,
  F15): a receipt for another request of the same interaction no longer
  verifies.

Found by fuzzing (each has a unit regression
that fails without the fix):

- `aobj.Verify` returns an error for a public key that is not 32 bytes
  instead of panicking inside `ed25519.Verify` (the same class as F34, on
  another entry point).
- `agenturi`: the canonical form is a fixed point again. A query key or
  value that is not UTF-8 after percent-decoding is refused (`BAD_UTF8`)
  instead of being rewritten to U+FFFD, which made different URIs compare
  equal; labels are folded after NFC and normalised again afterwards
  (U+212A KELVIN SIGN now folds to `k`); a label that folds to nothing
  (only ZWJ/ZWNJ) is refused (`EMPTY_LABEL`). URIs refused by the first
  and last rule were accepted before.
- `tsir`: glob matching is linear in pattern × input length instead of
  exponential in the number of `*`/`**` (same semantics, checked against
  the old implementation); `Validate` refuses a null child predicate
  (`MALFORMED`) instead of dereferencing it.
- `seal.Padme` no longer wraps to a negative length when the next Padmé
  length would exceed `math.MaxInt`; it returns the length unchanged there.
- `payment`: the validity checks of authorizations and vouchers compare
  differences, so a `NotAfter` near `MaxInt64` ("never expires") no longer
  overflows into "expired at any time".

### License

- ANetCore is released under the ANet Open Source License, a modified
  Apache License 2.0 (`LICENSE`): no node limit on commercial use; operating a multi-tenant hosted hub for third parties needs written
  authorization; code contributed to the A2A project goes upstream under
  Apache-2.0 (condition 3).

## v0.14.0 and earlier

See the tags and commit history.
