package seal

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/fxamacker/cbor/v2"
)

// Grant is inner key 14 (core §2.3): a capability the sender of a message
// issues to its recipient, with the seed of the capability's holder key, so
// the recipient can later deliver to the sender under it (Access kind 1)
// without naming itself to the hub. It travels only inside the end-to-end
// ciphertext.
//
// The optional keys are pointers so that "absent" stays apart from an empty
// or false value: a key's presence is what the placement rules of CheckGrant
// judge.
//
// Key 5 (p2p, a host:port) is retired in wire 4 (connectivity v2 §4.2.1,
// SR-23): it is never written, and Grant has no field for it. A decoder still
// type-checks a received key 5 and enforces its placement rule, then ignores
// the value, so a grant from a 0.3.x issuer still yields its capability.
//
//anet:wire Grant
type Grant struct {
	Cap        Cap    `cbor:"1,keyasint"` // the capability, as outer key 7 carries it
	HolderSeed []byte `cbor:"2,keyasint"` // ed25519.SeedSize bytes: the holder key's private seed
	Home       string `cbor:"3,keyasint"` // AID of the issuer's hub: a routing hint, not a URL
	// IX present makes a one-shot capability: it delivers only messages of
	// this interaction (equal to the inner ix of the message that carried it).
	IX *string `cbor:"4,keyasint,omitempty"`
	// Pay true says the issuer prices some capability; only in a peer
	// capability (no ix).
	Pay *bool `cbor:"6,keyasint,omitempty"`
	// Peer is the issuer's PeerCred (key 7); only in a contact peer capability
	// (class contact, no ix).
	Peer *PeerCred `cbor:"7,keyasint,omitempty"`
	// Mbox is key 8: the AIDs of 0-2 standby hubs of the issuer, distinct,
	// none equal to Home. Entries only in a capability of class contact
	// (SR-21); every other grant a wire-4 issuer writes to a peer
	// past the learned-capability gate carries the empty array, which states
	// that the issuer parses keys 7 and 8 (SR-4). Use MboxList to build it: a
	// pointer to an empty list is the empty array, a nil pointer is no key 8.
	Mbox *[]string `cbor:"8,keyasint,omitempty"`
}

// MaxMboxEntries bounds Grant key 8 (connectivity v2 §4.2.1).
const MaxMboxEntries = 2

// MboxList returns a Grant.Mbox value holding a copy of aids: with no
// arguments, the empty array (key 8 present, no entries).
func MboxList(aids ...string) *[]string {
	l := make([]string, len(aids))
	copy(l, aids)
	return &l
}

// HolderKey returns the holder's Ed25519 private key, the key SignAccess
// takes, or nil when HolderSeed is not ed25519.SeedSize bytes.
func (g *Grant) HolderKey() ed25519.PrivateKey {
	if g == nil || len(g.HolderSeed) != ed25519.SeedSize {
		return nil
	}
	return ed25519.NewKeyFromSeed(g.HolderSeed)
}

// rawBool decodes a CBOR true or false (major type 7, simple values 21 and
// 20). The generic decoder would also take null.
func rawBool(m fieldMap, k uint64) (bool, error) {
	raw, ok := m[k]
	if !ok {
		return false, fmt.Errorf("field %d missing", k)
	}
	switch {
	case len(raw) == 1 && raw[0] == 0xf5:
		return true, nil
	case len(raw) == 1 && raw[0] == 0xf4:
		return false, nil
	}
	return false, fmt.Errorf("field %d is not a boolean", k)
}

// decodeGrant is the strict decode of a Grant (step 1 of SSR-W7): a map with
// no key but 1-8 (no extension range, CORE-E3); key 1 a well-formed Cap
// (decodeCap); key 2 an ed25519.SeedSize-byte string; key 3 an AID
// (identity.ValidAID: it becomes the X-ANet-Home header, so it must be the one
// spelling of an AID and cannot hold U+0000, CORE-E9); key 4 text; key 5
// (retired) text that is a direct address (checkP2PAddr); key 6 a boolean;
// key 7 a PeerCred (decodePeerCred); key 8 an array of 0-2 distinct AIDs, none
// equal to key 3 (decodeMbox). Keys 4-8 are optional. Cap.Body is decoded by
// decodeCapBody, a step of its own. p2p reports whether key 5 was present: its
// value is ignored, its placement still judged (grantPlacement).
func decodeGrant(raw []byte) (g *Grant, p2p bool, err error) {
	m, err := decodeFields(raw)
	if err != nil {
		return nil, false, fmt.Errorf("grant: %w", err)
	}
	if k, ok := firstKeyOutside(m, 1, 8); ok {
		return nil, false, fmt.Errorf("grant has key %d", k)
	}
	g = new(Grant)
	capRaw, ok := m[1]
	if !ok {
		return nil, false, errors.New("grant: field 1 (cap) missing")
	}
	c, err := decodeCap(capRaw)
	if err != nil {
		return nil, false, fmt.Errorf("grant: %w", err)
	}
	g.Cap = *c
	if g.HolderSeed, err = rawBytes(m, 2); err != nil {
		return nil, false, fmt.Errorf("grant holder_seed: %w", err)
	}
	if len(g.HolderSeed) != ed25519.SeedSize {
		return nil, false, fmt.Errorf("grant holder_seed is %d bytes, want %d", len(g.HolderSeed), ed25519.SeedSize)
	}
	if g.Home, err = rawText(m, 3); err != nil {
		return nil, false, fmt.Errorf("grant home: %w", err)
	}
	if !identity.ValidAID(g.Home) {
		return nil, false, errors.New("grant home is not an AID (identity.ValidAID)")
	}
	optText := func(k uint64, name string) (*string, error) {
		if _, ok := m[k]; !ok {
			return nil, nil
		}
		v, err := rawText(m, k)
		if err != nil {
			return nil, fmt.Errorf("grant %s: %w", name, err)
		}
		return &v, nil
	}
	if g.IX, err = optText(4, "ix"); err != nil {
		return nil, false, err
	}
	p2pAddr, err := optText(5, "p2p")
	if err != nil {
		return nil, false, err
	}
	if p2pAddr != nil {
		if err := checkP2PAddr(*p2pAddr); err != nil {
			return nil, false, fmt.Errorf("grant p2p: %w", err)
		}
	}
	if _, ok := m[6]; ok {
		v, err := rawBool(m, 6)
		if err != nil {
			return nil, false, fmt.Errorf("grant pay: %w", err)
		}
		g.Pay = &v
	}
	if raw, ok := m[7]; ok {
		if g.Peer, err = decodePeerCred(raw); err != nil {
			return nil, false, fmt.Errorf("grant peer: %w", err)
		}
	}
	if raw, ok := m[8]; ok {
		if g.Mbox, err = decodeMbox(raw, g.Home); err != nil {
			return nil, false, err
		}
	}
	return g, p2pAddr != nil, nil
}

// decodeMbox decodes Grant key 8: a canonical array of 0-MaxMboxEntries text
// strings, each an AID (identity.ValidAID), no two equal and none equal to
// home (key 3).
func decodeMbox(raw cbor.RawMessage, home string) (*[]string, error) {
	if len(raw) == 0 || raw[0]>>5 != majorArray {
		return nil, errors.New("grant mbox (key 8) is not an array")
	}
	var items []cbor.RawMessage
	if err := coredet.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("grant mbox: %w", err)
	}
	if len(items) > MaxMboxEntries {
		return nil, fmt.Errorf("grant mbox has %d entries, at most %d", len(items), MaxMboxEntries)
	}
	if re, err := coredet.Marshal(items); err != nil || !bytes.Equal(re, raw) {
		return nil, errors.New("grant mbox is not in its canonical encoding")
	}
	out := make([]string, 0, len(items))
	for i, it := range items {
		v, err := rawText(fieldMap{0: it}, 0)
		if err != nil {
			return nil, fmt.Errorf("grant mbox entry %d is not a text string", i)
		}
		if re, err := coredet.Marshal(v); err != nil || !bytes.Equal(re, it) {
			return nil, fmt.Errorf("grant mbox entry %d is not in its canonical encoding", i)
		}
		if !identity.ValidAID(v) {
			return nil, fmt.Errorf("grant mbox entry %d is not an AID (identity.ValidAID)", i)
		}
		if v == home {
			return nil, fmt.Errorf("grant mbox entry %d is the home hub (key 3)", i)
		}
		for _, prev := range out {
			if prev == v {
				return nil, fmt.Errorf("grant mbox entry %d repeats an earlier one", i)
			}
		}
		out = append(out, v)
	}
	return &out, nil
}

// maxP2PAddrLen is the longest the retired Grant key 5 may be (core §2.3):
// room for a DNS name of 253 bytes, or a bracketed IPv6 literal, a colon and
// five port digits.
const maxP2PAddrLen = 262

// checkP2PAddr is the rule of the retired Grant key 5 (core §2.3), which a
// decoder still applies so that strict decoding is unchanged (connectivity v2
// §4.2.1): at most maxP2PAddrLen bytes, a host and a port as net.SplitHostPort
// splits them (an IPv6 literal in brackets), the host not empty and the port a
// decimal number 1-65535.
func checkP2PAddr(a string) error {
	if len(a) > maxP2PAddrLen {
		return fmt.Errorf("%d bytes, over %d", len(a), maxP2PAddrLen)
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return fmt.Errorf("%q is not host:port", a)
	}
	if host == "" {
		return fmt.Errorf("%q has no host", a)
	}
	n := 0
	for _, c := range []byte(port) {
		if c < '0' || c > '9' || n > 65535 {
			n = -1
			break
		}
		n = n*10 + int(c-'0')
	}
	if port == "" || n < 1 || n > 65535 {
		return fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	return nil
}

// UnmarshalGrant decodes a Grant strictly (step 1 of CheckGrant): a failure
// is access-invalid with Detail "decode". It does not check the capability.
func UnmarshalGrant(b []byte) (*Grant, error) {
	g, _, err := decodeGrant(b)
	if err != nil {
		return nil, failWrap(ReasonAccessInvalid, err, "decode")
	}
	return g, nil
}

// Marshal returns the CoreDet encoding of g, the value of inner key 14. It
// refuses (invalid-input) a grant its recipient would ignore whatever the
// message: one that does not decode, whose Cap.Body is not a well-formed
// CapBody (checkIssue), whose holder seed is not the key of the capability's
// holder, whose pay, peer or mbox entries are where SSR-W7 rule 8 does not
// allow them, or whose PeerCred outlives the capability. What depends on the
// message and the key set (owner, epoch, signature, ix, expiry, the PeerCred's
// lifetime from the message time) is CheckGrant's.
func (g *Grant) Marshal() ([]byte, error) {
	if g == nil {
		return nil, fail(ReasonInvalidInput, "nil grant")
	}
	w := *g
	if w.Mbox != nil && *w.Mbox == nil {
		w.Mbox = MboxList() // the empty array, never CBOR null
	}
	b, err := coredet.Marshal(w)
	if err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "encode grant")
	}
	d, p2p, err := decodeGrant(b)
	if err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "grant")
	}
	body, err := decodeCapBody(d.Cap.Body)
	if err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "grant cap")
	}
	if err := body.checkIssue(); err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "grant cap body")
	}
	if !bytes.Equal(d.HolderKey().Public().(ed25519.PublicKey), body.Holder) {
		return nil, fail(ReasonInvalidInput, "grant holder_seed is not the key of the capability's holder")
	}
	if err := grantPlacement(d, p2p, body); err != nil {
		return nil, failWrap(ReasonInvalidInput, err.err, "grant %s", err.step)
	}
	if d.Peer != nil && d.Peer.Exp > body.CapExp {
		return nil, fail(ReasonInvalidInput, "grant peer exp %d is after cap_exp %d", d.Peer.Exp, body.CapExp)
	}
	return b, nil
}

// stepError is a failed step of CheckGrant before it becomes an *Error.
type stepError struct {
	step string
	err  error
}

// grantPlacement is rule 8 of SSR-W7, as wire 4 has it: key 5 (the retired
// p2p, p2p true when present) and key 7 (peer) only in a contact capability
// without key 4; key 6 (pay) only without key 4; key 8 (mbox) with entries
// only in a contact capability, the empty array anywhere (connectivity v2
// §4.2.1, SR-21).
func grantPlacement(g *Grant, p2p bool, body *CapBody) *stepError {
	contactPeer := body.Class == CapClassContact && g.IX == nil
	if p2p && !contactPeer {
		return &stepError{"p2p", errors.New("p2p is only for a contact peer capability (class contact, no ix)")}
	}
	if g.Pay != nil && g.IX != nil {
		return &stepError{"pay", errors.New("pay is only for a peer capability (no ix)")}
	}
	if g.Peer != nil && !contactPeer {
		return &stepError{"peer", errors.New("peer is only for a contact peer capability (class contact, no ix)")}
	}
	// Key 8 entries: class contact (4.2.1, SR-21). Unlike keys 5 and 7 the rule names no key 4: an
	// issuer writes entries only in rule-5 grants, but a contact grant bound to an interaction
	// that carries them is not refused.
	if g.Mbox != nil && len(*g.Mbox) > 0 && body.Class != CapClassContact {
		return &stepError{"mbox", errors.New("mbox entries are only for a capability of class contact; any other grant carries the empty array")}
	}
	return nil
}

// CheckGrant checks inner key 14 of an opened message whose signature and
// attached key set the receiver has verified (receive steps 7 and 8). keys is
// that key set, the one VerifyInnerKeys returned for the same message; now is
// the arrival time, unix ms. It returns the grant and its decoded capability
// body when the recipient may keep the grant (in caps_held, with the message
// it came in, SSR-W8), and otherwise an error.
//
// The checks run in the order of SSR-W7 and the first that fails is reported:
// access-invalid, with the step's name as Detail:
//
//	decode  the grant does not decode strictly (decodeGrant)
//	body    Cap.body is not a strict CoreDet CapBody (decodeCapBody; a holder
//	        key of small order is refused here, CORE-K8a)
//	type    its type tag is not CapType
//	owner   its owner is not inner.From: a grant hands over the sender's own
//	        capability, never someone else's
//	keys    keys is nil or is not inner.From's key set
//	epoch   its epoch is not keys.mbox.epoch
//	sig     Cap.sig does not verify under keys.mbox.pub
//	holder  the holder seed is not the key of CapBody.holder
//	class   the class is neither contact nor stranger
//	exp     cap_exp is outside [now - CapExpGraceMS, now + CapExpMaxAheadMS]
//	ix      key 4 is present and is not inner.IX
//	p2p     key 5 (retired, ignored) is present in a stranger capability or
//	        with key 4
//	pay     key 6 is present with key 4
//	peer    key 7 is present in a stranger capability or with key 4, or its
//	        exp is after cap_exp or more than PeerCredMaxLifetimeMS after
//	        inner.TS
//	mbox    key 8 has entries in a capability not of class contact
//
// A failure is never a reason to refuse the message: the receiver ignores the
// grant, counts grant-invalid and goes on (CORE-K4). A message without key 14
// has no grant to check; CheckGrant fails it at decode. A nil inner is
// invalid-input.
func CheckGrant(inner *SealedInner, keys *EncKeySet, now uint64) (*Grant, *CapBody, error) {
	if inner == nil {
		return nil, nil, fail(ReasonInvalidInput, "nil inner")
	}
	bad := func(step string, err error) (*Grant, *CapBody, error) {
		return nil, nil, &Error{Reason: ReasonAccessInvalid, Detail: step, Err: err}
	}
	// 1. The grant.
	g, p2p, err := decodeGrant(inner.Grant)
	if err != nil {
		return bad("decode", err)
	}
	// 2. The capability body and its type.
	body, err := decodeCapBody(g.Cap.Body)
	if err != nil {
		return bad("body", err)
	}
	if body.Type != CapType {
		return bad("type", fmt.Errorf("type %q, want %q", body.Type, CapType))
	}
	// 3. Issued by the sender.
	if body.Owner != inner.From {
		return bad("owner", fmt.Errorf("issued by %s, the message is from %s", body.Owner, inner.From))
	}
	// 4. Signed by the sender's current mailbox key.
	if keys == nil || keys.AID != inner.From {
		return bad("keys", errors.New("no verified key set of the sender to check the capability against"))
	}
	if keys.Mbox.Epoch == 0 || body.Epoch != keys.Mbox.Epoch {
		return bad("epoch", fmt.Errorf("signed at mailbox epoch %d, the sender's key set has %d", body.Epoch, keys.Mbox.Epoch))
	}
	if len(keys.Mbox.Pub) != ed25519.PublicKeySize || smallOrder(keys.Mbox.Pub) || !ed25519.Verify(keys.Mbox.Pub, g.Cap.Body, g.Cap.Sig) {
		return bad("sig", errors.New("the signature is not by the sender's mailbox key"))
	}
	// 5. The seed is the holder's.
	if !bytes.Equal(g.HolderKey().Public().(ed25519.PublicKey), body.Holder) {
		return bad("holder", errors.New("the holder seed is not the key of the capability's holder"))
	}
	// 6. Class and expiry.
	if body.Class != CapClassContact && body.Class != CapClassStranger {
		return bad("class", fmt.Errorf("class %d is neither contact (1) nor stranger (2)", body.Class))
	}
	if !capExpInWindow(body.CapExp, now) {
		return bad("exp", fmt.Errorf("cap_exp %d is outside [now - %d, now + %d] at %d", body.CapExp, CapExpGraceMS, CapExpMaxAheadMS, now))
	}
	// 7. A one-shot capability is for this interaction.
	if g.IX != nil && *g.IX != inner.IX {
		return bad("ix", fmt.Errorf("one-shot for interaction %q, the message is in %q", *g.IX, inner.IX))
	}
	// 8. Where p2p, pay, peer and mbox entries may appear, and the PeerCred's
	// lifetime.
	if se := grantPlacement(g, p2p, body); se != nil {
		return bad(se.step, se.err)
	}
	if g.Peer != nil {
		if err := checkPeerCredTime(g.Peer, body.CapExp, inner.TS); err != nil {
			return bad("peer", err)
		}
	}
	return g, body, nil
}
