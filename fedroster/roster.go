// Package fedroster reads and verifies the federation documents of connectivity v2 §3.4: the
// roster, signed by the federation key, which alone decides which hubs are members; and the hub
// record, signed by a member hub's own KEL key, which adds the facts that change (state, wire
// versions, push URLs, admission token keys) without changing what the roster fixes.
//
// Both documents are UTF-8 JSON and are verified over their exact bytes: nothing is canonicalised
// or re-serialised before a signature is checked (ROSTER-1, HUBREC-1).
//
// The token-key rules of hub records (§3.4.3, §4.3.2: a pub is immutable per hub and week, and a
// node uses one only when a second roster hub has served it) live here and nowhere else, in
// TokenKeyLog and VerifyRecord. They hold only if every caller sets the source argument of
// VerifyRecord from the authenticated connection that carried the record (the roster hub whose
// roster api host answered over TLS), never from anything inside the answer: records are public
// and replayable, so a source taken from the answer lets the issuing hub act as its own second
// source. Two colluding roster hubs defeat the rule by design (§6.4).
//
// Roster key state (KeyState) follows the promotion window of §3.4.2 (rev 4): a next_key is
// pending until its introducing roster's expires plus ExpiryGrace on the party's clock and void
// afterwards (ErrRosterKeyVoid, "roster key transition missed"); a binary of a higher key epoch
// resets the state (StartKeyState).
package fedroster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/internal/strictjson"
	"github.com/ANetResearch/ANetCore/seal"
)

// RosterFormat is the roster's format member and the label of its signature.
const RosterFormat = "anet-roster/1"

// Roster limits (§3.4.2).
const (
	MaxRosterHubs = 64
	// MaxRosterLifetime: expires at most 30 days after issued (SR-9).
	MaxRosterLifetime uint64 = 30 * day
	// ExpiryGrace: a party keeps using its held roster up to 7 days past expires, warning.
	ExpiryGrace uint64 = 7 * day
	// WarnBefore: hubs warn from 14 days before expires.
	WarnBefore uint64 = 14 * day
	// MaxChain bounds the chain of key-changing rosters of GET /v4/hubs?since=.
	MaxChain = 8
	// MaxCompiledKeys bounds the federation keys compiled into a binary.
	MaxCompiledKeys = 2
	// MaxRosterBytes bounds a roster document (64 hubs fit in well under 32 KiB).
	MaxRosterBytes = 64 << 10
	// MaxRegionLen bounds a hub's region.
	MaxRegionLen = 32
)

const (
	hour uint64 = 60 * 60 * 1000
	day         = 24 * hour
)

// Roles of a roster hub.
const (
	RoleMailbox = "mailbox" // takes registrations and standby mailboxes
	RoleRelay   = "relay"   // runs a relay (requires relay)
	RoleSeed    = "seed"    // an entry point compiled into binaries
)

// The refusals of roster verification, for callers that count or alarm on them.
var (
	// ErrRosterFormat: the bytes are not a roster this binary reads (format or member rules).
	ErrRosterFormat = errors.New("fedroster: not a valid roster")
	// ErrRosterSignature: the signature verifies under neither the current federation key nor
	// the next key the held roster names (nor, without state, under a compiled key).
	ErrRosterSignature = errors.New("fedroster: the roster signature does not verify under the federation key state")
	// ErrRosterRollback: seq below the held seq, or equal with different bytes.
	ErrRosterRollback = errors.New("fedroster: roster rollback")
	// ErrRosterExpired: the roster has expired (refused as a new roster).
	ErrRosterExpired = errors.New("fedroster: the roster has expired")
	// ErrRosterChain: the chain of key-changing rosters is too long or out of order, or an element
	// takes part in no key transition.
	ErrRosterChain = errors.New("fedroster: invalid roster chain")
	// ErrRosterKeyVoid (roster_key_void, rev 4): the roster is signed by a next_key whose promotion
	// window has closed: its introducing roster's expires plus ExpiryGrace has passed on the
	// party's clock. A party that sees it has missed a key transition ("roster key transition
	// missed") and recovers through a binary of a higher key epoch (StartKeyState).
	ErrRosterKeyVoid = errors.New("fedroster: the roster is signed by a void next_key (roster_key_void)")
)

// Roster is a parsed roster. Raw holds the exact bytes the signature covers.
type Roster struct {
	Seq     uint64
	Issued  uint64
	Expires uint64
	Hubs    []*Hub
	// NextKey is the next federation public key, nil when next_key is "".
	NextKey ed25519.PublicKey
	Raw     []byte
}

// Hub is one roster entry.
type Hub struct {
	AID string
	// API is the hub API base: "https://" + DNS name, no path.
	API string
	// Relay is "https://" + DNS name + optional ":port" + "/", or "" when the hub runs no relay.
	Relay string
	// QADPort is the UDP port of the QAD service on the relay host, 0 when absent.
	QADPort uint16
	Region  string
	Roles   []string
}

// Has reports whether h carries role.
func (h *Hub) Has(role string) bool {
	for _, r := range h.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Hub returns the roster entry for aid, or nil.
func (r *Roster) Hub(aid string) *Hub {
	for _, h := range r.Hubs {
		if h.AID == aid {
			return h
		}
	}
	return nil
}

// IsMailboxHub reports whether aid is a roster hub with role mailbox (the witness check of a
// standby request, identity.CheckStandbyNotice).
func (r *Roster) IsMailboxHub(aid string) bool {
	h := r.Hub(aid)
	return h != nil && h.Has(RoleMailbox)
}

// Expired reports whether now is after expires.
func (r *Roster) Expired(now uint64) bool { return now > r.Expires }

// Usable reports whether a held roster may still be used at now: until ExpiryGrace past expires.
// Between Expires and the end of the grace a party warns.
func (r *Roster) Usable(now uint64) bool { return now <= r.Expires+ExpiryGrace }

// Warn reports whether a hub warns about the roster at now: from WarnBefore before expires on.
func (r *Roster) Warn(now uint64) bool { return now+WarnBefore >= r.Expires }

// RosterMessage returns the bytes the federation key signs for roster bytes b:
// "anet-roster/1" || 0x00 || SHA-256(b).
func RosterMessage(b []byte) []byte {
	h := sha256.Sum256(b)
	m := make([]byte, 0, len(RosterFormat)+1+sha256.Size)
	m = append(m, RosterFormat...)
	m = append(m, 0)
	return append(m, h[:]...)
}

// SignRoster signs roster bytes with a federation key (owner tooling; tests).
func SignRoster(key ed25519.PrivateKey, b []byte) []byte {
	return ed25519.Sign(key, RosterMessage(b))
}

// VerifyRosterSig reports whether sig is pub's signature over roster bytes b.
func VerifyRosterSig(pub ed25519.PublicKey, b, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(pub, RosterMessage(b), sig)
}

// ParseRoster checks the format and every member rule of §3.4.2 (verification step 2). Unknown
// members, at the top level and inside hubs entries, are ignored (SR-23); known members keep
// strict types and a duplicate member is refused.
func ParseRoster(b []byte) (*Roster, error) {
	r, err := parseRoster(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRosterFormat, err)
	}
	return r, nil
}

func parseRoster(b []byte) (*Roster, error) {
	if len(b) > MaxRosterBytes {
		return nil, fmt.Errorf("%d bytes, over %d", len(b), MaxRosterBytes)
	}
	v, err := strictjson.Parse(b)
	if err != nil {
		return nil, err
	}
	if err := v.Members([]string{"format", "seq", "issued", "expires", "hubs", "next_key"}, nil, true); err != nil {
		return nil, err
	}
	if f, err := v.Get("format").Text(); err != nil || f != RosterFormat {
		return nil, fmt.Errorf("format is not %q", RosterFormat)
	}
	r := &Roster{Raw: append([]byte(nil), b...)}
	if r.Seq, err = v.Get("seq").Uint(); err != nil {
		return nil, fmt.Errorf("seq: %v", err)
	}
	if r.Issued, err = v.Get("issued").Uint(); err != nil {
		return nil, fmt.Errorf("issued: %v", err)
	}
	if r.Expires, err = v.Get("expires").Uint(); err != nil {
		return nil, fmt.Errorf("expires: %v", err)
	}
	if r.Issued > r.Expires {
		return nil, errors.New("issued is after expires")
	}
	if r.Expires-r.Issued > MaxRosterLifetime {
		return nil, errors.New("expires is more than 30 days after issued")
	}
	nk, err := v.Get("next_key").Text()
	if err != nil {
		return nil, fmt.Errorf("next_key: %v", err)
	}
	if nk != "" {
		k, err := decodeB64(nk, ed25519.PublicKeySize)
		if err != nil {
			return nil, fmt.Errorf("next_key: %v", err)
		}
		if identity.SmallOrderKey(k) {
			return nil, errors.New("next_key is a key of small order")
		}
		r.NextKey = k
	}
	hubs := v.Get("hubs")
	if hubs.Kind != strictjson.Array || len(hubs.Arr) < 1 || len(hubs.Arr) > MaxRosterHubs {
		return nil, fmt.Errorf("hubs is not an array of 1-%d entries", MaxRosterHubs)
	}
	seen := map[string]bool{}
	for i, hv := range hubs.Arr {
		h, err := parseHub(hv)
		if err != nil {
			return nil, fmt.Errorf("hubs[%d]: %v", i, err)
		}
		// relay is compared without an explicit :443, so that one relay cannot appear as two under
		// two spellings (https://h/ and https://h:443/); api has no port at all.
		relay := ""
		if h.Relay != "" {
			relay = strings.TrimSuffix(strings.TrimSuffix(h.Relay, "/"), ":443")
		}
		for _, k := range []string{"aid " + h.AID, "api " + h.API, "relay " + relay} {
			if k == "relay " {
				continue
			}
			if seen[k] {
				return nil, fmt.Errorf("hubs[%d]: %s repeats an earlier entry", i, k)
			}
			seen[k] = true
		}
		r.Hubs = append(r.Hubs, h)
	}
	return r, nil
}

func parseHub(v *strictjson.Value) (*Hub, error) {
	if err := v.Members([]string{"aid", "api", "region", "roles"}, nil, true); err != nil {
		return nil, err
	}
	h := &Hub{}
	var err error
	if h.AID, err = v.Get("aid").Text(); err != nil || !identity.ValidAID(h.AID) {
		return nil, errors.New("aid is not an AID")
	}
	if h.API, err = v.Get("api").Text(); err != nil {
		return nil, fmt.Errorf("api: %v", err)
	}
	if err := validAPI(h.API); err != nil {
		return nil, err
	}
	if rv := v.Get("relay"); rv != nil {
		if h.Relay, err = rv.Text(); err != nil {
			return nil, fmt.Errorf("relay: %v", err)
		}
		if err := validRosterRelay(h.Relay); err != nil {
			return nil, err
		}
	}
	if qv := v.Get("qad_port"); qv != nil {
		p, err := qv.Uint()
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("qad_port is not a port from 1 to 65535")
		}
		if h.Relay == "" {
			return nil, errors.New("qad_port without relay")
		}
		h.QADPort = uint16(p)
	}
	if h.Region, err = v.Get("region").Text(); err != nil || len(h.Region) > MaxRegionLen {
		return nil, fmt.Errorf("region is not a string of at most %d bytes", MaxRegionLen)
	}
	roles := v.Get("roles")
	if roles.Kind != strictjson.Array {
		return nil, errors.New("roles is not an array")
	}
	seen := map[string]bool{}
	for _, rv := range roles.Arr {
		role, err := rv.Text()
		if err != nil {
			return nil, errors.New("roles holds a non-string")
		}
		switch role {
		case RoleMailbox, RoleRelay, RoleSeed:
		default:
			return nil, fmt.Errorf("role %q is not one of mailbox, relay, seed", role)
		}
		if seen[role] {
			return nil, fmt.Errorf("role %q twice", role)
		}
		seen[role] = true
		h.Roles = append(h.Roles, role)
	}
	if seen[RoleRelay] && h.Relay == "" {
		return nil, errors.New("role relay without relay")
	}
	return h, nil
}

// validAPI: "https://" + a lowercase DNS name, no port, path, query or fragment ((rev 4) an
// explicit :443 is refused, so that one host has one spelling, C1 review F-6).
func validAPI(s string) error {
	host, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return fmt.Errorf("api %q does not start with https://", s)
	}
	if !seal.ValidDNSName(host) {
		return fmt.Errorf("api %q is not https:// and a lowercase DNS name without port or path", s)
	}
	return nil
}

// validRosterRelay: the PeerCred relay rules without an IP literal (a roster relay is never
// pinned): "https://" + DNS name + optional ":port" + "/", at most 96 bytes.
func validRosterRelay(s string) error {
	if err := seal.ValidRelayURL(s, false); err != nil {
		return fmt.Errorf("relay: %v", err)
	}
	return nil
}

var b64 = base64.RawURLEncoding.Strict()

func decodeB64(s string, size int) ([]byte, error) {
	if len(s) != b64.EncodedLen(size) {
		return nil, fmt.Errorf("not %d bytes of unpadded base64url", size)
	}
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("not %d bytes of unpadded base64url", size)
	}
	return b, nil
}

// Signed is a document with its signature, as GET /v4/hubs carries them.
type Signed struct {
	Bytes []byte
	Sig   []byte
}

// KeyState is a party's federation key state (§3.4.2, SR-9): the current federation key, the
// roster it holds, and the key epoch of the binary that started it (rev 4). A party without state
// has Current nil and verifies its first roster under the keys compiled into its binary.
//
// The held roster's next_key is pending while the party's clock is at most the held roster's
// expires plus ExpiryGrace, and void afterwards (rev 4, rule 1 and 4): the held roster is always
// the key's introducing roster, because a newer roster signed by the current key either names the
// key again (and so opens a new window) or does not (and so voids it).
type KeyState struct {
	Current ed25519.PublicKey
	Held    *Roster // nil when the party holds no roster yet
	HeldSig []byte
	Epoch   uint64 // the key epoch of internal/fedkeys this state belongs to
}

// StartKeyState applies the key epoch rule at start (rev 4, rule 7): when the binary's epoch is
// higher than the persisted state's, the key state and the held roster are discarded and the party
// proceeds as one without state (compiled keys, then a refresh) at the binary's epoch; an equal or
// lower binary epoch keeps the state as it is.
func StartKeyState(persisted KeyState, binaryEpoch uint64) KeyState {
	if binaryEpoch > persisted.Epoch {
		return KeyState{Epoch: binaryEpoch}
	}
	return persisted
}

// Pending returns the held roster's next_key while it is pending at now, and nil when there is
// none or it is void.
func (s KeyState) Pending(now uint64) ed25519.PublicKey {
	if s.Held == nil || s.Held.NextKey == nil || now > s.Held.Expires+ExpiryGrace {
		return nil
	}
	return s.Held.NextKey
}

// Accept verifies roster (with its signature) against the key state at now, after applying the
// chain of key-changing rosters in order (oldest first, at most MaxChain); compiled are the
// federation keys compiled into the binary (at most MaxCompiledKeys), used only while s holds
// no current key. It returns the new state; s is not changed.
//
// Every roster, chain element or final, is signed by the current key (without state: a compiled
// key) or by the pending next_key of the roster held before it, which then becomes the current key
// and the old one is never accepted again; a roster signed by a next_key whose window has closed is
// ErrRosterKeyVoid (rev 4, rule 2), whatever dates it carries itself. Each chain element is checked
// for signature, format and increasing seq, not for expiry (rev 3, N-11), and must name as next_key
// the key that signs the element after it, or the final roster (rev 4, rule 3): an element that
// takes part in no transition is ErrRosterChain, and an element past its expires plus ExpiryGrace
// introduces nothing, so what its next_key signs is ErrRosterKeyVoid. The final roster gets every
// check of §3.4.2: seq not below the held seq (equal only with identical bytes) and not expired.
func (s KeyState) Accept(roster Signed, chain []Signed, compiled []ed25519.PublicKey, now uint64) (KeyState, error) {
	if len(chain) > MaxChain {
		return s, fmt.Errorf("%w: %d rosters, at most %d", ErrRosterChain, len(chain), MaxChain)
	}
	if len(compiled) > MaxCompiledKeys {
		return s, fmt.Errorf("fedroster: %d compiled federation keys, at most %d", len(compiled), MaxCompiledKeys)
	}
	cur := s
	for i, c := range chain {
		next, err := cur.step(c, compiled, now)
		if err != nil {
			return s, fmt.Errorf("%w: element %d: %w", ErrRosterChain, i, err)
		}
		following := roster
		if i+1 < len(chain) {
			following = chain[i+1]
		}
		if next.Held.NextKey == nil || !VerifyRosterSig(next.Held.NextKey, following.Bytes, following.Sig) {
			return s, fmt.Errorf("%w: element %d (seq %d) does not name the key that signs the roster after it", ErrRosterChain, i, next.Held.Seq)
		}
		cur = next
	}
	next, err := cur.step(roster, compiled, now)
	if err != nil {
		return s, err
	}
	if next.Held.Expired(now) {
		return s, fmt.Errorf("%w: expires %d, now %d", ErrRosterExpired, next.Held.Expires, now)
	}
	return next, nil
}

// step verifies one roster against the state at now, without the expiry check: signature (under
// the current key, the pending next_key, or without state a compiled key), format, seq and key
// transition. A roster identical to the held one leaves the state as it is.
func (s KeyState) step(d Signed, compiled []ed25519.PublicKey, now uint64) (KeyState, error) {
	r, err := ParseRoster(d.Bytes)
	if err != nil {
		return s, err
	}
	if s.Held != nil {
		switch {
		case r.Seq < s.Held.Seq, r.Seq == s.Held.Seq && !bytes.Equal(r.Raw, s.Held.Raw):
			return s, fmt.Errorf("%w: seq %d, held %d", ErrRosterRollback, r.Seq, s.Held.Seq)
		case r.Seq == s.Held.Seq:
			if !VerifyRosterSig(s.Current, d.Bytes, d.Sig) {
				return s, ErrRosterSignature
			}
			return s, nil // the roster already held
		}
	}
	var key ed25519.PublicKey
	switch {
	case s.Current != nil && VerifyRosterSig(s.Current, d.Bytes, d.Sig):
		key = s.Current
	case s.Current != nil && s.Held != nil && s.Held.NextKey != nil && VerifyRosterSig(s.Held.NextKey, d.Bytes, d.Sig):
		if s.Pending(now) == nil {
			return s, fmt.Errorf("%w: the held roster (seq %d) named it until %d, now %d", ErrRosterKeyVoid, s.Held.Seq, s.Held.Expires+ExpiryGrace, now)
		}
		key = s.Held.NextKey
	case s.Current == nil:
		for _, k := range compiled {
			if VerifyRosterSig(k, d.Bytes, d.Sig) {
				key = k
				break
			}
		}
	}
	if key == nil {
		return s, ErrRosterSignature
	}
	return KeyState{Current: key, Held: r, HeldSig: append([]byte(nil), d.Sig...), Epoch: s.Epoch}, nil
}
