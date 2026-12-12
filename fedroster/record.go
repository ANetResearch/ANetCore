package fedroster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/internal/strictjson"
	"github.com/ANetResearch/ANetCore/relayauth"
)

// RecordFormat is the hub record's format member and the label of its signature.
const RecordFormat = "anet-hub-record/1"

// Hub record limits (§3.4.3).
const (
	// MaxRecordLifetime: exp at most ts + 6 h.
	MaxRecordLifetime uint64 = 6 * hour
	// MaxRecordBytes bounds a record document.
	MaxRecordBytes = 16 << 10
	// MaxPushURLs bounds the push member.
	MaxPushURLs = 4
	// MaxTokenKeys bounds the tokens member: the current and the next week.
	MaxTokenKeys = 2
	// MaxWireVersions bounds the wire member.
	MaxWireVersions = 8
	// TokenWeekMillis is the length of a token key's week: kid = floor(unix ms / TokenWeekMillis)
	// (§4.3.2; peertoken.KID).
	TokenWeekMillis uint64 = 7 * day
	// TokenKeyLen is the length of a token public key (a ristretto255 element).
	TokenKeyLen = 32
)

// Record states.
const (
	StateUp     = "up"
	StateDown   = "down"
	MailboxOpen = "open"
	MailboxShut = "closed"
)

// The refusals of record verification.
var (
	// ErrRecord: the record breaks a rule of §3.4.3 (format, member, roster agreement, push URL,
	// seq, expiry, signature). The record is ignored.
	ErrRecord = errors.New("fedroster: hub record refused")
	// ErrKELFork: two KELs of one hub where neither extends the other. Alarm; the record is
	// ignored and the held KEL kept.
	ErrKELFork = errors.New("fedroster: the hub's KELs fork")
	// ErrEquivocation: the record's token key for a kid differs from one this party accepted
	// before for the same hub and kid (rev 3, N-3). Alarm (counter record-equivocation); the
	// earlier record stays held.
	ErrEquivocation = errors.New("fedroster: hub record equivocation: a token key changed for a stored kid")
)

// Record is a parsed hub record. Raw holds the exact bytes the signature covers.
type Record struct {
	AID      string
	Seq      uint64
	TS       uint64
	Exp      uint64
	Wire     []uint64
	API      string
	Push     []string
	Relay    *RecordRelay // nil when absent
	Register string       // MailboxOpen or MailboxShut
	Standby  string       // MailboxOpen or MailboxShut
	Tokens   []TokenKey
	Raw      []byte
}

// RecordRelay is the relay member of a record.
type RecordRelay struct {
	URL     string
	QADPort uint16 // 0 when absent
	State   string // StateUp or StateDown
}

// TokenKey is one admission token key of a record: the VOPRF public key of week KID.
type TokenKey struct {
	KID uint64
	Pub []byte
}

// TokenKey returns the record's key for kid, or nil.
func (r *Record) TokenKey(kid uint64) []byte {
	for _, t := range r.Tokens {
		if t.KID == kid {
			return t.Pub
		}
	}
	return nil
}

// RecordMessage returns the bytes a hub's KEL key signs for record bytes b:
// "anet-hub-record/1" || 0x00 || SHA-256(b) (HubRecordSigInput).
func RecordMessage(b []byte) []byte {
	h := sha256.Sum256(b)
	m := make([]byte, 0, len(RecordFormat)+1+sha256.Size)
	m = append(m, RecordFormat...)
	m = append(m, 0)
	return append(m, h[:]...)
}

// SignRecord signs record bytes as the hub s, with the key of its current key state.
func SignRecord(s identity.Signer, b []byte) []byte {
	sig, _ := s.Sign(RecordMessage(b))
	return sig
}

// ParseRecord checks the format, the member set and the member types of a record, and the rules
// that need nothing but the record: exp at most ts + 6 h, push URLs wss:// with /v4/push, token
// keys of the week of ts or the next one with distinct kid. Unknown members are refused (the
// record is the hub's own document and versioned with the hub).
func ParseRecord(b []byte) (*Record, error) {
	r, err := parseRecord(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecord, err)
	}
	return r, nil
}

func parseRecord(b []byte) (*Record, error) {
	if len(b) > MaxRecordBytes {
		return nil, fmt.Errorf("%d bytes, over %d", len(b), MaxRecordBytes)
	}
	v, err := strictjson.Parse(b)
	if err != nil {
		return nil, err
	}
	all := []string{"format", "aid", "seq", "ts", "exp", "wire", "api", "push", "mailbox", "tokens"}
	if err := v.Members(all, append(all, "relay"), false); err != nil {
		return nil, err
	}
	if f, err := v.Get("format").Text(); err != nil || f != RecordFormat {
		return nil, fmt.Errorf("format is not %q", RecordFormat)
	}
	r := &Record{Raw: append([]byte(nil), b...)}
	if r.AID, err = v.Get("aid").Text(); err != nil || !identity.ValidAID(r.AID) {
		return nil, errors.New("aid is not an AID")
	}
	for name, p := range map[string]*uint64{"seq": &r.Seq, "ts": &r.TS, "exp": &r.Exp} {
		if *p, err = v.Get(name).Uint(); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
	}
	if r.Exp < r.TS || r.Exp-r.TS > MaxRecordLifetime {
		return nil, errors.New("exp is not within 6 h after ts")
	}
	wire := v.Get("wire")
	if wire.Kind != strictjson.Array || len(wire.Arr) < 1 || len(wire.Arr) > MaxWireVersions {
		return nil, fmt.Errorf("wire is not an array of 1-%d versions", MaxWireVersions)
	}
	for _, w := range wire.Arr {
		n, err := w.Uint()
		if err != nil {
			return nil, fmt.Errorf("wire: %v", err)
		}
		for _, o := range r.Wire {
			if o == n {
				return nil, fmt.Errorf("wire %d twice", n)
			}
		}
		r.Wire = append(r.Wire, n)
	}
	if r.API, err = v.Get("api").Text(); err != nil {
		return nil, fmt.Errorf("api: %v", err)
	}
	push := v.Get("push")
	if push.Kind != strictjson.Array || len(push.Arr) < 1 || len(push.Arr) > MaxPushURLs {
		return nil, fmt.Errorf("push is not an array of 1-%d URLs", MaxPushURLs)
	}
	for _, p := range push.Arr {
		u, err := p.Text()
		if err != nil {
			return nil, fmt.Errorf("push: %v", err)
		}
		for _, o := range r.Push {
			if o == u {
				return nil, fmt.Errorf("push URL %q twice", u)
			}
		}
		r.Push = append(r.Push, u)
	}
	if rv := v.Get("relay"); rv != nil {
		if err := rv.Members([]string{"url", "state"}, []string{"url", "qad_port", "state"}, false); err != nil {
			return nil, fmt.Errorf("relay: %v", err)
		}
		rr := &RecordRelay{}
		if rr.URL, err = rv.Get("url").Text(); err != nil {
			return nil, fmt.Errorf("relay.url: %v", err)
		}
		if q := rv.Get("qad_port"); q != nil {
			p, err := q.Uint()
			if err != nil || p < 1 || p > 65535 {
				return nil, errors.New("relay.qad_port is not a port from 1 to 65535")
			}
			rr.QADPort = uint16(p)
		}
		if rr.State, err = rv.Get("state").Text(); err != nil || (rr.State != StateUp && rr.State != StateDown) {
			return nil, errors.New("relay.state is not up or down")
		}
		r.Relay = rr
	}
	mb := v.Get("mailbox")
	if err := mb.Members([]string{"register", "standby"}, []string{"register", "standby"}, false); err != nil {
		return nil, fmt.Errorf("mailbox: %v", err)
	}
	for name, p := range map[string]*string{"register": &r.Register, "standby": &r.Standby} {
		if *p, err = mb.Get(name).Text(); err != nil || (*p != MailboxOpen && *p != MailboxShut) {
			return nil, fmt.Errorf("mailbox.%s is not open or closed", name)
		}
	}
	tokens := v.Get("tokens")
	if tokens.Kind != strictjson.Array || len(tokens.Arr) < 1 || len(tokens.Arr) > MaxTokenKeys {
		return nil, fmt.Errorf("tokens is not an array of 1-%d keys", MaxTokenKeys)
	}
	week := r.TS / TokenWeekMillis
	for _, tv := range tokens.Arr {
		if err := tv.Members([]string{"kid", "pub"}, []string{"kid", "pub"}, false); err != nil {
			return nil, fmt.Errorf("tokens: %v", err)
		}
		var t TokenKey
		if t.KID, err = tv.Get("kid").Uint(); err != nil {
			return nil, fmt.Errorf("tokens.kid: %v", err)
		}
		// (rev 3, N-11) each the week of ts or the next one; when within the week the next key
		// appears is not checked.
		if t.KID != week && t.KID != week+1 {
			return nil, fmt.Errorf("tokens.kid %d is neither the week of ts (%d) nor the next", t.KID, week)
		}
		if r.TokenKey(t.KID) != nil {
			return nil, fmt.Errorf("tokens.kid %d twice", t.KID)
		}
		s, err := tv.Get("pub").Text()
		if err != nil {
			return nil, fmt.Errorf("tokens.pub: %v", err)
		}
		if t.Pub, err = decodeB64(s, TokenKeyLen); err != nil {
			return nil, fmt.Errorf("tokens.pub: %v", err)
		}
		r.Tokens = append(r.Tokens, t)
	}
	return r, nil
}

// TokenKeys gives the token keys a party accepted before (rev 3, N-3): the pub of (hub, kid), if
// any. Every party persists each (hub, kid, pub) of a record it accepts and passes them here.
type TokenKeys interface {
	TokenKey(hub string, kid uint64) (pub []byte, ok bool)
}

// TokenKeyLog is an in-memory TokenKeys. A party loads it from its storage, Adds every record it
// accepts, and writes the new pairs back.
type TokenKeyLog map[TokenKeyID][]byte

// TokenKeyID names one token key: a hub and a week.
type TokenKeyID struct {
	Hub string
	KID uint64
}

// TokenKey implements TokenKeys.
func (l TokenKeyLog) TokenKey(hub string, kid uint64) ([]byte, bool) {
	p, ok := l[TokenKeyID{hub, kid}]
	return p, ok
}

// Add records the token keys of an accepted record. It does not overwrite a stored key: a
// differing one is refused by VerifyRecord before a record gets here.
func (l TokenKeyLog) Add(r *Record) {
	for _, t := range r.Tokens {
		id := TokenKeyID{r.AID, t.KID}
		if _, ok := l[id]; !ok {
			l[id] = append([]byte(nil), t.Pub...)
		}
	}
}

// Held is what a party holds for one hub: its KEL (nil for none) and its last accepted record
// (nil for none).
type Held struct {
	KEL    []identity.SignedEvent
	Record *Record
}

// MaxRecordSkew bounds how far a record's ts may lie ahead of the verifier's clock.
const MaxRecordSkew = relayauth.MaxSkewMillis

// VerifyRecord verifies a hub record (§3.4.3) at now against the roster the party holds, the KEL
// served with the record, what the party holds for the hub, and the token keys it accepted before.
// It returns the record and the KEL the party holds from now on (the longer of held.KEL and kel).
//
// Checks: the record parses (ParseRecord); the roster lists its aid; kel replays as a hub KEL of
// that AID that is active, and equals, extends or is a prefix of the held KEL (otherwise
// ErrKELFork); the signature verifies under the current key of the longer KEL; api equals the
// roster's; relay, when present, carries the roster's relay URL and QAD port; every push URL is
// wss:// + the roster api host + /v4/push or wss:// + the roster relay authority + /v4/push
// (SR-1); seq is not below the held record's (equal only with identical bytes); ts is at most
// MaxRecordSkew ahead of now and exp not past; no token key differs from a stored one for the
// same kid (ErrEquivocation).
func VerifyRecord(roster *Roster, rec Signed, kel []identity.SignedEvent, held Held, keys TokenKeys, now uint64) (*Record, []identity.SignedEvent, error) {
	r, err := ParseRecord(rec.Bytes)
	if err != nil {
		return nil, nil, err
	}
	bad := func(format string, args ...any) (*Record, []identity.SignedEvent, error) {
		return nil, nil, fmt.Errorf("%w: %s: %s", ErrRecord, r.AID, fmt.Sprintf(format, args...))
	}
	if err := checkRosterAgreement(roster, r); err != nil {
		return nil, nil, err
	}
	use, err := chooseKEL(held.KEL, kel)
	if err != nil {
		return nil, nil, err
	}
	states, err := identity.Replay(use)
	if err != nil {
		return bad("the KEL does not replay: %v", err)
	}
	tip := states[len(states)-1]
	switch {
	case tip.AID != r.AID:
		return bad("the KEL is %s's", tip.AID)
	case tip.Toad != identity.ToadHub:
		return bad("the KEL is not a hub's")
	case tip.Status != identity.StatusActive || len(tip.CurrentKeys) != 1 || len(tip.CurrentKeys[0]) != ed25519.PublicKeySize:
		return bad("the KEL has no active key")
	}
	if len(rec.Sig) != ed25519.SignatureSize || !ed25519.Verify(tip.CurrentKeys[0], RecordMessage(rec.Bytes), rec.Sig) {
		return bad("the signature does not verify under the hub's current KEL key")
	}
	if p := held.Record; p != nil && p.AID == r.AID {
		if r.Seq < p.Seq || (r.Seq == p.Seq && !bytes.Equal(r.Raw, p.Raw)) {
			return bad("seq %d after held seq %d", r.Seq, p.Seq)
		}
	}
	if r.TS > now && r.TS-now > MaxRecordSkew {
		return bad("ts %d is ahead of the clock (%d)", r.TS, now)
	}
	if now > r.Exp {
		return bad("expired at %d", r.Exp)
	}
	if keys != nil {
		for _, t := range r.Tokens {
			if old, ok := keys.TokenKey(r.AID, t.KID); ok && !bytes.Equal(old, t.Pub) {
				return nil, nil, fmt.Errorf("%w: hub %s, kid %d", ErrEquivocation, r.AID, t.KID)
			}
		}
	}
	return r, use, nil
}

// checkRosterAgreement: the roster lists the record's hub; api equals the roster's; relay, when
// present, carries the roster's relay URL and QAD port; every push URL is wss:// + the roster api
// host + /v4/push or wss:// + the roster relay authority + /v4/push (SR-1).
func checkRosterAgreement(roster *Roster, r *Record) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrRecord, r.AID, fmt.Sprintf(format, args...))
	}
	h := roster.Hub(r.AID)
	if h == nil {
		return bad("not a roster hub")
	}
	if r.API != h.API {
		return bad("api %q, the roster has %q", r.API, h.API)
	}
	if r.Relay != nil && (h.Relay == "" || r.Relay.URL != h.Relay || r.Relay.QADPort != h.QADPort) {
		return bad("relay disagrees with the roster")
	}
	allowed := map[string]bool{"wss://" + strings.TrimPrefix(strings.TrimSuffix(h.API, ":443"), "https://") + relayauth.PushPath: true}
	if h.Relay != "" {
		allowed["wss://"+strings.TrimSuffix(strings.TrimPrefix(h.Relay, "https://"), "/")+relayauth.PushPath] = true
	}
	for _, u := range r.Push {
		if !allowed[u] {
			return bad("push URL %q is not on the roster api host or the roster relay authority", u)
		}
	}
	return nil
}

// chooseKEL returns the longer of held and served when one is a prefix of the other (both
// equal included), served when nothing is held, and ErrKELFork otherwise.
func chooseKEL(held, served []identity.SignedEvent) ([]identity.SignedEvent, error) {
	if len(held) == 0 {
		return served, nil
	}
	if len(served) == 0 {
		return held, nil
	}
	err := identity.ExtendsKEL(held, served)
	switch {
	case err == nil:
		return served, nil
	case errors.Is(err, identity.ErrKELRollback):
		return held, nil
	case errors.Is(err, identity.ErrKELFork):
		return nil, fmt.Errorf("%w: %v", ErrKELFork, err)
	}
	return nil, fmt.Errorf("%w: the served KEL: %v", ErrRecord, err)
}

// ChooseKEL is the rule of a party that holds no KEL for a hub (§3.4.3): of the KELs served by
// at least two roster hubs, every one must replay, and the longest is taken when every other is
// its prefix; two KELs where neither extends the other are a fork (alarm, records ignored).
func ChooseKEL(candidates ...[]identity.SignedEvent) ([]identity.SignedEvent, error) {
	var best []identity.SignedEvent
	for _, c := range candidates {
		if _, err := identity.Replay(c); err != nil {
			return nil, fmt.Errorf("%w: a served KEL does not replay: %v", ErrRecord, err)
		}
		next, err := chooseKEL(best, c)
		if err != nil {
			return nil, err
		}
		best = next
	}
	if best == nil {
		return nil, fmt.Errorf("%w: no KEL", ErrRecord)
	}
	return best, nil
}
