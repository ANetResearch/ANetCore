package fedroster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/internal/strictjson"
	"github.com/ANetResearch/ANetCore/peertoken"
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
		// A key every party pins for (hub, kid) must be one the token code can use: a canonical
		// ristretto255 element other than the identity (peertoken.DecodeElement).
		if _, err := peertoken.DecodeElement(t.Pub); err != nil {
			return nil, fmt.Errorf("tokens.pub of kid %d: %v", t.KID, err)
		}
		r.Tokens = append(r.Tokens, t)
	}
	return r, nil
}

// TokenKeyID names one token key: a hub and a week.
type TokenKeyID struct {
	Hub string
	KID uint64
}

// TokenKeyEntry is one entry of a TokenKeyLog as a party persists it (hubs.json): the key of hub
// Hub for week KID and the roster hubs whose answers carried a record with it, in order. Via holds
// Hub itself when the hub served its own record.
type TokenKeyEntry struct {
	Hub string   `json:"hub"`
	KID uint64   `json:"kid"`
	Pub []byte   `json:"pub"`
	Via []string `json:"via"`
}

// TokenKeyLog is the token-key log of §3.4.3 (rev 3 N-3, rev 4): every (hub, kid, pub) a party
// has seen in a hub's signed record, with the source of each sighting, the AID of the roster hub
// that served the record (the hub itself for /v4/hub/record, another roster hub for an entry of
// its /v4/hubs records). VerifyRecord takes it as a mandatory argument, refuses a record that
// changes a stored pub (ErrEquivocation) and records the sightings. Confirmed is the second-source
// test of 4.3.2: a node requests tokens under a key only when it is true. The caller persists the
// log (Entries, LoadTokenKeyLog): hubs.json on a node, the data directory on a hub. Both rules live
// here and nowhere else; tests use an explicit empty log (NewTokenKeyLog).
type TokenKeyLog struct {
	keys map[TokenKeyID]*tokenKeySeen
}

type tokenKeySeen struct {
	pub []byte
	via map[string]bool
}

// NewTokenKeyLog returns an empty log.
func NewTokenKeyLog() *TokenKeyLog { return &TokenKeyLog{keys: map[TokenKeyID]*tokenKeySeen{}} }

// LoadTokenKeyLog rebuilds a log from its entries. It refuses an entry whose hub or source is not
// an AID, whose key is not a token key, or that repeats a (hub, kid). An entry without sources is a
// pinned key whose sources Retain dropped: it still fixes the key and confirms nothing.
func LoadTokenKeyLog(entries []TokenKeyEntry) (*TokenKeyLog, error) {
	l := NewTokenKeyLog()
	for i, e := range entries {
		id := TokenKeyID{e.Hub, e.KID}
		if !identity.ValidAID(e.Hub) {
			return nil, fmt.Errorf("fedroster: token key entry %d: hub is not an AID", i)
		}
		if _, err := peertoken.DecodeElement(e.Pub); err != nil {
			return nil, fmt.Errorf("fedroster: token key entry %d: %v", i, err)
		}
		if l.keys[id] != nil {
			return nil, fmt.Errorf("fedroster: token key entry %d repeats hub %s kid %d", i, e.Hub, e.KID)
		}
		seen := &tokenKeySeen{pub: append([]byte(nil), e.Pub...), via: map[string]bool{}}
		for _, v := range e.Via {
			if !identity.ValidAID(v) {
				return nil, fmt.Errorf("fedroster: token key entry %d: source %q is not an AID", i, v)
			}
			seen.via[v] = true
		}
		l.keys[id] = seen
	}
	return l, nil
}

// Entries returns the log's entries ordered by hub and kid, each with its sources in order.
func (l *TokenKeyLog) Entries() []TokenKeyEntry {
	out := make([]TokenKeyEntry, 0, len(l.keys))
	for id, s := range l.keys {
		e := TokenKeyEntry{Hub: id.Hub, KID: id.KID, Pub: append([]byte(nil), s.pub...)}
		for v := range s.via {
			e.Via = append(e.Via, v)
		}
		sort.Strings(e.Via)
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hub != out[j].Hub {
			return out[i].Hub < out[j].Hub
		}
		return out[i].KID < out[j].KID
	})
	return out
}

// TokenKey returns the pub stored for (hub, kid), whether confirmed or not.
func (l *TokenKeyLog) TokenKey(hub string, kid uint64) ([]byte, bool) {
	if l == nil {
		return nil, false
	}
	s := l.keys[TokenKeyID{hub, kid}]
	if s == nil {
		return nil, false
	}
	return s.pub, true
}

// add records the sightings of the token keys of record r served by roster hub via, at now. A key
// that differs from a stored one for the same (hub, kid) is ErrEquivocation and changes nothing;
// add never overwrites. Only keys of weeks up to the week after the week of now are recorded: a
// record dated far ahead (refused for its ts) pins nothing for weeks no hub has reached, and the
// log stays bounded (Prune removes the past weeks).
func (l *TokenKeyLog) add(r *Record, via string, now uint64) error {
	if !identity.ValidAID(via) {
		return fmt.Errorf("fedroster: token key source %q is not an AID", via)
	}
	for _, t := range r.Tokens {
		if s := l.keys[TokenKeyID{r.AID, t.KID}]; s != nil && !bytes.Equal(s.pub, t.Pub) {
			return fmt.Errorf("%w: hub %s, kid %d", ErrEquivocation, r.AID, t.KID)
		}
	}
	last := now/TokenWeekMillis + 1
	for _, t := range r.Tokens {
		if t.KID > last {
			continue
		}
		id := TokenKeyID{r.AID, t.KID}
		s := l.keys[id]
		if s == nil {
			s = &tokenKeySeen{pub: append([]byte(nil), t.Pub...), via: map[string]bool{}}
			l.keys[id] = s
		}
		s.via[via] = true
	}
	return nil
}

// Confirmed returns hub's key for kid when the second-source rule of 4.3.2 holds: the same
// (kid, pub) of hub has been served by at least one roster hub other than hub itself. Every source
// VerifyRecord records is a roster hub at the time of the sighting; Retain drops the sources a
// newer roster no longer lists. The token client requests tokens under the key only then, also
// while its roster is provisional (3.4.5).
func (l *TokenKeyLog) Confirmed(hub string, kid uint64) ([]byte, bool) {
	if l == nil {
		return nil, false
	}
	s := l.keys[TokenKeyID{hub, kid}]
	if s == nil {
		return nil, false
	}
	for v := range s.via {
		if v != hub {
			return append([]byte(nil), s.pub...), true
		}
	}
	return nil, false
}

// Retain drops the sightings whose source the roster no longer lists, so that a hub removed from
// the federation (possibly for misbehaviour) confirms nothing any more (3.4.3: "served by a roster
// hub"). The pinned keys stay: immutability does not depend on who served a key. A party calls it
// whenever it accepts a new roster. It returns how many sightings it dropped.
func (l *TokenKeyLog) Retain(roster *Roster) int {
	n := 0
	for _, s := range l.keys {
		for v := range s.via {
			if roster == nil || roster.Hub(v) == nil {
				delete(s.via, v)
				n++
			}
		}
	}
	return n
}

// Prune removes the keys of weeks before the previous one at now (kid + 1 < the current kid): no
// record lists them any more and no hub redeems tokens of them. It returns how many it removed.
func (l *TokenKeyLog) Prune(now uint64) int {
	cur := now / TokenWeekMillis
	n := 0
	for id := range l.keys {
		if id.KID+1 < cur {
			delete(l.keys, id)
			n++
		}
	}
	return n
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
// served with the record, what the party holds for the hub, and the party's token-key log, and
// records the record's token keys in the log as served by source, the AID of the roster hub whose
// answer carried the record. It returns the record and the KEL the party holds from now on (the
// longer of held.KEL and kel). log is mandatory: a nil log is refused, and there is no value that
// switches the immutability rule off (rev 4).
//
// Checks, in this order (rev 4, C1 review F-2, F-3, F-5): the record parses (ParseRecord; every
// pub a canonical non-identity ristretto255 element); the roster lists its aid and source; the
// served KEL and the held KEL each replay as an active hub KEL of that aid (otherwise ErrRecord: a
// KEL of another identity is a bad answer, never a fork); one of them equals, extends or is a
// prefix of the other (otherwise ErrKELFork); the signature verifies under the current key of the
// longer KEL; no token key differs from one in the log for the same (hub, kid) (ErrEquivocation,
// the record-equivocation alarm; checked right after the signature, so that a signed equivocation
// raises the alarm even when the record would be refused for its seq, its ts or its expiry); api
// equals the roster's; relay, when present, carries the roster's relay URL and QAD port; every push
// URL is wss:// + the roster api host + /v4/push or wss:// + the roster relay authority + /v4/push
// (SR-1). The token keys of a record that has passed these are recorded in the log as sightings
// from source, for weeks up to the week after the week of now, also when the checks that follow
// refuse the record: they decide which record the party holds, not whether the hub published the
// pair. Then: seq is not below the held record's (equal only with identical bytes); ts is at most
// MaxRecordSkew ahead of now; exp is not past.
//
// source must come from the authenticated connection that carried the record: the AID of the
// roster hub whose roster api host the party reached over TLS and that answered (for
// /v4/hub/record the record's own hub, for an entry of /v4/hubs the hub that served the list).
// It is never taken from the answer itself: a record is public and replayable, so a caller that
// attributes it loosely lets the issuing hub supply its own second source and voids the rule of
// 4.3.2 (N-3).
//
// The caller bounds the length of a served KEL and applies identity.CheckNewEvents to the events
// it adds to the held one (no event from the future) before it keeps the returned KEL.
func VerifyRecord(roster *Roster, rec Signed, kel []identity.SignedEvent, held Held, log *TokenKeyLog, source string, now uint64) (*Record, []identity.SignedEvent, error) {
	if log == nil || log.keys == nil {
		return nil, nil, errors.New("fedroster: VerifyRecord needs the party's token-key log (NewTokenKeyLog for an empty one)")
	}
	r, err := ParseRecord(rec.Bytes)
	if err != nil {
		return nil, nil, err
	}
	bad := func(format string, args ...any) (*Record, []identity.SignedEvent, error) {
		return nil, nil, fmt.Errorf("%w: %s: %s", ErrRecord, r.AID, fmt.Sprintf(format, args...))
	}
	if roster.Hub(r.AID) == nil {
		return bad("not a roster hub")
	}
	if roster.Hub(source) == nil {
		return bad("served by %q, which is not a roster hub", source)
	}
	for _, c := range []struct {
		name string
		kel  []identity.SignedEvent
	}{{"served", kel}, {"held", held.KEL}} {
		if len(c.kel) > 0 {
			if _, err := hubKELTip(c.kel, r.AID); err != nil {
				return bad("the %s KEL: %v", c.name, err)
			}
		}
	}
	use, err := chooseKEL(held.KEL, kel)
	if err != nil {
		return nil, nil, err
	}
	tip, err := hubKELTip(use, r.AID)
	if err != nil {
		return bad("%v", err)
	}
	if len(rec.Sig) != ed25519.SignatureSize || !ed25519.Verify(tip.CurrentKeys[0], RecordMessage(rec.Bytes), rec.Sig) {
		return bad("the signature does not verify under the hub's current KEL key")
	}
	for _, t := range r.Tokens {
		if old, ok := log.TokenKey(r.AID, t.KID); ok && !bytes.Equal(old, t.Pub) {
			return nil, nil, fmt.Errorf("%w: hub %s, kid %d (record seq %d, served by %s)", ErrEquivocation, r.AID, t.KID, r.Seq, source)
		}
	}
	if err := checkRosterAgreement(roster, r); err != nil {
		return nil, nil, err
	}
	if err := log.add(r, source, now); err != nil {
		return nil, nil, err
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
	return r, use, nil
}

// hubKELTip replays kel and returns its tip when it is the KEL of a hub with AID aid that has one
// active Ed25519 key.
func hubKELTip(kel []identity.SignedEvent, aid string) (*identity.KeyState, error) {
	states, err := identity.Replay(kel)
	if err != nil {
		return nil, fmt.Errorf("does not replay: %v", err)
	}
	if len(states) == 0 {
		return nil, errors.New("no events")
	}
	tip := &states[len(states)-1]
	switch {
	case tip.AID != aid:
		return nil, fmt.Errorf("is %s's, not %s's", tip.AID, aid)
	case tip.Toad != identity.ToadHub:
		return nil, errors.New("is not a hub's")
	case tip.Status != identity.StatusActive || len(tip.CurrentKeys) != 1 || len(tip.CurrentKeys[0]) != ed25519.PublicKeySize:
		return nil, errors.New("has no active key")
	}
	return tip, nil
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

// ChooseKEL is the rule of a party that holds no KEL for hub aid (§3.4.3): of the KELs served by
// at least two roster hubs, every one must replay as an active hub KEL of aid (otherwise ErrRecord:
// a KEL of another identity is a bad answer, never a fork), and the longest is taken when every
// other is its prefix; two KELs of aid where neither extends the other are a fork (ErrKELFork:
// alarm, records ignored).
func ChooseKEL(aid string, candidates ...[]identity.SignedEvent) ([]identity.SignedEvent, error) {
	var best []identity.SignedEvent
	for i, c := range candidates {
		if _, err := hubKELTip(c, aid); err != nil {
			return nil, fmt.Errorf("%w: served KEL %d %v", ErrRecord, i, err)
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
