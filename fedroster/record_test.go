package fedroster

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

// recScene: a roster that lists a real hub identity, and records that hub signs.
type recScene struct {
	hub    *identity.Controller
	roster *Roster
	now    uint64
}

func newRecScene(t *testing.T) *recScene {
	t.Helper()
	hub, err := identitytest.Hub()
	if err != nil {
		t.Fatal(err)
	}
	return sceneFor(t, hub)
}

func sceneFor(t *testing.T, hub *identity.Controller) *recScene {
	t.Helper()
	doc := strings.ReplaceAll(roster1, hubAID, hub.AID())
	r, err := ParseRoster([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return &recScene{hub: hub, roster: r, now: vecTS + hour}
}

// doc returns HUBREC-1 for the scene's hub, mutated.
func (s *recScene) doc(t *testing.T, pairs ...string) []byte {
	t.Helper()
	return mutate(t, strings.ReplaceAll(hubrec1, hubAID, s.hub.AID()), pairs...)
}

func (s *recScene) signed(b []byte) Signed { return Signed{b, SignRecord(s.hub, b)} }

func TestVerifyRecord(t *testing.T) {
	s := newRecScene(t)
	kel := s.hub.KEL()
	good := s.signed(s.doc(t))
	r, held, err := VerifyRecord(s.roster, good, kel, Held{}, NewTokenKeyLog(), s.hub.AID(), s.now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Seq != 7 || len(held) != len(kel) {
		t.Fatalf("%+v", r)
	}
	other := labelKey("other hub key")
	cases := map[string]struct {
		rec  Signed
		kel  []identity.SignedEvent
		held Held
		now  uint64
		want error
	}{
		"not a roster hub": {s.signed(s.doc(t)), kel, Held{}, s.now, ErrRecord},
		"api differs":      {s.signed(s.doc(t, `"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://hub3.agentnetwork.org.cn"`)), kel, Held{}, s.now, ErrRecord},
		"relay url differs": {s.signed(s.doc(t, `"url":"https://hub.agentnetwork.org.cn:8443/"`, `"url":"https://hub.agentnetwork.org.cn:9443/"`)),
			kel, Held{}, s.now, ErrRecord},
		"qad_port differs": {s.signed(s.doc(t, `"qad_port":7842,"state"`, `"qad_port":7843,"state"`)), kel, Held{}, s.now, ErrRecord},
		"qad_port missing": {s.signed(s.doc(t, `"qad_port":7842,"state"`, `"state"`)), kel, Held{}, s.now, ErrRecord},
		"push on a foreign host (SR-1)": {s.signed(s.doc(t, `"wss://hub.agentnetwork.org.cn/v4/push"`, `"wss://evil.example/v4/push"`)),
			kel, Held{}, s.now, ErrRecord},
		"push on the api host with a port": {s.signed(s.doc(t, `"wss://hub.agentnetwork.org.cn/v4/push"`, `"wss://hub.agentnetwork.org.cn:9443/v4/push"`)),
			kel, Held{}, s.now, ErrRecord},
		"push with another path": {s.signed(s.doc(t, `"wss://hub.agentnetwork.org.cn/v4/push"`, `"wss://hub.agentnetwork.org.cn/v4/watch"`)),
			kel, Held{}, s.now, ErrRecord},
		"push over ws": {s.signed(s.doc(t, `"wss://hub.agentnetwork.org.cn/v4/push"`, `"ws://hub.agentnetwork.org.cn/v4/push"`)),
			kel, Held{}, s.now, ErrRecord},
		"signature by another key":   {Signed{good.Bytes, ed25519.Sign(other, RecordMessage(good.Bytes))}, kel, Held{}, s.now, ErrRecord},
		"signature over other bytes": {Signed{good.Bytes, SignRecord(s.hub, s.doc(t, `"seq":7`, `"seq":8`))}, kel, Held{}, s.now, ErrRecord},
		"short signature":            {Signed{good.Bytes, good.Sig[:63]}, kel, Held{}, s.now, ErrRecord},
		"expired":                    {good, kel, Held{}, vecTS + 2*hour + 1, ErrRecord},
		"ts ahead of the clock":      {good, kel, Held{}, vecTS - MaxRecordSkew - 1, ErrRecord},
		"no KEL":                     {good, nil, Held{}, s.now, ErrRecord},
		"another hub's KEL": {good, func() []identity.SignedEvent {
			c, _ := identitytest.Hub()
			return c.KEL()
		}(), Held{}, s.now, ErrRecord},
		"rollback of seq": {good, kel, Held{Record: &Record{AID: s.hub.AID(), Seq: 8}}, s.now, ErrRecord},
		"same seq, other bytes": {good, kel, Held{Record: func() *Record {
			r, _ := ParseRecord(s.doc(t, `"standby":"open"`, `"standby":"closed"`))
			return r
		}()}, s.now, ErrRecord},
	}
	cases["not a roster hub"] = struct {
		rec  Signed
		kel  []identity.SignedEvent
		held Held
		now  uint64
		want error
	}{good, kel, Held{}, s.now, nil}
	for name, c := range cases {
		roster := s.roster
		if name == "not a roster hub" {
			roster, _ = ParseRoster([]byte(roster1))
			c.want = ErrRecord
		}
		if _, _, err := VerifyRecord(roster, c.rec, c.kel, c.held, NewTokenKeyLog(), s.hub.AID(), c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// At the edges: exp itself, ts exactly MaxRecordSkew ahead, the held record again.
	for _, now := range []uint64{vecTS + 2*hour, vecTS - MaxRecordSkew} {
		if _, _, err := VerifyRecord(s.roster, good, kel, Held{}, NewTokenKeyLog(), s.hub.AID(), now); err != nil {
			t.Errorf("at %d: %v", now, err)
		}
	}
	if _, _, err := VerifyRecord(s.roster, good, kel, Held{KEL: kel, Record: r}, NewTokenKeyLog(), s.hub.AID(), s.now); err != nil {
		t.Errorf("the held record again: %v", err)
	}
	// A record without relay (the roster's relay is optional in a record), push on the api host only.
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"relay":{"url":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"state":"up"},`, ``,
		`["wss://hub.agentnetwork.org.cn:8443/v4/push","wss://hub.agentnetwork.org.cn/v4/push"]`, `["wss://hub.agentnetwork.org.cn/v4/push"]`)), kel, Held{}, NewTokenKeyLog(), s.hub.AID(), s.now); err != nil {
		t.Errorf("without relay: %v", err)
	}
}

// The KEL rules: the longer of held and served is used; a fork is refused; a deactivated hub has
// no key.
func TestVerifyRecordKEL(t *testing.T) {
	// Two controllers from the same seeds share the inception and diverge at their first rotation.
	s := sceneFor(t, identity.SuiteController())
	twin := identity.SuiteController()
	if err := identitytest.Rotate(twin, identity.SuiteInceptionTS+2000); err != nil {
		t.Fatal(err)
	}
	fork := twin.KEL()
	old := s.hub.KEL()
	oldSigned := s.signed(s.doc(t))
	if err := identitytest.Rotate(s.hub, identity.SuiteInceptionTS+1000); err != nil {
		t.Fatal(err)
	}
	cur := s.hub.KEL()
	newSigned := s.signed(s.doc(t, `"seq":7`, `"seq":8`))
	// The served KEL extends the held one: the new key signs.
	if _, use, err := VerifyRecord(s.roster, newSigned, cur, Held{KEL: old}, NewTokenKeyLog(), s.hub.AID(), s.now); err != nil || len(use) != len(cur) {
		t.Fatalf("extended KEL: %v", err)
	}
	// A record signed by the retired key is refused once the longer KEL is known, from either side.
	if _, _, err := VerifyRecord(s.roster, oldSigned, old, Held{KEL: cur}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("old key, served prefix: %v", err)
	}
	if _, _, err := VerifyRecord(s.roster, oldSigned, cur, Held{}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("old key, longer KEL served: %v", err)
	}
	// The new record with the held longer KEL and a served prefix still verifies.
	if _, use, err := VerifyRecord(s.roster, newSigned, old, Held{KEL: cur}, NewTokenKeyLog(), s.hub.AID(), s.now); err != nil || len(use) != len(cur) {
		t.Errorf("served prefix: %v", err)
	}
	// A fork: two different rotations at the same seq.
	if _, _, err := VerifyRecord(s.roster, newSigned, fork, Held{KEL: cur}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrKELFork) {
		t.Errorf("fork: %v", err)
	}
	if _, err := ChooseKEL(s.hub.AID(), cur, old); err != nil {
		t.Errorf("ChooseKEL prefix: %v", err)
	}
	if got, err := ChooseKEL(s.hub.AID(), old, cur, old); err != nil || len(got) != len(cur) {
		t.Errorf("ChooseKEL longest: %v", err)
	}
	if _, err := ChooseKEL(s.hub.AID(), cur, fork); !errors.Is(err, ErrKELFork) {
		t.Errorf("ChooseKEL fork: %v", err)
	}
	if _, err := ChooseKEL(s.hub.AID()); err == nil {
		t.Error("ChooseKEL of nothing")
	}
	// Another hub's valid KEL served beside the record, or among the candidates, is a bad answer,
	// never a fork against this hub (F-3).
	foreign, err := identitytest.Hub()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyRecord(s.roster, newSigned, foreign.KEL(), Held{KEL: cur}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrRecord) || errors.Is(err, ErrKELFork) {
		t.Errorf("foreign KEL served: %v", err)
	}
	if _, _, err := VerifyRecord(s.roster, newSigned, cur, Held{KEL: foreign.KEL()}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrRecord) || errors.Is(err, ErrKELFork) {
		t.Errorf("foreign KEL held: %v", err)
	}
	if _, err := ChooseKEL(s.hub.AID(), cur, foreign.KEL()); !errors.Is(err, ErrRecord) || errors.Is(err, ErrKELFork) {
		t.Errorf("ChooseKEL with a foreign KEL: %v", err)
	}
	if _, err := ChooseKEL(foreign.AID(), foreign.KEL()); err != nil {
		t.Errorf("ChooseKEL of the foreign hub itself: %v", err)
	}
	broken := append([]identity.SignedEvent{}, cur...)
	broken[1].Sig = bytes.Repeat([]byte{1}, 64)
	if _, err := ChooseKEL(s.hub.AID(), broken); err == nil {
		t.Error("ChooseKEL took a KEL that does not replay")
	}
	// A deactivated hub signs no record.
	if err := identitytest.Deactivate(s.hub, identity.SuiteInceptionTS+3000); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"seq":7`, `"seq":9`)), s.hub.KEL(), Held{KEL: cur}, NewTokenKeyLog(), s.hub.AID(), s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("deactivated hub: %v", err)
	}
}

// tokenPub2923 is TOKEN-1's key of week 2923: a valid element to swap in for kid 2922.
const tokenPub2923 = "-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"

// Token keys: pub is immutable per (hub, kid) (rev 3, N-3), and a signed equivocation is reported
// as one whatever else is wrong with the record (rev 4, F-2).
func TestRecordEquivocation(t *testing.T) {
	s := newRecScene(t)
	kel := s.hub.KEL()
	hub := s.hub.AID()
	good := s.signed(s.doc(t))
	log := NewTokenKeyLog()
	r, _, err := VerifyRecord(s.roster, good, kel, Held{}, log, hub, s.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Entries()) != 2 {
		t.Fatalf("log %v", log.Entries())
	}
	// The same keys in a later record: accepted.
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"seq":7`, `"seq":8`)), kel, Held{Record: r}, log, hub, s.now); err != nil {
		t.Fatal(err)
	}
	swap := func(pairs ...string) []byte {
		return s.doc(t, append([]string{`"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"pub":"` + tokenPub2923 + `"`}, pairs...)...)
	}
	for name, c := range map[string]struct {
		doc    []byte
		now    uint64
		source string
	}{
		"later seq":              {swap(`"seq":7`, `"seq":8`), s.now, hub},
		"lower seq":              {swap(`"seq":7`, `"seq":6`), s.now, hub},
		"same seq":               {swap(), s.now, hub},
		"expired":                {swap(`"seq":7`, `"seq":9`), vecTS + 2*hour + 1, hub},
		"api not the roster's":   {swap(`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://hub3.agentnetwork.org.cn"`), s.now, hub},
		"ts ahead of the clock":  {swap(), vecTS - MaxRecordSkew - 1, hub},
		"served by another hub":  {swap(`"seq":7`, `"seq":8`), s.now, hub2AID},
		"lower seq, another hub": {swap(`"seq":7`, `"seq":5`), s.now, hub2AID},
	} {
		held := Held{KEL: kel, Record: r}
		if _, _, err := VerifyRecord(s.roster, s.signed(c.doc), kel, held, log, c.source, c.now); !errors.Is(err, ErrEquivocation) {
			t.Errorf("%s: %v, want ErrEquivocation", name, err)
		}
	}
	// Without a valid signature it is no equivocation, only a refused record.
	other := labelKey("other hub key")
	if _, _, err := VerifyRecord(s.roster, Signed{swap(), ed25519.Sign(other, RecordMessage(swap()))}, kel, Held{}, log, hub, s.now); !errors.Is(err, ErrRecord) || errors.Is(err, ErrEquivocation) {
		t.Errorf("unsigned swap: %v", err)
	}
	// Nothing of a refused record reaches the log: the stored keys and their sources are unchanged.
	if p, _ := log.TokenKey(hub, 2922); !bytes.Equal(p, r.TokenKey(2922)) {
		t.Error("a refused record changed a stored key")
	}
	if _, ok := log.Confirmed(hub, 2922); ok {
		t.Error("a refused record served by another hub confirmed the key")
	}
	// Another hub with its own key for the same kid is no equivocation.
	if _, ok := log.TokenKey(hub2AID, 2922); ok {
		t.Error("log has a key for another hub")
	}
	// The internal add refuses a changed key and changes nothing.
	r2, err := ParseRecord(swap())
	if err != nil {
		t.Fatal(err)
	}
	if err := log.add(r2, hub2AID, s.now); !errors.Is(err, ErrEquivocation) {
		t.Errorf("add of a changed key: %v", err)
	}
	if _, ok := log.Confirmed(hub, 2923); ok {
		t.Error("a refused add left a source behind")
	}
}

// A record dated far ahead is refused for its ts and pins nothing for its far-future weeks; one
// within the week after the current one is recorded (re-check R-1).
func TestRecordFarFutureWeeks(t *testing.T) {
	s := newRecScene(t)
	hub := s.hub.AID()
	kel := s.hub.KEL()
	// HUBREC-1 moved 31 years ahead: ts, exp and both kids follow.
	far := uint64(31 * 365 * day)
	weeks := far / TokenWeekMillis
	doc := s.doc(t, `"ts":1767225600000`, fmt.Sprintf(`"ts":%d`, vecTS+weeks*TokenWeekMillis),
		`"exp":1767232800000`, fmt.Sprintf(`"exp":%d`, vecTS+weeks*TokenWeekMillis+2*hour),
		`"kid":2922`, fmt.Sprintf(`"kid":%d`, 2922+weeks), `"kid":2923`, fmt.Sprintf(`"kid":%d`, 2923+weeks))
	log := NewTokenKeyLog()
	if _, _, err := VerifyRecord(s.roster, s.signed(doc), kel, Held{}, log, hub, s.now); !errors.Is(err, ErrRecord) {
		t.Fatalf("far-future record: %v", err)
	}
	if len(log.Entries()) != 0 {
		t.Errorf("a far-future record pinned %+v", log.Entries())
	}
	// At the end of week 2922 the record of week 2923 (refused for its ts) records kid 2923 (the
	// week after now) but not kid 2924.
	now := 2923*TokenWeekMillis - 1
	next := s.doc(t, `"ts":1767225600000`, fmt.Sprintf(`"ts":%d`, 2923*TokenWeekMillis+hour),
		`"exp":1767232800000`, fmt.Sprintf(`"exp":%d`, 2923*TokenWeekMillis+2*hour),
		`"kid":2923`, `"kid":2924`, `"kid":2922`, `"kid":2923`)
	if _, _, err := VerifyRecord(s.roster, s.signed(next), kel, Held{}, log, hub, now); !errors.Is(err, ErrRecord) {
		t.Fatalf("next week's record: %v", err)
	}
	if _, ok := log.TokenKey(hub, 2923); !ok {
		t.Error("kid 2923, the week after now, not recorded")
	}
	if _, ok := log.TokenKey(hub, 2924); ok {
		t.Error("kid 2924, two weeks ahead, recorded")
	}
}

// The log is mandatory (rev 4, F-4): a nil or zero log is refused, and a source must be a roster
// hub.
func TestVerifyRecordNeedsTheLog(t *testing.T) {
	s := newRecScene(t)
	good := s.signed(s.doc(t))
	for name, log := range map[string]*TokenKeyLog{"nil": nil, "zero value": {}} {
		if _, _, err := VerifyRecord(s.roster, good, s.hub.KEL(), Held{}, log, s.hub.AID(), s.now); err == nil {
			t.Errorf("%s log accepted", name)
		}
	}
	outsider := "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay" // not in the roster
	for _, src := range []string{"", "hub", outsider} {
		log := NewTokenKeyLog()
		if _, _, err := VerifyRecord(s.roster, good, s.hub.KEL(), Held{}, log, src, s.now); !errors.Is(err, ErrRecord) || len(log.Entries()) != 0 {
			t.Errorf("source %q: %v", src, err)
		}
	}
}

// The second-source rule (4.3.2, N-3, rev 4): a key is confirmed only when a roster hub other than
// the issuing hub served it; the sightings are recorded by VerifyRecord, persisted and loaded.
func TestTokenKeyLogConfirmed(t *testing.T) {
	s := newRecScene(t)
	hub := s.hub.AID()
	kel := s.hub.KEL()
	good := s.signed(s.doc(t))
	log := NewTokenKeyLog()
	r, _, err := VerifyRecord(s.roster, good, kel, Held{}, log, hub, s.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := log.Confirmed(hub, 2922); ok {
		t.Error("confirmed by the issuing hub alone")
	}
	// The same record served by the second roster hub, here an older copy that the party's held
	// record outranks: the record is refused for its seq, the sighting counts.
	older := s.signed(s.doc(t, `"seq":7`, `"seq":6`))
	if _, _, err := VerifyRecord(s.roster, older, kel, Held{KEL: kel, Record: r}, log, hub2AID, s.now); !errors.Is(err, ErrRecord) {
		t.Fatalf("older copy: %v", err)
	}
	if p, ok := log.Confirmed(hub, 2922); !ok || !bytes.Equal(p, r.TokenKey(2922)) {
		t.Error("not confirmed after a second roster hub served the same pair")
	}
	if p, ok := log.Confirmed(hub, 2923); !ok || !bytes.Equal(p, r.TokenKey(2923)) {
		t.Error("the next week's key not confirmed")
	}
	if _, ok := log.Confirmed(hub, 2924); ok {
		t.Error("a kid never seen is confirmed")
	}
	// A record the second hub serves that is not validly signed records nothing.
	log2 := NewTokenKeyLog()
	if _, _, err := VerifyRecord(s.roster, good, kel, Held{}, log2, hub, s.now); err != nil {
		t.Fatal(err)
	}
	forged := Signed{good.Bytes, ed25519.Sign(labelKey("other hub key"), RecordMessage(good.Bytes))}
	if _, _, err := VerifyRecord(s.roster, forged, kel, Held{}, log2, hub2AID, s.now); !errors.Is(err, ErrRecord) {
		t.Fatalf("forged: %v", err)
	}
	if _, ok := log2.Confirmed(hub, 2922); ok {
		t.Error("a forged record confirmed the key")
	}
	// Persisted and loaded again: the same entries and the same answers.
	entries := log.Entries()
	if len(entries) != 2 || len(entries[0].Via) != 2 {
		t.Fatalf("entries %+v", entries)
	}
	again, err := LoadTokenKeyLog(entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.Confirmed(hub, 2922); !ok || len(again.Entries()) != 2 {
		t.Error("the loaded log differs")
	}
	for name, mut := range map[string]func([]TokenKeyEntry) []TokenKeyEntry{
		"repeated (hub, kid)": func(e []TokenKeyEntry) []TokenKeyEntry { return append(e, e[0]) },
		"hub not an AID":      func(e []TokenKeyEntry) []TokenKeyEntry { e[0].Hub = "hub"; return e },
		"source not an AID":   func(e []TokenKeyEntry) []TokenKeyEntry { e[0].Via = []string{"x"}; return e },
		"pub the identity":    func(e []TokenKeyEntry) []TokenKeyEntry { e[0].Pub = make([]byte, 32); return e },
	} {
		if _, err := LoadTokenKeyLog(mut(log.Entries())); err == nil {
			t.Errorf("LoadTokenKeyLog accepted: %s", name)
		}
	}
	// Retain: a roster without the second hub drops its sightings; the pins stay, confirm nothing,
	// and survive a save and a load.
	hub2Entry := `,{"aid":"` + hub2AID + `","api":"https://hub2.agentnetwork.org.cn","relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north","roles":["mailbox","relay","seed"]}`
	smaller, err := ParseRoster(mutate(t, strings.ReplaceAll(roster1, hubAID, hub), hub2Entry, ``))
	if err != nil {
		t.Fatal(err)
	}
	kept, err := LoadTokenKeyLog(log.Entries())
	if err != nil {
		t.Fatal(err)
	}
	if n := kept.Retain(s.roster); n != 0 {
		t.Errorf("Retain with the full roster dropped %d", n)
	}
	if n := kept.Retain(smaller); n != 2 {
		t.Errorf("Retain dropped %d sightings, want 2", n)
	}
	if _, ok := kept.Confirmed(hub, 2922); ok {
		t.Error("confirmed by a hub that left the roster")
	}
	if p, ok := kept.TokenKey(hub, 2922); !ok || !bytes.Equal(p, r.TokenKey(2922)) {
		t.Error("Retain dropped a pinned key")
	}
	if n := kept.Retain(nil); n != 2 {
		t.Errorf("Retain without a roster dropped %d", n)
	}
	reloaded, err := LoadTokenKeyLog(kept.Entries())
	if err != nil || len(reloaded.Entries()) != 2 || len(reloaded.Entries()[0].Via) != 0 {
		t.Fatalf("a pin without sources does not survive a save and load: %v", err)
	}
	// A changed key is still equivocation for a pin without sources.
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"seq":7`, `"seq":9`, `"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"pub":"`+tokenPub2923+`"`)), kel, Held{}, reloaded, hub, s.now); !errors.Is(err, ErrEquivocation) {
		t.Errorf("changed key against a pin without sources: %v", err)
	}
	// Prune: weeks before the previous one go.
	if n := log.Prune(2924 * TokenWeekMillis); n != 1 || len(log.Entries()) != 1 {
		t.Errorf("Prune removed %d, left %d", n, len(log.Entries()))
	}
}

func TestParseRecordRules(t *testing.T) {
	ok := map[string][]string{
		"HUBREC-1":           nil,
		"one token key":      {`,{"kid":2923,"pub":"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}`, ``},
		"next week only":     {`{"kid":2922,"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},`, ``},
		"exp = ts + 6 h":     {`"exp":1767232800000`, `"exp":1767247200000`},
		"relay down, closed": {`"state":"up"`, `"state":"down"`, `"register":"open"`, `"register":"closed"`},
	}
	for name, m := range ok {
		if _, err := ParseRecord(mutate(t, hubrec1, m...)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string][]string{
		"format":                   {`"anet-hub-record/1"`, `"anet-hub-record/2"`},
		"unknown member":           {`"seq":7,`, `"seq":7,"x":1,`},
		"unknown relay member":     {`"state":"up"`, `"state":"up","x":1`},
		"unknown mailbox member":   {`"standby":"open"`, `"standby":"open","x":"open"`},
		"unknown token member":     {`"kid":2922,`, `"kid":2922,"x":1,`},
		"duplicate member":         {`"seq":7,`, `"seq":7,"seq":7,`},
		"aid not an AID":           {hubAID, "hub"},
		"exp over ts + 6 h":        {`"exp":1767232800000`, `"exp":1767247200001`},
		"exp before ts":            {`"exp":1767232800000`, `"exp":1767225599999`},
		"wire empty":               {`"wire":[3,4]`, `"wire":[]`},
		"wire repeated":            {`"wire":[3,4]`, `"wire":[4,4]`},
		"wire a string":            {`"wire":[3,4]`, `"wire":["4"]`},
		"push empty":               {`"push":["wss://hub.agentnetwork.org.cn:8443/v4/push","wss://hub.agentnetwork.org.cn/v4/push"]`, `"push":[]`},
		"push repeated":            {`"wss://hub.agentnetwork.org.cn/v4/push"`, `"wss://hub.agentnetwork.org.cn:8443/v4/push"`},
		"five push URLs":           {`"wss://hub.agentnetwork.org.cn/v4/push"]`, `"wss://hub.agentnetwork.org.cn/v4/push","a","b","c"]`},
		"relay state":              {`"state":"up"`, `"state":"maintenance"`},
		"relay qad_port 0":         {`"qad_port":7842,"state"`, `"qad_port":0,"state"`},
		"relay url missing":        {`"url":"https://hub.agentnetwork.org.cn:8443/",`, ``},
		"mailbox value":            {`"register":"open"`, `"register":"yes"`},
		"mailbox missing":          {`"mailbox":{"register":"open","standby":"open"},`, ``},
		"tokens empty":             {`"tokens":[{"kid":2922,"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},{"kid":2923,"pub":"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}]`, `"tokens":[]`},
		"three token keys":         {`"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}]`, `"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"},{"kid":2922,"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"}]`},
		"kid repeated":             {`"kid":2923`, `"kid":2922`},
		"kid of the previous week": {`"kid":2923`, `"kid":2921`},
		"kid two weeks ahead":      {`"kid":2923`, `"kid":2924`},
		"pub 31 bytes":             {`"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"` + b64u(make([]byte, 31)) + `"`},
		"pub padded":               {`"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4="`},
		"pub the identity":         {`"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"` + b64u(make([]byte, 32)) + `"`},
		"pub not an element":       {`"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"` + b64u(bytes.Repeat([]byte{9}, 32)) + `"`},
		"pub not canonical (s=p)":  {`"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"7f_______________________________________38"`},
		"pub standard base64":      {`"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"`, `"+muixuYChYgCywBNByIOQC9dzqfcDV/PFKK3fgtpv0I"`},
		"seq above 2^53-1":         {`"seq":7`, `"seq":9007199254740992`},
		"too large":                {`"seq":7,`, `"seq":7,"pad":"` + strings.Repeat("x", MaxRecordBytes) + `",`},
	}
	for name, m := range bad {
		if _, err := ParseRecord(mutate(t, hubrec1, m...)); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v, want ErrRecord", name, err)
		}
	}
	_ = fmt.Sprint
}
