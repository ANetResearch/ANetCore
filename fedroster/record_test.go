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
	r, held, err := VerifyRecord(s.roster, good, kel, Held{}, nil, s.now)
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
		if _, _, err := VerifyRecord(roster, c.rec, c.kel, c.held, nil, c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// At the edges: exp itself, ts exactly MaxRecordSkew ahead, the held record again.
	for _, now := range []uint64{vecTS + 2*hour, vecTS - MaxRecordSkew} {
		if _, _, err := VerifyRecord(s.roster, good, kel, Held{}, nil, now); err != nil {
			t.Errorf("at %d: %v", now, err)
		}
	}
	if _, _, err := VerifyRecord(s.roster, good, kel, Held{KEL: kel, Record: r}, nil, s.now); err != nil {
		t.Errorf("the held record again: %v", err)
	}
	// A record without relay (the roster's relay is optional in a record), push on the api host only.
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"relay":{"url":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"state":"up"},`, ``,
		`["wss://hub.agentnetwork.org.cn:8443/v4/push","wss://hub.agentnetwork.org.cn/v4/push"]`, `["wss://hub.agentnetwork.org.cn/v4/push"]`)), kel, Held{}, nil, s.now); err != nil {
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
	if _, use, err := VerifyRecord(s.roster, newSigned, cur, Held{KEL: old}, nil, s.now); err != nil || len(use) != len(cur) {
		t.Fatalf("extended KEL: %v", err)
	}
	// A record signed by the retired key is refused once the longer KEL is known, from either side.
	if _, _, err := VerifyRecord(s.roster, oldSigned, old, Held{KEL: cur}, nil, s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("old key, served prefix: %v", err)
	}
	if _, _, err := VerifyRecord(s.roster, oldSigned, cur, Held{}, nil, s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("old key, longer KEL served: %v", err)
	}
	// The new record with the held longer KEL and a served prefix still verifies.
	if _, use, err := VerifyRecord(s.roster, newSigned, old, Held{KEL: cur}, nil, s.now); err != nil || len(use) != len(cur) {
		t.Errorf("served prefix: %v", err)
	}
	// A fork: two different rotations at the same seq.
	if _, _, err := VerifyRecord(s.roster, newSigned, fork, Held{KEL: cur}, nil, s.now); !errors.Is(err, ErrKELFork) {
		t.Errorf("fork: %v", err)
	}
	if _, err := ChooseKEL(cur, old); err != nil {
		t.Errorf("ChooseKEL prefix: %v", err)
	}
	if got, err := ChooseKEL(old, cur, old); err != nil || len(got) != len(cur) {
		t.Errorf("ChooseKEL longest: %v", err)
	}
	if _, err := ChooseKEL(cur, fork); !errors.Is(err, ErrKELFork) {
		t.Errorf("ChooseKEL fork: %v", err)
	}
	if _, err := ChooseKEL(); err == nil {
		t.Error("ChooseKEL of nothing")
	}
	broken := append([]identity.SignedEvent{}, cur...)
	broken[1].Sig = bytes.Repeat([]byte{1}, 64)
	if _, err := ChooseKEL(broken); err == nil {
		t.Error("ChooseKEL took a KEL that does not replay")
	}
	// A deactivated hub signs no record.
	if err := identitytest.Deactivate(s.hub, identity.SuiteInceptionTS+3000); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"seq":7`, `"seq":9`)), s.hub.KEL(), Held{KEL: cur}, nil, s.now); !errors.Is(err, ErrRecord) {
		t.Errorf("deactivated hub: %v", err)
	}
}

// Token keys: pub is immutable per (hub, kid) (rev 3, N-3).
func TestRecordEquivocation(t *testing.T) {
	s := newRecScene(t)
	kel := s.hub.KEL()
	good := s.signed(s.doc(t))
	log := TokenKeyLog{}
	r, _, err := VerifyRecord(s.roster, good, kel, Held{}, log, s.now)
	if err != nil {
		t.Fatal(err)
	}
	log.Add(r)
	if len(log) != 2 {
		t.Fatalf("log %v", log)
	}
	// The same keys in a later record: accepted.
	if _, _, err := VerifyRecord(s.roster, s.signed(s.doc(t, `"seq":7`, `"seq":8`)), kel, Held{Record: r}, log, s.now); err != nil {
		t.Fatal(err)
	}
	// Another key for kid 2922 in a later, validly signed record: refused, alarm.
	swapped := s.doc(t, `"seq":7`, `"seq":8`, `"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"`, `"pub":"`+b64u(bytes.Repeat([]byte{9}, 32))+`"`)
	if _, _, err := VerifyRecord(s.roster, s.signed(swapped), kel, Held{Record: r}, log, s.now); !errors.Is(err, ErrEquivocation) {
		t.Errorf("changed pub: %v", err)
	}
	// Another hub with its own key for the same kid is no equivocation.
	if _, ok := log.TokenKey(hub2AID, 2922); ok {
		t.Error("log has a key for another hub")
	}
	// Add never overwrites.
	r2, _ := ParseRecord(swapped)
	log.Add(r2)
	if p, _ := log.TokenKey(s.hub.AID(), 2922); !bytes.Equal(p, r.TokenKey(2922)) {
		t.Error("Add overwrote a stored key")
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
