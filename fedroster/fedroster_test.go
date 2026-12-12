package fedroster

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

// keySigner signs with a fixed key (the HUBREC-1 label key) as identity.Signer.
type keySigner struct{ k ed25519.PrivateKey }

func (s keySigner) AID() string                    { return hubAID }
func (s keySigner) Sign(p []byte) ([]byte, uint64) { return ed25519.Sign(s.k, p), 0 }
func (s keySigner) KEL() []identity.SignedEvent    { return nil }

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mutate(t *testing.T, base string, pairs ...string) []byte {
	t.Helper()
	s := base
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(s, pairs[i]) {
			t.Fatalf("mutation %q does not apply", pairs[i])
		}
		s = strings.Replace(s, pairs[i], pairs[i+1], 1)
	}
	return []byte(s)
}

func TestParseRosterRules(t *testing.T) {
	small := "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // the point of order 1 encoding 01 00..00
	key2 := b64u(labelKey("next").Public().(ed25519.PublicKey))
	ok := map[string][]string{
		"ROSTER-1":                 nil,
		"unknown top-level member": {`"next_key":""`, `"next_key":"","x-new":{"a":[1,2]}`},
		"unknown hub member":       {`"region":"cn-east"`, `"region":"cn-east","weight":3`},
		"next key":                 {`"next_key":""`, `"next_key":"` + key2 + `"`},
		"no relay, no roles":       {`"relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north","roles":["mailbox","relay","seed"]`, `"region":"cn-north","roles":[]`},
		"30 days exactly":          {`"expires":1769817600000`, `"expires":1769817600000`},
		"issued equals expires":    {`"expires":1769817600000`, `"expires":1767225600000`},
		"empty region":             {`"region":"cn-east"`, `"region":""`},
	}
	for name, m := range ok {
		if _, err := ParseRoster(mutate(t, roster1, m...)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string][]string{
		"format 2":                 {`"anet-roster/1"`, `"anet-roster/2"`},
		"seq a string":             {`"seq":1`, `"seq":"1"`},
		"seq negative":             {`"seq":1`, `"seq":-1`},
		"seq fraction":             {`"seq":1`, `"seq":1.0`},
		"seq exponent":             {`"seq":1`, `"seq":1e0`},
		"seq above 2^53-1":         {`"seq":1`, `"seq":9007199254740992`},
		"issued after expires":     {`"issued":1767225600000`, `"issued":1769817600001`},
		"lifetime over 30 days":    {`"expires":1769817600000`, `"expires":1769817600001`},
		"seq missing":              {`"seq":1,`, ``},
		"next_key missing":         {`,"next_key":""`, ``},
		"next_key null":            {`"next_key":""`, `"next_key":null`},
		"next_key 31 bytes":        {`"next_key":""`, `"next_key":"` + b64u(make([]byte, 31)) + `"`},
		"next_key padded":          {`"next_key":""`, `"next_key":"` + key2 + `="`},
		"next_key small order":     {`"next_key":""`, `"next_key":"` + small + `"`},
		"hubs empty":               {`"hubs":[{"aid"`, `"hubs":[],"x":[{"aid"`},
		"hubs not an array":        {`"hubs":[{"aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","api":"https://hub.agentnetwork.org.cn","relay":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-east","roles":["mailbox","relay","seed"]},`, `"hubs":{"aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","api":"https://hub.agentnetwork.org.cn","relay":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-east","roles":["mailbox","relay","seed"]},"y":[`},
		"aid repeated":             {hub2AID, hubAID},
		"api repeated":             {`"api":"https://hub2.agentnetwork.org.cn"`, `"api":"https://hub.agentnetwork.org.cn"`},
		"api with :443 (rev 4)":    {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://hub.agentnetwork.org.cn:443"`},
		"api repeated with :443":   {`"api":"https://hub2.agentnetwork.org.cn"`, `"api":"https://hub.agentnetwork.org.cn:443"`},
		"relay repeated with :443": {`"relay":"https://hub.agentnetwork.org.cn:8443/"`, `"relay":"https://hub.agentnetwork.org.cn/"`, `"relay":"https://hub2.agentnetwork.org.cn:8443/"`, `"relay":"https://hub.agentnetwork.org.cn:443/"`},
		"relay repeated":           {`"relay":"https://hub2.agentnetwork.org.cn:8443/"`, `"relay":"https://hub.agentnetwork.org.cn:8443/"`},
		"aid not an AID":           {hubAID, "hub.example"},
		"api with a path":          {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://hub.agentnetwork.org.cn/"`},
		"api with port 8443":       {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://hub.agentnetwork.org.cn:8443"`},
		"api http":                 {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"http://hub.agentnetwork.org.cn"`},
		"api upper case":           {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://Hub.agentnetwork.org.cn"`},
		"api IP literal":           {`"api":"https://hub.agentnetwork.org.cn"`, `"api":"https://203.0.113.7"`},
		"relay without slash":      {`"relay":"https://hub.agentnetwork.org.cn:8443/"`, `"relay":"https://hub.agentnetwork.org.cn:8443"`},
		"relay IP literal":         {`"relay":"https://hub.agentnetwork.org.cn:8443/"`, `"relay":"https://203.0.113.7:8443/"`},
		"relay null":               {`"relay":"https://hub.agentnetwork.org.cn:8443/"`, `"relay":null`},
		"qad_port 0":               {`"qad_port":7842,"region":"cn-east"`, `"qad_port":0,"region":"cn-east"`},
		"qad_port 65536":           {`"qad_port":7842,"region":"cn-east"`, `"qad_port":65536,"region":"cn-east"`},
		"qad_port without relay":   {`"relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north","roles":["mailbox","relay","seed"]`, `"qad_port":7842,"region":"cn-north","roles":[]`},
		"role relay without relay": {`"relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north"`, `"region":"cn-north"`},
		"region 33 bytes":          {`"region":"cn-east"`, `"region":"` + strings.Repeat("r", 33) + `"`},
		"region a number":          {`"region":"cn-east"`, `"region":1`},
		"role unknown":             {`"roles":["mailbox","relay","seed"]}]`, `"roles":["mailbox","relay","witness"]}]`},
		"role twice":               {`"roles":["mailbox","relay","seed"]}]`, `"roles":["mailbox","relay","mailbox"]}]`},
		"roles a string":           {`"roles":["mailbox","relay","seed"]}]`, `"roles":"mailbox"}]`},
		"roles missing":            {`,"roles":["mailbox","relay","seed"]}]`, `}]`},
		"duplicate member":         {`"seq":1,`, `"seq":1,"seq":1,`},
		"duplicate hub member":     {`"region":"cn-east"`, `"region":"cn-east","region":"cn-east"`},
		"U+0000 in a string":       {`"region":"cn-east"`, `"region":"cn\u0000east"`},
		"lone surrogate":           {`"region":"cn-east"`, `"region":"cn\ud800east"`},
		"trailing data":            {`"next_key":""}`, `"next_key":""}{}`},
		"not an object":            {`{"format"`, `[{"format"`, `"next_key":""}`, `"next_key":""}]`},
	}
	for name, m := range bad {
		if _, err := ParseRoster(mutate(t, roster1, m...)); !errors.Is(err, ErrRosterFormat) {
			t.Errorf("%s: %v, want ErrRosterFormat", name, err)
		}
	}
	if _, err := ParseRoster(append([]byte(roster1[:len(roster1)-1]), 0xff, '}')); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
	// 64 hubs are allowed, 65 are not.
	for n, want := range map[int]bool{64: true, 65: false} {
		var hubs []string
		for i := 0; i < n; i++ {
			c, err := identitytest.Hub()
			if err != nil {
				t.Fatal(err)
			}
			hubs = append(hubs, fmt.Sprintf(`{"aid":%q,"api":"https://h%d.example","region":"x","roles":[]}`, c.AID(), i))
		}
		doc := `{"format":"anet-roster/1","seq":1,"issued":1,"expires":2,"hubs":[` + strings.Join(hubs, ",") + `],"next_key":""}`
		if _, err := ParseRoster([]byte(doc)); (err == nil) != want {
			t.Errorf("%d hubs: %v", n, err)
		}
	}
}

// rosterAt returns a roster document with the given seq, issued time and next key.
func rosterAt(seq, issued uint64, next ed25519.PublicKey) []byte {
	nk := ""
	if next != nil {
		nk = b64u(next)
	}
	return []byte(fmt.Sprintf(`{"format":"anet-roster/1","seq":%d,"issued":%d,"expires":%d,"hubs":[{"aid":%q,"api":"https://hub.example","region":"x","roles":["mailbox"]}],"next_key":%q}`,
		seq, issued, issued+MaxRosterLifetime, hubAID, nk))
}

func TestKeyStateAccept(t *testing.T) {
	k1, k2, k3 := labelKey("k1"), labelKey("k2"), labelKey("k3")
	p1, p2, p3 := k1.Public().(ed25519.PublicKey), k2.Public().(ed25519.PublicKey), k3.Public().(ed25519.PublicKey)
	signed := func(k ed25519.PrivateKey, b []byte) Signed { return Signed{b, SignRoster(k, b)} }
	compiled := []ed25519.PublicKey{p1}
	t0 := uint64(vecTS)

	r1 := signed(k1, rosterAt(1, t0, nil))
	s1, err := KeyState{}.Accept(r1, nil, compiled, t0)
	if err != nil || !s1.Current.Equal(p1) {
		t.Fatalf("first roster: %v", err)
	}
	// Without state a roster under a key that is not compiled in is refused.
	if _, err := (KeyState{}).Accept(signed(k2, rosterAt(1, t0, nil)), nil, compiled, t0); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("uncompiled key: %v", err)
	}
	if _, err := (KeyState{}).Accept(r1, nil, []ed25519.PublicKey{p1, p2, p3}, t0); err == nil {
		t.Error("three compiled keys accepted")
	}
	// Seq: equal with the same bytes is fine; equal with other bytes or lower is a rollback.
	if _, err := s1.Accept(r1, nil, nil, t0+1); err != nil {
		t.Errorf("the held roster again: %v", err)
	}
	other := rosterAt(1, t0+1, nil)
	if _, err := s1.Accept(signed(k1, other), nil, nil, t0+1); !errors.Is(err, ErrRosterRollback) {
		t.Errorf("same seq, other bytes: %v", err)
	}
	s3, err := s1.Accept(signed(k1, rosterAt(3, t0+day, nil)), nil, nil, t0+day)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3.Accept(signed(k1, rosterAt(2, t0+2*day, nil)), nil, nil, t0+2*day); !errors.Is(err, ErrRosterRollback) {
		t.Errorf("lower seq: %v", err)
	}
	// Expiry: refused as a new roster, the old state unchanged.
	r4 := signed(k1, rosterAt(4, t0, nil))
	if _, err := s3.Accept(r4, nil, nil, t0+MaxRosterLifetime+1); !errors.Is(err, ErrRosterExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := s3.Accept(r4, nil, nil, t0+MaxRosterLifetime); err != nil {
		t.Errorf("at expires: %v", err)
	}
	// A forged signature.
	if _, err := s3.Accept(Signed{rosterAt(5, t0, nil), make([]byte, 64)}, nil, nil, t0); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("zero signature: %v", err)
	}

	// Key rotation: r5 (k1) names k2; r6 signed by k2 moves the key; k1 is never accepted again.
	s5, err := s3.Accept(signed(k1, rosterAt(5, t0, p2)), nil, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3.Accept(signed(k2, rosterAt(6, t0, nil)), nil, nil, t0); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("k2 before any roster named it: %v", err)
	}
	s6, err := s5.Accept(signed(k2, rosterAt(6, t0, nil)), nil, nil, t0)
	if err != nil || !s6.Current.Equal(p2) {
		t.Fatalf("rotation: %v", err)
	}
	if _, err := s6.Accept(signed(k1, rosterAt(7, t0, nil)), nil, nil, t0); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("the old key after the rotation: %v", err)
	}

	// Chain: a party at s3 missed r5 (k1 -> k2) and r8 (k2 -> k3); r9 is signed by k3. The chain
	// rosters are expired by now; only the final one must be fresh (rev 3, N-11). Both are still
	// within their expires plus the grace, so their next keys are pending (rev 4).
	r5 := signed(k1, rosterAt(5, t0, p2))
	r8 := signed(k2, rosterAt(8, t0+day, p3))
	later := t0 + MaxRosterLifetime + 3*day
	r9 := signed(k3, rosterAt(9, later-day, nil))
	if _, err := s3.Accept(r9, nil, nil, later); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("without the chain: %v", err)
	}
	s9, err := s3.Accept(r9, []Signed{r5, r8}, nil, later)
	if err != nil || !s9.Current.Equal(p3) || s9.Held.Seq != 9 {
		t.Fatalf("with the chain: %v", err)
	}
	if _, err := s3.Accept(r9, []Signed{r8, r5}, nil, later); !errors.Is(err, ErrRosterChain) {
		t.Errorf("chain out of order: %v", err)
	}
	if _, err := s3.Accept(signed(k3, rosterAt(9, t0, nil)), []Signed{r5, r8}, nil, later); !errors.Is(err, ErrRosterExpired) {
		t.Errorf("an expired final roster after a chain: %v", err)
	}
	if _, err := s3.Accept(r9, []Signed{r5, {r8.Bytes, r5.Sig}}, nil, later); !errors.Is(err, ErrRosterChain) {
		t.Errorf("a chain element with a bad signature: %v", err)
	}
	long := make([]Signed, MaxChain+1)
	for i := range long {
		long[i] = r5
	}
	if _, err := s3.Accept(r9, long, nil, later); !errors.Is(err, ErrRosterChain) {
		t.Errorf("chain of 9: %v", err)
	}
	// A chain element the party already holds is skipped.
	if _, err := s5.Accept(r9, []Signed{r5, r8}, nil, later); err != nil {
		t.Errorf("chain starting at the held roster: %v", err)
	}
	// Accept leaves the receiver unchanged.
	if s3.Held.Seq != 3 || !s3.Current.Equal(p1) {
		t.Fatal("Accept changed its receiver")
	}
}

// The promotion window of a next_key (rev 4, C1 review F-1): pending until its introducing
// roster's expires plus ExpiryGrace on the party's clock, void afterwards.
func TestKeyStatePromotionWindow(t *testing.T) {
	k1, kx := labelKey("k1"), labelKey("kx")
	p1, px := k1.Public().(ed25519.PublicKey), kx.Public().(ed25519.PublicKey)
	signed := func(k ed25519.PrivateKey, b []byte) Signed { return Signed{b, SignRoster(k, b)} }
	compiled := []ed25519.PublicKey{p1}
	t0 := uint64(vecTS)
	window := t0 + MaxRosterLifetime + ExpiryGrace // the end of r5's window

	r4 := signed(k1, rosterAt(4, t0-day, nil))
	r5 := signed(k1, rosterAt(5, t0, px)) // introduces kx
	r6 := signed(k1, rosterAt(6, t0+day, nil))
	at5, err := KeyState{}.Accept(r4, nil, compiled, t0)
	if err == nil {
		at5, err = at5.Accept(r5, nil, nil, t0)
	}
	if err != nil {
		t.Fatal(err)
	}
	at6, err := at5.Accept(r6, nil, nil, t0+day)
	if err != nil {
		t.Fatal(err)
	}

	// The F-1 scenario: a year later chain = [r5] and r7 under kx, issued that day.
	yearLater := t0 + 365*day
	r7late := signed(kx, rosterAt(7, yearLater-day, nil))
	if _, err := at5.Accept(r7late, []Signed{r5}, nil, yearLater); !errors.Is(err, ErrRosterKeyVoid) {
		t.Errorf("party at seq 5, a year later: %v", err)
	}
	if _, err := at5.Accept(r7late, nil, nil, yearLater); !errors.Is(err, ErrRosterKeyVoid) {
		t.Errorf("party at seq 5, a year later, no chain: %v", err)
	}
	if _, err := (KeyState{}).Accept(r7late, []Signed{r5}, compiled, yearLater); !errors.Is(err, ErrRosterKeyVoid) {
		t.Errorf("fresh party with k1 compiled, a year later: %v", err)
	}
	// Within the window the same transition is accepted by the party at seq 5, and refused once
	// r6 (which omits kx) is held.
	r7 := signed(kx, rosterAt(7, t0+2*day, nil))
	if s, err := at5.Accept(r7, nil, nil, t0+2*day); err != nil || !s.Current.Equal(px) {
		t.Errorf("within the window: %v", err)
	}
	if s, err := (KeyState{}).Accept(r7, []Signed{r5}, compiled, t0+2*day); err != nil || !s.Current.Equal(px) {
		t.Errorf("fresh party within the window: %v", err)
	}
	if _, err := at6.Accept(r7, nil, nil, t0+2*day); !errors.Is(err, ErrRosterSignature) {
		t.Errorf("after r6 omitted kx: %v", err)
	}
	if _, err := at6.Accept(r7, []Signed{r5}, nil, t0+2*day); !errors.Is(err, ErrRosterChain) {
		t.Errorf("after r6, with r5 as chain: %v", err)
	}
	if at6.Pending(t0+2*day) != nil {
		t.Error("r6 left kx pending")
	}
	// A promotion after the window is refused although the promoting roster's issued lies inside
	// the window: the window is judged by the party's clock.
	backdated := signed(kx, rosterAt(7, t0+10*day, nil)) // expires t0+40 days, not expired below
	if _, err := at5.Accept(backdated, nil, nil, window+1); !errors.Is(err, ErrRosterKeyVoid) {
		t.Errorf("back-dated promotion after the window: %v", err)
	}
	if _, err := at5.Accept(backdated, nil, nil, window); err != nil {
		t.Errorf("promotion at the end of the window: %v", err)
	}
	// The held roster's next_key becomes void after its grace without any newer roster.
	if !at5.Pending(window).Equal(px) || at5.Pending(window+1) != nil {
		t.Errorf("Pending at the end of the window %x, after it %x", at5.Pending(window), at5.Pending(window+1))
	}
	// A chain element that names no key used by the next element is refused: r6 names nothing,
	// and r5 names kx while the final roster is signed by k1.
	r8k1 := signed(k1, rosterAt(8, t0+2*day, nil))
	if _, err := (KeyState{}).Accept(r8k1, []Signed{r6}, compiled, t0+2*day); !errors.Is(err, ErrRosterChain) {
		t.Errorf("chain element naming no key: %v", err)
	}
	if _, err := (KeyState{}).Accept(r8k1, []Signed{r5}, compiled, t0+2*day); !errors.Is(err, ErrRosterChain) {
		t.Errorf("chain element naming a key the final roster does not use: %v", err)
	}
	// A repeated next_key extends the window to the repeating roster.
	r6again := signed(k1, rosterAt(6, t0+20*day, px)) // expires t0+50 days
	again, err := at5.Accept(r6again, nil, nil, t0+20*day)
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := window + 5*day // past r5's window, inside r6again's
	r7after := signed(kx, rosterAt(7, afterFirst-day, nil))
	if s, err := again.Accept(r7after, nil, nil, afterFirst); err != nil || !s.Current.Equal(px) {
		t.Errorf("promotion in the extended window: %v", err)
	}
	if _, err := (KeyState{}).Accept(r7after, []Signed{r6again}, compiled, afterFirst); err != nil {
		t.Errorf("fresh party, chain with the repeating roster: %v", err)
	}
	if _, err := (KeyState{}).Accept(r7after, []Signed{r5}, compiled, afterFirst); !errors.Is(err, ErrRosterKeyVoid) {
		t.Errorf("fresh party, chain with only the first introducing roster: %v", err)
	}
	// The current key is never void: k1 keeps signing long after every window.
	if _, err := at6.Accept(signed(k1, rosterAt(9, yearLater-day, nil)), nil, nil, yearLater); err != nil {
		t.Errorf("current key a year later: %v", err)
	}
}

// The key epoch (rev 4, rule 7): a binary of a higher epoch discards the key state and the held
// roster; an equal or lower one keeps them; Accept keeps the epoch.
func TestStartKeyStateEpoch(t *testing.T) {
	k1 := labelKey("k1")
	p1 := k1.Public().(ed25519.PublicKey)
	t0 := uint64(vecTS)
	b := rosterAt(1, t0, nil)
	s, err := KeyState{Epoch: 3}.Accept(Signed{b, SignRoster(k1, b)}, nil, []ed25519.PublicKey{p1}, t0)
	if err != nil || s.Epoch != 3 || s.Held == nil {
		t.Fatalf("accept: %+v %v", s, err)
	}
	if got := StartKeyState(s, 4); got.Current != nil || got.Held != nil || got.HeldSig != nil || got.Epoch != 4 {
		t.Errorf("higher epoch kept %+v", got)
	}
	for _, e := range []uint64{3, 2, 0} {
		if got := StartKeyState(s, e); got.Epoch != 3 || got.Held != s.Held || !got.Current.Equal(p1) {
			t.Errorf("epoch %d changed the state: %+v", e, got)
		}
	}
}

func TestRosterTimes(t *testing.T) {
	r, _ := ParseRoster([]byte(roster1))
	e := r.Expires
	for _, c := range []struct {
		now                    uint64
		expired, usable, warns bool
	}{
		{e - WarnBefore - 1, false, true, false},
		{e - WarnBefore, false, true, true},
		{e, false, true, true},
		{e + 1, true, true, true},
		{e + ExpiryGrace, true, true, true},
		{e + ExpiryGrace + 1, true, false, true},
	} {
		if r.Expired(c.now) != c.expired || r.Usable(c.now) != c.usable || r.Warn(c.now) != c.warns {
			t.Errorf("at expires%+d: expired %v usable %v warn %v", int64(c.now)-int64(e), r.Expired(c.now), r.Usable(c.now), r.Warn(c.now))
		}
	}
}
