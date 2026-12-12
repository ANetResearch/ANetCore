package seal

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"testing"
)

const fileGrant1 = "testdata/vec-grant-1.json"

type vecGrant1 struct {
	ID     string `json:"id"`
	Now    uint64 `json:"now"`
	Issuer string `json:"issuer"`
	IX     string `json:"ix"`
	Mbox   vecKey `json:"mbox"`
	Grants []struct {
		Name        string     `json:"name"`
		Role        string     `json:"role"`
		CapBody     vecCapBody `json:"cap_body"`
		CapBodyCBOR hexBytes   `json:"cap_body_cbor"`
		CapSig      hexBytes   `json:"cap_sig"`
		HolderSeed  hexBytes   `json:"holder_seed"`
		Home        string     `json:"home"`
		IX          *string    `json:"ix"`
		P2P         *string    `json:"p2p"`
		Pay         *bool      `json:"pay"`
		Grant       hexBytes   `json:"grant"`
	} `json:"grants"`
	Cases []struct {
		Name      string   `json:"name"`
		Grant     hexBytes `json:"grant"`
		From      string   `json:"from"`
		IX        string   `json:"ix"`
		KeysAID   string   `json:"keys_aid"`
		MboxEpoch uint64   `json:"mbox_epoch"`
		MboxPub   hexBytes `json:"mbox_pub"`
		Now       uint64   `json:"now"`
		Step      string   `json:"step"`
	} `json:"cases"`
}

// GRANT-1 (core §5.2): Go reproduces each valid grant from its seeds byte for byte and CheckGrant
// keeps it; each case fails at its step, in a message from "from" in interaction "ix", checked
// against the key set of "keys_aid" with the given mailbox key.
func TestGRANT_1(t *testing.T) {
	var v vecGrant1
	readVector(t, fileGrant1, &v)
	if v.ID != "GRANT-1" {
		t.Fatalf("vector id %q", v.ID)
	}
	mbox := v.Mbox.key(t, v.ID)
	keys := &EncKeySet{AID: v.Issuer, Mbox: Mbox{Epoch: v.Mbox.Epoch, Pub: v.Mbox.Pub}}
	fields := map[string]bool{}
	for _, gv := range v.Grants {
		t.Run(gv.Name, func(t *testing.T) {
			body := gv.CapBody.body()
			if !bytes.Equal(gv.HolderSeed, goldenSeed(v.ID, "holder/"+gv.Role)) ||
				!bytes.Equal(body.CapID, goldenSeed(v.ID, "cap-id/"+gv.Role)[:CapIDLen]) ||
				!bytes.Equal(body.Holder, ed25519.NewKeyFromSeed(gv.HolderSeed).Public().(ed25519.PublicKey)) {
				t.Fatal("the file's grant is not the one its seeds give")
			}
			c, err := SignCap(mbox, &body)
			if err != nil || !bytes.Equal(c.Body, gv.CapBodyCBOR) || !bytes.Equal(c.Sig, gv.CapSig) {
				t.Fatalf("SignCap: %x %x (%v)", c.Body, c.Sig, err)
			}
			g := &Grant{Cap: *c, HolderSeed: gv.HolderSeed, Home: gv.Home, IX: gv.IX, Pay: gv.Pay}
			b, err := g.Marshal()
			if err == nil && gv.P2P != nil {
				// The retired key 5 is never written (wire 4); a 0.3.x issuer's grant that carries it
				// is the same grant with the key added, and it is kept without it.
				b = withRawKey(t, b, 5, enc(t, *gv.P2P))
			}
			if err != nil || !bytes.Equal(b, gv.Grant) {
				t.Fatalf("Grant encodes to %x, file %x (%v)", b, gv.Grant, err)
			}
			if u, err := UnmarshalGrant(gv.Grant); err != nil || !reflect.DeepEqual(u, g) {
				t.Fatalf("UnmarshalGrant: %+v (%v)", u, err)
			}
			kept, kb, err := CheckGrant(&SealedInner{From: v.Issuer, IX: v.IX, Grant: []byte(gv.Grant)}, keys, v.Now)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(kept, g) || !reflect.DeepEqual(*kb, body) {
				t.Fatalf("CheckGrant kept %+v %+v", kept, kb)
			}
			for name, on := range map[string]bool{"ix": g.IX != nil, "p2p": gv.P2P != nil, "pay": g.Pay != nil} {
				if on {
					fields[name] = true
				}
			}
		})
	}
	for _, f := range []string{"ix", "p2p", "pay"} {
		if !fields[f] {
			t.Errorf("no valid grant carries %s", f)
		}
	}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		seen[c.Step] = true
		t.Run(c.Name, func(t *testing.T) {
			ks := &EncKeySet{AID: c.KeysAID, Mbox: Mbox{Epoch: c.MboxEpoch, Pub: c.MboxPub}}
			g, body, err := CheckGrant(&SealedInner{From: c.From, IX: c.IX, Grant: []byte(c.Grant)}, ks, c.Now)
			wantStep(t, err, c.Step)
			if (err == nil) != (g != nil && body != nil) {
				t.Fatalf("grant %v and body %v with error %v", g != nil, body != nil, err)
			}
		})
	}
	for _, s := range []string{"", "decode", "body", "type", "owner", "keys", "epoch", "sig", "holder", "class", "exp", "ix", "p2p", "pay"} {
		if !seen[s] {
			t.Errorf("no case for step %q", s)
		}
	}
}

// grantScene is one CheckGrant call built from parts each test can break.
type grantScene struct {
	body       CapBody
	longEpoch  bool               // encode Cap.body's epoch in a non-shortest form
	signer     ed25519.PrivateKey // the key Cap.sig is made with
	seed       []byte             // the grant's holder seed
	home       string
	ix, p2p    *string // p2p: the retired key 5, added to the encoding as a 0.3.x issuer wrote it
	pay        *bool
	peer       *PeerCred
	mbox       *[]string
	extraKey   bool // add the unregistered key 9 to the grant
	from, inIX string
	ts         uint64 // the message time (inner key 7)
	keys       EncKeySet
	now        uint64
}

func strp(s string) *string { return &s }
func boolp(b bool) *bool    { return &b }

func newGrantScene() *grantScene {
	k := func(role string) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(goldenSeed("GRANT-1", "test/"+role))
	}
	mbox, holder := k("mbox"), k("holder")
	return &grantScene{
		body: CapBody{Type: CapType, Owner: "bafyissuer", Epoch: 5, CapID: bytes.Repeat([]byte{9}, CapIDLen),
			Class: CapClassContact, CapExp: t0 + 7*dayMS, Holder: holder.Public().(ed25519.PublicKey)},
		signer: mbox, seed: holder.Seed(), home: testHomeAID,
		from: "bafyissuer", inIX: "ix-1", ts: t0,
		keys: EncKeySet{AID: "bafyissuer", Mbox: Mbox{Epoch: 5, Pub: mbox.Public().(ed25519.PublicKey)}},
		now:  t0,
	}
}

// testPeerCred is a valid PeerCred (relay and one direct address) that expires with the scene's
// capability.
func testPeerCred() *PeerCred {
	id := ed25519.NewKeyFromSeed(goldenSeed("GRANT-1", "test/endpoint")).Public().(ed25519.PublicKey)
	return &PeerCred{V: PeerCredProfileIroh, ID: id, Relay: "https://hub.example:8443/",
		Direct: [][]byte{{203, 0, 113, 7, 0xa2, 0xa9}}, Exp: t0 + 7*dayMS}
}

// testHub2AID is a second hub AID for Grant key 8, distinct from testHomeAID.
const testHub2AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"

// withRawKey returns the grant encoding b with key k set to the encoded value v.
func withRawKey(t *testing.T, b []byte, k uint64, v []byte) []byte {
	t.Helper()
	m, err := decodeFields(b)
	if err != nil {
		t.Fatal(err)
	}
	m[k] = v
	return mustMarshalFields(t, m)
}

func (s *grantScene) grantBytes(t *testing.T) []byte {
	t.Helper()
	b, err := s.body.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if s.longEpoch {
		m, err := decodeFields(b)
		if err != nil {
			t.Fatal(err)
		}
		e, err := rawUint(m, 2)
		if err != nil || e > 0xff {
			t.Fatalf("epoch %d (%v)", e, err)
		}
		m[2] = []byte{0x19, 0, byte(e)}
		b = mustMarshalFields(t, m)
	}
	g := Grant{Cap: Cap{Body: b, Sig: ed25519.Sign(s.signer, b)}, HolderSeed: s.seed, Home: s.home, IX: s.ix, Pay: s.pay,
		Peer: s.peer, Mbox: s.mbox}
	out := enc(t, g)
	if s.p2p != nil {
		out = withRawKey(t, out, 5, enc(t, *s.p2p))
	}
	if s.extraKey {
		out = withRawKey(t, out, 9, enc(t, "x"))
	}
	return out
}

func (s *grantScene) inner(t *testing.T) *SealedInner {
	t.Helper()
	return &SealedInner{From: s.from, IX: s.inIX, TS: s.ts, Grant: s.grantBytes(t)}
}

func (s *grantScene) check(t *testing.T) error {
	t.Helper()
	keys := s.keys
	_, _, err := CheckGrant(s.inner(t), &keys, s.now)
	return err
}

// SSR-W7: each check, failed alone, fails with access-invalid and its own name as Detail; failed
// together with every later check, it is still the one reported, so the checks run in order.
// The breakers are applied from the last to the first, so an earlier one wins where two touch
// the same part.
func TestCheckGrantOrder(t *testing.T) {
	other := ed25519.NewKeyFromSeed(goldenSeed("GRANT-1", "test/other"))
	steps := []struct {
		name   string
		break_ func(s *grantScene)
	}{
		{"decode", func(s *grantScene) { s.extraKey = true }},
		{"body", func(s *grantScene) { s.longEpoch = true }},
		{"type", func(s *grantScene) { s.body.Type = "anet.cap/2" }},
		{"owner", func(s *grantScene) { s.body.Owner = "bafysomeoneelse" }},
		{"keys", func(s *grantScene) { s.keys.AID = "bafysomeoneelse" }},
		{"epoch", func(s *grantScene) { s.keys.Mbox.Epoch = 6 }},
		{"sig", func(s *grantScene) { s.signer = other }},
		{"holder", func(s *grantScene) { s.seed = other.Seed() }},
		{"class", func(s *grantScene) { s.body.Class = 3 }},
		{"exp", func(s *grantScene) { s.body.CapExp = s.now - CapExpGraceMS - 1 }},
		{"ix", func(s *grantScene) { s.ix = strp("ix-other") }},
		{"p2p", func(s *grantScene) { s.p2p, s.body.Class = strp("192.0.2.1:1"), CapClassStranger }},
		{"pay", func(s *grantScene) { s.pay, s.ix = boolp(true), strp(s.inIX) }},
		{"peer", func(s *grantScene) { s.peer, s.body.Class = testPeerCred(), CapClassStranger }},
		{"mbox", func(s *grantScene) { s.mbox, s.body.Class = MboxList(testHub2AID), CapClassStranger }},
	}
	if err := newGrantScene().check(t); err != nil {
		t.Fatalf("the unbroken scene is refused: %v", err)
	}
	for i, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			alone := newGrantScene()
			st.break_(alone)
			wantStep(t, alone.check(t), st.name)
			all := newGrantScene()
			for j := len(steps) - 1; j >= i; j-- {
				steps[j].break_(all)
			}
			wantStep(t, all.check(t), st.name)
		})
	}
	// Other ways each check fails, and what passes.
	for name, c := range map[string]struct {
		step   string
		break_ func(s *grantScene)
	}{
		"no key set":                      {"keys", nil},
		"class 0":                         {"class", func(s *grantScene) { s.body.Class = 0 }},
		"too far ahead":                   {"exp", func(s *grantScene) { s.body.CapExp = s.now + CapExpMaxAheadMS + 1 }},
		"key set with mailbox epoch 0":    {"epoch", func(s *grantScene) { s.keys.Mbox.Epoch, s.body.Epoch = 0, 0 }},
		"mailbox key of 31 bytes":         {"sig", func(s *grantScene) { s.keys.Mbox.Pub = s.keys.Mbox.Pub[:31] }},
		"p2p in a one-shot grant":         {"p2p", func(s *grantScene) { s.p2p, s.ix = strp("192.0.2.1:1"), strp(s.inIX) }},
		"pay false in a one-shot grant":   {"pay", func(s *grantScene) { s.pay, s.ix = boolp(false), strp(s.inIX) }},
		"empty home":                      {"decode", func(s *grantScene) { s.home = "" }},
		"home with U+0000":                {"decode", func(s *grantScene) { s.home = "bafy\x00home" }},
		"holder seed of 31 bytes":         {"decode", func(s *grantScene) { s.seed = s.seed[:31] }},
		"one-shot for this interaction":   {"", func(s *grantScene) { s.ix = strp(s.inIX) }},
		"one-shot for an empty ix":        {"", func(s *grantScene) { s.ix, s.inIX = strp(""), "" }},
		"contact peer with p2p and pay":   {"", func(s *grantScene) { s.p2p, s.pay = strp("192.0.2.1:1"), boolp(true) }},
		"stranger peer with pay false":    {"", func(s *grantScene) { s.body.Class, s.pay = CapClassStranger, boolp(false) }},
		"cap_exp at the lower edge":       {"", func(s *grantScene) { s.body.CapExp = s.now - CapExpGraceMS }},
		"cap_exp at the upper edge":       {"", func(s *grantScene) { s.body.CapExp = s.now + CapExpMaxAheadMS }},
		"ix of the grant, none in inner":  {"ix", func(s *grantScene) { s.ix, s.inIX = strp("ix-1"), "" }},
		"empty ix in the grant, inner ix": {"ix", func(s *grantScene) { s.ix = strp("") }},
		// Wire 4: keys 7 and 8 (connectivity v2 §4.2.1); key 5 retired, type-checked and ignored.
		"contact peer with peer and two mbox entries": {"", func(s *grantScene) {
			s.peer, s.mbox, s.pay = testPeerCred(), MboxList(testHub2AID, "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"), boolp(true)
		}},
		"contact peer with retired p2p, peer and mbox": {"", func(s *grantScene) {
			s.p2p, s.peer, s.mbox = strp("192.0.2.1:1"), testPeerCred(), MboxList()
		}},
		"empty mbox in a one-shot grant": {"", func(s *grantScene) { s.mbox, s.ix = MboxList(), strp(s.inIX) }},
		"mbox entries in a contact grant with ix (4.2.1: class contact only)": {"", func(s *grantScene) {
			s.mbox, s.ix = MboxList(testHub2AID), strp(s.inIX)
		}},
		"empty mbox in a stranger grant":  {"", func(s *grantScene) { s.mbox, s.body.Class = MboxList(), CapClassStranger }},
		"mbox entries in a stranger peer": {"mbox", func(s *grantScene) { s.mbox, s.body.Class = MboxList(testHub2AID), CapClassStranger }},
		"peer in a one-shot grant":        {"peer", func(s *grantScene) { s.peer, s.ix = testPeerCred(), strp(s.inIX) }},
		"peer exp after cap_exp": {"peer", func(s *grantScene) {
			s.peer = testPeerCred()
			s.peer.Exp = s.body.CapExp + 1
		}},
		"peer exp 14 days after the message": {"", func(s *grantScene) {
			s.body.CapExp, s.peer = s.ts+20*dayMS, testPeerCred()
			s.peer.Exp = s.ts + PeerCredMaxLifetimeMS
		}},
		"peer exp 14 days and 1 ms after the message": {"peer", func(s *grantScene) {
			s.body.CapExp, s.peer = s.ts+20*dayMS, testPeerCred()
			s.peer.Exp = s.ts + PeerCredMaxLifetimeMS + 1
		}},
		"mbox entry equal to home": {"decode", func(s *grantScene) { s.mbox = MboxList(s.home) }},
		"mbox with three entries": {"decode", func(s *grantScene) {
			s.mbox = MboxList(testHub2AID, testHomeAID+"x", "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay")
		}},
		"mbox entry repeated":        {"decode", func(s *grantScene) { s.mbox = MboxList(testHub2AID, testHub2AID) }},
		"mbox entry not an AID":      {"decode", func(s *grantScene) { s.mbox = MboxList("hub2.example") }},
		"peer without relay or addr": {"decode", func(s *grantScene) { s.peer = testPeerCred(); s.peer.Relay, s.peer.Direct = "", nil }},
		"retired p2p malformed":      {"decode", func(s *grantScene) { s.p2p = strp("192.0.2.1") }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newGrantScene()
			if c.break_ == nil { // no key set at all
				_, _, err := CheckGrant(s.inner(t), nil, s.now)
				wantStep(t, err, c.step)
				return
			}
			c.break_(s)
			wantStep(t, s.check(t), c.step)
		})
	}
}

// CheckGrant's inputs: no inner is the caller's error; a message without key 14 has no grant.
func TestCheckGrantInputs(t *testing.T) {
	s := newGrantScene()
	if _, _, err := CheckGrant(nil, &s.keys, s.now); ReasonOf(err) != ReasonInvalidInput {
		t.Fatalf("nil inner: %v", err)
	}
	_, _, err := CheckGrant(&SealedInner{From: s.from, IX: s.inIX}, &s.keys, s.now)
	wantStep(t, err, "decode")
	for name, b := range map[string][]byte{
		"null":           {0xf6},
		"an array":       {0x80},
		"text":           enc(t, "grant"),
		"trailing bytes": append(s.grantBytes(t), 0),
		"truncated":      s.grantBytes(t)[:20],
	} {
		_, _, err := CheckGrant(&SealedInner{From: s.from, IX: s.inIX, Grant: b}, &s.keys, s.now)
		if ReasonOf(err) != ReasonAccessInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A key that is present must hold a value of its own type: a CBOR null is neither an absent key
// nor "" nor false. Read as absent, a null ix would turn a one-shot grant into a peer grant, and a
// null pay or p2p would slip past the placement rules; so each is refused at decode.
func TestGrantNullIsNotAbsent(t *testing.T) {
	s := newGrantScene()
	s.p2p, s.pay, s.peer, s.mbox = strp("192.0.2.1:1"), boolp(false), testPeerCred(), MboxList(testHub2AID)
	peer := s.grantBytes(t)
	one := newGrantScene()
	one.ix = strp(one.inIX)
	oneShot := one.grantBytes(t)
	check := func(g []byte) error {
		_, _, err := CheckGrant(&SealedInner{From: s.from, IX: s.inIX, TS: s.ts, Grant: g}, &s.keys, s.now)
		return err
	}
	for _, g := range [][]byte{peer, oneShot} {
		if err := check(g); err != nil {
			t.Fatalf("the base grant is refused: %v", err)
		}
	}
	for name, c := range map[string]struct {
		base []byte
		key  uint64
	}{
		"cap": {peer, 1}, "holder_seed": {peer, 2}, "home": {peer, 3},
		"ix": {oneShot, 4}, "p2p": {peer, 5}, "pay": {peer, 6}, "peer": {peer, 7}, "mbox": {peer, 8},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := decodeFields(c.base)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := m[c.key]; !ok {
				t.Fatalf("the base grant has no key %d", c.key)
			}
			m[c.key] = []byte{0xf6}
			b := mustMarshalFields(t, m)
			wantStep(t, check(b), "decode")
			if _, err := UnmarshalGrant(b); ReasonOf(err) != ReasonAccessInvalid {
				t.Fatalf("UnmarshalGrant: %v", err)
			}
		})
	}
}

// Grant.Marshal refuses what its recipient would ignore whatever the message, and the decoder
// keeps "absent" apart from "empty" and "false".
func TestGrantMarshal(t *testing.T) {
	s := newGrantScene()
	c, err := SignCap(s.signer, &s.body)
	if err != nil {
		t.Fatal(err)
	}
	base := Grant{Cap: *c, HolderSeed: s.seed, Home: s.home}
	b, err := base.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if m, err := decodeFields(b); err != nil || len(m) != 3 {
		t.Fatalf("a grant with the fewest fields has keys %v (%v)", m, err)
	}
	for name, g := range map[string]Grant{
		"pay false":                    {Cap: *c, HolderSeed: s.seed, Home: s.home, Pay: boolp(false)},
		"empty ix":                     {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("")},
		"every key":                    {Cap: *c, HolderSeed: s.seed, Home: s.home, Pay: boolp(true), Peer: testPeerCred(), Mbox: MboxList(testHub2AID)},
		"one-shot":                     {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("ix-1")},
		"one-shot with the empty mbox": {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("ix-1"), Mbox: MboxList()},
		"contact with ix and entries":  {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("ix-1"), Mbox: MboxList(testHub2AID)},
	} {
		b, err := g.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		u, err := UnmarshalGrant(b)
		if err != nil || !reflect.DeepEqual(*u, g) {
			t.Fatalf("%s: round trip %+v (%v)", name, u, err)
		}
	}
	stranger := s.body
	stranger.Class = CapClassStranger
	sc, err := SignCap(s.signer, &stranger)
	if err != nil {
		t.Fatal(err)
	}
	class3 := s.body
	class3.Class = 3
	c3b, _ := class3.Marshal()
	other := ed25519.NewKeyFromSeed(goldenSeed("GRANT-1", "test/other"))
	for name, g := range map[string]*Grant{
		"nil":                      nil,
		"no cap":                   {HolderSeed: s.seed, Home: s.home},
		"short cap sig":            {Cap: Cap{Body: c.Body, Sig: c.Sig[:10]}, HolderSeed: s.seed, Home: s.home},
		"cap body not a CapBody":   {Cap: Cap{Body: []byte("x"), Sig: c.Sig}, HolderSeed: s.seed, Home: s.home},
		"cap body of class 3":      {Cap: Cap{Body: c3b, Sig: c.Sig}, HolderSeed: s.seed, Home: s.home},
		"holder seed of 31 bytes":  {Cap: *c, HolderSeed: s.seed[:31], Home: s.home},
		"another holder seed":      {Cap: *c, HolderSeed: other.Seed(), Home: s.home},
		"empty home":               {Cap: *c, HolderSeed: s.seed},
		"home with U+0000":         {Cap: *c, HolderSeed: s.seed, Home: "a\x00b"},
		"home not an AID":          {Cap: *c, HolderSeed: s.seed, Home: "hub.example"},
		"pay in a one-shot grant":  {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("i"), Pay: boolp(true)},
		"peer in a stranger grant": {Cap: *sc, HolderSeed: s.seed, Home: s.home, Peer: testPeerCred()},
		"peer in a one-shot grant": {Cap: *c, HolderSeed: s.seed, Home: s.home, IX: strp("i"), Peer: testPeerCred()},
		"peer of profile 2":        {Cap: *c, HolderSeed: s.seed, Home: s.home, Peer: func() *PeerCred { p := testPeerCred(); p.V = 2; return p }()},
		"peer exp after cap_exp":   {Cap: *c, HolderSeed: s.seed, Home: s.home, Peer: func() *PeerCred { p := testPeerCred(); p.Exp = s.body.CapExp + 1; return p }()},
		"mbox entries in stranger": {Cap: *sc, HolderSeed: s.seed, Home: s.home, Mbox: MboxList(testHub2AID)},
		"mbox entry equal to home": {Cap: *c, HolderSeed: s.seed, Home: s.home, Mbox: MboxList(s.home)},
		"mbox with three entries":  {Cap: *c, HolderSeed: s.seed, Home: s.home, Mbox: MboxList(testHub2AID, s.home+"a", s.home+"b")},
	} {
		if _, err := g.Marshal(); ReasonOf(err) != ReasonInvalidInput {
			t.Errorf("%s: %v, want invalid-input", name, err)
		}
	}
	// A pointer to a nil list is the empty array, never CBOR null.
	var none []string
	if b, err := (&Grant{Cap: *c, HolderSeed: s.seed, Home: s.home, Mbox: &none}).Marshal(); err != nil {
		t.Fatal(err)
	} else if m, err := decodeFields(b); err != nil || !bytes.Equal(m[8], []byte{0x80}) {
		t.Fatalf("key 8 of a nil list: %x (%v)", m[8], err)
	}
	if k := base.HolderKey(); !bytes.Equal(k, ed25519.NewKeyFromSeed(s.seed)) {
		t.Fatal("HolderKey is not the key of the seed")
	}
	if (&Grant{HolderSeed: s.seed[:31]}).HolderKey() != nil || (*Grant)(nil).HolderKey() != nil {
		t.Fatal("HolderKey of a malformed seed")
	}
	// The kept grant drives a delivery: its holder key makes the proof VerifyAccess takes.
	d := [32]byte{4}
	a := &Access{Kind: AccessKindCap, Cap: &base.Cap, Proof: SignAccess(base.HolderKey(), s.body.CapID, d)}
	if err := VerifyAccess(a, d, s.keys.Mbox, s.body.Owner, s.now); err != nil {
		t.Fatal(err)
	}
}
