package golden

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/peerwire"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"
)

// The vectors of connectivity v2 Appendix A (ANetCore v0.17). golden/py/gen_v017.py computes each
// one with an independent implementation, compares it with the literal the design prints, and
// writes golden/testdata/vec-<id>.json; the tests below reproduce every value of those files
// with the Go packages. TOKEN-1 is reproduced by peertoken/golden_test.go, which can fix the
// blind and the proof randomness.

func readV017(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	hubAID  = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	hub2AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
)

func labelKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

// signedRequest is a relayauth-signed request of Appendix A as gen_v017.py writes it.
type signedRequest struct {
	ID          string `json:"id"`
	About       string `json:"about"`
	SignerLabel string `json:"signer_label"`
	SignerPub   string `json:"signer_pub"`
	Action      string `json:"action"`
	AID         string `json:"aid"`
	HubAID      string `json:"hub_aid"`
	TS          uint64 `json:"ts"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	BodyHex     string `json:"body_hex"`
	Preimage    string `json:"preimage"`
	Sig         string `json:"sig"`
	SigB64      string `json:"sig_b64url"`
}

func (r *signedRequest) check(t *testing.T) {
	t.Helper()
	key := labelKey(r.SignerLabel)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != r.SignerPub {
		t.Fatalf("%s: signer public key", r.ID)
	}
	if !relayauth.ValidAction(r.Action) {
		t.Fatalf("%s: action %q is not registered", r.ID, r.Action)
	}
	pre := relayauth.PreimageV2(r.Action, r.AID, r.HubAID, r.TS, r.Method, r.Path, unhex(t, r.BodyHex))
	if string(pre) != r.Preimage {
		t.Fatalf("%s: preimage %s", r.ID, pre)
	}
	sig := ed25519.Sign(key, pre)
	if hex.EncodeToString(sig) != r.Sig || relayauth.EncodeSig(sig) != r.SigB64 {
		t.Fatalf("%s: signature %x", r.ID, sig)
	}
}

func TestGoldenPUSH1(t *testing.T) {
	var v struct {
		signedRequest
		Nonce      string `json:"nonce"`
		NonceB64   string `json:"nonce_b64url"`
		Authority  string `json:"authority"`
		DialledURL string `json:"dialled_url"`
		SubFrame   string `json:"sub_frame"`
	}
	readV017(t, "vec-push-1.json", &v)
	v.check(t)
	nonce := unhex(t, v.Nonce)
	if a, err := relayauth.Authority(v.DialledURL); err != nil || a != v.Authority {
		t.Fatalf("authority of %s: %q %v", v.DialledURL, a, err)
	}
	body, err := relayauth.PushBody(nonce, v.Authority)
	if err != nil || !bytes.Equal(body, unhex(t, v.BodyHex)) {
		t.Fatalf("push body %x %v", body, err)
	}
	pre, err := relayauth.PushPreimage(v.AID, v.HubAID, v.TS, nonce, v.Authority)
	if err != nil || string(pre) != v.Preimage {
		t.Fatalf("push preimage %s %v", pre, err)
	}
	var sub struct {
		T         string `json:"t"`
		AID       string `json:"aid"`
		Seq       uint64 `json:"seq"`
		TS        uint64 `json:"ts"`
		Authority string `json:"authority"`
		Sig       string `json:"sig"`
		After     uint64 `json:"after"`
	}
	if err := json.Unmarshal([]byte(v.SubFrame), &sub); err != nil || sub.T != "sub" || sub.AID != v.AID ||
		sub.TS != v.TS || sub.Authority != v.Authority || sub.Sig != v.SigB64 {
		t.Fatalf("sub frame %s: %v", v.SubFrame, err)
	}
}

func TestGoldenSignedRequests(t *testing.T) {
	for _, name := range []string{"vec-fedadmit-1.json", "vec-fedban-1.json", "vec-fedstandby-1.json", "vec-standby-1.json"} {
		var v signedRequest
		readV017(t, name, &v)
		v.check(t)
	}
}

func TestGoldenPEERADMIT1(t *testing.T) {
	var v struct {
		ID, About     string
		EndpointLabel string `json:"endpoint_label"`
		Endpoint      string `json:"endpoint"`
		HubAID        string `json:"hub_aid"`
		TS            uint64 `json:"ts"`
		KID           uint64 `json:"kid"`
		Nonce         string `json:"nonce"`
		Out           string `json:"out"`
		Message       string `json:"message"`
		Pop           string `json:"pop"`
		Body          string `json:"body"`
	}
	readV017(t, "vec-peeradmit-1.json", &v)
	key := labelKey(v.EndpointLabel)
	ep := key.Public().(ed25519.PublicKey)
	if hex.EncodeToString(ep) != v.Endpoint {
		t.Fatal("endpoint ID")
	}
	nonce := unhex(t, v.Nonce)
	msg, err := peertoken.AdmitMessage(v.HubAID, v.TS, ep, nonce)
	if err != nil || hex.EncodeToString(msg) != v.Message {
		t.Fatalf("message %x %v", msg, err)
	}
	pop, err := peertoken.SignAdmit(key, v.HubAID, v.TS, nonce)
	if err != nil || hex.EncodeToString(pop) != v.Pop || !peertoken.VerifyAdmit(ep, v.HubAID, v.TS, nonce, pop) {
		t.Fatalf("pop %x %v", pop, err)
	}
	tok := peertoken.Token{Hub: v.HubAID, KID: v.KID, Nonce: nonce, Out: unhex(t, v.Out)}
	if body := peertoken.AdmitBody(ep, v.TS, tok, pop); string(body) != v.Body {
		t.Fatalf("body %s", body)
	}
}

func TestGoldenPEERWITHDRAW1(t *testing.T) {
	var v struct {
		ID, About     string
		EndpointLabel string `json:"endpoint_label"`
		Endpoint      string `json:"endpoint"`
		HubAID        string `json:"hub_aid"`
		TS            uint64 `json:"ts"`
		Message       string `json:"message"`
		Pop           string `json:"pop"`
		Body          string `json:"body"`
	}
	readV017(t, "vec-peerwithdraw-1.json", &v)
	key := labelKey(v.EndpointLabel)
	ep := key.Public().(ed25519.PublicKey)
	if hex.EncodeToString(ep) != v.Endpoint {
		t.Fatal("endpoint ID")
	}
	msg, err := peertoken.WithdrawMessage(v.HubAID, v.TS, ep)
	if err != nil || hex.EncodeToString(msg) != v.Message {
		t.Fatalf("message %x %v", msg, err)
	}
	pop, err := peertoken.SignWithdraw(key, v.HubAID, v.TS)
	if err != nil || hex.EncodeToString(pop) != v.Pop || !peertoken.VerifyWithdraw(ep, v.HubAID, v.TS, pop) {
		t.Fatalf("pop %x %v", pop, err)
	}
	if body := peertoken.WithdrawBody(ep, v.TS, pop); string(body) != v.Body {
		t.Fatalf("body %s", body)
	}
}

type peerCredCase struct {
	Name        string   `json:"name"`
	Hex         string   `json:"hex"`
	Relay       string   `json:"relay"`
	Direct      []string `json:"direct"`
	DirectAddrs []string `json:"direct_addrs"`
	Pin         string   `json:"pin"`
	Exp         uint64   `json:"exp"`
}

func (c *peerCredCase) check(t *testing.T, endpoint string) {
	t.Helper()
	raw := unhex(t, c.Hex)
	p, err := seal.UnmarshalPeerCred(raw)
	if err != nil {
		t.Fatalf("%s: %v", c.Name, err)
	}
	if hex.EncodeToString(p.ID) != endpoint || p.Relay != c.Relay || p.Exp != c.Exp || hex.EncodeToString(p.Pin) != c.Pin ||
		len(p.Direct) != len(c.Direct) {
		t.Fatalf("%s: decoded %+v", c.Name, p)
	}
	for i, d := range p.Direct {
		if hex.EncodeToString(d) != c.Direct[i] {
			t.Fatalf("%s: direct %d %x", c.Name, i, d)
		}
	}
	if c.DirectAddrs != nil {
		addrs := p.Addrs()
		for i, a := range addrs {
			if a.String() != c.DirectAddrs[i] {
				t.Fatalf("%s: address %d %s", c.Name, i, a)
			}
		}
	}
	re, err := p.Marshal()
	if err != nil || !bytes.Equal(re, raw) {
		t.Fatalf("%s: re-encoded %x %v", c.Name, re, err)
	}
}

func TestGoldenPEERCRED(t *testing.T) {
	var v1 struct {
		ID, About     string
		EndpointLabel string         `json:"endpoint_label"`
		Endpoint      string         `json:"endpoint"`
		Valid         []peerCredCase `json:"valid"`
		Invalid       []peerCredCase `json:"invalid"`
	}
	readV017(t, "vec-peercred-1.json", &v1)
	if hex.EncodeToString(labelKey(v1.EndpointLabel).Public().(ed25519.PublicKey)) != v1.Endpoint {
		t.Fatal("endpoint ID")
	}
	for i := range v1.Valid {
		v1.Valid[i].check(t, v1.Endpoint)
	}
	if len(v1.Invalid) < 20 {
		t.Fatalf("%d invalid cases", len(v1.Invalid))
	}
	for _, c := range v1.Invalid {
		if p, err := seal.UnmarshalPeerCred(unhex(t, c.Hex)); err == nil {
			t.Errorf("%s: accepted %+v", c.Name, p)
		}
	}
	var v2 struct {
		ID, About string
		Endpoint  string `json:"endpoint"`
		peerCredCase
	}
	readV017(t, "vec-peercred-2.json", &v2)
	v2.Name = "PEERCRED-2"
	v2.check(t, v2.Endpoint)
}

func TestGoldenGRANTKEY8(t *testing.T) {
	for _, name := range []string{"vec-grant-key8-1.json", "vec-grant-key8-2.json"} {
		var v struct {
			ID, About string
			Hex       string   `json:"hex"`
			AIDs      []string `json:"aids"`
		}
		readV017(t, name, &v)
		g := seal.Grant{Mbox: seal.MboxList(v.AIDs...)}
		b, err := coredet.Marshal(g.Mbox)
		if err != nil || hex.EncodeToString(b) != v.Hex {
			t.Fatalf("%s: key 8 value %x %v", v.ID, b, err)
		}
		// The value is what the Grant carries under key 8.
		var m map[uint64]cbor.RawMessage
		gb, err := coredet.Marshal(&g)
		if err != nil {
			t.Fatal(err)
		}
		if err := coredet.Unmarshal(gb, &m); err != nil || hex.EncodeToString(m[8]) != v.Hex {
			t.Fatalf("%s: Grant key 8 is %x (%v)", v.ID, m[8], err)
		}
	}
}

func TestGoldenPEERKEY1(t *testing.T) {
	var v struct {
		ID, About string
		Hex       string `json:"hex"`
		Seed      string `json:"seed"`
		Created   uint64 `json:"created"`
		Endpoint  string `json:"endpoint"`
	}
	readV017(t, "vec-peerkey-1.json", &v)
	f, err := peerwire.UnmarshalPeerKeyFile(unhex(t, v.Hex))
	if err != nil || hex.EncodeToString(f.Seed) != v.Seed || f.Created != v.Created || hex.EncodeToString(f.EndpointID()) != v.Endpoint {
		t.Fatalf("peer key file %+v %v", f, err)
	}
	if b, err := f.Marshal(); err != nil || hex.EncodeToString(b) != v.Hex {
		t.Fatalf("re-encoded %x %v", b, err)
	}
}

func TestGoldenLINK1(t *testing.T) {
	var v struct {
		ID, About string
		Deliver   struct {
			To     string `json:"to"`
			Size   uint64 `json:"size"`
			Framed string `json:"framed"`
		} `json:"deliver"`
		Answers []struct {
			Name   string `json:"name"`
			Code   uint64 `json:"code"`
			DAck   string `json:"dack"`
			Reason string `json:"reason"`
			Framed string `json:"framed"`
			Hex    string `json:"hex"`
		} `json:"answers"`
		InvalidDeliver []struct{ Name, Hex string } `json:"invalid_deliver"`
		InvalidAnswer  []struct{ Name, Hex string } `json:"invalid_answer"`
	}
	readV017(t, "vec-link-1.json", &v)
	fd, err := peerwire.DeliverHeader(v.Deliver.To, v.Deliver.Size)
	if err != nil || hex.EncodeToString(fd) != v.Deliver.Framed {
		t.Fatalf("deliver %x %v", fd, err)
	}
	if d, err := peerwire.ReadDeliver(bytes.NewReader(fd)); err != nil || d.To != v.Deliver.To || d.Size != v.Deliver.Size {
		t.Fatalf("read deliver %+v %v", d, err)
	}
	for _, a := range v.Answers {
		ans := &peerwire.LinkAnswer{Code: a.Code, Reason: a.Reason}
		if a.DAck != "" {
			ans.DAck = unhex(t, a.DAck)
		}
		if a.Framed != "" {
			fa, err := peerwire.AnswerFrame(ans)
			if err != nil || hex.EncodeToString(fa) != a.Framed {
				t.Fatalf("%s: %x %v", a.Name, fa, err)
			}
			if got, err := peerwire.ReadAnswer(bytes.NewReader(fa)); err != nil || got.Code != a.Code {
				t.Fatalf("%s: read %+v %v", a.Name, got, err)
			}
		} else {
			b, err := ans.Marshal()
			if err != nil || hex.EncodeToString(b) != a.Hex {
				t.Fatalf("%s: %x %v", a.Name, b, err)
			}
			if got, err := peerwire.UnmarshalLinkAnswer(b); err != nil || got.Reason != a.Reason {
				t.Fatalf("%s: decoded %+v %v", a.Name, got, err)
			}
		}
	}
	if len(v.InvalidDeliver) == 0 || len(v.InvalidAnswer) == 0 {
		t.Fatal("no counterexamples in the file")
	}
	for _, c := range v.InvalidDeliver {
		if d, err := peerwire.UnmarshalLinkDeliver(unhex(t, c.Hex)); err == nil {
			t.Errorf("deliver %s: accepted %+v", c.Name, d)
		}
	}
	for _, c := range v.InvalidAnswer {
		if a, err := peerwire.UnmarshalLinkAnswer(unhex(t, c.Hex)); err == nil {
			t.Errorf("answer %s: accepted %+v", c.Name, a)
		}
	}
}

type signedDoc struct {
	ID, About   string
	Now         uint64 `json:"now"`
	SignerLabel string `json:"signer_label"`
	SignerPub   string `json:"signer_pub"`
	Document    string `json:"document"`
	SHA256      string `json:"sha256"`
	Message     string `json:"message"`
	Sig         string `json:"sig"`
}

func TestGoldenROSTER1(t *testing.T) {
	var v signedDoc
	readV017(t, "vec-roster-1.json", &v)
	key := labelKey(v.SignerLabel)
	pub := key.Public().(ed25519.PublicKey)
	doc := []byte(v.Document)
	if hex.EncodeToString(pub) != v.SignerPub || hex.EncodeToString(fedroster.RosterMessage(doc)) != v.Message {
		t.Fatalf("message %x", fedroster.RosterMessage(doc))
	}
	if h := sha256.Sum256(doc); hex.EncodeToString(h[:]) != v.SHA256 {
		t.Fatal("hash")
	}
	sig := fedroster.SignRoster(key, doc)
	if hex.EncodeToString(sig) != v.Sig || !fedroster.VerifyRosterSig(pub, doc, sig) {
		t.Fatalf("signature %x", sig)
	}
	r, err := fedroster.ParseRoster(doc)
	if err != nil || len(r.Hubs) != 2 || r.Seq != 1 || r.Expired(v.Now) || !r.IsMailboxHub(hubAID) || !r.IsMailboxHub(hub2AID) {
		t.Fatalf("roster %+v %v", r, err)
	}
}

func TestGoldenHUBREC1(t *testing.T) {
	var v signedDoc
	readV017(t, "vec-hubrec-1.json", &v)
	key := labelKey(v.SignerLabel)
	doc := []byte(v.Document)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != v.SignerPub || hex.EncodeToString(fedroster.RecordMessage(doc)) != v.Message {
		t.Fatalf("message %x", fedroster.RecordMessage(doc))
	}
	if h := sha256.Sum256(doc); hex.EncodeToString(h[:]) != v.SHA256 {
		t.Fatal("hash")
	}
	if sig := ed25519.Sign(key, fedroster.RecordMessage(doc)); hex.EncodeToString(sig) != v.Sig {
		t.Fatalf("signature %x", sig)
	}
	r, err := fedroster.ParseRecord(doc)
	if err != nil || r.AID != hubAID || r.Seq != 7 || len(r.Tokens) != 2 {
		t.Fatalf("record %+v %v", r, err)
	}
	// The token keys it lists are TOKEN-1's keys of weeks 2922 and 2923.
	var tok struct {
		Master string `json:"master"`
	}
	b, err := os.ReadFile("testdata/vec-token-1.json")
	if err != nil || json.Unmarshal(b, &tok) != nil {
		t.Fatal("vec-token-1.json")
	}
	for _, kid := range []uint64{2922, 2923} {
		k, err := peertoken.DeriveKey(unhex(t, tok.Master), kid)
		if err != nil || !bytes.Equal(r.TokenKey(kid), k.Public()) {
			t.Fatalf("token key %d: %x %v", kid, r.TokenKey(kid), err)
		}
	}
}

func TestGoldenKNOCK1(t *testing.T) {
	var v struct {
		ID, About      string
		Endpoint       string `json:"endpoint"`
		UnixS          uint64 `json:"unix_s"`
		Hour           uint64 `json:"hour"`
		KeySharePrefix string `json:"key_share_prefix"`
		KeyShareLen    int    `json:"key_share_len"`
		KeyShareSHA256 string `json:"key_share_sha256"`
		Message        string `json:"message"`
		HMAC           string `json:"hmac"`
		Base32hex      string `json:"base32hex"`
		SNI            string `json:"sni"`
		Other          string `json:"other_key_share_last_byte_zero"`
		NextHour       string `json:"next_hour"`
	}
	readV017(t, "vec-knock-1.json", &v)
	ks := unhex(t, v.KeySharePrefix)
	for i := 0; len(ks) < v.KeyShareLen; i++ {
		ks = append(ks, byte(i))
	}
	if h := sha256.Sum256(ks); hex.EncodeToString(h[:]) != v.KeyShareSHA256 || v.UnixS/3600 != v.Hour {
		t.Fatal("key share or hour")
	}
	ep := ed25519.PublicKey(unhex(t, v.Endpoint))
	if sni := peerwire.Knock(ep, v.UnixS, ks); sni != v.SNI || !strings.HasPrefix(v.Base32hex, strings.TrimSuffix(sni, peerwire.KnockSuffix)) {
		t.Fatalf("knock %s", sni)
	}
	other := append(append([]byte{}, ks[:len(ks)-1]...), 0)
	if peerwire.Knock(ep, v.UnixS, other) != v.Other || peerwire.Knock(ep, v.UnixS+3600, ks) != v.NextHour {
		t.Fatal("the other key share or the next hour")
	}
	if !peerwire.KnockMatches(v.SNI, ep, v.UnixS+3600, ks) || peerwire.KnockMatches(v.SNI, ep, v.UnixS, other) ||
		peerwire.KnockMatches(v.SNI, ep, v.UnixS+2*3600, ks) {
		t.Fatal("KnockMatches")
	}
}
