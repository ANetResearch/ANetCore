package peertoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cloudflare/circl/group"
	"github.com/cloudflare/circl/oprf"

	"github.com/ANetResearch/ANetCore/coredet/coredettest"
	"github.com/ANetResearch/ANetCore/relayauth"
)

const (
	vecTS   = 1767225600000
	hubAID  = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	hub2AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
)

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func labelKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

func master() []byte {
	m := sha256.Sum256([]byte("anet-golden/v017/TOKEN-1/hub-master"))
	return m[:]
}

func seqBytes(from byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

// goldenScalar is HashToScalar(msg, DST "anet-golden") of ristretto255 (the test blind and proof
// randomness of TOKEN-1).
func goldenScalar(msg string) group.Scalar {
	return group.Ristretto255.HashToScalar([]byte(msg), []byte("anet-golden"))
}

// TOKEN-1 of connectivity v2 Appendix A: key derivation, blinding, evaluation with the fixed
// proof randomness, the proof, finalisation, the server's check and the request and answer.
func TestTOKEN1(t *testing.T) {
	m := master()
	if hex.EncodeToString(m) != "2a4c2f0b2c905cff32372dc4854784e6633cf59e080659d7c36ada0aa0a70716" {
		t.Fatalf("master %x", m)
	}
	kid := KID(vecTS)
	if kid != 2922 || vecTS%WeekMillis != 0 {
		t.Fatalf("kid %d", kid)
	}
	k, err := DeriveKey(m, kid)
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := k.sk.MarshalBinary()
	if hex.EncodeToString(sk) != "1a32a2833691581a6665a71244fe0303b844899bc4351cea222ee2c72615310f" {
		t.Fatalf("skS %x", sk)
	}
	if hex.EncodeToString(k.Public()) != "30cbc66749f337c167df32c949b714a0423048dc793fe9132e079a4937794a4e" || b64.EncodeToString(k.Public()) != "MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4" {
		t.Fatalf("pkS %x", k.Public())
	}
	k2, err := DeriveKey(m, kid+1)
	if err != nil || hex.EncodeToString(k2.Public()) != "fa6ba2c6e602858802cb004d07220e402f5dcea7dc0d5fcf14a2b77e0b69bf42" {
		t.Fatalf("pkS 2923 %x %v", k2.Public(), err)
	}
	// The mode is part of the key: base mode gives another key (second review note).
	base, _ := oprf.DeriveKey(oprf.SuiteRistretto255, oprf.BaseMode, Seed(m, kid), []byte(Label))
	if bs, _ := base.MarshalBinary(); bytes.Equal(bs, sk) {
		t.Fatal("base mode derives the same key")
	}

	nonce := seqBytes(0x40)
	if hex.EncodeToString(Input(nonce)) != "616e65742d706565722d746f6b656e2f3100404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" {
		t.Fatalf("input %x", Input(nonce))
	}
	blind := goldenScalar("anet-golden/v017/TOKEN-1/blind")
	if bb, _ := blind.MarshalBinary(); hex.EncodeToString(bb) != "bf2f0ad285be647569d62453bcfb81d71a5d963709bd441ab9857fecc3bd9501" {
		t.Fatalf("blind %x", bb)
	}
	req, blinded, err := newRequest(hubAID, kid, k.Public(), [][]byte{nonce}, []oprf.Blind{blind})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(blinded[0]) != "667a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d8845f" {
		t.Fatalf("blinded %x", blinded[0])
	}
	rnd := goldenScalar("anet-golden/v017/TOKEN-1/proof")
	if rb, _ := rnd.MarshalBinary(); hex.EncodeToString(rb) != "123cce39125a98237e60531c9ece1d16e943c70d1546a3c0cd35f2536f286f0b" {
		t.Fatalf("proof randomness %x", rb)
	}
	evaluated, proof, err := k.evaluate(blinded, rnd)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(evaluated[0]) != "aa9e5d4711dd7583d26323b77a0b1f34a7e11d8de79eb9672181cd6ff3c69a01" {
		t.Fatalf("evaluated %x", evaluated[0])
	}
	if hex.EncodeToString(proof) != "52da0c35db52cacb35fc2c7c1a745f3d7d54c44894905a7ae3a5709dbd1ba501d25e30bb79b8ba00c535b90a65d5fdb7e29512af67b70115727ef1f5cb906a04" {
		t.Fatalf("proof %x", proof)
	}
	toks, err := req.Finalize(kid, evaluated, proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 1 || toks[0].Hub != hubAID || toks[0].KID != kid || !bytes.Equal(toks[0].Nonce, nonce) ||
		hex.EncodeToString(toks[0].Out) != "ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204" {
		t.Fatalf("tokens %+v", toks)
	}
	if !k.VerifyFinalize(nonce, toks[0].Out) {
		t.Fatal("VerifyFinalize refused the token")
	}
	if k2.VerifyFinalize(nonce, toks[0].Out) {
		t.Fatal("the next week's key accepted the token")
	}
	// The proof under the 2923 key is refused by a client that expects that key.
	req2, _, _ := newRequest(hubAID, kid, k2.Public(), [][]byte{nonce}, []oprf.Blind{goldenScalar("anet-golden/v017/TOKEN-1/blind")})
	if _, err := req2.Finalize(kid, evaluated, proof); !errors.Is(err, ErrAnswer) {
		t.Fatalf("proof under another key: %v", err)
	}

	// The issuance request and answer bodies; the request signed by the PUSH-1 agent key.
	body := IssueBody(kid, blinded)
	if string(body) != `{"kid":2922,"blinded":["ZnopGLRPQAsQV15NUTB9OBFWsr8bdr4iUAM7qTjYhF8"]}` {
		t.Fatalf("body %s", body)
	}
	pre := relayauth.PreimageV2(relayauth.ActionPeerToken, "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay", hubAID, vecTS, "POST", "/v4/peer/tokens", body)
	if string(pre) != "anet-relay/v2/peer_token/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/AGZD3nvLB334BQ7FjzOLTbONZ1E5mcEwcsosLu6HXbI" {
		t.Fatalf("preimage %s", pre)
	}
	if sig := ed25519.Sign(labelKey("anet-golden/v017/PUSH-1/agent"), pre); hex.EncodeToString(sig) != "0cdfea027f22a067e387388e6c76a5953d7f6d033eb79d55da0744e7af658457a8a5127fefb3e312c515a5ad4744b1f706f6a791bd8ab73abad721f10a705402" {
		t.Fatalf("request signature %x", sig)
	}
	if ans := IssueAnswerBody(kid, evaluated, proof); string(ans) != `{"kid":2922,"evaluated":["qp5dRxHddYPSYyO3egsfNKfhHY3nnrlnIYHNb_PGmgE"],"proof":"UtoMNdtSyss1_Cx8GnRfPX1UxEiUkFp646Vwnb0bpQHSXjC7ebi6AMU1uQpl1f234pUSr2e3ARVyfvH1y5BqBA"}` {
		t.Fatalf("answer %s", ans)
	}
	if b64.EncodeToString(toks[0].Out) != "7CCYpwYDScLQDrf3tetBwbbqK9UH-9H7W-VfHYFbF9sM3atlcWrdAuucBbGe1MV6ohrMbYLsknEqUkD2IOeiBA" {
		t.Fatal("out b64url")
	}

	// circl's own server and client agree (cross-check of the deterministic path).
	srv := oprf.NewVerifiableServer(oprf.SuiteRistretto255, k.sk)
	if full, err := srv.FullEvaluate(Input(nonce)); err != nil || !bytes.Equal(full, toks[0].Out) {
		t.Fatalf("FullEvaluate: %x %v", full, err)
	}
}

// PEERADMIT-1 and PEERWITHDRAW-1 of Appendix A.
func TestPEERADMIT1AndPEERWITHDRAW1(t *testing.T) {
	ep := labelKey("anet-golden/v017/PEERCRED-1/endpoint")
	pub := ep.Public().(ed25519.PublicKey)
	nonce := seqBytes(0x40)
	m, err := AdmitMessage(hubAID, 1767229200000, pub, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 156 || hex.EncodeToString(m) != "616e65742d706565722d61646d69742f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393230303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" {
		t.Fatalf("admit message %x", m)
	}
	pop, err := SignAdmit(ep, hubAID, 1767229200000, nonce)
	if err != nil || hex.EncodeToString(pop) != "1af4385dc0cafc848bf51538a9e6e557e48ae25133945e0a3d5f4e7d0f9e21ac07ae4297f9ce88b7677d9712dc879bddcac5c5d404eeca30f944c10b4eb5dc02" {
		t.Fatalf("admit pop %x %v", pop, err)
	}
	out := h(t, "ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204")
	body := AdmitBody(pub, 1767229200000, Token{Hub: hubAID, KID: 2922, Nonce: nonce, Out: out}, pop)
	if string(body) != `{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229200000,"kid":2922,"nonce":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","out":"7CCYpwYDScLQDrf3tetBwbbqK9UH-9H7W-VfHYFbF9sM3atlcWrdAuucBbGe1MV6ohrMbYLsknEqUkD2IOeiBA","pop":"GvQ4XcDK_ISL9RU4qeblV-SK4lEzlF4KPV9OfQ-eIawHrkKX-c6It2d9lxLch5vdysXF1ATuyjD5RMELTrXcAg"}` {
		t.Fatalf("admit body %s", body)
	}
	if !VerifyAdmit(pub, hubAID, 1767229200000, nonce, pop) {
		t.Fatal("VerifyAdmit")
	}
	for name, ok := range map[string]bool{
		"other hub":      VerifyAdmit(pub, hub2AID, 1767229200000, nonce, pop),
		"other ts":       VerifyAdmit(pub, hubAID, 1767229200001, nonce, pop),
		"other nonce":    VerifyAdmit(pub, hubAID, 1767229200000, seqBytes(0x41), pop),
		"other endpoint": VerifyAdmit(labelKey("x").Public().(ed25519.PublicKey), hubAID, 1767229200000, nonce, pop),
		"short pop":      VerifyAdmit(pub, hubAID, 1767229200000, nonce, pop[:63]),
		"as withdrawal":  VerifyWithdraw(pub, hubAID, 1767229200000, pop),
	} {
		if ok {
			t.Errorf("%s: verified", name)
		}
	}

	wm, err := WithdrawMessage(hubAID, 1767229260000, pub)
	if err != nil || len(wm) != 127 || hex.EncodeToString(wm) != "616e65742d706565722d77697468647261772f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393236303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504" {
		t.Fatalf("withdraw message %x %v", wm, err)
	}
	wpop, err := SignWithdraw(ep, hubAID, 1767229260000)
	if err != nil || hex.EncodeToString(wpop) != "2252fadfca01e18bde44ddb9cc6c0bb7325e5ed1fca7f18e7f8a7fa2ad4f7f6a240f6a5709162fdd405e589e7c3a4132e9a31e837a96969d90ac6171f48a8905" {
		t.Fatalf("withdraw pop %x %v", wpop, err)
	}
	if string(WithdrawBody(pub, 1767229260000, wpop)) != `{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229260000,"pop":"IlL638oB4YveRN25zGwLtzJeXtH8p_GOf4p_oq1Pf2okD2pXCRYv3UBeWJ58OkEy6aMeg3qWlp2QrGFx9IqJBQ"}` {
		t.Fatal("withdraw body")
	}
	if !VerifyWithdraw(pub, hubAID, 1767229260000, wpop) || VerifyWithdraw(pub, hubAID, 1767229260001, wpop) {
		t.Fatal("VerifyWithdraw")
	}
	// Small-order endpoints and malformed inputs.
	small := make([]byte, 32)
	small[0] = 1 // the identity point
	if _, err := AdmitMessage(hubAID, 1, small, nonce); !errors.Is(err, ErrEndpoint) {
		t.Errorf("small-order endpoint: %v", err)
	}
	if VerifyAdmit(small, hubAID, 1, nonce, make([]byte, 64)) || VerifyWithdraw(small, hubAID, 1, make([]byte, 64)) {
		t.Error("small-order endpoint verified")
	}
	if _, err := AdmitMessage(hubAID, 1, pub, nonce[:31]); err == nil {
		t.Error("31-byte nonce")
	}
	if _, err := AdmitMessage("hub", 1, pub, nonce); err == nil {
		t.Error("hub not an AID")
	}
	if _, err := WithdrawMessage("hub", 1, pub); err == nil {
		t.Error("withdraw: hub not an AID")
	}
	if _, err := WithdrawMessage(hubAID, 1, pub[:31]); err == nil {
		t.Error("withdraw: 31-byte endpoint")
	}
}

func TestIssuanceRoundTrip(t *testing.T) {
	k, _ := DeriveKey(master(), 2922)
	for n := 1; n <= MaxBatch; n++ {
		req, blinded, err := NewRequest(hubAID, 2922, k.Public(), n, bytes.NewReader(bytes.Repeat([]byte{byte(n)}, 32*n)))
		if err != nil || len(blinded) != n || req.KID() != 2922 {
			t.Fatal(err)
		}
		ev, proof, err := k.Evaluate(blinded)
		if err != nil {
			t.Fatal(err)
		}
		toks, err := req.Finalize(2922, ev, proof)
		if err != nil || len(toks) != n {
			t.Fatalf("n=%d: %v", n, err)
		}
		for _, tk := range toks {
			if !k.VerifyFinalize(tk.Nonce, tk.Out) {
				t.Fatal("VerifyFinalize")
			}
		}
		// The proof is fresh per evaluation; both verify.
		ev2, proof2, _ := k.Evaluate(blinded)
		if bytes.Equal(proof, proof2) || !bytes.Equal(ev[0], ev2[0]) {
			t.Fatal("evaluation not deterministic or proof not fresh")
		}
	}
	if _, _, err := NewRequest(hubAID, 2922, k.Public(), 0, bytes.NewReader(nil)); !errors.Is(err, ErrBatch) {
		t.Error("0 tokens")
	}
	if _, _, err := NewRequest(hubAID, 2922, k.Public(), 5, bytes.NewReader(make([]byte, 160))); !errors.Is(err, ErrBatch) {
		t.Error("5 tokens")
	}
	if _, _, err := NewRequest(hubAID, 2922, k.Public(), 2, bytes.NewReader(make([]byte, 40))); err == nil {
		t.Error("short random source")
	}
	if _, _, err := NewRequest(hubAID, 2922, make([]byte, 32), 1, bytes.NewReader(make([]byte, 32))); err == nil {
		t.Error("identity public key")
	}
}

// Every refusal of the client (second review N-11: kid and count) and of the server's decoder
// (the identity element, non-canonical encodings, batch size).
func TestRefusals(t *testing.T) {
	k, _ := DeriveKey(master(), 2922)
	req, blinded, _ := NewRequest(hubAID, 2922, k.Public(), 2, bytes.NewReader(append(seqBytes(0), seqBytes(0x20)...)))
	ev, proof, _ := k.Evaluate(blinded)
	identity := make([]byte, 32)
	// 2^255 - 19 + 0 (p itself) is not canonical; a negative s (odd low bit) neither.
	nonCanon := h(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	negative := append([]byte{}, ev[0]...)
	negative[0] |= 1
	other, _ := DeriveKey(master(), 2923)
	_, otherProof, _ := other.Evaluate(blinded)
	bigC := append(bytes.Repeat([]byte{0xff}, 32), proof[32:]...)
	for name, c := range map[string]struct {
		kid   uint64
		ev    [][]byte
		proof []byte
	}{
		"kid differs":           {2923, ev, proof},
		"one element missing":   {2922, ev[:1], proof},
		"one element too many":  {2922, append(append([][]byte{}, ev...), ev[0]), proof},
		"identity element":      {2922, [][]byte{ev[0], identity}, proof},
		"non-canonical element": {2922, [][]byte{ev[0], nonCanon}, proof},
		"negative element":      {2922, [][]byte{negative, ev[1]}, proof},
		"swapped elements":      {2922, [][]byte{ev[1], ev[0]}, proof},
		"proof of another key":  {2922, ev, otherProof},
		"proof 63 bytes":        {2922, ev, proof[:63]},
		"proof c not reduced":   {2922, ev, bigC},
		"proof zero":            {2922, ev, make([]byte, 64)},
	} {
		if _, err := req.Finalize(c.kid, c.ev, c.proof); !errors.Is(err, ErrAnswer) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][][]byte{
		"none":            nil,
		"five":            {blinded[0], blinded[0], blinded[0], blinded[0], blinded[0]},
		"identity":        {identity},
		"non-canonical":   {nonCanon},
		"31 bytes":        {blinded[0][:31]},
		"33 bytes":        {append(append([]byte{}, blinded[0]...), 0)},
		"identity second": {blinded[0], identity},
	} {
		if _, _, err := k.Evaluate(b); err == nil {
			t.Errorf("Evaluate(%s) accepted", name)
		}
	}
	if _, err := ParsePublicKey(identity); err == nil {
		t.Error("identity public key")
	}
	if _, err := DecodeElement(nonCanon); !errors.Is(err, ErrElement) {
		t.Error("non-canonical element")
	}
	if _, err := DeriveKey(make([]byte, 31), 1); err == nil {
		t.Error("31-byte master")
	}
	toks, _ := req.Finalize(2922, ev, proof)
	for name, ok := range map[string]bool{
		"other nonce":     k.VerifyFinalize(toks[1].Nonce, toks[0].Out),
		"short out":       k.VerifyFinalize(toks[0].Nonce, toks[0].Out[:63]),
		"short nonce":     k.VerifyFinalize(toks[0].Nonce[:31], toks[0].Out),
		"flipped out bit": k.VerifyFinalize(toks[0].Nonce, append([]byte{toks[0].Out[0] ^ 1}, toks[0].Out[1:]...)),
	} {
		if ok {
			t.Errorf("VerifyFinalize %s: true", name)
		}
	}
	if CheckEndpoint(make([]byte, 31)) == nil {
		t.Error("31-byte endpoint")
	}
}

func TestEveryStrictDecoderRefusesNullAndUndefined(t *testing.T) {
	probs, err := coredettest.Check(".", map[string]func() any{
		"UnmarshalTokenFile &f": func() any { return new(TokenFile) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		t.Error(p)
	}
}
