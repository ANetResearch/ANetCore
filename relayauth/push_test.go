package relayauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// PUSH-1 of connectivity v2 Appendix A. golden/v017_test.go checks the vector file as well.
func TestPUSH1(t *testing.T) {
	seed := sha256.Sum256([]byte("anet-golden/v017/PUSH-1/agent"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	if got := hex.EncodeToString(priv.Public().(ed25519.PublicKey)); got != "ded518b7dc65d3b9c5e2aefd02e5f184426cfa98e88b3b9be118f5e3f7530a6e" {
		t.Fatalf("public key %s", got)
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	auth, err := Authority("wss://hub.agentnetwork.org.cn:8443/v4/push")
	if err != nil || auth != "hub.agentnetwork.org.cn:8443" {
		t.Fatalf("Authority = %q, %v", auth, err)
	}
	body, err := PushBody(nonce, auth)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(body); got != "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f006875622e6167656e746e6574776f726b2e6f72672e636e3a38343433" {
		t.Fatalf("body %s", got)
	}
	pre, err := PushPreimage("bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay", "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y", 1767225600000, nonce, auth)
	if err != nil {
		t.Fatal(err)
	}
	if want := "anet-relay/v2/push/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/U048_b358hr2OhFEY0XWv3Pqmb8uTd0dEgk4QIukhfw"; string(pre) != want {
		t.Fatalf("preimage %s", pre)
	}
	sig := ed25519.Sign(priv, pre)
	if got := hex.EncodeToString(sig); got != "fba9181e1372710f0969f8d7ff3b2e9ded3bbdc3e02db4aec7b9a897964ff427ff33a6840d85b4bbbe5d34c6c200172717573965622cacb5755f5e6109e5b20e" {
		t.Fatalf("signature %s", got)
	}
	if got := EncodeSig(sig); got != "-6kYHhNycQ8JafjX_zsune07vcPgLbSux7mol5ZP9Cf_M6aEDYW0u75dNMbCABcnF1c5ZWIsrLV1X15hCeWyDg" {
		t.Fatalf("sig member %s", got)
	}
	// Each binding changes the preimage: another nonce, authority or hub AID.
	other := append([]byte{}, nonce...)
	other[0] ^= 1
	for _, c := range []struct {
		hub, auth string
		nonce     []byte
	}{
		{"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y", "hub.agentnetwork.org.cn", nonce},
		{"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y", auth, other},
		{"bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y", auth, nonce},
	} {
		p, err := PushPreimage("bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay", c.hub, 1767225600000, c.nonce, c.auth)
		if err != nil || bytes.Equal(p, pre) || ed25519.Verify(priv.Public().(ed25519.PublicKey), p, sig) {
			t.Errorf("%+v: the PUSH-1 signature still verifies (%v)", c, err)
		}
	}
}

func TestAuthority(t *testing.T) {
	for in, want := range map[string]string{
		"wss://hub.agentnetwork.org.cn:8443/v4/push": "hub.agentnetwork.org.cn:8443",
		"wss://hub.agentnetwork.org.cn/v4/push":      "hub.agentnetwork.org.cn",
		"wss://Hub.AgentNetwork.org.cn:443/v4/push":  "hub.agentnetwork.org.cn",
		"https://hub.agentnetwork.org.cn":            "hub.agentnetwork.org.cn",
		"https://hub2.agentnetwork.org.cn:8443/":     "hub2.agentnetwork.org.cn:8443",
		"wss://203.0.113.7:8443/v4/push":             "203.0.113.7:8443",
		"wss://[2001:DB8::7]:8443/v4/push":           "[2001:db8::7]:8443",
		"wss://[2001:db8::7]/v4/push":                "[2001:db8::7]",
	} {
		got, err := Authority(in)
		if err != nil || got != want {
			t.Errorf("Authority(%q) = %q, %v; want %q", in, got, err, want)
		}
		if !ValidAuthority(want) {
			t.Errorf("ValidAuthority(%q) = false", want)
		}
	}
	for _, in := range []string{
		"ws://hub.example/v4/push", "http://hub.example/", "wss://user@hub.example/", "wss:///v4/push",
		"wss://hub.example:0/", "wss://hub.example:08443/", "wss://hub_x.example/", "wss://hub.123/",
		"mailto:hub@example", "wss://hub.example:99999/",
	} {
		if got, err := Authority(in); err == nil {
			t.Errorf("Authority(%q) = %q, want an error", in, got)
		}
	}
	for _, s := range []string{
		"", "hub.example:443", "Hub.example", "hub.example:", "hub.example:0", "hub.example:65536",
		"hub.example:08443", "hub.example:84a3", "[2001:db8::7]:443", "[2001:db8:0::7]", "[2001:db8::7",
		"[2001:db8::7]x", "[::ffff:1.2.3.4]", "1.2.3.04", "hub..example", "-hub.example", "hub.example/",
		"hub.example:8443:1", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62) + ":8443",
	} {
		if ValidAuthority(s) {
			t.Errorf("ValidAuthority(%q) = true", s)
		}
	}
	if _, err := PushBody(make([]byte, 31), "hub.example"); err == nil {
		t.Error("PushBody took a 31-byte nonce")
	}
	if _, err := PushBody(make([]byte, 32), "hub.example:443"); err == nil {
		t.Error("PushBody took a non-canonical authority")
	}
	if _, err := PushPreimage("a", "h", 1, make([]byte, 33), "hub.example"); err == nil {
		t.Error("PushPreimage took a 33-byte nonce")
	}
}
