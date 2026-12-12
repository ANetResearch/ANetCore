package fedroster

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The documents of connectivity v2 Appendix A. golden/v017_test.go checks the vector files too.
const (
	roster1 = `{"format":"anet-roster/1","seq":1,"issued":1767225600000,"expires":1769817600000,"hubs":[{"aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","api":"https://hub.agentnetwork.org.cn","relay":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-east","roles":["mailbox","relay","seed"]},{"aid":"bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y","api":"https://hub2.agentnetwork.org.cn","relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north","roles":["mailbox","relay","seed"]}],"next_key":""}`
	hubrec1 = `{"format":"anet-hub-record/1","aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","seq":7,"ts":1767225600000,"exp":1767232800000,"wire":[3,4],"api":"https://hub.agentnetwork.org.cn","push":["wss://hub.agentnetwork.org.cn:8443/v4/push","wss://hub.agentnetwork.org.cn/v4/push"],"relay":{"url":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"state":"up"},"mailbox":{"register":"open","standby":"open"},"tokens":[{"kid":2922,"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},{"kid":2923,"pub":"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}]}`
	vecTS   = 1767225600000
	hubAID  = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	hub2AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
)

func labelKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

func TestROSTER1(t *testing.T) {
	key := labelKey("anet-golden/v017/ROSTER-1/federation")
	pub := key.Public().(ed25519.PublicKey)
	if got := hex.EncodeToString(pub); got != "b5c0fd402014ad591befe179fed4e027b4a26539a6b2a64b21c8dc5a5dc11d57" {
		t.Fatalf("federation key %s", got)
	}
	b := []byte(roster1)
	if len(b) != 563 {
		t.Fatalf("%d bytes", len(b))
	}
	h := sha256.Sum256(b)
	if got := hex.EncodeToString(h[:]); got != "39b18d7e3fc04e155c1be609ec6fe72ab911ee4824193d23a27b95f98d04b64e" {
		t.Fatalf("hash %s", got)
	}
	if got := hex.EncodeToString(RosterMessage(b)); got != "616e65742d726f737465722f3100"+"39b18d7e3fc04e155c1be609ec6fe72ab911ee4824193d23a27b95f98d04b64e" {
		t.Fatalf("message %s", got)
	}
	sig := SignRoster(key, b)
	if got := hex.EncodeToString(sig); got != "8e8fa1dacbdc4e2b8f4a66a3a63e4ddc8a62dc4fb9bb76b77353185afed96422b7185b1fbf52d08f2e149e6bc3bef030d1a037a30e864cad5266e6820065270f" {
		t.Fatalf("signature %s", got)
	}
	r, err := ParseRoster(b)
	if err != nil {
		t.Fatal(err)
	}
	if r.Seq != 1 || r.Issued != vecTS || r.Expires != 1769817600000 || r.NextKey != nil || len(r.Hubs) != 2 {
		t.Fatalf("%+v", r)
	}
	h1, h2 := r.Hub(hubAID), r.Hub(hub2AID)
	if h1 == nil || h2 == nil || h1.API != "https://hub.agentnetwork.org.cn" || h1.Relay != "https://hub.agentnetwork.org.cn:8443/" ||
		h1.QADPort != 7842 || h1.Region != "cn-east" || !h1.Has(RoleSeed) || !h2.Has(RoleMailbox) || h2.Region != "cn-north" {
		t.Fatalf("%+v %+v", h1, h2)
	}
	if !r.IsMailboxHub(hub2AID) || r.IsMailboxHub("bafyother") {
		t.Fatal("IsMailboxHub")
	}
	st, err := KeyState{}.Accept(Signed{b, sig}, nil, []ed25519.PublicKey{pub}, vecTS)
	if err != nil || st.Held.Seq != 1 || !st.Current.Equal(pub) {
		t.Fatalf("Accept: %v", err)
	}
}

func TestHUBREC1(t *testing.T) {
	key := labelKey("anet-golden/v017/HUBREC-1/hub")
	if got := hex.EncodeToString(key.Public().(ed25519.PublicKey)); got != "f5bbc9cf98377a274040748ee5b9a3a2e439eb8e5e38be0295572e3a5fbc3b9e" {
		t.Fatalf("hub key %s", got)
	}
	b := []byte(hubrec1)
	if len(b) != 565 {
		t.Fatalf("%d bytes", len(b))
	}
	h := sha256.Sum256(b)
	if got := hex.EncodeToString(h[:]); got != "c6b018cbc2c647b9bd11714b2649b9ae5eb5431871193750915c4ca7822a1341" {
		t.Fatalf("hash %s", got)
	}
	if got := hex.EncodeToString(RecordMessage(b)); got != "616e65742d6875622d7265636f72642f3100"+"c6b018cbc2c647b9bd11714b2649b9ae5eb5431871193750915c4ca7822a1341" {
		t.Fatalf("message %s", got)
	}
	sig := SignRecord(keySigner{key}, b)
	if got := hex.EncodeToString(sig); got != "09e7ad1340d06828c62c8c1f5de5d9ac58691fd6bde18cce9869c68b0afe8e1b6268a05f98bad14bf258d459aa87c19c4977ceaf9f225367f283427db3ec2309" {
		t.Fatalf("signature %s", got)
	}
	r, err := ParseRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if r.AID != hubAID || r.Seq != 7 || r.TS != vecTS || r.Exp != vecTS+2*hour || len(r.Wire) != 2 || len(r.Push) != 2 ||
		r.Relay == nil || r.Relay.QADPort != 7842 || r.Relay.State != StateUp || r.Register != MailboxOpen || r.Standby != MailboxOpen {
		t.Fatalf("%+v", r)
	}
	if hex.EncodeToString(r.TokenKey(2922)) != "30cbc66749f337c167df32c949b714a0423048dc793fe9132e079a4937794a4e" ||
		hex.EncodeToString(r.TokenKey(2923)) != "fa6ba2c6e602858802cb004d07220e402f5dcea7dc0d5fcf14a2b77e0b69bf42" || r.TokenKey(2924) != nil {
		t.Fatal("token keys")
	}
	// The record agrees with ROSTER-1: api, relay and push URLs.
	ro, _ := ParseRoster([]byte(roster1))
	if err := checkRosterAgreement(ro, r); err != nil {
		t.Fatal(err)
	}
}
