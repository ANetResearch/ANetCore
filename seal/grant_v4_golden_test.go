package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/ANetResearch/ANetCore/coredet"
)

// fileGrant2 is the GRANT-2 vector of connectivity v2 (Grant keys 5, 7 and 8 under wire 4), written
// by the independent reference in golden/py/gen_v017.py.
const fileGrant2 = "../golden/testdata/vec-grant-2.json"

type vecGrant2 struct {
	ID     string `json:"id"`
	About  string `json:"about"`
	Now    uint64 `json:"now"`
	TS     uint64 `json:"ts"`
	Issuer string `json:"issuer"`
	IX     string `json:"ix"`
	Mbox   struct {
		SeedLabel string   `json:"seed_label"`
		Epoch     uint64   `json:"epoch"`
		Pub       hexBytes `json:"pub"`
	} `json:"mbox"`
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
		Peer        hexBytes   `json:"peer"`
		Mbox        *[]string  `json:"mbox"`
		Grant       hexBytes   `json:"grant"`
	} `json:"grants"`
	Cases []struct {
		Name  string   `json:"name"`
		Grant hexBytes `json:"grant"`
		TS    uint64   `json:"ts"`
		Now   uint64   `json:"now"`
		Step  string   `json:"step"`
	} `json:"cases"`
}

func labelSeed(label string) []byte {
	s := sha256.Sum256([]byte(label))
	return s[:]
}

// TestGRANT_2 reproduces each valid wire-4 grant byte for byte and requires CheckGrant to keep it
// for a message from the issuer in interaction ix with inner ts; each case must fail at its step.
func TestGRANT_2(t *testing.T) {
	var v vecGrant2
	readVector(t, fileGrant2, &v)
	if v.ID != "GRANT-2" {
		t.Fatalf("vector id %q", v.ID)
	}
	mbox := ed25519.NewKeyFromSeed(labelSeed(v.Mbox.SeedLabel))
	if !bytes.Equal(mbox.Public().(ed25519.PublicKey), v.Mbox.Pub) {
		t.Fatal("the mailbox key of the seed label is not the file's")
	}
	keys := &EncKeySet{AID: v.Issuer, Mbox: Mbox{Epoch: v.Mbox.Epoch, Pub: v.Mbox.Pub}}
	label := "anet-golden/v017/GRANT-2/"
	fields := map[string]bool{}
	for _, gv := range v.Grants {
		t.Run(gv.Name, func(t *testing.T) {
			body := gv.CapBody.body()
			if !bytes.Equal(gv.HolderSeed, labelSeed(label+"holder/"+gv.Role)) ||
				!bytes.Equal(body.CapID, labelSeed(label + "cap-id/" + gv.Role)[:CapIDLen]) {
				t.Fatal("the file's grant is not the one its seed labels give")
			}
			c, err := SignCap(mbox, &body)
			if err != nil || !bytes.Equal(c.Body, gv.CapBodyCBOR) || !bytes.Equal(c.Sig, gv.CapSig) {
				t.Fatalf("SignCap: %x %x (%v)", c.Body, c.Sig, err)
			}
			g := &Grant{Cap: *c, HolderSeed: gv.HolderSeed, Home: gv.Home, IX: gv.IX, Pay: gv.Pay, Mbox: gv.Mbox}
			if gv.Peer != nil {
				if g.Peer, err = UnmarshalPeerCred(gv.Peer); err != nil {
					t.Fatal(err)
				}
			}
			b, err := g.Marshal()
			if err == nil && gv.P2P != nil {
				b = withRawKey(t, b, 5, enc(t, *gv.P2P))
			}
			if err != nil || !bytes.Equal(b, gv.Grant) {
				t.Fatalf("Grant encodes to %x, file %x (%v)", b, gv.Grant, err)
			}
			if u, err := UnmarshalGrant(gv.Grant); err != nil || !reflect.DeepEqual(u, g) {
				t.Fatalf("UnmarshalGrant: %+v (%v)", u, err)
			}
			kept, kb, err := CheckGrant(&SealedInner{From: v.Issuer, IX: v.IX, TS: v.TS, Grant: []byte(gv.Grant)}, keys, v.Now)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(kept, g) || !reflect.DeepEqual(*kb, body) {
				t.Fatalf("CheckGrant kept %+v %+v", kept, kb)
			}
			for name, on := range map[string]bool{"p2p": gv.P2P != nil, "peer": gv.Peer != nil,
				"mbox-empty": gv.Mbox != nil && len(*gv.Mbox) == 0, "mbox-entries": gv.Mbox != nil && len(*gv.Mbox) > 0} {
				if on {
					fields[name] = true
				}
			}
		})
	}
	for _, f := range []string{"p2p", "peer", "mbox-empty", "mbox-entries"} {
		if !fields[f] {
			t.Errorf("no valid grant carries %s", f)
		}
	}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		seen[c.Step] = true
		t.Run(c.Name, func(t *testing.T) {
			g, body, err := CheckGrant(&SealedInner{From: v.Issuer, IX: v.IX, TS: c.TS, Grant: []byte(c.Grant)}, keys, c.Now)
			wantStep(t, err, c.Step)
			if (err == nil) != (g != nil && body != nil) {
				t.Fatalf("grant %v and body %v with error %v", g != nil, body != nil, err)
			}
		})
	}
	for _, s := range []string{"", "decode", "p2p", "peer", "mbox", "pay", "ix", "sig"} {
		if !seen[s] {
			t.Errorf("no case for step %q", s)
		}
	}
}

// FuzzGrantDecode drives the strict Grant decoder alone (no signature work, so it covers far
// more inputs per second than FuzzGrant), seeded with the GRANT-2 grants and cases. Whatever it
// keeps is its own canonical encoding (with the retired key 5 added back when it was present),
// has a PeerCred that re-encodes to the same value, and at most two distinct key 8 entries none
// equal to the home hub.
func FuzzGrantDecode(f *testing.F) {
	var v vecGrant2
	readVector(f, fileGrant2, &v)
	for _, g := range v.Grants {
		f.Add([]byte(g.Grant))
	}
	for _, c := range v.Cases {
		f.Add([]byte(c.Grant))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		g, p2p, err := decodeGrant(raw)
		if err != nil {
			if g != nil {
				t.Fatal("a refusal returned a grant")
			}
			return
		}
		m, err := decodeFields(raw)
		if err != nil {
			t.Fatalf("kept a grant whose map does not decode: %v", err)
		}
		w := *g
		re, err := coredet.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		if p2p {
			rm, err := decodeFields(re)
			if err != nil {
				t.Fatal(err)
			}
			rm[5] = m[5]
			if re, err = coredet.Marshal(rm); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(re, raw) {
			t.Fatalf("kept %x, which encodes to %x", raw, re)
		}
		if g.Peer != nil {
			pb, err := g.Peer.Marshal()
			if err != nil || !bytes.Equal(pb, m[7]) {
				t.Fatalf("kept a PeerCred that does not re-encode: %v", err)
			}
		}
		if g.Mbox != nil {
			l := *g.Mbox
			if len(l) > MaxMboxEntries || (len(l) == 2 && l[0] == l[1]) {
				t.Fatalf("kept key 8 %v", l)
			}
			for _, a := range l {
				if a == g.Home {
					t.Fatal("kept key 8 naming the home hub")
				}
			}
		}
	})
}
