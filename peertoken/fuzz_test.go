package peertoken

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// FuzzDecodeElement: a kept element is canonical, not the identity, and encodes to its input.
func FuzzDecodeElement(f *testing.F) {
	for _, s := range []string{
		"667a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d8845f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := DecodeElement(b)
		if err != nil {
			return
		}
		re, _ := e.MarshalBinaryCompress()
		if e.IsIdentity() || !bytes.Equal(re, b) {
			t.Fatalf("kept %x", b)
		}
	})
}

// FuzzFinalize: an answer built from fuzz bytes never yields tokens unless it is the honest one,
// and never panics.
func FuzzFinalize(f *testing.F) {
	k, err := DeriveKey(bytes.Repeat([]byte{1}, 32), 2922)
	if err != nil {
		f.Fatal(err)
	}
	_, blinded, err := NewRequest(hubAID, 2922, k.Public(), 1, bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		f.Fatal(err)
	}
	ev, proof, _ := k.Evaluate(blinded)
	f.Add(ev[0], proof)
	f.Fuzz(func(t *testing.T, e, p []byte) {
		req, bl, err := NewRequest(hubAID, 2922, k.Public(), 1, bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		toks, err := req.Finalize(2922, [][]byte{e}, p)
		if err != nil {
			return
		}
		// Only the key's own evaluation of this request's blinded element can pass the proof.
		want, _, err := k.Evaluate(bl)
		if err != nil || !bytes.Equal(want[0], e) || !k.VerifyFinalize(toks[0].Nonce, toks[0].Out) {
			t.Fatalf("finalized a forged answer %x / %x", e, p)
		}
	})
}

// FuzzTokenFile: a kept file re-encodes to its input and obeys the order and count rules.
func FuzzTokenFile(f *testing.F) {
	var tf TokenFile
	_ = tf.Add(tok(hubAID, 2922, 1), tok(hubAID, 2922, 2))
	b, _ := tf.Marshal()
	f.Add(b)
	f.Add([]byte{0xa2, 0x01, 0x01, 0x02, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := UnmarshalTokenFile(b)
		if err != nil {
			return
		}
		re, err := g.Marshal()
		if err != nil || !bytes.Equal(re, b) {
			t.Fatalf("kept %x (%v)", b, err)
		}
	})
}
