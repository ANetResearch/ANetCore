package peerwire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// FuzzLinkDeliver: a kept header re-encodes to the same bytes and obeys every rule.
func FuzzLinkDeliver(f *testing.F) {
	b, _ := hex.DecodeString("a201783b62616679726569686e6e6f6f656f6d7369357769646177356f63327869697369766d7569707a616c79787862376d796271777534756a3769706179021904d2")
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := UnmarshalLinkDeliver(b)
		if err != nil {
			return
		}
		re, err := d.Marshal()
		if err != nil || !bytes.Equal(re, b) || d.Size < 1 || d.Size > MaxEnvelopeSize {
			t.Fatalf("kept %x as %+v (%v)", b, d, err)
		}
		fr, err := DeliverHeader(d.To, d.Size)
		if err != nil {
			t.Fatal(err)
		}
		if d2, err := ReadDeliver(bytes.NewReader(fr)); err != nil || *d2 != *d {
			t.Fatalf("framed round trip: %v", err)
		}
	})
}

// FuzzLinkAnswer: a kept answer re-encodes to the same bytes and obeys every rule.
func FuzzLinkAnswer(f *testing.F) {
	for _, h := range []string{"a10100", "a2010103656c61746572", "a20102036462757379", "a20100025850" + string(bytes.Repeat([]byte("d0"), 80))} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := UnmarshalLinkAnswer(b)
		if err != nil {
			return
		}
		re, err := a.Marshal()
		if err != nil || !bytes.Equal(re, b) || a.Code > CodeUnknownTo || (a.DAck != nil && (a.Code != CodeAck || len(a.DAck) != DAckLen)) || len(a.Reason) > MaxReasonLen {
			t.Fatalf("kept %x as %+v (%v)", b, a, err)
		}
	})
}

// FuzzReadFrame: ReadFrame never returns a frame outside 1..MaxFrameLen nor more than it read.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 3, 1, 2, 3})
	f.Add([]byte{0x10, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ReadFrame(bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(m) < 1 || len(m) > MaxFrameLen || len(m)+2 > len(b) || !bytes.Equal(m, b[2:2+len(m)]) {
			t.Fatalf("frame of %d bytes from %d", len(m), len(b))
		}
	})
}

// FuzzPeerKeyFile: a kept file re-encodes to the same bytes.
func FuzzPeerKeyFile(f *testing.F) {
	b, _ := hex.DecodeString("a30101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000019b76daa800")
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := UnmarshalPeerKeyFile(b)
		if err != nil {
			return
		}
		if re, err := k.Marshal(); err != nil || !bytes.Equal(re, b) || len(k.Seed) != 32 || k.V != 1 {
			t.Fatalf("kept %x (%v)", b, err)
		}
	})
}
