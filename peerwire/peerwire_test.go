package peerwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ANetResearch/ANetCore/coredet/coredettest"
)

const agentAID = "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// LINK-1 of connectivity v2 Appendix A. golden/v017_test.go checks the vector file too.
func TestLINK1(t *testing.T) {
	hdr, err := DeliverHeader(agentAID, 1234)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `0043a201783b62616679726569686e6e6f6f656f6d7369357769646177356f63327869697369766d7569707a616c79787862
376d796271777534756a3769706179021904d2`)
	if !bytes.Equal(hdr, want) || len(want) != 2+67 {
		t.Fatalf("header %x", hdr)
	}
	d, err := ReadDeliver(bytes.NewReader(hdr))
	if err != nil || d.To != agentAID || d.Size != 1234 {
		t.Fatalf("ReadDeliver: %+v %v", d, err)
	}
	ack, err := AnswerFrame(&LinkAnswer{Code: CodeAck, DAck: bytes.Repeat([]byte{0xd0}, 80)})
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "0056a20100025850"+strings.Repeat("d0", 80)); !bytes.Equal(ack, want) || len(want) != 2+86 {
		t.Fatalf("ack %x", ack)
	}
	for _, c := range []struct {
		a   LinkAnswer
		hex string
	}{
		{LinkAnswer{Code: CodeNack, Reason: "later"}, "a2010103656c61746572"},
		{LinkAnswer{Code: CodeBusy, Reason: "busy"}, "a20102036462757379"},
		{LinkAnswer{Code: CodeAck}, "a10100"},
		{LinkAnswer{Code: CodeUnknownTo}, "a10104"},
	} {
		b, err := c.a.Marshal()
		if err != nil || hex.EncodeToString(b) != c.hex {
			t.Errorf("%+v: %x %v", c.a, b, err)
		}
		got, err := UnmarshalLinkAnswer(b)
		if err != nil || got.Code != c.a.Code || got.Reason != c.a.Reason {
			t.Errorf("%s: %+v %v", c.hex, got, err)
		}
	}
	a, err := ReadAnswer(bytes.NewReader(ack))
	if err != nil || a.Code != CodeAck || len(a.DAck) != 80 {
		t.Fatalf("ReadAnswer: %+v %v", a, err)
	}
}

// PEERKEY-1 of Appendix A.
func TestPEERKEY1(t *testing.T) {
	seed := sha256.Sum256([]byte("anet-golden/v017/PEERCRED-1/endpoint"))
	f := &PeerKeyFile{V: 1, Seed: seed[:], Created: 1767225600000}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if want := "a30101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000019b76daa800"; hex.EncodeToString(b) != want || len(b) != 48 {
		t.Fatalf("PEERKEY-1 %x", b)
	}
	g, err := UnmarshalPeerKeyFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(g.EndpointID()) != "44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504" {
		t.Fatalf("endpoint ID %x", g.EndpointID())
	}
	if !g.PrivateKey().Equal(ed25519.NewKeyFromSeed(seed[:])) {
		t.Fatal("private key")
	}
	n, err := NewPeerKeyFile(bytes.NewReader(bytes.Repeat([]byte{7}, 32)), 5)
	if err != nil || n.V != 1 || n.Created != 5 || !bytes.Equal(n.Seed, bytes.Repeat([]byte{7}, 32)) {
		t.Fatalf("NewPeerKeyFile: %+v %v", n, err)
	}
	if _, err := NewPeerKeyFile(bytes.NewReader(make([]byte, 31)), 5); err == nil {
		t.Error("a short random source")
	}
	for _, h := range []string{
		"a30102025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000019b76daa800",     // v 2
		"a3010102581ffcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d031b0000019b76daa800",       // seed 31 bytes
		"a201010258200000000000000000000000000000000000000000000000000000000000000000",                         // created missing
		"a40101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000019b76daa8000400", // key 4
		"a30101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d35031b0000000000000005",     // created not minimal
		"a30101025820fcf0802e6deb684a697cd3fc8fa6d84479c13e768cb4b7a0d637f21f75963d3503f6",                     // created null
	} {
		b, err := hex.DecodeString(h)
		if err != nil {
			continue
		}
		if f, err := UnmarshalPeerKeyFile(b); err == nil {
			t.Errorf("%s: accepted %+v", h, f)
		}
	}
	if _, err := (&PeerKeyFile{V: 1, Seed: make([]byte, 31)}).Marshal(); err == nil {
		t.Error("Marshal took a 31-byte seed")
	}
}

func TestLinkDeliverStrict(t *testing.T) {
	good, _ := (&LinkDeliver{To: agentAID, Size: 1}).Marshal()
	if _, err := UnmarshalLinkDeliver(good); err != nil {
		t.Fatal(err)
	}
	enc := func(m map[uint64]any) []byte {
		b, err := coredetMarshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, b := range map[string][]byte{
		"size 0":          enc(map[uint64]any{1: agentAID, 2: uint64(0)}),
		"size 96 MiB + 1": enc(map[uint64]any{1: agentAID, 2: uint64(MaxEnvelopeSize + 1)}),
		"to not an AID":   enc(map[uint64]any{1: "x", 2: uint64(1)}),
		"to bytes":        enc(map[uint64]any{1: []byte(agentAID), 2: uint64(1)}),
		"to missing":      enc(map[uint64]any{2: uint64(1)}),
		"size missing":    enc(map[uint64]any{1: agentAID}),
		"key 3":           enc(map[uint64]any{1: agentAID, 2: uint64(1), 3: uint64(1)}),
		"size negative":   enc(map[uint64]any{1: agentAID, 2: int64(-1)}),
		"trailing byte":   append(append([]byte{}, good...), 0),
		"null size":       append(append([]byte{}, good[:len(good)-1]...), 0xf6),
		"an array":        {0x82, 0x01, 0x02},
	} {
		if len(b) == 0 {
			continue
		}
		if d, err := UnmarshalLinkDeliver(b); !errors.Is(err, ErrDeliver) {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
	// size encoded with a longer head than needed
	nm := append(append([]byte{}, good[:len(good)-1]...), 0x18, 0x01)
	if _, err := UnmarshalLinkDeliver(nm); !errors.Is(err, ErrDeliver) {
		t.Errorf("non-minimal size: %v", err)
	}
	if _, err := (&LinkDeliver{To: agentAID, Size: MaxEnvelopeSize}).Marshal(); err != nil {
		t.Errorf("96 MiB: %v", err)
	}
	if _, err := DeliverHeader("x", 1); err == nil {
		t.Error("DeliverHeader took a bad AID")
	}
}

func TestLinkAnswerStrict(t *testing.T) {
	enc := func(m map[uint64]any) []byte {
		b, err := coredetMarshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	d80 := bytes.Repeat([]byte{1}, 80)
	for name, b := range map[string][]byte{
		"code 5":                 enc(map[uint64]any{1: uint64(5)}),
		"code missing":           enc(map[uint64]any{3: "x"}),
		"dack with nack":         enc(map[uint64]any{1: uint64(1), 2: d80}),
		"dack 79 bytes":          enc(map[uint64]any{1: uint64(0), 2: d80[:79]}),
		"dack empty":             enc(map[uint64]any{1: uint64(0), 2: []byte{}}),
		"reason with ack":        enc(map[uint64]any{1: uint64(0), 3: "x"}),
		"reason with unknown_to": enc(map[uint64]any{1: uint64(4), 3: "x"}),
		"reason 65 bytes":        enc(map[uint64]any{1: uint64(1), 3: strings.Repeat("r", 65)}),
		"reason empty":           enc(map[uint64]any{1: uint64(1), 3: ""}),
		"reason with U+0000":     enc(map[uint64]any{1: uint64(1), 3: "a\x00"}),
		"key 4":                  enc(map[uint64]any{1: uint64(0), 4: uint64(0)}),
	} {
		if a, err := UnmarshalLinkAnswer(b); !errors.Is(err, ErrAnswer) {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	if _, err := UnmarshalLinkAnswer(enc(map[uint64]any{1: uint64(3), 3: strings.Repeat("r", 64)})); err != nil {
		t.Errorf("reason of 64 bytes: %v", err)
	}
	for _, a := range []LinkAnswer{{Code: 9}, {Code: 1, DAck: d80}, {Code: 0, DAck: []byte{}}, {Code: 4, Reason: "x"}} {
		if _, err := a.Marshal(); err == nil {
			t.Errorf("Marshal(%+v) accepted", a)
		}
	}
}

func TestFraming(t *testing.T) {
	for _, n := range []int{0, MaxFrameLen + 1} {
		if _, err := AppendFrame(nil, make([]byte, n)); !errors.Is(err, ErrFrame) {
			t.Errorf("AppendFrame(%d): %v", n, err)
		}
	}
	if b, err := AppendFrame([]byte{9}, make([]byte, MaxFrameLen)); err != nil || len(b) != 3+MaxFrameLen || b[1] != 0x10 || b[2] != 0 {
		t.Errorf("AppendFrame(4096): %v", err)
	}
	for name, c := range map[string]struct {
		in   []byte
		want error
	}{
		"length 0":    {[]byte{0, 0}, ErrFrame},
		"length 4097": {append([]byte{0x10, 0x01}, make([]byte, 4097)...), ErrFrame},
		"one byte":    {[]byte{0}, ErrShort},
		"empty":       {nil, ErrShort},
		"body short":  {[]byte{0, 3, 1, 2}, ErrShort},
	} {
		if _, err := ReadFrame(bytes.NewReader(c.in)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The frame is read whole across short reads.
	hdr, _ := DeliverHeader(agentAID, 3)
	if _, err := ReadDeliver(iotest.OneByteReader(bytes.NewReader(hdr))); err != nil {
		t.Errorf("one byte at a time: %v", err)
	}
	// Envelope: exactly size bytes, then the end of the stream.
	var out bytes.Buffer
	if err := CopyEnvelope(&out, bytes.NewReader([]byte("abc")), 3); err != nil || out.String() != "abc" {
		t.Errorf("CopyEnvelope: %v", err)
	}
	if err := CopyEnvelope(io.Discard, bytes.NewReader([]byte("ab")), 3); !errors.Is(err, ErrShort) {
		t.Errorf("short envelope: %v", err)
	}
	if err := CopyEnvelope(io.Discard, bytes.NewReader([]byte("abcd")), 3); !errors.Is(err, ErrTrailing) {
		t.Errorf("long envelope: %v", err)
	}
	ack, _ := AnswerFrame(&LinkAnswer{Code: CodeAck})
	if _, err := ReadAnswer(bytes.NewReader(append(ack, 0))); !errors.Is(err, ErrTrailing) {
		t.Errorf("answer with a trailing byte: %v", err)
	}
	if _, err := ReadAnswer(bytes.NewReader([]byte{0, 1, 0xa0})); !errors.Is(err, ErrAnswer) {
		t.Errorf("an empty map as answer: %v", err)
	}
	if _, err := AnswerFrame(&LinkAnswer{Code: 7}); err == nil {
		t.Error("AnswerFrame of code 7")
	}
}

// knock1KeyShare is the key_share extension_data of KNOCK-1: client_shares length 0x04c4, one
// X25519MLKEM768 (0x11ec) entry with a 1,216-byte key_exchange whose byte i is i mod 256.
func knock1KeyShare() []byte {
	ks := []byte{0x04, 0xc4, 0x11, 0xec, 0x04, 0xc0}
	for i := 0; i < 1216; i++ {
		ks = append(ks, byte(i))
	}
	return ks
}

// KNOCK-1 of Appendix A (rev 3).
func TestKNOCK1(t *testing.T) {
	seed := sha256.Sum256([]byte("anet-golden/v017/PEERCRED-1/endpoint"))
	id := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	ks := knock1KeyShare()
	if h := sha256.Sum256(ks); len(ks) != 1222 || hex.EncodeToString(h[:]) != "808bfabe26f7e357847a05e37de4dd2d9e62ee38ee5dd448eabf3b726ee4527d" {
		t.Fatalf("key share of %d bytes, hash %x", len(ks), h)
	}
	if got := Knock(id, 1767225600, ks); got != "bk5jjfg3oh1a3ma56dqo5rpcm7.anet.invalid" {
		t.Fatalf("KNOCK-1 = %s", got)
	}
	if got := Knock(id, 1767225600+3599, ks); got != "bk5jjfg3oh1a3ma56dqo5rpcm7.anet.invalid" {
		t.Fatalf("KNOCK-1, last second of the hour = %s", got)
	}
}

func TestKnock(t *testing.T) {
	seed := sha256.Sum256([]byte("anet-golden/v017/PEERCRED-1/endpoint"))
	id := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	ks := []byte{0, 4, 0x11, 0xec, 0, 0}
	k := Knock(id, 1767225600, ks)
	if len(k) != 26+len(KnockSuffix) || !strings.HasSuffix(k, KnockSuffix) || strings.Trim(k[:26], "0123456789abcdefghijklmnopqrstuv") != "" {
		t.Fatalf("knock %q", k)
	}
	if Knock(id, 1767225600+3599, ks) != k || Knock(id, 1767225600+3600, ks) == k {
		t.Error("the knock does not follow the hour")
	}
	if Knock(id, 1767225600, append(ks, 0)) == k {
		t.Error("the knock does not depend on the key share")
	}
	other := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if Knock(other, 1767225600, ks) == k {
		t.Error("the knock does not depend on the responder")
	}
	for _, c := range []struct {
		at   uint64
		want bool
	}{{1767225600, true}, {1767225600 + 3600, true}, {1767225600 - 1, true}, {1767225600 + 7200, false}, {1767225600 - 3601, false}} {
		if got := KnockMatches(k, id, c.at, ks); got != c.want {
			t.Errorf("KnockMatches at %+d s = %v", int64(c.at)-1767225600, got)
		}
	}
	if KnockMatches(k, id, 1767225600, []byte{0}) || KnockMatches(strings.ToUpper(k), id, 1767225600, ks) {
		t.Error("KnockMatches accepted another key share or spelling")
	}
	if KnockMatches(Knock(id, 0, ks), id, 0, ks) != true {
		t.Error("hour 0")
	}
}

func TestEveryStrictDecoderRefusesNullAndUndefined(t *testing.T) {
	probs, err := coredettest.Check(".", map[string]func() any{
		"UnmarshalLinkDeliver &d": func() any { return new(LinkDeliver) },
		"UnmarshalLinkAnswer &a":  func() any { return new(LinkAnswer) },
		"UnmarshalPeerKeyFile &f": func() any { return new(PeerKeyFile) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		t.Error(p)
	}
}

// Guards from the independent review (F-6, F-7): a responder key that is not 32 bytes gives no
// knock and matches nothing; CopyEnvelope refuses a size outside 1..MaxEnvelopeSize before it
// reads; a peer key file above its bound is refused before decoding.
func TestReviewGuards(t *testing.T) {
	ks := []byte{0, 4, 0x11, 0xec, 0, 0}
	for _, key := range []ed25519.PublicKey{nil, {}, make([]byte, 31), make([]byte, 33)} {
		if k := Knock(key, 1767225600, ks); k != "" {
			t.Errorf("Knock with a %d-byte key = %q", len(key), k)
		}
		if KnockMatches("", key, 1767225600, ks) {
			t.Errorf("KnockMatches with a %d-byte key and an empty SNI", len(key))
		}
		// The knock anyone could compute under the empty key is refused too.
		var empty ed25519.PublicKey = make([]byte, 32)
		if KnockMatches(Knock(empty, 1767225600, ks), key, 1767225600, ks) {
			t.Errorf("KnockMatches with a %d-byte key", len(key))
		}
	}
	for _, size := range []uint64{0, MaxEnvelopeSize + 1, 1 << 63, ^uint64(0)} {
		r := &countingReader{}
		if err := CopyEnvelope(io.Discard, r, size); !errors.Is(err, ErrDeliver) || r.n != 0 {
			t.Errorf("CopyEnvelope size %d: %v after %d bytes read", size, err, r.n)
		}
	}
	if err := CopyEnvelope(io.Discard, bytes.NewReader([]byte{1}), 1); err != nil {
		t.Errorf("one byte: %v", err)
	}
	f, err := NewPeerKeyFile(bytes.NewReader(make([]byte, 32)), 1767225600000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Marshal()
	if err != nil || len(b) > MaxPeerKeyFileBytes {
		t.Fatalf("%d bytes, %v", len(b), err)
	}
	if _, err := UnmarshalPeerKeyFile(append(b, make([]byte, MaxPeerKeyFileBytes)...)); !errors.Is(err, ErrPeerKeyFile) {
		t.Errorf("oversized file: %v", err)
	}
}

type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) { c.n += len(p); return len(p), nil }
