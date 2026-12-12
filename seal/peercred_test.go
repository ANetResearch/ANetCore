package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/coredet"
)

// The endpoint key of connectivity v2 Appendix A ("PEERCRED endpoint key").
func appendixEndpoint(t *testing.T) []byte {
	t.Helper()
	seed := sha256.Sum256([]byte("anet-golden/v017/PEERCRED-1/endpoint"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	if got := hex.EncodeToString(pub); got != "44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504" {
		t.Fatalf("endpoint ID %s", got)
	}
	return pub
}

func mustUnhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// PEERCRED-1 and PEERCRED-2 of Appendix A: the bytes decode, and the decoded value encodes to the
// same bytes. golden/v017_test.go checks them again from the vector file; this test keeps the seal
// package's own decoder honest without it.
func TestPeerCredAppendixA(t *testing.T) {
	id := appendixEndpoint(t)
	for _, c := range []struct {
		name, hex string
		size      int
		want      PeerCred
	}{
		{"PEERCRED-1", `a5010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad50403782568747470733a2f2f
6875622e6167656e746e6574776f726b2e6f72672e636e3a383434332f04825220010db8000000000000000000000007a2a9
46cb007107a2a9051b0000019b9ae72c00`, 116, PeerCred{V: 1, ID: id, Relay: "https://hub.agentnetwork.org.cn:8443/",
			Direct: [][]byte{mustUnhex(t, "20010db8000000000000000000000007a2a9"), mustUnhex(t, "cb007107a2a9")}, Exp: 1767830400000}},
		{"PEERCRED-2", `a4010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad50403782668747470733a2f2f
687562322e6167656e746e6574776f726b2e6f72672e636e3a383434332f051b0000019b9ae72c00`, 89,
			PeerCred{V: 1, ID: id, Relay: "https://hub2.agentnetwork.org.cn:8443/", Exp: 1767830400000}},
	} {
		raw := mustUnhex(t, c.hex)
		if len(raw) != c.size {
			t.Fatalf("%s: %d bytes, want %d", c.name, len(raw), c.size)
		}
		p, err := UnmarshalPeerCred(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if p.V != c.want.V || !bytes.Equal(p.ID, c.want.ID) || p.Relay != c.want.Relay || p.Exp != c.want.Exp || len(p.Direct) != len(c.want.Direct) || p.Pin != nil {
			t.Fatalf("%s: decoded %+v", c.name, p)
		}
		for i := range p.Direct {
			if !bytes.Equal(p.Direct[i], c.want.Direct[i]) {
				t.Fatalf("%s: direct %d = %x", c.name, i, p.Direct[i])
			}
		}
		out, err := c.want.Marshal()
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("%s: Marshal = %x, %v", c.name, out, err)
		}
	}
	p, _ := UnmarshalPeerCred(mustUnhex(t, `a5010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad50403782568747470733a2f2f
6875622e6167656e746e6574776f726b2e6f72672e636e3a383434332f04825220010db8000000000000000000000007a2a9
46cb007107a2a9051b0000019b9ae72c00`))
	got := p.Addrs()
	if len(got) != 2 || got[0] != netip.MustParseAddrPort("[2001:db8::7]:41641") || got[1] != netip.MustParseAddrPort("203.0.113.7:41641") {
		t.Fatalf("Addrs = %v", got)
	}
}

// The largest PeerCred the rules allow (96-byte URL, four IPv6 entries, pin) is 260 bytes (4.2.2).
func TestPeerCredLargest(t *testing.T) {
	host := strings.Repeat("a", 96-len("https://")-len("/"))
	host = host[:40] + "." + host[41:]
	p := PeerCred{V: 1, ID: appendixEndpoint(t), Relay: "https://" + host + "/", Exp: 1<<64 - 1, Pin: bytes.Repeat([]byte{7}, 32)}
	for i := 0; i < PeerCredMaxDirect; i++ {
		d, err := EncodeDirect(netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1").Next().Next(), uint16(1000+i)))
		if err != nil {
			t.Fatal(err)
		}
		p.Direct = append(p.Direct, d)
	}
	if len(p.Relay) != PeerCredMaxRelayLen {
		t.Fatalf("relay is %d bytes", len(p.Relay))
	}
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 260 {
		t.Fatalf("largest PeerCred is %d bytes, want 260", len(b))
	}
}

func TestDirectEncoding(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
	}{
		{"203.0.113.7:41641", "cb007107a2a9"},
		{"[2001:db8::7]:41641", "20010db8000000000000000000000007a2a9"},
		{"[::ffff:203.0.113.7]:41641", "cb007107a2a9"}, // unmapped to the 6-byte form
	} {
		b, err := EncodeDirect(netip.MustParseAddrPort(c.in))
		if err != nil || hex.EncodeToString(b) != c.want {
			t.Errorf("EncodeDirect(%s) = %x, %v; want %s", c.in, b, err, c.want)
		}
		ap, err := DecodeDirect(b)
		if err != nil {
			t.Errorf("DecodeDirect(%x): %v", b, err)
		}
		if want := netip.MustParseAddrPort(c.in); ap.Addr() != want.Addr().Unmap() || ap.Port() != want.Port() {
			t.Errorf("DecodeDirect(%x) = %v", b, ap)
		}
	}
	for _, in := range []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.7:0"),
		netip.AddrPortFrom(netip.MustParseAddr("fe80::1%eth0"), 1),
		{},
	} {
		if b, err := EncodeDirect(in); err == nil {
			t.Errorf("EncodeDirect(%v) = %x, want an error", in, b)
		}
	}
	for _, h := range []string{
		"cb0071070000",                           // port 0
		"00000000000000000000ffffcb007107a2a9",   // IPv4-mapped (SR-17)
		"20010db8000000000000000000000007",       // 16 bytes
		"cb007107a2",                             // 5 bytes
		"20010db8000000000000000000000007a2a900", // 19 bytes
		"",
	} {
		if ap, err := DecodeDirect(mustUnhex(t, h)); err == nil {
			t.Errorf("DecodeDirect(%s) = %v, want an error", h, ap)
		}
	}
}

func TestValidRelayURL(t *testing.T) {
	long := "https://" + strings.Repeat("a", 60) + "." + strings.Repeat("b", 26) + "/" // 96 bytes
	for _, c := range []struct {
		url    string
		pinned bool
		ok     bool
	}{
		{"https://hub.agentnetwork.org.cn:8443/", false, true},
		{"https://hub.agentnetwork.org.cn/", false, true},
		{"https://relay-1.example/", false, true},
		{"https://203.0.113.7:7842/", true, true},
		{"https://[2001:db8::7]:7842/", true, true},
		{"https://[2001:db8::7]/", true, true},
		{long, false, true},
		{long[:len(long)-1] + "c/", false, false},   // 97 bytes
		{"https://203.0.113.7:7842/", false, false}, // IP literal without pin
		{"https://[2001:db8::7]/", false, false},
		{"http://hub.example/", false, false},
		{"https://hub.example", false, false},         // no path
		{"https://hub.example/x", false, false},       // path other than /
		{"https://hub.example/?q", false, false},      // query
		{"https://hub.example/#f", false, false},      // fragment
		{"https://user@hub.example/", false, false},   // user info
		{"https://Hub.example/", false, false},        // upper case
		{"https://hub.example:/", false, false},       // empty port
		{"https://hub.example:0/", false, false},      // port 0
		{"https://hub.example:08443/", false, false},  // leading zero
		{"https://hub.example:65536/", false, false},  // above 65535
		{"https://hub.example:65535/", false, true},   // the largest port
		{"https:///", false, false},                   // no host
		{"https://hub..example/", false, false},       // empty label
		{"https://-hub.example/", false, false},       // label starts with a hyphen
		{"https://hub.123/", false, false},            // last label all digits
		{"https://1.2.3.04/", true, false},            // not a canonical IPv4 literal
		{"https://[::ffff:1.2.3.4]/", true, false},    // IPv4-mapped literal
		{"https://[2001:DB8::7]/", true, false},       // upper case
		{"https://[2001:db8:0::7]/", true, false},     // not canonical
		{"https://[2001:db8::7/", true, false},        // unterminated
		{"https://[2001:db8::7]x/", true, false},      // bytes after the literal
		{"https://hub.example:8443:1/", false, false}, // two ports
	} {
		err := ValidRelayURL(c.url, c.pinned)
		if (err == nil) != c.ok {
			t.Errorf("ValidRelayURL(%q, %v) = %v, want ok %v", c.url, c.pinned, err, c.ok)
		}
	}
}

// Every refusal of the PeerCred decoder (4.2.2, 8.1 strict decoding).
func TestPeerCredDecodeRefusals(t *testing.T) {
	id := appendixEndpoint(t)
	small := smallOrderKeys(t)[0]
	d4 := mustUnhex(t, "cb007107a2a9")
	d6 := mustUnhex(t, "20010db8000000000000000000000007a2a9")
	base := func() map[uint64]any {
		return map[uint64]any{1: uint64(1), 2: id, 3: "https://hub.example/", 4: [][]byte{d4}, 5: uint64(1767830400000)}
	}
	ok := base()
	if _, err := UnmarshalPeerCred(marshalAnyMap(t, ok)); err != nil {
		t.Fatalf("base: %v", err)
	}
	for _, c := range []struct {
		name string
		edit func(m map[uint64]any)
	}{
		{"v 2", func(m map[uint64]any) { m[1] = uint64(2) }},
		{"v 0", func(m map[uint64]any) { m[1] = uint64(0) }},
		{"v missing", func(m map[uint64]any) { delete(m, 1) }},
		{"id missing", func(m map[uint64]any) { delete(m, 2) }},
		{"id 31 bytes", func(m map[uint64]any) { m[2] = id[:31] }},
		{"id small order", func(m map[uint64]any) { m[2] = small }},
		{"id text", func(m map[uint64]any) { m[2] = "x" }},
		{"neither relay nor direct", func(m map[uint64]any) { delete(m, 3); delete(m, 4) }},
		{"relay bytes", func(m map[uint64]any) { m[3] = []byte("https://hub.example/") }},
		{"relay invalid", func(m map[uint64]any) { m[3] = "https://hub.example/x" }},
		{"relay IP literal without pin", func(m map[uint64]any) { m[3] = "https://203.0.113.7/" }},
		{"direct empty", func(m map[uint64]any) { m[4] = [][]byte{} }},
		{"direct 5 entries", func(m map[uint64]any) {
			var l [][]byte
			for i := 0; i < 5; i++ {
				l = append(l, []byte{203, 0, 113, byte(i + 1), 0xa2, 0xa9})
			}
			m[4] = l
		}},
		{"direct repeated", func(m map[uint64]any) { m[4] = [][]byte{d4, d6, d4} }},
		{"direct IPv4-mapped", func(m map[uint64]any) {
			m[4] = [][]byte{mustUnhex(t, "00000000000000000000ffffcb007107a2a9")}
		}},
		{"direct port 0", func(m map[uint64]any) { m[4] = [][]byte{mustUnhex(t, "cb0071070000")} }},
		{"direct 7 bytes", func(m map[uint64]any) { m[4] = [][]byte{append(d4, 0)} }},
		{"direct a text entry", func(m map[uint64]any) { m[4] = []any{"203.0.113.7:41641"} }},
		{"direct not an array", func(m map[uint64]any) { m[4] = d4 }},
		{"exp missing", func(m map[uint64]any) { delete(m, 5) }},
		{"exp negative", func(m map[uint64]any) { m[5] = int64(-1) }},
		{"pin without relay", func(m map[uint64]any) { delete(m, 3); m[6] = bytes.Repeat([]byte{1}, 32) }},
		{"pin 31 bytes", func(m map[uint64]any) { m[6] = bytes.Repeat([]byte{1}, 31) }},
		{"key 0", func(m map[uint64]any) { m[0] = uint64(1) }},
		{"key 7", func(m map[uint64]any) { m[7] = uint64(1) }},
	} {
		m := base()
		c.edit(m)
		raw := marshalAnyMap(t, m)
		if p, err := UnmarshalPeerCred(raw); err == nil {
			t.Errorf("%s: accepted %+v", c.name, p)
		}
	}
	// a pinned relay may name an IP literal
	m := base()
	m[3], m[6] = "https://[2001:db8::7]:7842/", bytes.Repeat([]byte{1}, 32)
	if _, err := UnmarshalPeerCred(marshalAnyMap(t, m)); err != nil {
		t.Errorf("pinned IP relay: %v", err)
	}
	// non-canonical encodings: an indefinite-length direct array, a non-minimal exp, 263 bytes
	raw := marshalAnyMap(t, base())
	i := bytes.Index(raw, []byte{0x04, 0x81})
	indef := append(append(append([]byte{}, raw[:i]...), 0x04, 0x9f), append(append([]byte{}, raw[i+2:i+2+7]...), 0xff)...)
	indef = append(indef, raw[i+2+7:]...)
	if _, err := UnmarshalPeerCred(indef); err == nil {
		t.Error("indefinite-length direct array accepted")
	}
	if _, err := UnmarshalPeerCred(append(raw, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	big := bytes.Repeat([]byte{0}, PeerCredMaxLen+1)
	if _, err := UnmarshalPeerCred(big); err == nil {
		t.Error("263 bytes accepted")
	}
	// A value with a longer head than its encoding needs (found by FuzzPeerCred): exp, v, the id
	// and the relay URL each spelled a second way.
	m = base()
	m[3], m[5] = "https://hub.agentnetwork.org.cn/", uint64(0x30303030)
	raw = marshalAnyMap(t, m)
	for _, c := range []struct{ name, from, to string }{
		{"exp in nine bytes", "051a30303030", "051b0000000030303030"},
		{"v in two bytes", "0101", "011801"},
		{"id with a three-byte length", "025820", "02590020"},
		{"relay with a two-byte length", "037820", "03790020"},
	} {
		from, _ := hex.DecodeString(c.from)
		to, _ := hex.DecodeString(c.to)
		if bytes.Count(raw, from) != 1 {
			t.Fatalf("%s: %x not once in %x", c.name, from, raw)
		}
		if _, err := UnmarshalPeerCred(raw); err != nil {
			t.Fatalf("%s: the base is refused: %v", c.name, err)
		}
		if _, err := UnmarshalPeerCred(bytes.Replace(raw, from, to, 1)); err == nil {
			t.Errorf("%s accepted", c.name)
		}
	}
}

func TestPeerCredMarshalRefuses(t *testing.T) {
	id := appendixEndpoint(t)
	for _, p := range []PeerCred{
		{V: 2, ID: id, Relay: "https://hub.example/", Exp: 1},
		{V: 1, ID: id, Exp: 1},
		{V: 1, ID: id[:31], Relay: "https://hub.example/", Exp: 1},
		{V: 1, ID: id, Pin: make([]byte, 32), Direct: [][]byte{mustUnhex(t, "cb007107a2a9")}, Exp: 1},
	} {
		if b, err := p.Marshal(); err == nil {
			t.Errorf("Marshal(%+v) = %x, want an error", p, b)
		}
	}
}

func marshalAnyMap(t *testing.T, m map[uint64]any) []byte {
	t.Helper()
	b, err := coredet.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzPeerCred: whatever UnmarshalPeerCred keeps satisfies every rule of 4.2.2 and is its own
// canonical encoding; it never panics.
func FuzzPeerCred(f *testing.F) {
	for _, h := range []string{
		"a5010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad50403782568747470733a2f2f6875622e6167656e746e6574776f726b2e6f72672e636e3a383434332f04825220010db8000000000000000000000007a2a946cb007107a2a9051b0000019b9ae72c00",
		"a4010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad50403782668747470733a2f2f687562322e6167656e746e6574776f726b2e6f72672e636e3a383434332f051b0000019b9ae72c00",
		"a4010102582044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad5040481523030303030303030303030303030303030300500",
	} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := UnmarshalPeerCred(raw)
		if err != nil {
			if p != nil {
				t.Fatal("a refusal returned a value")
			}
			return
		}
		re, err := p.Marshal()
		if err != nil || !bytes.Equal(re, raw) {
			t.Fatalf("kept %x, which encodes to %x (%v)", raw, re, err)
		}
		switch {
		case len(raw) > PeerCredMaxLen, p.V != PeerCredProfileIroh, len(p.ID) != 32, smallOrder(p.ID):
			t.Fatalf("kept %+v", p)
		case p.Relay == "" && len(p.Direct) == 0, p.Pin != nil && (p.Relay == "" || len(p.Pin) != 32):
			t.Fatalf("kept %+v", p)
		case p.Relay != "" && ValidRelayURL(p.Relay, p.Pin != nil) != nil:
			t.Fatalf("kept relay %q", p.Relay)
		case len(p.Direct) > PeerCredMaxDirect || len(p.Addrs()) != len(p.Direct):
			t.Fatalf("kept direct %x", p.Direct)
		}
		for _, a := range p.Addrs() {
			if a.Addr().Is4In6() || a.Port() == 0 {
				t.Fatalf("kept address %v", a)
			}
		}
	})
}
