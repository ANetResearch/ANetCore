package seal

import (
	"fmt"
	"testing"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

// Benchmarks of the large-message path: a 4 MiB peer call becomes an inner body of about
// 5.59 MB (base64 in the A2A body) and an envelope of about 5.64 MB. Run with
//
//	go test ./seal -run '^$' -bench 'Large' -benchmem
//
// and add -cpuprofile or -memprofile to profile one of them.

// benchBodySizes are the inner body sizes measured: 4 MB, the body of a 4 MiB call (4 MiB in
// base64, 5,592,408 bytes, which gives a 5.64 MB envelope), and 6 MB.
var benchBodySizes = []int{4_000_000, 5_592_408, 6_000_000}

type benchParty struct {
	c   *identity.Controller
	kp  *KeyPair
	kel []byte
	set []byte
}

func newBenchParty(b testing.TB) *benchParty {
	b.Helper()
	c, err := identitytest.Hub()
	if err != nil {
		b.Fatal(err)
	}
	kp, err := GenerateKeyPair(SuiteX25519, t0-dayMS, t0+MaxKeyValidityMS-dayMS)
	if err != nil {
		b.Fatal(err)
	}
	set := &EncKeySet{Type: EncKeySetType, AID: c.AID(), Seq: t0, Keys: []EncKey{kp.Public}, IssuedAt: t0, Mbox: testMbox(b)}
	signed, err := SignEncKeySet(set, c.Sign)
	if err != nil {
		b.Fatal(err)
	}
	setBytes, err := signed.Marshal()
	if err != nil {
		b.Fatal(err)
	}
	kel, err := identity.MarshalKEL(c.KEL())
	if err != nil {
		b.Fatal(err)
	}
	return &benchParty{c: c, kp: kp, kel: kel, set: setBytes}
}

// benchInner is a queued message of n body bytes from -> to, with keys 10, 11 and 12 as every
// first message carries them.
func benchInner(from, to *benchParty, n int) *SealedInner {
	body := make([]byte, n)
	for i := range body {
		body[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[i%64]
	}
	return &SealedInner{
		From: from.c.AID(), KeyStateSeq: from.c.CurrentSeq(), To: to.c.AID(), Type: TypeMessage, IX: "ix-1",
		MID: NewMID(), TS: t0, Exp: t0 + dayMS, Body: body, KEL: from.kel, Notices: [][]byte{testNotice}, Keys: from.set,
	}
}

func benchSealed(b *testing.B, n int) (from, to *benchParty, env []byte) {
	b.Helper()
	from, to = newBenchParty(b), newBenchParty(b)
	env, _, err := Seal(benchInner(from, to, n), &to.kp.Public, from.c.Sign, SealOpts{})
	if err != nil {
		b.Fatal(err)
	}
	if env, err = SetAccess(env, session); err != nil {
		b.Fatal(err)
	}
	return from, to, env
}

func benchName(n int) string { return fmt.Sprintf("body=%.2fMB", float64(n)/1e6) }

func BenchmarkLargeSeal(b *testing.B) {
	for _, n := range benchBodySizes {
		b.Run(benchName(n), func(b *testing.B) {
			from, to := newBenchParty(b), newBenchParty(b)
			in := benchInner(from, to, n)
			b.SetBytes(int64(n))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, _, err := Seal(in, &to.kp.Public, from.c.Sign, SealOpts{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkLargeOpen(b *testing.B) {
	for _, n := range benchBodySizes {
		b.Run(benchName(n), func(b *testing.B) {
			_, to, env := benchSealed(b, n)
			ring := StaticKeyRing{to.kp}
			b.SetBytes(int64(len(env)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := Open(env, to.c.AID(), ring, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkLargeParse is what a hub and the receive path do with the envelope before and around
// Open: the structural check, env_digest and a fresh access credential.
func BenchmarkLargeParse(b *testing.B) {
	for _, n := range benchBodySizes {
		_, _, env := benchSealed(b, n)
		b.Run("ParseOuter/"+benchName(n), func(b *testing.B) {
			b.SetBytes(int64(len(env)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseOuter(env); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("EnvDigest/"+benchName(n), func(b *testing.B) {
			b.SetBytes(int64(len(env)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := EnvDigest(env); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("SetAccess/"+benchName(n), func(b *testing.B) {
			b.SetBytes(int64(len(env)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := SetAccess(env, session); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestLargeEnvelopeSize pins the size the benchmarks stand for: the body of a 4 MiB call gives
// an envelope of 5.64 MB.
func TestLargeEnvelopeSize(t *testing.T) {
	from, to := newParty(t), newParty(t)
	in := innerFrom(t, from, to, t0)
	in.Body = make([]byte, 5_592_408)
	env := mustSeal(t, in, &to.kp.Public, from.c.Sign)
	if got := float64(len(env)) / 1e6; got < 5.63 || got > 5.65 {
		t.Fatalf("envelope of a 4 MiB call is %.3f MB, want 5.64", got)
	}
}

// BenchmarkLargeCall is ANetCore's share of one large call as ANet makes it: the sender seals,
// sets the session access, takes env_digest and sets the access of the attempt; the receiver
// parses the outer, opens and takes env_digest.
func BenchmarkLargeCall(b *testing.B) {
	for _, n := range benchBodySizes {
		b.Run(benchName(n), func(b *testing.B) {
			from, to := newBenchParty(b), newBenchParty(b)
			in := benchInner(from, to, n)
			ring := StaticKeyRing{to.kp}
			b.SetBytes(int64(n))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				env, _, err := Seal(in, &to.kp.Public, from.c.Sign, SealOpts{})
				if err != nil {
					b.Fatal(err)
				}
				if env, err = SetAccess(env, session); err != nil {
					b.Fatal(err)
				}
				if _, err = EnvDigest(env); err != nil {
					b.Fatal(err)
				}
				if env, err = SetAccess(env, session); err != nil {
					b.Fatal(err)
				}
				if _, err = ParseOuter(env); err != nil {
					b.Fatal(err)
				}
				if _, err = Open(env, to.c.AID(), ring, nil); err != nil {
					b.Fatal(err)
				}
				if _, err = EnvDigest(env); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
