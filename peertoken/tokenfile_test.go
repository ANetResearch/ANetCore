package peertoken

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/coredet"
)

func tok(hub string, kid uint64, n byte) Token {
	return Token{Hub: hub, KID: kid, Nonce: bytes.Repeat([]byte{n}, 32), Out: bytes.Repeat([]byte{n}, 64)}
}

func TestTokenFile(t *testing.T) {
	var f TokenFile
	if err := f.Add(tok(hubAID, 2922, 2), tok(hub2AID, 2922, 1), tok(hubAID, 2921, 9), tok(hubAID, 2922, 1)); err != nil {
		t.Fatal(err)
	}
	// Ordered by hub, then kid, then nonce.
	want := []Token{tok(hubAID, 2921, 9), tok(hubAID, 2922, 1), tok(hubAID, 2922, 2), tok(hub2AID, 2922, 1)}
	if hubAID > hub2AID {
		t.Fatal("test assumes hubAID < hub2AID")
	}
	for i := range want {
		if f.Tokens[i].Hub != want[i].Hub || f.Tokens[i].KID != want[i].KID || !bytes.Equal(f.Tokens[i].Nonce, want[i].Nonce) {
			t.Fatalf("order: %d is %+v", i, f.Tokens[i])
		}
	}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g, err := UnmarshalTokenFile(b)
	if err != nil || len(g.Tokens) != 4 || f.Count(hubAID) != 3 || f.Count(hub2AID) != 1 {
		t.Fatalf("round trip: %v", err)
	}
	// Refusals of Add, the file unchanged.
	for name, add := range map[string][]Token{
		"a token held already": {tok(hubAID, 2922, 1)},
		"twice in one call":    {tok(hubAID, 2923, 5), tok(hubAID, 2923, 5)},
		"hub not an AID":       {tok("hub", 2922, 3)},
		"nonce of 31 bytes":    {{Hub: hubAID, KID: 1, Nonce: make([]byte, 31), Out: make([]byte, 64)}},
		"out of 63 bytes":      {{Hub: hubAID, KID: 1, Nonce: make([]byte, 32), Out: make([]byte, 63)}},
		"a ninth for one hub":  {tok(hubAID, 2923, 10), tok(hubAID, 2923, 11), tok(hubAID, 2923, 12), tok(hubAID, 2923, 13), tok(hubAID, 2923, 14), tok(hubAID, 2923, 15)},
	} {
		if err := f.Add(add...); !errors.Is(err, ErrTokenFile) {
			t.Errorf("%s: %v", name, err)
		}
		if len(f.Tokens) != 4 {
			t.Fatalf("%s: the file changed", name)
		}
	}
	if err := f.Add(tok(hubAID, 2923, 10), tok(hubAID, 2923, 11), tok(hubAID, 2923, 12), tok(hubAID, 2923, 13), tok(hubAID, 2923, 14)); err != nil {
		t.Fatalf("up to 8 per hub: %v", err)
	}
	// Take: the oldest token of the current or the previous week.
	now := 2923 * WeekMillis
	if tk, ok := f.Take(hubAID, now); !ok || tk.KID != 2922 || tk.Nonce[0] != 1 {
		t.Fatalf("Take = %+v %v", tk, ok)
	}
	if _, ok := f.Take(hub2AID, 2925*WeekMillis); ok {
		t.Fatal("Take returned a token two weeks old")
	}
	if _, ok := f.Take("bafyunknown", now); ok {
		t.Fatal("Take for an unknown hub")
	}
	// Prune: 2921 goes at week 2923, the rest stays.
	if n := f.Prune(now); n != 1 || f.Count(hubAID) != 6 {
		t.Fatalf("Prune removed %d, %d left", n, f.Count(hubAID))
	}
	if f.Prune(2930 * WeekMillis); len(f.Tokens) != 0 {
		t.Fatalf("Prune at 2930 left %d", len(f.Tokens))
	}
	empty := TokenFile{V: 1}
	eb, err := empty.Marshal()
	if err != nil || hex.EncodeToString(eb) != "a201010280" {
		t.Fatalf("empty file %x %v", eb, err)
	}
}

// The token file is bounded before decoding, and Marshal never writes a file the decoder refuses.
func TestTokenFileBound(t *testing.T) {
	if _, err := UnmarshalTokenFile(make([]byte, MaxTokenFileBytes+1)); !errors.Is(err, ErrTokenFile) {
		t.Errorf("oversized: %v", err)
	}
	f := &TokenFile{V: TokenFileVersion}
	hub := []byte(hubAID)
	for h := 0; h < 60; h++ {
		aid := append([]byte{}, hub...)
		aid[10] = "abcdefghijklmnopqrstuvwxyz234567"[h%32]
		aid[11] = "abcdefghijklmnopqrstuvwxyz234567"[h/32]
		for i := 0; i < MaxTokensPerHub; i++ {
			f.Tokens = append(f.Tokens, Token{Hub: string(aid), KID: 2922, Nonce: seqBytes(byte(i)), Out: make([]byte, OutputLen)})
		}
	}
	sort.Slice(f.Tokens, func(i, j int) bool { return less(&f.Tokens[i], &f.Tokens[j]) < 0 })
	if _, err := f.Marshal(); !errors.Is(err, ErrTokenFile) || !strings.Contains(err.Error(), "over") {
		t.Errorf("Marshal of %d tokens: %v", len(f.Tokens), err)
	}
	f.Tokens = f.Tokens[:len(f.Tokens)/2]
	if b, err := f.Marshal(); err != nil {
		t.Errorf("Marshal of %d tokens: %v", len(f.Tokens), err)
	} else if _, err := UnmarshalTokenFile(b); err != nil {
		t.Errorf("%d bytes: %v", len(b), err)
	}
}

func TestTokenFileDecodeRefusals(t *testing.T) {
	enc := func(v any) []byte {
		b, err := coredet.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tk := func(hub string, kid uint64, n byte) map[uint64]any {
		return map[uint64]any{1: hub, 2: kid, 3: bytes.Repeat([]byte{n}, 32), 4: bytes.Repeat([]byte{n}, 64)}
	}
	if _, err := UnmarshalTokenFile(enc(map[uint64]any{1: uint64(1), 2: []any{tk(hubAID, 1, 1), tk(hubAID, 1, 2)}})); err != nil {
		t.Fatalf("valid file: %v", err)
	}
	for name, b := range map[string][]byte{
		"v 2":            enc(map[uint64]any{1: uint64(2), 2: []any{}}),
		"tokens missing": enc(map[uint64]any{1: uint64(1)}),
		"key 3":          enc(map[uint64]any{1: uint64(1), 2: []any{}, 3: uint64(0)}),
		"out of order":   enc(map[uint64]any{1: uint64(1), 2: []any{tk(hubAID, 1, 2), tk(hubAID, 1, 1)}}),
		"duplicate":      enc(map[uint64]any{1: uint64(1), 2: []any{tk(hubAID, 1, 1), tk(hubAID, 1, 1)}}),
		"token key 5":    enc(map[uint64]any{1: uint64(1), 2: []any{map[uint64]any{1: hubAID, 2: uint64(1), 3: make([]byte, 32), 4: make([]byte, 64), 5: 0}}}),
		"nonce 33 bytes": enc(map[uint64]any{1: uint64(1), 2: []any{map[uint64]any{1: hubAID, 2: uint64(1), 3: make([]byte, 33), 4: make([]byte, 64)}}}),
		"hub not an AID": enc(map[uint64]any{1: uint64(1), 2: []any{tk("x", 1, 1)}}),
		"null tokens":    {0xa2, 0x01, 0x01, 0x02, 0xf6},
		"trailing byte":  append(enc(map[uint64]any{1: uint64(1), 2: []any{}}), 0),
		"nine for a hub": enc(map[uint64]any{1: uint64(1), 2: []any{tk(hubAID, 1, 1), tk(hubAID, 1, 2), tk(hubAID, 1, 3), tk(hubAID, 1, 4),
			tk(hubAID, 1, 5), tk(hubAID, 1, 6), tk(hubAID, 1, 7), tk(hubAID, 1, 8), tk(hubAID, 1, 9)}}),
	} {
		if f, err := UnmarshalTokenFile(b); !errors.Is(err, ErrTokenFile) {
			t.Errorf("%s: %+v %v", name, f, err)
		}
	}
}
