package peertoken

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/ANetResearch/ANetCore/identity"
)

// TokenFileVersion is the only version of <home>/node/tokens.cbor.
const TokenFileVersion = 1

// MaxTokensPerHub bounds the unspent tokens a node keeps for one hub.
const MaxTokensPerHub = 8

// ErrTokenFile: the bytes are not a token file, or an Add would break its rules.
var ErrTokenFile = errors.New("peertoken: not a valid token file")

// Token is one unspent admission token: the VOPRF output for Input(Nonce) under the key of hub
// Hub and week KID.
//
//anet:wire PeerToken
type Token struct {
	Hub   string `cbor:"1,keyasint"`
	KID   uint64 `cbor:"2,keyasint"`
	Nonce []byte `cbor:"3,keyasint"`
	Out   []byte `cbor:"4,keyasint"`
}

// TokenFile is <home>/node/tokens.cbor (mode 0600): the node's unspent tokens, ordered by hub,
// then kid, then nonce, at most MaxTokensPerHub per hub.
//
//anet:wire PeerTokenFile
type TokenFile struct {
	V      uint64  `cbor:"1,keyasint"`
	Tokens []Token `cbor:"2,keyasint"`
}

func (t *Token) check() error {
	switch {
	case !identity.ValidAID(t.Hub):
		return fmt.Errorf("%w: hub is not an AID", ErrTokenFile)
	case len(t.Nonce) != NonceLen || len(t.Out) != OutputLen:
		return fmt.Errorf("%w: nonce or out of the wrong length", ErrTokenFile)
	}
	return nil
}

func less(a, b *Token) int {
	switch {
	case a.Hub != b.Hub:
		if a.Hub < b.Hub {
			return -1
		}
		return 1
	case a.KID != b.KID:
		if a.KID < b.KID {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.Nonce, b.Nonce)
}

func (f *TokenFile) check() error {
	if f.V != TokenFileVersion {
		return fmt.Errorf("%w: v %d", ErrTokenFile, f.V)
	}
	perHub := map[string]int{}
	for i := range f.Tokens {
		t := &f.Tokens[i]
		if err := t.check(); err != nil {
			return err
		}
		if i > 0 && less(&f.Tokens[i-1], t) >= 0 {
			return fmt.Errorf("%w: tokens not in strictly increasing (hub, kid, nonce) order", ErrTokenFile)
		}
		if perHub[t.Hub]++; perHub[t.Hub] > MaxTokensPerHub {
			return fmt.Errorf("%w: more than %d tokens for %s", ErrTokenFile, MaxTokensPerHub, t.Hub)
		}
	}
	return nil
}

// Marshal encodes the file.
func (f *TokenFile) Marshal() ([]byte, error) {
	if f.Tokens == nil {
		f.Tokens = []Token{}
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	b, err := coredet.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxTokenFileBytes {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrTokenFile, len(b), MaxTokenFileBytes)
	}
	return b, nil
}

// MaxTokenFileBytes bounds the token file: room for MaxTokensPerHub tokens of each of more than 40
// hubs.
const MaxTokenFileBytes = 64 << 10

// UnmarshalTokenFile decodes the file strictly: at most MaxTokenFileBytes, canonical, in order, at
// most MaxTokensPerHub tokens per hub.
func UnmarshalTokenFile(b []byte) (*TokenFile, error) {
	if len(b) > MaxTokenFileBytes {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrTokenFile, len(b), MaxTokenFileBytes)
	}
	var f TokenFile
	if err := coredet.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenFile, err)
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	if re, err := coredet.Marshal(&f); err != nil || !bytes.Equal(re, b) {
		return nil, fmt.Errorf("%w: not the canonical encoding, or a key missing", ErrTokenFile)
	}
	return &f, nil
}

// Add inserts tokens in order. It refuses a token that breaks the rules, one already held, and
// any that would take a hub above MaxTokensPerHub; on error the file is unchanged.
func (f *TokenFile) Add(toks ...Token) error {
	next := TokenFile{V: TokenFileVersion, Tokens: append(append([]Token{}, f.Tokens...), toks...)}
	sort.SliceStable(next.Tokens, func(i, j int) bool { return less(&next.Tokens[i], &next.Tokens[j]) < 0 })
	if err := next.check(); err != nil {
		return err
	}
	f.V, f.Tokens = TokenFileVersion, next.Tokens
	return nil
}

// Count returns the unspent tokens held for hub.
func (f *TokenFile) Count(hub string) int {
	n := 0
	for _, t := range f.Tokens {
		if t.Hub == hub {
			n++
		}
	}
	return n
}

// Take removes and returns the oldest token for hub that the hub still redeems at now: one of
// the current or the previous week.
func (f *TokenFile) Take(hub string, now uint64) (Token, bool) {
	cur := KID(now)
	for i, t := range f.Tokens {
		if t.Hub == hub && (t.KID == cur || t.KID+1 == cur) {
			f.Tokens = append(f.Tokens[:i:i], f.Tokens[i+1:]...)
			return t, true
		}
	}
	return Token{}, false
}

// Prune removes tokens no hub redeems any more at now (older than the previous week) and returns
// how many it removed.
func (f *TokenFile) Prune(now uint64) int {
	cur := KID(now)
	kept := f.Tokens[:0:0]
	for _, t := range f.Tokens {
		if t.KID+1 >= cur {
			kept = append(kept, t)
		}
	}
	n := len(f.Tokens) - len(kept)
	f.Tokens = kept
	return n
}
