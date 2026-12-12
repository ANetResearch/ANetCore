package peerwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/ANetResearch/ANetCore/coredet"
)

// PeerKeyFileVersion is the only version of <home>/node/peer.key.
const PeerKeyFileVersion = 1

// ErrPeerKeyFile: the bytes are not a peer key file.
var ErrPeerKeyFile = errors.New("peerwire: not a valid peer key file")

// PeerKeyFile is <home>/node/peer.key (mode 0600): the node's peer endpoint key (§3.5.2). The
// public key of the seed is the node's endpoint ID.
//
//anet:wire PeerKeyFile
type PeerKeyFile struct {
	V       uint64 `cbor:"1,keyasint"`
	Seed    []byte `cbor:"2,keyasint"` // Ed25519 private seed, 32 bytes
	Created uint64 `cbor:"3,keyasint"` // unix ms
}

// NewPeerKeyFile makes a fresh peer key from rand (crypto/rand.Reader in production).
func NewPeerKeyFile(rand io.Reader, now uint64) (*PeerKeyFile, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, fmt.Errorf("peerwire: peer key: %w", err)
	}
	return &PeerKeyFile{V: PeerKeyFileVersion, Seed: seed, Created: now}, nil
}

func (f *PeerKeyFile) check() error {
	if f.V != PeerKeyFileVersion || len(f.Seed) != ed25519.SeedSize {
		return fmt.Errorf("%w: v %d, seed of %d bytes", ErrPeerKeyFile, f.V, len(f.Seed))
	}
	return nil
}

// Marshal encodes the file.
func (f *PeerKeyFile) Marshal() ([]byte, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	return coredet.Marshal(f)
}

// MaxPeerKeyFileBytes bounds the peer key file (it is 48 bytes for a creation time in milliseconds).
const MaxPeerKeyFileBytes = 64

// UnmarshalPeerKeyFile decodes the file strictly: at most MaxPeerKeyFileBytes, keys 1-3, v = 1, a
// 32-byte seed, canonical.
func UnmarshalPeerKeyFile(b []byte) (*PeerKeyFile, error) {
	if len(b) > MaxPeerKeyFileBytes {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrPeerKeyFile, len(b), MaxPeerKeyFileBytes)
	}
	var f PeerKeyFile
	if err := coredet.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPeerKeyFile, err)
	}
	if err := f.check(); err != nil {
		return nil, err
	}
	if re, err := coredet.Marshal(&f); err != nil || !bytes.Equal(re, b) {
		return nil, fmt.Errorf("%w: not the canonical encoding, or a key missing", ErrPeerKeyFile)
	}
	return &f, nil
}

// PrivateKey returns the endpoint's private key.
func (f *PeerKeyFile) PrivateKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(f.Seed) }

// EndpointID returns the endpoint ID: the public key.
func (f *PeerKeyFile) EndpointID() ed25519.PublicKey {
	return f.PrivateKey().Public().(ed25519.PublicKey)
}

// KnockLabel is the label of the SNI knock (F7).
const KnockLabel = "anet/1 sni"

// KnockSuffix ends every knock server name.
const KnockSuffix = ".anet.invalid"

// knockEncoding is RFC 4648 base32hex, lowercase, unpadded: the DNSSEC alphabet go-iroh uses.
var knockEncoding = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

// Knock returns the SNI a dialler of the endpoint responder sends (F7, rev 3, N-2):
//
//	base32hex_lower_nopad(HMAC-SHA256(key = responder endpoint ID,
//	    "anet/1 sni" ‖ 0x00 ‖ decimal(floor(unixSec / 3600)) ‖ 0x00 ‖ SHA-256(keyShare)))[:26]
//	+ ".anet.invalid"
//
// keyShare is the exact key_share extension_data of the ClientHello (RFC 8446 §4.2.8: the
// 2-byte client_shares length and every KeyShareEntry), so a knock copied into a ClientHello
// with another key share does not verify. The responder recomputes it for the current and the
// two adjacent hours.
//
// A responder key that is not 32 bytes gives "" (an HMAC under a short or empty key is one anyone
// can compute).
func Knock(responder ed25519.PublicKey, unixSec uint64, keyShare []byte) string {
	if len(responder) != ed25519.PublicKeySize {
		return ""
	}
	ks := sha256.Sum256(keyShare)
	m := hmac.New(sha256.New, responder)
	m.Write([]byte(KnockLabel))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatUint(unixSec/3600, 10)))
	m.Write([]byte{0})
	m.Write(ks[:])
	return knockEncoding.EncodeToString(m.Sum(nil))[:26] + KnockSuffix
}

// KnockMatches reports whether sni is the knock for responder and keyShare in the hour of
// unixSec or one of the two adjacent hours, in constant time per candidate.
func KnockMatches(sni string, responder ed25519.PublicKey, unixSec uint64, keyShare []byte) bool {
	if len(responder) != ed25519.PublicKeySize {
		return false
	}
	ok := false
	for _, d := range []int64{-3600, 0, 3600} {
		t := int64(unixSec) + d
		if t < 0 {
			continue
		}
		if hmac.Equal([]byte(sni), []byte(Knock(responder, uint64(t), keyShare))) {
			ok = true
		}
	}
	return ok
}
