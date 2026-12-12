// Package peertoken implements the relay admission tokens of connectivity v2 §4.3.2: RFC 9497
// VOPRF over ristretto255 with SHA-512 in mode 0x01 (verifiable), one server key per hub and
// week, derived from the hub's master secret; batched issuance with one DLEQ proof; the client's
// blinding, proof check and finalisation; the server's check of a redeemed token; the proofs of
// possession of the endpoint key for admission and withdrawal; and the node's token file.
//
// The VOPRF itself is github.com/cloudflare/circl/oprf (pinned in go.mod; see docs/circl-review.md).
// This package adds what circl leaves to the application: canonical decoding of every element and
// scalar, refusal of the identity element on decode (circl's VerifiableServer.Evaluate does not
// refuse it, second review N-11), the bound on the batch size, and the client's check that the
// answer's kid and element count match its request.
package peertoken

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/cloudflare/circl/group"
	"github.com/cloudflare/circl/oprf"
	"github.com/cloudflare/circl/zk/dleq"

	"github.com/ANetResearch/ANetCore/identity"
)

// Labels (registered strings).
const (
	// Label is the token label: the seed derivation, the DeriveKeyPair info and the token input
	// all start with it.
	Label = "anet-peer-token/1"
	// AdmitLabel starts the message the endpoint key signs for POST /v4/peer/admit.
	AdmitLabel = "anet-peer-admit/1"
	// WithdrawLabel starts the message the endpoint key signs for POST /v4/peer/withdraw.
	WithdrawLabel = "anet-peer-withdraw/1"
)

// Sizes and limits.
const (
	// WeekMillis is the length of a key's week: kid = floor(unix ms / WeekMillis).
	WeekMillis uint64 = 7 * 24 * 60 * 60 * 1000
	// MasterLen is the length of a hub's token master secret.
	MasterLen = 32
	// NonceLen is the length of a token nonce.
	NonceLen = 32
	// ElementLen is the length of an encoded ristretto255 element (blinded, evaluated, pkS).
	ElementLen = 32
	// ProofLen is the length of the batched DLEQ proof c || s.
	ProofLen = 64
	// OutputLen is the length of a token output (SHA-512).
	OutputLen = 64
	// MaxBatch bounds the blinded elements of one issuance request.
	MaxBatch = 4
	// WeeklyQuota is the number of tokens an AID obtains per hub and week.
	WeeklyQuota = 4
)

// Errors.
var (
	// ErrElement: a value that is not the canonical encoding of a ristretto255 element other
	// than the identity.
	ErrElement = errors.New("peertoken: not a canonical non-identity ristretto255 element")
	// ErrBatch: an issuance of no or more than MaxBatch elements.
	ErrBatch = errors.New("peertoken: a batch holds 1 to 4 elements")
	// ErrAnswer: an issuance answer whose kid or element count does not match the request, or
	// whose proof does not verify under the hub's key (circl ErrInvalidProof).
	ErrAnswer = errors.New("peertoken: the issuance answer does not match the request or its proof")
	// ErrEndpoint: an endpoint ID that is not a 32-byte Ed25519 key outside the small-order set.
	ErrEndpoint = errors.New("peertoken: not a valid endpoint ID")
)

var suite = oprf.SuiteRistretto255

// dleqDST is the context string circl's verifiable mode gives the DLEQ proof:
// "OPRFV1-" || 0x01 || "-ristretto255-SHA512" (RFC 9497 §3.2, contextString).
var dleqDST = []byte("OPRFV1-\x01-ristretto255-SHA512")

// KID returns the week of a unix ms time.
func KID(ms uint64) uint64 { return ms / WeekMillis }

// Input returns the VOPRF input of a token: "anet-peer-token/1" || 0x00 || nonce.
func Input(nonce []byte) []byte {
	in := make([]byte, 0, len(Label)+1+len(nonce))
	in = append(in, Label...)
	in = append(in, 0)
	return append(in, nonce...)
}

// Seed returns the key seed of week kid: HMAC-SHA256(master, "anet-peer-token/1" || 0x00 ||
// decimal(kid)).
func Seed(master []byte, kid uint64) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(Label))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatUint(kid, 10)))
	return m.Sum(nil)
}

// DecodeElement decodes a ristretto255 element strictly: 32 bytes, the canonical encoding
// (re-encoding gives the same bytes), not the identity.
func DecodeElement(b []byte) (group.Element, error) {
	if len(b) != ElementLen {
		return nil, ErrElement
	}
	e := group.Ristretto255.NewElement()
	if err := e.UnmarshalBinary(b); err != nil {
		return nil, ErrElement
	}
	if e.IsIdentity() {
		return nil, ErrElement
	}
	if re, err := e.MarshalBinaryCompress(); err != nil || !bytes.Equal(re, b) {
		return nil, ErrElement
	}
	return e, nil
}

func decodeElements(bs [][]byte) ([]group.Element, error) {
	if len(bs) < 1 || len(bs) > MaxBatch {
		return nil, ErrBatch
	}
	out := make([]group.Element, len(bs))
	for i, b := range bs {
		e, err := DecodeElement(b)
		if err != nil {
			return nil, fmt.Errorf("%w (element %d)", err, i)
		}
		out[i] = e
	}
	return out, nil
}

func encodeElements(es []group.Element) ([][]byte, error) {
	out := make([][]byte, len(es))
	for i, e := range es {
		b, err := e.MarshalBinaryCompress()
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

// ParsePublicKey decodes a hub's token public key (a record's tokens pub) strictly.
func ParsePublicKey(b []byte) (*oprf.PublicKey, error) {
	if _, err := DecodeElement(b); err != nil {
		return nil, fmt.Errorf("peertoken: public key: %w", err)
	}
	var pk oprf.PublicKey
	if err := pk.UnmarshalBinary(suite, b); err != nil {
		return nil, fmt.Errorf("peertoken: public key: %w", err)
	}
	return &pk, nil
}

// ServerKey is a hub's token key of one week.
type ServerKey struct {
	kid uint64
	sk  *oprf.PrivateKey
	pub []byte
	srv oprf.VerifiableServer
}

// DeriveKey derives the key of week kid from the hub's master secret: DeriveKeyPair(Seed(master,
// kid), info = "anet-peer-token/1") of RFC 9497 in mode 0x01 (the mode is part of the derivation:
// base or POPRF mode give other keys).
func DeriveKey(master []byte, kid uint64) (*ServerKey, error) {
	if len(master) != MasterLen {
		return nil, fmt.Errorf("peertoken: master secret of %d bytes, want %d", len(master), MasterLen)
	}
	sk, err := oprf.DeriveKey(suite, oprf.VerifiableMode, Seed(master, kid), []byte(Label))
	if err != nil {
		return nil, fmt.Errorf("peertoken: %w", err)
	}
	pub, err := sk.Public().MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("peertoken: %w", err)
	}
	return &ServerKey{kid: kid, sk: sk, pub: pub, srv: oprf.NewVerifiableServer(suite, sk)}, nil
}

// KID returns the key's week.
func (k *ServerKey) KID() uint64 { return k.kid }

// Public returns the encoded public key pkS, as a hub record lists it.
func (k *ServerKey) Public() []byte { return append([]byte(nil), k.pub...) }

// Evaluate answers an issuance request: it decodes the 1..MaxBatch blinded elements strictly
// (the identity refused), evaluates each and returns the evaluated elements in request order with
// one batched DLEQ proof (c || s) under fresh randomness. The caller checks kid, quota and
// authorisation first.
func (k *ServerKey) Evaluate(blinded [][]byte) (evaluated [][]byte, proof []byte, err error) {
	return k.evaluate(blinded, nil)
}

// evaluate with a fixed proof randomness (tests and vectors) or, for nil, a random one.
func (k *ServerKey) evaluate(blinded [][]byte, rnd group.Scalar) ([][]byte, []byte, error) {
	elems, err := decodeElements(blinded)
	if err != nil {
		return nil, nil, err
	}
	var ev *oprf.Evaluation
	if rnd == nil {
		ev, err = k.srv.Evaluate(&oprf.EvaluationRequest{Elements: elems})
		if err != nil {
			return nil, nil, fmt.Errorf("peertoken: %w", err)
		}
	} else {
		ev, err = k.evaluateWith(elems, rnd)
		if err != nil {
			return nil, nil, err
		}
	}
	out, err := encodeElements(ev.Elements)
	if err != nil {
		return nil, nil, err
	}
	p, err := ev.Proof.MarshalBinary()
	if err != nil || len(p) != ProofLen {
		return nil, nil, fmt.Errorf("peertoken: proof encoding: %v", err)
	}
	return out, p, nil
}

func (k *ServerKey) evaluateWith(elems []group.Element, rnd group.Scalar) (*oprf.Evaluation, error) {
	var skBytes []byte
	skBytes, err := k.sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	s := group.Ristretto255.NewScalar()
	if err := s.UnmarshalBinary(skBytes); err != nil {
		return nil, err
	}
	pk, err := DecodeElement(k.pub)
	if err != nil {
		return nil, err
	}
	evs := make([]group.Element, len(elems))
	for i, e := range elems {
		evs[i] = group.Ristretto255.NewElement().Mul(e, s)
	}
	proof, err := dleq.Prover{Params: dleq.Params{G: group.Ristretto255, H: crypto.SHA512, DST: dleqDST}}.ProveBatchWithRandomnessRFC9497(s, pk, elems, evs, rnd)
	if err != nil {
		return nil, err
	}
	return &oprf.Evaluation{Elements: evs, Proof: proof}, nil
}

// VerifyFinalize reports whether out is the token output for nonce under this key (the check of a
// redemption; constant-time comparison).
func (k *ServerKey) VerifyFinalize(nonce, out []byte) bool {
	if len(nonce) != NonceLen || len(out) != OutputLen {
		return false
	}
	return k.srv.VerifyFinalize(Input(nonce), out)
}

// Request is a client's pending issuance request: the nonces and blinds of its tokens.
type Request struct {
	hub    string
	kid    uint64
	pub    *oprf.PublicKey
	nonces [][]byte
	fin    *oprf.FinalizeData
	req    *oprf.EvaluationRequest
}

// NewRequest prepares an issuance request for n tokens (1..MaxBatch) of week kid at the hub
// whose record lists pub for that week. Nonces come from rand (crypto/rand.Reader in
// production); blinds are fresh random scalars. It returns the request and the blinded elements
// to send.
func NewRequest(hub string, kid uint64, pub []byte, n int, rnd io.Reader) (*Request, [][]byte, error) {
	if n < 1 || n > MaxBatch {
		return nil, nil, ErrBatch
	}
	nonces := make([][]byte, n)
	for i := range nonces {
		nonces[i] = make([]byte, NonceLen)
		if _, err := io.ReadFull(rnd, nonces[i]); err != nil {
			return nil, nil, fmt.Errorf("peertoken: nonce: %w", err)
		}
	}
	blinds := make([]oprf.Blind, n)
	for i := range blinds {
		blinds[i] = group.Ristretto255.RandomNonZeroScalar(rand.Reader)
	}
	return newRequest(hub, kid, pub, nonces, blinds)
}

func newRequest(hub string, kid uint64, pub []byte, nonces [][]byte, blinds []oprf.Blind) (*Request, [][]byte, error) {
	if len(nonces) < 1 || len(nonces) > MaxBatch {
		return nil, nil, ErrBatch
	}
	pk, err := ParsePublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	inputs := make([][]byte, len(nonces))
	for i, n := range nonces {
		if len(n) != NonceLen {
			return nil, nil, fmt.Errorf("peertoken: nonce of %d bytes", len(n))
		}
		inputs[i] = Input(n)
	}
	fin, req, err := oprf.NewVerifiableClient(suite, pk).DeterministicBlind(inputs, blinds)
	if err != nil {
		return nil, nil, fmt.Errorf("peertoken: %w", err)
	}
	blinded, err := encodeElements(req.Elements)
	if err != nil {
		return nil, nil, err
	}
	return &Request{hub: hub, kid: kid, pub: pk, nonces: nonces, fin: fin, req: req}, blinded, nil
}

// KID returns the week the request is for.
func (r *Request) KID() uint64 { return r.kid }

// Finalize checks the hub's answer and returns the tokens: the answer's kid must be the
// request's, the number of evaluated elements the number requested, every element canonical and
// not the identity, and the proof (c || s, canonical scalars) must verify under the hub's key.
func (r *Request) Finalize(kid uint64, evaluated [][]byte, proof []byte) ([]Token, error) {
	if kid != r.kid {
		return nil, fmt.Errorf("%w: kid %d, requested %d", ErrAnswer, kid, r.kid)
	}
	if len(evaluated) != len(r.nonces) {
		return nil, fmt.Errorf("%w: %d elements for %d requested", ErrAnswer, len(evaluated), len(r.nonces))
	}
	elems, err := decodeElements(evaluated)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnswer, err)
	}
	if len(proof) != ProofLen {
		return nil, fmt.Errorf("%w: proof of %d bytes", ErrAnswer, len(proof))
	}
	var p dleq.Proof
	if err := p.UnmarshalBinary(group.Ristretto255, proof); err != nil {
		return nil, fmt.Errorf("%w: proof: %v", ErrAnswer, err)
	}
	outs, err := oprf.NewVerifiableClient(suite, r.pub).Finalize(r.fin, &oprf.Evaluation{Elements: elems, Proof: &p})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnswer, err)
	}
	toks := make([]Token, len(outs))
	for i, o := range outs {
		toks[i] = Token{Hub: r.hub, KID: r.kid, Nonce: append([]byte(nil), r.nonces[i]...), Out: o}
	}
	return toks, nil
}

// CheckEndpoint checks an endpoint ID: 32 bytes, an Ed25519 key not of small order.
func CheckEndpoint(endpoint []byte) error {
	if len(endpoint) != ed25519.PublicKeySize || identity.SmallOrderKey(endpoint) {
		return ErrEndpoint
	}
	return nil
}

// AdmitMessage returns what the endpoint key signs for POST /v4/peer/admit:
// "anet-peer-admit/1" || 0x00 || hubAID || 0x00 || decimal(ts) || 0x00 || endpoint || nonce.
func AdmitMessage(hubAID string, ts uint64, endpoint, nonce []byte) ([]byte, error) {
	if err := CheckEndpoint(endpoint); err != nil {
		return nil, err
	}
	if len(nonce) != NonceLen {
		return nil, fmt.Errorf("peertoken: nonce of %d bytes", len(nonce))
	}
	if !identity.ValidAID(hubAID) {
		return nil, errors.New("peertoken: hub is not an AID")
	}
	m := popPrefix(AdmitLabel, hubAID, ts)
	m = append(m, endpoint...)
	return append(m, nonce...), nil
}

// WithdrawMessage returns what the endpoint key signs for POST /v4/peer/withdraw:
// "anet-peer-withdraw/1" || 0x00 || hubAID || 0x00 || decimal(ts) || 0x00 || endpoint.
func WithdrawMessage(hubAID string, ts uint64, endpoint []byte) ([]byte, error) {
	if err := CheckEndpoint(endpoint); err != nil {
		return nil, err
	}
	if !identity.ValidAID(hubAID) {
		return nil, errors.New("peertoken: hub is not an AID")
	}
	return append(popPrefix(WithdrawLabel, hubAID, ts), endpoint...), nil
}

func popPrefix(label, hubAID string, ts uint64) []byte {
	m := make([]byte, 0, 160)
	m = append(m, label...)
	m = append(m, 0)
	m = append(m, hubAID...)
	m = append(m, 0)
	m = strconv.AppendUint(m, ts, 10)
	return append(m, 0)
}

// SignAdmit returns the pop of an admission by the endpoint key.
func SignAdmit(key ed25519.PrivateKey, hubAID string, ts uint64, nonce []byte) ([]byte, error) {
	m, err := AdmitMessage(hubAID, ts, key.Public().(ed25519.PublicKey), nonce)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, m), nil
}

// VerifyAdmit checks the pop of an admission.
func VerifyAdmit(endpoint []byte, hubAID string, ts uint64, nonce, pop []byte) bool {
	m, err := AdmitMessage(hubAID, ts, endpoint, nonce)
	return err == nil && len(pop) == ed25519.SignatureSize && ed25519.Verify(endpoint, m, pop)
}

// SignWithdraw returns the pop of a withdrawal by the endpoint key.
func SignWithdraw(key ed25519.PrivateKey, hubAID string, ts uint64) ([]byte, error) {
	m, err := WithdrawMessage(hubAID, ts, key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, m), nil
}

// VerifyWithdraw checks the pop of a withdrawal.
func VerifyWithdraw(endpoint []byte, hubAID string, ts uint64, pop []byte) bool {
	m, err := WithdrawMessage(hubAID, ts, endpoint)
	return err == nil && len(pop) == ed25519.SignatureSize && ed25519.Verify(endpoint, m, pop)
}
