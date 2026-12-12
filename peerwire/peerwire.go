// Package peerwire holds the wire formats of the peer link (connectivity v2 §4.1.7): the
// LinkDeliver header an initiator sends before an envelope, the LinkAnswer the responder sends
// after its decision, the u16 framing of both, and the node's peer key file (§3.5.2).
//
// One bidirectional QUIC stream carries one envelope:
//
//	initiator: u16 hlen (1..4096) ‖ LinkDeliver ‖ size envelope bytes ‖ FIN
//	responder: u16 alen (1..4096) ‖ LinkAnswer ‖ FIN
//
// Integers are big-endian; both maps are CoreDet CBOR with closed key spaces, decoded strictly:
// another key, a non-canonical encoding or a value out of range is refused, and the responder
// answers CodeBad without reading the body.
package peerwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/ANetResearch/ANetCore/identity"
)

// ALPN is the QUIC application protocol of the peer link.
const ALPN = "anet/1"

// Limits of the peer link.
const (
	// MaxFrameLen bounds a framed LinkDeliver or LinkAnswer.
	MaxFrameLen = 4096
	// MaxEnvelopeSize bounds LinkDeliver.Size: 96 MiB.
	MaxEnvelopeSize = 96 << 20
	// DAckLen is the length of a dack (LinkAnswer key 2).
	DAckLen = 80
	// MaxReasonLen bounds LinkAnswer key 3.
	MaxReasonLen = 64
)

// LinkAnswer codes.
const (
	CodeAck       = 0 // acknowledged; key 2 when the recipient made a dack
	CodeNack      = 1 // temporary refusal by the recipient's pipeline
	CodeBusy      = 2 // a link limit; send through the hub now
	CodeBad       = 3 // malformed header, wrong size, trailing bytes
	CodeUnknownTo = 4 // the pair (sender endpoint, to) is not admitted, or to is not hosted
)

// Errors of the framing and the decoders. Every one means CodeBad for a responder and "send
// through the hub" for an initiator.
var (
	ErrFrame    = errors.New("peerwire: bad frame length")
	ErrDeliver  = errors.New("peerwire: not a valid LinkDeliver")
	ErrAnswer   = errors.New("peerwire: not a valid LinkAnswer")
	ErrTrailing = errors.New("peerwire: bytes after the end of the stream's content")
	ErrShort    = errors.New("peerwire: the stream ended early")
)

// LinkDeliver is the initiator's header.
//
//anet:wire LinkDeliver
type LinkDeliver struct {
	To   string `cbor:"1,keyasint"` // the recipient AID, hosted by the responder
	Size uint64 `cbor:"2,keyasint"` // envelope bytes that follow, 1..MaxEnvelopeSize
}

// LinkAnswer is the responder's answer.
//
//anet:wire LinkAnswer
type LinkAnswer struct {
	Code   uint64 `cbor:"1,keyasint"`
	DAck   []byte `cbor:"2,keyasint,omitempty"` // only with CodeAck; exactly DAckLen bytes
	Reason string `cbor:"3,keyasint,omitempty"` // only with CodeNack, CodeBusy, CodeBad; for logs
}

func (d *LinkDeliver) check() error {
	switch {
	case !identity.ValidAID(d.To):
		return fmt.Errorf("%w: to is not an AID", ErrDeliver)
	case d.Size < 1 || d.Size > MaxEnvelopeSize:
		return fmt.Errorf("%w: size %d is not 1..%d", ErrDeliver, d.Size, MaxEnvelopeSize)
	}
	return nil
}

func (a *LinkAnswer) check() error {
	switch {
	case a.Code > CodeUnknownTo:
		return fmt.Errorf("%w: code %d", ErrAnswer, a.Code)
	case a.DAck != nil && (a.Code != CodeAck || len(a.DAck) != DAckLen):
		return fmt.Errorf("%w: a dack is %d bytes and only with ack", ErrAnswer, DAckLen)
	case a.Reason != "" && a.Code != CodeNack && a.Code != CodeBusy && a.Code != CodeBad:
		return fmt.Errorf("%w: a reason only with nack, busy or bad", ErrAnswer)
	case len(a.Reason) > MaxReasonLen || !utf8.ValidString(a.Reason) || bytes.IndexByte([]byte(a.Reason), 0) >= 0:
		return fmt.Errorf("%w: reason over %d bytes or not text", ErrAnswer, MaxReasonLen)
	}
	return nil
}

// Marshal encodes the header map (without the frame length).
func (d *LinkDeliver) Marshal() ([]byte, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	return coredet.Marshal(d)
}

// Marshal encodes the answer map (without the frame length).
func (a *LinkAnswer) Marshal() ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	if a.DAck != nil && len(a.DAck) == 0 {
		return nil, fmt.Errorf("%w: empty dack", ErrAnswer)
	}
	return coredet.Marshal(a)
}

// UnmarshalLinkDeliver decodes a header map strictly: keys 1 and 2 only, canonical, to an AID,
// size 1..MaxEnvelopeSize.
func UnmarshalLinkDeliver(b []byte) (*LinkDeliver, error) {
	var d LinkDeliver
	if err := coredet.UnmarshalStrict(b, &d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDeliver, err)
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	if re, err := coredet.Marshal(&d); err != nil || !bytes.Equal(re, b) {
		return nil, fmt.Errorf("%w: not the canonical encoding, or a key missing", ErrDeliver)
	}
	return &d, nil
}

// UnmarshalLinkAnswer decodes an answer map strictly.
func UnmarshalLinkAnswer(b []byte) (*LinkAnswer, error) {
	var a LinkAnswer
	if err := coredet.UnmarshalStrict(b, &a); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAnswer, err)
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	if re, err := coredet.Marshal(&a); err != nil || !bytes.Equal(re, b) {
		return nil, fmt.Errorf("%w: not the canonical encoding, or a key missing", ErrAnswer)
	}
	return &a, nil
}

// AppendFrame appends the u16 length of msg and msg to dst. msg must be 1..MaxFrameLen bytes.
func AppendFrame(dst, msg []byte) ([]byte, error) {
	if len(msg) < 1 || len(msg) > MaxFrameLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrame, len(msg))
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(msg)))
	return append(dst, msg...), nil
}

// ReadFrame reads one u16-framed message of 1..MaxFrameLen bytes.
func ReadFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShort, err)
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 1 || n > MaxFrameLen {
		return nil, fmt.Errorf("%w: %d", ErrFrame, n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShort, err)
	}
	return b, nil
}

// DeliverHeader returns the framed header the initiator writes before the envelope.
func DeliverHeader(to string, size uint64) ([]byte, error) {
	m, err := (&LinkDeliver{To: to, Size: size}).Marshal()
	if err != nil {
		return nil, err
	}
	return AppendFrame(nil, m)
}

// ReadDeliver reads the initiator's framed header. The responder answers CodeBad on any error,
// without reading the body.
func ReadDeliver(r io.Reader) (*LinkDeliver, error) {
	b, err := ReadFrame(r)
	if err != nil {
		return nil, err
	}
	return UnmarshalLinkDeliver(b)
}

// CopyEnvelope copies exactly size envelope bytes from r to w and then requires the end of the
// stream: fewer bytes are ErrShort, more are ErrTrailing (both CodeBad). A size outside
// 1..MaxEnvelopeSize is ErrDeliver before anything is read.
func CopyEnvelope(w io.Writer, r io.Reader, size uint64) error {
	if size < 1 || size > MaxEnvelopeSize {
		return fmt.Errorf("%w: size %d is not 1..%d", ErrDeliver, size, MaxEnvelopeSize)
	}
	n, err := io.CopyN(w, r, int64(size))
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %d of %d envelope bytes", ErrShort, n, size)
		}
		return err
	}
	return expectEOF(r)
}

// AnswerFrame returns the framed answer the responder writes before FIN.
func AnswerFrame(a *LinkAnswer) ([]byte, error) {
	m, err := a.Marshal()
	if err != nil {
		return nil, err
	}
	return AppendFrame(nil, m)
}

// ReadAnswer reads the responder's framed answer and requires the end of the stream after it.
func ReadAnswer(r io.Reader) (*LinkAnswer, error) {
	b, err := ReadFrame(r)
	if err != nil {
		return nil, err
	}
	a, err := UnmarshalLinkAnswer(b)
	if err != nil {
		return nil, err
	}
	if err := expectEOF(r); err != nil {
		return nil, err
	}
	return a, nil
}

func expectEOF(r io.Reader) error {
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			return ErrTrailing
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
