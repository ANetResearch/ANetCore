package seal

// fastcodec.go: the field-map codec for large messages. An envelope of a 4 MiB call carries a
// ciphertext, a Wrap and an inner body of about 5.6 MB each. The general CoreDet path copies such
// a byte string several times per step (decode into a value, re-encode for the canonical check,
// decode again in coredet.Marshal's own check), which made sealing and opening a large message
// spend most of its time moving memory.
//
// The fast path changes no byte and no decision. It writes and reads the same encodings, and it
// leaves every check to the general path, applied to a skeleton: the same map with each large
// byte-string value replaced by the empty byte string. A definite-length byte string has no rule
// on its content (no UTF-8, no keys, no tags), so the general decoder and encoder accept the map
// exactly when they accept its skeleton. Whatever the fast path cannot show to be a well-formed
// definite-length byte string stays in the skeleton as it is, and any doubt sends the input to
// the general path, which decides.

import (
	"encoding/binary"
	"errors"
	"slices"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/fxamacker/cbor/v2"
)

// skeletonMin is the size from which a byte-string value is replaced in the skeleton. Smaller
// values are checked as they are; the threshold changes the cost of the check, not its result.
const skeletonMin = 256

// emptyBstr is the CoreDet encoding of the empty byte string, the skeleton's stand-in.
var emptyBstr = cbor.RawMessage{0x40}

// appendHead appends the shortest CBOR head of major type major and argument n.
func appendHead(dst []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(dst, m|byte(n))
	case n <= 0xff:
		return append(dst, m|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(dst, m|25), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(dst, m|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(dst, m|27), n)
}

// encodeBytes returns the CoreDet encoding of the byte string b: its shortest head and b. A nil
// b is the empty byte string.
func encodeBytes(b []byte) cbor.RawMessage {
	out := make([]byte, 0, cborHeadLen(uint64(len(b)))+len(b))
	return append(appendHead(out, majorBytes, uint64(len(b))), b...)
}

// readHead reads the head at b[off:] with a definite argument (additional information 0-27). It
// reports the major type, the argument, the head length and whether the head is the shortest
// for its argument; ok is false for a truncated head and for additional information 28-31.
func readHead(b []byte, off int) (major byte, n uint64, size int, shortest, ok bool) {
	if off >= len(b) {
		return 0, 0, 0, false, false
	}
	major, ai := b[off]>>5, b[off]&0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), 1, true, true
	case ai > 27:
		return 0, 0, 0, false, false
	}
	size = 1 << (ai - 24) // 1, 2, 4 or 8 bytes of argument
	if len(b)-off-1 < size {
		return 0, 0, 0, false, false
	}
	arg := b[off+1 : off+1+size]
	switch size {
	case 1:
		n = uint64(arg[0])
	case 2:
		n = uint64(binary.BigEndian.Uint16(arg))
	case 4:
		n = uint64(binary.BigEndian.Uint32(arg))
	default:
		n = binary.BigEndian.Uint64(arg)
	}
	return major, n, 1 + size, cborHeadLen(n) == 1+size, true
}

// bstrView returns the content of raw when raw is exactly one canonical byte string: a
// definite length in the shortest head, followed by that many bytes. The result shares memory
// with raw. For such a raw, the general decoder yields the same bytes and the canonical check
// passes; for any other raw, ok is false and the caller uses the general path.
func bstrView(raw []byte) ([]byte, bool) {
	major, n, size, shortest, ok := readHead(raw, 0)
	if !ok || major != majorBytes || !shortest || uint64(len(raw)-size) != n {
		return nil, false
	}
	return raw[size:len(raw):len(raw)], true
}

// isBigBstr reports whether raw is one well-formed definite-length byte string of at least
// skeletonMin content bytes (canonical or not): a value the skeleton may replace.
func isBigBstr(raw []byte) bool {
	major, n, size, _, ok := readHead(raw, 0)
	return ok && major == majorBytes && n >= skeletonMin && uint64(len(raw)-size) == n
}

// maxSkipDepth bounds the nesting skipItem follows; deeper input goes to the general path.
const maxSkipDepth = 64

// skipItem returns the offset just after the data item that starts at b[off], or ok false when
// it cannot tell (malformed, truncated, or nested beyond maxSkipDepth). It only measures; the
// general path still checks every item it measured.
func skipItem(b []byte, off, depth int) (int, bool) {
	if depth > maxSkipDepth || off >= len(b) {
		return 0, false
	}
	if b[off]&0x1f == 31 { // indefinite length
		major := b[off] >> 5
		off++
		switch major {
		case majorBytes, majorText, majorArray, majorMap:
		default: // 7 with 31 is the break code, not an item; 0, 1 and 6 have no indefinite form
			return 0, false
		}
		for {
			if off >= len(b) {
				return 0, false
			}
			if b[off] == 0xff {
				return off + 1, true
			}
			var ok bool
			if off, ok = skipItem(b, off, depth+1); !ok {
				return 0, false
			}
			if major == majorMap {
				if off, ok = skipItem(b, off, depth+1); !ok {
					return 0, false
				}
			}
		}
	}
	major, n, size, _, ok := readHead(b, off)
	if !ok {
		return 0, false
	}
	off += size
	switch major {
	case majorBytes, majorText:
		if uint64(len(b)-off) < n {
			return 0, false
		}
		return off + int(n), true
	case majorArray, majorMap:
		items := n
		if major == majorMap {
			if items > uint64(len(b)) {
				return 0, false
			}
			items *= 2
		}
		if items > uint64(len(b)-off) { // every item takes at least one byte
			return 0, false
		}
		for range items {
			if off, ok = skipItem(b, off, depth+1); !ok {
				return 0, false
			}
		}
		return off, true
	case 6: // tag: its content follows
		return skipItem(b, off, depth+1)
	}
	return off, true // 0, 1, 7: the head is the item (simple values and floats included)
}

// maxFastFields bounds the entries of a map the fast decoder takes, and so the memory it sets
// aside before it has read them; an envelope, a Wrap or an inner has a few dozen at most. A
// larger map goes to the general path, which applies its own bound.
const maxFastFields = 1024

// fieldSpan is one entry of a field map as the fast decoder found it in its input.
type fieldSpan struct {
	key        uint64
	start, end int  // the value's bytes in the input
	big        bool // replaced in the skeleton
}

// decodeFieldsFast is decodeFields without copying large byte-string values. It succeeds only
// when the general path accepts the input, and then returns the same keys and values (sharing
// memory with b). It reports ok false when the input has no large byte string (nothing to
// gain) or when anything is in doubt; decodeFields then uses the general path.
func decodeFieldsFast(b []byte) (fieldMap, bool) {
	major, n, size, shortest, ok := readHead(b, 0)
	if !ok || major != majorMap || !shortest || n > maxFastFields {
		return nil, false
	}
	spans := make([]fieldSpan, 0, n)
	off, anyBig := size, false
	for i := range n {
		kmaj, key, ksize, kshort, ok := readHead(b, off)
		if !ok || kmaj != majorUint || !kshort || (i > 0 && key <= spans[i-1].key) {
			return nil, false
		}
		start := off + ksize
		end, ok := skipItem(b, start, 1)
		if !ok {
			return nil, false
		}
		big := isBigBstr(b[start:end])
		anyBig = anyBig || big
		spans = append(spans, fieldSpan{key: key, start: start, end: end, big: big})
		off = end
	}
	if off != len(b) || !anyBig {
		return nil, false
	}
	// The skeleton: b with each large byte string replaced by the empty one.
	skel := make([]byte, 0, 64*len(spans))
	prev := 0
	for _, s := range spans {
		if s.big {
			skel = append(append(skel, b[prev:s.start]...), emptyBstr...)
			prev = s.end
		}
	}
	skel = append(skel, b[prev:]...)
	// The general path decides on the skeleton; its result must be the map the fast decoder
	// measured, value for value, or the input goes to the general path.
	check, err := decodeFieldsSlow(skel)
	if err != nil || len(check) != len(spans) {
		return nil, false
	}
	m := make(fieldMap, len(spans))
	for _, s := range spans {
		v, ok := check[s.key]
		want := cbor.RawMessage(b[s.start:s.end:s.end])
		if !ok || (s.big && !slices.Equal(v, emptyBstr)) || (!s.big && !slices.Equal(v, want)) {
			return nil, false
		}
		m[s.key] = want
	}
	return m, true
}

// bigField is a byte-string value marshalFields writes from its content, without an encoded
// copy: data; or, with fill set, the n bytes fill appends; or else zeros zero bytes.
type bigField struct {
	key   uint64
	data  []byte
	zeros int
	n     int
	fill  func(dst []byte) []byte
}

func (f bigField) len() int {
	switch {
	case f.fill != nil:
		return f.n
	case f.data != nil:
		return len(f.data)
	}
	return f.zeros
}

// fieldPlan is a field map checked for encoding, with its keys in order and its exact length.
type fieldPlan struct {
	m     fieldMap
	big   map[uint64]bigField
	keys  []uint64
	total int
}

// planFields checks m with the big fields added as coredet.Marshal would, on the skeleton, and
// computes the order and length of its encoding.
func planFields(m fieldMap, big ...bigField) (*fieldPlan, error) {
	skel := make(fieldMap, len(m)+len(big))
	for k, v := range m {
		if isBigBstr(v) {
			skel[k] = emptyBstr
		} else {
			skel[k] = v
		}
	}
	p := &fieldPlan{m: m, big: make(map[uint64]bigField, len(big)), keys: make([]uint64, 0, len(m)+len(big))}
	for _, f := range big {
		if _, dup := skel[f.key]; dup {
			return nil, errors.New("seal: a big field repeats a key of the map")
		}
		skel[f.key] = emptyBstr
		p.big[f.key] = f
	}
	if _, err := coredet.Marshal(skel); err != nil {
		return nil, err
	}
	p.total = cborHeadLen(uint64(len(skel)))
	for k, v := range m {
		p.keys = append(p.keys, k)
		p.total += cborHeadLen(k) + max(len(v), 1) // an empty RawMessage is written as null
	}
	for _, f := range big {
		p.keys = append(p.keys, f.key)
		p.total += cborHeadLen(f.key) + cborHeadLen(uint64(f.len())) + f.len()
	}
	// CoreDet orders map keys by their encoded bytes; for unsigned integers in the shortest
	// form that is numeric order.
	slices.Sort(p.keys)
	return p, nil
}

// appendTo appends the encoding to dst, which has room for p.total more bytes (zeroed where a
// big field of zeros goes).
func (p *fieldPlan) appendTo(dst []byte) ([]byte, error) {
	start := len(dst)
	dst = appendHead(dst, majorMap, uint64(len(p.keys)))
	for _, k := range p.keys {
		dst = appendHead(dst, majorUint, k)
		if f, ok := p.big[k]; ok {
			dst = appendHead(dst, majorBytes, uint64(f.len()))
			switch at := len(dst); {
			case f.fill != nil:
				if dst = f.fill(dst); len(dst)-at != f.n {
					return nil, errors.New("seal: a big field wrote another length than it declared")
				}
			case f.data != nil:
				dst = append(dst, f.data...)
			default:
				if cap(dst)-len(dst) < f.zeros {
					return nil, errors.New("seal: no room for the zero bytes of a big field")
				}
				dst = dst[:len(dst)+f.zeros]
				clear(dst[at:])
			}
			continue
		}
		if v := p.m[k]; len(v) > 0 {
			dst = append(dst, v...)
		} else {
			dst = append(dst, 0xf6)
		}
	}
	if len(dst)-start != p.total {
		return nil, errors.New("seal: field map length miscounted")
	}
	return dst, nil
}

// marshalFields returns the CoreDet encoding of m with the big fields added, the bytes
// coredet.Marshal writes for that map, and fails exactly when coredet.Marshal fails for it.
// The output is written once, into a buffer of its exact size; the checks of coredet.Marshal
// run on the skeleton.
func marshalFields(m fieldMap, big ...bigField) ([]byte, error) {
	p, err := planFields(m, big...)
	if err != nil {
		return nil, err
	}
	return p.appendTo(make([]byte, 0, p.total))
}
