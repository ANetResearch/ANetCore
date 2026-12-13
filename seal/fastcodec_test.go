package seal

// Tests of fastcodec.go: the fast field-map codec takes exactly the decisions of the general
// CoreDet path and writes exactly its bytes, for every message size.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/fxamacker/cbor/v2"
)

// agreeFields fails t unless decodeFields and decodeFieldsSlow take the same decision on b and,
// on acceptance, return the same map; and unless an acceptance of the fast path alone is one of
// the general path.
func agreeFields(t testing.TB, name string, b []byte) {
	t.Helper()
	got, gerr := decodeFields(b)
	want, werr := decodeFieldsSlow(b)
	if (gerr == nil) != (werr == nil) {
		t.Fatalf("%s: decodeFields error %v, general path error %v", name, gerr, werr)
	}
	if gerr == nil && !sameFields(got, want) {
		t.Fatalf("%s: decodeFields and the general path return different maps", name)
	}
	if fast, ok := decodeFieldsFast(b); ok && (werr != nil || !sameFields(fast, want)) {
		t.Fatalf("%s: the fast path accepted what the general path refuses (%v)", name, werr)
	}
}

func sameFields(a, b fieldMap) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

// largeMessages returns an envelope with a large body and its two plaintexts (the Wrap and the
// inner), and the same for a small body.
func largeMessages(t *testing.T) map[string][]byte {
	t.Helper()
	from, to := newParty(t), newParty(t)
	out := map[string][]byte{}
	for _, n := range []int{5, 300, 70_000, 1 << 20} {
		in := innerFrom(t, from, to, t0)
		in.Body = bytes.Repeat([]byte("body"), n/4+1)[:n]
		in.Ext = map[uint64][]byte{64: enc(t, map[uint64]any{1: "x"}), 70: enc(t, bytes.Repeat([]byte{7}, 600))}
		env, _, err := Seal(in, &to.kp.Public, from.c.Sign, SealOpts{Exp: in.Exp})
		if err != nil {
			t.Fatal(err)
		}
		env = withSession(t, env)
		wrap := openLayer1(t, env, to.kp)
		w, err := decodeWrap(wrap)
		if err != nil {
			t.Fatal(err)
		}
		out[fmt.Sprintf("envelope %d", n)] = env
		out[fmt.Sprintf("wrap %d", n)] = wrap
		out[fmt.Sprintf("inner %d", n)] = bytes.Clone(w.body)
	}
	return out
}

// mutations returns variants of a field map encoding b that the general path refuses or reads
// differently: each one keeps a large byte string, so the fast path is the one asked.
func mutations(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	m, err := decodeFieldsSlow(b)
	if err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(func(yield func(uint64) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	})
	// enc writes the map with the given entries in the given order, values as given.
	encode := func(ks []uint64, val func(uint64) []byte, head []byte) []byte {
		out := append([]byte(nil), head...)
		for _, k := range ks {
			out = appendHead(out, majorUint, k)
			out = append(out, val(k)...)
		}
		return out
	}
	same := func(k uint64) []byte { return m[k] }
	head := appendHead(nil, majorMap, uint64(len(keys)))
	var big uint64
	for _, k := range keys {
		if isBigBstr(m[k]) {
			big = k
		}
	}
	out := map[string][]byte{"as is": b}
	// A large byte string with a longer head than needed, and in indefinite-length chunks.
	out["big value, 8-byte head"] = encode(keys, func(k uint64) []byte {
		if k != big {
			return m[k]
		}
		v, _ := bstrView(m[k])
		return append(append([]byte{0x5b}, be64(uint64(len(v)))...), v...)
	}, head)
	out["big value, indefinite"] = encode(keys, func(k uint64) []byte {
		if k != big {
			return m[k]
		}
		v, _ := bstrView(m[k])
		half := len(v) / 2
		x := append([]byte{0x5f}, encodeBytes(v[:half])...)
		return append(append(x, encodeBytes(v[half:])...), 0xff)
	}, head)
	out["big value, length one short"] = encode(keys, func(k uint64) []byte {
		if k != big {
			return m[k]
		}
		return m[k][:len(m[k])-1]
	}, head)
	// Map structure.
	swapped := slices.Clone(keys)
	swapped[0], swapped[len(swapped)-1] = swapped[len(swapped)-1], swapped[0]
	out["keys out of order"] = encode(swapped, same, head)
	out["a key twice"] = encode(append(slices.Clone(keys), keys[0]), same, appendHead(nil, majorMap, uint64(len(keys)+1)))
	out["map head 2 bytes"] = encode(keys, same, []byte{0xb8, byte(len(keys))})
	out["key with a long head"] = append(append(slices.Clone(head), 0x18, byte(keys[0])), b[len(head)+1:]...)
	out["indefinite map"] = append(encode(keys, same, []byte{0xbf}), 0xff)
	out["trailing byte"] = append(slices.Clone(b), 0x00)
	out["truncated"] = b[:len(b)-1]
	out["one entry missing"] = encode(keys[1:], same, appendHead(nil, majorMap, uint64(len(keys)-1)))
	// Values the general path judges only through its decode of the whole map.
	extra := func(name string, k uint64, v []byte) {
		ks := append(slices.Clone(keys), k)
		slices.Sort(ks)
		vals := func(x uint64) []byte {
			if x == k {
				return v
			}
			return m[x]
		}
		out[name] = encode(ks, vals, appendHead(nil, majorMap, uint64(len(ks))))
	}
	extra("text not UTF-8", 200, []byte{0x62, 0xc3, 0x28})
	extra("nested map, a key twice", 201, []byte{0xa2, 0x01, 0x01, 0x01, 0x02})
	extra("tagged value", 202, []byte{0xc1, 0x01})
	extra("nested indefinite array", 203, []byte{0x9f, 0x01, 0xff})
	extra("a negative key in a nested map", 204, []byte{0xa1, 0x20, 0x01})
	extra("reserved simple value", 205, []byte{0xfc})
	extra("break code as a value", 206, []byte{0xff})
	extra("float", 207, []byte{0xfa, 0x3f, 0x80, 0x00, 0x00})
	deep := bytes.Repeat([]byte{0x81}, 40)
	extra("nested 40 deep", 208, append(deep, 0x01))
	deep31 := bytes.Repeat([]byte{0x81}, 31)
	extra("nested 31 deep", 209, append(deep31, 0x01))
	extra("big nested byte string", 210, append([]byte{0x81}, encodeBytes(make([]byte, 400))...))
	extra("a second big byte string", 211, encodeBytes(make([]byte, 1000)))
	return out
}

func be64(n uint64) []byte {
	return []byte{byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func TestFastFieldsAgreeWithTheGeneralPath(t *testing.T) {
	msgs := largeMessages(t)
	for name, b := range msgs {
		agreeFields(t, name, b)
		if _, ok := decodeFieldsFast(b); !ok {
			t.Errorf("%s: the fast path was not taken", name) // every one holds a value of 256 bytes or more
		}
		for mname, mb := range mutations(t, b) {
			agreeFields(t, name+": "+mname, mb)
		}
	}
}

// A field map whose only large value is a byte string the fast path reads in place: the values
// it returns share memory with the input, and nothing is copied.
func TestFastFieldsReadInPlace(t *testing.T) {
	body := bytes.Repeat([]byte{9}, 4096)
	b := mustMarshalFields(t, fieldMap{1: enc(t, uint64(1)), 3: encodeBytes(body)})
	m, ok := decodeFieldsFast(b)
	if !ok {
		t.Fatal("fast path not taken")
	}
	v, err := rawBytesView(m, 3)
	if err != nil || !bytes.Equal(v, body) || &v[0] != &b[len(b)-len(body)] {
		t.Fatalf("the value is not read in place (%v)", err)
	}
	if c, _ := rawBytes(m, 3); &c[0] == &v[0] {
		t.Fatal("rawBytes returned the input's memory")
	}
	if cap(m[3]) != len(m[3]) {
		t.Fatal("an append to a value could write into the input")
	}
}

// A map of more entries than the fast decoder takes goes to the general path, which decides.
func TestFastFieldsBoundTheEntries(t *testing.T) {
	m := fieldMap{0: encodeBytes(make([]byte, 1000))}
	for k := range uint64(maxFastFields + 10) {
		m[k+1] = mustEncode(t, k)
	}
	b := mustMarshalFields(t, m)
	if _, ok := decodeFieldsFast(b); ok {
		t.Fatal("the fast path took a map above its bound")
	}
	agreeFields(t, "many entries", b)
}

func TestBstrViewAgreesWithTheGeneralDecoder(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, n := range []int{0, 1, 23, 24, 255, 256, 65535, 65536, 70000} {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		raw := encodeBytes(b)
		if want, err := coredet.Marshal(b); err != nil || !bytes.Equal(raw, want) {
			t.Fatalf("encodeBytes of %d bytes is not the CoreDet encoding", n)
		}
		cases := [][]byte{raw, append([]byte{0x5b}, append(be64(uint64(n)), b...)...), raw[:len(raw)-min(1, len(raw)-1)],
			append(slices.Clone(raw), 0), {0x5f, 0x40, 0xff}, {0x58}, {0x1c}, {0x60}}
		for i, c := range cases {
			v, ok := bstrView(c)
			want, werr := rawBytesSlow(fieldMap{0: c}, 0)
			if ok && (werr != nil || !bytes.Equal(v, want)) {
				t.Fatalf("%d bytes, case %d: bstrView takes what the general decoder refuses (%v)", n, i, werr)
			}
			got, gerr := rawBytes(fieldMap{0: c}, 0)
			if (gerr == nil) != (werr == nil) || !bytes.Equal(got, want) {
				t.Fatalf("%d bytes, case %d: rawBytes %x %v, general %x %v", n, i, got, gerr, want, werr)
			}
		}
	}
}

// marshalFields writes the bytes coredet.Marshal writes and fails exactly when it fails, with
// and without big fields, over values of every kind.
func TestMarshalFieldsAgreesWithCoreDet(t *testing.T) {
	values := []cbor.RawMessage{
		encodeBytes(nil), encodeBytes(make([]byte, 300)), encodeBytes(make([]byte, 70000)),
		append([]byte{0x59, 0x01, 0x2c}, make([]byte, 300)...), // non-canonical length head
		mustEncode(t, uint64(7)), mustEncode(t, "text"), mustEncode(t, map[uint64]any{1: "x"}),
		{0x62, 0xc3, 0x28},             // text, not UTF-8
		{0xa2, 0x01, 0x01, 0x01, 0x02}, // nested map with a key twice
		{0x5f, 0x40, 0xff},             // indefinite byte string
		{0xc1, 0x01},                   // tag
		{0x01, 0x02},                   // two items
		{0x58},                         // truncated
		{},                             // empty RawMessage: null
		append(bytes.Repeat([]byte{0x81}, 33), 0x01), // nested too deep
	}
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 400 {
		m := fieldMap{}
		for range 1 + r.IntN(5) {
			m[uint64(r.IntN(100))] = values[r.IntN(len(values))]
		}
		var big []bigField
		full := make(fieldMap, len(m))
		for k, v := range m {
			full[k] = v
		}
		if r.IntN(2) == 0 {
			k := uint64(100 + r.IntN(30))
			data := bytes.Repeat([]byte{byte(i)}, r.IntN(2000))
			switch r.IntN(3) {
			case 0:
				big = append(big, bigField{key: k, data: data})
			case 1:
				big = append(big, bigField{key: k, zeros: len(data)})
				data = make([]byte, len(data))
			default:
				d := data
				big = append(big, bigField{key: k, n: len(d), fill: func(dst []byte) []byte { return append(dst, d...) }})
			}
			full[k] = encodeBytes(data)
		}
		got, gerr := marshalFields(m, big...)
		want, werr := coredet.Marshal(full)
		if (gerr == nil) != (werr == nil) || !bytes.Equal(got, want) {
			t.Fatalf("map %d: marshalFields %x (%v), coredet.Marshal %x (%v)", i, got, gerr, want, werr)
		}
	}
	if _, err := marshalFields(fieldMap{1: values[0]}, bigField{key: 1, data: []byte{1}}); err == nil {
		t.Fatal("a big field with a key of the map was written")
	}
}

// The Wrap Seal writes in one pass is the padded Wrap of paddedMap, for body lengths around the
// head sizes and the unreachable pad offsets, from data and from an inner plan.
func TestWrapPlaintextIsThePaddedMap(t *testing.T) {
	ikid, enc2 := bytes.Repeat([]byte{1}, KIDLen), bytes.Repeat([]byte{2}, params(SuiteX25519).encLen)
	for n := range 1500 {
		for _, two := range []bool{false, true} {
			body := bytes.Repeat([]byte{byte(n)}, n*7)
			w := wrapFields{body: body}
			if two {
				w.ikid, w.enc2 = ikid, enc2
			}
			m, want, err := w.paddedMap()
			if err != nil {
				t.Fatal(err)
			}
			wantPT := mustMarshalFields(t, m)
			got, gotLen, err := w.plaintext()
			if err != nil || gotLen != want || !bytes.Equal(got, wantPT) || len(got) != want {
				t.Fatalf("body %d, two layers %v: plaintext differs from the padded map (%v)", len(body), two, err)
			}
			if two {
				continue
			}
			inner := fieldMap{1: mustEncode(t, "a")}
			plan, err := planFields(inner, bigField{key: keyBody, data: body})
			if err != nil {
				t.Fatal(err)
			}
			innerBytes, err := marshalFields(inner, bigField{key: keyBody, data: body})
			if err != nil {
				t.Fatal(err)
			}
			pw := wrapFields{plan: plan}
			got, gotLen, err = pw.plaintext()
			ref := wrapFields{body: innerBytes}
			rm, rwant, _ := ref.paddedMap()
			if err != nil || gotLen != rwant || !bytes.Equal(got, mustMarshalFields(t, rm)) {
				t.Fatalf("body %d: the Wrap written from the inner plan differs (%v)", len(body), err)
			}
		}
	}
}

// EnvDigest hashes the encoding the general path writes for the outer fields without key 7.
func TestEnvDigestIsTheGeneralDigest(t *testing.T) {
	for name, b := range largeMessages(t) {
		if !strings.HasPrefix(name, "envelope") {
			continue
		}
		fields, err := decodeFieldsSlow(b)
		if err != nil {
			t.Fatal(err)
		}
		fields[1000] = mustEncode(t, "an extension")
		b, err = coredet.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		delete(fields, outerKeyAccess)
		enc, err := coredet.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(append([]byte(envDigestLabel), enc...))
		got, err := EnvDigest(b)
		if err != nil || got != want {
			t.Fatalf("%s: EnvDigest %x (%v), want %x", name, got, err, want)
		}
	}
}

// A large message seals and opens on one layer and on two, with the hooks' general path giving
// an envelope that opens to the same message.
func TestLargeSealOpen(t *testing.T) {
	from, to := newParty(t), newParty(t)
	in := innerFrom(t, from, to, t0)
	in.Body = bytes.Repeat([]byte("0123456789"), 560_000)
	ixKey, err := GenerateIXKey(SuiteX25519, in.IX, from.aid())
	if err != nil {
		t.Fatal(err)
	}
	lookup := ixLookupFunc(func([]byte) (*IXKey, error) { return ixKey, nil })
	for _, c := range []struct {
		name  string
		o     SealOpts
		hooks *sealHooks
	}{
		{"one layer", SealOpts{}, nil},
		{"two layers", SealOpts{PeerRK: ixKey.RK()}, nil},
		{"one layer, general path", SealOpts{}, &sealHooks{inner: func(fieldMap) {}, wrap: func(fieldMap) {}, outer: func(fieldMap) {}}},
		{"two layers, general path", SealOpts{PeerRK: ixKey.RK()}, &sealHooks{inner: func(fieldMap) {}, wrap: func(fieldMap) {}, outer: func(fieldMap) {}}},
	} {
		env, ack, err := seal(in, &to.kp.Public, from.c.Sign, c.o, c.hooks)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		env = withSession(t, env)
		o, err := Open(env, to.aid(), to.ring(), lookup)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !bytes.Equal(o.Inner.Body, in.Body) || o.AckKey != ack {
			t.Fatalf("%s: the opened body or ack_key differs", c.name)
		}
		if err := VerifyInnerSig(&o.Inner, o.Preimage, o.KEL, t0); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if d1, err := EnvDigest(env); err != nil {
			t.Fatal(err)
		} else if e2, err := SetAccess(env, session); err != nil {
			t.Fatal(err)
		} else if d2, _ := EnvDigest(e2); d1 != d2 || !bytes.Equal(e2, env) {
			t.Fatalf("%s: SetAccess with the same access changed the envelope", c.name)
		}
	}
}

func FuzzFastFieldsAgree(f *testing.F) {
	from, to := newBenchParty(f), newBenchParty(f)
	in := &SealedInner{From: from.c.AID(), KeyStateSeq: from.c.CurrentSeq(), To: to.c.AID(), Type: TypeMessage, IX: "ix",
		MID: NewMID(), TS: t0, Exp: t0 + dayMS, Body: bytes.Repeat([]byte{1}, 600)}
	env, _, err := Seal(in, &to.kp.Public, from.c.Sign, SealOpts{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(env)
	// {1: 300 zero bytes, 2: a text that is not UTF-8} and {3: 256 zero bytes, 64: an indefinite
	// array}, written by hand: CoreDet writes neither.
	f.Add(slices.Concat([]byte{0xa2, 0x01}, []byte(encodeBytes(make([]byte, 300))), []byte{0x02, 0x62, 0xc3, 0x28}))
	f.Add(slices.Concat([]byte{0xa2, 0x03}, []byte(encodeBytes(make([]byte, 256))), []byte{0x18, 0x40, 0x9f, 0x01, 0xff}))
	f.Fuzz(func(t *testing.T, b []byte) {
		agreeFields(t, "fuzz", b)
	})
}

// Seal reads the body once and signs the digest of that copy: a signer that changes the
// caller's body while it runs still yields an envelope whose body is the one signed.
func TestSealSignsTheBodyItSends(t *testing.T) {
	from, to := newParty(t), newParty(t)
	for _, two := range []bool{false, true} {
		in := innerFrom(t, from, to, t0)
		in.Body = bytes.Repeat([]byte("signed body "), 50_000)
		sent := bytes.Clone(in.Body)
		ixKey, err := GenerateIXKey(SuiteX25519, in.IX, from.aid())
		if err != nil {
			t.Fatal(err)
		}
		var o SealOpts
		if two {
			o.PeerRK = ixKey.RK()
		}
		sign := func(pre []byte) ([]byte, uint64) {
			clear(in.Body) // the caller reuses its buffer while the signer runs
			return from.c.Sign(pre)
		}
		env, _, err := Seal(in, &to.kp.Public, sign, o)
		if err != nil {
			t.Fatal(err)
		}
		op, err := Open(withSession(t, env), to.aid(), to.ring(), ixLookupFunc(func([]byte) (*IXKey, error) { return ixKey, nil }))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(op.Inner.Body, sent) {
			t.Fatalf("two layers %v: the envelope carries another body than the one read at the start", two)
		}
		if err := VerifyInnerSig(&op.Inner, op.Preimage, op.KEL, t0); err != nil {
			t.Fatalf("two layers %v: %v", two, err)
		}
	}
}

// The small byte strings of an opened inner a caller is likely to keep (mid, sig) are copies,
// so keeping them does not keep the decrypted plaintext.
func TestOpenedMIDAndSigAreCopies(t *testing.T) {
	from, to := newParty(t), newParty(t)
	in := innerFrom(t, from, to, t0)
	in.Body = bytes.Repeat([]byte{3}, 100_000)
	o := mustOpen(t, mustSeal(t, in, &to.kp.Public, from.c.Sign), to)
	within := func(a, b []byte) bool { // a lies in b's backing array
		if len(a) == 0 || cap(b) == 0 {
			return false
		}
		bb := b[:cap(b)]
		return &a[0] == &bb[0] || (uintptrOf(a) >= uintptrOf(bb) && uintptrOf(a) < uintptrOf(bb)+uintptr(len(bb)))
	}
	for name, v := range map[string][]byte{"mid": o.Inner.MID, "sig": o.Inner.Sig} {
		if cap(v) != len(v) || within(v, o.Inner.Body) {
			t.Errorf("%s shares memory with the plaintext", name)
		}
	}
}

func uintptrOf(b []byte) uintptr { return uintptr(unsafe.Pointer(unsafe.SliceData(b))) }
