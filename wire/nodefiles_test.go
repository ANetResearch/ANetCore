package wire_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/ANetResearch/ANetCore/wire"
)

// checkClosed checks the CoreDet bytes b against registry object name: a map whose keys are all
// active keys of the object, with every required key present and each value of its registered
// type and size; an array of <X> is checked item by item against object X.
func checkClosed(r *wire.Registry, name string, b []byte) error {
	o := r.Object(name)
	if o == nil {
		return fmt.Errorf("object %s is not registered", name)
	}
	var m map[uint64]cbor.RawMessage
	if err := coredet.UnmarshalStrict(b, &m); err != nil || m == nil {
		return fmt.Errorf("%s: not a CoreDet map: %v", name, err)
	}
	for _, k := range o.ActiveKeys() {
		if _, ok := m[uint64(k.N)]; !ok && k.Req == "must" {
			return fmt.Errorf("%s: required key %d (%s) missing", name, k.N, k.Name)
		}
	}
	for n, raw := range m {
		k := o.Key(int(n))
		if k == nil || k.Status != wire.StatusActive {
			return fmt.Errorf("%s: key %d is outside the closed key space", name, n)
		}
		switch {
		case k.Type == "uint":
			var v uint64
			if err := coredet.UnmarshalStrict(raw, &v); err != nil {
				return fmt.Errorf("%s.%s: not a uint", name, k.Name)
			}
		case k.Type == "tstr":
			var v string
			if err := coredet.UnmarshalStrict(raw, &v); err != nil || v == "" {
				return fmt.Errorf("%s.%s: not a non-empty tstr", name, k.Name)
			}
		case k.Type == "bstr":
			var v []byte
			if err := coredet.UnmarshalStrict(raw, &v); err != nil {
				return fmt.Errorf("%s.%s: not a bstr", name, k.Name)
			}
			if k.Size != 0 && len(v) != k.Size {
				return fmt.Errorf("%s.%s: %d bytes, want %d", name, k.Name, len(v), k.Size)
			}
		case strings.HasPrefix(k.Type, "[<") && strings.HasSuffix(k.Type, ">]"):
			var items []cbor.RawMessage
			if err := coredet.UnmarshalStrict(raw, &items); err != nil {
				return fmt.Errorf("%s.%s: not an array", name, k.Name)
			}
			for i, it := range items {
				if err := checkClosed(r, k.Type[2:len(k.Type)-2], it); err != nil {
					return fmt.Errorf("%s.%s[%d]: %w", name, k.Name, i, err)
				}
			}
		default:
			return fmt.Errorf("%s.%s: type %q not handled by this check", name, k.Name, k.Type)
		}
	}
	return nil
}

// The node's peer files paths.cbor (connectivity v2 4.4.2 step 5) and admit.cbor (4.3.2): closed,
// versioned, integer-keyed maps of local entries, owned by CORE like peer.key and tokens.cbor.
func TestRegistryNodePeerFiles(t *testing.T) {
	r := reg(t)
	type key struct {
		n         int
		name, typ string
		size      int
		req       string
	}
	for _, c := range []struct {
		object, path string
		keys         []key
	}{
		{"PeerPathFile", "<home>/node/paths.cbor, 0600", []key{{1, "v", "uint", 0, "must"}, {2, "paths", "[<PeerPath>]", 0, "must"}}},
		{"PeerPath", "", []key{{1, "endpoint", "bstr", 32, "must"}, {2, "addr", "bstr", 0, "must"}, {3, "at", "uint", 0, "must"}, {4, "rtt_ms", "uint", 0, "may"}}},
		{"PeerAdmitFile", "<home>/node/admit.cbor, 0600", []key{{1, "v", "uint", 0, "must"}, {2, "admissions", "[<PeerAdmission>]", 0, "must"}}},
		{"PeerAdmission", "", []key{{1, "hub", "tstr", 0, "must"}, {2, "endpoint", "bstr", 32, "must"}, {3, "exp", "uint", 0, "must"}, {4, "ts", "uint", 0, "must"}}},
	} {
		o := r.Object(c.object)
		if o == nil {
			t.Errorf("object %s is not registered", c.object)
			continue
		}
		if o.Group != "local" || o.Class != "plain" || o.Keyspace != "closed" || o.Owner != "CORE" {
			t.Errorf("%s: group %q, class %q, key space %q, owner %q; want local, plain, closed, CORE", c.object, o.Group, o.Class, o.Keyspace, o.Owner)
		}
		if c.path != "" && !strings.HasPrefix(o.Desc, c.path) {
			t.Errorf("%s: the description does not start with %q", c.object, c.path)
		}
		var got []key
		for _, k := range o.Keys {
			got = append(got, key{k.N, k.Name, k.Type, k.Size, k.Req})
		}
		if fmt.Sprint(got) != fmt.Sprint(c.keys) {
			t.Errorf("%s: keys %v, want %v", c.object, got, c.keys)
		}
	}

	// The bytes ANet's internal/peerlink writes (D3) are the registered form.
	ep1, ep2 := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	v4 := []byte{192, 0, 2, 7, 0x1f, 0x90}                                                       // 192.0.2.7:8080
	v6 := append([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 0x1f, 0x90) // [2001:db8::1]:8080
	enc := func(v any) []byte {
		b, err := coredet.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	paths := func(entries ...map[uint64]any) []byte {
		if entries == nil {
			entries = []map[uint64]any{}
		}
		return enc(map[uint64]any{1: uint64(1), 2: entries})
	}
	admits := func(entries ...map[uint64]any) []byte {
		if entries == nil {
			entries = []map[uint64]any{}
		}
		return enc(map[uint64]any{1: uint64(1), 2: entries})
	}
	const at, exp, ts = uint64(1767229200000), uint64(1767834000000), uint64(1767229212345)
	hub := "bafyreihub0000000000000000000000000000000000000000000000000"
	for _, c := range []struct {
		name, object string
		b            []byte
		ok           bool
	}{
		{"empty path cache", "PeerPathFile", paths(), true},
		{"two paths", "PeerPathFile", paths(map[uint64]any{1: ep1, 2: v4, 3: at, 4: uint64(42)}, map[uint64]any{1: ep2, 2: v6, 3: at, 4: uint64(7)}), true},
		{"a path without rtt_ms", "PeerPathFile", paths(map[uint64]any{1: ep1, 2: v4, 3: at}), true},
		{"a path without at", "PeerPathFile", paths(map[uint64]any{1: ep1, 2: v4}), false},
		{"a path with key 5", "PeerPathFile", paths(map[uint64]any{1: ep1, 2: v4, 3: at, 4: uint64(1), 5: uint64(0)}), false},
		{"a 31-byte endpoint", "PeerPathFile", paths(map[uint64]any{1: ep1[:31], 2: v4, 3: at}), false},
		{"a path cache without v", "PeerPathFile", enc(map[uint64]any{2: []map[uint64]any{}}), false},
		{"a path cache with key 3", "PeerPathFile", enc(map[uint64]any{1: uint64(1), 2: []map[uint64]any{}, 3: uint64(0)}), false},
		{"empty admissions", "PeerAdmitFile", admits(), true},
		{"one admission", "PeerAdmitFile", admits(map[uint64]any{1: hub, 2: ep1, 3: exp, 4: ts}), true},
		{"an admission without ts", "PeerAdmitFile", admits(map[uint64]any{1: hub, 2: ep1, 3: exp}), false},
		{"an admission with an empty hub", "PeerAdmitFile", admits(map[uint64]any{1: "", 2: ep1, 3: exp, 4: ts}), false},
		{"an admission with key 5", "PeerAdmitFile", admits(map[uint64]any{1: hub, 2: ep1, 3: exp, 4: ts, 5: uint64(0)}), false},
		{"an admission with a text exp", "PeerAdmitFile", admits(map[uint64]any{1: hub, 2: ep1, 3: "x", 4: ts}), false},
	} {
		err := checkClosed(r, c.object, c.b)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok = %v", c.name, err, c.ok)
		}
	}
}
