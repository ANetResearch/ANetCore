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
		_, has := m[uint64(k.N)]
		if !has && k.Req == "must" {
			return fmt.Errorf("%s: required key %d (%s) missing", name, k.N, k.Name)
		}
		// "together with key N: both or neither"
		var other int
		if _, err := fmt.Sscanf(k.Cond, "together with key %d", &other); err == nil {
			if _, has2 := m[uint64(other)]; has != has2 {
				return fmt.Errorf("%s: key %d (%s) without key %d", name, k.N, k.Name, other)
			}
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
		{"PeerTokenPlanFile", "<home>/node/tokenplan.cbor, 0600", []key{{1, "v", "uint", 0, "must"}, {2, "plans", "[<PeerTokenPlan>]", 0, "must"}}},
		{"PeerTokenPlan", "", []key{{1, "hub", "tstr", 0, "must"}, {2, "issued_kid", "uint", 0, "must"}, {3, "planned_kid", "uint", 0, "must"},
			{4, "issue_at", "uint", 0, "must"}, {5, "redeem_after", "uint", 0, "must"}, {6, "readmit", "uint", 0, "cond"}, {7, "readmit_exp", "uint", 0, "cond"}}},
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
	const kid = at / 604800000
	plans := admits // the same outer form: {1: v = 1, 2: [entry, ...]}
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
		{"empty token plan", "PeerTokenPlanFile", plans(), true},
		{"a plan without readmit", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid + 1, 4: at, 5: uint64(0)}), true},
		{"a plan with readmit", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid, 4: at, 5: at + 1800000, 6: exp - 2*86400000, 7: exp}), true},
		{"a plan with readmit only", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid, 4: at, 5: at, 6: exp}), false},
		{"a plan with readmit_exp only", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid, 4: at, 5: at, 7: exp}), false},
		{"a plan without redeem_after", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid, 4: at}), false},
		{"a plan with key 8", "PeerTokenPlanFile", plans(map[uint64]any{1: hub, 2: kid, 3: kid, 4: at, 5: at, 8: uint64(0)}), false},
		{"a plan with an empty hub", "PeerTokenPlanFile", plans(map[uint64]any{1: "", 2: kid, 3: kid, 4: at, 5: at}), false},
		{"a token plan with key 3", "PeerTokenPlanFile", enc(map[uint64]any{1: uint64(1), 2: []map[uint64]any{}, 3: uint64(2)}), false},
	} {
		err := checkClosed(r, c.object, c.b)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok = %v", c.name, err, c.ok)
		}
	}
}

// SR-5 (connectivity v2 4.3.2, rev 5): the node's peer files hold nothing that links a hosted
// identity to the endpoint or marks which identity signed for a week's tokens. The only AIDs are
// those of hubs, and the token plan holds no endpoint ID.
func TestRegistryNodePeerFilesSR5(t *testing.T) {
	r := reg(t)
	for _, name := range []string{"PeerPath", "PeerAdmission", "PeerTokenPlan"} {
		o := r.Object(name)
		if o == nil {
			t.Fatalf("object %s is not registered", name)
		}
		for _, k := range o.Keys {
			for _, w := range []string{"aid", "identity", "signer", "sig", "token", "nonce", "out"} {
				if k.Name == w || strings.HasPrefix(k.Name, w+"_") {
					t.Errorf("%s key %d is named %q", name, k.N, k.Name)
				}
			}
			if k.Type == "tstr" && (k.Name != "hub" || !strings.HasPrefix(k.Note, "AID of the relay hub")) {
				t.Errorf("%s key %d (%s): a text value other than the relay hub's AID", name, k.N, k.Name)
			}
		}
	}
	plan := r.Object("PeerTokenPlan")
	for _, k := range plan.Keys {
		if k.Type != "uint" && k.Name != "hub" {
			t.Errorf("PeerTokenPlan key %d (%s, %s): the plan holds only the hub and times", k.N, k.Name, k.Type)
		}
	}
	if f := r.Object("PeerTokenPlanFile"); f == nil || !strings.Contains(f.Desc, "no AID of a hosted identity, no endpoint ID, no token and no mark of which identity signed") {
		t.Error("PeerTokenPlanFile: the description does not state what the file never holds (SR-5)")
	} else if !strings.Contains(f.Desc, "No past time is kept") || !strings.Contains(f.Desc, "never the time of a past signed issuance request") {
		t.Error("PeerTokenPlanFile: the description does not state that no past time is kept (SR-5, rev 5)")
	}
	// (rev 5) the clearing rule on each time of the plan
	for n, want := range map[int]string{
		4: "written as 0 once the issuance of planned_kid has been made or refused",
		5: "written as 0 once it has passed",
		6: "omitted, with key 7, once that re-admission has been made",
		7: "omitted, with key 6, once that re-admission has been made",
	} {
		if k := plan.Key(n); k == nil || !strings.Contains(k.Note, want) {
			t.Errorf("PeerTokenPlan key %d: the note does not state %q", n, want)
		}
	}
}
