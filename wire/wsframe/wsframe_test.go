package wsframe

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/wire"
)

// examplesPath is the golden file of frame examples (connectivity v2 Appendix A, "Frames without
// cryptography").
const examplesPath = "../../golden/testdata/ws-frames-v4.json"

type example struct {
	Why      string `json:"why"`
	Frame    string `json:"frame"`
	FrameHex string `json:"frame_hex"`
}

func (e *example) bytes(t *testing.T) []byte {
	t.Helper()
	if e.FrameHex != "" {
		b, err := hex.DecodeString(e.FrameHex)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return []byte(e.Frame)
}

type examples struct {
	Format   string `json:"format"`
	About    string `json:"about"`
	Channels []struct {
		Channel string `json:"channel"`
		Frames  []struct {
			T       string    `json:"t"`
			From    string    `json:"from"`
			Valid   []string  `json:"valid"`
			Invalid []example `json:"invalid"`
		} `json:"frames"`
		Reasons []struct {
			Reason  string `json:"reason"`
			From    string `json:"from"`
			Valid   string `json:"valid"`
			Invalid string `json:"invalid"`
			Why     string `json:"why"`
		} `json:"reasons"`
		Strict *struct {
			From    string    `json:"from"`
			Invalid []example `json:"invalid"`
		} `json:"strict"`
	} `json:"channels"`
}

func loadExamples(t *testing.T) *examples {
	t.Helper()
	b, err := os.ReadFile(examplesPath)
	if err != nil {
		t.Fatal(err)
	}
	var ex examples
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ex); err != nil {
		t.Fatal(err)
	}
	if ex.Format != "anet-ws-frames/1" {
		t.Fatalf("format %q", ex.Format)
	}
	return &ex
}

// TestGoldenFrames checks every example of ws-frames-v4.json against the registry, and that the
// file has a valid and an invalid example of every frame type each direction sends and of every
// reason each channel carries.
func TestGoldenFrames(t *testing.T) {
	reg := wire.MustLoad()
	ex := loadExamples(t)
	seen := map[string]bool{}
	for _, c := range ex.Channels {
		ch := reg.Channel(c.Channel)
		if ch == nil {
			t.Fatalf("channel %s is not in the registry", c.Channel)
		}
		seen[c.Channel] = true
		covered := map[string]bool{}
		for _, f := range c.Frames {
			if ch.Frame(f.T, f.From) == nil {
				t.Errorf("%s: %s does not send %s", c.Channel, f.From, f.T)
			}
			if len(f.Valid) == 0 || len(f.Invalid) == 0 {
				t.Errorf("%s %s from %s: needs a valid and an invalid example", c.Channel, f.T, f.From)
			}
			covered[f.T+"/"+f.From] = true
			for _, v := range f.Valid {
				if got, err := Validate(ch, f.From, []byte(v)); err != nil || got != f.T {
					t.Errorf("%s %s: valid example refused (%q, %v): %s", c.Channel, f.T, got, err, v)
				}
			}
			for _, iv := range f.Invalid {
				if _, err := Validate(ch, f.From, iv.bytes(t)); !errors.Is(err, ErrBadFrame) {
					t.Errorf("%s %s, %s: got %v: %s", c.Channel, f.T, iv.Why, err, iv.Frame)
				}
			}
		}
		for _, fr := range ch.Frames {
			dirs := []string{fr.Dir}
			if fr.Dir == "both" {
				dirs = nil
				for d := range ch.MaxBytes {
					dirs = append(dirs, d)
				}
			}
			for _, d := range dirs {
				if !covered[fr.T+"/"+d] {
					t.Errorf("%s: no examples of %s from %s", c.Channel, fr.T, d)
				}
			}
		}
		reasons := map[string]bool{}
		for _, r := range c.Reasons {
			reasons[r.Reason] = true
			if got, err := Validate(ch, r.From, []byte(r.Valid)); err != nil {
				t.Errorf("%s reason %s: valid example refused (%q, %v)", c.Channel, r.Reason, got, err)
			} else if !strings.Contains(r.Valid, `"reason":"`+r.Reason+`"`) {
				t.Errorf("%s reason %s: the valid example does not carry it", c.Channel, r.Reason)
			}
			if _, err := Validate(ch, r.From, []byte(r.Invalid)); !errors.Is(err, ErrBadFrame) {
				t.Errorf("%s reason %s, %s: got %v", c.Channel, r.Reason, r.Why, err)
			}
		}
		for _, r := range ch.Reasons {
			if !reasons[r] {
				t.Errorf("%s: no examples of reason %s", c.Channel, r)
			}
		}
		if len(reasons) != len(ch.Reasons) {
			t.Errorf("%s: the file has examples of %d reasons, the registry lists %d", c.Channel, len(reasons), len(ch.Reasons))
		}
		if c.Strict != nil {
			for _, iv := range c.Strict.Invalid {
				if _, err := Validate(ch, c.Strict.From, iv.bytes(t)); !errors.Is(err, ErrBadFrame) {
					t.Errorf("%s strict, %s: got %v", c.Channel, iv.Why, err)
				}
			}
		}
	}
	for _, ch := range reg.WSFrames {
		if !seen[ch.Channel] {
			t.Errorf("channel %s has no examples", ch.Channel)
		}
	}
}

// TestStrictKinds: the push channel's strict list holds one example of every failure 3.1.4 names.
func TestStrictKinds(t *testing.T) {
	ex := loadExamples(t)
	var whys []string
	for _, c := range ex.Channels {
		if c.Strict != nil {
			for _, iv := range c.Strict.Invalid {
				whys = append(whys, iv.Why)
			}
		}
	}
	all := strings.Join(whys, "; ")
	for _, kind := range []string{"unknown member", "duplicate member", "U+0000", "exponent", "fraction", "negative",
		"above 2^53-1", "padded base64url", "not canonical", "invalid UTF-8", "data after", "t missing"} {
		if !strings.Contains(all, kind) {
			t.Errorf("no strict example of %q", kind)
		}
	}
}

func TestSizeLimits(t *testing.T) {
	reg := wire.MustLoad()
	push := reg.Channel("push")
	// A node may send 1 MiB on push; one byte more closes with 1009, not as a bad frame.
	pad := func(n int) []byte {
		b := []byte(`{"t":"unsub","aid":"bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"}`)
		return append(b, bytes.Repeat([]byte(" "), n-len(b))...)
	}
	if _, err := Validate(push, "node", pad(push.MaxBytes["node"])); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := Validate(push, "node", pad(push.MaxBytes["node"]+1)); !errors.Is(err, ErrTooLarge) || errors.Is(err, ErrBadFrame) {
		t.Fatalf("above the limit: %v", err)
	}
	if _, err := Validate(push, "peer", pad(200)); err == nil || errors.Is(err, ErrBadFrame) {
		t.Fatalf("a direction the channel does not have: %v", err)
	}
	if _, err := Validate(nil, "node", pad(200)); err == nil {
		t.Fatal("nil channel accepted")
	}
	if _, err := ValidateNamed("p2p", "node", pad(200)); err == nil {
		t.Fatal("unknown channel accepted")
	}
	if got, err := ValidateNamed("push", "node", pad(200)); err != nil || got != "unsub" {
		t.Fatalf("ValidateNamed: %q %v", got, err)
	}
}

// TestRegistryTypes: every member type the registry gives a frame is one Validate knows, so a
// registry change cannot silently make a frame impossible to accept.
func TestRegistryTypes(t *testing.T) {
	known := map[string]bool{"uint": true, "bool": true, "string": true, "aid": true, "b64url": true, "enum": true, "reason": true, "array": true}
	var walk func(where string, fs []*wire.Field)
	walk = func(where string, fs []*wire.Field) {
		for _, f := range fs {
			if !known[f.Type] {
				t.Errorf("%s.%s: type %q", where, f.Name, f.Type)
			}
			if f.Type == "array" && len(f.Fields) == 0 && f.Of == "" {
				t.Errorf("%s.%s: an array with no item type", where, f.Name)
			}
			walk(where+"."+f.Name, f.Fields)
		}
	}
	for _, ch := range wire.MustLoad().WSFrames {
		for _, fr := range ch.Frames {
			walk(ch.Channel+"."+fr.T, fr.Fields)
		}
	}
}

// FuzzValidate: Validate never panics; a frame it accepts is a JSON object whose t it returns,
// and the same bytes are accepted again.
func FuzzValidate(f *testing.F) {
	ex := &examples{}
	if b, err := os.ReadFile(examplesPath); err == nil {
		_ = json.Unmarshal(b, ex)
	}
	for _, c := range ex.Channels {
		for _, fr := range c.Frames {
			for _, v := range fr.Valid {
				f.Add(c.Channel, fr.From, []byte(v))
			}
			for _, iv := range fr.Invalid {
				f.Add(c.Channel, fr.From, []byte(iv.Frame))
			}
		}
	}
	reg := wire.MustLoad()
	f.Fuzz(func(t *testing.T, channel, from string, msg []byte) {
		ch := reg.Channel(channel)
		if ch == nil {
			return
		}
		got, err := Validate(ch, from, msg)
		if err != nil {
			if got != "" {
				t.Fatal("a refusal returned a frame type")
			}
			return
		}
		var m map[string]any
		if json.Unmarshal(msg, &m) != nil || m["t"] != got {
			t.Fatalf("accepted %q as %q", msg, got)
		}
		if again, err := Validate(ch, from, msg); err != nil || again != got {
			t.Fatalf("not stable: %v", err)
		}
	})
}
