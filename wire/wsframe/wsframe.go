// Package wsframe checks the JSON frames of the hub's WebSocket channels (connectivity v2 §3.1.4,
// §3.2, §3.4.6) against their definitions in wire/registry.json (ws_frames).
//
// Decoding is strict (CORE-E7): a frame is one JSON object with a string member t naming a frame
// the sender's direction may send on the channel; an unknown member, a missing required member, a
// wrong type, a number that is not a non-negative integer of at most 2^53-1, a duplicate member,
// U+0000 in a string, invalid UTF-8, base64url that is padded or not canonical, a value outside its
// size bounds or an enum value not listed is a bad frame. The receiver answers err with reason
// bad_frame and closes with 4400. A message above the size limit of its direction is
// ErrTooLarge instead (close 1009).
//
// Validate only decides whether a message is a well-formed frame; a caller that accepts it then
// decodes it into its own types (encoding/json reads a validated frame exactly).
package wsframe

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/internal/strictjson"
	"github.com/ANetResearch/ANetCore/wire"
)

// Errors of Validate.
var (
	// ErrBadFrame: the message is not a frame of the channel (reason bad_frame, close 4400).
	ErrBadFrame = errors.New("wsframe: bad frame")
	// ErrTooLarge: the message is above the size limit of its direction (close 1009).
	ErrTooLarge = errors.New("wsframe: frame above the size limit")
)

var b64 = base64.RawURLEncoding.Strict()

func bad(f string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadFrame, fmt.Sprintf(f, args...))
}

// Validate checks msg, one text message that a sender in direction from ("hub", "node" or "peer",
// as the channel's max_bytes and frames name them) sent on channel ch, and returns its frame type.
func Validate(ch *wire.Channel, from string, msg []byte) (string, error) {
	if ch == nil {
		return "", errors.New("wsframe: no channel")
	}
	limit, ok := ch.MaxBytes[from]
	if !ok {
		return "", fmt.Errorf("wsframe: channel %s has no direction %q", ch.Channel, from)
	}
	if len(msg) > limit {
		return "", fmt.Errorf("%w: %d bytes, the limit from %s on %s is %d", ErrTooLarge, len(msg), from, ch.Channel, limit)
	}
	v, err := strictjson.Parse(msg)
	if err != nil {
		return "", bad("%v", err)
	}
	if v.Kind != strictjson.Object {
		return "", bad("not a JSON object")
	}
	t, err := v.Get("t").Text()
	if err != nil {
		return "", bad("member t missing or not a string")
	}
	fr := ch.Frame(t, from)
	if fr == nil {
		return "", bad("%s does not send frame %q on %s", from, t, ch.Channel)
	}
	if err := checkObject(v, fr.Fields, []string{"t"}, nil, ch); err != nil {
		return "", bad("%s: %v", t, err)
	}
	if len(fr.OneOf) > 0 {
		n := 0
		for _, m := range fr.OneOf {
			if v.Get(m) != nil {
				n++
			}
		}
		if n != 1 {
			return "", bad("%s: exactly one of %s", t, strings.Join(fr.OneOf, ", "))
		}
	}
	return t, nil
}

// ValidateNamed is Validate for the channel of that name in the embedded registry.
func ValidateNamed(channel, from string, msg []byte) (string, error) {
	ch := wire.MustLoad().Channel(channel)
	if ch == nil {
		return "", fmt.Errorf("wsframe: no channel %q", channel)
	}
	return Validate(ch, from, msg)
}

// checkObject checks the members of an object: every member is one of fields (or of extra), every
// required field is present, each value has its type, and members named in together are present
// together or not at all.
func checkObject(v *strictjson.Value, fields []*wire.Field, extra, together []string, ch *wire.Channel) error {
	var required, allowed []string
	allowed = append(allowed, extra...)
	for _, f := range fields {
		allowed = append(allowed, f.Name)
		if f.Req == "must" {
			required = append(required, f.Name)
		}
	}
	if err := v.Members(required, allowed, false); err != nil {
		return err
	}
	for _, f := range fields {
		if m := v.Get(f.Name); m != nil {
			if err := checkValue(m, f, ch); err != nil {
				return fmt.Errorf("%s: %w", f.Name, err)
			}
		}
	}
	if len(together) > 0 {
		n := 0
		for _, name := range together {
			if v.Get(name) != nil {
				n++
			}
		}
		if n != 0 && n != len(together) {
			return fmt.Errorf("%s: present together or not at all", strings.Join(together, " and "))
		}
	}
	return nil
}

func checkValue(v *strictjson.Value, f *wire.Field, ch *wire.Channel) error {
	switch f.Type {
	case "uint":
		n, err := v.Uint()
		if err != nil {
			return err
		}
		if len(f.Values) > 0 && !contains(f.Values, strconv.FormatUint(n, 10)) {
			return fmt.Errorf("%d is not one of %s", n, strings.Join(f.Values, ", "))
		}
	case "bool":
		if v.Kind != strictjson.Bool {
			return errors.New("not a boolean")
		}
	case "string":
		s, err := v.Text()
		if err != nil {
			return err
		}
		if f.Max > 0 && len(s) > f.Max {
			return fmt.Errorf("%d bytes, at most %d", len(s), f.Max)
		}
	case "aid":
		s, err := v.Text()
		if err != nil {
			return err
		}
		if !identity.ValidAID(s) {
			return errors.New("not an AID")
		}
	case "b64url":
		return checkB64(v, f.Size, f.Max)
	case "enum":
		s, err := v.Text()
		if err != nil {
			return err
		}
		if !contains(f.Values, s) {
			return fmt.Errorf("%q is not one of %s", s, strings.Join(f.Values, ", "))
		}
	case "reason":
		s, err := v.Text()
		if err != nil {
			return err
		}
		if !contains(ch.Reasons, s) {
			return fmt.Errorf("%q is not a reason of channel %s", s, ch.Channel)
		}
	case "array":
		if v.Kind != strictjson.Array {
			return errors.New("not an array")
		}
		if len(v.Arr) < f.Min || (f.Max > 0 && len(v.Arr) > f.Max) {
			return fmt.Errorf("%d items, want %d to %d", len(v.Arr), f.Min, f.Max)
		}
		for i, it := range v.Arr {
			var err error
			switch {
			case len(f.Fields) > 0:
				err = checkObject(it, f.Fields, nil, f.Together, ch)
			case f.Of != "":
				err = checkScalar(it, f.Of, ch)
			default:
				err = errors.New("the registry gives no item type")
			}
			if err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
		}
	default:
		return fmt.Errorf("the registry type %q is not one a frame member may have", f.Type)
	}
	return nil
}

// checkScalar checks an array item of type of: uint, aid, string, or b64url<N>.
func checkScalar(v *strictjson.Value, of string, ch *wire.Channel) error {
	if n, ok := strings.CutPrefix(of, "b64url"); ok && n != "" {
		size, err := strconv.Atoi(n)
		if err != nil || size <= 0 {
			return fmt.Errorf("the registry item type %q is not b64url<N>", of)
		}
		return checkB64(v, size, 0)
	}
	return checkValue(v, &wire.Field{Type: of}, ch)
}

// checkB64 checks strict unpadded base64url (CORE-E5): canonical, of exactly size bytes when size
// is set, of at most max bytes when max is set.
func checkB64(v *strictjson.Value, size, max int) error {
	s, err := v.Text()
	if err != nil {
		return err
	}
	b, err := b64.DecodeString(s)
	// The decoder skips CR and LF even in strict mode; only the canonical text is accepted.
	if err != nil || b64.EncodeToString(b) != s {
		return errors.New("not strict unpadded base64url")
	}
	switch {
	case size > 0 && len(b) != size:
		return fmt.Errorf("%d bytes, want %d", len(b), size)
	case max > 0 && len(b) > max:
		return fmt.Errorf("%d bytes, at most %d", len(b), max)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
