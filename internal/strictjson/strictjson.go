// Package strictjson parses JSON documents for the decoders that must refuse what a lenient parser
// would repair (CORE-E7): invalid UTF-8, a lone surrogate escape, a duplicate member name, U+0000
// in a string, a value followed by anything but whitespace. It keeps the parsed tree with member
// order and the literal of every number, so a caller can apply exact type rules (Uint).
//
// The signed federation documents (roster, hub record) are verified over their exact bytes; this
// package only decides whether those bytes are a document the verifier may read.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind is the JSON type of a Value.
type Kind int

// The JSON types.
const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

func (k Kind) String() string {
	return [...]string{"null", "bool", "number", "string", "array", "object"}[k]
}

// MaxSafeInteger is 2^53-1, the largest integer every JSON implementation reads exactly.
const MaxSafeInteger = 1<<53 - 1

// maxDepth bounds nesting.
const maxDepth = 32

// Value is one parsed JSON value.
type Value struct {
	Kind Kind
	Bool bool
	Num  string // the number's literal, for Number
	Str  string // for String
	Arr  []*Value
	Obj  map[string]*Value
	Keys []string // member names in document order, for Object
}

// Parse parses exactly one JSON value, optionally surrounded by whitespace.
func Parse(b []byte) (*Value, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("strictjson: not valid UTF-8")
	}
	if err := checkSurrogates(b); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := parseValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("strictjson: data after the value")
	}
	return v, nil
}

func parseValue(d *json.Decoder, depth int) (*Value, error) {
	if depth > maxDepth {
		return nil, errors.New("strictjson: nested too deep")
	}
	tok, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("strictjson: %w", err)
	}
	switch t := tok.(type) {
	case nil:
		return &Value{Kind: Null}, nil
	case bool:
		return &Value{Kind: Bool, Bool: t}, nil
	case json.Number:
		return &Value{Kind: Number, Num: string(t)}, nil
	case string:
		if strings.IndexByte(t, 0) >= 0 {
			return nil, errors.New("strictjson: U+0000 in a string")
		}
		return &Value{Kind: String, Str: t}, nil
	case json.Delim:
		switch t {
		case '[':
			v := &Value{Kind: Array, Arr: []*Value{}}
			for d.More() {
				e, err := parseValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				v.Arr = append(v.Arr, e)
			}
			if _, err := d.Token(); err != nil {
				return nil, fmt.Errorf("strictjson: %w", err)
			}
			return v, nil
		case '{':
			v := &Value{Kind: Object, Obj: map[string]*Value{}}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, fmt.Errorf("strictjson: %w", err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("strictjson: member name is not a string")
				}
				if strings.IndexByte(k, 0) >= 0 {
					return nil, errors.New("strictjson: U+0000 in a member name")
				}
				if _, dup := v.Obj[k]; dup {
					return nil, fmt.Errorf("strictjson: duplicate member %q", k)
				}
				e, err := parseValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				v.Obj[k] = e
				v.Keys = append(v.Keys, k)
			}
			if _, err := d.Token(); err != nil {
				return nil, fmt.Errorf("strictjson: %w", err)
			}
			return v, nil
		}
	}
	return nil, fmt.Errorf("strictjson: unexpected token %v", tok)
}

// checkSurrogates refuses a \u escape of a lone surrogate, which encoding/json would replace by
// U+FFFD (two different documents would then read alike).
func checkSurrogates(b []byte) error {
	in := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !in {
			if c == '"' {
				in = true
			}
			continue
		}
		switch c {
		case '"':
			in = false
		case '\\':
			if i+1 >= len(b) {
				return nil // the decoder reports the syntax error
			}
			if b[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(b, i+2)
			if !ok {
				return nil
			}
			i += 5
			switch {
			case r >= 0xdc00 && r <= 0xdfff:
				return errors.New("strictjson: lone low surrogate escape")
			case r >= 0xd800 && r <= 0xdbff:
				if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
					return errors.New("strictjson: lone high surrogate escape")
				}
				lo, ok := hex4(b, i+3)
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return errors.New("strictjson: lone high surrogate escape")
				}
				i += 6
			}
		}
	}
	return nil
}

func hex4(b []byte, at int) (rune, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[at:at+4]), 16, 32)
	return rune(n), err == nil
}

// Uint returns the value of a Number that is a non-negative integer written without fraction,
// exponent or sign, at most MaxSafeInteger.
func (v *Value) Uint() (uint64, error) {
	if v == nil || v.Kind != Number {
		return 0, errors.New("strictjson: not a number")
	}
	for i := 0; i < len(v.Num); i++ {
		if v.Num[i] < '0' || v.Num[i] > '9' {
			return 0, fmt.Errorf("strictjson: %s is not a non-negative integer", v.Num)
		}
	}
	n, err := strconv.ParseUint(v.Num, 10, 64)
	if err != nil || n > MaxSafeInteger {
		return 0, fmt.Errorf("strictjson: %s is above 2^53-1", v.Num)
	}
	return n, nil
}

// Members checks that v is an object whose member names are all in allowed (when unknownOK is
// false) and that every name in required is present.
func (v *Value) Members(required, allowed []string, unknownOK bool) error {
	if v == nil || v.Kind != Object {
		return errors.New("strictjson: not an object")
	}
	for _, r := range required {
		if _, ok := v.Obj[r]; !ok {
			return fmt.Errorf("strictjson: member %q missing", r)
		}
	}
	if unknownOK {
		return nil
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for _, k := range v.Keys {
		if !ok[k] {
			return fmt.Errorf("strictjson: unknown member %q", k)
		}
	}
	return nil
}

// Get returns member name of an object, or nil.
func (v *Value) Get(name string) *Value {
	if v == nil || v.Kind != Object {
		return nil
	}
	return v.Obj[name]
}

// Text returns a String's value.
func (v *Value) Text() (string, error) {
	if v == nil || v.Kind != String {
		return "", errors.New("strictjson: not a string")
	}
	return v.Str, nil
}
