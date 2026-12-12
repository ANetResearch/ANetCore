package strictjson

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	v, err := Parse([]byte(` {"a":[1,"x",true,null,{"b":-2.5e3}],"c":"😀"} `))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(v.Keys, ",") != "a,c" || len(v.Get("a").Arr) != 5 || v.Get("a").Arr[4].Get("b").Num != "-2.5e3" || v.Get("c").Str != "\U0001F600" {
		t.Fatalf("%+v", v)
	}
	for _, bad := range []string{
		`{"a":1,"a":1}`, `{"a":{"b":1,"b":2}}`, `"\u0000"`, `{"\u0000":1}`, `"\ud800"`, `"\udc00"`, `"\ud800A"`,
		`"\ud800x"`, "\"\xff\"", `{} {}`, `{}x`, `{`, `[1,]`, `{"a":1,}`, `01`, `+1`, `NaN`, `'a'`, ``,
		strings.Repeat("[", 40) + strings.Repeat("]", 40),
	} {
		if v, err := Parse([]byte(bad)); err == nil {
			t.Errorf("Parse(%q) = %+v", bad, v)
		}
	}
	for _, good := range []string{`"\\ud800"`, `"\"\\u"`, `[]`, `0`, `"😀"`} {
		if _, err := Parse([]byte(good)); err != nil {
			t.Errorf("Parse(%q): %v", good, err)
		}
	}
}

func TestUint(t *testing.T) {
	for in, want := range map[string]uint64{"0": 0, "7": 7, "9007199254740991": MaxSafeInteger} {
		v, _ := Parse([]byte(in))
		if n, err := v.Uint(); err != nil || n != want {
			t.Errorf("Uint(%s) = %d, %v", in, n, err)
		}
	}
	for _, in := range []string{"-1", "1.0", "1e3", "9007199254740992", "18446744073709551616", `"1"`, "-0"} {
		v, err := Parse([]byte(in))
		if err != nil {
			continue
		}
		if n, err := v.Uint(); err == nil {
			t.Errorf("Uint(%s) = %d", in, n)
		}
	}
	var nilv *Value
	if _, err := nilv.Uint(); err == nil {
		t.Error("Uint of nil")
	}
	if _, err := nilv.Text(); err == nil || nilv.Get("x") != nil {
		t.Error("Text or Get of nil")
	}
}

func TestMembers(t *testing.T) {
	v, _ := Parse([]byte(`{"a":1,"b":2}`))
	if err := v.Members([]string{"a"}, []string{"a", "b"}, false); err != nil {
		t.Error(err)
	}
	if err := v.Members([]string{"a"}, []string{"a"}, false); err == nil {
		t.Error("unknown member b accepted")
	}
	if err := v.Members([]string{"a"}, nil, true); err != nil {
		t.Error(err)
	}
	if err := v.Members([]string{"c"}, nil, true); err == nil {
		t.Error("missing member c accepted")
	}
	a, _ := Parse([]byte(`[]`))
	if err := a.Members(nil, nil, true); err == nil {
		t.Error("an array has members")
	}
	if Kind(Object).String() != "object" {
		t.Error("Kind.String")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{`{"a":[1,"x",true,null]}`, `"😀"`, `{"a":1,"a":2}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := Parse(b)
		if err != nil {
			return
		}
		var walk func(*Value)
		walk = func(v *Value) {
			switch v.Kind {
			case String:
				if strings.ContainsRune(v.Str, 0) {
					t.Fatal("kept U+0000")
				}
			case Object:
				if len(v.Keys) != len(v.Obj) {
					t.Fatal("duplicate member kept")
				}
				for _, k := range v.Keys {
					walk(v.Obj[k])
				}
			case Array:
				for _, e := range v.Arr {
					walk(e)
				}
			}
		}
		walk(v)
	})
}
