package fedroster

import (
	"strings"
	"testing"
)

// FuzzParseRoster: whatever ParseRoster keeps satisfies the member rules of §3.4.2.
func FuzzParseRoster(f *testing.F) {
	f.Add([]byte(roster1))
	f.Add([]byte(strings.Replace(roster1, `"next_key":""`, `"next_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","x":[{}]`, 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRoster(b)
		if err != nil {
			return
		}
		if r.Issued > r.Expires || r.Expires-r.Issued > MaxRosterLifetime || len(r.Hubs) < 1 || len(r.Hubs) > MaxRosterHubs {
			t.Fatalf("kept %+v", r)
		}
		seen := map[string]bool{}
		for _, h := range r.Hubs {
			if seen[h.AID] || seen[h.API] || (h.Relay != "" && seen[h.Relay]) {
				t.Fatal("kept a repeated hub")
			}
			seen[h.AID], seen[h.API] = true, true
			if h.Relay != "" {
				seen[h.Relay] = true
			}
			if validAPI(h.API) != nil || (h.Relay != "" && validRosterRelay(h.Relay) != nil) || len(h.Region) > MaxRegionLen ||
				(h.Has(RoleRelay) && h.Relay == "") || (h.QADPort != 0 && h.Relay == "") {
				t.Fatalf("kept hub %+v", h)
			}
		}
	})
}

// FuzzParseRecord: whatever ParseRecord keeps satisfies the record-only rules of §3.4.3.
func FuzzParseRecord(f *testing.F) {
	f.Add([]byte(hubrec1))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRecord(b)
		if err != nil {
			return
		}
		if r.Exp < r.TS || r.Exp-r.TS > MaxRecordLifetime || len(r.Push) < 1 || len(r.Push) > MaxPushURLs ||
			len(r.Tokens) < 1 || len(r.Tokens) > MaxTokenKeys || len(r.Wire) < 1 {
			t.Fatalf("kept %+v", r)
		}
		for _, k := range r.Tokens {
			if len(k.Pub) != TokenKeyLen || (k.KID != r.TS/TokenWeekMillis && k.KID != r.TS/TokenWeekMillis+1) {
				t.Fatalf("kept token key %+v", k)
			}
		}
		if len(r.Tokens) == 2 && r.Tokens[0].KID == r.Tokens[1].KID {
			t.Fatal("kept a repeated kid")
		}
	})
}
