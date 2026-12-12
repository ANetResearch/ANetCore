package wire_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/wire"
)

// statusClaimRe finds an HTTP error status followed by a word, optionally in backticks:
// "426 wire_too_old", "400 `bad_request`".
var statusClaimRe = regexp.MustCompile("(?:^|[^\\w./-])([45][0-9]{2}) `?([a-z][a-z0-9_]*)")

// reasonStatuses maps every reason code that carries an HTTP status, in any namespace, to that
// status, and lists the codes whose namespaces disagree.
func reasonStatuses(r *wire.Registry) (map[string]int, []string) {
	status := map[string]int{}
	where := map[string]string{}
	var bad []string
	for ns, list := range r.Reasons.Namespaces() {
		for _, c := range list {
			if c.Status == 0 {
				continue
			}
			if s, ok := status[c.Code]; ok && s != c.Status {
				bad = append(bad, fmt.Sprintf("reason %q is %d in reasons.%s and %d in reasons.%s", c.Code, c.Status, ns, s, where[c.Code]))
				continue
			}
			status[c.Code], where[c.Code] = c.Status, ns
		}
	}
	return status, bad
}

// statusClaims scans every string of registry JSON b for an error status followed by a reason
// code of status, and returns the claims it found and those that disagree with status.
func statusClaims(t *testing.T, b []byte, status map[string]int) (found map[string]bool, bad []string) {
	t.Helper()
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	found = map[string]bool{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				walk(path+"."+k, e)
			}
		case []any:
			for i, e := range v {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		case string:
			for _, m := range statusClaimRe.FindAllStringSubmatch(v, -1) {
				want, ok := status[m[2]]
				if !ok {
					continue
				}
				found[m[1]+" "+m[2]] = true
				if got, _ := strconv.Atoi(m[1]); got != want {
					bad = append(bad, fmt.Sprintf("%s names %s %s; the reason table fixes %d", path, m[1], m[2], want))
				}
			}
		}
	}
	walk("", doc)
	return found, bad
}

// (rev 5) connectivity v2 3.1.2 and B.4 item 1: a refusal carries the status that the reason
// table fixes for its code, and no route overrides it. The table is consistent across
// namespaces, and no text of the register names a reason code with another status.
func TestRegistryReasonHasOneStatus(t *testing.T) {
	r := reg(t)
	status, bad := reasonStatuses(r)
	for _, b := range bad {
		t.Errorf("%s: a reason code has one status everywhere", b)
	}
	for code, want := range map[string]int{"wire_too_old": 426, "wire_too_new": 400, "bad_request": 400, "not_found": 404} {
		if status[code] != want {
			t.Errorf("reason %q has status %d, want %d", code, status[code], want)
		}
	}
	found, bad := statusClaims(t, wire.RegistryJSON(), status)
	for _, b := range bad {
		t.Error(b)
	}
	for _, c := range []string{"401 ts_stale", "426 wire_too_old", "400 wire_too_new", "400 bad_request"} {
		if !found[c] {
			t.Errorf("the scan does not see the claim %q in the register", c)
		}
	}

	// The checks catch a disagreement: a route text that names another status, and a
	// namespace that gives a code another status.
	mutated := strings.Replace(string(wire.RegistryJSON()), "426 wire_too_old", "400 wire_too_old", 1)
	if _, bad := statusClaims(t, []byte(mutated), status); len(bad) != 1 {
		t.Errorf("a route text that names 400 wire_too_old: %d findings, want 1", len(bad))
	}
	mutated = strings.Replace(string(wire.RegistryJSON()), `{"code": "bad_request", "http": 400}`, `{"code": "bad_request", "http": 422}`, 1)
	if mutated == string(wire.RegistryJSON()) {
		t.Fatal("the c1 entry of bad_request is not where the test expects it")
	}
	m, err := wire.Parse([]byte(mutated))
	if err != nil {
		t.Fatal(err)
	}
	if _, bad := reasonStatuses(m); len(bad) != 1 {
		t.Errorf("bad_request at 400 and 422: %d findings, want 1", len(bad))
	}
}

// (rev 5) connectivity v2 3.1.2, 3.2 and B.4 item 1: the upgrade refusals of the push and watch
// routes. 426 is only wire_too_old; a request that is not an upgrade, or does not offer the
// subprotocol, is 400 bad_request, so that a proxy that strips Upgrade never tells a node to
// update.
func TestRegistryV4UpgradeRefusals(t *testing.T) {
	r := reg(t)
	status, _ := reasonStatuses(r)
	for _, c := range []struct {
		path        string
		want, never []string
	}{
		{"/v4/push", []string{"wire_too_old", "wire_too_new", "bad_request", "rate_limited", "overloaded"}, []string{"identity_headers_not_allowed"}},
		{"/v4/watch", []string{"identity_headers_not_allowed", "wire_too_old", "wire_too_new", "bad_request", "rate_limited", "overloaded"}, nil},
	} {
		e := r.Endpoint("GET", c.path)
		if e == nil {
			t.Fatalf("GET %s is not registered", c.path)
		}
		has := map[string]bool{}
		for _, code := range e.Reasons {
			has[code] = true
		}
		for _, code := range c.want {
			if !has[code] {
				t.Errorf("GET %s: reasons lack %q", c.path, code)
			}
		}
		for _, code := range c.never {
			if has[code] {
				t.Errorf("GET %s: reasons list %q (relayauth headers on the push upgrade are bad_request)", c.path, code)
			}
		}
		if e.Response == nil || e.Response.Raw == "" {
			t.Fatalf("GET %s: no response text", c.path)
		}
		// Every error status in the answer text is followed by the reason it belongs to, and that
		// reason is one the route lists.
		raw := e.Response.Raw
		for _, m := range regexp.MustCompile(`(?:^|[^\w./-])([45][0-9]{2})\b`).FindAllStringSubmatchIndex(raw, -1) {
			n := raw[m[2]:m[3]]
			rest := strings.TrimPrefix(raw[m[3]:], " ")
			code := rest
			if i := strings.IndexFunc(rest, func(c rune) bool { return !(c == '_' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) }); i >= 0 {
				code = rest[:i]
			}
			if !has[code] {
				t.Errorf("GET %s: the answer text names %s without one of the route's reasons (%q)", c.path, n, code)
			} else if strconv.Itoa(status[code]) != n {
				t.Errorf("GET %s: the answer text names %s %s; the reason table fixes %d", c.path, n, code, status[code])
			}
		}
		if !strings.Contains(raw, "426 wire_too_old") || !strings.Contains(raw, "400 bad_request") {
			t.Errorf("GET %s: the answer text does not name 426 wire_too_old and 400 bad_request", c.path)
		}
	}
}

// (rev 5) connectivity v2 3.1.7, 3.1.10, 3.2 and B.4 items 4 and 5: the close codes that ask
// for back-off. On push 4503 always follows bye and 4000 (no back-off) never does; on watch,
// which has no bye, 4503 also ends a watch whose first via_hub answer cannot be given.
func TestRegistryCloseCodesAfterBye(t *testing.T) {
	r := reg(t)
	note := func(ch string, code int) string {
		c := r.Channel(ch)
		if c == nil {
			t.Fatalf("channel %q is not registered", ch)
		}
		for _, cc := range c.Close {
			if cc.Code == code {
				return cc.Note
			}
		}
		t.Errorf("%s: close code %d is not registered", ch, code)
		return ""
	}
	hasBye := func(ch string) bool { return r.Channel(ch).Frame("bye", "hub") != nil }
	if !hasBye("push") || hasBye("watch") {
		t.Fatal("bye is a hub frame of push only")
	}
	for _, c := range []struct {
		ch       string
		code     int
		contains []string
		absent   []string
	}{
		{"push", 4000, []string{"no back-off", "never after bye"}, []string{", after bye"}},
		{"push", 4503, []string{"always after bye", "without a preceding bye is treated as a bye"}, nil},
		{"watch", 4503, []string{"no bye", "via_hub", "no status is sent", "POST /relay/status"}, nil},
	} {
		n := note(c.ch, c.code)
		for _, s := range c.contains {
			if !strings.Contains(n, s) {
				t.Errorf("%s close %d: note %q lacks %q", c.ch, c.code, n, s)
			}
		}
		for _, s := range c.absent {
			if strings.Contains(n, s) {
				t.Errorf("%s close %d: note %q still says %q", c.ch, c.code, n, s)
			}
		}
	}
	for _, code := range []string{"overloaded", "shutdown"} {
		if rc := r.Reason("hub", code); rc == nil || !strings.Contains(rc.Note, "followed by close 4503") {
			t.Errorf("reasons.hub %s: the note does not say that close 4503 follows the bye", code)
		}
	}
}
