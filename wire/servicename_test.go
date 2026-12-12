package wire_test

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// (rev 5) connectivity v2 3.5.1: the node's service names. "anet-node" names the node of the
// account's ~/.anet and "anet-node-" prefixes the name of any other home with 16 lowercase hex
// digits of SHA-256 over the resolved home path; the systemd unit, launchd label and scheduled
// task are formed from the name. Both are registered strings, so the scan accepts the literals
// of ANet's internal/node.
func TestRegistryNodeServiceNames(t *testing.T) {
	r := reg(t)
	pat := regexp.MustCompile(r.Scan.Pattern)
	notes := map[string]string{}
	for _, s := range r.Strings {
		notes[s.Value] = s.Note
	}
	for _, c := range []struct {
		value string
		note  []string
	}{
		{"anet-node", []string{"~/.anet", "anet-node.service", "org.anet0.anet-node", `\ANet\anet-node`, "standalone node installs no service"}},
		{"anet-node-", []string{"anet-node-<h>", "lowercase hex of the first 8 bytes (16 hex digits) of SHA-256",
			"bytes of the resolved home path", "symbolic links evaluated", "its parent evaluated and the last element joined",
			"anet-node exactly when that path equals the resolved <account home>/.anet",
			"anet-node-<h>.service", "org.anet0.anet-node-<h>", `\ANet\anet-node-<h>`}},
	} {
		if !pat.MatchString(c.value) {
			t.Errorf("%q does not match the scan pattern, so the scan would not check it", c.value)
		}
		if st, where := r.StringStatus(c.value); st != "active" || where != "string (name)" {
			t.Errorf("%q: %s (%s), want an active string of class name", c.value, st, where)
		}
		for _, s := range c.note {
			if !strings.Contains(notes[c.value], s) {
				t.Errorf("%q: the note does not state %q", c.value, s)
			}
		}
	}

	// The documented form, for a home whose resolved path is /srv/anet-b.
	sum := sha256.Sum256([]byte("/srv/anet-b"))
	name := "anet-node-" + hex.EncodeToString(sum[:8])
	if name != "anet-node-098d58c5c0c8f6f1" || !regexp.MustCompile(`^anet-node-[0-9a-f]{16}$`).MatchString(name) {
		t.Errorf("service name of /srv/anet-b: %q", name)
	}
}
