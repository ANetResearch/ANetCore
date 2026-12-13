package wire_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/wire"
)

// hubTables returns the hub tables the storage section declares, by name, with the column
// text that declares each: a table entry of its own, or an entry "name(columns...)" of the hub
// table "other". It also returns the hub backup's never list.
func hubTables(t *testing.T, r *wire.Registry) (tables map[string]string, never map[string]bool) {
	t.Helper()
	tables, never = map[string]string{}, map[string]bool{}
	for _, tb := range r.Storage {
		if tb.Where != "hub" {
			continue
		}
		switch tb.Table {
		case "backup":
			for _, n := range tb.Never {
				never[n] = true
			}
		case "other":
			for _, c := range tb.Columns {
				if i := strings.IndexByte(c, '('); i > 0 {
					tables[c[:i]] = c
				}
			}
		default:
			tables[tb.Table] = strings.Join(tb.Columns, "; ")
		}
	}
	return tables, never
}

// mailTablesBackedUp counts the hub's relay_ tables and returns those a backup would carry.
func mailTablesBackedUp(t *testing.T, r *wire.Registry) (relay int, backedUp []string) {
	t.Helper()
	tables, never := hubTables(t, r)
	for name := range tables {
		if strings.HasPrefix(name, "relay_") {
			relay++
			if !never[name] {
				backedUp = append(backedUp, name)
			}
		}
	}
	sort.Strings(backedUp)
	return relay, backedUp
}

// (rev 5) connectivity v2 3.2 and H1 review M-3: the watching hub keeps custody of a peer's dack
// for a via_hub row in relay_dack_via, keyed by handle and peer hub, kept at most DAckTTL, bounded
// per peer hub apart from relay_dack, never in a backup. Mail state (every relay_ table) is never
// in a backup.
func TestRegistryHubStorageDAckVia(t *testing.T) {
	r := reg(t)
	tables, _ := hubTables(t, r)
	if got, want := tables["relay_dack_via"], "relay_dack_via(handle, via_hub, dack, exp) PK(handle, via_hub)"; got != want {
		t.Errorf("hub table relay_dack_via: %q, want %q", got, want)
	}
	var other *wire.Table
	for _, tb := range r.Storage {
		if tb.Where == "hub" && tb.Table == "other" {
			other = tb
		}
	}
	if other == nil {
		t.Fatal("no hub table \"other\"")
	}
	for _, s := range []string{
		"only for an item whose (rid, handle) that watch connection asked about",
		"exp = now + DAckTTL (7 days)", "insert only",
		"got, or a later POST /relay/status that answers the item done, cuts it to DAckFetchedTTL (10 minutes)",
		"names that via_hub", "never by a local query",
		"separate from relay_dack and not counted against MaxDAckRows",
		"quota of 100,000 rows", "only that peer's oldest rows (lowest exp first) are evicted",
		"counter dack_via_evicted for that peer hub", "never with a handle",
		"no rid, no address",
	} {
		if !strings.Contains(other.Note, s) {
			t.Errorf("the hub storage note does not state %q for relay_dack_via", s)
		}
	}
	// (rev 5) Bounds: the copies have their own bound per peer hub, not relay_dack's.
	for _, s := range []string{"counted with relay_dack", "purged with it"} {
		if strings.Contains(other.Note, s) {
			t.Errorf("the hub storage note still says %q for relay_dack_via", s)
		}
	}
	relay, backedUp := mailTablesBackedUp(t, r)
	for _, name := range backedUp {
		t.Errorf("hub table %s holds mail state and is not in the backup never list", name)
	}
	if relay < 4 {
		t.Errorf("%d relay_ tables found; want relay_message, relay_dack, relay_dack_via and relay_redelivery", relay)
	}

	// The check catches a custody copy that a backup would carry.
	b := string(wire.RegistryJSON())
	mutated := strings.Replace(b, `"relay_dack", "relay_dack_via", "relay_redelivery"`, `"relay_dack", "relay_redelivery"`, 1)
	if mutated == b {
		t.Fatal("the backup never list is not where the test expects it")
	}
	m, err := wire.Parse([]byte(mutated))
	if err != nil {
		t.Fatal(err)
	}
	if _, backedUp := mailTablesBackedUp(t, m); strings.Join(backedUp, ",") != "relay_dack_via" {
		t.Errorf("relay_dack_via left out of the backup never list: findings %v, want [relay_dack_via]", backedUp)
	}
}

// connectivity v2 4.4.5 (rev 5): the outbox payloads live apart from the rows. outbox_blob keeps
// only part 2 (the envelope), every payload-sized value is an ix_blob item named by one of nine
// _ref columns, outbox.body and outbox.envelope are NULL from schema 4, and the store is schema 5.
func TestRegistryDaemonPayloadStorage(t *testing.T) {
	r := reg(t)
	daemon := map[string]*wire.Table{}
	for _, tb := range r.Storage {
		if tb.Where == "daemon" {
			daemon[tb.Table] = tb
		}
	}
	has := func(tb *wire.Table, s string) bool {
		if tb == nil {
			return false
		}
		return strings.Contains(strings.Join(tb.Columns, "; ")+"; "+tb.Note, s)
	}
	for table, want := range map[string][]string{
		"outbox_blob": {"row_id INTEGER NOT NULL", "part INTEGER NOT NULL", "data BLOB NOT NULL", "PRIMARY KEY (row_id, part)",
			"part 2 is the current version's envelope without outer key 7", "keeps only part 2", "SealOutboxVersion"},
		"ix_blob": {"id INTEGER PRIMARY KEY", "ix TEXT NOT NULL", "digest BLOB NOT NULL", "refs INTEGER NOT NULL", "data BLOB NOT NULL",
			"UNIQUE (ix, digest)", "segment list", "at most 4 levels", "ErrContentGone", "user_version to 5", "datadir_too_new",
			"holds NULL or the empty value"},
		"outbox": {"body (data-key ciphertext): NULL from schema 4", "envelope: NULL from schema 4", "body_ref INTEGER"},
	} {
		for _, s := range want {
			if !has(daemon[table], s) {
				t.Errorf("daemon table %s does not state %q", table, s)
			}
		}
	}
	for _, c := range []string{"interaction.goal_ref", "interaction.request_doc_ref", "interaction.result_ref", "message.body_ref",
		"attachment.data_ref", "outbox.body_ref", "pending.delegate_ref", "pending.attachments_ref", "pending.followups_ref"} {
		if !has(daemon["ix_blob"], c) {
			t.Errorf("ix_blob does not name the reference column %s", c)
		}
	}
	for _, v := range r.Versions {
		if v.ID == "V16" && !strings.Contains(v.Value, "user_version = 5 for interactions.db") {
			t.Errorf("V16 %q does not give schema 5 for interactions.db", v.Value)
		}
	}
	if k := r.Object("PeerAdmission").Key(4); k == nil || !strings.Contains(k.Note, "rounded down to the full hour") {
		t.Error("PeerAdmission key 4 does not state the rounding to the hour")
	}
}
