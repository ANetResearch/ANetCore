package identity_test

import (
	"errors"
	"testing"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

const standbyNow uint64 = 1767225600000

type standbyScene struct {
	hub, other, agent *identity.Controller
}

func newStandbyScene(t *testing.T) *standbyScene {
	t.Helper()
	hub, err := identitytest.Hub()
	if err != nil {
		t.Fatal(err)
	}
	other, err := identitytest.Hub()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := identitytest.Agent()
	if err != nil {
		t.Fatal(err)
	}
	if err := identitytest.SwitchWitness(agent, hub.AID(), 1000); err != nil {
		t.Fatal(err)
	}
	return &standbyScene{hub: hub, other: other, agent: agent}
}

func (s *standbyScene) notice(t *testing.T, signer *identity.Controller, kel []identity.SignedEvent, observedAt uint64) []byte {
	t.Helper()
	tip := kel[len(kel)-1]
	n, err := identity.SignNotice(signer, identity.NoticeBody{AID: kel[0].EventID, Seq: tip.Event.Seq, Head: tip.EventID, ObservedAt: observedAt})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (s *standbyScene) hubKELs(aid string) ([]identity.SignedEvent, bool) {
	for _, c := range []*identity.Controller{s.hub, s.other} {
		if c.AID() == aid {
			return c.KEL(), true
		}
	}
	return nil, false
}

// Checks 4 and 4a of a standby request (connectivity v2 3.3.6), in order.
func TestCheckStandbyNotice(t *testing.T) {
	s := newStandbyScene(t)
	kel := s.agent.KEL()
	mailbox := func(aid string) bool { return aid == s.hub.AID() || aid == s.other.AID() }
	const standbyHub = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
	fresh := s.notice(t, s.hub, kel, standbyNow-identity.StandbyNoticeMaxAge)

	body, err := identity.CheckStandbyNotice(fresh, kel, standbyHub, mailbox, s.hubKELs, standbyNow)
	if err != nil {
		t.Fatal(err)
	}
	if body.AID != s.agent.AID() || body.Witness != s.hub.AID() || body.ObservedAt != standbyNow-identity.StandbyNoticeMaxAge {
		t.Fatalf("body %+v", body)
	}

	// A KEL that ends before a rotation the notice states (a prefix) or a notice from another hub.
	if err := identitytest.Rotate(s.agent, 2000); err != nil {
		t.Fatal(err)
	}
	longer := s.agent.KEL()
	newer := s.notice(t, s.hub, longer, standbyNow-1)
	agentHub, err := identitytest.Agent()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		notice  []byte
		kel     []identity.SignedEvent
		thisHub string
		mailbox func(string) bool
		now     uint64
		want    error
	}{
		{"the witness is this hub", fresh, kel, s.hub.AID(), mailbox, standbyNow, identity.ErrStandbyIsWitness},
		{"the witness is not a roster mailbox hub", fresh, kel, standbyHub, func(string) bool { return false }, standbyNow, identity.ErrStandbyWitnessNotMember},
		{"no roster", fresh, kel, standbyHub, nil, standbyNow, identity.ErrStandbyWitnessNotMember},
		{"no witness named", fresh, agentHub.KEL(), standbyHub, mailbox, standbyNow, identity.ErrStandbyWitnessNotMember},
		{"a hub's KEL", fresh, s.other.KEL(), standbyHub, mailbox, standbyNow, identity.ErrStandbyWitnessNotMember},
		{"notice 1 ms over 6 h old", fresh, kel, standbyHub, mailbox, standbyNow + 1, identity.ErrStandbyNoticeInvalid},
		{"notice about a later tip (KEL prefix)", newer, kel, standbyHub, mailbox, standbyNow, identity.ErrStandbyNoticeInvalid},
		{"notice about an earlier tip", fresh, longer, standbyHub, mailbox, standbyNow, identity.ErrStandbyNoticeInvalid},
		{"notice signed by another hub", s.notice(t, s.other, kel, standbyNow-1), kel, standbyHub, mailbox, standbyNow, identity.ErrStandbyNoticeInvalid},
		{"garbage", []byte{0xa0}, kel, standbyHub, mailbox, standbyNow, identity.ErrStandbyNoticeInvalid},
		{"empty KEL", fresh, nil, standbyHub, mailbox, standbyNow, identity.ErrStandbyNoticeInvalid},
	} {
		if _, err := identity.CheckStandbyNotice(c.notice, c.kel, c.thisHub, c.mailbox, s.hubKELs, c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := identity.CheckStandbyNotice(newer, longer, standbyHub, mailbox, s.hubKELs, standbyNow); err != nil {
		t.Errorf("rotated KEL with its notice: %v", err)
	}
	// The VerifyNotice kind stays visible.
	_, err = identity.CheckStandbyNotice(newer, kel, standbyHub, mailbox, s.hubKELs, standbyNow)
	if !errors.Is(err, identity.ErrNoticeMismatch) {
		t.Errorf("prefix: %v does not wrap ErrNoticeMismatch", err)
	}
}

func TestStandbyCoarseTimes(t *testing.T) {
	const h = 3600000
	const d = 24 * h
	obs := uint64(standbyNow + 5*h + 1234) // 2026-01-01 05:00:01.234 UTC
	hour := identity.NoticeHour(obs)
	if hour != standbyNow/h+5 {
		t.Fatalf("NoticeHour = %d", hour)
	}
	if day := identity.UTCDay(standbyNow); day != 20454 {
		t.Fatalf("UTCDay = %d", day)
	}
	if got := identity.StandbyExpDay(hour); got != 20454+30 {
		t.Fatalf("StandbyExpDay = %d", got)
	}
	start := hour * h
	for _, c := range []struct {
		now  uint64
		want bool
	}{
		{start, false}, {start + 7*d, false}, {start + 7*d + 1, true}, {start - 1, false},
	} {
		if got := identity.StandbyStale(hour, c.now); got != c.want {
			t.Errorf("StandbyStale(+%d ms) = %v", int64(c.now)-int64(start), got)
		}
	}
	exp := identity.StandbyExpDay(hour)
	if identity.StandbyExpired(exp, (exp+1)*d-1) || !identity.StandbyExpired(exp, (exp+1)*d) {
		t.Error("StandbyExpired: the row must live to the end of exp_day and no longer")
	}
}
