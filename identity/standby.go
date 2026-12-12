package identity

import (
	"errors"
	"fmt"
)

// Standby mailboxes (connectivity v2 §3.3.6). A hub other than an agent's witness keeps a standby
// mailbox for it when the request carries a fresh witness notice about the tip of the submitted
// KEL. The hub stores only coarse times (rev 3, N-4): the notice's hour and UTC days.

const (
	hourMillis uint64 = 60 * 60 * 1000
	dayMillis  uint64 = 24 * hourMillis

	// StandbyNoticeMaxAge bounds the age of the notice a standby request carries (check 4a):
	// NoticeMaxAge, 6 h.
	StandbyNoticeMaxAge = NoticeMaxAge
	// StandbyStaleAfter: a standby whose notice hour is older than this is stale. A stale standby
	// drains (poll, ack, push, revoke) but publishes no key set and obtains no token
	// (standby_notice_stale).
	StandbyStaleAfter uint64 = 7 * dayMillis
	// StandbyLifetimeDays: the row and its mailbox end with the UTC day of the notice hour plus
	// this many days.
	StandbyLifetimeDays uint64 = 30
)

// The refusals of CheckStandbyNotice, one per hub reason code.
var (
	// ErrStandbyIsWitness (409 standby_is_witness): the KEL's witness is the hub asked; it takes
	// /register instead.
	ErrStandbyIsWitness = errors.New("identity: the KEL's witness is this hub")
	// ErrStandbyWitnessNotMember (403 standby_witness_not_member): the KEL names no witness, or
	// one that is not a roster hub with role mailbox.
	ErrStandbyWitnessNotMember = errors.New("identity: the KEL's witness is not a roster hub with role mailbox")
	// ErrStandbyNoticeInvalid (403 standby_notice_invalid): the notice does not verify under the
	// witness hub's KEL, is not about the submitted KEL's tip, or is over 6 h old. The error also
	// wraps the VerifyNotice kind (ErrNoticeInvalid, ErrNoticeMismatch, ...).
	ErrStandbyNoticeInvalid = errors.New("identity: the standby request's witness notice is not valid")
)

// CheckStandbyNotice runs checks 4 and 4a of a standby request (§3.3.6) for the hub thisHub at
// time now: kel is the submitted KEL, which the caller has decoded, replayed and matched to the
// request's AID and signature (check 3); isMailboxHub reports whether an AID is a hub of the
// current roster with role mailbox; hubKELs gives the KEL this hub holds for the witness hub
// (federation pinning). It returns the verified notice body, whose ObservedAt gives NoticeHour.
//
// A node calls it with its own home hub in place of thisHub before it posts, so a notice that the
// standby hub would refuse is never sent.
func CheckStandbyNotice(notice []byte, kel []SignedEvent, thisHub string, isMailboxHub func(aid string) bool, hubKELs HubKELSource, now uint64) (NoticeBody, error) {
	states, err := Replay(kel)
	if err != nil {
		return NoticeBody{}, fmt.Errorf("%w: the KEL does not replay: %v", ErrStandbyNoticeInvalid, err)
	}
	tip := states[len(states)-1]
	switch {
	case tip.Toad != ToadAgent:
		return NoticeBody{}, fmt.Errorf("%w: the KEL is a hub's", ErrStandbyWitnessNotMember)
	case tip.Witness == "":
		return NoticeBody{}, fmt.Errorf("%w: the KEL names no witness yet", ErrStandbyWitnessNotMember)
	case tip.Witness == thisHub:
		return NoticeBody{}, ErrStandbyIsWitness
	case isMailboxHub == nil || !isMailboxHub(tip.Witness):
		return NoticeBody{}, fmt.Errorf("%w: %s", ErrStandbyWitnessNotMember, tip.Witness)
	}
	if err := VerifyNotice(notice, kel, hubKELs, now); err != nil {
		return NoticeBody{}, errors.Join(ErrStandbyNoticeInvalid, err)
	}
	body, _, err := DecodeNotice(notice)
	if err != nil { // VerifyNotice decoded it already
		return NoticeBody{}, errors.Join(ErrStandbyNoticeInvalid, err)
	}
	return body, nil
}

// NoticeHour is the hour a standby row stores for a notice: observed_at rounded down to the hour,
// in unix hours.
func NoticeHour(observedAt uint64) uint64 { return observedAt / hourMillis }

// StandbyStale reports whether a standby whose stored notice hour is noticeHour is stale at now:
// the start of that hour lies more than StandbyStaleAfter before now.
func StandbyStale(noticeHour, now uint64) bool {
	start := noticeHour * hourMillis
	return now > start && now-start > StandbyStaleAfter
}

// UTCDay is the UTC day of a unix ms time, in days since 1970-01-01 (as the hub stores
// registration days).
func UTCDay(ms uint64) uint64 { return ms / dayMillis }

// StandbyExpDay is the last UTC day of a standby row whose notice hour is noticeHour: the day of
// that hour plus StandbyLifetimeDays. The row and its mailbox are deleted at the end of it.
func StandbyExpDay(noticeHour uint64) uint64 {
	return noticeHour*hourMillis/dayMillis + StandbyLifetimeDays
}

// StandbyExpired reports whether a row whose last day is expDay has expired at now.
func StandbyExpired(expDay, now uint64) bool { return UTCDay(now) > expDay }
