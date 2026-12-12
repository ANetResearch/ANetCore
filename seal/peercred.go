package seal

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ANetResearch/ANetCore/coredet"
	"github.com/fxamacker/cbor/v2"
)

// PeerCred is Grant key 7 (connectivity v2 §4.2.2): the issuer's peer locator, which a contact
// uses to deliver directly to the issuer's node. It travels only in a contact peer capability
// (class contact, no key 4; SSR-W7 rule 8) and only inside the end-to-end ciphertext.
//
// The key space is closed (1-6). Relay, Direct and Pin are optional; at least one of Relay and
// Direct is present. The decoder checks the form of every value but makes no reachability
// judgement: whether a direct address is public, and whether a relay is a roster relay, is the
// dialling node's filter (§4.1.5), not this one.
//
//anet:wire PeerCred
type PeerCred struct {
	V  uint64 `cbor:"1,keyasint"` // PeerCredProfileIroh, the only profile
	ID []byte `cbor:"2,keyasint"` // 32-byte Ed25519 public key (endpoint ID), not of small order
	// Relay is "https://" + host + optional ":port" + "/", at most PeerCredMaxRelayLen bytes; the
	// host is a lowercase DNS name, or an IP literal only together with Pin (ValidRelayURL).
	Relay string `cbor:"3,keyasint,omitempty"`
	// Direct holds 1-4 distinct addresses, each 6 bytes (IPv4 address and port) or 18 bytes (IPv6
	// address that is not IPv4-mapped, and port), port not 0 (EncodeDirect, DecodeDirect).
	Direct [][]byte `cbor:"4,keyasint,omitempty"`
	Exp    uint64   `cbor:"5,keyasint"` // unix ms; at most cap_exp and the message time + 14 days
	// Pin is the SHA-256 of the relay's TLS SubjectPublicKeyInfo (32 bytes), only with Relay and
	// only for a relay that is not in the roster (P2 peer relays).
	Pin []byte `cbor:"6,keyasint,omitempty"`
}

// PeerCred limits (§4.2.2).
const (
	// PeerCredProfileIroh is key 1: the go-iroh profile. Every other value is refused (2 is
	// reserved for the contingency transport of §4.5).
	PeerCredProfileIroh = 1
	// PeerCredMaxLen bounds the encoded PeerCred, the bound Grant key 5 had. The largest
	// encoding the rules allow (a 96-byte relay URL, four IPv6 entries and a pin) is 260 bytes.
	PeerCredMaxLen = 262
	// PeerCredMaxRelayLen bounds key 3.
	PeerCredMaxRelayLen = 96
	// PeerCredMaxDirect bounds key 4.
	PeerCredMaxDirect = 4
	// PeerCredPinLen is the length of key 6.
	PeerCredPinLen = 32
	// PeerCredMaxLifetimeMS bounds key 5 against the time of the message that carries it.
	PeerCredMaxLifetimeMS = 14 * 24 * 60 * 60 * 1000
)

// Lengths of a direct address entry (§4.2.2 key 4).
const (
	directLenV4 = 4 + 2
	directLenV6 = 16 + 2
)

// EncodeDirect returns the key-4 entry for ap: the address in network order followed by the port
// as a big-endian uint16, 6 bytes for IPv4 and 18 for IPv6. An IPv4-mapped IPv6 address is
// unmapped first, as the address rules of §4.1.5 judge it as IPv4. An invalid address, an address
// with a zone and port 0 are refused. Whether the address is public is not judged here.
func EncodeDirect(ap netip.AddrPort) ([]byte, error) {
	a := ap.Addr()
	if !a.IsValid() {
		return nil, errors.New("peercred: invalid direct address")
	}
	if a.Zone() != "" {
		return nil, errors.New("peercred: a direct address carries no zone")
	}
	if ap.Port() == 0 {
		return nil, errors.New("peercred: a direct address needs a port other than 0")
	}
	a = a.Unmap()
	out := a.AsSlice()
	out = binary.BigEndian.AppendUint16(out, ap.Port())
	return out, nil
}

// DecodeDirect is the inverse of EncodeDirect and the rule of one key-4 entry: 6 bytes (IPv4) or
// 18 bytes (IPv6, not IPv4-mapped ::ffff:0:0/96, SR-17), port not 0.
func DecodeDirect(b []byte) (netip.AddrPort, error) {
	var a netip.Addr
	switch len(b) {
	case directLenV4:
		a = netip.AddrFrom4([4]byte(b[:4]))
	case directLenV6:
		a = netip.AddrFrom16([16]byte(b[:16]))
		if a.Is4In6() {
			return netip.AddrPort{}, errors.New("peercred: an 18-byte direct entry holds an IPv4-mapped address")
		}
	default:
		return netip.AddrPort{}, fmt.Errorf("peercred: a direct entry is %d bytes, want %d or %d", len(b), directLenV4, directLenV6)
	}
	port := binary.BigEndian.Uint16(b[len(b)-2:])
	if port == 0 {
		return netip.AddrPort{}, errors.New("peercred: a direct entry has port 0")
	}
	return netip.AddrPortFrom(a, port), nil
}

// Addrs returns the direct addresses of p (key 4) in the order they are listed. It assumes p
// decoded or marshalled successfully; an entry that is not a valid key-4 entry is skipped.
func (p *PeerCred) Addrs() []netip.AddrPort {
	if p == nil {
		return nil
	}
	out := make([]netip.AddrPort, 0, len(p.Direct))
	for _, d := range p.Direct {
		if ap, err := DecodeDirect(d); err == nil {
			out = append(out, ap)
		}
	}
	return out
}

// ValidRelayURL is the rule of PeerCred key 3 (§4.2.2): at most PeerCredMaxRelayLen bytes;
// "https://", then a host, an optional ":port" (1-65535, decimal, no leading zero), and the path
// "/", with no user info, query or fragment. The host is a DNS name in lowercase letters, digits
// and hyphens (labels of 1-63 characters that neither start nor end with a hyphen, at most 253
// characters, the last label not all digits), or, only when pinned (key 6 present), an IP literal
// in its canonical form (dotted IPv4, or bracketed IPv6 without a zone).
func ValidRelayURL(s string, pinned bool) error {
	if len(s) > PeerCredMaxRelayLen {
		return fmt.Errorf("peercred: relay URL is %d bytes, over %d", len(s), PeerCredMaxRelayLen)
	}
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return errors.New("peercred: relay URL does not start with https://")
	}
	authority, ok := strings.CutSuffix(rest, "/")
	if !ok || authority == "" {
		return errors.New("peercred: relay URL must be https://host[:port]/")
	}
	for i := 0; i < len(authority); i++ {
		c := authority[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == ':', c == '[', c == ']':
		default:
			return fmt.Errorf("peercred: relay URL holds %q in its authority (no user info, path, query, fragment or upper case)", c)
		}
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return errors.New("peercred: relay URL has an unterminated IPv6 literal")
		}
		host, port = authority[:end+1], authority[end+1:]
		if port != "" {
			p, ok := strings.CutPrefix(port, ":")
			if !ok {
				return errors.New("peercred: relay URL has bytes after its IPv6 literal")
			}
			port = p
		}
	} else if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	}
	if port != "" || strings.HasSuffix(authority, ":") {
		if !validPort(port) {
			return fmt.Errorf("peercred: relay URL port %q is not a number from 1 to 65535 without leading zeros", port)
		}
	}
	isIP, err := relayHostIP(host)
	if err != nil {
		return err
	}
	if isIP && !pinned {
		return errors.New("peercred: relay URL names an IP literal, which only a pinned relay (key 6) may")
	}
	return nil
}

// validPort reports whether p is a decimal port 1-65535 without leading zeros.
func validPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// relayHostIP judges the host of a relay URL: an IP literal in canonical form (true), a DNS name
// (false), or neither (error).
func relayHostIP(host string) (bool, error) {
	if inner, ok := strings.CutPrefix(host, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)
		if !ok || err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.String() != inner {
			return false, fmt.Errorf("peercred: relay host %q is not a canonical IPv6 literal", host)
		}
		return true, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() || a.String() != host {
			return false, fmt.Errorf("peercred: relay host %q is not a canonical IPv4 literal", host)
		}
		return true, nil
	}
	if !ValidDNSName(host) {
		return false, fmt.Errorf("peercred: relay host %q is not a lowercase DNS name", host)
	}
	return false, nil
}

// ValidDNSName reports whether h is a host name in the form the relay URLs and roster entries
// use: lowercase letters, digits and hyphens in dot-separated labels of 1-63 characters that
// neither start nor end with a hyphen, at most 253 characters in all, the last label not all
// digits (so that it cannot be read as an IPv4 address).
func ValidDNSName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return true
		}
	}
	return false
}

// decodePeerCred is the strict decode of Grant key 7 (§4.2.2), from its encoded bytes: at most
// PeerCredMaxLen bytes; a CoreDet map with no key but 1-6; key 1 the uint 1; key 2 a 32-byte
// Ed25519 public key not of small order; key 3 a relay URL (ValidRelayURL); key 4 an array of 1-4
// distinct direct entries (DecodeDirect); key 5 a uint; key 6 a 32-byte pin, only with key 3; at
// least one of keys 3 and 4. Every nested value is held to its canonical encoding.
func decodePeerCred(raw []byte) (*PeerCred, error) {
	if len(raw) > PeerCredMaxLen {
		return nil, fmt.Errorf("peercred is %d bytes, over %d", len(raw), PeerCredMaxLen)
	}
	m, err := decodeFields(raw)
	if err != nil {
		return nil, fmt.Errorf("peercred: %w", err)
	}
	if k, ok := firstKeyOutside(m, 1, 6); ok {
		return nil, fmt.Errorf("peercred has key %d", k)
	}
	var p PeerCred
	if p.V, err = rawUint(m, 1); err != nil {
		return nil, fmt.Errorf("peercred v: %w", err)
	}
	if p.V != PeerCredProfileIroh {
		return nil, fmt.Errorf("peercred v is %d; only %d (go-iroh) is defined", p.V, PeerCredProfileIroh)
	}
	if p.ID, err = rawBytes(m, 2); err != nil {
		return nil, fmt.Errorf("peercred id: %w", err)
	}
	if len(p.ID) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("peercred id is %d bytes, want %d", len(p.ID), ed25519.PublicKeySize)
	}
	if smallOrder(p.ID) {
		return nil, errors.New("peercred id is a key of small order")
	}
	_, hasRelay := m[3]
	_, hasDirect := m[4]
	_, hasPin := m[6]
	if !hasRelay && !hasDirect {
		return nil, errors.New("peercred has neither relay (key 3) nor direct (key 4)")
	}
	if hasPin {
		if !hasRelay {
			return nil, errors.New("peercred pin (key 6) without a relay (key 3)")
		}
		if p.Pin, err = rawBytes(m, 6); err != nil {
			return nil, fmt.Errorf("peercred pin: %w", err)
		}
		if len(p.Pin) != PeerCredPinLen {
			return nil, fmt.Errorf("peercred pin is %d bytes, want %d", len(p.Pin), PeerCredPinLen)
		}
	}
	if hasRelay {
		if p.Relay, err = rawText(m, 3); err != nil {
			return nil, fmt.Errorf("peercred relay: %w", err)
		}
		if err := ValidRelayURL(p.Relay, hasPin); err != nil {
			return nil, err
		}
	}
	if hasDirect {
		if p.Direct, err = decodeDirectList(m[4]); err != nil {
			return nil, err
		}
	}
	if p.Exp, err = rawUint(m, 5); err != nil {
		return nil, fmt.Errorf("peercred exp: %w", err)
	}
	return &p, nil
}

// decodeDirectList decodes key 4: a canonical array of 1-PeerCredMaxDirect byte strings, each a
// valid direct entry, no two equal.
func decodeDirectList(raw cbor.RawMessage) ([][]byte, error) {
	if len(raw) == 0 || raw[0]>>5 != majorArray {
		return nil, errors.New("peercred direct (key 4) is not an array")
	}
	var items []cbor.RawMessage
	if err := coredet.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("peercred direct: %w", err)
	}
	if len(items) == 0 || len(items) > PeerCredMaxDirect {
		return nil, fmt.Errorf("peercred direct has %d entries, want 1 to %d", len(items), PeerCredMaxDirect)
	}
	if re, err := coredet.Marshal(items); err != nil || !bytes.Equal(re, raw) {
		return nil, errors.New("peercred direct is not in its canonical encoding")
	}
	out := make([][]byte, len(items))
	seen := map[string]bool{}
	for i, it := range items {
		b, err := rawBytes(fieldMap{0: it}, 0)
		if err != nil {
			return nil, fmt.Errorf("peercred direct entry %d is not a byte string", i)
		}
		if re, err := coredet.Marshal(b); err != nil || !bytes.Equal(re, it) {
			return nil, fmt.Errorf("peercred direct entry %d is not in its canonical encoding", i)
		}
		if _, err := DecodeDirect(b); err != nil {
			return nil, fmt.Errorf("direct entry %d: %w", i, err)
		}
		if seen[string(b)] {
			return nil, fmt.Errorf("peercred direct entry %d repeats an earlier one", i)
		}
		seen[string(b)] = true
		out[i] = b
	}
	return out, nil
}

// UnmarshalPeerCred decodes a PeerCred strictly (decodePeerCred). A failure is access-invalid
// with Detail "decode", as for a grant.
func UnmarshalPeerCred(b []byte) (*PeerCred, error) {
	p, err := decodePeerCred(b)
	if err != nil {
		return nil, failWrap(ReasonAccessInvalid, err, "decode")
	}
	return p, nil
}

// Marshal returns the CoreDet encoding of p, the value of Grant key 7, and refuses
// (invalid-input) a PeerCred its recipient's decoder would refuse.
func (p *PeerCred) Marshal() ([]byte, error) {
	if p == nil {
		return nil, fail(ReasonInvalidInput, "nil peercred")
	}
	b, err := coredet.Marshal(*p)
	if err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "encode peercred")
	}
	if _, err := decodePeerCred(b); err != nil {
		return nil, failWrap(ReasonInvalidInput, err, "peercred")
	}
	return b, nil
}

// checkPeerCredTime is the time rule of key 5 against the capability and the message: exp at most
// cap_exp, and at most PeerCredMaxLifetimeMS after msgTS.
func checkPeerCredTime(p *PeerCred, capExp, msgTS uint64) error {
	if p.Exp > capExp {
		return fmt.Errorf("peercred exp %d is after the capability's cap_exp %d", p.Exp, capExp)
	}
	if p.Exp > satAdd(msgTS, PeerCredMaxLifetimeMS) {
		return fmt.Errorf("peercred exp %d is more than 14 days after the message time %d", p.Exp, msgTS)
	}
	return nil
}
