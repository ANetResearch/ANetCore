package relayauth

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// The push channel (connectivity v2 §3.1.3). A node signs one sub frame per identity with the
// identity's KEL current key over
//
//	PreimageV2(ActionPush, aid, pinned hub AID, ts, "GET", PushPath, nonce ‖ 0x00 ‖ authority)
//
// where nonce is the 32-byte nonce of the connection's hello frame and authority the one the node
// dialled (Authority). The nonce binds the signature to one connection; the pinned hub AID and the
// authority bind it to the hub the node meant to reach, so a hub that relays another hub's hello
// obtains only a signature the real hub refuses (SR-1).

// PushPath is the request target in the push preimage, on the hub's own listener and through
// nginx alike.
const PushPath = "/v4/push"

// PushNonceLen is the length of the hello nonce.
const PushNonceLen = 32

// MaxAuthorityLen bounds the authority member of a sub frame.
const MaxAuthorityLen = 255

// ErrAuthority: a value that is not an authority in the form Authority returns.
var ErrAuthority = errors.New("relayauth: not a push authority (lowercase host, :port unless 443)")

// Authority returns the authority of a push or API URL as the push preimage and the sub frame
// carry it: the lowercase host, followed by ":" and the port unless the port is 443 (written or
// implied by wss:// or https://). An IPv6 host keeps its brackets. Only wss:// and https:// URLs
// without user info are accepted.
func Authority(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("relayauth: authority of %q: %w", rawURL, err)
	}
	if u.Scheme != "wss" && u.Scheme != "https" {
		return "", fmt.Errorf("relayauth: authority of %q: scheme %q is not wss or https", rawURL, u.Scheme)
	}
	if u.User != nil || u.Opaque != "" || u.Host == "" {
		return "", fmt.Errorf("relayauth: authority of %q: no host, or user info present", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	a := host
	if p := u.Port(); p != "" && p != "443" {
		a += ":" + p
	}
	if !ValidAuthority(a) {
		return "", fmt.Errorf("relayauth: authority of %q: %w", rawURL, ErrAuthority)
	}
	return a, nil
}

// ValidAuthority reports whether s is an authority in the form Authority returns: at most
// MaxAuthorityLen bytes; a lowercase DNS name, a canonical IPv4 address or a bracketed canonical
// IPv6 address; then optionally ":" and a port from 1 to 65535 without leading zeros other than
// 443. A hub still accepts only its own authorities; this is the shape check of the sub frame.
func ValidAuthority(s string) bool {
	if s == "" || len(s) > MaxAuthorityLen {
		return false
	}
	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return false
		}
		host, port = s[:end+1], s[end+1:]
		if port != "" {
			var ok bool
			if port, ok = strings.CutPrefix(port, ":"); !ok {
				return false
			}
			if port == "" {
				return false
			}
		}
		a, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.String() != host[1:len(host)-1] {
			return false
		}
	} else {
		if i := strings.IndexByte(s, ':'); i >= 0 {
			host, port = s[:i], s[i+1:]
			if port == "" {
				return false
			}
		}
		if a, err := netip.ParseAddr(host); err == nil {
			if !a.Is4() || a.String() != host {
				return false
			}
		} else if !dnsName(host) {
			return false
		}
	}
	if port == "" {
		return true
	}
	if port == "443" || port[0] == '0' || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// dnsName: lowercase LDH labels of 1-63 bytes, not starting or ending with "-", at most 253 bytes
// in all, the last label not all digits.
func dnsName(h string) bool {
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
	return strings.Trim(last, "0123456789") != ""
}

// PushBody returns the body of the push preimage: nonce ‖ 0x00 ‖ authority. It fails for a nonce
// that is not PushNonceLen bytes or an authority ValidAuthority refuses.
func PushBody(nonce []byte, authority string) ([]byte, error) {
	if len(nonce) != PushNonceLen {
		return nil, fmt.Errorf("relayauth: push nonce is %d bytes, want %d", len(nonce), PushNonceLen)
	}
	if !ValidAuthority(authority) {
		return nil, ErrAuthority
	}
	b := make([]byte, 0, PushNonceLen+1+len(authority))
	b = append(b, nonce...)
	b = append(b, 0)
	return append(b, authority...), nil
}

// PushPreimage returns the bytes an identity signs in a sub frame: PreimageV2 with action push,
// the identity's AID, the hub AID the node pinned for the dialled hub (never the hello's hub
// member unless it equals that pin), ts, GET, PushPath and PushBody(nonce, authority).
func PushPreimage(aid, pinnedHubAID string, ts uint64, nonce []byte, authority string) ([]byte, error) {
	body, err := PushBody(nonce, authority)
	if err != nil {
		return nil, err
	}
	return PreimageV2(ActionPush, aid, pinnedHubAID, ts, "GET", PushPath, body), nil
}
