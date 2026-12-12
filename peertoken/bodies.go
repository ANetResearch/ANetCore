package peertoken

import (
	"encoding/base64"
	"strconv"
)

// The JSON bodies of the token routes (§4.3.2), byte for byte as the vectors of Appendix A show
// them: members in this order, binary values base64url without padding, no whitespace. A hub
// decodes them with its strict JSON reader; these builders are what a node sends and what a hub
// answers.

var b64 = base64.RawURLEncoding

func appendB64List(b []byte, list [][]byte) []byte {
	b = append(b, '[')
	for i, e := range list {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, b64.EncodeToString(e)...)
		b = append(b, '"')
	}
	return append(b, ']')
}

// IssueBody is the body of POST /v4/peer/tokens: {"kid":<kid>,"blinded":[...]}.
func IssueBody(kid uint64, blinded [][]byte) []byte {
	b := []byte(`{"kid":`)
	b = strconv.AppendUint(b, kid, 10)
	b = append(b, `,"blinded":`...)
	b = appendB64List(b, blinded)
	return append(b, '}')
}

// IssueAnswerBody is the 200 answer of POST /v4/peer/tokens:
// {"kid":<kid>,"evaluated":[...],"proof":"..."}.
func IssueAnswerBody(kid uint64, evaluated [][]byte, proof []byte) []byte {
	b := []byte(`{"kid":`)
	b = strconv.AppendUint(b, kid, 10)
	b = append(b, `,"evaluated":`...)
	b = appendB64List(b, evaluated)
	b = append(b, `,"proof":"`...)
	b = append(b, b64.EncodeToString(proof)...)
	return append(b, `"}`...)
}

// AdmitBody is the body of POST /v4/peer/admit:
// {"endpoint":"...","ts":<ts>,"kid":<kid>,"nonce":"...","out":"...","pop":"..."}.
func AdmitBody(endpoint []byte, ts uint64, t Token, pop []byte) []byte {
	b := []byte(`{"endpoint":"`)
	b = append(b, b64.EncodeToString(endpoint)...)
	b = append(b, `","ts":`...)
	b = strconv.AppendUint(b, ts, 10)
	b = append(b, `,"kid":`...)
	b = strconv.AppendUint(b, t.KID, 10)
	b = append(b, `,"nonce":"`...)
	b = append(b, b64.EncodeToString(t.Nonce)...)
	b = append(b, `","out":"`...)
	b = append(b, b64.EncodeToString(t.Out)...)
	b = append(b, `","pop":"`...)
	b = append(b, b64.EncodeToString(pop)...)
	return append(b, `"}`...)
}

// WithdrawBody is the body of POST /v4/peer/withdraw: {"endpoint":"...","ts":<ts>,"pop":"..."}.
func WithdrawBody(endpoint []byte, ts uint64, pop []byte) []byte {
	b := []byte(`{"endpoint":"`)
	b = append(b, b64.EncodeToString(endpoint)...)
	b = append(b, `","ts":`...)
	b = strconv.AppendUint(b, ts, 10)
	b = append(b, `,"pop":"`...)
	b = append(b, b64.EncodeToString(pop)...)
	return append(b, `"}`...)
}
