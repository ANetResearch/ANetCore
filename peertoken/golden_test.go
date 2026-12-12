package peertoken

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/group"
	"github.com/cloudflare/circl/oprf"
)

// vecToken1 is golden/testdata/vec-token-1.json, written by the independent Python
// implementation of RFC 9496 and RFC 9497 (golden/py/gen_v017.py).
type vecToken1 struct {
	Master          string `json:"master"`
	TS              uint64 `json:"ts"`
	KID             uint64 `json:"kid"`
	Seed2922        string `json:"seed_2922"`
	SK              string `json:"sk"`
	PK              string `json:"pk"`
	PKNext          string `json:"pk_next"`
	Nonce           string `json:"nonce"`
	Input           string `json:"input"`
	Blind           string `json:"blind"`
	Blinded         string `json:"blinded"`
	ProofRandomness string `json:"proof_randomness"`
	Evaluated       string `json:"evaluated"`
	Proof           string `json:"proof"`
	Out             string `json:"out"`
	IssueRequest    struct {
		BodyHex string `json:"body_hex"`
		HubAID  string `json:"hub_aid"`
	} `json:"issue_request"`
	IssueAnswer string `json:"issue_answer"`
	BadElements []struct {
		Name string `json:"name"`
		Hex  string `json:"hex"`
	} `json:"bad_elements"`
}

func scalarOf(t *testing.T, b []byte) group.Scalar {
	t.Helper()
	s := group.Ristretto255.NewScalar()
	if err := s.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestGoldenTOKEN1 reproduces every value of the Python-written TOKEN-1 file with this package
// (and circl) from the file's inputs: the key of the week, the blinded element, the evaluation and
// proof under the file's proof randomness, the token, the server's check and both bodies.
func TestGoldenTOKEN1(t *testing.T) {
	raw, err := os.ReadFile("../golden/testdata/vec-token-1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vecToken1
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	m := h(t, v.Master)
	if KID(v.TS) != v.KID {
		t.Fatalf("KID(%d) = %d, the file says %d", v.TS, KID(v.TS), v.KID)
	}
	if hex.EncodeToString(Seed(m, v.KID)) != v.Seed2922 {
		t.Fatalf("seed %x", Seed(m, v.KID))
	}
	k, err := DeriveKey(m, v.KID)
	if err != nil {
		t.Fatal(err)
	}
	if sk, _ := k.sk.MarshalBinary(); hex.EncodeToString(sk) != v.SK || hex.EncodeToString(k.Public()) != v.PK {
		t.Fatalf("key %x / %x", sk, k.Public())
	}
	if k2, err := DeriveKey(m, v.KID+1); err != nil || hex.EncodeToString(k2.Public()) != v.PKNext {
		t.Fatalf("next week's key: %v", err)
	}
	nonce := h(t, v.Nonce)
	if hex.EncodeToString(Input(nonce)) != v.Input {
		t.Fatalf("input %x", Input(nonce))
	}
	req, blinded, err := newRequest(v.IssueRequest.HubAID, v.KID, k.Public(), [][]byte{nonce}, []oprf.Blind{scalarOf(t, h(t, v.Blind))})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(blinded[0]) != v.Blinded {
		t.Fatalf("blinded %x", blinded[0])
	}
	evaluated, proof, err := k.evaluate(blinded, scalarOf(t, h(t, v.ProofRandomness)))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(evaluated[0]) != v.Evaluated || hex.EncodeToString(proof) != v.Proof {
		t.Fatalf("evaluation %x, proof %x", evaluated[0], proof)
	}
	toks, err := req.Finalize(v.KID, evaluated, proof)
	if err != nil || len(toks) != 1 || hex.EncodeToString(toks[0].Out) != v.Out {
		t.Fatalf("finalize: %v %+v", err, toks)
	}
	if !k.VerifyFinalize(nonce, toks[0].Out) {
		t.Fatal("VerifyFinalize refused the token")
	}
	if !bytes.Equal(IssueBody(v.KID, blinded), h(t, v.IssueRequest.BodyHex)) {
		t.Fatalf("issue body %s", IssueBody(v.KID, blinded))
	}
	if ans := IssueAnswerBody(v.KID, evaluated, proof); string(ans) != v.IssueAnswer {
		t.Fatalf("answer %s", ans)
	}
	// A server must refuse each element the file lists, and so must a client in an answer.
	if len(v.BadElements) == 0 {
		t.Fatal("no bad elements in the file")
	}
	for _, b := range v.BadElements {
		e := h(t, b.Hex)
		if _, err := DecodeElement(e); !errors.Is(err, ErrElement) {
			t.Errorf("%s: DecodeElement: %v", b.Name, err)
		}
		if _, _, err := k.Evaluate([][]byte{e}); err == nil {
			t.Errorf("%s: Evaluate accepted it", b.Name)
		}
		req, _, err := newRequest(v.IssueRequest.HubAID, v.KID, k.Public(), [][]byte{nonce}, []oprf.Blind{scalarOf(t, h(t, v.Blind))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := req.Finalize(v.KID, [][]byte{e}, proof); err == nil {
			t.Errorf("%s: Finalize accepted it", b.Name)
		}
	}
}
