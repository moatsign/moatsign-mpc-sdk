package filecoin_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
	"golang.org/x/crypto/blake2b"
)

func TestPrepareAssembleVerifyRoundTrip(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()
	to := mustAltF1(t)
	plan := filecoin.TypedPlanV1{
		Schema: filecoin.PlanSchemaName, SchemaVersion: filecoin.PlanSchemaVersion,
		FromAddress: katMainnetAddr, ToAddress: to, Nonce: "0",
		ValueAttoFIL: "1000000000000000000", GasLimit: "10000000",
		GasFeeCapAttoFIL: "100", GasPremiumAttoFIL: "100",
		SigningPubKey: strings.ToUpper(hex.EncodeToString(pub)),
		Path:          "0/0",
	}
	prepared, err := filecoin.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatalf("prepared=%+v", prepared)
	}
	digest := blake2b.Sum256(prepared.MessageCID)
	if hex.EncodeToString(digest[:]) != hex.EncodeToString(prepared.Inputs[0].Payload) {
		t.Fatal("payload != blake2b(cid)")
	}

	ethKey, err := crypto.ToECDSA(privBytes)
	if err != nil {
		t.Fatal(err)
	}
	sig65, err := crypto.Sign(prepared.Inputs[0].Payload, ethKey)
	if err != nil {
		t.Fatal(err)
	}
	sig65 = ensureLowS(t, sig65)

	raw, err := filecoin.Assemble(plan, []filecoin.Signature{{InputID: filecoin.NativeInputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := filecoin.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}

	var push map[string]any
	if err := json.Unmarshal(raw, &push); err != nil {
		t.Fatal(err)
	}
	msg := push["Message"].(map[string]any)
	msg["Value"] = "2000000000000000000"
	tampered, err := json.Marshal(push)
	if err != nil {
		t.Fatal(err)
	}
	if err := filecoin.VerifySigned(tampered, plan); err == nil {
		t.Fatal("VerifySigned accepted value-tampered push JSON")
	}
}

func ensureLowS(t *testing.T, sig65 []byte) []byte {
	t.Helper()
	halfOrder, ok := new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
	if !ok {
		t.Fatal("half order")
	}
	s := new(big.Int).SetBytes(sig65[32:64])
	if s.Cmp(halfOrder) > 0 {
		n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
		s.Sub(n, s)
		sb := pad32(s.Bytes())
		copy(sig65[32:64], sb)
		sig65[64] ^= 1
	}
	return sig65
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
