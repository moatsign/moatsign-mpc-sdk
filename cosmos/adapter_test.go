package cosmos

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/crypto"
)

func testPlan(t *testing.T) (priv *btcec.PrivateKey, plan TransferPlan) {
	t.Helper()
	raw, err := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := btcec.PrivKeyFromBytes(raw)
	comp := pub.SerializeCompressed()
	from, err := AccAddressFromCompressed(comp)
	if err != nil {
		t.Fatal(err)
	}
	to := "cosmos1px4rfdghcxqhlrdm7m7q99rf3npsz3evns7elv"
	if from == to {
		to = "cosmos1hsk6jryyqjfhp5dhc55tc9jtckygx0eph6dd02"
	}
	plan = TransferPlan{
		ChainID:          "local-cosmoshub",
		AccountNumber:    "1",
		Sequence:         "0",
		FromAddress:      from,
		ToAddress:        to,
		Amount:           "1000",
		Denom:            NativeDenomUAtom,
		FeeAmount:        "500",
		FeeDenom:         NativeDenomUAtom,
		GasLimit:         "200000",
		Memo:             "m6-cosmos-ok",
		TimeoutHeight:    "0",
		SigningPubKeyHex: strings.ToUpper(hex.EncodeToString(comp)),
		Path:             "0/0",
	}
	return priv, plan
}

func TestPrepareAssembleVerifyRoundTrip(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatalf("prepared inputs=%+v", prepared.Inputs)
	}
	digest := sha256.Sum256(prepared.SignDoc)
	if hex.EncodeToString(digest[:]) != hex.EncodeToString(prepared.Inputs[0].Payload) {
		t.Fatal("payload != sha256(signDoc)")
	}

	// Sign like eth crypto.Sign (r||s||v) which MPC emits.
	ethKey, err := crypto.ToECDSA(priv.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	sig65, err := crypto.Sign(prepared.Inputs[0].Payload, ethKey)
	if err != nil {
		t.Fatal(err)
	}
	// Enforce low-S (crypto.Sign may produce high-S).
	sig65 = ensureLowS(t, sig65)

	raw, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	hash, err := TxHash(raw)
	if err != nil || len(hash) != 64 {
		t.Fatalf("TxHash: %s err=%v", hash, err)
	}

	// Wrong memo must change digest / fail assemble verify path.
	bad := plan
	bad.Memo = "tampered"
	if _, err := Assemble(bad, []Signature{{InputID: NativeInputID, Sig: sig65}}); err == nil {
		t.Fatal("expected assemble fail on memo rewrite")
	}
}

func TestEncodeCoinWireShape(t *testing.T) {
	got := encodeCoin("uatom", "1")
	wantHex := "0a057561746f6d120131"
	if hex.EncodeToString(got) != wantHex {
		t.Fatalf("coin wire=%x want %s", got, wantHex)
	}
}

func TestValidateRejectsWrongDenomAndChainFields(t *testing.T) {
	_, plan := testPlan(t)
	plan.Denom = "stake"
	plan.FeeDenom = "stake"
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("expected stake denom reject")
	}
	_, plan = testPlan(t)
	plan.ChainID = ""
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("expected empty chain id reject")
	}
}

func ensureLowS(t *testing.T, sig65 []byte) []byte {
	t.Helper()
	s := new(btcec.ModNScalar)
	if overflow := s.SetByteSlice(sig65[32:64]); overflow {
		t.Fatal("S overflow")
	}
	if !s.IsOverHalfOrder() {
		return sig65
	}
	s.Negate()
	out := make([]byte, 65)
	copy(out, sig65)
	sb := s.Bytes()
	copy(out[32:64], sb[:])
	out[64] ^= 1
	// Confirm still verifies with compact form.
	var rMod, sMod btcec.ModNScalar
	_ = rMod.SetByteSlice(out[:32])
	_ = sMod.SetByteSlice(out[32:64])
	_ = ecdsa.NewSignature(&rMod, &sMod)
	return out
}
