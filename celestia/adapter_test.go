package celestia

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/cosmos"
)

func testPlan(t *testing.T) (*btcec.PrivateKey, TransferPlan) {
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
	if !strings.HasPrefix(from, "celestia1") {
		t.Fatalf("want celestia1, got %s", from)
	}
	toPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	to, err := AccAddressFromCompressed(toPriv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	plan := TransferPlan{
		ChainID:          DefaultChainID,
		AccountNumber:    "1",
		Sequence:         "0",
		FromAddress:      from,
		ToAddress:        to,
		Amount:           "1000",
		Denom:            NativeDenomUTIA,
		FeeAmount:        "500",
		FeeDenom:         NativeDenomUTIA,
		GasLimit:         "200000",
		Memo:             "p1d-celestia-memo",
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
	digest := sha256.Sum256(prepared.SignDoc)
	if hex.EncodeToString(digest[:]) != hex.EncodeToString(prepared.Inputs[0].Payload) {
		t.Fatal("payload != sha256(signDoc)")
	}
	ethKey, err := crypto.ToECDSA(priv.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	sig65, err := crypto.Sign(prepared.Inputs[0].Payload, ethKey)
	if err != nil {
		t.Fatal(err)
	}
	sig65 = ensureLowS(t, sig65)
	raw, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	if prepared.Memo != plan.Memo {
		t.Fatal("memo not retained in Prepared")
	}
}

func TestPrepareRejectsMissingMemo(t *testing.T) {
	_, plan := testPlan(t)
	plan.Memo = ""
	if _, err := Prepare(plan); err == nil || !strings.Contains(err.Error(), "memo required") {
		t.Fatalf("want memo required, got %v", err)
	}
}

func TestPrepareRejectsCosmos1AndWrongDenom(t *testing.T) {
	_, plan := testPlan(t)
	cosmosFrom := strings.Replace(plan.FromAddress, "celestia1", "cosmos1", 1)
	// cosmos1 with same payload will fail checksum — use real cosmos address from same key.
	raw, _ := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	_, pub := btcec.PrivKeyFromBytes(raw)
	cosmosAddr, err := cosmos.AccAddressFromCompressed(pub.SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	bad := plan
	bad.FromAddress = cosmosAddr
	if _, err := Prepare(bad); err == nil || !strings.Contains(err.Error(), "hrp") {
		t.Fatalf("want hrp reject for cosmos1, got %v (from=%s)", err, cosmosFrom)
	}
	bad2 := plan
	bad2.Denom = "uatom"
	bad2.FeeDenom = "uatom"
	if _, err := Prepare(bad2); err == nil || !strings.Contains(err.Error(), "utia") {
		t.Fatalf("want utia denom reject, got %v", err)
	}
}

func TestAddressFromUncompressedRejectsCosmosNetwork(t *testing.T) {
	raw, _ := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	_, pub := btcec.PrivKeyFromBytes(raw)
	uncomp := pub.SerializeUncompressed()
	addr, err := AddressFromUncompressed(uncomp, "celestia")
	if err != nil || !strings.HasPrefix(addr, "celestia1") {
		t.Fatalf("celestia addr: %s err=%v", addr, err)
	}
	if _, err := AddressFromUncompressed(uncomp, "cosmos"); err == nil {
		t.Fatal("expected cosmos network rejected on celestia profile")
	}
}

func TestAssembleVerifyPreservesMemo(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	ethKey, _ := crypto.ToECDSA(priv.Serialize())
	sig65, _ := crypto.Sign(prepared.Inputs[0].Payload, ethKey)
	sig65 = ensureLowS(t, sig65)
	raw, err := Assemble(plan, []Signature{{InputID: NativeInputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySigned(raw, plan); err != nil {
		t.Fatal(err)
	}
	tampered := plan
	tampered.Memo = "tampered-memo"
	if err := VerifySigned(raw, tampered); err == nil {
		t.Fatal("expected VerifySigned fail when memo rewritten")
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
	var rMod, sMod btcec.ModNScalar
	_ = rMod.SetByteSlice(out[:32])
	_ = sMod.SetByteSlice(out[32:64])
	_ = ecdsa.NewSignature(&rMod, &sMod)
	return out
}
