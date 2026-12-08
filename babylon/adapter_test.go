package babylon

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
	if !strings.HasPrefix(from, "bbn1") {
		t.Fatalf("want bbn1, got %s", from)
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
		Denom:            NativeDenomUBBN,
		FeeAmount:        "500",
		FeeDenom:         NativeDenomUBBN,
		GasLimit:         "200000",
		Memo:             "p1d-babylon-memo",
		TimeoutHeight:    "0",
		SigningPubKeyHex: strings.ToUpper(hex.EncodeToString(comp)),
		Path:             "0/0",
	}
	return priv, plan
}

func TestPrepareAssembleVerifyRoundTrip(t *testing.T) {
	priv, plan := testPlan(t)
	if plan.ChainID != "bbn-test-6" {
		t.Fatalf("chain id %s", plan.ChainID)
	}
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

func TestPrepareRejectsForeignHRPAndWrongDenom(t *testing.T) {
	_, plan := testPlan(t)
	raw, _ := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	_, pub := btcec.PrivKeyFromBytes(raw)
	comp := pub.SerializeCompressed()
	for _, hrp := range []string{cosmos.Bech32HRP, cosmos.Bech32HRPCelestia, cosmos.Bech32HRPOsmosis, cosmos.Bech32HRPAxelar} {
		addr, err := cosmos.AccAddressFromCompressedHRP(hrp, comp)
		if err != nil {
			t.Fatal(err)
		}
		bad := plan
		bad.FromAddress = addr
		if _, err := Prepare(bad); err == nil || !strings.Contains(err.Error(), "hrp") {
			t.Fatalf("want hrp reject for %s, got %v", addr, err)
		}
	}
	for _, denom := range []string{"uatom", "uosmo", "uaxl"} {
		badDenom := plan
		badDenom.Denom = denom
		badDenom.FeeDenom = denom
		if _, err := Prepare(badDenom); err == nil || !strings.Contains(err.Error(), "ubbn") {
			t.Fatalf("want ubbn denom reject for %s, got %v", denom, err)
		}
	}
}

func TestAddressFromUncompressedRejectsForeignAndUnknownNetworks(t *testing.T) {
	raw, _ := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	_, pub := btcec.PrivKeyFromBytes(raw)
	uncomp := pub.SerializeUncompressed()
	for _, network := range []string{"", "babylon", "bbn", DefaultChainID, LiveChainID, "nenv_babylon_testnet_test", "nenv_babylon_mainnet_live"} {
		addr, err := AddressFromUncompressed(uncomp, network)
		if err != nil || !strings.HasPrefix(addr, "bbn1") {
			t.Fatalf("network %q addr=%s err=%v", network, addr, err)
		}
	}
	for _, network := range []string{"cosmos", "celestia", "osmosis", "axelar", "bbn-test-5", "not-a-chain", "hrp:cosmos"} {
		addr, err := AddressFromUncompressed(uncomp, network)
		if err == nil || strings.HasPrefix(addr, "cosmos1") || strings.HasPrefix(addr, "bbn1") {
			t.Fatalf("network %q must fail closed, addr=%s err=%v", network, addr, err)
		}
	}
}

func TestHRPFromNetworkUsesBbnTest6NotBbnTest5(t *testing.T) {
	if HRPFromNetwork("bbn-test-6") != Bech32HRP || HRPFromNetwork("bbn-1") != Bech32HRP || HRPFromNetwork("babylon") != Bech32HRP ||
		HRPFromNetwork("nenv_babylon_testnet_test") != Bech32HRP || HRPFromNetwork("nenv_babylon_mainnet_live") != Bech32HRP {
		t.Fatal("bbn-test-6 / bbn-1 / babylon / nenv_babylon_* must map to bbn")
	}
	if HRPFromNetwork("bbn-test-5") != "" {
		t.Fatal("bbn-test-5 must not be a chain-id key")
	}
	if HRPFromNetwork("not-a-chain") != "" || HRPFromNetwork("axelar") == Bech32HRP || HRPFromNetwork("cosmos") == Bech32HRP {
		t.Fatal("unknown and foreign labels must not map to bbn")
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
