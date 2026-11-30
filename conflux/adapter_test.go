package conflux_test

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/conflux"
)

func TestPrepareAssembleVerifyRoundTrip(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()
	plan := conflux.TypedPlanV1{
		Schema: conflux.PlanSchemaName, SchemaVersion: conflux.PlanSchemaVersion,
		FromAddress: katCfxtestAddr, ToAddress: katToCIP37,
		Nonce: "0", GasPriceDrip: "1", GasLimit: "21000",
		ValueDrip: "1000000000000000000", StorageLimit: "0", EpochHeight: "100000",
		ChainID: "1", SigningPubKey: strings.ToUpper(hex.EncodeToString(pub)),
		Path: "0/0",
	}
	prepared, err := conflux.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(prepared.Inputs[0].Payload) != katDigestHex {
		t.Fatalf("digest=%x want %s", prepared.Inputs[0].Payload, katDigestHex)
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
	raw, err := conflux.Assemble(plan, []conflux.Signature{{InputID: conflux.NativeInputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := conflux.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestRejectsESpaceHexAddress(t *testing.T) {
	plan := conflux.TypedPlanV1{
		Schema: conflux.PlanSchemaName, SchemaVersion: conflux.PlanSchemaVersion,
		FromAddress: "0x18416599fddf76126effa8db4880c3a24fe2152b",
		ToAddress:   katToCIP37,
		Nonce: "0", GasPriceDrip: "1", GasLimit: "21000",
		ValueDrip: "1", StorageLimit: "0", EpochHeight: "1", ChainID: "1",
		SigningPubKey: strings.Repeat("AB", 65),
	}
	if _, err := conflux.Prepare(plan); err == nil {
		t.Fatal("expected eSpace/hex address rejected on Core plan")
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
		sb := make([]byte, 32)
		copy(sb[32-len(s.Bytes()):], s.Bytes())
		copy(sig65[32:64], sb)
		sig65[64] ^= 1
	}
	return sig65
}
