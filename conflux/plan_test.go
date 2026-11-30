package conflux_test

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/moatsign/moatsign-mpc-sdk/conflux"
)

// Known-answer vectors pin unsigned encoding and deterministic transaction signing.
const (
	katUnsignedRLPHex = "ea8001825208941a2f80341409639ea6a35bbcab8299066109aa55880de0b6b3a764000080830186a00180"
	katDigestHex      = "0c3d3f82106c1475da4760cc6e8aa2e76ca61be81b7d7a776654bd33c34572ca"
	katRawRLPHex      = "f86eea8001825208941a2f80341409639ea6a35bbcab8299066109aa55880de0b6b3a764000080830186a0018080a018c37a859c084b8874b5f481722222d3c2d03f17152027ac7a51490741058479a064ef499f7a3e57015e5337ff9a6a2d5f0e06c21d48ec0a5c75fde1cf8f34cb4e"
	katSigRHex        = "18c37a859c084b8874b5f481722222d3c2d03f17152027ac7a51490741058479"
	katSigSHex        = "64ef499f7a3e57015e5337ff9a6a2d5f0e06c21d48ec0a5c75fde1cf8f34cb4e"
	katToCIP37        = "cfxtest:aarc9abycue0hhzgyrr53m6cxedgccrmmy8m50bu1p"
)

func TestCoreTxSignKAT(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()

	plan := conflux.TypedPlanV1{
		Schema:        conflux.PlanSchemaName,
		SchemaVersion: conflux.PlanSchemaVersion,
		FromAddress:   katCfxtestAddr,
		ToAddress:     katToCIP37,
		Nonce:         "0",
		GasPriceDrip:  "1",
		GasLimit:      "21000",
		ValueDrip:     "1000000000000000000",
		StorageLimit:  "0",
		EpochHeight:   "100000",
		ChainID:       "1",
		SigningPubKey: strings.ToUpper(hex.EncodeToString(pub)),
	}
	if err := conflux.ValidatePlan(plan); err != nil {
		t.Fatalf("ValidatePlan: %v", err)
	}

	signed, err := conflux.SignTypedPlanV1(privBytes, plan)
	if err != nil {
		t.Fatalf("SignTypedPlanV1: %v", err)
	}
	if hex.EncodeToString(signed.UnsignedRLP) != katUnsignedRLPHex {
		t.Fatalf("unsigned RLP = %x, want %s", signed.UnsignedRLP, katUnsignedRLPHex)
	}
	if hex.EncodeToString(signed.Digest[:]) != katDigestHex {
		t.Fatalf("digest = %x, want %s", signed.Digest, katDigestHex)
	}
	if signed.V != 0 {
		t.Fatalf("v = %d, want 0", signed.V)
	}
	if signed.R.Text(16) != new(big.Int).SetBytes(mustHex(t, katSigRHex)).Text(16) {
		t.Fatalf("r = %s, want %s", signed.R.Text(16), katSigRHex)
	}
	if signed.S.Text(16) != new(big.Int).SetBytes(mustHex(t, katSigSHex)).Text(16) {
		t.Fatalf("s = %s, want %s", signed.S.Text(16), katSigSHex)
	}
	if hex.EncodeToString(signed.RawRLP) != katRawRLPHex {
		t.Fatalf("raw RLP = %x, want %s", signed.RawRLP, katRawRLPHex)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
