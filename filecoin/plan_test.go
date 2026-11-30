package filecoin_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
	"golang.org/x/crypto/blake2b"
)

// Known-answer vectors pin CBOR serialization, message CID, and recoverable signatures.
const (
	// CIDv1 uses dag-cbor and the BLAKE2b-256 multihash.
	katMessageCIDHex = "0171a0e40220c6d6e94a4c01fb186143fc59b5299624a785f71bc53a5d8ad61fbe3943539ddc"
	katToPrivHex     = "0000000000000000000000000000000000000000000000000000000000000001"
)

func TestMessageSignKAT(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()
	to := mustAltF1(t)

	plan := filecoin.TypedPlanV1{
		Schema:            filecoin.PlanSchemaName,
		SchemaVersion:     filecoin.PlanSchemaVersion,
		FromAddress:       katMainnetAddr,
		ToAddress:         to,
		Nonce:             "0",
		ValueAttoFIL:      "1000000000000000000",
		GasLimit:          "10000000",
		GasFeeCapAttoFIL:  "100",
		GasPremiumAttoFIL: "100",
		SigningPubKey:     strings.ToUpper(hex.EncodeToString(pub)),
	}
	if err := filecoin.ValidatePlan(plan); err != nil {
		t.Fatalf("ValidatePlan: %v", err)
	}

	signed, err := filecoin.SignTypedPlanV1(privBytes, plan)
	if err != nil {
		t.Fatalf("SignTypedPlanV1: %v", err)
	}
	if signed.SignatureType != filecoin.SignatureTypeSecp256k1 {
		t.Fatalf("type=%d", signed.SignatureType)
	}
	if len(signed.Signature) != 65 {
		t.Fatalf("sig len=%d", len(signed.Signature))
	}
	cidHex := hex.EncodeToString(signed.MessageCID)
	if cidHex != katMessageCIDHex {
		t.Fatalf("CID = %s, want frozen %s", cidHex, katMessageCIDHex)
	}

	digest := blake2b.Sum256(signed.MessageCID)
	compact := make([]byte, 65)
	compact[0] = signed.Signature[64] + 27
	copy(compact[1:], signed.Signature[:64])
	recovered, _, err := ecdsa.RecoverCompact(compact, digest[:])
	if err != nil {
		t.Fatalf("RecoverCompact: %v", err)
	}
	if !recovered.IsEqual(key.PubKey()) {
		t.Fatal("recovered pubkey mismatch")
	}

	signed2, err := filecoin.SignTypedPlanV1(privBytes, plan)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(signed2.MessageCID) != katMessageCIDHex {
		t.Fatal("CID unstable across resign")
	}
}

func mustAltF1(t *testing.T) string {
	t.Helper()
	alt, _ := hex.DecodeString(katToPrivHex)
	pub := secp256k1.PrivKeyFromBytes(alt).PubKey().SerializeUncompressed()
	addr, err := filecoin.F1AddressFromUncompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	if addr == katMainnetAddr {
		t.Fatal("alt address collided with from")
	}
	return addr
}
