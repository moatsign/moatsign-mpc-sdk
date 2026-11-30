package near_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/near"
)

// Signer-aligned: seed bytes.Repeat(0x06, 32) → known near_implicit address.
func TestAddressVectorsMatchSignerImplicitHex(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x06
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	const wantAddr = "8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17"
	if hex.EncodeToString(pub) != wantAddr {
		t.Fatalf("pubkey %s want %s", hex.EncodeToString(pub), wantAddr)
	}
	got, err := near.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantAddr {
		t.Fatalf("address %s want %s", got, wantAddr)
	}
	pk, err := near.FormatNearPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	const wantPK = "ed25519:AKkzLhjhyFtM9j7WAhbaqYpFe49cXeJBg2kzLRC2PnNa"
	if pk != wantPK {
		t.Fatalf("public_key %s want %s", pk, wantPK)
	}
}

func TestAddressVectorsMatchDerivePath397(t *testing.T) {
	// Documented SLIP-0010 derive vector publicHex for m/44'/397'/0' (seed 000102…0f).
	// This package does not derive; only pins the near_implicit encoding of that pubkey.
	const pubHex = "e0490dbeace67bbf25c9510eca419398c39e012c3d6b2741f50cf7e4051f7bf7"
	raw, err := hex.DecodeString(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	got, err := near.AddressFromPubKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != pubHex {
		t.Fatalf("near_implicit %s want %s", got, pubHex)
	}
}
