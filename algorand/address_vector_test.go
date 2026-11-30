package algorand_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdka "github.com/moatsign/moatsign-mpc-sdk/algorand"
)

// KAT: deterministic seed → checksum-suffixed Base32 address.
func TestAddressVectorDeterministicSeed(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	want := "AOQQPP7TZYIL4HLQ3UMOOS6ATFT6JVRQTOSQ2XY53SDGIESVGG4MPFYUMQ"
	got, err := sdka.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("address %s want %s", got, want)
	}
	raw, err := sdka.DecodeAddress(got)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(raw) != hex.EncodeToString(pub) {
		t.Fatal("roundtrip mismatch")
	}
}