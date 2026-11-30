package stellar_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdks "github.com/moatsign/moatsign-mpc-sdk/stellar"
)

// KAT: deterministic seed → StrKey (CRC16-XModem + RFC4648 base32 alphabet).
func TestAddressVectorDeterministicSeed(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	want := "GAB2CB576PHBBPQ5ODORRZ2LYCMWPZGWGCN2KDK7DXOIMZASKUY3QZ6Q"
	got, err := sdks.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("address %s want %s", got, want)
	}
	raw, err := sdks.DecodeAccountID(got)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(raw) != hex.EncodeToString(pub) {
		t.Fatal("roundtrip mismatch")
	}
}