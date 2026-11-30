package solana_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdksol "github.com/moatsign/moatsign-mpc-sdk/solana"
	"github.com/mr-tron/base58"
)

// Fixed vectors: Solana address == base58(Ed25519 pubkey). Aligns with signer
// encoding (not SLIP-0010 path derivation — that is P3-E2).
func TestAddressVectorsMatchBase58PubkeyEncoding(t *testing.T) {
	// Deterministic 32-byte seed → known pubkey/address pair.
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	want := base58.Encode(pub)
	got, err := sdksol.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("address %s want %s", got, want)
	}
	raw, err := sdksol.DecodeAddress(got)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(raw) != hex.EncodeToString(pub) {
		t.Fatalf("roundtrip mismatch")
	}
}
