package sui_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	sdksui "github.com/moatsign/moatsign-mpc-sdk/sui"
	"golang.org/x/crypto/blake2b"
)

// Fixed vectors: Sui address == 0x||hex(BLAKE2b-256(0x00||pubkey)). Aligns with
// Mysten single-key Ed25519 address encoding (not SLIP-0010 path derivation).
func TestAddressVectorsMatchBlake2bFlaggedPubkey(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	h, err := blake2b.New256(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(pub)
	want := "0x" + hex.EncodeToString(h.Sum(nil))
	got, err := sdksui.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("address %s want %s", got, want)
	}
	if err := sdksui.ValidateAddress(got); err != nil {
		t.Fatal(err)
	}
}
