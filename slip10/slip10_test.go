package slip10_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/slip10"
)

// SLIP-0010 vector: seed 000102…0f, path m/0'
func TestDeriveEd25519HardenedVector(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	root, err := slip10.MasterFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 64 {
		t.Fatalf("root len %d", len(root))
	}
	child, pub, err := slip10.DeriveEd25519(root, "m/0'")
	if err != nil {
		t.Fatal(err)
	}
	if len(child) != 32 || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("child/pub sizes %d/%d", len(child), len(pub))
	}
	priv := ed25519.NewKeyFromSeed(child)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatal("pubkey mismatch")
	}
}

func TestParsePathRejectsNonHardened(t *testing.T) {
	if _, err := slip10.ParsePath("m/44'/501'/0"); err == nil {
		t.Fatal("expected non-hardened reject")
	}
}

func TestDeriveHardenedRejectsSoftIndex(t *testing.T) {
	key := make([]byte, 32)
	chain := make([]byte, 32)
	if _, _, err := slip10.DeriveHardened(key, chain, 0); err == nil {
		t.Fatal("soft index must fail")
	}
}
