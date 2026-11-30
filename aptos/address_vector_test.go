package aptos_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/aptos"
	"golang.org/x/crypto/sha3"
)

// Signer-aligned vector: seed 01..20 → known aptos_hex address.
func TestAddressVectorsMatchSignerSHA3(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	wantPub := "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
	if hex.EncodeToString(pub) != wantPub {
		t.Fatalf("pubkey %s want %s", hex.EncodeToString(pub), wantPub)
	}
	h := sha3.New256()
	_, _ = h.Write(pub)
	_, _ = h.Write([]byte{0x00})
	want := "0x" + hex.EncodeToString(h.Sum(nil))
	const wantAddr = "0xb6bbeddd149a70b603089e5a1e4e259c39d6cbfb0139265b1d4bd79eaf790b03"
	if want != wantAddr {
		t.Fatalf("fixture drift: %s", want)
	}
	got, err := aptos.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantAddr {
		t.Fatalf("address %s want %s", got, wantAddr)
	}
}
