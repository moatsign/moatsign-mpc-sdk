// Package filecoin_test verifies robust-address and signed native-message contracts.
package filecoin_test

import (
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
)

// Known-answer vectors pin public-key-to-f1 derivation; HD path derivation is tested separately.
const (
	katPrivHex     = "e1808079c6734eff9a187c917455dc1b2c70385e13f1cd6cecc94978e57f7f76"
	katMainnetAddr = "f1qode47ievxlxzk6z2viuovedabmn3tq6t57uqhq"
)

func TestF1AddressKAT(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()

	got, err := filecoin.F1AddressFromUncompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	if got != katMainnetAddr {
		t.Fatalf("mainnet f1 = %q, want %q", got, katMainnetAddr)
	}

	testnet, err := filecoin.F1AddressFromUncompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	wantTest := "t" + katMainnetAddr[1:]
	if testnet != wantTest {
		t.Fatalf("testnet t1 = %q, want %q", testnet, wantTest)
	}
}

func TestValidateAddressRejectsOutOfScope(t *testing.T) {
	if err := filecoin.ValidateAddress(katMainnetAddr); err != nil {
		t.Fatalf("valid f1: %v", err)
	}
	for _, bad := range []string{
		"f3abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefgh",
		"f410aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"0xabc123",
		"f0abc",
		"",
	} {
		if err := filecoin.ValidateAddress(bad); err == nil {
			t.Fatalf("expected reject for %q", bad)
		}
	}
}

func TestRobustF1EqualIgnoresNetworkPrefix(t *testing.T) {
	t1 := "t" + katMainnetAddr[1:]
	if !filecoin.RobustF1Equal(katMainnetAddr, t1) {
		t.Fatal("f1 and t1 with same payload should match")
	}
	if filecoin.RobustF1Equal(katMainnetAddr, "f1qode47ievxlxzk6z2viuovedabmn3tq6t57uqhr") {
		t.Fatal("different payload must not match")
	}
}
