// Package conflux_test verifies Core Space address and signed-transaction contracts.
package conflux_test

import (
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/moatsign/moatsign-mpc-sdk/conflux"
)

// Known-answer vectors cover CIP-37 encoding and a BIP-39-derived public key.
const (
	katPrivHex     = "15aec8aed073713e8abe0191ef56328872dad9a77261e447c582905ced2ab899"
	katHexAddr     = "18416599fddf76126effa8db4880c3a24fe2152b"
	katCfxtestAddr = "cfxtest:aapec3p391t1pexs98yr0wea2sve92uzfpwr4c6m0u"
	katCfxAddr     = "cfx:aapec3p391t1pexs98yr0wea2sve92uzfp2gkw4aw4"
	cip37KnownHex  = "1a2f80341409639ea6a35bbcab8299066109aa55"
	cip37KnownTest = "cfxtest:aarc9abycue0hhzgyrr53m6cxedgccrmmy8m50bu1p"
	cip37KnownMain = "cfx:aarc9abycue0hhzgyrr53m6cxedgccrmmyybjgh4xg"
)

func TestCIP37OfficialEncodeVector(t *testing.T) {
	var hexAddr [20]byte
	b, err := hex.DecodeString(cip37KnownHex)
	if err != nil {
		t.Fatal(err)
	}
	copy(hexAddr[:], b)
	gotTest, err := conflux.EncodeCIP37(hexAddr, true)
	if err != nil {
		t.Fatal(err)
	}
	if gotTest != cip37KnownTest {
		t.Fatalf("cfxtest = %q, want %q", gotTest, cip37KnownTest)
	}
	gotMain, err := conflux.EncodeCIP37(hexAddr, false)
	if err != nil {
		t.Fatal(err)
	}
	if gotMain != cip37KnownMain {
		t.Fatalf("cfx = %q, want %q", gotMain, cip37KnownMain)
	}
}

func TestAddressKATFrom503Path(t *testing.T) {
	privBytes, err := hex.DecodeString(katPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()

	hexAddr, err := conflux.HexAddressFromUncompressedPubkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(hexAddr[:]) != katHexAddr {
		t.Fatalf("hex = %x, want %s", hexAddr, katHexAddr)
	}

	gotTest, err := conflux.AddressFromUncompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if gotTest != katCfxtestAddr {
		t.Fatalf("cfxtest = %q, want %q", gotTest, katCfxtestAddr)
	}
	gotMain, err := conflux.AddressFromUncompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	if gotMain != katCfxAddr {
		t.Fatalf("cfx = %q, want %q", gotMain, katCfxAddr)
	}
}

func TestNormalizeStripsTypeUser(t *testing.T) {
	verbose := "cfxtest:type.user:aapec3p391t1pexs98yr0wea2sve92uzfpwr4c6m0u"
	got := conflux.NormalizeAddress(verbose)
	if got != katCfxtestAddr {
		t.Fatalf("normalize = %q, want %q", got, katCfxtestAddr)
	}
}

func TestValidateAddressRejectsEspace(t *testing.T) {
	if err := conflux.ValidateAddress(katCfxtestAddr); err != nil {
		t.Fatalf("valid: %v", err)
	}
	for _, bad := range []string{
		"0x18416599fddf76126effa8db4880c3a24fe2152b",
		"cfx:aapec3p391t1pexs98yr0wea2sve92uzfpwr4c6m0u", // wrong checksum for main net of same payload body? actually different checksum
		"",
		"notanaddr",
	} {
		if err := conflux.ValidateAddress(bad); err == nil {
			t.Fatalf("expected reject for %q", bad)
		}
	}
}
