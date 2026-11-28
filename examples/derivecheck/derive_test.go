// Package derivecheck is an external empty-module smoke for DerivePublic address
// encoding. Copy this directory to a temp folder, set GOPROXY to the frozen
// file:// modproxy (GOWORK=off, no replace), then: go mod tidy && go test -count=1 -v .
package derivecheck_test

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

const vectorSeedHex = "000102030405060708090a0b0c0d0e0f"

func vectorAccount(t *testing.T) (parentPub, chainCode []byte) {
	t.Helper()
	seed, err := hex.DecodeString(vectorSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	node, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []uint32{44, 60, 0} {
		node, err = node.Derive(i + hdkeychain.HardenedKeyStart)
		if err != nil {
			t.Fatal(err)
		}
	}
	pubNode, err := node.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	raw := base58.Decode(pubNode.String())
	if len(raw) < 78 {
		t.Fatalf("xpub len %d", len(raw))
	}
	chain := append([]byte(nil), raw[13:45]...)
	comp := append([]byte(nil), raw[45:78]...)
	ext := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:],
		comp,
		chain,
		[]byte{0, 0, 0, 0},
		0,
		0,
		false,
	)
	ec, err := ext.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return ec.SerializeUncompressed(), chain
}

func TestDerivePublicBTCRegtestIndependentVector(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "btc", Network: "regtest",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(got.Address, "0x") {
		t.Fatalf("btc/regtest returned EVM address %s", got.Address)
	}
	ad, err := chainplan.Lookup("btc")
	if err != nil {
		t.Fatal(err)
	}
	want, err := ad.Address(got.PublicKey, "regtest")
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != want {
		t.Fatalf("sdk=%s independent=%s", got.Address, want)
	}
	t.Logf("PASS btc/regtest addr=%s", got.Address)
}

func TestDerivePublicEVMPositiveControl(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "evm", Network: "anvil",
	})
	if err != nil {
		t.Fatal(err)
	}
	ad, _ := chainplan.Lookup("evm")
	want, err := ad.Address(got.PublicKey, "anvil")
	if err != nil {
		t.Fatal(err)
	}
	if !ad.AddressesEqual(got.Address, want, "anvil") {
		t.Fatalf("sdk=%s adapter=%s", got.Address, want)
	}
	t.Logf("PASS evm/anvil addr=%s", got.Address)
}