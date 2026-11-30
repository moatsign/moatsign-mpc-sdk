// BIP32 non-hardened public derivation (secp): BTC regtest + EVM anvil.
//
// Pattern for callers:
//	Open(Config{TenantID}) — Host optional for DerivePublic with parent material
//	DerivePublic(ParentPub, ChainCode, Path, Profile, Network)
//	cross-check address via chainplan.Lookup(profile).Address
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

const vectorSeedHex = "000102030405060708090a0b0c0d0e0f"

// vectorAccount independently derives m/44'/60'/0' parent pub + chain code
// as an external ground truth (not taken from the SDK internals).
func vectorAccount() (parentPub, chainCode []byte, err error) {
	seed, err := hex.DecodeString(vectorSeedHex)
	if err != nil {
		return nil, nil, err
	}
	node, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, nil, err
	}
	for _, i := range []uint32{44, 60, 0} {
		node, err = node.Derive(i + hdkeychain.HardenedKeyStart)
		if err != nil {
			return nil, nil, err
		}
	}
	pubNode, err := node.Neuter()
	if err != nil {
		return nil, nil, err
	}
	raw := base58.Decode(pubNode.String())
	if len(raw) < 78 {
		return nil, nil, fmt.Errorf("xpub len %d", len(raw))
	}
	chain := append([]byte(nil), raw[13:45]...)
	comp := append([]byte(nil), raw[45:78]...)
	ext := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:],
		comp, chain, []byte{0, 0, 0, 0}, 0, 0, false,
	)
	ec, err := ext.ECPubKey()
	if err != nil {
		return nil, nil, err
	}
	return ec.SerializeUncompressed(), chain, nil
}

func runBIP32BTCAndEVM() error {
	parent, chain, err := vectorAccount()
	if err != nil {
		return err
	}
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		return err
	}
	defer c.Close()
	ctx := context.Background()

	gotBTC, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "btc", Network: "regtest",
	})
	if err != nil {
		return err
	}
	if strings.HasPrefix(gotBTC.Address, "0x") {
		return fmt.Errorf("btc returned EVM address %s", gotBTC.Address)
	}
	adBTC, err := chainplan.Lookup("btc")
	if err != nil {
		return err
	}
	wantBTC, err := adBTC.Address(gotBTC.PublicKey, "regtest")
	if err != nil {
		return err
	}
	if gotBTC.Address != wantBTC {
		return fmt.Errorf("btc sdk=%s independent=%s", gotBTC.Address, wantBTC)
	}
	fmt.Printf("PASS btc/regtest addr=%s\n", gotBTC.Address)

	gotEVM, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "evm", Network: "anvil",
	})
	if err != nil {
		return err
	}
	adEVM, _ := chainplan.Lookup("evm")
	wantEVM, err := adEVM.Address(gotEVM.PublicKey, "anvil")
	if err != nil {
		return err
	}
	if !adEVM.AddressesEqual(gotEVM.Address, wantEVM, "anvil") {
		return fmt.Errorf("evm sdk=%s adapter=%s", gotEVM.Address, wantEVM)
	}
	fmt.Printf("PASS evm/anvil addr=%s\n", gotEVM.Address)
	return nil
}
