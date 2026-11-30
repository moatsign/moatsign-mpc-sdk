// Cardano Icarus soft-derive from an account XPub (Path B material).
//
// Callers supply ParentPub + ChainCode from a share (or account descriptor)
// plus CardanoAccount, then DerivePublic with CIP-1852 path m/1852'/1815'/0'/role/index.
package main

import (
	"context"
	"encoding/hex"
	"fmt"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarusmpc"
)

const (
	cip0003EntropyHex   = "46e62370a138a182a498b8e2885bc032379ddf38"
	cip0003Payment0Addr = "addr_test1vqv7qlaucathxkwkc503ujw0rv9lfj2rkj96feyst2rs9eqqyas5r"
)

func runCardanoIcarus() error {
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		return err
	}
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		return err
	}
	mat, err := icarusmpc.ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		return err
	}
	pub, cc, err := icarusmpc.PublicFromShare(mat.Shares[1])
	if err != nil {
		return err
	}

	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		return err
	}
	defer c.Close()
	acct := uint32(0)
	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		WalletID: "wallet/cardano-ex", ParentKeyRef: "wallet/cardano-ex",
		ParentPub: pub, ChainCode: cc, Path: "m/1852'/1815'/0'/0/0",
		Profile: "cardano", Network: "preprod", CardanoAccount: &acct,
	})
	if err != nil {
		return err
	}
	if got.Address != cip0003Payment0Addr {
		return fmt.Errorf("addr=%s want %s", got.Address, cip0003Payment0Addr)
	}
	fmt.Printf("PASS cardano icarus soft-derive addr=%s\n", got.Address)
	return nil
}
