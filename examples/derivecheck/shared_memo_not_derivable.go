// shared_memo chains (TON / Stellar / Algorand / Hedera) are not path-HD.
// DerivePublic must return ErrNotDerivable — deposit addressing uses a shared
// receive address plus memo/tag at the product layer.
package main

import (
	"context"
	"errors"
	"fmt"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
)

func runSharedMemoNotDerivable() error {
	parent, chain, err := vectorAccount()
	if err != nil {
		return err
	}
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		return err
	}
	defer c.Close()
	for _, prof := range []string{"ton", "stellar", "algorand", "hedera"} {
		_, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
			ParentPub: parent, ChainCode: chain, Path: "0/0",
			Profile: prof, Network: "testnet",
		})
		if !errors.Is(err, mpcsdk.ErrNotDerivable) {
			return fmt.Errorf("%s: got %v want ErrNotDerivable", prof, err)
		}
		fmt.Printf("PASS shared_memo %s → ErrNotDerivable\n", prof)
	}
	return nil
}
