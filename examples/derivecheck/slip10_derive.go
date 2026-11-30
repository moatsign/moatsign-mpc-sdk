// SLIP-0010 hardened derivation for Ed25519 chains (Solana golden address).
//
// Unlike BIP32 non-hardened CKD from a parent pubkey, SLIP-0010 needs root
// shares + threshold so the client can reconstruct and harden-derive offline.
package main

import (
	"context"
	"encoding/hex"
	"fmt"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/slip10mpc"
)

const slip10VectorSeedHex = "000102030405060708090a0b0c0d0e0f"

func runSlip10Solana() error {
	seed, err := hex.DecodeString(slip10VectorSeedHex)
	if err != nil {
		return err
	}
	shares, err := slip10mpc.SplitRootFromSeed(seed, 3, 2)
	if err != nil {
		return err
	}
	out := make([]mpcsdk.Slip10RootShare, len(shares))
	for i, s := range shares {
		out[i] = mpcsdk.Slip10RootShare{Index: s.Index, Data: append([]byte(nil), s.Data...)}
	}

	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		return err
	}
	defer c.Close()
	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		Path: "m/44'/501'/0'/0'/0'", Profile: "solana", Network: "localnet",
		Slip10RootShares: out, Slip10Threshold: 2, Slip10DeriveSessionID: "ex-solana",
	})
	if err != nil {
		return err
	}
	const wantAddr = "FogvZaciRd1Sev47LVCdu3HPbwq35xDHRxoWLBA6o8vb"
	if got.Address != wantAddr {
		return fmt.Errorf("addr=%s want %s", got.Address, wantAddr)
	}
	fmt.Printf("PASS slip10 solana addr=%s\n", got.Address)
	return nil
}
