// Catalog slot 03 — Near native transfer (offline).
//
// Uses a fixed KAT plan + seed (same vectors as the SDK near package tests) so
// PublicKey / SignerID / BlockHash stay consistent and reproducible.
//
// Run: go run ./near
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/near"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	plan := near.TransferPlan{
		Network:       near.NetworkLocal,
		Schema:        near.PlanSchemaName,
		SchemaVersion: near.PlanSchemaVersion,
		SignerID:      "8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17",
		ReceiverID:    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
		PublicKey:     "ed25519:AKkzLhjhyFtM9j7WAhbaqYpFe49cXeJBg2kzLRC2PnNa",
		Nonce:         "1",
		BlockHash:     "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
		AmountYocto:   "1000000000000000000000000",
		Gas:           "0",
	}
	// Seed 0x06… matches the PublicKey above.
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x06
	}
	priv := ed25519.NewKeyFromSeed(seed)

	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	a, err := chainplan.Lookup("near")
	if err != nil {
		return err
	}
	// Prepare: schema/network checks + SHA-256 of Borsh-encoded tx.
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, inputs[0].Payload)
	raw, err := a.Assemble(body, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS near native rawLen=%d\n", len(raw))
	return nil
}
