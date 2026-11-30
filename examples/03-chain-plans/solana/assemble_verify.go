// Catalog slot 03 — Solana native transfer (offline).
//
// Teaches the FROST-family plan path for SOL:
//	Lookup("solana") → Prepare (message bytes) → Ed25519.Sign → Assemble → VerifySigned
//
// Fee payer pubkey must match the signing key. recentBlockhash is a 32-byte
// base58 value (placeholder bytes here — not a live cluster hash).
//
// Run: go run ./solana
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdksol "github.com/moatsign/moatsign-mpc-sdk/solana"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	feePayer, err := sdksol.AddressFromPubKey(pub)
	if err != nil {
		return err
	}

	// Deterministic fake recipient / blockhash — keeps the example dependency-light.
	recipPub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range recipPub {
		recipPub[i] = 9
	}
	recip, err := sdksol.AddressFromPubKey(recipPub)
	if err != nil {
		return err
	}
	var bh [32]byte
	for i := range bh {
		bh[i] = 7
	}
	blockhash, err := sdksol.AddressFromPubKey(bh[:])
	if err != nil {
		return err
	}

	plan := sdksol.TransferPlan{
		Network:         "localnet",
		RecentBlockhash: blockhash,
		FeePayerPubKey:  feePayer,
		RecipientPubKey: recip,
		Lamports:        1_000_000,
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}

	a, err := chainplan.Lookup("solana")
	if err != nil {
		return err
	}
	// Payload is the legacy Message bytes (not a 32-byte digest).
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
	fmt.Printf("PASS solana native feePayer=%s rawLen=%d\n", feePayer, len(raw))
	return nil
}
