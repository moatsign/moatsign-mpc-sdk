// Catalog slot 03 — TON V5R1 native transfer (offline).
//
// Teaches:
//  - AddressFromPubKey(pub, networkGlobalID) for the wallet address
//  - SigningPubKeyHex must match FromAddress or Prepare rejects
//  - Comment is optional memo; IncludeStateInit=true for seqno=0 deploy style
//
// Run: go run ./ton
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdkton "github.com/moatsign/moatsign-mpc-sdk/ton"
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
	netID := sdkton.NetworkGlobalIDTestnet // -3
	from, err := sdkton.AddressFromPubKey(pub, netID)
	if err != nil {
		return err
	}

	plan := sdkton.TransferPlan{
		NetworkGlobalID:  netID,
		FromAddress:      from,
		ToAddress:        "0:1111111111111111111111111111111111111111111111111111111111111111",
		AmountNanoTON:    100_000_000,
		Seqno:            0,
		ValidUntil:       2_000_000_000,
		SendMode:         sdkton.DefaultSendMode,
		Bounce:           false,
		Comment:          "example-memo",
		IncludeStateInit: true,
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}

	a, err := chainplan.Lookup("ton")
	if err != nil {
		return err
	}
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}
	// 32-byte digest → Ed25519 → BOC bytes from Assemble.
	sig := ed25519.Sign(priv, inputs[0].Payload)
	raw, err := a.Assemble(body, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS ton native from=%s rawLen=%d\n", from, len(raw))
	return nil
}
