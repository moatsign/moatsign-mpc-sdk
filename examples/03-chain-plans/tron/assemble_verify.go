// Catalog slot 03 — TRON frozen-plan cookbook (offline).
//
// Teaches:
//  - Native TRX: planKind=transfer via chainplan.Lookup("tron")
//  - TRC-20: planKind=trc20_transfer via the typed tron package
//  - Ref-block fields are part of the frozen plan (placeholders OK for local verify)
//
// Local secp256k1 signing ≠ threshold MPC. Network label "nile" ≠ mainnet funds.
//
// Run: go run ./tron
package main

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func main() {
	if err := runTransfer(); err != nil {
		log.Fatalf("transfer: %v", err)
	}
	if err := runTRC20(); err != nil {
		log.Fatalf("trc20: %v", err)
	}
}

func tronAddr(key *ecdsa.PrivateKey) (string, error) {
	// TRON addresses are Base58Check with 0x41 network prefix.
	return tron.AddressFromUncompressed(crypto.FromECDSAPub(&key.PublicKey))
}

func mustBig(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("bad amount %q", s)
	}
	return n, nil
}

func runTransfer() error {
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	owner, err := tronAddr(key)
	if err != nil {
		return err
	}
	toKey, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	to, err := tronAddr(toKey)
	if err != nil {
		return err
	}

	plan := tron.TransferPlan{
		Network:       "nile",
		PlanKind:      tron.PlanKindNative, // "transfer"
		OwnerAddress:  owner,
		ToAddress:     to,
		AmountSun:     "1000000",
		RefBlockBytes: "00ab",
		RefBlockNum:   "171",
		RefBlockHash:  "1122334455667788",
		ExpirationMS:  "1800000000000",
		PermissionID:  "0",
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}

	a, err := chainplan.Lookup("tron")
	if err != nil {
		return err
	}
	// Prepare hashes raw_data; payload is a SHA-256 digest for secp256k1.
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}
	sig, err := crypto.Sign(inputs[0].Payload, key)
	if err != nil {
		return err
	}
	raw, err := a.Assemble(body, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS tron transfer owner=%s rawLen=%d\n", owner, len(raw))
	return nil
}

func runTRC20() error {
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	owner, err := tronAddr(key)
	if err != nil {
		return err
	}
	contractKey, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	contract, err := tronAddr(contractKey)
	if err != nil {
		return err
	}
	toKey, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	to, err := tronAddr(toKey)
	if err != nil {
		return err
	}
	amt, err := mustBig("1000000")
	if err != nil {
		return err
	}
	// ABI-encode transfer(to, amount); Prepare rejects Data that disagrees with fields.
	data, err := tron.PackTRC20TransferData(to, amt)
	if err != nil {
		return err
	}
	plan := tron.TransferPlan{
		Network:         "nile",
		PlanKind:        tron.PlanKindTRC20Transfer,
		OwnerAddress:    owner,
		ToAddress:       to,
		ContractAddress: contract,
		AmountSun:       "1000000",
		FeeLimitSun:     "25000000",
		Data:            "0x" + hex.EncodeToString(data),
		RefBlockBytes:   "00ab",
		RefBlockNum:     "171",
		RefBlockHash:    "1122334455667788",
		ExpirationMS:    "1800000000000",
		PermissionID:    "0",
	}
	prepared, err := tron.Prepare(plan)
	if err != nil {
		return err
	}
	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		return err
	}
	raw, err := tron.Assemble(plan, []tron.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := tron.VerifySigned(raw, plan); err != nil {
		return err
	}
	fmt.Printf("PASS tron trc20_transfer owner=%s\n", owner)
	return nil
}
