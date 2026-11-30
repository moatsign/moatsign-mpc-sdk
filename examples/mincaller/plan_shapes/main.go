// Catalog slot 06 helper — multi-family plan *shapes* built in Go (no JSON files).
//
// mincaller Host Accept is still EVM-only for TSS today. This demo shows how
// TRON / Solana / EVM plan structs marshal to the same SubmitSignRequest.Plan
// byte shape, and that EVM plans Recognize + Prepare via chainplan.
//
// Full offline assemble/verify for each family lives under examples/03-chain-plans.
//
// Run: go run ./plan_shapes
package main

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/solana"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func main() {
	if err := runEVM(); err != nil {
		log.Fatalf("evm: %v", err)
	}
	if err := runTRONShape(); err != nil {
		log.Fatalf("tron: %v", err)
	}
	if err := runSolanaShape(); err != nil {
		log.Fatalf("solana: %v", err)
	}
}

func runEVM() error {
	plan := evm.TransferPlan{
		ChainID: "31337", From: "0x1111111111111111111111111111111111111111",
		To: "0x2222222222222222222222222222222222222222",
		Nonce: 0, Value: "1000000000000000", Gas: 21000,
		Kind: evm.KindEIP1559, PlanKind: evm.PlanKindNative,
		MaxFeePerGas: "2000000000", MaxPriorityFeePerGas: "1000000000",
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	a, err := chainplan.Lookup("evm")
	if err != nil {
		return err
	}
	if !a.Recognize(body) {
		return fmt.Errorf("Recognize failed")
	}
	if _, err := a.Prepare(body); err != nil {
		return err
	}
	fmt.Printf("PASS evm plan Recognize/Prepare (%d bytes)\n", len(body))
	return nil
}

func runTRONShape() error {
	// Placeholder Base58 — shape only; do not Prepare without real addresses.
	plan := tron.TransferPlan{
		Network: "nile", PlanKind: tron.PlanKindNative,
		OwnerAddress: "TOwnerPlaceholder____________", ToAddress: "TToPlaceholder______________",
		AmountSun: "1000000",
		RefBlockBytes: "00ab", RefBlockNum: "171", RefBlockHash: "1122334455667788",
		ExpirationMS: "1800000000000", PermissionID: "0",
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	if _, err := chainplan.Lookup("tron"); err != nil {
		return err
	}
	fmt.Printf("PASS tron plan shape marshaled (%d bytes, planKind=%s)\n", len(body), plan.PlanKind)
	return nil
}

func runSolanaShape() error {
	plan := solana.TransferPlan{
		Network: "localnet",
		RecentBlockhash: "11111111111111111111111111111111",
		FeePayerPubKey:  "FeePayer1111111111111111111111111",
		RecipientPubKey: "Recipient11111111111111111111111",
		Lamports:        1_000_000,
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	if _, err := chainplan.Lookup("solana"); err != nil {
		return err
	}
	fmt.Printf("PASS solana plan shape marshaled (%d bytes)\n", len(body))
	return nil
}
