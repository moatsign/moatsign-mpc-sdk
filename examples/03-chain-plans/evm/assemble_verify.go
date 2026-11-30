// Catalog slot 03 — EVM frozen-plan cookbook (offline).
//
// What this example teaches
//--------------------------
// Callers freeze a transfer as JSON-shaped plan bytes, then:
//
//	Prepare  → signing digests (what MPC / a local key must sign)
//	Assemble → raw transaction from plan + signatures
//	VerifySigned → recover sender / check binding
//
// Two equivalent call surfaces are shown:
//  1) chainplan.Lookup("evm") + []byte plan  — same shape Host SubmitSign uses
//  2) evm.Prepare / Assemble / VerifySigned  — typed package API
//
// Local crypto.Sign stands in for threshold MPC so the kernel path is runnable
// without nodes. That is NOT custody / mainnet evidence (chainId 31337 = anvil).
//
// Run: go run ./evm
package main

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

func main() {
	if err := runNative(); err != nil {
		log.Fatalf("native: %v", err)
	}
	if err := runERC20(); err != nil {
		log.Fatalf("erc20: %v", err)
	}
}

// runNative builds an EIP-1559 native transfer in-process, then exercises the
// Host-shaped path: Lookup → Prepare → Sign → Assemble → VerifySigned.
func runNative() error {
	// Ephemeral key: in production the digest is signed by the MPC cluster.
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()

	// Build the frozen plan as a typed struct, then marshal — same bytes you
	// would put in SubmitSignRequest.Plan.
	plan := evm.TransferPlan{
		ChainID:              "31337",
		From:                 from,
		To:                   "0x1111111111111111111111111111111111111111",
		Nonce:                3,
		Value:                "1000000000000000000",
		Gas:                  21000,
		Kind:                 evm.KindEIP1559,
		PlanKind:             evm.PlanKindNative,
		MaxFeePerGas:         "2000000000",
		MaxPriorityFeePerGas: "1000000000",
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}

	// Profile registry: "evm" (aliases: ethereum, …).
	a, err := chainplan.Lookup("evm")
	if err != nil {
		return err
	}

	// Prepare validates the plan and returns digest inputs (usually one, id "0").
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("want 1 signing input, got %d", len(inputs))
	}

	// Sign the 32-byte tx hash (secp256k1, 65-byte R||S||V with V in {0,1}).
	sig, err := crypto.Sign(inputs[0].Payload, key)
	if err != nil {
		return err
	}

	raw, err := a.Assemble(body, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	// VerifySigned re-derives the sender from the raw tx and checks plan.from.
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS evm native assemble/verify from=%s rawLen=%d\n", from, len(raw))
	return nil
}

// runERC20 shows planKind=erc20-transfer via the typed evm package.
// Note the spelling: Prepare accepts "erc20-transfer" (hyphen), not underscore.
func runERC20() error {
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()

	plan := evm.TransferPlan{
		ChainID:              "31337",
		From:                 from,
		To:                   "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // token contract
		Token:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // must equal To
		Recipient:            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Nonce:                7,
		Value:                "1000000", // token amount (outer ETH value forced to 0)
		Gas:                  65000,
		Kind:                 evm.KindEIP1559,
		PlanKind:             evm.PlanKindERC20Transfer,
		MaxFeePerGas:         "2000000000",
		MaxPriorityFeePerGas: "1000000000",
		// Data may be omitted: Prepare packs transfer(recipient, amount) ABI.
	}

	prepared, err := evm.Prepare(plan)
	if err != nil {
		return err
	}
	if prepared.TokenContract == "" || prepared.To == "" {
		return fmt.Errorf("erc20 extract token=%q to=%q", prepared.TokenContract, prepared.To)
	}

	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		return err
	}
	raw, err := evm.Assemble(plan, []evm.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	// Typed API takes expectedFrom as a plain address string.
	if err := evm.VerifySigned(raw, from); err != nil {
		return err
	}
	fmt.Printf("PASS evm erc20-transfer assemble/verify from=%s\n", from)
	return nil
}
