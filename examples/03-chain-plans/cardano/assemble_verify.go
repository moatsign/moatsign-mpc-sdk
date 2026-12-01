// Catalog slot 03 — Cardano cardano_tx_v1 (Icarus Path B, offline).
//
// Flow shown to callers:
//	CIP-0003 entropy → Icarus root → Path B share import (2-of-3)
//	→ soft-derive payment/change/recv → ConvergeFeePlan
//	→ Prepare → icarusmpc.SignDerived → chainplan Assemble / VerifySigned
//
// Honesty: Path B can align with BIP39 import; Path A DKG does not promise
// Yoroi same-address. Local verify ≠ mainnet broadcast.
//
// Run: go run ./cardano
package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"strconv"

	"github.com/moatsign/moatsign-mpc-sdk/cardano"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarusmpc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

const cip0003EntropyHex = "46e62370a138a182a498b8e2885bc032379ddf38"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		return err
	}
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		return err
	}
	// account=0, threshold=2, n=3
	mat, err := icarusmpc.ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		return err
	}
	pay0, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 0, 0) // external/0
	if err != nil {
		return err
	}
	change, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 1, 0) // internal/0
	if err != nil {
		return err
	}
	recv, err := icarusmpc.SoftDeriveFromDescriptor(mat.Descriptor, 0, 1)
	if err != nil {
		return err
	}

	const (
		minFeeA = 44
		minFeeB = 155381
		input   = 5_000_000
		target  = 1_000_000
	)
	base := cardano.TypedPlanV1{
		Schema: cardano.PlanSchemaName, SchemaVersion: cardano.PlanSchemaVersion,
		NetworkID: "0", ProtocolMagic: "1",
		Inputs: []cardano.PlanInputV1{{
			TxHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			OutputIndex: "0", ValueLovelace: strconv.Itoa(input),
		}},
		RecipientAddress: recv.Address, ChangeAddress: change.Address,
		MinLovelace: "500000", TTL: "100000",
		MinFeeA: strconv.Itoa(minFeeA), MinFeeB: strconv.Itoa(minFeeB),
		SigningPubKey: pay0.PubHex, SpendingAddress: pay0.Address,
		DerivationPath: pay0.Path,
	}
	// Iteratively fold fee into change so the plan is self-consistent.
	plan, err := cardano.ConvergeFeePlan(base, input, target, 300)
	if err != nil {
		return err
	}

	parties := mat.Parties[:mat.Threshold]
	prep, err := cardano.Prepare(plan)
	if err != nil {
		return err
	}
	sr, err := icarusmpc.SignDerived(mat, 0, 0, prep.BodyHash, parties, icarusmpc.NewLabSecurity)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(sr.SignatureHex)
	if err != nil {
		return err
	}

	// Same Assemble/Verify surface a Host would use with plan JSON bytes.
	a, err := chainplan.Lookup("cardano")
	if err != nil {
		return err
	}
	body, err := cardano.MarshalPlan(plan)
	if err != nil {
		return err
	}
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("Prepare inputs=%d", len(inputs))
	}
	raw, err := a.Assemble(body, []chainplan.Signature{{InputID: inputs[0].InputID, Sig: sig}})
	if err != nil {
		return err
	}
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS cardano_tx_v1 assemble/verify spending=%s\n", pay0.Address)
	return nil
}
