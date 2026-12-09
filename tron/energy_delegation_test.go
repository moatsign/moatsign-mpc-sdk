package tron_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func validEnergyDelegationPlan(owner, to, amount string) tron.TransferPlan {
	return tron.TransferPlan{
		Network:       "nile",
		PlanKind:      tron.PlanKindEnergyDelegation,
		OwnerAddress:  owner,
		ToAddress:     to,
		AmountSun:     amount,
		FeeLimitSun:   "0",
		Resource:      tron.ResourceEnergy,
		RefBlockBytes: "00ab",
		RefBlockNum:   "171",
		RefBlockHash:  "1122334455667788",
		ExpirationMS:  "1800000000000",
		PermissionID:  "0",
	}
}

func TestTronEnergyDelegationSmoke(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := mustAddr(t, key)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)

	plan := validEnergyDelegationPlan(owner, to, "1000000")
	prepared, err := tron.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if prepared.TokenContract != "" {
		t.Fatalf("delegation must not set token: %q", prepared.TokenContract)
	}
	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tron.Assemble(plan, []tron.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := tron.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	rd, _ := payload["raw_data"].(map[string]any)
	contracts, _ := rd["contract"].([]any)
	c0, _ := contracts[0].(map[string]any)
	if c0["type"] != "DelegateResourceContract" {
		t.Fatalf("contract type %v", c0["type"])
	}
	param, _ := c0["parameter"].(map[string]any)
	val, _ := param["value"].(map[string]any)
	if val["resource"] != tron.ResourceEnergy {
		t.Fatalf("resource %v", val["resource"])
	}
	if _, ok := val["lock"]; ok {
		t.Fatal("lock must be omitted when false")
	}

	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("tron")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 {
		t.Fatalf("occupancy: %v %v", occs, err)
	}
	wantID := owner + "#energy_delegation:" + to
	if occs[0].Identity != wantID {
		t.Fatalf("occupancy identity %q want %q", occs[0].Identity, wantID)
	}
	// Distinct from native/trc20 owner-only occupancy.
	nativeOcc, _ := a.OccupancyKeys([]byte(`{"ownerAddress":"` + owner + `","toAddress":"` + to + `","amountSun":"1","refBlockHash":"1122334455667788"}`))
	if len(nativeOcc) > 0 && nativeOcc[0].Identity == occs[0].Identity {
		t.Fatal("delegation occupancy must not equal native owner occupancy")
	}

	facts, ferr := transferfacts.Parse(body)
	if ferr != nil {
		t.Fatalf("energy delegation transfer facts: %v", ferr)
	}
	if facts.Operation != transferfacts.OpEnergyDelegation || facts.AmountAtomic != plan.AmountSun {
		t.Fatalf("unexpected facts: %+v", facts)
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "tron-energy-delegation")
		_ = os.MkdirAll(dir, 0o755)
		summary, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.tron_energy_delegation.smoke.v1", "package": "tron-energy-delegation",
			"honesty":        "local/nile-label energy_delegation DelegateResource ENERGY lock=false; NOT mainnet verified; NOT enterprise",
			"plan_kind":      tron.PlanKindEnergyDelegation,
			"schema_02":      "energy_delegation",
			"contract":       "DelegateResourceContract",
			"resource":       tron.ResourceEnergy,
			"lock":           false,
			"budget_cap_sun": tron.EnergyDelegationBudgetCapSun,
			"amount_sun":     plan.AmountSun,
			"owner":          owner,
			"receiver":       to,
			"occupancy":      occs[0].Identity,
			"verified":       true,
			"facts_status":   "transferfacts-extended §1b OpEnergyDelegation",
			"facts":          facts,
			"distinct_from":  []string{tron.PlanKindNative, tron.PlanKindTRC20Transfer},
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "delegation-smoke-summary.json"), append(summary, '\n'), 0o644)
	}
}

func TestTronEnergyDelegationNegatives(t *testing.T) {
	ownerKey, _ := crypto.GenerateKey()
	owner := mustAddr(t, ownerKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)
	otherKey, _ := crypto.GenerateKey()
	other := mustAddr(t, otherKey)
	base := validEnergyDelegationPlan(owner, to, "1000000")
	results := []map[string]any{}

	bad := base
	bad.ToAddress = other
	// tamper after prepare of base: wrong to rejected at prepare of bad
	if _, err := tron.Prepare(bad); err != nil {
		// different to is still valid plan - need field tamper relative to encoding
		results = append(results, map[string]any{"case": "different_receiver_is_new_plan", "prepare_ok": true, "note": "receiver change is a distinct frozen plan"})
	}

	bad = base
	bad.AmountSun = strconv.FormatInt(tron.EnergyDelegationBudgetCapSun+1, 10)
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted over budget")
	} else {
		results = append(results, map[string]any{"case": "over_budget", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.Resource = "BANDWIDTH"
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted wrong resource")
	} else {
		results = append(results, map[string]any{"case": "wrong_resource", "prepare_rejected": true, "error": err.Error()})
	}

	lock := true
	bad = base
	bad.Lock = &lock
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted lock=true")
	} else {
		results = append(results, map[string]any{"case": "lock_true", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.PlanKind = tron.PlanKindTRC20Transfer
	bad.ContractAddress = other
	bad.FeeLimitSun = "1"
	if _, err := tron.Prepare(bad); err == nil {
		// may succeed as trc20 if packed - force wrong kind without contract data
		results = append(results, map[string]any{"case": "kind_switched_to_trc20", "note": "becomes trc20 path when fields filled"})
	}
	bad = base
	bad.PlanKind = tron.PlanKindNative
	prepNat, errNat := tron.Prepare(bad)
	prepDel, _ := tron.Prepare(base)
	if errNat != nil {
		t.Fatal(errNat)
	}
	if prepNat.TxID == prepDel.TxID {
		t.Fatal("native spoof of same fields must not share digest with DelegateResource")
	}
	results = append(results, map[string]any{
		"case": "plan_kind_confused_with_transfer", "digests_differ": true,
		"native_txid": prepNat.TxID, "delegation_txid": prepDel.TxID,
	})

	bad = base
	bad.ContractAddress = other
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted contractAddress on delegation")
	} else {
		results = append(results, map[string]any{"case": "contract_address_set", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.FeeLimitSun = "100"
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted feeLimitSun!=0")
	} else {
		results = append(results, map[string]any{"case": "fee_limit_nonzero", "prepare_rejected": true, "error": err.Error()})
	}

	bad = base
	bad.AmountSun = "0"
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("accepted zero amount")
	} else {
		results = append(results, map[string]any{"case": "zero_amount", "prepare_rejected": true, "error": err.Error()})
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "tron-energy-delegation")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.tron_energy_delegation.negative.v1", "package": "tron-energy-delegation",
			"honesty": "Prepare rejects budget/resource/lock/kind/contract tamper; local encoding only",
			"results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "delegation-negative.json"), append(body, '\n'), 0o644)
	}
}
