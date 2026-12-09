package tron_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func stakeRefs() (refBytes, refNum, refHash, exp string) {
	return "00ab", "171", "1122334455667788", "1800000000000"
}

func baseStakePlan(kind, owner, to, amount string) tron.TransferPlan {
	rb, rn, rh, exp := stakeRefs()
	return tron.TransferPlan{
		Network: "nile", PlanKind: kind, OwnerAddress: owner, ToAddress: to,
		AmountSun: amount, FeeLimitSun: "0", Resource: tron.ResourceEnergy,
		RefBlockBytes: rb, RefBlockNum: rn, RefBlockHash: rh, ExpirationMS: exp, PermissionID: "0",
	}
}

func TestTronStakeV2AllSmoke(t *testing.T) {
	ownerKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := mustAddr(t, ownerKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)
	a, err := chainplan.Lookup("tron")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		plan       tron.TransferPlan
		contract   string
		occupancy  string
		wantAmount string
	}{
		{
			name: "freeze_balance_v2",
			plan: func() tron.TransferPlan {
				p := baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, "", "2000000")
				return p
			}(),
			contract: "FreezeBalanceV2Contract", occupancy: owner + "#freeze_balance_v2", wantAmount: "2000000",
		},
		{
			name:     "undelegate_resource",
			plan:     baseStakePlan(tron.PlanKindUndelegateResource, owner, to, "3000000"),
			contract: "UnDelegateResourceContract", occupancy: owner + "#undelegate_resource:" + to, wantAmount: "3000000",
		},
		{
			name:     "unfreeze_balance_v2",
			plan:     baseStakePlan(tron.PlanKindUnfreezeBalanceV2, owner, "", "4000000"),
			contract: "UnfreezeBalanceV2Contract", occupancy: owner + "#unfreeze_balance_v2", wantAmount: "4000000",
		},
		{
			name: "withdraw_expire_unfreeze",
			plan: func() tron.TransferPlan {
				p := baseStakePlan(tron.PlanKindWithdrawExpireUnfreeze, owner, "", "0")
				p.Resource = ""
				return p
			}(),
			contract: "WithdrawExpireUnfreezeContract", occupancy: owner + "#withdraw_expire_unfreeze", wantAmount: "0",
		},
	}

	smoke := []map[string]any{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(tc.plan)
			if !a.Recognize(body) {
				t.Fatal("Recognize false")
			}
			prepared, err := tron.Prepare(tc.plan)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if prepared.AmountSun != tc.wantAmount {
				t.Fatalf("amount %s want %s", prepared.AmountSun, tc.wantAmount)
			}
			sig, err := crypto.Sign(prepared.Inputs[0].Payload, ownerKey)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tron.Assemble(tc.plan, []tron.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
			if err != nil {
				t.Fatalf("Assemble: %v", err)
			}
			if err := tron.VerifySigned(raw, tc.plan); err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			rd, _ := payload["raw_data"].(map[string]any)
			contracts, _ := rd["contract"].([]any)
			c0, _ := contracts[0].(map[string]any)
			if c0["type"] != tc.contract {
				t.Fatalf("contract type %v want %s", c0["type"], tc.contract)
			}
			occs, err := a.OccupancyKeys(body)
			if err != nil || len(occs) != 1 || occs[0].Identity != tc.occupancy {
				t.Fatalf("occupancy %+v err=%v want %s", occs, err, tc.occupancy)
			}
			facts, ferr := transferfacts.Parse(body)
			if ferr != nil {
				t.Fatalf("stake v2 transfer facts for %s: %v", tc.name, ferr)
			}
			smoke = append(smoke, map[string]any{
				"plan_kind": tc.plan.PlanKind, "contract": tc.contract,
				"occupancy": tc.occupancy, "verified": true, "txid": prepared.TxID,
				"facts_operation": facts.Operation, "facts_amount": facts.AmountAtomic,
			})
		})
	}

	// Digests must all differ from each other and from native/delegation with similar amounts.
	native := tron.TransferPlan{
		PlanKind: tron.PlanKindNative, OwnerAddress: owner, ToAddress: to, AmountSun: "2000000",
		RefBlockBytes: "00ab", RefBlockNum: "171", RefBlockHash: "1122334455667788", ExpirationMS: "1800000000000",
	}
	pn, _ := tron.Prepare(native)
	seen := map[string]string{"native": pn.TxID}
	for _, tc := range cases {
		p, _ := tron.Prepare(tc.plan)
		for name, txid := range seen {
			if p.TxID == txid {
				t.Fatalf("%s shares digest with %s", tc.name, name)
			}
		}
		seen[tc.name] = p.TxID
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "tron-stake-v2")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.tron_stake_v2.smoke.v1", "package": "tron-stake-v2",
			"honesty": "local/nile-label Stake 2.0 four planKinds; ENERGY only; NOT mainnet; NOT enterprise",
			"cases":   smoke, "pass": true,
			"facts_status":  "transferfacts-extended §1b ops supported",
			"distinct_from": []string{tron.PlanKindNative, tron.PlanKindTRC20Transfer, tron.PlanKindEnergyDelegation},
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "stake-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestTronStakeV2Negatives(t *testing.T) {
	ownerKey, _ := crypto.GenerateKey()
	owner := mustAddr(t, ownerKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)
	otherKey, _ := crypto.GenerateKey()
	other := mustAddr(t, otherKey)
	a, _ := chainplan.Lookup("tron")
	results := []map[string]any{}

	// freeze: to must be empty
	bad := baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, to, "1")
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("freeze accepted toAddress")
	} else {
		results = append(results, map[string]any{"case": "freeze_with_to", "prepare_rejected": true, "error": err.Error()})
	}

	// freeze: BANDWIDTH rejected
	bad = baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, "", "1")
	bad.Resource = "BANDWIDTH"
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("freeze accepted BANDWIDTH")
	} else {
		results = append(results, map[string]any{"case": "freeze_bandwidth", "prepare_rejected": true, "error": err.Error()})
	}

	// freeze: contract rejected
	bad = baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, "", "1")
	bad.ContractAddress = other
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("freeze accepted contract")
	} else {
		results = append(results, map[string]any{"case": "freeze_contract", "prepare_rejected": true, "error": err.Error()})
	}

	// undelegate: missing to
	bad = baseStakePlan(tron.PlanKindUndelegateResource, owner, "", "1")
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("undelegate accepted empty to")
	} else {
		results = append(results, map[string]any{"case": "undelegate_empty_to", "prepare_rejected": true, "error": err.Error()})
	}

	// unfreeze: to must be empty
	bad = baseStakePlan(tron.PlanKindUnfreezeBalanceV2, owner, to, "1")
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("unfreeze accepted to")
	} else {
		results = append(results, map[string]any{"case": "unfreeze_with_to", "prepare_rejected": true, "error": err.Error()})
	}

	// withdraw: amount must be 0
	bad = baseStakePlan(tron.PlanKindWithdrawExpireUnfreeze, owner, "", "1")
	bad.Resource = ""
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("withdraw accepted nonzero amount")
	} else {
		results = append(results, map[string]any{"case": "withdraw_nonzero_amount", "prepare_rejected": true, "error": err.Error()})
	}

	// withdraw: resource must be empty
	bad = baseStakePlan(tron.PlanKindWithdrawExpireUnfreeze, owner, "", "0")
	if _, err := tron.Prepare(bad); err == nil {
		t.Fatal("withdraw accepted resource")
	} else {
		results = append(results, map[string]any{"case": "withdraw_with_resource", "prepare_rejected": true, "error": err.Error()})
	}

	// Recognize: freeze without to
	freezeOK := baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, "", "1")
	body, _ := json.Marshal(freezeOK)
	if !a.Recognize(body) {
		t.Fatal("Recognize should accept freeze without to")
	}
	results = append(results, map[string]any{"case": "recognize_freeze_no_to", "recognize": true})

	// Recognize: withdraw amount 0
	wd := baseStakePlan(tron.PlanKindWithdrawExpireUnfreeze, owner, "", "0")
	wd.Resource = ""
	body, _ = json.Marshal(wd)
	if !a.Recognize(body) {
		t.Fatal("Recognize should accept withdraw amount=0")
	}
	results = append(results, map[string]any{"case": "recognize_withdraw_zero", "recognize": true})

	// Confusion: freeze fields labeled as transfer must not share digest with freeze
	freeze := baseStakePlan(tron.PlanKindFreezeBalanceV2, owner, "", "2000000")
	asNative := freeze
	asNative.PlanKind = tron.PlanKindNative
	asNative.ToAddress = to
	pf, _ := tron.Prepare(freeze)
	// native with same amount but to set
	pn, err := tron.Prepare(asNative)
	if err != nil {
		t.Fatal(err)
	}
	if pf.TxID == pn.TxID {
		t.Fatal("freeze and native must differ")
	}
	results = append(results, map[string]any{"case": "freeze_vs_native_digest", "digests_differ": true})

	// undelegate vs energy_delegation same fields → different contracts/digests
	und := baseStakePlan(tron.PlanKindUndelegateResource, owner, to, "1000000")
	del := baseStakePlan(tron.PlanKindEnergyDelegation, owner, to, "1000000")
	pu, _ := tron.Prepare(und)
	pd, _ := tron.Prepare(del)
	if pu.TxID == pd.TxID {
		t.Fatal("undelegate and energy_delegation must differ")
	}
	results = append(results, map[string]any{"case": "undelegate_vs_delegation_digest", "digests_differ": true})

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "tron-stake-v2")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.tron_stake_v2.negative.v1", "package": "tron-stake-v2",
			"honesty": "Prepare/Recognize reject tamper; digests distinct from transfer/delegation",
			"results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "stake-negative.json"), append(body, '\n'), 0o644)
	}
}

func TestTronStakeV2FactsSupported(t *testing.T) {
	// Minimal valid stake-v2 fact bodies (amounts/receivers match ops semantics).
	cases := []struct {
		body map[string]any
		op   string
	}{
		{map[string]any{"planKind": tron.PlanKindFreezeBalanceV2, "ownerAddress": "TOwner", "amountSun": "1", "resource": "ENERGY"}, transferfacts.OpFreezeBalanceV2},
		{map[string]any{"planKind": tron.PlanKindUndelegateResource, "ownerAddress": "TOwner", "toAddress": "TRecv", "amountSun": "1", "resource": "ENERGY"}, transferfacts.OpUndelegateResource},
		{map[string]any{"planKind": tron.PlanKindUnfreezeBalanceV2, "ownerAddress": "TOwner", "amountSun": "1", "resource": "ENERGY"}, transferfacts.OpUnfreezeBalanceV2},
		{map[string]any{"planKind": tron.PlanKindWithdrawExpireUnfreeze, "ownerAddress": "TOwner", "amountSun": "0"}, transferfacts.OpWithdrawExpireUnfreeze},
	}
	for _, tc := range cases {
		body, _ := json.Marshal(tc.body)
		f, err := transferfacts.Parse(body)
		if err != nil || f.Operation != tc.op {
			t.Fatalf("%v: want op=%s got %+v err=%v", tc.body["planKind"], tc.op, f, err)
		}
	}
}
