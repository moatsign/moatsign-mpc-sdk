package transferfacts_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

func TestNearStorageDepositFacts(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"network": "near-local", "schema": "near_storage_deposit_v1", "schema_version": 1,
		"planKind": "storage_deposit",
		"signer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"ft_contract": "usdt.local",
		"attached_deposit": "1250000000000000000000",
		"gas": "10000000000000",
		"registration_only": true,
	})
	f, err := transferfacts.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.Operation != transferfacts.OpNearStorageDeposit || f.Family != transferfacts.FamilyNEAR {
		t.Fatalf("op/family %+v", f)
	}
	if f.From != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("from %s", f.From)
	}
	if f.To != f.From {
		t.Fatalf("empty account_id → to=signer, got %s", f.To)
	}
	if f.Token != "usdt.local" || f.AmountAtomic != "1250000000000000000000" {
		t.Fatalf("token/amount %+v", f)
	}

	withAcct, _ := json.Marshal(map[string]any{
		"network": "near-testnet", "schema": "near_storage_deposit_v1", "schema_version": 1,
		"signer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"ft_contract": "usdt.tge", "account_id": "bob.testnet",
		"attached_deposit": "1", "gas": "10000000000000",
	})
	f2, err := transferfacts.Parse(withAcct)
	if err != nil || f2.To != "bob.testnet" {
		t.Fatalf("account_id to: %+v %v", f2, err)
	}

	results := []map[string]any{
		{"case": "happy_empty_account", "facts": f, "pass": true},
		{"case": "account_id_set", "facts": f2, "pass": true},
	}

	// Incomplete / spoof → ErrInvalidPlan (not soft unsupported).
	for _, c := range []struct {
		name string
		body map[string]any
	}{
		{"planKind_only_missing_fields", map[string]any{"planKind": "storage_deposit", "amount": "1"}},
		{"schema_missing_deposit", map[string]any{"schema": "near_storage_deposit_v1", "signer_id": "x", "ft_contract": "usdt.local"}},
		{"ft_schema_as_storage", map[string]any{
			"planKind": "storage_deposit", "schema": "near_ft_transfer_v1",
			"signer_id": "x", "ft_contract": "usdt.local", "attached_deposit": "100",
		}},
		{"native_schema_as_storage", map[string]any{
			"planKind": "storage_deposit", "schema": "near_transfer_v1",
			"signer_id": "x", "ft_contract": "usdt.local", "attached_deposit": "100",
		}},
		{"forged_ft_amount_field", map[string]any{
			"schema": "near_storage_deposit_v1", "signer_id": "x", "ft_contract": "usdt.local",
			"attached_deposit": "100", "amount": "999999",
		}},
	} {
		b, _ := json.Marshal(c.body)
		_, err := transferfacts.Parse(b)
		if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
			t.Fatalf("%s: want ErrInvalidPlan got %v", c.name, err)
		}
		results = append(results, map[string]any{"case": c.name, "error": err.Error(), "pass": true})
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "near-storage-deposit-v1")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema": "moatsign.near_storage_deposit_v1.facts.v1", "package": "NEAR-storage-deposit-v1",
			"honesty": "facts only; NOT mainnet funds", "results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "facts-storage-deposit.json"), append(body, '\n'), 0o644)
	}
}
