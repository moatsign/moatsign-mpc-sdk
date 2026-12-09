package transferfacts_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

func ataTronOpsEvidenceDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("MOATSIGN_EVIDENCE_DIR")
	if dir == "" {
		return t.TempDir()
	}
	out := filepath.Join(dir, "transferfacts-extended-ata-tron")
	_ = os.MkdirAll(out, 0o755)
	return out
}

func writeATATronOpsEvidence(t *testing.T, name string, v any) {
	t.Helper()
	raw, _ := json.MarshalIndent(v, "", "  ")
	_ = os.WriteFile(filepath.Join(ataTronOpsEvidenceDir(t), name), append(raw, '\n'), 0o644)
}

func TestTransferfactsExtendedATACreateClose(t *testing.T) {
	create, _ := json.Marshal(map[string]any{
		"planKind": "ata_create", "network": "localnet",
		"feePayerPubKey": "Fee111", "owner": "Own111", "mint": "Mint11", "ata": "Ata111",
		"rentLamports": "2039280", "maxFeeLamports": "5000", "recentBlockhash": "11111111111111111111111111111111",
	})
	fc, err := transferfacts.Parse(create)
	if err != nil || fc.Operation != transferfacts.OpATACreate || fc.AmountAtomic != "2039280" || fc.From != "Fee111" || fc.To != "Own111" {
		t.Fatalf("ata_create: %+v %v", fc, err)
	}
	closeBody, _ := json.Marshal(map[string]any{
		"planKind": "ata_close", "feePayerPubKey": "Own111", "owner": "Own111",
		"destination": "Dest11", "mint": "Mint11", "ata": "Ata111",
		"recentBlockhash": "11111111111111111111111111111111",
	})
	fz, err := transferfacts.Parse(closeBody)
	if err != nil || fz.Operation != transferfacts.OpATAClose || fz.AmountAtomic != "0" {
		t.Fatalf("ata_close: %+v %v", fz, err)
	}
	// Must not look like spl_transfer
	if fz.Operation == transferfacts.OpSPLTransfer {
		t.Fatal("ata_close must not be spl_transfer")
	}
	writeATATronOpsEvidence(t, "facts-solana-ata.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.ata.v1", "package": "transferfacts-extended",
		"honesty":    "ata_create amount=rentLamports estimate (NOT on-chain rent); ata_close amount=0; NOT mainnet",
		"ata_create": fc, "ata_close": fz, "pass": true,
	})
}

func TestTransferfactsExtendedATANegatives(t *testing.T) {
	results := []map[string]any{}
	// missing rent
	body, _ := json.Marshal(map[string]any{
		"planKind": "ata_create", "feePayerPubKey": "F", "owner": "O", "mint": "M", "ata": "A",
	})
	_, err := transferfacts.Parse(body)
	if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan missing rent, got %v", err)
	}
	results = append(results, map[string]any{"case": "ata_create_missing_rent", "error": err.Error()})

	// fee != owner on close
	body, _ = json.Marshal(map[string]any{
		"planKind": "ata_close", "feePayerPubKey": "F", "owner": "O", "destination": "D", "mint": "M", "ata": "A",
	})
	_, err = transferfacts.Parse(body)
	if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan fee!=owner, got %v", err)
	}
	results = append(results, map[string]any{"case": "ata_close_fee_ne_owner", "error": err.Error()})

	writeATATronOpsEvidence(t, "facts-ata-negative.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.ata_negative.v1", "results": results, "pass": true,
	})
}

func TestTransferfactsExtendedTRONOps(t *testing.T) {
	cases := []struct {
		kind string
		body map[string]any
		op   string
		amt  string
		to   string
	}{
		{"energy_delegation", map[string]any{
			"planKind": "energy_delegation", "ownerAddress": "TOwn", "toAddress": "TRecv",
			"amountSun": "1000000", "feeLimitSun": "0", "resource": "ENERGY",
		}, transferfacts.OpEnergyDelegation, "1000000", "TRecv"},
		{"freeze_balance_v2", map[string]any{
			"planKind": "freeze_balance_v2", "ownerAddress": "TOwn", "toAddress": "",
			"amountSun": "2000000", "resource": "ENERGY",
		}, transferfacts.OpFreezeBalanceV2, "2000000", ""},
		{"undelegate_resource", map[string]any{
			"planKind": "undelegate_resource", "ownerAddress": "TOwn", "toAddress": "TRecv",
			"amountSun": "3000000", "resource": "ENERGY",
		}, transferfacts.OpUndelegateResource, "3000000", "TRecv"},
		{"unfreeze_balance_v2", map[string]any{
			"planKind": "unfreeze_balance_v2", "ownerAddress": "TOwn",
			"amountSun": "4000000", "resource": "ENERGY",
		}, transferfacts.OpUnfreezeBalanceV2, "4000000", ""},
		{"withdraw_expire_unfreeze", map[string]any{
			"planKind": "withdraw_expire_unfreeze", "ownerAddress": "TOwn", "amountSun": "0",
		}, transferfacts.OpWithdrawExpireUnfreeze, "0", ""},
	}
	out := []map[string]any{}
	for _, tc := range cases {
		raw, _ := json.Marshal(tc.body)
		f, err := transferfacts.Parse(raw)
		if err != nil || f.Operation != tc.op || f.AmountAtomic != tc.amt || f.To != tc.to {
			t.Fatalf("%s: %+v %v", tc.kind, f, err)
		}
		out = append(out, map[string]any{"plan_kind": tc.kind, "facts": f})
	}
	writeATATronOpsEvidence(t, "facts-tron-ops.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.tron_ops.v1", "package": "transferfacts-extended",
		"honesty": "TRON ops facts offline; withdraw amount forced 0; NOT mainnet; BandwidthBytes not mirrored",
		"cases":   out, "pass": true,
	})
}

func TestTransferfactsExtendedTRONOpsNegatives(t *testing.T) {
	results := []map[string]any{}
	cases := []struct {
		name string
		body map[string]any
	}{
		{"energy_missing_to", map[string]any{"planKind": "energy_delegation", "ownerAddress": "T", "amountSun": "1"}},
		{"freeze_with_to", map[string]any{"planKind": "freeze_balance_v2", "ownerAddress": "T", "toAddress": "U", "amountSun": "1"}},
		{"withdraw_positive", map[string]any{"planKind": "withdraw_expire_unfreeze", "ownerAddress": "T", "amountSun": "1"}},
		{"ops_with_contract", map[string]any{"planKind": "energy_delegation", "ownerAddress": "T", "toAddress": "U", "amountSun": "1", "contractAddress": "C"}},
		{"wrong_resource", map[string]any{"planKind": "freeze_balance_v2", "ownerAddress": "T", "amountSun": "1", "resource": "BANDWIDTH"}},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(c.body)
		_, err := transferfacts.Parse(raw)
		if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
			t.Fatalf("%s: want ErrInvalidPlan got %v", c.name, err)
		}
		results = append(results, map[string]any{"case": c.name, "error": err.Error()})
	}
	writeATATronOpsEvidence(t, "facts-tron-ops-negative.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.tron_ops_negative.v1", "results": results, "pass": true,
	})
}

func TestTransferfactsExtendedStorageDepositInvalidIncomplete(t *testing.T) {
	// NEAR-storage-deposit-v1 closed the family: incomplete bodies → ErrInvalidPlan (not unsupported).
	for _, body := range []map[string]any{
		{"planKind": "storage_deposit", "amount": "1"},
		{"schema": "near_storage_deposit_v1", "amount": "1"},
	} {
		raw, _ := json.Marshal(body)
		_, err := transferfacts.Parse(raw)
		if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
			t.Fatalf("want ErrInvalidPlan for %v got %v", body, err)
		}
	}
}
