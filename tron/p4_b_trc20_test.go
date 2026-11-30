package tron_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

func validTRC20Plan(owner, contract, to, amount, feeLimit string) tron.TransferPlan {
	data, err := tron.PackTRC20TransferData(to, mustBig(amount))
	if err != nil {
		panic(err)
	}
	return tron.TransferPlan{
		Network:         "nile",
		PlanKind:        tron.PlanKindTRC20Transfer,
		OwnerAddress:    owner,
		ToAddress:       to,
		ContractAddress: contract,
		AmountSun:       amount,
		FeeLimitSun:     feeLimit,
		Data:            "0x" + hex.EncodeToString(data),
		RefBlockBytes:   "00ab",
		RefBlockNum:     "171",
		RefBlockHash:    "1122334455667788",
		ExpirationMS:    "1800000000000",
		PermissionID:    "0",
	}
}

func mustBig(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad big")
	}
	return n
}

func TestP4BTRC20PrepareAssembleVerify(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := mustAddr(t, key)
	contractKey, _ := crypto.GenerateKey()
	contract := mustAddr(t, contractKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)

	plan := validTRC20Plan(owner, contract, to, "1000000", "25000000")
	prepared, err := tron.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if prepared.TokenContract != contract {
		t.Fatalf("TokenContract %s want %s", prepared.TokenContract, contract)
	}
	if prepared.To != to || prepared.AmountSun != "1000000" {
		t.Fatalf("extract %+v", prepared)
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
	rawObj, _ := payload["raw_data"].(map[string]any)
	if rawObj["fee_limit"] == nil {
		t.Fatal("TRC20 signed JSON must include fee_limit")
	}
	contracts, _ := rawObj["contract"].([]any)
	c0, _ := contracts[0].(map[string]any)
	if c0["type"] != "TriggerSmartContract" {
		t.Fatalf("contract type %v", c0["type"])
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-b")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema":            "moatsign.p4_b_trc20_smoke.v1",
			"package":           "P4-B",
			"honesty":           "local/nile-label PlanKindTRC20Transfer; NOT mainnet verified; NOT mainnet funds",
			"plan_kind":         tron.PlanKindTRC20Transfer,
			"network_label":     "nile",
			"selector":          "a9059cbb",
			"owner":             owner,
			"contract":          contract,
			"to":                to,
			"amount_sun":        "1000000",
			"fee_limit_sun":     "25000000",
			"tx_id":             prepared.TxID,
			"raw_data_hex":      prepared.RawDataHex,
			"verified":          true,
			"occupancy_kind":    "tron.account",
			"left_untouched":    []string{"SPL", "JETTON", "NEP-141", "immutable"},
			"signing_pub_key":   hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey)),
			"assemble_bytes":    len(raw),
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "trc20-smoke-summary.json"), append(body, '\n'), 0o644)
	}
}

func TestP4BTRC20RejectsTamperedCalldataAndFields(t *testing.T) {
	ownerKey, _ := crypto.GenerateKey()
	owner := mustAddr(t, ownerKey)
	contractKey, _ := crypto.GenerateKey()
	contract := mustAddr(t, contractKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)
	otherKey, _ := crypto.GenerateKey()
	other := mustAddr(t, otherKey)

	results := []map[string]any{}

	// Recipient mismatch in calldata
	plan := validTRC20Plan(owner, contract, to, "1000000", "25000000")
	badData, err := tron.PackTRC20TransferData(other, mustBig("1000000"))
	if err != nil {
		t.Fatal(err)
	}
	plan.Data = "0x" + hex.EncodeToString(badData)
	if _, err := tron.Prepare(plan); err == nil {
		t.Fatal("accepted mismatched recipient calldata")
	} else {
		results = append(results, map[string]any{"case": "recipient_calldata_mismatch", "prepare_rejected": true, "error": err.Error()})
	}

	// Amount mismatch
	plan = validTRC20Plan(owner, contract, to, "1000000", "25000000")
	badData, err = tron.PackTRC20TransferData(to, mustBig("9999999"))
	if err != nil {
		t.Fatal(err)
	}
	plan.Data = "0x" + hex.EncodeToString(badData)
	if _, err := tron.Prepare(plan); err == nil {
		t.Fatal("accepted mismatched amount calldata")
	} else {
		results = append(results, map[string]any{"case": "amount_calldata_mismatch", "prepare_rejected": true, "error": err.Error()})
	}

	// Bit-flip in calldata
	plan = validTRC20Plan(owner, contract, to, "1000000", "25000000")
	raw, err := hex.DecodeString(strings.TrimPrefix(plan.Data, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[20] ^= 0x01
	plan.Data = "0x" + hex.EncodeToString(tampered)
	if _, err := tron.Prepare(plan); err == nil {
		t.Fatal("accepted bit-flipped calldata")
	} else {
		results = append(results, map[string]any{"case": "calldata_bitflip", "prepare_rejected": true, "error": err.Error()})
	}

	// Native TransferContract fields must not be mixed into TRC20 (empty fee)
	plan = validTRC20Plan(owner, contract, to, "1000000", "25000000")
	plan.FeeLimitSun = "0"
	if _, err := tron.Prepare(plan); err == nil {
		t.Fatal("accepted TRC20 with feeLimitSun=0")
	} else {
		results = append(results, map[string]any{"case": "fee_limit_zero", "prepare_rejected": true, "error": err.Error()})
	}

	// Native plan must reject contractAddress (no TRC20 spoof as native)
	native := tron.TransferPlan{
		OwnerAddress: owner, ToAddress: to, AmountSun: "1",
		ContractAddress: contract,
		RefBlockBytes: "0001", RefBlockNum: "1", RefBlockHash: "0102030405060708",
		ExpirationMS: "1700000000000",
	}
	if _, err := tron.Prepare(native); err == nil {
		t.Fatal("accepted native plan with contractAddress")
	} else {
		results = append(results, map[string]any{"case": "native_with_contract", "prepare_rejected": true, "error": err.Error()})
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "p4-b")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema":  "moatsign.p4_b_trc20_negative.v1",
			"package": "P4-B",
			"honesty": "Prepare rejects TRC20 field/calldata tamper; local encoding only",
			"results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "calldata-tamper-negative.json"), append(body, '\n'), 0o644)
	}
}

func TestP4BTRC20NotConfusedWithNativeDigest(t *testing.T) {
	ownerKey, _ := crypto.GenerateKey()
	owner := mustAddr(t, ownerKey)
	contractKey, _ := crypto.GenerateKey()
	contract := mustAddr(t, contractKey)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)

	trc := validTRC20Plan(owner, contract, to, "1000000", "25000000")
	native := tron.TransferPlan{
		OwnerAddress: owner, ToAddress: to, AmountSun: "1000000",
		RefBlockBytes: trc.RefBlockBytes, RefBlockNum: trc.RefBlockNum,
		RefBlockHash: trc.RefBlockHash, ExpirationMS: trc.ExpirationMS,
	}
	pt, err := tron.Prepare(trc)
	if err != nil {
		t.Fatal(err)
	}
	pn, err := tron.Prepare(native)
	if err != nil {
		t.Fatal(err)
	}
	if pt.TxID == pn.TxID {
		t.Fatal("TRC20 and native plans must not share txID/digest")
	}
	if pt.RawDataHex == pn.RawDataHex {
		t.Fatal("TRC20 and native raw_data_hex must differ")
	}
}
