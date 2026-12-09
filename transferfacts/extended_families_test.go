package transferfacts_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

func extendedFamiliesEvidenceDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("MOATSIGN_EVIDENCE_DIR")
	if dir == "" {
		return t.TempDir()
	}
	out := filepath.Join(dir, "transferfacts-extended-families")
	_ = os.MkdirAll(out, 0o755)
	return out
}

func writeExtendedFamiliesEvidence(t *testing.T, name string, v any) {
	t.Helper()
	raw, _ := json.MarshalIndent(v, "", "  ")
	_ = os.WriteFile(filepath.Join(extendedFamiliesEvidenceDir(t), name), append(raw, '\n'), 0o644)
}

func TestTransferfactsExtendedAptosSui(t *testing.T) {
	aptos, _ := json.Marshal(map[string]any{
		"network": "aptos-testnet", "chainId": "2", "sequenceNumber": "1",
		"fromAddress": "0xaaa", "toAddress": "0xbbb", "amount": "1000",
		"maxGasAmount": "2000", "gasUnitPrice": "100",
		"expirationTimestampSecs": "2000000000", "signingPubKeyHex": "ab",
	})
	fa, err := transferfacts.Parse(aptos)
	if err != nil || fa.Operation != transferfacts.OpAptosCoinTransfer || fa.Family != transferfacts.FamilyAptos ||
		fa.AmountAtomic != "1000" || fa.FeeLimitAtomic != "200000" {
		t.Fatalf("aptos: %+v %v", fa, err)
	}

	sui, _ := json.Marshal(map[string]any{
		"network": "localnet", "sender": "0xsender", "recipient": "0xrecv",
		"amount": "500", "gasBudget": "1000", "gasPrice": "1",
		"gasObjectId": "0xgas", "gasVersion": "1", "gasDigest": "aa", "signingPubKeyHex": "bb",
	})
	fs, err := transferfacts.Parse(sui)
	if err != nil || fs.Operation != transferfacts.OpSuiTransfer || fs.Family != transferfacts.FamilySui || fs.AmountAtomic != "500" {
		t.Fatalf("sui: %+v %v", fs, err)
	}

	// tamper: zero amount
	bad, _ := json.Marshal(map[string]any{
		"network": "aptos-testnet", "fromAddress": "0xa", "toAddress": "0xb", "amount": "0",
		"sequenceNumber": "1", "maxGasAmount": "1",
	})
	_, err = transferfacts.Parse(bad)
	if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan zero amount, got %v", err)
	}

	writeExtendedFamiliesEvidence(t, "facts-aptos-sui.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.move.v1", "package": "transferfacts-extended",
		"honesty": "local Aptos/Sui coin transfer facts; NOT mainnet; NOT enterprise purpose",
		"aptos":   fa, "sui": fs, "pass": true,
	})
}

func TestTransferfactsExtendedStellar(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"network": "stellar-testnet", "sourceAccount": "GSRC", "destination": "GDST",
		"amountStroops": "10000000", "feeStroops": "100", "sequence": "1", "maxTime": "2000000000",
		"memoType": "id", "memoId": "9001", "signingPubKeyHex": "aa",
	})
	f, err := transferfacts.Parse(body)
	if err != nil || f.Operation != transferfacts.OpStellarPayment || f.Family != transferfacts.FamilyStellar ||
		!f.HasMemoOrTag || f.MemoOrTag != "9001" || f.AmountAtomic != "10000000" {
		t.Fatalf("stellar: %+v %v", f, err)
	}
	// missing memo
	bad, _ := json.Marshal(map[string]any{
		"network": "stellar-testnet", "sourceAccount": "GSRC", "destination": "GDST",
		"amountStroops": "1", "memoType": "id", "memoId": "",
	})
	_, err = transferfacts.Parse(bad)
	if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan empty memo, got %v", err)
	}
	writeExtendedFamiliesEvidence(t, "facts-stellar.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.stellar.v1", "package": "transferfacts-extended",
		"honesty": "stellar_payment shared_memo MemoID; family≠xrp; NOT mainnet",
		"facts":   f, "pass": true,
	})
}

func TestTransferfactsExtendedUTXO(t *testing.T) {
	btc, _ := json.Marshal(map[string]any{
		"network": "regtest",
		"inputs": []map[string]any{{
			"txid": "aa", "vout": 0, "valueSats": 100000,
			"sourceAddress": "bcrt1qtestfrom000000000000000000000000", "pubKeyCompressedHex": "02aa",
		}},
		"recipientAddress": "bcrt1qtestto0000000000000000000000000",
		"targetSats":       90000, "feeSats": 5000,
	})
	fb, err := transferfacts.Parse(btc)
	if err != nil || fb.Family != transferfacts.FamilyBTC || fb.Operation != transferfacts.OpUTXOTransfer ||
		fb.AmountAtomic != "90000" || fb.FeeLimitAtomic != "5000" {
		t.Fatalf("btc: %+v %v", fb, err)
	}

	ltc, _ := json.Marshal(map[string]any{
		"network": "regtest",
		"inputs": []map[string]any{{
			"txid": "bb", "vout": 0, "valueSats": 50000,
			"sourceAddress": "rltc1qtestfrom00000000000000000000000", "pubKeyCompressedHex": "02bb",
		}},
		"recipientAddress": "rltc1qtestto000000000000000000000000",
		"targetSats":       40000, "feeSats": 1000,
	})
	fl, err := transferfacts.Parse(ltc)
	if err != nil || fl.Family != transferfacts.FamilyLTC || fl.AmountAtomic != "40000" {
		t.Fatalf("ltc: %+v %v", fl, err)
	}

	// empty inputs
	bad, _ := json.Marshal(map[string]any{
		"network": "regtest", "inputs": []any{}, "recipientAddress": "bcrt1q", "targetSats": 1,
	})
	_, err = transferfacts.Parse(bad)
	if err == nil || !errors.Is(err, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan empty inputs, got %v", err)
	}

	writeExtendedFamiliesEvidence(t, "facts-utxo.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.utxo.v1", "package": "transferfacts-extended",
		"honesty": "UTXO facts cover btc and ltc only; bch/dash/kaspa/ckb still ErrUnsupportedPlan; not a treasury model",
		"btc":     fb, "ltc": fl, "closed": []string{"btc", "ltc"},
		"still_unsupported": []string{"bch", "dash", "kaspa", "ckb", "doge"},
		"pass":              true,
	})
}

func TestTransferfactsExtendedJettonNEP141(t *testing.T) {
	jetton, _ := json.Marshal(map[string]any{
		"schema": "ton_jetton_transfer_v1", "schemaVersion": 1, "networkGlobalId": -3,
		"fromAddress": "0:aa", "jettonMaster": "0:master", "jettonWallet": "0:wallet",
		"toAddress": "0:bb", "amountAtomic": "1000", "forwardTonAmountNano": "1",
		"amountNanoTon": 1, "seqno": 1, "validUntil": 1, "sendMode": 3, "signingPubKeyHex": "aa",
	})
	fj, err := transferfacts.Parse(jetton)
	if err != nil || fj.Operation != transferfacts.OpJettonTransfer || fj.Token != "0:master" || fj.AmountAtomic != "1000" {
		t.Fatalf("jetton: %+v %v", fj, err)
	}

	nep, _ := json.Marshal(map[string]any{
		"network": "near-local", "schema": "near_ft_transfer_v1", "schema_version": 1,
		"signer_id": "aaa", "ft_contract": "usdt.local", "receiver_id": "bbb",
		"public_key": "ed25519:x", "nonce": "1", "block_hash": "h", "amount": "42",
		"gas": "30000000000000", "attached_deposit": "1",
	})
	fn, err := transferfacts.Parse(nep)
	if err != nil || fn.Operation != transferfacts.OpNEP141FTTransfer || fn.Token != "usdt.local" || fn.To != "bbb" {
		t.Fatalf("nep141: %+v %v", fn, err)
	}

	writeExtendedFamiliesEvidence(t, "facts-jetton-nep141.json", map[string]any{
		"schema": "moatsign.transferfacts_extended.tokens.v1", "package": "transferfacts-extended",
		"honesty": "Jetton token=jettonMaster; NEP-141 token=ft_contract; storage_deposit closed in NEAR-storage-deposit-v1",
		"jetton":  fj, "nep141": fn, "pass": true,
	})
}

func TestTransferfactsExtendedStorageDepositClosed(t *testing.T) {
	// Incomplete still invalid; full plan parses (family closed by NEAR-storage-deposit-v1).
	raw, _ := json.Marshal(map[string]any{"planKind": "storage_deposit", "amount": "1", "signer_id": "x"})
	_, incompleteErr := transferfacts.Parse(raw)
	if incompleteErr == nil || !errors.Is(incompleteErr, transferfacts.ErrInvalidPlan) {
		t.Fatalf("want ErrInvalidPlan incomplete storage_deposit, got %v", incompleteErr)
	}
	full, _ := json.Marshal(map[string]any{
		"network": "near-local", "schema": "near_storage_deposit_v1", "schema_version": 1,
		"planKind":    "storage_deposit",
		"signer_id":   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"ft_contract": "usdt.local", "attached_deposit": "1250000000000000000000",
	})
	f, err := transferfacts.Parse(full)
	if err != nil || f.Operation != transferfacts.OpNearStorageDeposit {
		t.Fatalf("full storage_deposit facts: %+v %v", f, err)
	}
	writeExtendedFamiliesEvidence(t, "storage-deposit-closed.json", map[string]any{
		"schema":           "moatsign.transferfacts_extended.storage_closed.v1",
		"closed_by":        "NEAR-storage-deposit-v1",
		"incomplete_error": incompleteErr.Error(),
		"facts":            f,
		"pass":             true,
	})
}
