package transferfacts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

func evidenceDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("MOATSIGN_EVIDENCE_DIR")
	if dir == "" {
		return t.TempDir()
	}
	out := filepath.Join(dir, "transferfacts-core")
	_ = os.MkdirAll(out, 0o755)
	return out
}

func writeJSON(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evidenceDir(t), name), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseEVMNativeAndERC20(t *testing.T) {
	native, _ := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
		"value": "1000", "gas": 21000, "kind": "eip1559", "planKind": "native",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	fn, err := transferfacts.Parse(native)
	if err != nil || fn.Operation != transferfacts.OpNativeTransfer || fn.AmountAtomic != "1000" || fn.Token != "" {
		t.Fatalf("native: %+v %v", fn, err)
	}
	erc20, _ := json.Marshal(map[string]any{
		"chainId": "1", "from": "0xaaaa", "to": "0xtoken",
		"value": "42", "gas": 80000, "kind": "eip1559", "planKind": "erc20-transfer",
		"token": "0xtoken", "recipient": "0xcccc",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	fe, err := transferfacts.Parse(erc20)
	if err != nil || fe.Operation != transferfacts.OpERC20Transfer || fe.To != "0xcccc" || fe.Token != "0xtoken" {
		t.Fatalf("erc20: %+v %v", fe, err)
	}
	writeJSON(t, "facts-evm-erc20.json", map[string]any{
		"schema": "moatsign.transferfacts_core.evm.v1", "package": "transferfacts-core",
		"honesty": "local_verify facts parse; NOT mainnet verified",
		"native":  fn, "erc20": fe, "pass": true,
	})
}

func TestParseSolanaWithdrawal(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"network": "localnet", "planKind": "spl_withdrawal",
		"feePayerPubKey":   "FeePayer1111111111111111111111111111111",
		"sourceAta":        "SrcATA111111111111111111111111111111111",
		"destinationAta":   "DstATA111111111111111111111111111111111",
		"destinationOwner": "Owner111111111111111111111111111111111",
		"mint":             "Mint11111111111111111111111111111111111",
		"amount":           99, "decimals": 6, "recentBlockhash": "11111111111111111111111111111111",
	})
	f, err := transferfacts.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if f.Operation != transferfacts.OpSPLWithdrawal || f.AmountAtomic != "99" || f.Decimals == nil || *f.Decimals != 6 {
		t.Fatalf("%+v", f)
	}
	xfer, _ := json.Marshal(map[string]any{
		"network": "localnet", "planKind": "spl_transfer",
		"feePayerPubKey":   "FeePayer1111111111111111111111111111111",
		"sourceAta":        "SrcATA111111111111111111111111111111111",
		"destinationAta":   "DstATA111111111111111111111111111111111",
		"destinationOwner": "Owner111111111111111111111111111111111",
		"mint":             "Mint11111111111111111111111111111111111",
		"amount":           7, "recentBlockhash": "11111111111111111111111111111111",
	})
	ft, err := transferfacts.Parse(xfer)
	if err != nil || ft.Operation != transferfacts.OpSPLTransfer {
		t.Fatalf("transfer: %+v %v", ft, err)
	}
	writeJSON(t, "facts-solana-withdrawal.json", map[string]any{
		"schema": "moatsign.transferfacts_core.solana.v1", "package": "transferfacts-core",
		"honesty":    "local_verify; withdrawal≠spl_transfer; NOT mainnet verified",
		"withdrawal": f, "spl_transfer": ft, "pass": true,
	})
}

func TestParseTRONTRC20(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"network": "nile", "planKind": "trc20_transfer",
		"ownerAddress": "TOwner", "toAddress": "TTo",
		"contractAddress": "TContract", "amountSun": "1000000", "feeLimitSun": "50000000",
		"refBlockBytes": "aabb", "refBlockNum": "1", "refBlockHash": "cc", "expirationMS": "1",
	})
	f, err := transferfacts.Parse(body)
	if err != nil || f.Operation != transferfacts.OpTRC20Transfer || f.FeeLimitAtomic != "50000000" {
		t.Fatalf("%+v %v", f, err)
	}
	native, _ := json.Marshal(map[string]any{
		"planKind": "transfer", "ownerAddress": "TOwner", "toAddress": "TTo",
		"amountSun": "2", "refBlockBytes": "aa", "refBlockNum": "1", "refBlockHash": "bb", "expirationMS": "1",
	})
	fn, err := transferfacts.Parse(native)
	if err != nil || fn.Operation != transferfacts.OpNativeTransfer || fn.Token != "" {
		t.Fatalf("native: %+v %v", fn, err)
	}
	writeJSON(t, "facts-tron-trc20.json", map[string]any{
		"schema": "moatsign.transferfacts_core.tron.v1", "package": "transferfacts-core",
		"honesty": "local_verify; NOT mainnet funds",
		"trc20":   f, "native": fn, "pass": true,
	})
}

func TestParseXRPSharedMemo(t *testing.T) {
	tag := uint32(42)
	withTag, _ := json.Marshal(map[string]any{
		"network": "standalone", "account": "rAcct", "destination": "rDest",
		"amountDrops": 1000000, "feeDrops": 12, "sequence": 1, "lastLedgerSequence": 2,
		"destinationTag": tag, "signingPubKeyHex": "02aa",
	})
	f, err := transferfacts.Parse(withTag)
	if err != nil || !f.HasMemoOrTag || f.MemoOrTag != "42" {
		t.Fatalf("%+v %v", f, err)
	}
	zero := uint32(0)
	noTag, _ := json.Marshal(map[string]any{
		"network": "standalone", "account": "rAcct", "destination": "rDest",
		"amountDrops": 1, "feeDrops": 12, "sequence": 1, "lastLedgerSequence": 2,
		"destinationTag": zero, "signingPubKeyHex": "02aa",
	})
	fn, err := transferfacts.Parse(noTag)
	if err != nil || fn.HasMemoOrTag {
		t.Fatalf("tag 0 omitted: %+v %v", fn, err)
	}
	writeJSON(t, "facts-shared-memo.json", map[string]any{
		"schema": "moatsign.transferfacts_core.shared_memo.v1", "package": "transferfacts-core",
		"honesty":  "XRPL DestinationTag as shared_memo fact; NOT mainnet verified",
		"with_tag": f, "without_tag": fn, "pass": true,
	})
}

func TestParseTamperRejected(t *testing.T) {
	results := []map[string]any{}
	cases := []struct {
		name string
		body map[string]any
	}{
		{"evm_zero_value", map[string]any{"chainId": "1", "from": "0xa", "to": "0xb", "value": "0", "planKind": "native"}},
		{"solana_zero_amount", map[string]any{
			"planKind": "spl_withdrawal", "feePayerPubKey": "F", "sourceAta": "S",
			"destinationAta": "D", "destinationOwner": "O", "mint": "M", "amount": 0, "decimals": 6,
		}},
		{"trc20_missing_contract", map[string]any{
			"planKind": "trc20_transfer", "ownerAddress": "T", "toAddress": "U",
			"amountSun": "1", "feeLimitSun": "1",
		}},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(c.body)
		_, err := transferfacts.Parse(raw)
		if err == nil {
			t.Fatalf("%s: want error", c.name)
		}
		results = append(results, map[string]any{"case": c.name, "parse_rejected": true, "error": err.Error()})
	}
	writeJSON(t, "tamper-rejected.json", map[string]any{
		"schema": "moatsign.transferfacts_core.tamper.v1", "package": "transferfacts-core",
		"results": results, "pass": true,
	})
}
