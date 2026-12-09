package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

// Hub ERC20/CAP20/CRC20 protocol smoke on default_sign=pass EVM nets
// (Anvil-equivalent remainder after deep-sample protocol pass). BEP20 already covered.
// immutable stays out (sign pending_lab / L3 hold).

type p4ProtocolSmoke struct {
	Code           string `json:"code"`
	EVMChainID     int    `json:"evm_chain_id"`
	TokenProtocol  string `json:"token_protocol"`
	PlanKind       string `json:"plan_kind"`
	From           string `json:"from"`
	VerifiedSender string `json:"verified_sender"`
	TokenTxHash    string `json:"token_tx_hash"`
	Tier           string `json:"sign_evidence_tier"`
	WireCompatible string `json:"wire_note"`
}

func hubTokenProtocol(code string) string {
	if p, ok := tokenProtocolByCode[code]; ok {
		return p
	}
	return "ERC20"
}

func TestEVMProtocolSmokeHubNames(t *testing.T) {
	nets := loadHubNets(t)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	amt := big.NewInt(1_000_000)

	// Targets: eligible EVM with Hub non-NATIVE token proto; exclude L3 hold + deep_sample (already pass).
	var smokes []p4ProtocolSmoke
	for _, n := range nets {
		if _, hold := l3Hold[n.Code]; hold {
			continue
		}
		if _, deep := deepSample[n.Code]; deep {
			continue // already covered by sender-recovery vectors
		}
		// Skip nets with no Hub token protocol (NATIVE-only).
		switch n.Code {
		case "arc", "codex", "story", "taiko", "telos":
			continue
		}

		proto := hubTokenProtocol(n.Code)
		plan := validERC20Plan(from, token, recipient, amt.String())
		plan.ChainID = n.EVMChainIDStr
		prep, err := evm.Prepare(plan)
		if err != nil {
			t.Fatalf("%s %s Prepare: %v", n.Code, proto, err)
		}
		sig, err := crypto.Sign(prep.Inputs[0].Payload, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := evm.Assemble(plan, []evm.Signature{{InputID: prep.Inputs[0].InputID, Sig: sig}})
		if err != nil {
			t.Fatalf("%s %s Assemble: %v", n.Code, proto, err)
		}
		if err := evm.VerifySigned(raw, from); err != nil {
			t.Fatalf("%s %s VerifySigned: %v", n.Code, proto, err)
		}
		tx := new(types.Transaction)
		if err := tx.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(int64(n.EVMChainID))), tx)
		if err != nil || !strings.EqualFold(sender.Hex(), from) {
			t.Fatalf("%s %s sender %v err=%v", n.Code, proto, sender, err)
		}
		if tx.To() == nil || !strings.EqualFold(tx.To().Hex(), token) {
			t.Fatalf("%s %s outer To must be token contract", n.Code, proto)
		}
		smokes = append(smokes, p4ProtocolSmoke{
			Code: n.Code, EVMChainID: n.EVMChainID, TokenProtocol: proto,
			PlanKind: evm.PlanKindERC20Transfer, From: from, VerifiedSender: sender.Hex(),
			TokenTxHash: tx.Hash().Hex(), Tier: "anvil_equiv",
			WireCompatible: "CAP20/CRC20/BEP20 wire-compatible with ERC20 transfer(address,uint256); matrix registers Hub protocol name",
		})
	}

	if len(smokes) != 45 {
		t.Fatalf("evm-protocol targets want 45, got %d", len(smokes))
	}
	// Hub name honesty
	var sawCAP, sawCRC bool
	for _, s := range smokes {
		switch s.TokenProtocol {
		case "CAP20":
			sawCAP = true
			if s.Code != "chiliz" {
				t.Fatalf("CAP20 only on chiliz, got %s", s.Code)
			}
		case "CRC20":
			sawCRC = true
			if s.Code != "cronos" {
				t.Fatalf("CRC20 only on cronos, got %s", s.Code)
			}
		case "ERC20":
		default:
			t.Fatalf("unexpected protocol %s on %s", s.TokenProtocol, s.Code)
		}
	}
	if !sawCAP || !sawCRC {
		t.Fatalf("missing CAP20/CRC20 rows (cap=%v crc=%v)", sawCAP, sawCRC)
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "evm-protocol")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body, _ := json.MarshalIndent(map[string]any{
			"schema":             "moatsign.evm_protocol.smoke.v1",
			"package":            "evm-protocol",
			"honesty":            "local Anvil-equivalent PlanKindERC20Transfer; NOT mainnet verified; CAP20/CRC20 wire=ERC20 transfer ABI",
			"plan_kind":          evm.PlanKindERC20Transfer,
			"count":              len(smokes),
			"signing_pub_key":    hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey)),
			"excluded_l3_hold":   []string{"immutable"},
			"excluded_deep_pass": "sender-recovery sample already protocol=pass",
			"left_untouched":     []string{"SPL", "JETTON", "NEP-141", "TRC20"},
			"smokes":             smokes,
		}, "", "  ")
		path := filepath.Join(dir, "protocol-smoke-summary.json")
		if err := os.WriteFile(path, append(body, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
	}
}

func TestEVMProtocolCalldataTamperNegativeRepresentative(t *testing.T) {
	// Representative nets: ERC20 (apechain), CAP20 (chiliz), CRC20 (cronos).
	reps := []struct {
		code    string
		chainID string
		proto   string
	}{
		{"apechain", "33139", "ERC20"},
		{"chiliz", "88888", "CAP20"},
		{"cronos", "25", "CRC20"},
	}
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()

	results := []map[string]any{}
	for _, r := range reps {
		plan := validERC20Plan(from, token, recipient, "1000000")
		plan.ChainID = r.chainID
		raw, err := hex.DecodeString(strings.TrimPrefix(plan.Data, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), raw...)
		tampered[20] ^= 0x01
		plan.Data = "0x" + hex.EncodeToString(tampered)
		err = func() error {
			_, e := evm.Prepare(plan)
			return e
		}()
		if err == nil {
			t.Fatalf("%s %s accepted tampered calldata", r.code, r.proto)
		}
		results = append(results, map[string]any{
			"code": r.code, "token_protocol": r.proto, "chain_id": r.chainID,
			"prepare_rejected": true, "error": err.Error(),
			"tamper": "bit-flip recipient word in transfer calldata",
		})
	}

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "evm-protocol")
		_ = os.MkdirAll(dir, 0o755)
		body, _ := json.MarshalIndent(map[string]any{
			"schema":  "moatsign.evm_protocol.calldata_tamper_negative.v1",
			"package": "evm-protocol",
			"honesty": "Prepare must reject calldata tamper; local encoding only",
			"results": results,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "calldata-tamper-negative.json"), append(body, '\n'), 0o644)
	}
}
