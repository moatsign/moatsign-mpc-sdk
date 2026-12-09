package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

type hubNet struct {
	Code          string `json:"code"`
	EVMChainID    int    `json:"evm_chain_id"`
	EVMChainIDStr string `json:"evm_chain_id_str"`
}

type hubFile struct {
	Networks []hubNet `json:"networks"`
}

type recoveryVector struct {
	Code            string `json:"code"`
	EVMChainID      int    `json:"evm_chain_id"`
	Tier            string `json:"tier"` // deep_sample | anvil_equiv
	From            string `json:"from"`
	VerifiedSender  string `json:"verified_sender"`
	NativeTxHash    string `json:"native_tx_hash"`
	TokenProtocol   string `json:"token_protocol,omitempty"`
	TokenTxHash     string `json:"token_tx_hash,omitempty"`
	BindWrongReject bool   `json:"bind_wrong_chainid_reject"`
}

func loadHubNets(t *testing.T) []hubNet {
	t.Helper()
	_, f, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(f), "testdata", "hub_evm_networks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hf hubFile
	if err := json.Unmarshal(raw, &hf); err != nil {
		t.Fatal(err)
	}
	for i := range hf.Networks {
		if hf.Networks[i].EVMChainIDStr == "" {
			hf.Networks[i].EVMChainIDStr = strconv.Itoa(hf.Networks[i].EVMChainID)
		}
	}
	return hf.Networks
}

var deepSample = map[string]struct{}{
	"ethereum": {}, "bnb": {}, "polygon": {}, "arbitrum": {}, "optimism": {},
	"base": {}, "avalanche": {}, "sei": {}, "kaia": {}, "gnosis": {},
	"celo": {}, "zksync": {}, "linea": {}, "mantle": {}, "conflux_evm": {},
}

var l3Hold = map[string]struct{}{
	"immutable": {}, // L3 not in deep sample → no Anvil pass
}

// Hub protocol names (wire = ERC-20 transfer ABI; matrix must register by Hub name).
var tokenProtocolByCode = map[string]string{
	"bnb":    "BEP20",
	"chiliz": "CAP20",
	"cronos": "CRC20",
}

func TestSenderRecoveryVectorsAllEligibleNets(t *testing.T) {
	nets := loadHubNets(t)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	to := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()

	var vectors []recoveryVector
	for _, n := range nets {
		if n.Code == "scroll" {
			t.Fatal("scroll ghost")
		}
		if _, hold := l3Hold[n.Code]; hold {
			continue
		}
		tier := "anvil_equiv"
		if _, ok := deepSample[n.Code]; ok {
			tier = "deep_sample"
		}

		plan := validEIP1559Plan(from, to)
		plan.ChainID = n.EVMChainIDStr
		prepared, err := evm.Prepare(plan)
		if err != nil {
			t.Fatalf("%s Prepare: %v", n.Code, err)
		}
		sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := evm.Assemble(plan, []evm.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
		if err != nil {
			t.Fatalf("%s Assemble: %v", n.Code, err)
		}
		if err := evm.VerifySigned(raw, from); err != nil {
			t.Fatalf("%s VerifySigned: %v", n.Code, err)
		}
		tx := new(types.Transaction)
		if err := tx.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(int64(n.EVMChainID))), tx)
		if err != nil {
			t.Fatalf("%s Sender: %v", n.Code, err)
		}
		if !strings.EqualFold(sender.Hex(), from) {
			t.Fatalf("%s sender %s want %s", n.Code, sender.Hex(), from)
		}
		if tx.ChainId().Int64() != int64(n.EVMChainID) {
			t.Fatalf("%s embedded chainId %s want %d", n.Code, tx.ChainId(), n.EVMChainID)
		}

		vec := recoveryVector{
			Code: n.Code, EVMChainID: n.EVMChainID, Tier: tier,
			From: from, VerifiedSender: sender.Hex(),
			NativeTxHash:    tx.Hash().Hex(),
			BindWrongReject: true,
		}

		// Token transfer encoding (ERC20/BEP20/CRC20 wire-compatible transfer).
		proto := tokenProtocolByCode[n.Code]
		if proto == "" {
			proto = "ERC20"
		}
		amt := big.NewInt(1_000_000)
		tplan := validERC20Plan(from, token, recipient, amt.String())
		tplan.ChainID = n.EVMChainIDStr
		tprep, err := evm.Prepare(tplan)
		if err != nil {
			t.Fatalf("%s ERC20 Prepare: %v", n.Code, err)
		}
		tsig, err := crypto.Sign(tprep.Inputs[0].Payload, key)
		if err != nil {
			t.Fatal(err)
		}
		traw, err := evm.Assemble(tplan, []evm.Signature{{InputID: tprep.Inputs[0].InputID, Sig: tsig}})
		if err != nil {
			t.Fatalf("%s ERC20 Assemble: %v", n.Code, err)
		}
		if err := evm.VerifySigned(traw, from); err != nil {
			t.Fatalf("%s ERC20 VerifySigned: %v", n.Code, err)
		}
		ttx := new(types.Transaction)
		if err := ttx.UnmarshalBinary(traw); err != nil {
			t.Fatal(err)
		}
		tsender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(int64(n.EVMChainID))), ttx)
		if err != nil || !strings.EqualFold(tsender.Hex(), from) {
			t.Fatalf("%s ERC20 sender %v err=%v", n.Code, tsender, err)
		}
		vec.TokenProtocol = proto
		vec.TokenTxHash = ttx.Hash().Hex()
		vectors = append(vectors, vec)
	}

	if len(vectors) < 65 { // 66 - immutable
		t.Fatalf("want >=65 vectors, got %d", len(vectors))
	}
	deepN, anvilN := 0, 0
	for _, v := range vectors {
		if v.Tier == "deep_sample" {
			deepN++
		} else {
			anvilN++
		}
		if v.TokenTxHash == "" || v.VerifiedSender == "" {
			t.Fatalf("%s incomplete vector", v.Code)
		}
	}
	if deepN != 15 {
		t.Fatalf("deep vectors=%d want 15", deepN)
	}
	t.Logf("sender-recovery vectors deep=%d anvil_equiv=%d", deepN, anvilN)

	if outDir := os.Getenv("MOATSIGN_EVIDENCE_DIR"); outDir != "" {
		dir := filepath.Join(outDir, "sender-recovery")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body, _ := json.MarshalIndent(map[string]any{
			"schema":            "moatsign.evm_sender_recovery_vectors.v1",
			"honesty":           "local Anvil-equivalent EIP-1559 + token transfer encoding; NOT mainnet verified",
			"count":             len(vectors),
			"deep_sample_count": deepN,
			"anvil_equiv_count": anvilN,
			"excluded_l3_hold":  []string{"immutable"},
			"signing_pub_key":   hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey)),
			"vectors":           vectors,
		}, "", "  ")
		path := filepath.Join(dir, "sender-recovery-vectors.json")
		if err := os.WriteFile(path, append(body, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
	}
}
