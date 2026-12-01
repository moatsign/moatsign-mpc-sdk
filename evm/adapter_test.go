package evm_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/moatsign/moatsign-mpc-sdk/evm"
)

func validEIP1559Plan(from, to string) evm.TransferPlan {
	return evm.TransferPlan{
		ChainID:              "31337",
		From:                 from,
		To:                   to,
		Nonce:                3,
		Value:                "1000000000000000000",
		Gas:                  21000,
		Kind:                 evm.KindEIP1559,
		PlanKind:             evm.PlanKindNative,
		MaxFeePerGas:         "2000000000",
		MaxPriorityFeePerGas: "1000000000",
	}
}

func validERC20Plan(from, token, recipient, amount string) evm.TransferPlan {
	amt, ok := new(big.Int).SetString(amount, 10)
	if !ok {
		panic("bad amount")
	}
	data, err := evm.PackERC20TransferData(recipient, amt)
	if err != nil {
		panic(err)
	}
	return evm.TransferPlan{
		ChainID:              "31337",
		From:                 from,
		To:                   token,
		Nonce:                7,
		Value:                amount,
		Gas:                  65000,
		Kind:                 evm.KindEIP1559,
		PlanKind:             evm.PlanKindERC20Transfer,
		Token:                token,
		Recipient:            recipient,
		MaxFeePerGas:         "2000000000",
		MaxPriorityFeePerGas: "1000000000",
		Data:                 "0x" + hex.EncodeToString(data),
	}
}

func TestPrepareAssembleVerifyEIP1559(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	to := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	plan := validEIP1559Plan(from, to)

	prepared, err := evm.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.ExpectedSender != from {
		t.Fatalf("expected sender %s, got %s", from, prepared.ExpectedSender)
	}
	if prepared.To != to || prepared.Value != plan.Value || prepared.TokenContract != "" {
		t.Fatalf("native extract to=%s value=%s token=%q", prepared.To, prepared.Value, prepared.TokenContract)
	}
	if len(prepared.Inputs) != 1 {
		t.Fatalf("want 1 input, got %d", len(prepared.Inputs))
	}
	in := prepared.Inputs[0]
	if in.InputID != evm.NativeInputID {
		t.Fatalf("inputID %q", in.InputID)
	}
	if len(in.Payload) != 32 {
		t.Fatalf("payload len %d", len(in.Payload))
	}
	if in.Scheme != evm.SchemeSecp256k1 || in.PayloadKind != evm.PayloadDigest {
		t.Fatalf("scheme/kind %s/%s", in.Scheme, in.PayloadKind)
	}
	if in.ExpectedSender != from {
		t.Fatalf("input sender %s", in.ExpectedSender)
	}

	sig, err := crypto.Sign(in.Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evm.Assemble(plan, []evm.Signature{{InputID: in.InputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty raw tx")
	}
	if err := evm.VerifySigned(raw, from); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareERC20TransferExtracts(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	amount := "1000000"
	plan := validERC20Plan(from, token, recipient, amount)

	prepared, err := evm.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.To != recipient {
		t.Fatalf("extract to %s, want %s", prepared.To, recipient)
	}
	if prepared.Value != amount {
		t.Fatalf("extract value %s, want %s", prepared.Value, amount)
	}
	if prepared.TokenContract != token {
		t.Fatalf("extract token %s, want %s", prepared.TokenContract, token)
	}
	if prepared.ExpectedSender != from {
		t.Fatalf("sender %s", prepared.ExpectedSender)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) != 32 {
		t.Fatal("missing sighash input")
	}

	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evm.Assemble(plan, []evm.Signature{{InputID: evm.NativeInputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySigned(raw, from); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareERC20RejectsMismatchedRecipient(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	other := common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc").Hex()
	plan := validERC20Plan(from, token, recipient, "1000000")
	amt := big.NewInt(1000000)
	bad, err := evm.PackERC20TransferData(other, amt)
	if err != nil {
		t.Fatal(err)
	}
	plan.Data = "0x" + hex.EncodeToString(bad)
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted mismatched recipient calldata")
	}
}

func TestPrepareERC20RejectsMismatchedAmount(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	plan := validERC20Plan(from, token, recipient, "1000000")
	bad, err := evm.PackERC20TransferData(recipient, big.NewInt(9999999))
	if err != nil {
		t.Fatal(err)
	}
	plan.Data = "0x" + hex.EncodeToString(bad)
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted mismatched amount calldata")
	}
}

func TestPrepareERC20RejectsMismatchedContract(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	other := common.HexToAddress("0xdddddddddddddddddddddddddddddddddddddddd").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	plan := validERC20Plan(from, token, recipient, "1000000")
	plan.To = other // outer destination differs from authorized Token
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted mismatched token contract")
	}
	plan.To = token
	plan.Token = ""
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted empty token contract")
	}
}

// Outer token contract stays authorized; only calldata bytes are flipped.
func TestPrepareERC20RejectsTamperedCalldataBytes(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	plan := validERC20Plan(from, token, recipient, "1000000")

	raw, err := hex.DecodeString(strings.TrimPrefix(plan.Data, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 36 {
		t.Fatalf("calldata too short: %d", len(raw))
	}
	// Flip one bit in the recipient word (bytes 4..35) while To/Token stay correct.
	tampered := bytes.Clone(raw)
	tampered[20] ^= 0x01
	plan.Data = "0x" + hex.EncodeToString(tampered)
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted bit-flipped recipient calldata")
	}

	// Flip one bit in the amount word; declared Value still "1000000".
	plan = validERC20Plan(from, token, recipient, "1000000")
	raw, err = hex.DecodeString(strings.TrimPrefix(plan.Data, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	tampered = bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 0x01
	plan.Data = "0x" + hex.EncodeToString(tampered)
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted bit-flipped amount calldata")
	}

	// Corrupt the 4-byte selector; outer contract still matches Token.
	plan = validERC20Plan(from, token, recipient, "1000000")
	raw, err = hex.DecodeString(strings.TrimPrefix(plan.Data, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	tampered = bytes.Clone(raw)
	tampered[0] ^= 0xff
	plan.Data = "0x" + hex.EncodeToString(tampered)
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted corrupted ERC-20 selector")
	}
}

func TestPrepareERC20PacksEmptyData(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	plan := validERC20Plan(from, token, recipient, "42")
	plan.Data = ""
	prepared, err := evm.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.To != recipient || prepared.Value != "42" || prepared.TokenContract != token {
		t.Fatalf("extract mismatch: %+v", prepared)
	}
}

func TestPrepareRejectsInvalidChainID(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	to := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	plan := validEIP1559Plan(from, to)
	plan.ChainID = "0"
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted zero chain id")
	}
	plan.ChainID = "not-a-number"
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted bad chain id field")
	}
	plan.ChainID = ""
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted empty chain id")
	}
}

func TestPrepareRejectsEmptyTo(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	plan := validEIP1559Plan(from, "")
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted empty to")
	}
	plan.To = "0x0000000000000000000000000000000000000000"
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted zero to")
	}
}

func TestPrepareRejectsZeroValue(t *testing.T) {
	from := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	to := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	plan := validEIP1559Plan(from, to)
	plan.Value = "0"
	if _, err := evm.Prepare(plan); err == nil {
		t.Fatal("accepted zero value")
	}
}

func TestVerifySignedRejectsTamperedSignature(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	to := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	plan := validEIP1559Plan(from, to)

	prepared, err := evm.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evm.Assemble(plan, []evm.Signature{{InputID: evm.NativeInputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySigned(raw, from); err != nil {
		t.Fatal(err)
	}

	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 0x01
	if err := evm.VerifySigned(tampered, from); err == nil {
		t.Fatal("accepted tampered signature")
	}
}

func TestVerifySignedPlanBindsFrozenFields(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey).Hex()
	toA := common.HexToAddress("0x1111111111111111111111111111111111111111").Hex()
	toB := common.HexToAddress("0x2222222222222222222222222222222222222222").Hex()
	planA := validEIP1559Plan(from, toA)

	prepA, err := evm.Prepare(planA)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := crypto.Sign(prepA.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawA, err := evm.Assemble(planA, []evm.Signature{{InputID: evm.NativeInputID, Sig: sigA}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySignedPlan(rawA, planA); err != nil {
		t.Fatalf("honest assemble: %v", err)
	}

	// Same key, different recipient — sender-only VerifySigned still passes.
	planB := validEIP1559Plan(from, toB)
	prepB, err := evm.Prepare(planB)
	if err != nil {
		t.Fatal(err)
	}
	sigB, err := crypto.Sign(prepB.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := evm.Assemble(planB, []evm.Signature{{InputID: evm.NativeInputID, Sig: sigB}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySigned(rawB, from); err != nil {
		t.Fatalf("sender-only check should still accept substitute: %v", err)
	}
	if err := evm.VerifySignedPlan(rawB, planA); err == nil {
		t.Fatal("VerifySignedPlan accepted substitute recipient")
	}

	// Value change
	planValue := planA
	planValue.Value = "2000000000000000000"
	prepV, err := evm.Prepare(planValue)
	if err != nil {
		t.Fatal(err)
	}
	sigV, err := crypto.Sign(prepV.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawV, err := evm.Assemble(planValue, []evm.Signature{{InputID: evm.NativeInputID, Sig: sigV}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySignedPlan(rawV, planA); err == nil {
		t.Fatal("VerifySignedPlan accepted substitute value")
	}

	// Chain id change
	planChain := planA
	planChain.ChainID = "1"
	prepC, err := evm.Prepare(planChain)
	if err != nil {
		t.Fatal(err)
	}
	sigC, err := crypto.Sign(prepC.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawC, err := evm.Assemble(planChain, []evm.Signature{{InputID: evm.NativeInputID, Sig: sigC}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySignedPlan(rawC, planA); err == nil {
		t.Fatal("VerifySignedPlan accepted substitute chain id")
	}

	// Native vs ERC-20 same from
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Hex()
	recipient := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").Hex()
	erc20 := validERC20Plan(from, token, recipient, "1000000")
	prepE, err := evm.Prepare(erc20)
	if err != nil {
		t.Fatal(err)
	}
	sigE, err := crypto.Sign(prepE.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	rawE, err := evm.Assemble(erc20, []evm.Signature{{InputID: evm.NativeInputID, Sig: sigE}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.VerifySignedPlan(rawE, planA); err == nil {
		t.Fatal("VerifySignedPlan accepted ERC-20 raw against native plan")
	}
}
