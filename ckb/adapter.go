package ckb

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/nervosnetwork/ckb-sdk-go/v2/types"
)

const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
)

// SigningInput is one lock-group digest for a cell plan.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the Prepare result for a frozen cell plan.
type Prepared struct {
	Inputs        []SigningInput
	Recipient     string
	TargetShannon int64
	ChangeAddress string
	ChangeShannon int64
	FeeShannon    int64
	TxHash        string
}

// Signature binds an eth-style 65-byte r||s||v signature to an InputID.
// For CKB secp256k1_blake160, v is the recovery id 0..3 placed at the end of the lock.
type Signature struct {
	InputID string
	Sig     []byte
}

// Prepare validates a frozen cell plan and returns one lock-group digest.
func Prepare(plan CellPlan) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	tx, err := transactionFromPlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	group := make([]int, len(plan.Inputs))
	for i := range plan.Inputs {
		group[i] = i
	}
	placeholder := tx.Witnesses[0]
	digest, err := lockGroupDigest(tx, group, placeholder)
	if err != nil {
		return Prepared{}, err
	}
	target, _ := parsePositiveShannon(plan.TargetShannon)
	change, _ := parseNonNegativeShannon(plan.ChangeShannon)
	fee, _ := parseNonNegativeShannon(plan.FeeShannon)
	if fee == 0 {
		var inSum int64
		for _, in := range plan.Inputs {
			v, _ := parsePositiveShannon(in.CapacityShannon)
			inSum += v
		}
		fee = inSum - target - change
	}
	path := plan.Inputs[0].Path
	return Prepared{
		Inputs: []SigningInput{{
			InputID: "0", Payload: digest, ExpectedSender: strings.TrimSpace(plan.Inputs[0].SourceAddress),
			Path: path, Scheme: SchemeSecp256k1, PayloadKind: PayloadDigest,
		}},
		Recipient: strings.TrimSpace(plan.RecipientAddress), TargetShannon: target,
		ChangeAddress: strings.TrimSpace(plan.ChangeAddress), ChangeShannon: change, FeeShannon: fee,
		TxHash: strings.TrimPrefix(tx.ComputeHash().String(), "0x"),
	}, nil
}

// Assemble attaches an eth-style signature into WitnessArgs.Lock and returns send_transaction JSON.
func Assemble(plan CellPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("ckb: signature count %d, want 1 (lock group)", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("ckb: signature inputID got %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := requirePubKeyForPlan(plan, signatures[0].Sig, prepared.Inputs[0].Payload)
	if err != nil {
		return nil, err
	}
	wantArgs, err := Blake160(pub)
	if err != nil {
		return nil, err
	}
	gotArgs := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(plan.Inputs[0].LockArgs)), "0x")
	if hex.EncodeToString(wantArgs) != gotArgs {
		return nil, fmt.Errorf("ckb: signature pubkey does not match lock_args")
	}
	lockSig, err := ethSigToCKBLock(signatures[0].Sig)
	if err != nil {
		return nil, err
	}
	tx, err := transactionFromPlan(plan)
	if err != nil {
		return nil, err
	}
	wa, err := types.DeserializeWitnessArgs(tx.Witnesses[0])
	if err != nil {
		return nil, fmt.Errorf("ckb: witness args: %w", err)
	}
	wa.Lock = lockSig
	tx.Witnesses[0] = wa.Serialize()
	raw, err := json.Marshal(tx)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifySigned checks send_transaction JSON against the frozen plan and lock signature.
func VerifySigned(raw []byte, plan CellPlan) error {
	if len(raw) == 0 {
		return errors.New("ckb: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var tx types.Transaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		return fmt.Errorf("ckb: decode tx json: %w", err)
	}
	want, err := transactionFromPlan(plan)
	if err != nil {
		return err
	}
	if len(tx.Inputs) != len(want.Inputs) || len(tx.Outputs) != len(want.Outputs) {
		return fmt.Errorf("ckb: in/out count mismatch")
	}
	for i := range want.Inputs {
		if tx.Inputs[i].PreviousOutput.TxHash != want.Inputs[i].PreviousOutput.TxHash ||
			tx.Inputs[i].PreviousOutput.Index != want.Inputs[i].PreviousOutput.Index {
			return fmt.Errorf("ckb: input %d outpoint mismatch", i)
		}
	}
	for i := range want.Outputs {
		if tx.Outputs[i].Capacity != want.Outputs[i].Capacity {
			return fmt.Errorf("ckb: output %d capacity mismatch", i)
		}
		if tx.Outputs[i].Lock.Hash() != want.Outputs[i].Lock.Hash() {
			return fmt.Errorf("ckb: output %d lock mismatch", i)
		}
	}
	if len(tx.Witnesses) == 0 {
		return errors.New("ckb: missing witnesses")
	}
	wa, err := types.DeserializeWitnessArgs(tx.Witnesses[0])
	if err != nil {
		return fmt.Errorf("ckb: witness args: %w", err)
	}
	if len(wa.Lock) != 65 {
		return fmt.Errorf("ckb: lock signature length %d", len(wa.Lock))
	}
	digest := prepared.Inputs[0].Payload
	pub, err := recoverPubFromLock(digest, wa.Lock)
	if err != nil {
		return err
	}
	wantArgs, err := Blake160(pub)
	if err != nil {
		return err
	}
	gotArgs := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(plan.Inputs[0].LockArgs)), "0x")
	if hex.EncodeToString(wantArgs) != gotArgs {
		return fmt.Errorf("ckb: recovered pubkey does not match lock_args")
	}
	return nil
}

// SecpBlake160AddressFromUncompressed encodes for network (pudge→ckt).
func SecpBlake160AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	comp, err := compressPubKey(uncompressed)
	if err != nil {
		return "", err
	}
	testnet, err := networkIsTest(network)
	if err != nil {
		return "", err
	}
	return SecpBlake160AddressFromCompressedPubkey(comp, testnet)
}

// CompressedPubKeyHex returns hex of a compressed pubkey.
func CompressedPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(comp), nil
}

func networkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "ckb", "ckb_mainnet":
		return false, nil
	case "pudge", "testnet", "ckt", "ckb_pudge", "ckb_testnet":
		return true, nil
	default:
		return false, fmt.Errorf("ckb: unsupported network %q", network)
	}
}

func ethSigToCKBLock(sig65 []byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("ckb: signature must be 65 bytes, got %d", len(sig65))
	}
	if sig65[64] > 3 {
		return nil, fmt.Errorf("ckb: recovery id %d", sig65[64])
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return nil, err
	}
	return append([]byte(nil), sig65...), nil
}

func requirePubKeyForPlan(plan CellPlan, sig65, digest []byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("ckb: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return nil, err
	}
	return recoverPubFromLock(digest, sig65)
}

func recoverPubFromLock(digest, lock []byte) ([]byte, error) {
	if len(digest) != 32 || len(lock) != 65 {
		return nil, errors.New("ckb: invalid digest or lock length")
	}
	v := lock[64]
	if v > 3 {
		return nil, fmt.Errorf("ckb: recovery id %d", v)
	}
	// btcec RecoverCompact expects header 27..30
	compact := make([]byte, 65)
	compact[0] = 27 + v
	copy(compact[1:], lock[:64])
	pub, _, err := ecdsa.RecoverCompact(compact, digest)
	if err != nil {
		return nil, fmt.Errorf("ckb: recover: %w", err)
	}
	return pub.SerializeCompressed(), nil
}

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("ckb: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("ckb: high-S signature rejected")
	}
	return nil
}

func compressPubKey(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 33:
		if _, err := btcec.ParsePubKey(raw); err != nil {
			return nil, err
		}
		return append([]byte(nil), raw...), nil
	case 65:
		pub, err := btcec.ParsePubKey(raw)
		if err != nil {
			return nil, err
		}
		return pub.SerializeCompressed(), nil
	default:
		return nil, fmt.Errorf("ckb: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}
