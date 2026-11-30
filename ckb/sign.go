package ckb

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/nervosnetwork/ckb-sdk-go/v2/types"
)

// System-lock dependency groups are selected locally by network. Keeping these
// constants here avoids the systemscript generator and its CGO dependency.
var (
	sighashDepGroupMainnet = types.HexToHash("0x71a7ba8fc96349fea0ed3a5c47992e3b4084b031a42264a018e0072e8172e46c")
	sighashDepGroupTestnet = types.HexToHash("0xf8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37")
)

// CellPlanTransactionHash returns the plan-bound transaction hash. CKB's raw
// transaction hash excludes Witnesses, so trackers can verify inputs, outputs,
// and on-chain identity without reading signature material or private keys.
func CellPlanTransactionHash(plan CellPlan) (string, error) {
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	tx, err := transactionFromPlan(plan)
	if err != nil {
		return "", err
	}
	return tx.ComputeHash().String(), nil
}

// SignTypedPlanV1 signs a validated cell plan and returns send_transaction JSON.
// Dependencies and witness placeholders are derived locally; signing uses pure-Go secp256k1.
func SignTypedPlanV1(privKey []byte, plan CellPlan) (SignedCellTransaction, error) {
	if err := ValidatePlan(plan); err != nil {
		return SignedCellTransaction{}, err
	}
	if len(privKey) != 32 {
		return SignedCellTransaction{}, fmt.Errorf("ckb: private key must be 32 bytes")
	}
	priv := secp256k1.PrivKeyFromBytes(privKey)
	pub := priv.PubKey().SerializeCompressed()
	if err := verifyInputsControlled(pub, plan); err != nil {
		return SignedCellTransaction{}, err
	}
	tx, err := transactionFromPlan(plan)
	if err != nil {
		return SignedCellTransaction{}, err
	}
	group := make([]int, len(plan.Inputs))
	for i := range plan.Inputs {
		group[i] = i
	}
	placeholder := tx.Witnesses[0]
	sig, err := signSighashAll(tx, group, placeholder, priv)
	if err != nil {
		return SignedCellTransaction{}, err
	}
	wa, err := types.DeserializeWitnessArgs(placeholder)
	if err != nil {
		return SignedCellTransaction{}, fmt.Errorf("ckb: witness args: %w", err)
	}
	wa.Lock = sig
	tx.Witnesses[0] = wa.Serialize()

	raw, err := json.Marshal(tx)
	if err != nil {
		return SignedCellTransaction{}, err
	}
	hash := tx.ComputeHash()
	return SignedCellTransaction{
		SubmitJSON: string(raw),
		TxHash:     strings.TrimPrefix(hash.String(), "0x"),
	}, nil
}

func verifyInputsControlled(pub []byte, plan CellPlan) error {
	wantArgs, err := Blake160(pub)
	if err != nil {
		return err
	}
	wantHex := hex.EncodeToString(wantArgs)
	for _, in := range plan.Inputs {
		if in.SourceAddress != plan.Inputs[0].SourceAddress {
			return fmt.Errorf("ckb: inputs must share one source address")
		}
		args := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in.LockArgs)), "0x")
		if args != wantHex {
			return fmt.Errorf("ckb: private key does not control input address")
		}
	}
	return nil
}

func transactionFromPlan(plan CellPlan) (*types.Transaction, error) {
	depTx, err := sighashDepGroupTxHash(plan.Network)
	if err != nil {
		return nil, err
	}
	cellDep := &types.CellDep{
		OutPoint: &types.OutPoint{TxHash: depTx, Index: 0},
		DepType:  types.DepTypeDepGroup,
	}
	recipientLock, err := lockFromAddress(plan.RecipientAddress)
	if err != nil {
		return nil, err
	}
	changeLock, err := lockFromAddress(plan.ChangeAddress)
	if err != nil {
		return nil, err
	}
	target, err := parsePositiveShannon(plan.TargetShannon)
	if err != nil {
		return nil, err
	}
	change, err := parseNonNegativeShannon(plan.ChangeShannon)
	if err != nil {
		return nil, err
	}
	tx := &types.Transaction{
		Version:     0,
		CellDeps:    []*types.CellDep{cellDep},
		HeaderDeps:  []types.Hash{},
		Inputs:      make([]*types.CellInput, 0, len(plan.Inputs)),
		Outputs:     make([]*types.CellOutput, 0, 2),
		OutputsData: [][]byte{},
		Witnesses:   make([][]byte, 0, len(plan.Inputs)),
	}
	for i, in := range plan.Inputs {
		txHash := types.HexToHash("0x" + strings.ToLower(in.TxHash))
		tx.Inputs = append(tx.Inputs, &types.CellInput{
			Since:          0,
			PreviousOutput: &types.OutPoint{TxHash: txHash, Index: in.Index},
		})
		// Only the first input in the lock group carries the 65-byte lock placeholder.
		if i == 0 {
			placeholder := [65]byte{}
			wa := (&types.WitnessArgs{Lock: placeholder[:]}).Serialize()
			tx.Witnesses = append(tx.Witnesses, wa)
		} else {
			tx.Witnesses = append(tx.Witnesses, []byte{})
		}
	}
	tx.Outputs = append(tx.Outputs, &types.CellOutput{
		Capacity: uint64(target), Lock: recipientLock, Type: nil,
	})
	tx.OutputsData = append(tx.OutputsData, []byte{})
	if change > 0 {
		tx.Outputs = append(tx.Outputs, &types.CellOutput{
			Capacity: uint64(change), Lock: changeLock, Type: nil,
		})
		tx.OutputsData = append(tx.OutputsData, []byte{})
	}
	return tx, nil
}

func sighashDepGroupTxHash(network string) (types.Hash, error) {
	switch strings.TrimSpace(network) {
	case "mainnet":
		return sighashDepGroupMainnet, nil
	case "pudge":
		return sighashDepGroupTestnet, nil
	default:
		return types.Hash{}, fmt.Errorf("ckb: unsupported plan network %q", network)
	}
}

// lockGroupDigest returns the blake2b message hash for a secp256k1_blake160 lock group.
func lockGroupDigest(tx *types.Transaction, group []int, witnessPlaceholder []byte) ([]byte, error) {
	inputsLen := len(tx.Inputs)
	for i := 0; i < len(group); i++ {
		if i > 0 && group[i] <= group[i-1] {
			return nil, fmt.Errorf("ckb: group index not ascending")
		}
		if group[i] >= inputsLen {
			return nil, fmt.Errorf("ckb: group index %d out of range", group[i])
		}
	}
	txHash := tx.ComputeHash()
	msg := append([]byte(nil), txHash.Bytes()...)
	lenBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBuf, uint64(len(witnessPlaceholder)))
	msg = append(msg, lenBuf...)
	msg = append(msg, witnessPlaceholder...)

	extraIdx := make([]int, 0)
	for i := 1; i < len(group); i++ {
		extraIdx = append(extraIdx, group[i])
	}
	for i := inputsLen; i < len(tx.Witnesses); i++ {
		extraIdx = append(extraIdx, i)
	}
	for _, i := range extraIdx {
		w := tx.Witnesses[i]
		binary.LittleEndian.PutUint64(lenBuf, uint64(len(w)))
		msg = append(msg, lenBuf...)
		msg = append(msg, w...)
	}
	return blake256CKB(msg)
}

// signSighashAll hashes the CKB lock-group witness message and converts a compact
// pure-Go signature into the lock script's R || S || recovery-ID representation.
func signSighashAll(tx *types.Transaction, group []int, witnessPlaceholder []byte, priv *secp256k1.PrivateKey) ([]byte, error) {
	msgHash, err := lockGroupDigest(tx, group, witnessPlaceholder)
	if err != nil {
		return nil, err
	}
	compact := ecdsa.SignCompact(priv, msgHash, false)
	if len(compact) != 65 || compact[0] < 27 || compact[0] > 30 {
		return nil, fmt.Errorf("ckb: invalid compact signature")
	}
	// Move the compact header to the trailing recovery-ID byte required by the lock.
	return append(append([]byte(nil), compact[1:]...), compact[0]-27), nil
}

func lockFromAddress(addr string) (*types.Script, error) {
	decoded, err := DecodeFullAddress(addr)
	if err != nil {
		return nil, err
	}
	return &types.Script{
		CodeHash: types.BytesToHash(decoded.CodeHash),
		HashType: types.HashTypeType,
		Args:     decoded.Args,
	}, nil
}

func lockFromInput(in CellInput) (*types.Script, error) {
	codeHash, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(in.LockCodeHash), "0x"))
	if err != nil {
		return nil, err
	}
	args, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(in.LockArgs), "0x"))
	if err != nil {
		return nil, err
	}
	return &types.Script{
		CodeHash: types.BytesToHash(codeHash),
		HashType: types.HashTypeType,
		Args:     args,
	}, nil
}
