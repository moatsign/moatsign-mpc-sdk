package evm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// Prepare validates a frozen transfer plan and returns the ordered signing
// inputs (one EIP-1559/legacy sighash), expected sender, and extracted
// recipient / amount / token contract. When KeyRef / Path / ExpectedPubKey
// are set they are bound onto the sole SigningInput after consistency checks.
func Prepare(plan TransferPlan) (Prepared, error) {
	tx, chainID, from, extractTo, extractValue, extractToken, err := buildTx(plan)
	if err != nil {
		return Prepared{}, err
	}
	keyRef := strings.TrimSpace(plan.KeyRef)
	path := strings.TrimSpace(plan.Path)
	if path != "" {
		norm, err := protocol.NormalizeEVMDepositPath(path)
		if err != nil {
			return Prepared{}, fmt.Errorf("invalid path: %w", err)
		}
		path = norm
	}
	expectedPub, err := decodeExpectedPub(plan.ExpectedPubKey)
	if err != nil {
		return Prepared{}, err
	}
	if len(expectedPub) > 0 {
		addr, err := addressOfPub(expectedPub)
		if err != nil {
			return Prepared{}, fmt.Errorf("expectedPubKey: %w", err)
		}
		if addr != from {
			return Prepared{}, errors.New("expectedPubKey does not match from address")
		}
	}
	if keyRef != "" && path != "" {
		_, refPath, hasPath := strings.Cut(keyRef, "/")
		if hasPath {
			normRef, err := protocol.NormalizeEVMDepositPath(refPath)
			if err != nil {
				return Prepared{}, fmt.Errorf("keyRef path: %w", err)
			}
			if normRef != path {
				return Prepared{}, fmt.Errorf("path mismatch: keyRef %q path %q", keyRef, path)
			}
		}
	}
	hash := Signer(chainID).Hash(tx)
	sender := from.Hex()
	return Prepared{
		ExpectedSender: sender,
		To:             extractTo,
		Value:          extractValue,
		TokenContract:  extractToken,
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        hash.Bytes(),
			ExpectedSender: sender,
			KeyRef:         keyRef,
			Path:           path,
			ExpectedPubKey: expectedPub,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}},
	}, nil
}

func decodeExpectedPub(hexKey string) ([]byte, error) {
	hexKey = strings.TrimSpace(hexKey)
	if hexKey == "" {
		return nil, nil
	}
	hexKey = strings.TrimPrefix(strings.ToLower(hexKey), "0x")
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("expectedPubKey hex: %w", err)
	}
	switch len(raw) {
	case 33, 65:
		return raw, nil
	default:
		return nil, errors.New("expectedPubKey must be 33 or 65 bytes")
	}
}

func addressOfPub(pub []byte) (common.Address, error) {
	switch len(pub) {
	case 65:
		pk, err := crypto.UnmarshalPubkey(pub)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*pk), nil
	case 33:
		pk, err := crypto.DecompressPubkey(pub)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*pk), nil
	default:
		return common.Address{}, errors.New("pubkey must be 33 or 65 bytes")
	}
}

// Assemble attaches signatures matched by order and inputID, returning RLP/raw
// signed transaction bytes suitable for broadcast.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != len(prepared.Inputs) {
		return nil, fmt.Errorf("signature count %d, want %d", len(signatures), len(prepared.Inputs))
	}
	for i, in := range prepared.Inputs {
		if signatures[i].InputID != in.InputID {
			return nil, fmt.Errorf("signature inputID at %d: got %q want %q", i, signatures[i].InputID, in.InputID)
		}
	}
	tx, chainID, _, _, _, _, err := buildTx(plan)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != 65 {
		return nil, errors.New("signature must be 65 bytes")
	}
	if err := CheckLowS(sig[32:64]); err != nil {
		return nil, err
	}
	if sig[64] > 1 {
		return nil, fmt.Errorf("recovery id %d", sig[64])
	}
	signed, err := tx.WithSignature(Signer(chainID), sig)
	if err != nil {
		return nil, err
	}
	return signed.MarshalBinary()
}

// VerifySigned recovers the sender from rawTx and checks it equals expectedFrom.
// Prefer VerifySignedPlan when a frozen plan is available — sender-only checks
// do not bind recipient, value, calldata, nonce, or fees.
func VerifySigned(rawTx []byte, expectedFrom string) error {
	if len(rawTx) == 0 {
		return errors.New("empty raw transaction")
	}
	expected := common.HexToAddress(expectedFrom)
	if expected == (common.Address{}) {
		return errors.New("missing expected sender")
	}
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(rawTx); err != nil {
		return fmt.Errorf("decode raw tx: %w", err)
	}
	chainID := tx.ChainId()
	if chainID == nil || chainID.Sign() <= 0 {
		return errors.New("invalid chain id in transaction")
	}
	from, err := types.Sender(Signer(chainID), tx)
	if err != nil {
		return fmt.Errorf("recover sender: %w", err)
	}
	if from != expected {
		return fmt.Errorf("sender mismatch: got %s want %s", from.Hex(), expected.Hex())
	}
	return nil
}

// VerifySignedPlan checks that rawTx is the signed form of the frozen plan:
// transaction type, chain id, and sighash must match buildTx(plan), and the
// recovered sender must equal plan.From.
func VerifySignedPlan(rawTx []byte, plan TransferPlan) error {
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	want, chainID, from, _, _, _, err := buildTx(plan)
	if err != nil {
		return err
	}
	if len(rawTx) == 0 {
		return errors.New("empty raw transaction")
	}
	got := new(types.Transaction)
	if err := got.UnmarshalBinary(rawTx); err != nil {
		return fmt.Errorf("decode raw tx: %w", err)
	}
	switch plan.Kind {
	case KindEIP1559:
		if got.Type() != types.DynamicFeeTxType {
			return fmt.Errorf("tx type %d, want dynamic-fee (eip1559)", got.Type())
		}
	case KindLegacy:
		if got.Type() != types.LegacyTxType {
			return fmt.Errorf("tx type %d, want legacy", got.Type())
		}
	default:
		return fmt.Errorf("unsupported plan kind %q", plan.Kind)
	}
	if got.ChainId() == nil || got.ChainId().Cmp(chainID) != 0 {
		return fmt.Errorf("chain id mismatch: got %v want %s", got.ChainId(), plan.ChainID)
	}
	wantHash := Signer(chainID).Hash(want)
	gotHash := Signer(chainID).Hash(got)
	if wantHash != gotHash {
		return errors.New("signed transaction does not match frozen plan")
	}
	if len(prepared.Inputs) != 1 || !bytes.Equal(prepared.Inputs[0].Payload, gotHash.Bytes()) {
		return errors.New("sighash mismatch vs prepare")
	}
	sender, err := types.Sender(Signer(got.ChainId()), got)
	if err != nil {
		return fmt.Errorf("recover sender: %w", err)
	}
	if sender != from {
		return fmt.Errorf("sender mismatch: got %s want %s", sender.Hex(), from.Hex())
	}
	return nil
}

// Signer returns the go-ethereum signer used for hashing, assembly, and recovery.
func Signer(chainID *big.Int) types.Signer {
	return types.LatestSignerForChainID(chainID)
}

func buildTx(plan TransferPlan) (*types.Transaction, *big.Int, common.Address, string, string, string, error) {
	chainID, err := parseBig(plan.ChainID)
	if err != nil || chainID.Sign() <= 0 {
		return nil, nil, common.Address{}, "", "", "", errors.New("invalid chain id")
	}
	from := common.HexToAddress(plan.From)
	if from == (common.Address{}) {
		return nil, nil, common.Address{}, "", "", "", errors.New("missing sender")
	}
	if plan.Gas == 0 {
		return nil, nil, common.Address{}, "", "", "", errors.New("gas limit is zero")
	}
	to, value, data, extractTo, extractValue, extractToken, err := normalizeTransfer(plan)
	if err != nil {
		return nil, nil, common.Address{}, "", "", "", err
	}
	var tx *types.Transaction
	switch plan.Kind {
	case KindEIP1559:
		tip, err := parseBig(plan.MaxPriorityFeePerGas)
		if err != nil || tip.Sign() < 0 {
			return nil, nil, common.Address{}, "", "", "", errors.New("invalid priority fee")
		}
		fee, err := parseBig(plan.MaxFeePerGas)
		if err != nil || fee.Sign() <= 0 || fee.Cmp(tip) < 0 {
			return nil, nil, common.Address{}, "", "", "", errors.New("invalid max fee")
		}
		tx = types.NewTx(&types.DynamicFeeTx{
			ChainID:   chainID,
			Nonce:     plan.Nonce,
			GasTipCap: tip,
			GasFeeCap: fee,
			Gas:       plan.Gas,
			To:        &to,
			Value:     value,
			Data:      data,
		})
	case KindLegacy:
		price, err := parseBig(plan.GasPrice)
		if err != nil || price.Sign() <= 0 {
			return nil, nil, common.Address{}, "", "", "", errors.New("invalid gas price")
		}
		tx = types.NewTx(&types.LegacyTx{
			Nonce:    plan.Nonce,
			GasPrice: price,
			Gas:      plan.Gas,
			To:       &to,
			Value:    value,
			Data:     data,
		})
	default:
		return nil, nil, common.Address{}, "", "", "", fmt.Errorf("unsupported tx kind %q", plan.Kind)
	}
	return tx, chainID, from, extractTo, extractValue, extractToken, nil
}
