package evm

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

// Minimal ERC-20 ABI fragment for transfer(address,uint256).
const erc20TransferABIJSON = `[{"type":"function","name":"transfer","stateMutability":"nonpayable","inputs":[{"name":"to","type":"address"},{"name":"value","type":"uint256"}],"outputs":[{"name":"","type":"bool"}]}]`

var erc20TransferABI = mustParseABI(erc20TransferABIJSON)

func mustParseABI(json string) abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(json))
	if err != nil {
		panic(err)
	}
	return parsed
}

// PackERC20TransferData ABI-encodes transfer(recipient, amount) including the
// 4-byte selector (go-ethereum accounts/abi packing).
func PackERC20TransferData(recipient string, amount *big.Int) ([]byte, error) {
	to := common.HexToAddress(recipient)
	if to == (common.Address{}) {
		return nil, errors.New("missing ERC-20 recipient")
	}
	if amount == nil || amount.Sign() <= 0 {
		return nil, errors.New("ERC-20 amount must be positive")
	}
	return erc20TransferABI.Pack("transfer", to, amount)
}

// DecodeERC20TransferData unpacks transfer(address,uint256) calldata.
func DecodeERC20TransferData(data []byte) (common.Address, *big.Int, error) {
	if len(data) < 4 {
		return common.Address{}, nil, errors.New("ERC-20 calldata too short")
	}
	method, err := erc20TransferABI.MethodById(data[:4])
	if err != nil {
		return common.Address{}, nil, fmt.Errorf("ERC-20 selector: %w", err)
	}
	if method.Name != "transfer" {
		return common.Address{}, nil, fmt.Errorf("unsupported ERC-20 method %q", method.Name)
	}
	args, err := method.Inputs.Unpack(data[4:])
	if err != nil {
		return common.Address{}, nil, fmt.Errorf("ERC-20 decode: %w", err)
	}
	if len(args) != 2 {
		return common.Address{}, nil, errors.New("ERC-20 transfer arg count")
	}
	to, ok := args[0].(common.Address)
	if !ok {
		return common.Address{}, nil, errors.New("ERC-20 recipient type")
	}
	amount, ok := args[1].(*big.Int)
	if !ok || amount == nil {
		return common.Address{}, nil, errors.New("ERC-20 amount type")
	}
	if to == (common.Address{}) {
		return common.Address{}, nil, errors.New("ERC-20 recipient is zero")
	}
	if amount.Sign() <= 0 {
		return common.Address{}, nil, errors.New("ERC-20 amount must be positive")
	}
	packed, err := PackERC20TransferData(to.Hex(), amount)
	if err != nil {
		return common.Address{}, nil, err
	}
	if !bytes.Equal(packed, data) {
		return common.Address{}, nil, errors.New("ERC-20 calldata is not canonical")
	}
	return to, amount, nil
}

func resolvePlanKind(plan TransferPlan) (string, error) {
	switch strings.TrimSpace(plan.PlanKind) {
	case "", PlanKindNative:
		return PlanKindNative, nil
	case PlanKindERC20Transfer:
		return PlanKindERC20Transfer, nil
	default:
		return "", fmt.Errorf("unsupported plan kind %q", plan.PlanKind)
	}
}

// normalizeTransfer resolves plan kind, validates declared vs calldata fields,
// and returns outer destination, native wei value, calldata, and extracts.
func normalizeTransfer(plan TransferPlan) (outer common.Address, nativeValue *big.Int, data []byte, extractTo, extractValue, extractToken string, err error) {
	kind, err := resolvePlanKind(plan)
	if err != nil {
		return common.Address{}, nil, nil, "", "", "", err
	}
	switch kind {
	case PlanKindNative:
		if strings.TrimSpace(plan.Token) != "" || strings.TrimSpace(plan.Recipient) != "" {
			return common.Address{}, nil, nil, "", "", "", errors.New("native plan must not set token or recipient fields")
		}
		to := common.HexToAddress(plan.To)
		if to == (common.Address{}) {
			return common.Address{}, nil, nil, "", "", "", errors.New("missing destination")
		}
		value, err := parseBig(plan.Value)
		if err != nil || value.Sign() <= 0 {
			return common.Address{}, nil, nil, "", "", "", errors.New("value must be positive")
		}
		data, err := parseHex(plan.Data)
		if err != nil {
			return common.Address{}, nil, nil, "", "", "", err
		}
		return to, value, data, to.Hex(), plan.Value, "", nil

	case PlanKindERC20Transfer:
		outer = common.HexToAddress(plan.To)
		if outer == (common.Address{}) {
			return common.Address{}, nil, nil, "", "", "", errors.New("missing token contract destination")
		}
		token := common.HexToAddress(plan.Token)
		if token == (common.Address{}) {
			return common.Address{}, nil, nil, "", "", "", errors.New("missing token contract")
		}
		if token != outer {
			return common.Address{}, nil, nil, "", "", "", errors.New("mismatched token contract")
		}
		recipient := common.HexToAddress(plan.Recipient)
		if recipient == (common.Address{}) {
			return common.Address{}, nil, nil, "", "", "", errors.New("missing ERC-20 recipient")
		}
		amount, err := parseBig(plan.Value)
		if err != nil || amount.Sign() <= 0 {
			return common.Address{}, nil, nil, "", "", "", errors.New("ERC-20 amount must be positive")
		}
		want, err := PackERC20TransferData(recipient.Hex(), amount)
		if err != nil {
			return common.Address{}, nil, nil, "", "", "", err
		}
		raw, err := parseHex(plan.Data)
		if err != nil {
			return common.Address{}, nil, nil, "", "", "", err
		}
		if len(raw) == 0 {
			raw = want
		} else {
			gotTo, gotAmount, err := DecodeERC20TransferData(raw)
			if err != nil {
				return common.Address{}, nil, nil, "", "", "", err
			}
			if gotTo != recipient {
				return common.Address{}, nil, nil, "", "", "", errors.New("mismatched ERC-20 recipient")
			}
			if gotAmount.Cmp(amount) != 0 {
				return common.Address{}, nil, nil, "", "", "", errors.New("mismatched ERC-20 amount")
			}
			if !bytes.Equal(raw, want) {
				return common.Address{}, nil, nil, "", "", "", errors.New("mismatched ERC-20 calldata")
			}
		}
		return outer, big.NewInt(0), raw, recipient.Hex(), plan.Value, token.Hex(), nil
	}
	return common.Address{}, nil, nil, "", "", "", fmt.Errorf("unsupported plan kind %q", kind)
}
