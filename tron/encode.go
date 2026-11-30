package tron

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	contractTypeTransfer               = 1
	contractTypeTriggerSmartContract   = 31
	contractTypeFreezeBalanceV2        = 54
	contractTypeUnfreezeBalanceV2      = 55
	contractTypeWithdrawExpireUnfreeze = 56
	contractTypeDelegateResource       = 57
	contractTypeUnDelegateResource     = 58
	resourceCodeEnergy                 = 1
	transferTypeURL                    = "type.googleapis.com/protocol.TransferContract"
	transferTypeName                   = "TransferContract"
	triggerTypeURL                     = "type.googleapis.com/protocol.TriggerSmartContract"
	triggerTypeName                    = "TriggerSmartContract"
	delegateTypeURL                    = "type.googleapis.com/protocol.DelegateResourceContract"
	delegateTypeName                   = "DelegateResourceContract"
	freezeV2TypeURL                    = "type.googleapis.com/protocol.FreezeBalanceV2Contract"
	freezeV2TypeName                   = "FreezeBalanceV2Contract"
	undelegateTypeURL                  = "type.googleapis.com/protocol.UnDelegateResourceContract"
	undelegateTypeName                 = "UnDelegateResourceContract"
	unfreezeV2TypeURL                  = "type.googleapis.com/protocol.UnfreezeBalanceV2Contract"
	unfreezeV2TypeName                 = "UnfreezeBalanceV2Contract"
	withdrawExpireTypeURL              = "type.googleapis.com/protocol.WithdrawExpireUnfreezeContract"
	withdrawExpireTypeName             = "WithdrawExpireUnfreezeContract"
)

func planKind(plan TransferPlan) string {
	k := strings.TrimSpace(plan.PlanKind)
	if k == "" || k == PlanKindNative {
		return PlanKindNative
	}
	return k
}

func isNative(plan TransferPlan) bool {
	return planKind(plan) == PlanKindNative
}

func encodeRawData(plan TransferPlan) ([]byte, error) {
	if err := validatePlan(plan); err != nil {
		return nil, err
	}
	owner, err := base58CheckDecode(plan.OwnerAddress)
	if err != nil {
		return nil, fmt.Errorf("tron: owner: %w", err)
	}
	refBytes, err := hex.DecodeString(plan.RefBlockBytes)
	if err != nil {
		return nil, fmt.Errorf("tron: ref_block_bytes: %w", err)
	}
	refHash, err := hex.DecodeString(plan.RefBlockHash)
	if err != nil {
		return nil, fmt.Errorf("tron: ref_block_hash: %w", err)
	}
	refNum, _ := strconv.ParseInt(plan.RefBlockNum, 10, 64)
	expiration, _ := strconv.ParseInt(plan.ExpirationMS, 10, 64)
	permission, _ := strconv.ParseInt(permissionID(plan), 10, 64)

	var contractType int64
	var anyValue []byte
	var typeURL string
	switch planKind(plan) {
	case PlanKindNative:
		to, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, fmt.Errorf("tron: to: %w", err)
		}
		amount, _ := strconv.ParseInt(plan.AmountSun, 10, 64)
		contractType = contractTypeTransfer
		typeURL = transferTypeURL
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbBytes(2, to),
			pbInt64(3, amount),
		)
	case PlanKindTRC20Transfer:
		contract, err := base58CheckDecode(plan.ContractAddress)
		if err != nil {
			return nil, fmt.Errorf("tron: contract: %w", err)
		}
		data, err := authorizedTRC20Calldata(plan)
		if err != nil {
			return nil, err
		}
		contractType = contractTypeTriggerSmartContract
		typeURL = triggerTypeURL
		// TriggerSmartContract: owner=1, contract=2, call_value=3 (0 omitted), data=4
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbBytes(2, contract),
			pbBytes(4, data),
		)
	case PlanKindEnergyDelegation:
		receiver, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, fmt.Errorf("tron: to: %w", err)
		}
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		contractType = contractTypeDelegateResource
		typeURL = delegateTypeURL
		// DelegateResourceContract: owner=1, resource=2 (ENERGY=1), balance=3, receiver=4, lock=5 (0 omitted).
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbInt64(2, resourceCodeEnergy),
			pbInt64(3, amount),
			pbBytes(4, receiver),
		)
	case PlanKindFreezeBalanceV2:
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		contractType = contractTypeFreezeBalanceV2
		typeURL = freezeV2TypeURL
		// FreezeBalanceV2Contract: owner=1, frozen_balance=2, resource=3 (ENERGY=1).
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbInt64(2, amount),
			pbInt64(3, resourceCodeEnergy),
		)
	case PlanKindUndelegateResource:
		receiver, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, fmt.Errorf("tron: to: %w", err)
		}
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		contractType = contractTypeUnDelegateResource
		typeURL = undelegateTypeURL
		// UnDelegateResourceContract: owner=1, resource=2, balance=3, receiver=4 (no lock).
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbInt64(2, resourceCodeEnergy),
			pbInt64(3, amount),
			pbBytes(4, receiver),
		)
	case PlanKindUnfreezeBalanceV2:
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		contractType = contractTypeUnfreezeBalanceV2
		typeURL = unfreezeV2TypeURL
		// UnfreezeBalanceV2Contract: owner=1, unfreeze_balance=2, resource=3.
		anyValue = pbConcat(
			pbBytes(1, owner),
			pbInt64(2, amount),
			pbInt64(3, resourceCodeEnergy),
		)
	case PlanKindWithdrawExpireUnfreeze:
		contractType = contractTypeWithdrawExpireUnfreeze
		typeURL = withdrawExpireTypeURL
		// WithdrawExpireUnfreezeContract: owner=1 only.
		anyValue = pbConcat(pbBytes(1, owner))
	default:
		return nil, fmt.Errorf("tron: unsupported planKind %q", plan.PlanKind)
	}

	parameter := pbConcat(
		pbBytes(1, []byte(typeURL)),
		pbBytes(2, anyValue),
	)
	contractMsg := pbConcat(
		pbInt64(1, contractType),
		pbBytes(2, parameter),
		pbInt64(5, permission),
	)
	parts := [][]byte{
		pbBytes(1, refBytes),
		pbInt64(3, refNum),
		pbBytes(4, refHash),
		pbInt64(8, expiration),
		pbBytes(11, contractMsg),
	}
	// TRC-20 carries fee_limit; native + energy_delegation use fee_limit_sun=0 (omitted).
	if planKind(plan) == PlanKindTRC20Transfer {
		feeLimit, _ := strconv.ParseInt(strings.TrimSpace(plan.FeeLimitSun), 10, 64)
		parts = append(parts, pbInt64(18, feeLimit))
	}
	return pbConcat(parts...), nil
}

func rawDataJSON(plan TransferPlan) (map[string]any, error) {
	if err := validatePlan(plan); err != nil {
		return nil, err
	}
	owner, err := base58CheckDecode(plan.OwnerAddress)
	if err != nil {
		return nil, err
	}
	refNum, _ := strconv.ParseInt(plan.RefBlockNum, 10, 64)
	expiration, _ := strconv.ParseInt(plan.ExpirationMS, 10, 64)
	value := map[string]any{"owner_address": hex.EncodeToString(owner)}
	typeURL := transferTypeURL
	typeName := transferTypeName
	switch planKind(plan) {
	case PlanKindNative:
		to, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, err
		}
		amount, _ := strconv.ParseInt(plan.AmountSun, 10, 64)
		value["to_address"] = hex.EncodeToString(to)
		value["amount"] = amount
	case PlanKindTRC20Transfer:
		contract, err := base58CheckDecode(plan.ContractAddress)
		if err != nil {
			return nil, err
		}
		data, err := authorizedTRC20Calldata(plan)
		if err != nil {
			return nil, err
		}
		value["contract_address"] = hex.EncodeToString(contract)
		value["call_value"] = int64(0)
		value["data"] = hex.EncodeToString(data)
		typeURL = triggerTypeURL
		typeName = triggerTypeName
	case PlanKindEnergyDelegation:
		receiver, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, err
		}
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		value["resource"] = ResourceEnergy
		value["balance"] = amount
		value["receiver_address"] = hex.EncodeToString(receiver)
		typeURL = delegateTypeURL
		typeName = delegateTypeName
	case PlanKindFreezeBalanceV2:
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		value["frozen_balance"] = amount
		value["resource"] = ResourceEnergy
		typeURL = freezeV2TypeURL
		typeName = freezeV2TypeName
	case PlanKindUndelegateResource:
		receiver, err := base58CheckDecode(plan.ToAddress)
		if err != nil {
			return nil, err
		}
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		value["resource"] = ResourceEnergy
		value["balance"] = amount
		value["receiver_address"] = hex.EncodeToString(receiver)
		typeURL = undelegateTypeURL
		typeName = undelegateTypeName
	case PlanKindUnfreezeBalanceV2:
		amount, _ := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		value["unfreeze_balance"] = amount
		value["resource"] = ResourceEnergy
		typeURL = unfreezeV2TypeURL
		typeName = unfreezeV2TypeName
	case PlanKindWithdrawExpireUnfreeze:
		typeURL = withdrawExpireTypeURL
		typeName = withdrawExpireTypeName
	}
	raw := map[string]any{
		"ref_block_bytes": plan.RefBlockBytes,
		"ref_block_num":   refNum,
		"ref_block_hash":  plan.RefBlockHash,
		"expiration":      expiration,
		"contract": []any{map[string]any{
			"parameter": map[string]any{
				"type_url": typeURL,
				"value":    value,
			},
			"type": typeName,
		}},
	}
	if planKind(plan) == PlanKindTRC20Transfer {
		feeLimit, _ := strconv.ParseInt(strings.TrimSpace(plan.FeeLimitSun), 10, 64)
		if feeLimit > 0 {
			raw["fee_limit"] = feeLimit
		}
	}
	return raw, nil
}

func transactionID(plan TransferPlan) (string, []byte, string, error) {
	raw, err := encodeRawData(plan)
	if err != nil {
		return "", nil, "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, hex.EncodeToString(raw), nil
}

func validatePlan(plan TransferPlan) error {
	if err := ValidateBase58Address(plan.OwnerAddress); err != nil {
		return fmt.Errorf("tron: owner_address: %w", err)
	}
	if len(plan.RefBlockBytes) != 4 || !isLowerHex(plan.RefBlockBytes) {
		return fmt.Errorf("tron: ref_block_bytes must be 4 lowercase hex digits")
	}
	if len(plan.RefBlockHash) != 16 || !isLowerHex(plan.RefBlockHash) {
		return fmt.Errorf("tron: ref_block_hash must be 16 lowercase hex digits")
	}
	if _, err := strconv.ParseInt(plan.RefBlockNum, 10, 64); err != nil {
		return fmt.Errorf("tron: ref_block_num: %w", err)
	}
	exp, err := strconv.ParseInt(plan.ExpirationMS, 10, 64)
	if err != nil || exp <= 0 {
		return fmt.Errorf("tron: expiration_ms must be a positive int64")
	}
	pid := permissionID(plan)
	n, err := strconv.ParseInt(pid, 10, 64)
	if err != nil || n < 0 {
		return fmt.Errorf("tron: permission_id must be a non-negative int64")
	}

	kind := planKind(plan)
	switch kind {
	case PlanKindNative:
		if err := requireToAddress(plan); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if err := requirePositiveAmountSun(plan, kind); err != nil {
			return err
		}
	case PlanKindTRC20Transfer:
		if err := requireToAddress(plan); err != nil {
			return err
		}
		if err := ValidateBase58Address(plan.ContractAddress); err != nil {
			return fmt.Errorf("tron: contract_address: %w", err)
		}
		if plan.ContractAddress == plan.OwnerAddress || plan.ContractAddress == plan.ToAddress {
			return fmt.Errorf("tron: contract_address must differ from owner and to")
		}
		amt, ok := new(big.Int).SetString(strings.TrimSpace(plan.AmountSun), 10)
		if !ok || amt.Sign() <= 0 || amt.BitLen() > 256 {
			return fmt.Errorf("tron: trc20 amountSun must be a positive uint256 decimal")
		}
		fee, err := strconv.ParseInt(strings.TrimSpace(plan.FeeLimitSun), 10, 64)
		if err != nil || fee <= 0 {
			return fmt.Errorf("tron: trc20 feeLimitSun must be a positive int64")
		}
		if _, err := authorizedTRC20Calldata(plan); err != nil {
			return err
		}
	case PlanKindEnergyDelegation:
		if err := requireToAddress(plan); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if err := requireEnergyResource(plan, kind); err != nil {
			return err
		}
		if plan.Lock != nil && *plan.Lock {
			return fmt.Errorf("tron: energy_delegation lock must be false")
		}
		amount, err := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
		if err != nil || amount <= 0 {
			return fmt.Errorf("tron: energy_delegation amountSun must be a positive int64")
		}
		if amount > EnergyDelegationBudgetCapSun {
			return fmt.Errorf("tron: energy_delegation amount %d exceeds budget cap %d", amount, EnergyDelegationBudgetCapSun)
		}
	case PlanKindFreezeBalanceV2:
		if err := requireEmptyTo(plan, kind); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if err := requireEnergyResource(plan, kind); err != nil {
			return err
		}
		if err := requirePositiveAmountSun(plan, kind); err != nil {
			return err
		}
	case PlanKindUndelegateResource:
		if err := requireToAddress(plan); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if err := requireEnergyResource(plan, kind); err != nil {
			return err
		}
		if plan.Lock != nil && *plan.Lock {
			return fmt.Errorf("tron: undelegate_resource must not set lock=true")
		}
		if err := requirePositiveAmountSun(plan, kind); err != nil {
			return err
		}
	case PlanKindUnfreezeBalanceV2:
		if err := requireEmptyTo(plan, kind); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if err := requireEnergyResource(plan, kind); err != nil {
			return err
		}
		if err := requirePositiveAmountSun(plan, kind); err != nil {
			return err
		}
	case PlanKindWithdrawExpireUnfreeze:
		if err := requireEmptyTo(plan, kind); err != nil {
			return err
		}
		if err := requireNoContractData(plan, kind); err != nil {
			return err
		}
		if err := requireFeeZeroOrEmpty(plan, kind); err != nil {
			return err
		}
		if strings.TrimSpace(plan.Resource) != "" {
			return fmt.Errorf("tron: withdraw_expire_unfreeze must not set resource")
		}
		if strings.TrimSpace(plan.AmountSun) != "0" {
			return fmt.Errorf("tron: withdraw_expire_unfreeze amountSun must be \"0\"")
		}
	default:
		return fmt.Errorf("tron: unsupported planKind %q", plan.PlanKind)
	}
	return nil
}

func requireToAddress(plan TransferPlan) error {
	if err := ValidateBase58Address(plan.ToAddress); err != nil {
		return fmt.Errorf("tron: to_address: %w", err)
	}
	if plan.OwnerAddress == plan.ToAddress {
		return fmt.Errorf("tron: owner and to must differ")
	}
	return nil
}

func requireEmptyTo(plan TransferPlan, kind string) error {
	if strings.TrimSpace(plan.ToAddress) != "" {
		return fmt.Errorf("tron: %s must not set toAddress", kind)
	}
	return nil
}

func requireNoContractData(plan TransferPlan, kind string) error {
	if strings.TrimSpace(plan.ContractAddress) != "" {
		return fmt.Errorf("tron: %s must not set contractAddress", kind)
	}
	if strings.TrimSpace(plan.Data) != "" {
		return fmt.Errorf("tron: %s must not set data", kind)
	}
	return nil
}

func requireFeeZeroOrEmpty(plan TransferPlan, kind string) error {
	fee := strings.TrimSpace(plan.FeeLimitSun)
	if fee != "" && fee != "0" {
		return fmt.Errorf("tron: %s feeLimitSun must be empty or \"0\"", kind)
	}
	return nil
}

func requireEnergyResource(plan TransferPlan, kind string) error {
	res := strings.TrimSpace(plan.Resource)
	if res != "" && !strings.EqualFold(res, ResourceEnergy) {
		return fmt.Errorf("tron: %s resource must be %q", kind, ResourceEnergy)
	}
	return nil
}

func requirePositiveAmountSun(plan TransferPlan, kind string) error {
	amount, err := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
	if err != nil || amount <= 0 {
		return fmt.Errorf("tron: %s amountSun must be a positive int64", kind)
	}
	return nil
}

// authorizedTRC20Calldata returns packed transfer calldata, rejecting mismatches
// when plan.Data is supplied.
func authorizedTRC20Calldata(plan TransferPlan) ([]byte, error) {
	amt, ok := new(big.Int).SetString(strings.TrimSpace(plan.AmountSun), 10)
	if !ok {
		return nil, fmt.Errorf("tron: bad amountSun")
	}
	want, err := PackTRC20TransferData(plan.ToAddress, amt)
	if err != nil {
		return nil, err
	}
	raw, err := parseDataHex(plan.Data)
	if err != nil {
		return nil, fmt.Errorf("tron: data: %w", err)
	}
	if len(raw) == 0 {
		return want, nil
	}
	if !bytesEqual(raw, want) {
		// Explicit decode for clearer Prepare errors on partial tamper.
		gotTo, gotAmt, derr := DecodeTRC20TransferData(raw)
		if derr != nil {
			return nil, fmt.Errorf("tron: data does not match authorized transfer calldata: %w", derr)
		}
		toPayload, _ := base58CheckDecode(plan.ToAddress)
		var wantWord [20]byte
		copy(wantWord[:], toPayload[1:])
		if gotTo != wantWord {
			return nil, fmt.Errorf("tron: data recipient mismatch")
		}
		if gotAmt.Cmp(amt) != 0 {
			return nil, fmt.Errorf("tron: data amount mismatch")
		}
		return nil, fmt.Errorf("tron: data does not match authorized transfer calldata")
	}
	return want, nil
}

func permissionID(plan TransferPlan) string {
	if strings.TrimSpace(plan.PermissionID) == "" {
		return "0"
	}
	return strings.TrimSpace(plan.PermissionID)
}

func isLowerHex(s string) bool {
	if s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func pbConcat(parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	out := make([]byte, 0, size)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func pbVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func pbBytes(field int, val []byte) []byte {
	if len(val) == 0 {
		return nil
	}
	out := pbVarint(uint64(field)<<3 | 2)
	out = append(out, pbVarint(uint64(len(val)))...)
	return append(out, val...)
}

func pbInt64(field int, v int64) []byte {
	if v == 0 {
		return nil
	}
	out := pbVarint(uint64(field)<<3 | 0)
	return append(out, pbVarint(uint64(v))...)
}
