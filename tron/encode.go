package tron

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

const (
	contractTypeTransfer = 1
	transferTypeURL      = "type.googleapis.com/protocol.TransferContract"
	transferTypeName     = "TransferContract"
)

func encodeRawData(plan TransferPlan) ([]byte, error) {
	if err := validatePlan(plan); err != nil {
		return nil, err
	}
	owner, err := base58CheckDecode(plan.OwnerAddress)
	if err != nil {
		return nil, fmt.Errorf("tron: owner: %w", err)
	}
	to, err := base58CheckDecode(plan.ToAddress)
	if err != nil {
		return nil, fmt.Errorf("tron: to: %w", err)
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
	amount, _ := strconv.ParseInt(plan.AmountSun, 10, 64)

	anyValue := pbConcat(
		pbBytes(1, owner),
		pbBytes(2, to),
		pbInt64(3, amount),
	)
	parameter := pbConcat(
		pbBytes(1, []byte(transferTypeURL)),
		pbBytes(2, anyValue),
	)
	contract := pbConcat(
		pbInt64(1, contractTypeTransfer),
		pbBytes(2, parameter),
		pbInt64(5, permission),
	)
	return pbConcat(
		pbBytes(1, refBytes),
		pbInt64(3, refNum),
		pbBytes(4, refHash),
		pbInt64(8, expiration),
		pbBytes(11, contract),
	), nil
}

func rawDataJSON(plan TransferPlan) (map[string]any, error) {
	if err := validatePlan(plan); err != nil {
		return nil, err
	}
	owner, err := base58CheckDecode(plan.OwnerAddress)
	if err != nil {
		return nil, err
	}
	to, err := base58CheckDecode(plan.ToAddress)
	if err != nil {
		return nil, err
	}
	amount, _ := strconv.ParseInt(plan.AmountSun, 10, 64)
	refNum, _ := strconv.ParseInt(plan.RefBlockNum, 10, 64)
	expiration, _ := strconv.ParseInt(plan.ExpirationMS, 10, 64)
	return map[string]any{
		"ref_block_bytes": plan.RefBlockBytes,
		"ref_block_num":   refNum,
		"ref_block_hash":  plan.RefBlockHash,
		"expiration":      expiration,
		"contract": []any{map[string]any{
			"parameter": map[string]any{
				"type_url": transferTypeURL,
				"value": map[string]any{
					"owner_address": hex.EncodeToString(owner),
					"to_address":    hex.EncodeToString(to),
					"amount":        amount,
				},
			},
			"type": transferTypeName,
		}},
	}, nil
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
	if err := ValidateBase58Address(plan.ToAddress); err != nil {
		return fmt.Errorf("tron: to_address: %w", err)
	}
	if plan.OwnerAddress == plan.ToAddress {
		return fmt.Errorf("tron: owner and to must differ")
	}
	amount, err := strconv.ParseInt(strings.TrimSpace(plan.AmountSun), 10, 64)
	if err != nil || amount <= 0 {
		return fmt.Errorf("tron: amount_sun must be a positive int64")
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
	if _, err := strconv.ParseInt(pid, 10, 64); err != nil || pid != "0" && strings.HasPrefix(pid, "-") {
		return fmt.Errorf("tron: permission_id must be a non-negative int64")
	}
	n, _ := strconv.ParseInt(pid, 10, 64)
	if n < 0 {
		return fmt.Errorf("tron: permission_id must be non-negative")
	}
	return nil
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
