package sui

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// EncodeTransactionDataBCS builds TransactionData V1 for a programmable native
// transfer that splits GasCoin and transfers the nested result.
func EncodeTransactionDataBCS(plan TransferPlan) ([]byte, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	amount, err := parsePositiveDecimal("amount", plan.Amount)
	if err != nil {
		return nil, err
	}
	gasPrice, err := parsePositiveDecimal("gasPrice", plan.GasPrice)
	if err != nil {
		return nil, err
	}
	gasBudget, err := parsePositiveDecimal("gasBudget", plan.GasBudget)
	if err != nil {
		return nil, err
	}
	gasVersion, err := parseNonNegDecimal("gasVersion", plan.GasVersion)
	if err != nil {
		return nil, err
	}
	sender, err := addressBytes(plan.Sender)
	if err != nil {
		return nil, err
	}
	recipient, err := addressBytes(plan.Recipient)
	if err != nil {
		return nil, err
	}
	gasObj, err := addressBytes(plan.GasObjectID)
	if err != nil {
		return nil, err
	}
	gasDigest, err := hex.DecodeString(plan.GasDigest)
	if err != nil || len(gasDigest) != 32 {
		return nil, fmt.Errorf("sui: gasDigest must be 32 bytes")
	}

	amountPure := make([]byte, 8)
	binary.LittleEndian.PutUint64(amountPure, amount)

	var b []byte
	// TransactionData::V1
	b = append(b, 0)
	// ProgrammableTransaction is the zero-indexed transaction-kind variant.
	b = append(b, 0)
	// inputs: [Pure(amount u64), Pure(recipient address)]
	b = appendULEB(b, 2)
	b = append(b, 0) // CallArg::Pure
	b = appendULEB(b, uint64(len(amountPure)))
	b = append(b, amountPure...)
	b = append(b, 0) // CallArg::Pure
	b = appendULEB(b, uint64(len(recipient)))
	b = append(b, recipient...)
	// commands: SplitCoins + TransferObjects
	b = appendULEB(b, 2)
	// Command::SplitCoins = 2
	b = append(b, 2)
	b = append(b, 0) // Argument::GasCoin
	b = appendULEB(b, 1)
	b = append(b, 1) // Argument::Input
	b = appendU16(b, 0)
	// Command::TransferObjects = 1
	b = append(b, 1)
	b = appendULEB(b, 1)
	b = append(b, 3) // Argument::NestedResult
	b = appendU16(b, 0)
	b = appendU16(b, 0)
	b = append(b, 1) // Argument::Input
	b = appendU16(b, 1)
	// sender
	b = append(b, sender...)
	// GasData
	b = appendULEB(b, 1)
	b = append(b, gasObj...)
	b = appendU64(b, gasVersion)
	// Object digests are BCS byte vectors and retain their length prefixes.
	b = appendULEB(b, uint64(len(gasDigest)))
	b = append(b, gasDigest...)
	b = append(b, sender...) // gas owner = sender
	b = appendU64(b, gasPrice)
	b = appendU64(b, gasBudget)
	// TransactionExpiration::None
	b = append(b, 0)
	return b, nil
}

func addressBytes(addr string) ([]byte, error) {
	n := NormalizeAddress(addr)
	if n == "" {
		return nil, fmt.Errorf("sui: bad address %q", addr)
	}
	raw, err := hex.DecodeString(n[2:])
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("sui: address decode")
	}
	return raw, nil
}

func appendULEB(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendU16(b []byte, v uint16) []byte {
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], v)
	return append(b, tmp[:]...)
}

func appendU64(b []byte, v uint64) []byte {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	return append(b, tmp[:]...)
}
