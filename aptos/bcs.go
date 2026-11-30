package aptos

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/sha3"
)

const (
	payloadEntryFunction byte = 2
	rawTxDomain               = "APTOS::RawTransaction"
)

var coreFrameworkAddress = func() [32]byte {
	var a [32]byte
	a[31] = 0x01
	return a
}()

// EncodeRawTransactionBCS encodes the frozen plan as Aptos RawTransaction BCS.
func EncodeRawTransactionBCS(plan TransferPlan) ([]byte, error) {
	// Caller must ValidatePlan / ValidateMovementPlan first; re-check minimally.
	sender, err := addressBytes(plan.FromAddress)
	if err != nil {
		return nil, err
	}
	to, err := addressBytes(plan.ToAddress)
	if err != nil {
		return nil, err
	}
	seq, err := parseNonNegDecimal("sequenceNumber", plan.SequenceNumber)
	if err != nil {
		return nil, err
	}
	amount, err := parsePositiveDecimal("amount", plan.Amount)
	if err != nil {
		return nil, err
	}
	maxGas, err := parsePositiveDecimal("maxGasAmount", plan.MaxGasAmount)
	if err != nil {
		return nil, err
	}
	gasPrice, err := parseNonNegDecimal("gasUnitPrice", plan.GasUnitPrice)
	if err != nil {
		return nil, err
	}
	exp, err := parsePositiveDecimal("expirationTimestampSecs", plan.ExpirationTimestampSecs)
	if err != nil {
		return nil, err
	}
	chainID, err := parseU8("chainId", plan.ChainID)
	if err != nil {
		return nil, err
	}

	var out []byte
	out = append(out, sender[:]...)
	out = appendU64(out, seq)
	out = append(out, payloadEntryFunction)
	out = append(out, coreFrameworkAddress[:]...)
	out = appendIdentifier(out, EntryFunctionModule)
	out = appendIdentifier(out, EntryFunctionName)
	out = appendULEB128(out, 0) // ty_args empty
	out = appendULEB128(out, 2) // args: to, amount
	out = appendBytes(out, to[:])
	out = appendBytes(out, u64LE(amount))
	out = appendU64(out, maxGas)
	out = appendU64(out, gasPrice)
	out = appendU64(out, exp)
	out = append(out, chainID)
	return out, nil
}

// SigningMessage returns sha3-256("APTOS::RawTransaction") || rawTxnBCS.
func SigningMessage(rawTxnBCS []byte) []byte {
	prefix := sha3.Sum256([]byte(rawTxDomain))
	out := make([]byte, 0, 32+len(rawTxnBCS))
	out = append(out, prefix[:]...)
	out = append(out, rawTxnBCS...)
	return out
}

func addressBytes(addr string) ([32]byte, error) {
	var out [32]byte
	n := NormalizeAddress(addr)
	if n == "" {
		return out, fmt.Errorf("aptos bcs: invalid address")
	}
	b, err := hex.DecodeString(strings.TrimPrefix(n, "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("aptos bcs: address decode")
	}
	copy(out[:], b)
	return out, nil
}

func appendIdentifier(dst []byte, name string) []byte {
	dst = appendULEB128(dst, uint64(len(name)))
	return append(dst, name...)
}

func appendBytes(dst []byte, payload []byte) []byte {
	dst = appendULEB128(dst, uint64(len(payload)))
	return append(dst, payload...)
}

func appendU64(dst []byte, v uint64) []byte {
	return append(dst, u64LE(v)...)
}

func u64LE(v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return b[:]
}

func appendULEB128(dst []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
			dst = append(dst, b)
			continue
		}
		return append(dst, b)
	}
}

// EncodeSignedTransactionBCS appends Ed25519 authenticator (variant 0) to RawTransaction.
func EncodeSignedTransactionBCS(rawTxn, pub, sig []byte) ([]byte, error) {
	if len(rawTxn) == 0 || len(pub) != 32 || len(sig) != 64 {
		return nil, fmt.Errorf("aptos signed bcs: incomplete")
	}
	out := make([]byte, 0, len(rawTxn)+1+1+32+1+64)
	out = append(out, rawTxn...)
	out = appendULEB128(out, 0)
	out = appendBytes(out, pub)
	out = appendBytes(out, sig)
	return out, nil
}
