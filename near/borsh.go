package near

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
)

func borshString(buf *[]byte, s string) {
	b := []byte(s)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(b)))
	*buf = append(*buf, lenBuf[:]...)
	*buf = append(*buf, b...)
}

func borshU64(buf *[]byte, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	*buf = append(*buf, b[:]...)
}

func borshU128(buf *[]byte, n *big.Int) error {
	if n == nil || n.Sign() < 0 {
		return fmt.Errorf("near borsh: u128 negative")
	}
	if n.BitLen() > 128 {
		return fmt.Errorf("near borsh: u128 overflow")
	}
	raw := n.Bytes()
	var out [16]byte
	for i := 0; i < len(raw); i++ {
		out[len(raw)-1-i] = raw[i]
	}
	*buf = append(*buf, out[:]...)
	return nil
}

// EncodeUnsignedTransactionBorsh encodes an unsigned transaction with one Transfer action.
func EncodeUnsignedTransactionBorsh(plan TransferPlan) ([]byte, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	nonce, err := parseUintDecimal("nonce", plan.Nonce)
	if err != nil {
		return nil, err
	}
	blockHash, err := DecodeBase58Hash32(plan.BlockHash)
	if err != nil {
		return nil, err
	}
	amt, err := parsePositiveDecimal("amount_yocto", plan.AmountYocto)
	if err != nil {
		return nil, err
	}

	var buf []byte
	borshString(&buf, plan.SignerID)
	buf = append(buf, 0) // PublicKey::ED25519
	buf = append(buf, pub...)
	borshU64(&buf, nonce)
	borshString(&buf, plan.ReceiverID)
	buf = append(buf, blockHash...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 1)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, 3) // Action::Transfer
	if err := borshU128(&buf, amt); err != nil {
		return nil, err
	}
	return buf, nil
}

// TransactionHashingPayload returns SHA-256 of unsigned transaction Borsh.
func TransactionHashingPayload(plan TransferPlan) ([]byte, error) {
	raw, err := EncodeUnsignedTransactionBorsh(plan)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// EncodeSignedTransactionBorsh appends the Ed25519 signature variant.
func EncodeSignedTransactionBorsh(plan TransferPlan, sig []byte) ([]byte, error) {
	if len(sig) != 64 {
		return nil, fmt.Errorf("near: ed25519 signature len %d", len(sig))
	}
	tx, err := EncodeUnsignedTransactionBorsh(plan)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(tx)+1+64)
	out = append(out, tx...)
	out = append(out, 0) // Signature::ED25519
	out = append(out, sig...)
	return out, nil
}
