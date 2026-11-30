package xrp

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// STObject field type / field codes used by the native XRP Payment encoder.
const (
	typeUInt16  = 1
	typeUInt32  = 2
	typeAmount  = 6
	typeBlob    = 7
	typeAccount = 8

	// tfFullyCanonicalSig sets the fully canonical signature flag.
	tfFullyCanonicalSig uint32 = 0x80000000

	hashPrefixTransactionSign = 0x53545800 // STX\0
	hashPrefixTransactionID   = 0x54584E00 // TXN\0
	paymentTransactionType    = uint16(0)

	// DefaultLastLedgerWindow is the accepted ledger span above a validated tip.
	DefaultLastLedgerWindow uint32 = 20
)

type stField struct {
	typeCode  int
	fieldCode int
	payload   []byte
}

// EncodeUnsignedPayment serializes the signing Payment without TxnSignature.
func EncodeUnsignedPayment(plan PaymentPlan, signingPub []byte) ([]byte, error) {
	fields, err := paymentFields(plan, signingPub, nil)
	if err != nil {
		return nil, err
	}
	return serializeSTObject(fields), nil
}

// EncodeSignedPayment serializes the Payment including TxnSignature DER bytes.
func EncodeSignedPayment(plan PaymentPlan, signingPub, txnSig []byte) ([]byte, error) {
	if len(txnSig) == 0 {
		return nil, fmt.Errorf("xrp: empty TxnSignature")
	}
	fields, err := paymentFields(plan, signingPub, txnSig)
	if err != nil {
		return nil, err
	}
	return serializeSTObject(fields), nil
}

// SigningDigest returns the 32-byte SHA-512Half digest for single-signing a Payment.
func SigningDigest(plan PaymentPlan, signingPub []byte) ([]byte, error) {
	unsigned, err := EncodeUnsignedPayment(plan, signingPub)
	if err != nil {
		return nil, err
	}
	return sha512Half(prefixBytes(hashPrefixTransactionSign), unsigned), nil
}

// TransactionHashHex returns the lowercase hex transaction ID for a signed blob.
func TransactionHashHex(blob []byte) string {
	return hex.EncodeToString(sha512Half(prefixBytes(hashPrefixTransactionID), blob))
}

// LastLedgerSequenceFor adds tip + window, rejecting uint32 overflow.
func LastLedgerSequenceFor(tip uint64, window uint32) (uint32, error) {
	if window == 0 {
		window = DefaultLastLedgerWindow
	}
	last := tip + uint64(window)
	if last > uint64(^uint32(0)) {
		return 0, fmt.Errorf("xrp: last ledger sequence overflows uint32")
	}
	return uint32(last), nil
}

func paymentFields(plan PaymentPlan, signingPub, txnSig []byte) ([]stField, error) {
	if plan.AmountDrops == 0 || plan.FeeDrops == 0 {
		return nil, fmt.Errorf("xrp: amount and fee must be positive drops")
	}
	if plan.Sequence == 0 {
		return nil, fmt.Errorf("xrp: sequence must be positive")
	}
	if plan.LastLedgerSequence == 0 {
		return nil, fmt.Errorf("xrp: last_ledger_sequence must be positive")
	}
	// Shared_memo MPC template (P1-A / §9.1): DestinationTag is mandatory for
	// MoatSign deposit/withdraw plans. Missing or nil → Prepare rejects.
	if plan.DestinationTag == nil {
		return nil, fmt.Errorf("xrp: destinationTag required (shared_memo)")
	}
	accountID, err := DecodeClassicAccountID(plan.Account)
	if err != nil {
		return nil, fmt.Errorf("xrp payment Account: %w", err)
	}
	destID, err := DecodeClassicAccountID(plan.Destination)
	if err != nil {
		return nil, fmt.Errorf("xrp payment Destination: %w", err)
	}
	if len(signingPub) != 33 {
		return nil, fmt.Errorf("xrp: SigningPubKey must be compressed secp256k1")
	}
	addrFromPub, err := ClassicAddressFromCompressedPubkey(signingPub)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(plan.Account), addrFromPub) {
		return nil, fmt.Errorf("xrp: Account %s does not match SigningPubKey (%s)", plan.Account, addrFromPub)
	}

	fields := []stField{
		{typeUInt16, 2, uint16BE(paymentTransactionType)}, // TransactionType
		{typeUInt32, 2, uint32BE(tfFullyCanonicalSig)},     // Flags
		{typeUInt32, 4, uint32BE(plan.Sequence)},           // Sequence
		{typeUInt32, 14, uint32BE(*plan.DestinationTag)},   // DestinationTag (required)
	}
	fields = append(fields,
		stField{typeUInt32, 27, uint32BE(plan.LastLedgerSequence)}, // LastLedgerSequence
		stField{typeAmount, 1, encodeXRPAmount(plan.AmountDrops)},  // Amount
		stField{typeAmount, 8, encodeXRPAmount(plan.FeeDrops)},     // Fee
		stField{typeBlob, 3, encodeVL(signingPub)},                 // SigningPubKey
	)
	if len(txnSig) > 0 {
		fields = append(fields, stField{typeBlob, 4, encodeVL(txnSig)}) // TxnSignature
	}
	fields = append(fields,
		stField{typeAccount, 1, encodeVL(accountID)}, // Account
		stField{typeAccount, 3, encodeVL(destID)},    // Destination
	)
	return fields, nil
}

func serializeSTObject(fields []stField) []byte {
	ordered := append([]stField(nil), fields...)
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if ordered[j].typeCode < ordered[i].typeCode ||
				(ordered[j].typeCode == ordered[i].typeCode && ordered[j].fieldCode < ordered[i].fieldCode) {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	var out []byte
	for _, f := range ordered {
		out = append(out, fieldHeader(f.typeCode, f.fieldCode)...)
		out = append(out, f.payload...)
	}
	return out
}

func fieldHeader(typeCode, fieldCode int) []byte {
	if typeCode < 16 {
		if fieldCode < 16 {
			return []byte{byte((typeCode << 4) | fieldCode)}
		}
		return []byte{byte(typeCode << 4), byte(fieldCode)}
	}
	if fieldCode < 16 {
		return []byte{byte(fieldCode), byte(typeCode)}
	}
	return []byte{0, byte(typeCode), byte(fieldCode)}
}

func encodeVL(b []byte) []byte {
	n := len(b)
	var prefix []byte
	switch {
	case n <= 192:
		prefix = []byte{byte(n)}
	case n <= 12480:
		n -= 193
		prefix = []byte{byte(193 + (n >> 8)), byte(n)}
	default:
		n -= 12481
		prefix = []byte{byte(241 + (n >> 16)), byte(n >> 8), byte(n)}
	}
	return append(prefix, b...)
}

func encodeXRPAmount(drops uint64) []byte {
	// Native XRP: bit 63 clear, positive bit 62 set, drops in low 62 bits.
	v := drops | 0x4000000000000000
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

func uint16BE(v uint16) []byte {
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, v)
	return out
}

func uint32BE(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

func prefixBytes(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

func sha512Half(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	sum := h.Sum(nil)
	return sum[:32]
}
