package xrp

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// Prepare validates a frozen Payment plan and returns the XRPL single-sign digest.
func Prepare(plan PaymentPlan) (Prepared, error) {
	pub, err := decodeCompressedPubHex(plan.SigningPubKeyHex)
	if err != nil {
		return Prepared{}, err
	}
	digest, err := SigningDigest(plan, pub)
	if err != nil {
		return Prepared{}, err
	}
	tag := plan.DestinationTag
	var tagCopy *uint32
	if tag != nil {
		v := *tag
		tagCopy = &v
	}
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        digest,
			ExpectedSender: strings.TrimSpace(plan.Account),
			Path:           plan.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}},
		Account:        strings.TrimSpace(plan.Account),
		Destination:    strings.TrimSpace(plan.Destination),
		AmountDrops:    plan.AmountDrops,
		FeeDrops:       plan.FeeDrops,
		DestinationTag: tagCopy,
	}, nil
}

// Assemble attaches the matched signature and returns the signed transaction blob
// suitable for rippled submit (tx_blob).
func Assemble(plan PaymentPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("xrp: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("xrp: signature inputID: got %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := decodeCompressedPubHex(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, sig); err != nil {
		return nil, err
	}
	der, err := ethSigToTxnSignature(sig)
	if err != nil {
		return nil, err
	}
	return EncodeSignedPayment(plan, pub, der)
}

// VerifySigned checks the signed blob's TxnSignature verifies against the plan digest
// and that the serialized signed object matches Assemble output.
func VerifySigned(blob []byte, plan PaymentPlan) error {
	if len(blob) == 0 {
		return errors.New("xrp: empty transaction blob")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	pub, err := decodeCompressedPubHex(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	// Re-derive expected blob by verifying signature embedded via re-assembly is not
	// available here without parsing STObject; instead verify ECDSA over digest using
	// the signature recovered from a second Prepare+Assemble round-trip requirement:
	// callers must pass the same plan that produced the blob.
	// Extract TxnSignature by comparing unsigned vs signed encodings is brittle;
	// parse VL blob field 7/4 from the STObject.
	txnSig, err := extractTxnSignature(blob)
	if err != nil {
		return err
	}
	if err := verifyDER(pub, prepared.Inputs[0].Payload, txnSig); err != nil {
		return err
	}
	rebuilt, err := EncodeSignedPayment(plan, pub, txnSig)
	if err != nil {
		return err
	}
	if !bytesEqual(rebuilt, blob) {
		return errors.New("xrp: signed blob does not match plan encoding")
	}
	return nil
}

// TxHash returns the lowercase hex XRPL transaction ID for a signed blob.
func TxHash(blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", errors.New("xrp: empty transaction blob")
	}
	return TransactionHashHex(blob), nil
}

// TxBlobHex returns uppercase hex of a signed blob (rippled submit convention).
func TxBlobHex(blob []byte) string {
	return strings.ToUpper(hex.EncodeToString(blob))
}

func extractTxnSignature(blob []byte) ([]byte, error) {
	// Walk STObject fields; look for typeBlob(7)/fieldCode(4) = TxnSignature.
	i := 0
	for i < len(blob) {
		typeCode, fieldCode, hdrLen, err := readFieldHeader(blob[i:])
		if err != nil {
			return nil, err
		}
		i += hdrLen
		if i >= len(blob) {
			return nil, errors.New("xrp: truncated field payload")
		}
		payload, n, err := readFieldPayload(blob[i:], typeCode)
		if err != nil {
			return nil, err
		}
		i += n
		if typeCode == typeBlob && fieldCode == 4 {
			// payload includes VL prefix
			data, _, err := decodeVL(payload)
			if err != nil {
				return nil, err
			}
			if len(data) == 0 {
				return nil, errors.New("xrp: empty TxnSignature")
			}
			return data, nil
		}
	}
	return nil, errors.New("xrp: TxnSignature field not found")
}

func readFieldHeader(b []byte) (typeCode, fieldCode, hdrLen int, err error) {
	if len(b) < 1 {
		return 0, 0, 0, errors.New("xrp: truncated field header")
	}
	first := b[0]
	typeCode = int(first >> 4)
	fieldCode = int(first & 0x0f)
	hdrLen = 1
	if typeCode == 0 {
		if len(b) < 2 {
			return 0, 0, 0, errors.New("xrp: truncated type code")
		}
		typeCode = int(b[1])
		hdrLen = 2
		if fieldCode == 0 {
			if len(b) < 3 {
				return 0, 0, 0, errors.New("xrp: truncated field code")
			}
			fieldCode = int(b[2])
			hdrLen = 3
		}
	} else if fieldCode == 0 {
		if len(b) < 2 {
			return 0, 0, 0, errors.New("xrp: truncated field code")
		}
		fieldCode = int(b[1])
		hdrLen = 2
	}
	return typeCode, fieldCode, hdrLen, nil
}

func readFieldPayload(b []byte, typeCode int) ([]byte, int, error) {
	switch typeCode {
	case typeUInt16:
		if len(b) < 2 {
			return nil, 0, errors.New("xrp: truncated uint16")
		}
		return b[:2], 2, nil
	case typeUInt32:
		if len(b) < 4 {
			return nil, 0, errors.New("xrp: truncated uint32")
		}
		return b[:4], 4, nil
	case typeAmount:
		if len(b) < 8 {
			return nil, 0, errors.New("xrp: truncated amount")
		}
		// Issued currency amounts are longer; native XRP is 8 bytes (high bit clear).
		if b[0]&0x80 == 0 {
			return b[:8], 8, nil
		}
		if len(b) < 48 {
			return nil, 0, errors.New("xrp: truncated issued amount")
		}
		return b[:48], 48, nil
	case typeBlob, typeAccount:
		_, total, err := decodeVL(b)
		if err != nil {
			return nil, 0, err
		}
		return b[:total], total, nil
	default:
		return nil, 0, fmt.Errorf("xrp: unsupported field type %d in signed blob", typeCode)
	}
}

func decodeVL(b []byte) (data []byte, total int, err error) {
	if len(b) < 1 {
		return nil, 0, errors.New("xrp: truncated VL")
	}
	b1 := int(b[0])
	var length, prefixLen int
	switch {
	case b1 <= 192:
		length = b1
		prefixLen = 1
	case b1 <= 240:
		if len(b) < 2 {
			return nil, 0, errors.New("xrp: truncated VL")
		}
		length = 193 + ((b1 - 193) * 256) + int(b[1])
		prefixLen = 2
	case b1 <= 254:
		if len(b) < 3 {
			return nil, 0, errors.New("xrp: truncated VL")
		}
		length = 12481 + ((b1 - 241) * 65536) + (int(b[1]) * 256) + int(b[2])
		prefixLen = 3
	default:
		return nil, 0, errors.New("xrp: invalid VL prefix")
	}
	total = prefixLen + length
	if len(b) < total {
		return nil, 0, errors.New("xrp: truncated VL payload")
	}
	return b[prefixLen:total], total, nil
}

func verifyDER(pubCompressed, digest, der []byte) error {
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	sig, err := ecdsa.ParseDERSignature(der)
	if err != nil {
		return fmt.Errorf("xrp: parse TxnSignature: %w", err)
	}
	if !sig.Verify(digest, pub) {
		return errors.New("xrp: TxnSignature does not verify")
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
