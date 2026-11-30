package cosmos

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Prepare validates a frozen MsgSend plan and returns the SignDoc digest.
func Prepare(plan TransferPlan) (Prepared, error) {
	return PrepareFor(plan, Bech32HRP, NativeDenomUAtom)
}

// PrepareFor is HRP/denom-parameterized Prepare (celestia: celestia/utia).
func PrepareFor(plan TransferPlan, wantHRP, denom string) (Prepared, error) {
	if err := ValidatePlanFor(plan, wantHRP, denom); err != nil {
		return Prepared{}, err
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return Prepared{}, err
	}
	body, auth, signDoc, err := encodePlanWire(plan, pub)
	if err != nil {
		return Prepared{}, err
	}
	digest := sha256.Sum256(signDoc)
	from := strings.TrimSpace(plan.FromAddress)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        digest[:],
			ExpectedSender: from,
			Path:           plan.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}},
		SignDoc:        signDoc,
		BodyBytes:      body,
		AuthInfoBytes:  auth,
		ExpectedSender: from,
		To:             strings.TrimSpace(plan.ToAddress),
		Amount:         plan.Amount,
		Denom:          plan.Denom,
		Memo:           plan.Memo,
	}, nil
}

// Assemble attaches the matched signature and returns TxRaw protobuf bytes.
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	return AssembleFor(plan, Bech32HRP, NativeDenomUAtom, signatures)
}

// AssembleFor is HRP/denom-parameterized Assemble.
func AssembleFor(plan TransferPlan, wantHRP, denom string, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareFor(plan, wantHRP, denom)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("cosmos: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("cosmos: signature inputID %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, signatures[0].Sig); err != nil {
		return nil, err
	}
	compact, err := ethSigToCompact(signatures[0].Sig)
	if err != nil {
		return nil, err
	}
	return encodeTxRaw(prepared.BodyBytes, prepared.AuthInfoBytes, compact), nil
}

// VerifySigned checks that raw TxRaw hashes match the plan SignDoc digest
// signature and that the plan sender binds to the signing pubkey.
func VerifySigned(rawTx []byte, plan TransferPlan) error {
	return VerifySignedFor(rawTx, plan, Bech32HRP, NativeDenomUAtom)
}

// VerifySignedFor is HRP/denom-parameterized VerifySigned.
func VerifySignedFor(rawTx []byte, plan TransferPlan, wantHRP, denom string) error {
	if len(rawTx) == 0 {
		return fmt.Errorf("cosmos: empty raw transaction")
	}
	prepared, err := PrepareFor(plan, wantHRP, denom)
	if err != nil {
		return err
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	sig64, err := extractTxRawSignature(rawTx, prepared.BodyBytes, prepared.AuthInfoBytes)
	if err != nil {
		return err
	}
	sig65 := make([]byte, 65)
	copy(sig65, sig64)
	// Recovery id is unused for verifyDigest (checks r||s only); leave 0.
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, sig65); err != nil {
		return err
	}
	return nil
}

// TxHash returns the lowercase SHA-256 hex digest of TxRaw (Tendermint tx hash).
func TxHash(rawTx []byte) (string, error) {
	if len(rawTx) == 0 {
		return "", fmt.Errorf("cosmos: empty raw transaction")
	}
	sum := sha256.Sum256(rawTx)
	return hex.EncodeToString(sum[:]), nil
}

// extractTxRawSignature parses TxRaw { body, auth_info, signatures } and returns
// the first 64-byte signature after confirming body/auth match the plan wire.
func extractTxRawSignature(raw, wantBody, wantAuth []byte) ([]byte, error) {
	fields, err := parseLengthDelimitedFields(raw)
	if err != nil {
		return nil, err
	}
	body, ok := fields[1]
	if !ok {
		return nil, fmt.Errorf("cosmos: TxRaw missing body_bytes")
	}
	auth, ok := fields[2]
	if !ok {
		return nil, fmt.Errorf("cosmos: TxRaw missing auth_info_bytes")
	}
	sig, ok := fields[3]
	if !ok {
		return nil, fmt.Errorf("cosmos: TxRaw missing signatures")
	}
	if !bytesEqual(body, wantBody) {
		return nil, fmt.Errorf("cosmos: TxRaw body_bytes mismatch")
	}
	if !bytesEqual(auth, wantAuth) {
		return nil, fmt.Errorf("cosmos: TxRaw auth_info_bytes mismatch")
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("cosmos: signature len %d want 64", len(sig))
	}
	return sig, nil
}

func parseLengthDelimitedFields(raw []byte) (map[int][]byte, error) {
	out := make(map[int][]byte)
	i := 0
	for i < len(raw) {
		tag, n := readVarint(raw[i:])
		if n <= 0 {
			return nil, fmt.Errorf("cosmos: bad protobuf tag")
		}
		i += n
		field := int(tag >> 3)
		wire := tag & 7
		if wire != 2 {
			return nil, fmt.Errorf("cosmos: unexpected wire type %d", wire)
		}
		l, n := readVarint(raw[i:])
		if n <= 0 {
			return nil, fmt.Errorf("cosmos: bad protobuf length")
		}
		i += n
		if i+int(l) > len(raw) {
			return nil, fmt.Errorf("cosmos: protobuf truncated")
		}
		out[field] = append([]byte(nil), raw[i:i+int(l)]...)
		i += int(l)
	}
	return out, nil
}

func readVarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i := 0; i < len(b); i++ {
		if i == 10 {
			return 0, -1
		}
		v := b[i]
		if v < 0x80 {
			return x | uint64(v)<<s, i + 1
		}
		x |= uint64(v&0x7f) << s
		s += 7
	}
	return 0, -1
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
