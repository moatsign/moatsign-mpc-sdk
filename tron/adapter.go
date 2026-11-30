package tron

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

// Prepare validates a frozen native TRX or TRC-20 plan and returns the SHA-256(raw_data) digest.
func Prepare(plan TransferPlan) (Prepared, error) {
	txID, raw, rawHex, err := transactionID(plan)
	if err != nil {
		return Prepared{}, err
	}
	sum := sha256.Sum256(raw)
	digest := make([]byte, 32)
	copy(digest, sum[:])
	token := ""
	if planKind(plan) == PlanKindTRC20Transfer {
		token = strings.TrimSpace(plan.ContractAddress)
	}
	return Prepared{
		Owner:         strings.TrimSpace(plan.OwnerAddress),
		To:            strings.TrimSpace(plan.ToAddress),
		AmountSun:     strings.TrimSpace(plan.AmountSun),
		TokenContract: token,
		TxID:          txID,
		RawDataHex:    rawHex,
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        digest,
			ExpectedSender: strings.TrimSpace(plan.OwnerAddress),
			Path:           plan.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}},
	}, nil
}

// Assemble attaches signatures matched by order and inputID, returning
// FullNode /wallet/broadcasttransaction JSON bytes (visible=false hex addresses).
func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("tron: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("tron: signature inputID %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	sig := signatures[0].Sig
	if err := validateSig65(sig); err != nil {
		return nil, err
	}
	if err := verifyOwnerSig(plan.OwnerAddress, prepared.Inputs[0].Payload, sig); err != nil {
		return nil, err
	}
	rawJSON, err := rawDataJSON(plan)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"txID":         prepared.TxID,
		"raw_data":     rawJSON,
		"raw_data_hex": prepared.RawDataHex,
		"signature":    []string{hex.EncodeToString(sig)},
	}
	return json.Marshal(payload)
}

// VerifySigned recovers the owner from the signed JSON and checks frozen fields.
func VerifySigned(signedJSON []byte, plan TransferPlan) error {
	if len(signedJSON) == 0 {
		return errors.New("tron: empty signed transaction")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(signedJSON, &payload); err != nil {
		return fmt.Errorf("tron: decode signed json: %w", err)
	}
	if visible, ok := payload["visible"]; ok {
		if b, isBool := visible.(bool); isBool && b {
			return errors.New("tron: visible=true not supported")
		}
	}
	sigs, _ := payload["signature"].([]any)
	if len(sigs) != 1 {
		return errors.New("tron: want exactly one signature")
	}
	sigHex, _ := sigs[0].(string)
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != 65 {
		return fmt.Errorf("tron: bad signature hex")
	}
	gotTxID := strings.ToLower(strings.TrimSpace(asString(payload["txID"])))
	if gotTxID != prepared.TxID {
		return fmt.Errorf("tron: txID mismatch got %s want %s", gotTxID, prepared.TxID)
	}
	rawHex := strings.ToLower(strings.TrimSpace(asString(payload["raw_data_hex"])))
	if rawHex != prepared.RawDataHex {
		return fmt.Errorf("tron: raw_data_hex mismatch")
	}
	wantRaw, err := rawDataJSON(plan)
	if err != nil {
		return err
	}
	wantBytes, _ := json.Marshal(wantRaw)
	gotBytes, err := json.Marshal(payload["raw_data"])
	if err != nil || string(wantBytes) != string(gotBytes) {
		return fmt.Errorf("tron: raw_data object mismatch")
	}
	return verifyOwnerSig(plan.OwnerAddress, prepared.Inputs[0].Payload, sig)
}

// TransactionID returns the lowercase SHA-256 hex of encoded raw_data.
func TransactionID(plan TransferPlan) (string, error) {
	txID, _, _, err := transactionID(plan)
	return txID, err
}

// EncodeRawDataHex returns lowercase protobuf raw_data hex.
func EncodeRawDataHex(plan TransferPlan) (string, error) {
	_, _, rawHex, err := transactionID(plan)
	return rawHex, err
}

func verifyOwnerSig(owner string, digest, sig65 []byte) error {
	if err := validateSig65(sig65); err != nil {
		return err
	}
	pub, err := crypto.SigToPub(digest, sig65)
	if err != nil {
		return fmt.Errorf("tron: recover pubkey: %w", err)
	}
	uncompressed := crypto.FromECDSAPub(pub)
	addr, err := AddressFromUncompressed(uncompressed)
	if err != nil {
		return err
	}
	if addr != strings.TrimSpace(owner) {
		return fmt.Errorf("tron: recovered owner %s want %s", addr, owner)
	}
	return nil
}

func validateSig65(sig []byte) error {
	if len(sig) != 65 {
		return fmt.Errorf("tron: signature must be 65 bytes, got %d", len(sig))
	}
	if sig[64] > 1 {
		return fmt.Errorf("tron: recovery id %d", sig[64])
	}
	s := new(big.Int).SetBytes(sig[32:64])
	halfOrder, _ := new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
	if s.Sign() <= 0 || s.Cmp(halfOrder) > 0 {
		return errors.New("tron: high-S or empty S rejected")
	}
	return nil
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	default:
		return fmt.Sprint(v)
	}
}
