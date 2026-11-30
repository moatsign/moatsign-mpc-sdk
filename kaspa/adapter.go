package kaspa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
)

// SigningInput is one ECDSA sighash for an input.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the Prepare result for a frozen UTXO plan.
type Prepared struct {
	Inputs           []SigningInput
	Recipient        string
	TargetSompi      int64
	ChangeAddress    string
	ChangeSompi      int64
	FeeSompi         int64
	TransactionID    string
}

// Signature binds an eth-style 65-byte r||s||v signature to an InputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// Prepare validates a frozen Kaspa UTXO plan and returns ECDSA sighash digests.
func Prepare(plan UTXOPlan) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	tx, populated, err := transactionFromPlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	reuse := sigHashReused{}
	inputs := make([]SigningInput, len(plan.Inputs))
	for i, in := range plan.Inputs {
		digest := calcECDSASignatureHashReuse(&tx, populated, i, &reuse)
		inputs[i] = SigningInput{
			InputID:        fmt.Sprintf("%d", i),
			Payload:        digest[:],
			ExpectedSender: strings.TrimSpace(in.SourceAddress),
			Path:           in.Path,
			Scheme:         SchemeSecp256k1,
			PayloadKind:    PayloadDigest,
		}
	}
	var inSum int64
	for _, in := range plan.Inputs {
		inSum += in.ValueSompi
	}
	fee := inSum - plan.TargetSompi - plan.ChangeSompi
	return Prepared{
		Inputs:        inputs,
		Recipient:     strings.TrimSpace(plan.RecipientAddress),
		TargetSompi:   plan.TargetSompi,
		ChangeAddress: strings.TrimSpace(plan.ChangeAddress),
		ChangeSompi:   plan.ChangeSompi,
		FeeSompi:      fee,
		TransactionID: txIDToDisplay(transactionID(&tx)),
	}, nil
}

// Assemble attaches eth-style signatures as Kaspa ECDSA scriptSigs and returns submit JSON bytes.
func Assemble(plan UTXOPlan, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != len(prepared.Inputs) {
		return nil, fmt.Errorf("kaspa: signature count %d, want %d", len(signatures), len(prepared.Inputs))
	}
	tx, populated, err := transactionFromPlan(plan)
	if err != nil {
		return nil, err
	}
	for i, in := range prepared.Inputs {
		if signatures[i].InputID != in.InputID {
			return nil, fmt.Errorf("kaspa: signature inputID at %d: got %q want %q", i, signatures[i].InputID, in.InputID)
		}
		pub, err := pubkeyFromAddress(plan.Inputs[i].SourceAddress)
		if err != nil {
			return nil, fmt.Errorf("kaspa: input %d: %w", i, err)
		}
		if err := verifyDigest(pub, in.Payload, signatures[i].Sig); err != nil {
			return nil, fmt.Errorf("kaspa: input %d: %w", i, err)
		}
		scriptSig, err := ethSigToScriptSig(signatures[i].Sig)
		if err != nil {
			return nil, fmt.Errorf("kaspa: input %d: %w", i, err)
		}
		tx.Inputs[i].SignatureScript = scriptSig
		_ = populated
	}
	raw, _, err := tx.SubmitJSON()
	if err != nil {
		return nil, err
	}
	return []byte(raw), nil
}

// VerifySigned checks submit JSON recovers plan pubkeys and matches frozen amounts.
func VerifySigned(raw []byte, plan UTXOPlan) error {
	if len(raw) == 0 {
		return errors.New("kaspa: empty signed transaction")
	}
	if _, err := Prepare(plan); err != nil {
		return err
	}
	tx, err := transactionFromSubmitJSON(raw)
	if err != nil {
		return err
	}
	want, populated, err := transactionFromPlan(plan)
	if err != nil {
		return err
	}
	if tx.Version != want.Version || tx.LockTime != want.LockTime {
		return fmt.Errorf("kaspa: header mismatch")
	}
	if len(tx.Inputs) != len(want.Inputs) || len(tx.Outputs) != len(want.Outputs) {
		return fmt.Errorf("kaspa: in/out count mismatch")
	}
	for i := range want.Outputs {
		if tx.Outputs[i].Value != want.Outputs[i].Value ||
			!bytes.Equal(tx.Outputs[i].ScriptPublicKey, want.Outputs[i].ScriptPublicKey) {
			return fmt.Errorf("kaspa: output %d mismatch", i)
		}
	}
	reuse := sigHashReused{}
	for i := range plan.Inputs {
		if tx.Inputs[i].PreviousOutpoint != want.Inputs[i].PreviousOutpoint {
			return fmt.Errorf("kaspa: input %d outpoint mismatch", i)
		}
		pub, err := pubkeyFromAddress(plan.Inputs[i].SourceAddress)
		if err != nil {
			return err
		}
		compact, err := parseScriptSigCompact(tx.Inputs[i].SignatureScript)
		if err != nil {
			return fmt.Errorf("kaspa: input %d: %w", i, err)
		}
		digest := calcECDSASignatureHashReuse(&want, populated, i, &reuse)
		sig65 := make([]byte, 65)
		copy(sig65[:64], compact[:])
		sig65[64] = 0
		if err := verifyDigest(pub, digest[:], sig65); err != nil {
			sig65[64] = 1
			if err2 := verifyDigest(pub, digest[:], sig65); err2 != nil {
				return fmt.Errorf("kaspa: input %d: %w", i, err)
			}
		}
	}
	return nil
}

func transactionFromSubmitJSON(raw []byte) (Transaction, error) {
	var model SubmitTxModel
	if err := json.Unmarshal(raw, &model); err != nil {
		return Transaction{}, fmt.Errorf("kaspa: decode submit json: %w", err)
	}
	wire := model.Transaction
	if wire.Version != txVersionG5 || wire.SubnetworkID != subnetworkIDNativeHex || len(wire.Inputs) == 0 || len(wire.Outputs) == 0 {
		return Transaction{}, fmt.Errorf("kaspa: invalid native transaction")
	}
	tx := Transaction{Version: wire.Version, LockTime: wire.LockTime, SubnetworkID: nativeSubnetworkID()}
	for _, in := range wire.Inputs {
		id, err := decodeTxIDLEHex(in.PreviousOutpoint.TransactionID)
		if err != nil {
			return Transaction{}, err
		}
		script, err := hex.DecodeString(in.SignatureScript)
		if err != nil || len(script) == 0 {
			return Transaction{}, fmt.Errorf("kaspa: invalid signature script")
		}
		tx.Inputs = append(tx.Inputs, TxInput{
			PreviousOutpoint: TxOutpoint{TransactionID: id, Index: in.PreviousOutpoint.Index},
			SignatureScript:  script, Sequence: in.Sequence, SigOpCount: in.SigOpCount,
		})
	}
	for _, out := range wire.Outputs {
		script, err := hex.DecodeString(out.ScriptPublicKey.ScriptPublicKey)
		if err != nil || len(script) == 0 {
			return Transaction{}, fmt.Errorf("kaspa: invalid output script")
		}
		tx.Outputs = append(tx.Outputs, TxOutput{
			Value: out.Amount, ScriptPublicKey: script, ScriptPublicKeyVer: out.ScriptPublicKey.Version,
		})
	}
	return tx, nil
}

// ECDSAAddressFromUncompressed encodes for network (testnet→kaspatest).
func ECDSAAddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	comp, err := compressPubKey(uncompressed)
	if err != nil {
		return "", err
	}
	testnet, err := networkIsTest(network)
	if err != nil {
		return "", err
	}
	return ECDSAAddressFromCompressedPubkey(comp, testnet)
}

// CompressedPubKeyHex returns hex of a compressed pubkey.
func CompressedPubKeyHex(raw []byte) (string, error) {
	comp, err := compressPubKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(comp), nil
}

func networkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "kaspa", "kaspa_mainnet":
		return false, nil
	case "testnet", "kaspatest", "kaspa_tn10", "kaspa_testnet_10", "kaspa_testnet":
		return true, nil
	default:
		return false, fmt.Errorf("kaspa: unsupported network %q", network)
	}
}

func pubkeyFromAddress(addr string) ([]byte, error) {
	if err := ValidateAddress(addr); err != nil {
		return nil, err
	}
	_, payload, version, err := decodeBech32(addr)
	if err != nil {
		return nil, err
	}
	if version != VersionPubKeyECDSA || len(payload) != 33 {
		return nil, fmt.Errorf("kaspa: address is not ecdsa p2pk")
	}
	return append([]byte(nil), payload...), nil
}

func ethSigToScriptSig(sig65 []byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("kaspa: signature must be 65 bytes, got %d", len(sig65))
	}
	if sig65[64] > 1 {
		return nil, fmt.Errorf("kaspa: recovery id %d", sig65[64])
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return nil, err
	}
	scriptSig := make([]byte, 0, 66)
	scriptSig = append(scriptSig, opData65)
	scriptSig = append(scriptSig, sig65[:64]...)
	scriptSig = append(scriptSig, sigHashAll)
	return scriptSig, nil
}

func parseScriptSigCompact(script []byte) ([64]byte, error) {
	var out [64]byte
	if len(script) != 66 || script[0] != opData65 || script[65] != sigHashAll {
		return out, fmt.Errorf("unexpected scriptSig layout")
	}
	copy(out[:], script[1:65])
	return out, nil
}

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("kaspa: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("kaspa: high-S signature rejected")
	}
	return nil
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return errors.New("kaspa: digest must be 32 bytes")
	}
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	if len(sig65) != 65 {
		return fmt.Errorf("kaspa: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(sig65[:32]); overflow {
		return errors.New("kaspa: R overflows")
	}
	if overflow := sMod.SetByteSlice(sig65[32:64]); overflow {
		return errors.New("kaspa: S overflows")
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return errors.New("kaspa: signature does not verify")
	}
	return nil
}

func compressPubKey(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 33:
		if _, err := btcec.ParsePubKey(raw); err != nil {
			return nil, err
		}
		return append([]byte(nil), raw...), nil
	case 65:
		pub, err := btcec.ParsePubKey(raw)
		if err != nil {
			return nil, err
		}
		return pub.SerializeCompressed(), nil
	default:
		return nil, fmt.Errorf("kaspa: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}
