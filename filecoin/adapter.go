package filecoin

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"golang.org/x/crypto/blake2b"
)

const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// SigningInput is one message digest for MethodSend.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the Prepare result.
type Prepared struct {
	Inputs         []SigningInput
	ExpectedSender string
	To             string
	ValueAttoFIL   string
	MessageCID     []byte
}

// Signature binds an eth-style 65-byte r||s||v signature.
type Signature struct {
	InputID string
	Sig     []byte
}

// TransferPlan is the MPC frozen plan alias with optional HD path.
type TransferPlan = TypedPlanV1

// Prepare validates a native MethodSend plan and returns BLAKE2b-256(CID) digest.
func Prepare(plan TypedPlanV1) (Prepared, error) {
	if err := ValidatePlan(plan); err != nil {
		return Prepared{}, err
	}
	msg, err := MessageFromPlan(plan)
	if err != nil {
		return Prepared{}, err
	}
	cidBytes, err := msg.MessageCIDBytes()
	if err != nil {
		return Prepared{}, err
	}
	digest := blake2b.Sum256(cidBytes)
	from := strings.TrimSpace(plan.FromAddress)
	return Prepared{
		Inputs: []SigningInput{{
			InputID: NativeInputID, Payload: digest[:], ExpectedSender: from,
			Path: plan.Path, Scheme: SchemeSecp256k1, PayloadKind: PayloadDigest,
		}},
		ExpectedSender: from, To: strings.TrimSpace(plan.ToAddress),
		ValueAttoFIL: plan.ValueAttoFIL, MessageCID: cidBytes,
	}, nil
}

// Assemble attaches the eth-style signature and returns MpoolPush JSON bytes.
func Assemble(plan TypedPlanV1, signatures []Signature) ([]byte, error) {
	prepared, err := Prepare(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("filecoin: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("filecoin: signature inputID %q want %q", signatures[0].InputID, prepared.Inputs[0].InputID)
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil || len(pub) != 65 {
		return nil, fmt.Errorf("filecoin: signing_pub_key")
	}
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, signatures[0].Sig); err != nil {
		return nil, err
	}
	lockSig, err := ethSigToFilecoin(signatures[0].Sig)
	if err != nil {
		return nil, err
	}
	msg, err := MessageFromPlan(plan)
	if err != nil {
		return nil, err
	}
	return marshalMpoolPushJSON(msg, lockSig)
}

// VerifySigned checks MpoolPush JSON against the frozen plan.
func VerifySigned(raw []byte, plan TypedPlanV1) error {
	if len(raw) == 0 {
		return errors.New("filecoin: empty signed message")
	}
	prepared, err := Prepare(plan)
	if err != nil {
		return err
	}
	var body struct {
		Message struct {
			From, To, Value string
			Nonce           uint64
			Method          uint64
		} `json:"Message"`
		Signature struct {
			Type byte   `json:"Type"`
			Data string `json:"Data"`
		} `json:"Signature"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return fmt.Errorf("filecoin: decode push json: %w", err)
	}
	if body.Signature.Type != SignatureTypeSecp256k1 {
		return fmt.Errorf("filecoin: signature type %d", body.Signature.Type)
	}
	if !strings.EqualFold(body.Message.From, plan.FromAddress) || !strings.EqualFold(body.Message.To, plan.ToAddress) {
		return fmt.Errorf("filecoin: from/to mismatch")
	}
	if body.Message.Method != MethodSend {
		return fmt.Errorf("filecoin: method %d", body.Message.Method)
	}
	sig, err := base64.StdEncoding.DecodeString(body.Signature.Data)
	if err != nil || len(sig) != 65 {
		return fmt.Errorf("filecoin: signature data")
	}
	pub, err := hex.DecodeString(plan.SigningPubKey)
	if err != nil {
		return err
	}
	if err := verifyDigest(pub, prepared.Inputs[0].Payload, sig); err != nil {
		return err
	}
	_ = prepared
	return nil
}

// F1AddressFromUncompressed encodes for network (testnet→t1).
func F1AddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	testnet, err := networkIsTest(network)
	if err != nil {
		return "", err
	}
	return F1AddressFromUncompressedPubkey(uncompressed, testnet)
}

func networkIsTest(network string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "mainnet", "filecoin", "f", "filecoin_mainnet":
		return false, nil
	case "testnet", "calibration", "calibnet", "t", "filecoin_calibration", "filecoin_testnet":
		return true, nil
	default:
		return false, fmt.Errorf("filecoin: unsupported network %q", network)
	}
}

func ethSigToFilecoin(sig65 []byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("filecoin: signature must be 65 bytes, got %d", len(sig65))
	}
	if sig65[64] > 3 {
		return nil, fmt.Errorf("filecoin: recovery id %d", sig65[64])
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return nil, err
	}
	return append([]byte(nil), sig65...), nil
}

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("filecoin: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("filecoin: high-S signature rejected")
	}
	return nil
}

func verifyDigest(pubUncompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return errors.New("filecoin: digest must be 32 bytes")
	}
	if len(sig65) != 65 {
		return fmt.Errorf("filecoin: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return err
	}
	pub, err := btcec.ParsePubKey(pubUncompressed)
	if err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(sig65[:32]); overflow {
		return errors.New("filecoin: R overflows")
	}
	if overflow := sMod.SetByteSlice(sig65[32:64]); overflow {
		return errors.New("filecoin: S overflows")
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return errors.New("filecoin: signature does not verify")
	}
	return nil
}
