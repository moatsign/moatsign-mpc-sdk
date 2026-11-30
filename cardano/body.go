package cardano

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/babbage"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
	"github.com/blinklabs-io/gouroboros/ledger/mary"
	"github.com/blinklabs-io/gouroboros/ledger/shelley"
	"golang.org/x/crypto/blake2b"
)

// SignedTxV1 is an assembled Conway native spend (body + single vkey witness).
type SignedTxV1 struct {
	BodyCBOR    []byte
	TxCBOR      []byte
	TxHashHex   string // Lowercase BLAKE2b-256 of body CBOR.
	TxSizeBytes int
	Signature   []byte
	SigningPub  []byte
}

// conwayBodyWire preserves CBOR set tag 258 on inputs (field 0).
// network_id is NOT encoded in this CBOR (plan field + BindNetwork only).
type conwayBodyWire struct {
	Inputs  cbor.Set          `cbor:"0,keyasint"`
	Outputs []legacyADAOutput `cbor:"1,keyasint"`
	Fee     uint64            `cbor:"2,keyasint"`
	TTL     uint64            `cbor:"3,keyasint"`
}

type conwayWitnessWire struct {
	Vkeys cbor.Set `cbor:"0,keyasint"`
}

type legacyADAOutput struct {
	cbor.StructAsArray
	Address common.Address
	Coin    uint64
}

func encodeConwayWitness(v common.VkeyWitness) ([]byte, error) {
	raw, err := cbor.Encode(conwayWitnessWire{Vkeys: cbor.Set{v}})
	if err != nil {
		return nil, fmt.Errorf("cardano: encode witness: %w", err)
	}
	return raw, nil
}

func buildConwayBody(plan TypedPlanV1) (*conway.ConwayTransactionBody, []byte, error) {
	inputs := make([]shelley.ShelleyTransactionInput, 0, len(plan.Inputs))
	for _, in := range plan.Inputs {
		idx, err := strconv.Atoi(strings.TrimSpace(in.OutputIndex))
		if err != nil || idx < 0 {
			return nil, nil, fmt.Errorf("cardano: output_index %q", in.OutputIndex)
		}
		inputs = append(inputs, shelley.NewShelleyTransactionInput(strings.TrimSpace(in.TxHash), idx))
	}
	sortShelleyInputs(inputs)

	recipient, err := common.NewAddress(strings.TrimSpace(plan.RecipientAddress))
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: recipient address: %w", err)
	}
	target, err := strconv.ParseUint(strings.TrimSpace(plan.TargetLovelace), 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: target_lovelace: %w", err)
	}
	wireOuts := []legacyADAOutput{{Address: recipient, Coin: target}}
	babbageOuts := []babbage.BabbageTransactionOutput{{
		OutputAddress: recipient,
		OutputAmount:  mary.MaryTransactionOutputValue{Amount: target},
	}}
	changeAmt, err := strconv.ParseUint(strings.TrimSpace(plan.ChangeLovelace), 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: change_lovelace: %w", err)
	}
	if changeAmt > 0 {
		change, err := common.NewAddress(strings.TrimSpace(plan.ChangeAddress))
		if err != nil {
			return nil, nil, fmt.Errorf("cardano: change address: %w", err)
		}
		wireOuts = append(wireOuts, legacyADAOutput{Address: change, Coin: changeAmt})
		babbageOuts = append(babbageOuts, babbage.BabbageTransactionOutput{
			OutputAddress: change,
			OutputAmount:  mary.MaryTransactionOutputValue{Amount: changeAmt},
		})
	}
	fee, err := strconv.ParseUint(strings.TrimSpace(plan.FeeLovelace), 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: fee_lovelace: %w", err)
	}
	ttl, err := strconv.ParseUint(strings.TrimSpace(plan.TTL), 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: ttl: %w", err)
	}
	netID, err := strconv.ParseUint(strings.TrimSpace(plan.NetworkID), 10, 8)
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: network_id: %w", err)
	}
	inputSet := make(cbor.Set, len(inputs))
	for i := range inputs {
		inputSet[i] = inputs[i]
	}
	bodyCBOR, err := cbor.Encode(conwayBodyWire{
		Inputs: inputSet, Outputs: wireOuts, Fee: fee, TTL: ttl,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cardano: encode body: %w", err)
	}
	if len(bodyCBOR) == 0 || bodyCBOR[0]&0xe0 != 0xa0 {
		return nil, nil, fmt.Errorf("cardano: body CBOR must be a map")
	}
	return &conway.ConwayTransactionBody{
		TxInputs:  conway.NewConwayTransactionInputSet(inputs),
		TxOutputs: babbageOuts,
		TxFee:     fee,
		Ttl:       ttl,
		NetworkId: uint8(netID),
	}, bodyCBOR, nil
}

// BodyHash returns BLAKE2b-256 of the Conway body CBOR (signing digest).
func BodyHash(plan TypedPlanV1) (hash []byte, bodyCBOR []byte, err error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, nil, err
	}
	_, bodyCBOR, err = buildConwayBody(plan)
	if err != nil {
		return nil, nil, err
	}
	sum, err := blake2b.New256(nil)
	if err != nil {
		return nil, nil, err
	}
	_, _ = sum.Write(bodyCBOR)
	return sum.Sum(nil), bodyCBOR, nil
}

// EstimateSignedTxSize serializes a dummy 64-byte signature to measure CBOR size.
func EstimateSignedTxSize(plan TypedPlanV1) (int, error) {
	pub, err := hex.DecodeString(strings.TrimSpace(plan.SigningPubKey))
	if err != nil || len(pub) != 32 {
		return 0, fmt.Errorf("cardano: signing_pub_key")
	}
	body, bodyCBOR, err := buildConwayBody(plan)
	if err != nil {
		return 0, err
	}
	body.SetCbor(bodyCBOR)
	dummySig := make([]byte, 64)
	vkeyWit := common.VkeyWitness{Vkey: pub, Signature: dummySig}
	witness := conway.ConwayTransactionWitnessSet{
		VkeyWitnesses: []common.VkeyWitness{vkeyWit},
	}
	witnessCBOR, err := encodeConwayWitness(vkeyWit)
	if err != nil {
		return 0, err
	}
	witness.SetCbor(witnessCBOR)
	tx := conway.ConwayTransaction{Body: *body, WitnessSet: witness, TxIsValid: true}
	raw := tx.Cbor()
	if len(raw) == 0 {
		return 0, fmt.Errorf("cardano: empty estimated tx cbor")
	}
	return len(raw), nil
}

// Assemble attaches a single 64-byte Ed25519 signature over body hash.
// signingPub must match plan.SigningPubKey. Size must equal plan.TxSizeBytes.
func Assemble(plan TypedPlanV1, signingPub, sig []byte) (SignedTxV1, error) {
	if err := ValidatePlan(plan); err != nil {
		return SignedTxV1{}, err
	}
	if len(signingPub) != 32 {
		return SignedTxV1{}, fmt.Errorf("cardano: signing pub must be 32 bytes")
	}
	if len(sig) != 64 {
		return SignedTxV1{}, fmt.Errorf("cardano: signature must be 64 bytes")
	}
	if !strings.EqualFold(hex.EncodeToString(signingPub), plan.SigningPubKey) {
		return SignedTxV1{}, fmt.Errorf("cardano: signing pub mismatch plan")
	}
	body, bodyCBOR, err := buildConwayBody(plan)
	if err != nil {
		return SignedTxV1{}, err
	}
	body.SetCbor(bodyCBOR)
	sum, err := blake2b.New256(nil)
	if err != nil {
		return SignedTxV1{}, err
	}
	_, _ = sum.Write(bodyCBOR)
	txHash := sum.Sum(nil)

	vkeyWit := common.VkeyWitness{Vkey: signingPub, Signature: sig}
	witness := conway.ConwayTransactionWitnessSet{
		VkeyWitnesses: []common.VkeyWitness{vkeyWit},
	}
	witnessCBOR, err := encodeConwayWitness(vkeyWit)
	if err != nil {
		return SignedTxV1{}, err
	}
	witness.SetCbor(witnessCBOR)
	tx := conway.ConwayTransaction{
		Body:       *body,
		WitnessSet: witness,
		TxIsValid:  true,
	}
	txCBOR := tx.Cbor()
	if len(txCBOR) == 0 {
		return SignedTxV1{}, fmt.Errorf("cardano: empty signed tx cbor")
	}
	out := SignedTxV1{
		BodyCBOR:    bodyCBOR,
		TxCBOR:      txCBOR,
		TxHashHex:   strings.ToLower(hex.EncodeToString(txHash)),
		TxSizeBytes: len(txCBOR),
		Signature:   append([]byte(nil), sig...),
		SigningPub:  append([]byte(nil), signingPub...),
	}
	wantSize, err := strconv.ParseUint(strings.TrimSpace(plan.TxSizeBytes), 10, 64)
	if err != nil {
		return SignedTxV1{}, fmt.Errorf("cardano: tx_size_bytes: %w", err)
	}
	if uint64(len(txCBOR)) != wantSize {
		return out, fmt.Errorf(
			"cardano: signed tx size %d != plan tx_size_bytes %d (re-estimate fee)",
			len(txCBOR), wantSize)
	}
	return out, nil
}

// ConvergeFeePlan iterates estimate→fee→change until size matches (signer pattern).
func ConvergeFeePlan(base TypedPlanV1, inputLovelace, targetLovelace uint64, provisionalSize int) (TypedPlanV1, error) {
	if provisionalSize <= 0 {
		provisionalSize = 300
	}
	minFeeA, err := strconv.ParseUint(strings.TrimSpace(base.MinFeeA), 10, 64)
	if err != nil {
		return TypedPlanV1{}, fmt.Errorf("cardano: min_fee_a: %w", err)
	}
	minFeeB, err := strconv.ParseUint(strings.TrimSpace(base.MinFeeB), 10, 64)
	if err != nil {
		return TypedPlanV1{}, fmt.Errorf("cardano: min_fee_b: %w", err)
	}
	size := provisionalSize
	var plan TypedPlanV1
	for attempt := 0; attempt < 4; attempt++ {
		fee, err := FeeLovelace(minFeeA, minFeeB, uint64(size))
		if err != nil {
			return TypedPlanV1{}, err
		}
		if !fee.IsUint64() {
			return TypedPlanV1{}, fmt.Errorf("cardano: fee overflow")
		}
		feeU := fee.Uint64()
		if inputLovelace <= targetLovelace+feeU {
			return TypedPlanV1{}, fmt.Errorf("cardano: insufficient input for target+fee")
		}
		changeAmt := inputLovelace - targetLovelace - feeU
		plan = base
		plan.TargetLovelace = strconv.FormatUint(targetLovelace, 10)
		plan.ChangeLovelace = strconv.FormatUint(changeAmt, 10)
		plan.FeeLovelace = fee.String()
		plan.TxSizeBytes = strconv.Itoa(size)
		if err := ValidatePlan(plan); err != nil {
			return TypedPlanV1{}, err
		}
		est, err := EstimateSignedTxSize(plan)
		if err != nil {
			return TypedPlanV1{}, err
		}
		if est == size {
			return plan, nil
		}
		size = est
	}
	return TypedPlanV1{}, fmt.Errorf("cardano: fee size did not converge")
}

func sortShelleyInputs(ins []shelley.ShelleyTransactionInput) {
	for i := 1; i < len(ins); i++ {
		j := i
		for j > 0 {
			a, b := ins[j-1], ins[j]
			ah, bh := a.Id().String(), b.Id().String()
			if ah < bh || (ah == bh && a.Index() <= b.Index()) {
				break
			}
			ins[j-1], ins[j] = ins[j], ins[j-1]
			j--
		}
	}
}
