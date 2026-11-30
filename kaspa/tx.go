package kaspa

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	txVersionG5           = uint16(0)
	planLockTime          = uint64(0)
	planSequence          = uint64(0)
	planSigOpCount        = byte(1)
	sigHashAll            = byte(0x01)
	subnetworkIDNativeHex = "0000000000000000000000000000000000000000"
)

type txEncodingFlags uint8

const (
	txEncFull              txEncodingFlags = 0
	txEncExcludeSigScript  txEncodingFlags = 1 << 0
	txEncExcludeMassCommit txEncodingFlags = 1 << 1
)

// TxOutpoint identifies a previous Kaspa transaction output.
type TxOutpoint struct {
	TransactionID [32]byte
	Index         uint32
}

// TxInput describes an input whose signature script is filled during signing.
type TxInput struct {
	PreviousOutpoint TxOutpoint
	SignatureScript  []byte
	Sequence         uint64
	SigOpCount       byte
}

// TxOutput describes an output valued in sompi.
type TxOutput struct {
	Value              uint64
	ScriptPublicKey    []byte
	ScriptPublicKeyVer uint16
}

// Transaction contains native version-0 transaction fields.
type Transaction struct {
	Version      uint16
	Inputs       []TxInput
	Outputs      []TxOutput
	LockTime     uint64
	SubnetworkID [20]byte
	Gas          uint64
	Payload      []byte
}

// SubmitTxModel is the REST transaction-submission request body.
type SubmitTxModel struct {
	Transaction RESTTransaction `json:"transaction"`
}

// RESTTransaction contains the supported REST submission fields.
// Gas and payload are omitted from this request schema.
type RESTTransaction struct {
	Version      uint16       `json:"version"`
	Inputs       []RESTInput  `json:"inputs"`
	Outputs      []RESTOutput `json:"outputs"`
	LockTime     uint64       `json:"lockTime"`
	SubnetworkID string       `json:"subnetworkId"`
}

// RESTInput contains a previous-output reference and serialized input authorization.
type RESTInput struct {
	PreviousOutpoint RESTOutpoint `json:"previousOutpoint"`
	SignatureScript  string       `json:"signatureScript"`
	Sequence         uint64       `json:"sequence"`
	SigOpCount       byte         `json:"sigOpCount"`
}

// RESTOutpoint identifies a previous transaction output in the REST schema.
type RESTOutpoint struct {
	TransactionID string `json:"transactionId"`
	Index         uint32 `json:"index"`
}

// RESTScriptPublicKey is the nested script-public-key object used in submission requests.
type RESTScriptPublicKey struct {
	Version         uint16 `json:"version"`
	ScriptPublicKey string `json:"scriptPublicKey"`
}

// RESTOutput contains an amount in sompi and its nested locking script.
type RESTOutput struct {
	Amount          uint64              `json:"amount"`
	ScriptPublicKey RESTScriptPublicKey `json:"scriptPublicKey"`
}

func nativeSubnetworkID() [20]byte { return [20]byte{} }

// decodeTxIDLEHex decodes the displayed 64-character ID without reversing its bytes.
// Bitcoin-style reversal would change the Kaspa signing preimage.
func decodeTxIDLEHex(txID string) ([32]byte, error) {
	return displayTxIDToInternal(txID)
}

func txIDToDisplay(id [32]byte) string {
	return hex.EncodeToString(id[:])
}

func displayTxIDToInternal(display string) ([32]byte, error) {
	b, err := hex.DecodeString(display)
	if err != nil || len(b) != 32 {
		return [32]byte{}, fmt.Errorf("kaspa: invalid txid")
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

func writeOutpoint(h *keyedBlake2b, op TxOutpoint) {
	h.write(op.TransactionID[:])
	var idx [4]byte
	binary.LittleEndian.PutUint32(idx[:], op.Index)
	h.write(idx[:])
}

func writeScriptPublicKey(h *keyedBlake2b, version uint16, script []byte) {
	writeU16(h, version)
	writeVarBytes(h, script)
}

func writeOutputHash(h *keyedBlake2b, out TxOutput, version uint16) {
	writeU64(h, out.Value)
	writeScriptPublicKey(h, out.ScriptPublicKeyVer, out.ScriptPublicKey)
	if version >= 1 {
		writeBool(h, false)
	}
}

func writeInputHash(h *keyedBlake2b, in TxInput, version uint16, flags txEncodingFlags) {
	writeOutpoint(h, in.PreviousOutpoint)
	if flags&txEncExcludeSigScript == 0 {
		writeVarBytes(h, in.SignatureScript)
		if version < 1 {
			writeU8(h, in.SigOpCount)
		}
	} else {
		writeVarBytes(h, nil)
	}
	writeU64(h, in.Sequence)
}

func writeTransactionHash(h *keyedBlake2b, tx *Transaction, flags txEncodingFlags) {
	var ver [2]byte
	binary.LittleEndian.PutUint16(ver[:], tx.Version)
	h.write(ver[:])
	writeLen(h, len(tx.Inputs))
	for i := range tx.Inputs {
		writeInputHash(h, tx.Inputs[i], tx.Version, flags)
	}
	writeLen(h, len(tx.Outputs))
	for i := range tx.Outputs {
		writeOutputHash(h, tx.Outputs[i], tx.Version)
	}
	writeU64(h, tx.LockTime)
	h.write(tx.SubnetworkID[:])
	writeU64(h, tx.Gas)
	writeVarBytes(h, tx.Payload)
}

func transactionID(tx *Transaction) [32]byte {
	h := newTransactionIDHasher()
	flags := txEncExcludeSigScript | txEncExcludeMassCommit
	writeTransactionHash(h, tx, flags)
	return h.sum32()
}

func transactionHashFull(tx *Transaction) [32]byte {
	h := newTransactionHash()
	writeTransactionHash(h, tx, txEncFull)
	return h.sum32()
}

func (tx *Transaction) toREST() RESTTransaction {
	inputs := make([]RESTInput, len(tx.Inputs))
	for i, in := range tx.Inputs {
		inputs[i] = RESTInput{
			PreviousOutpoint: RESTOutpoint{
				TransactionID: txIDToDisplay(in.PreviousOutpoint.TransactionID),
				Index:         in.PreviousOutpoint.Index,
			},
			SignatureScript: hex.EncodeToString(in.SignatureScript),
			Sequence:        in.Sequence,
			SigOpCount:      in.SigOpCount,
		}
	}
	outputs := make([]RESTOutput, len(tx.Outputs))
	for i, out := range tx.Outputs {
		outputs[i] = RESTOutput{
			Amount: out.Value,
			ScriptPublicKey: RESTScriptPublicKey{
				Version:         out.ScriptPublicKeyVer,
				ScriptPublicKey: hex.EncodeToString(out.ScriptPublicKey),
			},
		}
	}
	sub := subnetworkIDNativeHex
	if tx.SubnetworkID != nativeSubnetworkID() {
		sub = hex.EncodeToString(tx.SubnetworkID[:])
	}
	return RESTTransaction{
		Version: tx.Version, Inputs: inputs, Outputs: outputs,
		LockTime: tx.LockTime, SubnetworkID: sub,
	}
}

// SubmitJSON returns the submission request JSON and displayed transaction ID.
func (tx *Transaction) SubmitJSON() (raw string, txid string, err error) {
	model := SubmitTxModel{Transaction: tx.toREST()}
	b, err := json.Marshal(model)
	if err != nil {
		return "", "", err
	}
	id := transactionID(tx)
	return string(b), txIDToDisplay(id), nil
}

// SubmitTransactionID computes the native v0 transaction ID from signed REST bytes.
// Kaspa's transaction ID excludes signature scripts, even though they are submitted to the node.
func SubmitTransactionID(signed string) (string, error) {
	var model SubmitTxModel
	decoder := json.NewDecoder(strings.NewReader(signed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&model); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return "", fmt.Errorf("kaspa: invalid signed submission JSON")
	}
	wire := model.Transaction
	if wire.Version != txVersionG5 || wire.SubnetworkID != subnetworkIDNativeHex || len(wire.Inputs) == 0 || len(wire.Outputs) == 0 {
		return "", fmt.Errorf("kaspa: invalid native transaction")
	}
	tx := Transaction{Version: wire.Version, LockTime: wire.LockTime}
	for _, in := range wire.Inputs {
		id, err := decodeTxIDLEHex(in.PreviousOutpoint.TransactionID)
		if err != nil {
			return "", err
		}
		script, err := hex.DecodeString(in.SignatureScript)
		if err != nil || len(script) == 0 {
			return "", fmt.Errorf("kaspa: invalid signature script")
		}
		tx.Inputs = append(tx.Inputs, TxInput{PreviousOutpoint: TxOutpoint{TransactionID: id, Index: in.PreviousOutpoint.Index},
			SignatureScript: script, Sequence: in.Sequence, SigOpCount: in.SigOpCount})
	}
	for _, out := range wire.Outputs {
		script, err := hex.DecodeString(out.ScriptPublicKey.ScriptPublicKey)
		if err != nil || len(script) == 0 {
			return "", fmt.Errorf("kaspa: invalid output script")
		}
		tx.Outputs = append(tx.Outputs, TxOutput{Value: out.Amount, ScriptPublicKey: script, ScriptPublicKeyVer: out.ScriptPublicKey.Version})
	}
	return txIDToDisplay(transactionID(&tx)), nil
}
