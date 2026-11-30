package kaspa

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// PlanTransactionID computes the on-chain ID committed by a validated plan before signing.
func PlanTransactionID(plan UTXOPlan) (string, error) {
	if err := ValidatePlan(plan); err != nil {
		return "", err
	}
	tx, _, err := transactionFromPlan(plan)
	if err != nil {
		return "", err
	}
	return txIDToDisplay(transactionID(&tx)), nil
}

// SignTypedPlanV1 signs a validated version-0 ECDSA P2PK transaction and returns submission JSON.
func SignTypedPlanV1(privKey []byte, plan UTXOPlan) (SignedUTXOTransaction, error) {
	if err := ValidatePlan(plan); err != nil {
		return SignedUTXOTransaction{}, err
	}
	if len(privKey) != 32 {
		return SignedUTXOTransaction{}, fmt.Errorf("kaspa: private key must be 32 bytes")
	}
	tx, populated, err := transactionFromPlan(plan)
	if err != nil {
		return SignedUTXOTransaction{}, err
	}
	priv := secp256k1.PrivKeyFromBytes(privKey)
	pub := priv.PubKey().SerializeCompressed()
	if err := verifyInputsControlled(pub, plan); err != nil {
		return SignedUTXOTransaction{}, err
	}
	reuse := sigHashReused{}
	for i := range tx.Inputs {
		digest := calcECDSASignatureHashReuse(&tx, populated, i, &reuse)
		// Encode R and S as 64 bytes, append the sighash byte, and wrap them in OP_DATA_65.
		compact, err := ecdsaCompact64(ecdsa.Sign(priv, digest[:]))
		if err != nil {
			return SignedUTXOTransaction{}, err
		}
		scriptSig := make([]byte, 0, 66)
		scriptSig = append(scriptSig, opData65)
		scriptSig = append(scriptSig, compact[:]...)
		scriptSig = append(scriptSig, sigHashAll)
		tx.Inputs[i].SignatureScript = scriptSig
	}
	raw, txid, err := tx.SubmitJSON()
	if err != nil {
		return SignedUTXOTransaction{}, err
	}
	var inSum, outSum int64
	for _, in := range plan.Inputs {
		inSum += in.ValueSompi
	}
	outSum = plan.TargetSompi + plan.ChangeSompi
	fee, err := ActualFeeSompi(inSum, outSum)
	if err != nil {
		return SignedUTXOTransaction{}, err
	}
	return SignedUTXOTransaction{
		SubmitJSON: raw, TxID: txid, InputSompi: inSum, OutputSompi: outSum, FeeSompi: fee,
	}, nil
}

// ecdsaCompact64 converts DER integers into two left-padded 32-byte R and S values.
func ecdsaCompact64(sig *ecdsa.Signature) ([64]byte, error) {
	var out [64]byte
	der := sig.Serialize()
	if len(der) < 8 || der[0] != 0x30 || der[2] != 0x02 {
		return out, fmt.Errorf("kaspa: unexpected ecdsa der envelope")
	}
	rLen := int(der[3])
	if 4+rLen+2 > len(der) {
		return out, fmt.Errorf("kaspa: truncated ecdsa der r")
	}
	r := der[4 : 4+rLen]
	sOff := 4 + rLen
	if der[sOff] != 0x02 {
		return out, fmt.Errorf("kaspa: unexpected ecdsa der s tag")
	}
	sLen := int(der[sOff+1])
	if sOff+2+sLen > len(der) {
		return out, fmt.Errorf("kaspa: truncated ecdsa der s")
	}
	s := der[sOff+2 : sOff+2+sLen]
	r = bytes.TrimLeft(r, "\x00")
	s = bytes.TrimLeft(s, "\x00")
	if len(r) == 0 || len(r) > 32 || len(s) == 0 || len(s) > 32 {
		return out, fmt.Errorf("kaspa: invalid ecdsa component length")
	}
	copy(out[32-len(r):32], r)
	copy(out[64-len(s):64], s)
	return out, nil
}

func verifyInputsControlled(pub []byte, plan UTXOPlan) error {
	wantScript, err := scriptPublicKeyFromAddress(plan.Inputs[0].SourceAddress)
	if err != nil {
		return err
	}
	for _, in := range plan.Inputs {
		if in.SourceAddress != plan.Inputs[0].SourceAddress {
			return fmt.Errorf("kaspa: inputs must share one source address")
		}
		script, err := hex.DecodeString(in.ScriptPublicKeyHex)
		if err != nil {
			return err
		}
		if !bytes.Equal(script, wantScript) {
			return fmt.Errorf("kaspa: input script does not match source address")
		}
	}
	derived, err := scriptPublicKeyFromAddress(plan.Inputs[0].SourceAddress)
	if err != nil {
		return err
	}
	if !bytes.Contains(derived, pub) {
		return fmt.Errorf("kaspa: private key does not control input address")
	}
	return nil
}

func transactionFromPlan(plan UTXOPlan) (Transaction, []populatedInput, error) {
	tx := Transaction{
		Version: txVersionG5, LockTime: planLockTime, SubnetworkID: nativeSubnetworkID(), Gas: 0,
	}
	recipientScript, err := scriptPublicKeyFromAddress(plan.RecipientAddress)
	if err != nil {
		return Transaction{}, nil, err
	}
	changeScript, err := scriptPublicKeyFromAddress(plan.ChangeAddress)
	if err != nil {
		return Transaction{}, nil, err
	}
	populated := make([]populatedInput, 0, len(plan.Inputs))
	for _, in := range plan.Inputs {
		txid, err := decodeTxIDLEHex(in.TxID)
		if err != nil {
			return Transaction{}, nil, err
		}
		script, err := hex.DecodeString(in.ScriptPublicKeyHex)
		if err != nil {
			return Transaction{}, nil, err
		}
		tx.Inputs = append(tx.Inputs, TxInput{
			PreviousOutpoint: TxOutpoint{TransactionID: txid, Index: in.Index},
			Sequence:         planSequence, SigOpCount: planSigOpCount,
		})
		populated = append(populated, populatedInput{
			outpoint: TxOutpoint{TransactionID: txid, Index: in.Index},
			amount:   uint64(in.ValueSompi), script: script, scriptVer: scriptVersionP2PK,
		})
	}
	tx.Outputs = append(tx.Outputs, TxOutput{
		Value: uint64(plan.TargetSompi), ScriptPublicKey: recipientScript, ScriptPublicKeyVer: scriptVersionP2PK,
	})
	if plan.ChangeSompi > 0 {
		tx.Outputs = append(tx.Outputs, TxOutput{
			Value: uint64(plan.ChangeSompi), ScriptPublicKey: changeScript, ScriptPublicKeyVer: scriptVersionP2PK,
		})
	}
	return tx, populated, nil
}
