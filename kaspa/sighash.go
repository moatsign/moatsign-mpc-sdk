package kaspa

type sigHashReused struct {
	prevOut, seq, sigOps, outputs, payload [32]byte
	hasPrev, hasSeq, hasSigOps, hasOut, hasPayload bool
}

func previousOutputsHash(tx *Transaction) [32]byte {
	h := newTransactionSigningHash()
	for i := range tx.Inputs {
		writeOutpoint(h, tx.Inputs[i].PreviousOutpoint)
	}
	return h.sum32()
}

func sequencesHash(tx *Transaction) [32]byte {
	h := newTransactionSigningHash()
	for i := range tx.Inputs {
		writeU64(h, tx.Inputs[i].Sequence)
	}
	return h.sum32()
}

func sigOpCountsHash(tx *Transaction) [32]byte {
	h := newTransactionSigningHash()
	for i := range tx.Inputs {
		writeU8(h, tx.Inputs[i].SigOpCount)
	}
	return h.sum32()
}

func outputsHashAll(tx *Transaction) [32]byte {
	h := newTransactionSigningHash()
	for i := range tx.Outputs {
		writeOutputHash(h, tx.Outputs[i], tx.Version)
	}
	return h.sum32()
}

func payloadHash(tx *Transaction) [32]byte {
	if tx.SubnetworkID == nativeSubnetworkID() && len(tx.Payload) == 0 {
		return zeroHash
	}
	h := newTransactionSigningHash()
	writeVarBytes(h, tx.Payload)
	return h.sum32()
}

type populatedInput struct {
	outpoint TxOutpoint
	amount   uint64
	script   []byte
	scriptVer uint16
}

func calcSchnorrSignatureHash(tx *Transaction, populated []populatedInput, inputIndex int) [32]byte {
	reuse := sigHashReused{}
	return calcSchnorrSignatureHashReuse(tx, populated, inputIndex, &reuse)
}

func calcSchnorrSignatureHashReuse(tx *Transaction, populated []populatedInput, inputIndex int, reuse *sigHashReused) [32]byte {
	h := newTransactionSigningHash()
	writeU16(h, tx.Version)
	if !reuse.hasPrev {
		reuse.prevOut = previousOutputsHash(tx)
		reuse.hasPrev = true
	}
	h.write(reuse.prevOut[:])
	if !reuse.hasSeq {
		reuse.seq = sequencesHash(tx)
		reuse.hasSeq = true
	}
	h.write(reuse.seq[:])
	if tx.Version < 1 {
		if !reuse.hasSigOps {
			reuse.sigOps = sigOpCountsHash(tx)
			reuse.hasSigOps = true
		}
		h.write(reuse.sigOps[:])
	}
	in := tx.Inputs[inputIndex]
	pop := populated[inputIndex]
	writeOutpoint(h, in.PreviousOutpoint)
	writeScriptPublicKey(h, pop.scriptVer, pop.script)
	writeU64(h, pop.amount)
	writeU64(h, in.Sequence)
	if tx.Version < 1 {
		writeU8(h, in.SigOpCount)
	}
	if !reuse.hasOut {
		reuse.outputs = outputsHashAll(tx)
		reuse.hasOut = true
	}
	h.write(reuse.outputs[:])
	writeU64(h, tx.LockTime)
	h.write(tx.SubnetworkID[:])
	writeU64(h, tx.Gas)
	if !reuse.hasPayload {
		reuse.payload = payloadHash(tx)
		reuse.hasPayload = true
	}
	h.write(reuse.payload[:])
	writeU8(h, sigHashAll)
	return h.sum32()
}

func calcECDSASignatureHash(tx *Transaction, populated []populatedInput, inputIndex int) [32]byte {
	reuse := sigHashReused{}
	return calcECDSASignatureHashReuse(tx, populated, inputIndex, &reuse)
}

func calcECDSASignatureHashReuse(tx *Transaction, populated []populatedInput, inputIndex int, reuse *sigHashReused) [32]byte {
	schnorr := calcSchnorrSignatureHashReuse(tx, populated, inputIndex, reuse)
	return transactionSigningHashECDSA(schnorr)
}
