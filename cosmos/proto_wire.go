package cosmos

import "fmt"

const (
	typeURLMsgSend = "/cosmos.bank.v1beta1.MsgSend"
	typeURLPubKey  = "/cosmos.crypto.secp256k1.PubKey"
	signModeDirectEnum = 1
)

func encodeCoin(denom, amount string) []byte {
	return pbConcat(
		pbString(1, denom),
		pbString(2, amount),
	)
}

func encodeMsgSend(from, to, denom, amount string) []byte {
	return pbConcat(
		pbString(1, from),
		pbString(2, to),
		pbBytes(3, encodeCoin(denom, amount)),
	)
}

func encodeAny(typeURL string, value []byte) []byte {
	return pbConcat(
		pbString(1, typeURL),
		pbBytes(2, value),
	)
}

func encodeTxBody(msgAny []byte, memo string, timeoutHeight uint64) []byte {
	return pbConcat(
		pbBytes(1, msgAny),
		pbString(2, memo),
		pbUint64(3, timeoutHeight),
	)
}

func encodeModeInfoSingleDirect() []byte {
	single := pbUint64(1, signModeDirectEnum)
	return pbBytes(1, single)
}

func encodeSignerInfo(pubKeyAny []byte, sequence uint64) []byte {
	return pbConcat(
		pbBytes(1, pubKeyAny),
		pbBytes(2, encodeModeInfoSingleDirect()),
		pbUint64(3, sequence),
	)
}

func encodeFee(feeDenom, feeAmount string, gasLimit uint64) []byte {
	return pbConcat(
		pbBytes(1, encodeCoin(feeDenom, feeAmount)),
		pbUint64(2, gasLimit),
	)
}

func encodeAuthInfo(signerInfo, fee []byte) []byte {
	return pbConcat(
		pbBytes(1, signerInfo),
		pbBytes(2, fee),
	)
}

func encodeSignDoc(bodyBytes, authInfoBytes []byte, chainID string, accountNumber uint64) []byte {
	return pbConcat(
		pbBytes(1, bodyBytes),
		pbBytes(2, authInfoBytes),
		pbString(3, chainID),
		pbUint64(4, accountNumber),
	)
}

func encodeTxRaw(bodyBytes, authInfoBytes, signature []byte) []byte {
	return pbConcat(
		pbBytes(1, bodyBytes),
		pbBytes(2, authInfoBytes),
		pbBytes(3, signature),
	)
}

func encodePubKey(compressed []byte) []byte {
	return pbBytes(1, compressed)
}

func encodePlanWire(plan TransferPlan, compressedPub []byte) (bodyBytes, authInfoBytes, signDoc []byte, err error) {
	accountNumber, err := parseNonNegDecimal("accountNumber", plan.AccountNumber)
	if err != nil {
		return nil, nil, nil, err
	}
	sequence, err := parseNonNegDecimal("sequence", plan.Sequence)
	if err != nil {
		return nil, nil, nil, err
	}
	gasLimit, err := parsePositiveDecimal("gasLimit", plan.GasLimit)
	if err != nil {
		return nil, nil, nil, err
	}
	timeoutHeight := uint64(0)
	if plan.TimeoutHeight != "" {
		timeoutHeight, err = parseNonNegDecimal("timeoutHeight", plan.TimeoutHeight)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if len(compressedPub) != 33 {
		return nil, nil, nil, fmt.Errorf("cosmos: compressed pubkey len %d", len(compressedPub))
	}

	msgValue := encodeMsgSend(plan.FromAddress, plan.ToAddress, plan.Denom, plan.Amount)
	msgAny := encodeAny(typeURLMsgSend, msgValue)
	bodyBytes = encodeTxBody(msgAny, plan.Memo, timeoutHeight)

	pubAny := encodeAny(typeURLPubKey, encodePubKey(compressedPub))
	signerInfo := encodeSignerInfo(pubAny, sequence)
	fee := encodeFee(plan.FeeDenom, plan.FeeAmount, gasLimit)
	authInfoBytes = encodeAuthInfo(signerInfo, fee)

	signDoc = encodeSignDoc(bodyBytes, authInfoBytes, plan.ChainID, accountNumber)
	return bodyBytes, authInfoBytes, signDoc, nil
}

func pbConcat(parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	out := make([]byte, 0, size)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func pbVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func pbBytes(field int, val []byte) []byte {
	if len(val) == 0 {
		return nil
	}
	out := pbVarint(uint64(field)<<3 | 2)
	out = append(out, pbVarint(uint64(len(val)))...)
	return append(out, val...)
}

func pbString(field int, s string) []byte {
	if s == "" {
		return nil
	}
	return pbBytes(field, []byte(s))
}

func pbUint64(field int, v uint64) []byte {
	if v == 0 {
		return nil
	}
	out := pbVarint(uint64(field)<<3 | 0)
	return append(out, pbVarint(v)...)
}
