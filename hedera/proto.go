package hedera

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
)

// Protobuf field numbers from hashgraph/hedera-protobufs (services):
//
//	TransactionBody.transactionID=1 nodeAccountID=2 transactionFee=3
//	transactionValidDuration=4 memo=6 cryptoTransfer=14
//	TransactionID.transactionValidStart=1 accountID=2
//	Timestamp.seconds=1 nanos=2
//	Duration.seconds=1
//	AccountID.shardNum=1 realmNum=2 accountNum=3 alias=4
//	Key.ed25519=2
//	CryptoTransferTransactionBody.transfers=1
//	TransferList.accountAmounts=1
//	AccountAmount.accountID=1 amount=2 (sint64 zigzag)
//	SignedTransaction.bodyBytes=1 sigMap=2
//	SignatureMap.sigPair=1
//	SignaturePair.pubKeyPrefix=1 ed25519=3
//	Transaction.signedTransactionBytes=5
//
// Defaults (0 / false / empty) are omitted. Fields are emitted in ascending
// number so the bytes match proto3 deterministic marshal.

func appendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendTag(dst []byte, field, wire int) []byte {
	return appendVarint(dst, uint64(field<<3|wire))
}

func appendVarintField(dst []byte, field int, v uint64) []byte {
	dst = appendTag(dst, field, 0)
	return appendVarint(dst, v)
}

func appendBytesField(dst []byte, field int, b []byte) []byte {
	dst = appendTag(dst, field, 2)
	dst = appendVarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func appendStringField(dst []byte, field int, s string) []byte {
	return appendBytesField(dst, field, []byte(s))
}

func zigzag(n int64) uint64 {
	return (uint64(n) << 1) ^ uint64(n>>63)
}

func encodeEd25519Key(pub []byte) []byte {
	return appendBytesField(nil, 2, pub)
}

func encodeAliasAccount(pub []byte) []byte {
	return appendBytesField(nil, 4, encodeEd25519Key(pub))
}

func encodeNumericAccount(shard, realm, num int64) []byte {
	var id []byte
	if shard != 0 {
		id = appendVarintField(id, 1, uint64(shard))
	}
	if realm != 0 {
		id = appendVarintField(id, 2, uint64(realm))
	}
	if num != 0 {
		id = appendVarintField(id, 3, uint64(num))
	}
	return id
}

func encodeTimestamp(sec, nanos int64) []byte {
	buf := appendVarintField(nil, 1, uint64(sec))
	if nanos != 0 {
		buf = appendVarintField(buf, 2, uint64(nanos))
	}
	return buf
}

func encodeDuration(seconds int64) []byte {
	return appendVarintField(nil, 1, uint64(seconds))
}

func encodePayerAccount(fr frozenPlan) []byte {
	if fr.payerHasNum {
		return encodeNumericAccount(fr.payerShard, fr.payerRealm, fr.payerNum)
	}
	return encodeAliasAccount(fr.payerPub)
}

func encodeTransactionID(fr frozenPlan) []byte {
	var id []byte
	id = appendBytesField(id, 1, encodeTimestamp(fr.startSec, fr.startNanos))
	id = appendBytesField(id, 2, encodePayerAccount(fr))
	return id
}

func encodeAccountAmount(account []byte, amount int64) []byte {
	buf := appendBytesField(nil, 1, account)
	return appendVarintField(buf, 2, zigzag(amount))
}

func encodeCounterparty(fr frozenPlan) []byte {
	if fr.toIsAlias {
		return encodeAliasAccount(fr.toAlias)
	}
	return encodeNumericAccount(fr.toShard, fr.toRealm, fr.toNum)
}

func encodeTransactionBody(fr frozenPlan) []byte {
	var transfers []byte
	transfers = appendBytesField(transfers, 1, encodeAccountAmount(encodePayerAccount(fr), -fr.amount))
	transfers = appendBytesField(transfers, 1, encodeAccountAmount(encodeCounterparty(fr), fr.amount))
	crypto := appendBytesField(nil, 1, transfers)

	var body []byte
	body = appendBytesField(body, 1, encodeTransactionID(fr))
	body = appendBytesField(body, 2, encodeNumericAccount(fr.nodeShard, fr.nodeRealm, fr.nodeNum))
	body = appendVarintField(body, 3, fr.maxFee)
	body = appendBytesField(body, 4, encodeDuration(fr.duration))
	body = appendStringField(body, 6, fr.memo)
	body = appendBytesField(body, 14, crypto)
	return body
}

func encodeSignedTransaction(body, pub, sig []byte) []byte {
	pair := appendBytesField(nil, 1, pub)
	pair = appendBytesField(pair, 3, sig)
	sigMap := appendBytesField(nil, 1, pair)
	var st []byte
	st = appendBytesField(st, 1, body)
	st = appendBytesField(st, 2, sigMap)
	return st
}

func encodeTransaction(signed []byte) []byte {
	return appendBytesField(nil, 5, signed)
}

func transactionHash(signed []byte) string {
	sum := sha512.Sum384(signed)
	return hex.EncodeToString(sum[:])
}

func transactionIDString(fr frozenPlan) string {
	if fr.payerHasNum {
		return fmt.Sprintf("%d.%d.%d@%d.%09d", fr.payerShard, fr.payerRealm, fr.payerNum, fr.startSec, fr.startNanos)
	}
	return fmt.Sprintf("0.0.%s@%d.%09d", hex.EncodeToString(fr.payerPub), fr.startSec, fr.startNanos)
}

type pbField struct {
	num   int
	wire  int
	u     uint64
	bytes []byte
}

func parseFields(b []byte) ([]pbField, error) {
	var out []pbField
	for len(b) > 0 {
		key, n, err := decodeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		num := int(key >> 3)
		wire := int(key & 7)
		if num <= 0 {
			return nil, fmt.Errorf("hedera: bad protobuf field")
		}
		switch wire {
		case 0:
			v, n, err := decodeVarint(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			out = append(out, pbField{num: num, wire: 0, u: v})
		case 2:
			ln, n, err := decodeVarint(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			if uint64(len(b)) < ln {
				return nil, fmt.Errorf("hedera: truncated protobuf")
			}
			raw := append([]byte(nil), b[:ln]...)
			b = b[ln:]
			out = append(out, pbField{num: num, wire: 2, bytes: raw})
		default:
			return nil, fmt.Errorf("hedera: unsupported protobuf wire %d", wire)
		}
	}
	return out, nil
}

func decodeVarint(b []byte) (uint64, int, error) {
	var x uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0, fmt.Errorf("hedera: varint overflow")
			}
			return x | uint64(c)<<uint(7*i), i + 1, nil
		}
		x |= uint64(c&0x7f) << uint(7*i)
	}
	return 0, 0, fmt.Errorf("hedera: truncated varint")
}

func fieldBytes(fields []pbField, num int) ([]byte, error) {
	var got []byte
	seen := false
	for _, f := range fields {
		if f.num != num {
			continue
		}
		if seen || f.wire != 2 {
			return nil, fmt.Errorf("hedera: unexpected field %d", num)
		}
		got = f.bytes
		seen = true
	}
	if !seen {
		return nil, fmt.Errorf("hedera: missing field %d", num)
	}
	return got, nil
}

func onlyFields(fields []pbField, allow map[int]struct{}) error {
	for _, f := range fields {
		if _, ok := allow[f.num]; !ok {
			return fmt.Errorf("hedera: unexpected field %d", f.num)
		}
	}
	return nil
}

func parseSignedArtifact(raw []byte) (body, pub, sig []byte, err error) {
	outer, err := parseFields(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := onlyFields(outer, map[int]struct{}{5: {}}); err != nil {
		return nil, nil, nil, err
	}
	signedRaw, err := fieldBytes(outer, 5)
	if err != nil {
		return nil, nil, nil, err
	}
	signed, err := parseFields(signedRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := onlyFields(signed, map[int]struct{}{1: {}, 2: {}}); err != nil {
		return nil, nil, nil, err
	}
	body, err = fieldBytes(signed, 1)
	if err != nil {
		return nil, nil, nil, err
	}
	sigMapRaw, err := fieldBytes(signed, 2)
	if err != nil {
		return nil, nil, nil, err
	}
	sigMap, err := parseFields(sigMapRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sigMap) != 1 || sigMap[0].num != 1 || sigMap[0].wire != 2 {
		return nil, nil, nil, fmt.Errorf("hedera: signature map must contain one sigPair")
	}
	pair, err := parseFields(sigMap[0].bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := onlyFields(pair, map[int]struct{}{1: {}, 3: {}}); err != nil {
		return nil, nil, nil, err
	}
	pub, err = fieldBytes(pair, 1)
	if err != nil {
		return nil, nil, nil, err
	}
	sig, err = fieldBytes(pair, 3)
	if err != nil {
		return nil, nil, nil, err
	}
	return body, pub, sig, nil
}
