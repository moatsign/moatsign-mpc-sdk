package hedera

import (
	"bytes"
	"testing"
)

func TestTransactionBodyFieldNumbers(t *testing.T) {
	pub := bytes.Repeat([]byte{0x11}, 32)
	const memo = "dec-e.memo_1"
	fr := frozenPlan{
		payerPub: pub,
		toNum:    98,
		amount:   100000,
		maxFee:   200000,
		nodeNum:  3,
		startSec: 1700000000,
		duration: 120,
		memo:     memo,
	}
	body := encodeTransactionBody(fr)
	fields, err := parseFields(body)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]int, len(fields))
	for i, f := range fields {
		got[i] = f.num
	}
	want := []int{1, 2, 3, 4, 6, 14}
	if len(got) != len(want) {
		t.Fatalf("fields %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("fields %v", got)
		}
	}
	if string(fields[4].bytes) != memo {
		t.Fatalf("memo %q", fields[4].bytes)
	}
	if fields[2].u != 200000 {
		t.Fatalf("fee %d", fields[2].u)
	}
	if !bytes.Contains(body, append([]byte{0x12, 0x20}, pub...)) {
		t.Fatal("missing ed25519 Key prefix 0x1220")
	}
	if !bytes.Contains(body, []byte{0x12, 0x02, 0x18, 0x03}) {
		t.Fatal("missing node account 0.0.3")
	}
}

func TestProtobufPrimitives(t *testing.T) {
	if got := encodeNumericAccount(0, 0, 3); !bytes.Equal(got, []byte{0x18, 0x03}) {
		t.Fatalf("account 0.0.3: %x", got)
	}
	pub := bytes.Repeat([]byte{0xab}, 32)
	key := encodeEd25519Key(pub)
	if len(key) != 34 || key[0] != 0x12 || key[1] != 0x20 || !bytes.Equal(key[2:], pub) {
		t.Fatalf("ed25519 key prefix: %x", key[:4])
	}
	alias := encodeAliasAccount(pub)
	if alias[0] != 0x22 || int(alias[1]) != len(key) || !bytes.Equal(alias[2:], key) {
		t.Fatalf("alias account: %x", alias[:4])
	}
	// amount -1 zigzag-encodes as varint 1 on AccountAmount.amount (field 2).
	amt := encodeAccountAmount(encodeNumericAccount(0, 0, 98), -1)
	if !bytes.Contains(amt, []byte{0x10, 0x01}) {
		t.Fatalf("zigzag -1: %x", amt)
	}
	if zigzag(1) != 2 || zigzag(-1) != 1 || zigzag(100) != 200 {
		t.Fatalf("zigzag values")
	}
}
