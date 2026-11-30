package ckb

import (
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestSecpBlake160RoundTrip(t *testing.T) {
	uncomp, _ := hex.DecodeString("04842fa3dc582352fb1bfd13b599404be5737b54ec712704e7cc36b397d356b0a69914ea9367c6939f30bedb1323b22b8b8422d6da9e04ce012d3d5100cf53786c")
	pub, err := secp256k1.ParsePubKey(uncomp)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := SecpBlake160AddressFromCompressedPubkey(pub.SerializeCompressed(), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateAddress(addr); err != nil {
		t.Fatalf("validate %s: %v", addr, err)
	}
	if err := ValidateAddress("ckt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"); err == nil {
		t.Fatal("expected reject garbage")
	}
	if err := ValidateAddress("kaspatest:qypggtarm3vzx5hmr0738dvegp972umm2nk8zfcyulxrdvuh6dttpfsjquxhnzj"); err == nil {
		t.Fatal("expected reject kaspa")
	}
}
