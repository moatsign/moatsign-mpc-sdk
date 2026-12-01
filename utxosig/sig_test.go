package utxosig_test

import (
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/utxosig"
)

func TestCheckLowSRejectsHighS(t *testing.T) {
	// n/2 + 1 encoded as 32 bytes
	high := make([]byte, 32)
	halfPlus := utxosig.Pad32([]byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
		0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1})
	copy(high, halfPlus)
	if err := utxosig.CheckLowS("btc", high); err == nil {
		t.Fatal("expected high-S reject")
	}
	if err := utxosig.CheckLowS("btc", nil); err == nil {
		t.Fatal("expected empty S reject")
	}
}

func TestEthSigToDERLength(t *testing.T) {
	if _, err := utxosig.EthSigToDER("btc", make([]byte, 64), utxosig.SighashAll); err == nil {
		t.Fatal("want 65-byte reject")
	}
}
