package slip10mpc_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/slip10mpc"
)

func TestDeriveSessionBelowThreshold(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	shares, err := slip10mpc.SplitRootFromSeed(seed, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slip10mpc.DeriveSession("s1", shares[:1], 2, "m/44'/501'/0'/0'/0'"); err == nil {
		t.Fatal("below threshold must fail")
	}
}

func TestDeriveSessionTamperedShareChangesResult(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	shares, err := slip10mpc.SplitRootFromSeed(seed, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	path := "m/44'/501'/0'/0'/0'"
	ok, err := slip10mpc.DeriveSession("s-ok", shares[:2], 2, path)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]slip10mpc.RootShare(nil), shares[:2]...)
	bad[0].Data = append([]byte(nil), bad[0].Data...)
	bad[0].Data[0] ^= 0xff
	tampered, err := slip10mpc.DeriveSession("s-bad", bad, 2, path)
	if err != nil {
		// Some tampering may fail combine; either fail or different child is OK.
		return
	}
	if bytes.Equal(tampered.ChildSeed, ok.ChildSeed) {
		t.Fatal("tampered share produced identical child seed")
	}
}

func TestDeriveSessionDeterministic(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	shares, err := slip10mpc.SplitRootFromSeed(seed, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	path := "m/44'/501'/0'/0'/0'"
	a, err := slip10mpc.DeriveSession("a", shares[:2], 2, path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := slip10mpc.DeriveSession("b", []slip10mpc.RootShare{shares[1], shares[2]}, 2, path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.ChildSeed, b.ChildSeed) || !bytes.Equal(a.PublicKey, b.PublicKey) {
		t.Fatal("different share subsets must agree on child")
	}
}
