package utxosig_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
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

func TestEthSigToDERAndVerifyDigest(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("utxosig digest"))
	sig65 := ethStyleSig(t, priv, digest[:])
	pub := priv.PubKey().SerializeCompressed()

	if err := utxosig.CheckLowS("btc", sig65[32:64]); err != nil {
		t.Fatal(err)
	}
	der, err := utxosig.EthSigToDER("btc", sig65, utxosig.SighashAll)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) < 2 || der[0] != 0x30 || der[len(der)-1] != utxosig.SighashAll {
		t.Fatalf("der %x", der)
	}
	if err := utxosig.VerifyDigest("btc", pub, digest[:], sig65); err != nil {
		t.Fatal(err)
	}

	wrong := sha256.Sum256([]byte("other digest"))
	if err := utxosig.VerifyDigest("btc", pub, wrong[:], sig65); err == nil {
		t.Fatal("expected verify to reject a different digest")
	}
	if bytes.Equal(digest[:], wrong[:]) {
		t.Fatal("digest fixture collided")
	}
}

// ethStyleSig returns r || s || v. v is 0 or 1; EthSigToDER rejects a recovery id above 1.
func ethStyleSig(t *testing.T, priv *btcec.PrivateKey, digest []byte) []byte {
	t.Helper()
	compact, err := ecdsa.SignCompact(priv, digest, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) != 65 {
		t.Fatalf("compact len %d", len(compact))
	}
	sig := make([]byte, 65)
	copy(sig[:32], compact[1:33])
	copy(sig[32:64], compact[33:65])
	rec := compact[0] - 27
	if rec >= 4 {
		rec -= 4
	}
	if rec > 1 {
		rec = 0
	}
	sig[64] = rec
	return sig
}
