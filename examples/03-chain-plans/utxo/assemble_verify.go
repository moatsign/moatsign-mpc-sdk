// Catalog slot 03 — BTC regtest P2WPKH (offline).
//
// Teaches UTXO occupancy-style plans:
//	each input → BIP-143 sighash → 65-byte ECDSA sig → Assemble → VerifySigned
//
// Value conservation: inputs = target + change + fee.
//
// Run: go run ./utxo
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	privA, err := btcec.NewPrivateKey()
	if err != nil {
		return err
	}
	pubA := privA.PubKey().SerializeCompressed()
	addrA, err := btc.P2WPKHAddress(pubA, btc.NetworkRegtest)
	if err != nil {
		return err
	}
	privChange, err := btcec.NewPrivateKey()
	if err != nil {
		return err
	}
	change, err := btc.P2WPKHAddress(privChange.PubKey().SerializeCompressed(), btc.NetworkRegtest)
	if err != nil {
		return err
	}
	recipPriv, err := btcec.NewPrivateKey()
	if err != nil {
		return err
	}
	recip, err := btc.P2WPKHAddress(recipPriv.PubKey().SerializeCompressed(), btc.NetworkRegtest)
	if err != nil {
		return err
	}

	// Synthetic prevout txid — no node lookup in this offline demo.
	txid1 := sha256.Sum256([]byte("utxo-example-a"))
	plan := btc.TransferPlan{
		Network: btc.NetworkRegtest,
		Inputs: []btc.Input{{
			TxID:                hex.EncodeToString(txid1[:]),
			Vout:                0,
			ValueSats:           100_000,
			SourceAddress:       addrA,
			PubKeyCompressedHex: hex.EncodeToString(pubA),
			Path:                "0/0",
		}},
		RecipientAddress: recip,
		TargetSats:       80_000,
		ChangeAddress:    change,
		ChangeSats:       10_000,
		FeeSats:          10_000, // 100000 = 80000 + 10000 + 10000
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return err
	}

	a, err := chainplan.Lookup("btc")
	if err != nil {
		return err
	}
	inputs, err := a.Prepare(body)
	if err != nil {
		return err
	}

	sigs := make([]chainplan.Signature, len(inputs))
	for i, in := range inputs {
		sig := ecdsa.Sign(privA, in.Payload)
		r, s := sig.R(), sig.S()
		var rBytes, sBytes [32]byte
		r.PutBytesUnchecked(rBytes[:])
		s.PutBytesUnchecked(sBytes[:])
		packed := make([]byte, 65)
		copy(packed[:32], rBytes[:])
		copy(packed[32:64], sBytes[:])
		// recovery id unused beyond bounds on this path
		sigs[i] = chainplan.Signature{InputID: in.InputID, Sig: packed}
	}

	raw, err := a.Assemble(body, sigs)
	if err != nil {
		return err
	}
	if err := a.VerifySigned(raw, body); err != nil {
		return err
	}
	fmt.Printf("PASS btc/regtest assemble/verify rawLen=%d\n", len(raw))
	return nil
}
