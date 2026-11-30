// Catalog slot 02 — offline DerivePublic demos (no Host required when parent
// material / SLIP-0010 shares are supplied).
//
// Run: go run .
package main

import "log"

func main() {
	if err := runBIP32BTCAndEVM(); err != nil {
		log.Fatalf("bip32: %v", err)
	}
	if err := runSlip10Solana(); err != nil {
		log.Fatalf("slip10: %v", err)
	}
	if err := runSharedMemoNotDerivable(); err != nil {
		log.Fatalf("shared_memo: %v", err)
	}
	if err := runCardanoIcarus(); err != nil {
		log.Fatalf("cardano: %v", err)
	}
}
