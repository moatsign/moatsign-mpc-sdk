// Package icarusmpc implements Cardano account-layer threshold share ceremonies
// for engine_id=cardano_icarus using islishude/tss frost/ed25519.
//
// Path A: dealerless DKG (default new wallet) — random account scalar shares +
// XOR-aggregated chain code. Does NOT claim BIP39/Yoroi same-address.
//
// Path B: trusted-dealer import — plaintext Icarus harden to account', reduce
// kL mod L, split shares, destroy plaintext. May align CIP-0003 goldens.
//
// Product DerivePublic is in mpcsdk.Client (P5-3 process-state). This package
// does NOT implement threshold spend/broadcast or matrix axis pass. Host must
// never ReconstructSecretKey then sign locally.
package icarusmpc
