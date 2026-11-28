// Package chainplan is the shared public-plan adapter surface used by hosts to
// dispatch Accept / Assemble / VerifySigned by registered wallet profile.
//
// Each chain family owns native address encoding, plan validation, digest or
// message payloads, Assemble, and VerifySigned. The host selects an Adapter
// from the wallet profile (+ network), runs Prepare before any node contact,
// signs each prepared input, then Assemble+VerifySigned before persisting
// SignedTx. ECDSA families produce digest payloads; Ed25519/FROST families
// produce message (or intent/cell digest) payloads per their chain contract.
package chainplan
