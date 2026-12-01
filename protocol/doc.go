// Package protocol defines shared MoatSign MPC identity, attempt tokens,
// path rules, SHA-256 binding digests, and length-prefixed smoke frames.
//
// Identity, attempt, and digest types, together with *Frame, are the
// /moatsign/mpc/1.0.0 smoke and length-prefixed schemas. In-process lifecycle
// DTOs for Node.Prepare, Start, and the other node lifecycle calls live in
// protocol/native. The production Host↔node control plane remains nodewire.
//
// Digests use a fixed field order with length-prefixed strings and sorted
// member sets so JSON formatting cannot change idempotency keys.
package protocol
