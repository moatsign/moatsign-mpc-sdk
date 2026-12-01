// Package protocol is the Host-client view of MoatSign identity, attempt
// tokens, path rules, SHA-256 binding digests, and length-prefixed smoke frames.
//
// The authoritative Host↔node control-frame contract is 07 docs/wire
// (byte-identical copy in this repo: docs/wire). The node implementation lives
// in the 07 node repository. Nodes do not import this package.
//
// In-process lifecycle DTOs (Prepare/Start/Cancel/Discard/Query) have been
// removed from the SDK. They live in the node repository.
//
// Smoke *Frame types ride /moatsign/mpc/1.0.0. The production Host↔node
// control plane is the nodewire Host client on /moatsign/attempt/1.
//
// Digests use a fixed field order with length-prefixed strings and sorted
// member sets so JSON formatting cannot change idempotency keys.
package protocol
