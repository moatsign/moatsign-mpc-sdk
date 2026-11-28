// Package protocol defines the shared M1 wire contract for MoatSign MPC.
//
// Node and in-process test transports encode the same versioned control frames,
// identity keys, path rules, and SHA-256 binding digests. Digests use a fixed
// field order with length-prefixed strings and sorted member sets so JSON
// formatting cannot change idempotency keys.
package protocol
