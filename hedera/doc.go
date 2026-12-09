// Package hedera is the MoatSign adapter for native HBAR CryptoTransfer.
//
// Prepare returns the bytes Ed25519 must sign: the protobuf serialization of
// TransactionBody (HAPI bodyBytes). That body is a single cryptoTransfer
// (field 14) plus payer transaction ID, node account, max fee, valid duration,
// and a required shared_memo. The body has no ledger id, so the same accounts
// and amounts encode to the same bytes on hedera-testnet and hedera-mainnet.
// The network label only binds the plan to the Host. The caller submits to
// the endpoint that matches the label. Assemble verifies the signature, wraps
// bodyBytes in SignedTransaction (bodyBytes + SignatureMap), then wraps that
// in Transaction.signedTransactionBytes. The JSON wire carries standard-base64
// of the outer Transaction, which is the gRPC CryptoService.cryptoTransfer
// payload.
//
// Payer and from are hedera_ed25519_hex aliases (lowercase hex of the 32-byte
// Ed25519 public key). They are not shard.realm.num account numbers. A numeric
// AccountID is accepted only as the transfer counterparty or the consensus
// node. On the wire, an alias AccountID.alias is the protobuf Key with
// ed25519 = raw pubkey (field 2), per services/basic_types.proto.
package hedera
