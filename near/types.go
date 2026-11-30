package near

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519     = "ed25519"
	PayloadDigest     = "digest"
	NativeInputID     = "0"
	PlanSchemaName    = "near_transfer_v1"
	PlanSchemaVersion = 1
	PlanScheme        = "near_transfer"
	DefaultTransferGas = "0"
)

// Network labels (bind scope; not encoded in Borsh).
const (
	NetworkMainnet = "near-mainnet"
	NetworkTestnet = "near-testnet"
	NetworkLocal   = "near-local"
)

// TransferPlan freezes a native NEAR Transfer for an implicit account.
// JSON field names align with signer near_transfer_v1 for KAT reuse.
type TransferPlan struct {
	Network            string `json:"network"`
	Schema             string `json:"schema"`
	SchemaVersion      int    `json:"schema_version"`
	SignerID           string `json:"signer_id"`
	ReceiverID         string `json:"receiver_id"`
	PublicKey          string `json:"public_key"` // ed25519:<base58>
	Nonce              string `json:"nonce"`
	BlockHash          string `json:"block_hash"` // base58 32-byte
	AmountYocto        string `json:"amount_yocto"`
	Gas                string `json:"gas"`
	ReplacesPlanDigest string `json:"replaces_plan_digest,omitempty"`
}

// SigningInput is the SHA-256 digest of unsigned Transaction Borsh.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs         []SigningInput
	UnsignedBorsh  []byte
	DigestHex      string
	SignerID       string
	ReceiverID     string
	Nonce          string
	Network        string
}

// Signature binds a 64-byte Ed25519 signature to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire matches signer near_v1 wire for submission clients.
type SignedTxWire struct {
	SignedTxnB64 string `json:"signed_txn_b64"`
	TxHash       string `json:"tx_hash"`
}
