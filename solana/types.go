package solana

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519  = "ed25519"
	PayloadMessage = "message"
)

// Network labels for plan ↔ host BindNetwork (not encoded in the wire tx).
const (
	NetworkLocalnet = "localnet"
	NetworkDevnet   = "devnet"
	NetworkTestnet  = "testnet"
	NetworkMainnet  = "mainnet"
)

// TransferPlan freezes a SystemProgram transfer: fee payer (== source), recipient, lamports.
type TransferPlan struct {
	// Network binds plan scope (localnet / devnet / testnet / mainnet); optional for
	// legacy fixtures — when set, chainplan.BindNetwork rejects host mismatch.
	Network string `json:"network,omitempty"`
	// RecentBlockhash is base58-encoded.
	RecentBlockhash string `json:"recentBlockhash"`
	// FeePayerPubKey is the 32-byte Ed25519 verification key (base58).
	FeePayerPubKey string `json:"feePayerPubKey"`
	// RecipientPubKey is the destination system account (base58).
	RecipientPubKey string `json:"recipientPubKey"`
	// Lamports is the transfer amount (native SOL subunit).
	Lamports uint64 `json:"lamports"`
}

// SigningInput is the ordered message the signer must produce an Ed25519 sig over.
type SigningInput struct {
	InputID        string
	Payload        []byte // legacy Message.Marshal() bytes
	ExpectedSender string // fee payer base58
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs   []SigningInput
	FeePayer string
	Recipient string
	Lamports uint64
}

// Signature binds a 64-byte Ed25519 signature (R||Z) to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}
