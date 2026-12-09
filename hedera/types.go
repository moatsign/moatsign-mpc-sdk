package hedera

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519     = "ed25519"
	PayloadMessage    = "message"
	NativeInputID     = "0"
	PlanSchemaName    = "hedera_crypto_transfer_v1"
	PlanSchemaVersion = 1
	// PlanScheme matches 02 TransactionSchemeHederaCryptoTransfer.
	PlanScheme = "hedera_crypto_transfer"
)

// Network labels. The signed TransactionBody does not contain a ledger id.
const (
	NetworkTestnet = "hedera-testnet"
	NetworkMainnet = "hedera-mainnet"
)

// MemoTextMaxLen matches 02 hedera.MemoTextMaxLen (UTF-8 bytes).
const MemoTextMaxLen = 100

// MaxValidDurationSeconds is the HAPI transaction.valid duration cap.
const MaxValidDurationSeconds = 180

// TransferPlan freezes one native HBAR CryptoTransfer for MPC signing.
// Amounts are decimal tinybar strings. Payer and From are lowercase hex aliases.
//
// PayerAccountID (optional shard.realm.num) is required once the alias account
// already exists on-network: Hedera rejects alias AccountIDs inside
// TransactionID.accountID (PAYER_ACCOUNT_NOT_FOUND). Transfer list counterparts
// still accept alias, but we encode the debit with the numeric id when set.
type TransferPlan struct {
	Network              string `json:"network"`
	Payer                string `json:"payer"`
	From                 string `json:"from"`
	To                   string `json:"to"`
	AmountTinybars       string `json:"amountTinybars"`
	MaxFeeTinybars       string `json:"maxFeeTinybars"`
	NodeAccountID        string `json:"nodeAccountId"`
	ValidStartSeconds    string `json:"validStartSeconds"`
	ValidStartNanos      string `json:"validStartNanos"`
	ValidDurationSeconds string `json:"validDurationSeconds"`
	Memo                 string `json:"memo"`
	SigningPubKeyHex     string `json:"signingPubKeyHex"`
	PayerAccountID       string `json:"payerAccountId,omitempty"`
}

// SigningInput is the ordered message the signer must Ed25519-sign.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare. ToSign is TransactionBody bytes.
type Prepared struct {
	Inputs         []SigningInput
	Payer          string
	From           string
	To             string
	AmountTinybars string
	Memo           string
	ToSign         []byte
}

// Signature binds a 64-byte Ed25519 signature to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire is the public JSON envelope for submission clients.
// SignedTransactionB64 is the outer Transaction protobuf (gRPC payload).
// TransactionHashHex is lowercase SHA-384 of the inner SignedTransaction bytes
// (the content of signedTransactionBytes), with the hash-algorithm flag unset.
type SignedTxWire struct {
	SignedTransactionB64 string `json:"signed_transaction_b64"`
	TransactionID        string `json:"transaction_id"`
	TransactionHashHex   string `json:"transaction_hash_hex"`
}
