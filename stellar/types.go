package stellar

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519    = "ed25519"
	PayloadDigest    = "digest"
	NativeInputID    = "0"
	PlanSchemaName   = "stellar_payment_v1"
	PlanSchemaVersion = 1
	PlanScheme       = "stellar_payment"
)

// Network labels (bind scope; map to Stellar network passphrases offline).
const (
	NetworkTestnet = "stellar-testnet"
	NetworkMainnet = "stellar-mainnet"
)

// TransferPlan freezes a native Payment for MPC signing.
type TransferPlan struct {
	Network          string `json:"network"`
	SourceAccount    string `json:"sourceAccount"`
	Destination      string `json:"destination"`
	AmountStroops    string `json:"amountStroops"`
	FeeStroops       string `json:"feeStroops"`
	Sequence         string `json:"sequence"`
	MaxTime          string `json:"maxTime"`
	MemoType         string `json:"memoType"`
	MemoID           string `json:"memoId"`
	SigningPubKeyHex string `json:"signingPubKeyHex"`
}

// SigningInput is the transaction hash the signer must Ed25519-sign.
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
	SourceAccount  string
	Destination    string
	AmountStroops  string
	MemoID         string
	TxHash         []byte
	Network        string
}

// Signature binds a 64-byte Ed25519 signature to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire is the public JSON envelope for submission clients.
type SignedTxWire struct {
	XDRBase64 string `json:"xdr_base64"`
	TxHash    string `json:"tx_hash"`
}