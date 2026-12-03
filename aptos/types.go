package aptos

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519       = "ed25519"
	PayloadSigningMsg   = "raw_tx_signing_message"
	NativeInputID       = "0"
	PlanSchemaName      = "aptos_coin_transfer_v1"
	PlanSchemaVersion   = 1
	PlanScheme          = "aptos_coin_transfer"
	EntryFunctionModule = "aptos_account"
	EntryFunctionName   = "transfer"
)

// Network labels (bind scope; not encoded in BCS). Aptos family only.
const (
	NetworkMainnet = "aptos-mainnet"
	NetworkTestnet = "aptos-testnet"
	NetworkDevnet  = "aptos-devnet"
	NetworkLocal   = "aptos-local"
)

// Native u8 chain IDs (Aptos family).
// Devnet chain ID is not pinned here — it resets; plan.ChainID must match live /v1.
const (
	ChainIDMainnet = 1
	ChainIDTestnet = 2
)

// TransferPlan freezes a native aptos_account::transfer RawTransaction.
type TransferPlan struct {
	Network                 string `json:"network"`
	ChainID                 string `json:"chainId"`
	SequenceNumber          string `json:"sequenceNumber"`
	FromAddress             string `json:"fromAddress"`
	ToAddress               string `json:"toAddress"`
	Amount                  string `json:"amount"`
	MaxGasAmount            string `json:"maxGasAmount"`
	GasUnitPrice            string `json:"gasUnitPrice"`
	ExpirationTimestampSecs string `json:"expirationTimestampSecs"`
	SigningPubKeyHex        string `json:"signingPubKeyHex"`
}

// SigningInput is the domain-prefixed RawTransaction message to Ed25519-sign.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs            []SigningInput
	RawTxnBCS         []byte
	SigningMessageHex string
	FromAddress       string
	ToAddress         string
	Amount            string
	SequenceNumber    string
	ChainID           string
	Network           string
}

// Signature binds a 64-byte Ed25519 signature to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire is the public JSON envelope for submission clients.
type SignedTxWire struct {
	RawTxnBCSHex string `json:"raw_txn_bcs_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
}
