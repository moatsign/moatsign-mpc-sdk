package xrp

// Signing scheme and payload kind for Prepare outputs (aligned with btc/evm).
const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// Network labels used in reports / plans (ledger itself is network-agnostic for encoding).
const (
	NetworkStandalone = "standalone"
	NetworkTestnet    = "testnet"
	NetworkMainnet    = "mainnet"
)

// PaymentPlan freezes a native XRP Payment (no Paths / SendMax / issued currency).
type PaymentPlan struct {
	Network            string  `json:"network"`
	Account            string  `json:"account"`
	Destination        string  `json:"destination"`
	AmountDrops        uint64  `json:"amountDrops"`
	FeeDrops           uint64  `json:"feeDrops"`
	Sequence           uint32  `json:"sequence"`
	LastLedgerSequence uint32  `json:"lastLedgerSequence"`
	DestinationTag     *uint32 `json:"destinationTag,omitempty"`
	// SigningPubKeyHex is the compressed secp256k1 public key hex (33 bytes).
	SigningPubKeyHex string `json:"signingPubKeyHex"`
	Path             string `json:"path,omitempty"`
}

// SigningInput is the single XRPL signing digest the signer must produce.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte SHA-512Half signing digest
	ExpectedSender string // classic Account controlling this payment
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs         []SigningInput
	Account        string
	Destination    string
	AmountDrops    uint64
	FeeDrops       uint64
	DestinationTag *uint32
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (MPC / go-ethereum crypto.Sign format). Assemble converts
// R||s into an XRPL DER TxnSignature (no sighash byte).
type Signature struct {
	InputID string
	Sig     []byte
}
