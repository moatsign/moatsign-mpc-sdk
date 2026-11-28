package ton

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519 = "ed25519"
	PayloadDigest = "cell_hash"
	NativeInputID = "0"
)

// Wallet V5R1 identity constants (platform ton_v5r1).
const (
	NetworkGlobalIDMainnet int32  = -239
	NetworkGlobalIDTestnet int32  = -3
	WorkchainBase          int8   = 0
	SubwalletNumber        uint32 = 0
	DefaultSendMode        uint8  = 3 // PayGasSeparately | IgnoreErrors
)

// TransferPlan freezes a Wallet V5R1 native transfer for MPC signing.
type TransferPlan struct {
	// NetworkGlobalID is -239 (mainnet) or -3 (testnet / typical localnet).
	NetworkGlobalID int32 `json:"networkGlobalId"`
	// FromAddress is the V5R1 wallet raw address (workchain:hex).
	FromAddress string `json:"fromAddress"`
	// ToAddress is the recipient raw address (workchain:hex).
	ToAddress string `json:"toAddress"`
	// AmountNanoTON is the transfer amount in nanoton.
	AmountNanoTON uint64 `json:"amountNanoTon"`
	// Seqno is the wallet sequence number.
	Seqno uint32 `json:"seqno"`
	// ValidUntil is a Unix timestamp (seconds) after which the message is invalid.
	ValidUntil uint32 `json:"validUntil"`
	// SendMode is the out-action send mode (must be non-zero; default 3).
	SendMode uint8 `json:"sendMode"`
	// Bounce controls the internal message bounce flag.
	Bounce bool `json:"bounce"`
	// Comment is an optional text comment (empty = no body).
	Comment string `json:"comment,omitempty"`
	// IncludeStateInit attaches StateInit for undeployed wallets (seqno 0 deploy).
	IncludeStateInit bool `json:"includeStateInit"`
	// SigningPubKeyHex is the 32-byte Ed25519 verification key (64 lower hex).
	SigningPubKeyHex string `json:"signingPubKeyHex"`
}

// SigningInput is the ordered digest the signer must produce an Ed25519 sig over.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte cell hash
	ExpectedSender string // from raw address
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs    []SigningInput
	From      string
	To        string
	Amount    uint64
	Seqno     uint32
	BodyHash  []byte // same as Inputs[0].Payload
}

// Signature binds a 64-byte Ed25519 signature (R||S) to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}
