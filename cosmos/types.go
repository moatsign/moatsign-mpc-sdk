package cosmos

// Native denomination and sign-mode constants for Hub bank MsgSend.
const (
	NativeDenomUAtom = "uatom"
	SignModeDirect   = "SIGN_MODE_DIRECT"
	Bech32HRP        = "cosmos"
	// Bech32HRPCelestia is Hub family=cosmos / code=celestia.
	Bech32HRPCelestia = "celestia"
	// Bech32HRPOsmosis is Hub family=cosmos / code=osmosis.
	Bech32HRPOsmosis = "osmo"
	// Bech32HRPAxelar is family=cosmos / code=axelar.
	Bech32HRPAxelar = "axelar"
	// Bech32HRPBabylon is family=cosmos / code=babylon. Test chain-id is bbn-test-6.
	Bech32HRPBabylon = "bbn"

	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// TransferPlan freezes a single native bank MsgSend (SIGN_MODE_DIRECT).
// Numeric fields are canonical decimal strings (no leading zeros except "0").
type TransferPlan struct {
	ChainID          string `json:"chainId"`
	AccountNumber    string `json:"accountNumber"`
	Sequence         string `json:"sequence"`
	FromAddress      string `json:"fromAddress"`
	ToAddress        string `json:"toAddress"`
	Amount           string `json:"amount"`
	Denom            string `json:"denom"`
	FeeAmount        string `json:"feeAmount"`
	FeeDenom         string `json:"feeDenom"`
	GasLimit         string `json:"gasLimit"`
	Memo             string `json:"memo,omitempty"`
	TimeoutHeight    string `json:"timeoutHeight,omitempty"`
	SigningPubKeyHex string `json:"signingPubKeyHex"` // 33-byte compressed secp256k1, hex
	Path             string `json:"path,omitempty"`
}

// SigningInput is the ordered digest the signer must produce.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte SHA-256(SignDoc)
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs         []SigningInput
	SignDoc        []byte
	BodyBytes      []byte
	AuthInfoBytes  []byte
	ExpectedSender string
	To             string
	Amount         string
	Denom          string
	Memo           string
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (MPC / go-ethereum crypto.Sign format). Assemble stores R||S
// (64 bytes) in TxRaw per SIGN_MODE_DIRECT secp256k1.
type Signature struct {
	InputID string
	Sig     []byte
}
