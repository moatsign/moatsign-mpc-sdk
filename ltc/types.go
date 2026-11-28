package ltc

// Network identifiers accepted by TransferPlan.Network.
const (
	NetworkMainnet = "mainnet"
	NetworkTestnet = "testnet"
	NetworkRegtest = "regtest"
)

// Signing scheme and payload kind for Prepare outputs (aligned with btc/evm).
const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
)

// DefaultDustSats is the classic P2WPKH dust threshold used when DustSats is 0.
const DefaultDustSats int64 = 546

// Input is one confirmed UTXO spent by the plan. Distinct SourceAddress values
// (different HD child paths) are allowed.
type Input struct {
	TxID                string `json:"txid"`
	Vout                uint32 `json:"vout"`
	ValueSats           int64  `json:"valueSats"`
	SourceAddress       string `json:"sourceAddress"`
	PubKeyCompressedHex string `json:"pubKeyCompressedHex"`
	Path                string `json:"path,omitempty"`
}

// TransferPlan freezes a P2WPKH spend: ordered inputs, recipient, and change.
type TransferPlan struct {
	Network          string  `json:"network"`
	Inputs           []Input `json:"inputs"`
	RecipientAddress string  `json:"recipientAddress"`
	TargetSats       int64   `json:"targetSats"`
	ChangeAddress    string  `json:"changeAddress,omitempty"`
	ChangeSats       int64   `json:"changeSats"`
	DustSats         int64   `json:"dustSats,omitempty"`
	FeeSats          int64   `json:"feeSats,omitempty"`
}

// SigningInput is one ordered BIP-143 digest the signer must produce.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte BIP-143 sighash
	ExpectedSender string // P2WPKH address controlling this input
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs        []SigningInput
	Recipient     string
	TargetSats    int64
	ChangeAddress string
	ChangeSats    int64
	FeeSats       int64
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (MPC / go-ethereum crypto.Sign format). Assemble converts
// R||S into a Litecoin DER signature with SIGHASH_ALL.
type Signature struct {
	InputID string
	Sig     []byte
}
