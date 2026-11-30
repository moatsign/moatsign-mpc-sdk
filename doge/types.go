package doge

const (
	NetworkMainnet = "mainnet"
	NetworkTestnet = "testnet"
	NetworkRegtest = "regtest"

	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	DefaultDustSats int64 = 546
	sequenceRBF     = uint32(0xfffffffd)
)

// Input is one confirmed UTXO spent by the plan.
type Input struct {
	TxID                string `json:"txid"`
	Vout                uint32 `json:"vout"`
	ValueSats           int64  `json:"valueSats"`
	SourceAddress       string `json:"sourceAddress"`
	PubKeyCompressedHex string `json:"pubKeyCompressedHex"`
	Path                string `json:"path,omitempty"`
}

// TransferPlan freezes a P2PKH spend.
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

type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Path           string
	Scheme         string
	PayloadKind    string
}

type Prepared struct {
	Inputs        []SigningInput
	Recipient     string
	TargetSats    int64
	ChangeAddress string
	ChangeSats    int64
	FeeSats       int64
}

type Signature struct {
	InputID string
	Sig     []byte
}
