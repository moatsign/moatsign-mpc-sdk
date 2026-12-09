package algorand

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519         = "ed25519"
	PayloadMessage        = "message"
	NativeInputID         = "0"
	PlanSchemaName        = "algorand_payment_v1"
	PlanSchemaVersion     = 1
	PlanScheme            = "algorand_payment"
	DefaultValidityWindow = 1000
)

// Network labels (bind scope). Bare "algorand" stays testnet.
const (
	NetworkMainnet = "algorand-mainnet"
	NetworkTestnet = "algorand-testnet"
	NetworkLocal   = "algorand-local"
)

// Genesis constants pinned to the public networks. Local uses the testnet pair.
const (
	GenesisIDMainNet      = "mainnet-v1.0"
	GenesisHashMainNetB64 = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
	GenesisIDTestNet      = "testnet-v1.0"
	GenesisHashTestNetB64 = "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="
)

// NoteMaxLen is the application note byte limit.
const NoteMaxLen = 128

// TransferPlan freezes a native pay transaction for MPC signing.
type TransferPlan struct {
	Network          string `json:"network"`
	GenesisID        string `json:"genesisId"`
	GenesisHashB64   string `json:"genesisHashB64"`
	Sender           string `json:"sender"`
	Receiver         string `json:"receiver"`
	AmountMicro      string `json:"amountMicro"`
	FeeMicro         string `json:"feeMicro"`
	FirstValid       string `json:"firstValid"`
	LastValid        string `json:"lastValid"`
	Note             string `json:"note"`
	SigningPubKeyHex string `json:"signingPubKeyHex"`
}

// SigningInput is the ordered message the signer must Ed25519-sign.
type SigningInput struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs      []SigningInput
	Sender      string
	Receiver    string
	AmountMicro string
	Note        string
	ToSign      []byte
	TxnMsgpack  []byte
}

// Signature binds a 64-byte Ed25519 signature to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire is the public JSON envelope for submission clients.
type SignedTxWire struct {
	SignedTxnB64 string `json:"signed_txn_b64"`
	TxID         string `json:"tx_id"`
}
