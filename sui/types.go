package sui

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeEd25519     = "ed25519"
	PayloadIntentDigest = "intent_digest"
	NativeInputID     = "0"

	PlanSchemaName    = "sui_transfer_v1"
	PlanSchemaVersion = 1
	PlanScheme        = "sui_coin_transfer"

	NetworkLocalnet = "localnet"
	NetworkTestnet  = "testnet"
	NetworkMainnet  = "mainnet"

	// NativeCoinType is the Move type for SUI gas coins.
	NativeCoinType = "0x2::sui::SUI"
)

// TransferPlan freezes a programmable TransactionData V1 that splits the gas
// coin and transfers the nested result to the recipient. Numeric fields are
// decimal strings so JSON round-trips stay exact.
type TransferPlan struct {
	// Network binds plan scope (localnet / testnet / mainnet); not encoded in BCS.
	Network string `json:"network"`
	// Sender is the normalized 0x+64 lower-hex account that must own GasObjectID.
	Sender string `json:"sender"`
	// Recipient is the normalized 0x+64 lower-hex destination address.
	Recipient string `json:"recipient"`
	// Amount is the transfer amount in MIST (positive decimal).
	Amount string `json:"amount"`
	// GasBudget is the gas budget in MIST (positive decimal).
	GasBudget string `json:"gasBudget"`
	// GasPrice is the gas price in MIST (positive decimal).
	GasPrice string `json:"gasPrice"`
	// GasObjectID is the normalized object ID of the single gas coin.
	GasObjectID string `json:"gasObjectId"`
	// GasVersion is the object version at plan freeze time.
	GasVersion string `json:"gasVersion"`
	// GasDigest is the lowercase hex 32-byte object digest (not Base58).
	GasDigest string `json:"gasDigest"`
	// SigningPubKeyHex is the lowercase hex 32-byte Ed25519 verification key
	// that must derive Sender.
	SigningPubKeyHex string `json:"signingPubKeyHex"`
}

// SigningInput is the ordered intent digest the signer must Ed25519-sign.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte BLAKE2b-256(intent || tx_bytes)
	ExpectedSender string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs          []SigningInput
	TxBytes         []byte // TransactionData BCS
	IntentDigestHex string
	Sender          string
	Recipient       string
	Amount          string
	GasObjectID     string
	GasVersion      string
	GasDigest       string
}

// Signature binds a 64-byte Ed25519 signature (R||Z) to an inputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// SignedTxWire is the public JSON envelope for sui_executeTransactionBlock.
type SignedTxWire struct {
	TxBytesBase64   string `json:"tx_bytes_base64"`
	SignatureBase64 string `json:"signature_base64"`
}
