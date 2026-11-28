package tron

// Signing scheme and payload kind for Prepare outputs (aligned with evm/btc).
const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// TransferPlan freezes a native TRX TransferContract with TAPOS reference fields.
// Numeric fields are decimal strings so JSON round-trips stay exact.
type TransferPlan struct {
	OwnerAddress  string `json:"ownerAddress"`
	ToAddress     string `json:"toAddress"`
	AmountSun     string `json:"amountSun"`
	RefBlockBytes string `json:"refBlockBytes"`
	RefBlockNum   string `json:"refBlockNum"`
	RefBlockHash  string `json:"refBlockHash"`
	ExpirationMS  string `json:"expirationMS"`
	PermissionID  string `json:"permissionID,omitempty"`
	Path          string `json:"path,omitempty"`
}

// SigningInput is the SHA-256(raw_data) digest the signer must produce.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte SHA-256 of protobuf raw_data
	ExpectedSender string // Base58Check owner address
	Path           string
	Scheme         string
	PayloadKind    string
}

// Prepared is the result of Prepare.
type Prepared struct {
	Inputs     []SigningInput
	Owner      string
	To         string
	AmountSun  string
	TxID       string
	RawDataHex string
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (MPC / go-ethereum crypto.Sign format).
type Signature struct {
	InputID string
	Sig     []byte
}
