package evm

// Supported transaction kinds for TransferPlan.Kind.
const (
	KindEIP1559 = "eip1559"
	KindLegacy  = "legacy"
)

// Frozen plan kinds distinguishing native ETH from ERC-20 transfer calldata.
const (
	PlanKindNative        = "native"
	PlanKindERC20Transfer = "erc20-transfer"
)

// Signing scheme and payload kind for Prepare outputs.
const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
)

// NativeInputID is the single signing-input identifier for a native ETH or
// ERC-20 transfer (single sighash input).
const NativeInputID = "0"

// TransferPlan is a frozen transfer plan (SignPlan chain input).
// Integer fields that may exceed uint64 (value, fees, chain ID) are decimal or
// 0x-hex strings, matching the PoC Intent encoding.
//
// Native (PlanKind empty or PlanKindNative):
//   - To is the ETH recipient; Value is wei; Token/Recipient must be empty.
//
// ERC-20 (PlanKindERC20Transfer):
//   - To is the token contract (outer tx destination).
//   - Token is the authorized token contract and must equal To.
//   - Recipient is the authorized calldata recipient.
//   - Value is the authorized token amount (outer native wei is always 0).
//   - Data is transfer(address,uint256) calldata; when empty it is packed from
//     Recipient/Value, otherwise it must decode to those fields.
//
// HD binding (optional but required for HD product path):
//   - KeyRef is the registered reference (walletID or walletID/0/<index>).
//   - Path is the non-hardened EVM deposit suffix (0/<index>).
//   - ExpectedPubKey is hex-encoded SEC1 pubkey (33 or 65 bytes) for Path.
type TransferPlan struct {
	ChainID              string `json:"chainId"`
	From                 string `json:"from"`
	To                   string `json:"to"`
	Nonce                uint64 `json:"nonce"`
	Value                string `json:"value"`
	Gas                  uint64 `json:"gas"`
	Kind                 string `json:"kind"`
	PlanKind             string `json:"planKind,omitempty"`
	Token                string `json:"token,omitempty"`
	Recipient            string `json:"recipient,omitempty"`
	MaxFeePerGas         string `json:"maxFeePerGas,omitempty"`
	MaxPriorityFeePerGas string `json:"maxPriorityFeePerGas,omitempty"`
	GasPrice             string `json:"gasPrice,omitempty"`
	Data                 string `json:"data,omitempty"`
	KeyRef               string `json:"keyRef,omitempty"`
	Path                 string `json:"path,omitempty"`
	ExpectedPubKey       string `json:"expectedPubKey,omitempty"`
}

// SigningInput is one ordered digest the signer must produce.
type SigningInput struct {
	InputID        string
	Payload        []byte // 32-byte transaction hash to sign
	ExpectedSender string
	KeyRef         string
	Path           string
	ExpectedPubKey []byte // SEC1 compressed or uncompressed
	Scheme         string // SchemeSecp256k1
	PayloadKind    string // PayloadDigest
}

// Prepared is the result of Prepare: ordered signing inputs, expected sender,
// and the extracted transfer destination / amount / token contract.
type Prepared struct {
	Inputs         []SigningInput
	ExpectedSender string
	To             string // recipient (ETH or token)
	Value          string // amount as plan decimal/hex string
	TokenContract  string // empty for native; ERC-20 contract otherwise
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (go-ethereum crypto.Sign format).
type Signature struct {
	InputID string
	Sig     []byte
}
