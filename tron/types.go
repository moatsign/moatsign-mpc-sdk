package tron

// Signing scheme and payload kind for Prepare outputs (aligned with evm/btc).
const (
	SchemeSecp256k1 = "secp256k1"
	PayloadDigest   = "digest"
	NativeInputID   = "0"
)

// Frozen plan kinds distinguishing native TRX, TRC-20, and Stake 2.0 ops.
// Values align with signer PlanTxType where applicable (signer-basic STATUS tables).
const (
	PlanKindNative                 = "transfer" // empty PlanKind also means native
	PlanKindTRC20Transfer          = "trc20_transfer"
	PlanKindEnergyDelegation       = "energy_delegation"        // DelegateResourceContract (57)
	PlanKindFreezeBalanceV2        = "freeze_balance_v2"        // FreezeBalanceV2Contract (54)
	PlanKindUndelegateResource     = "undelegate_resource"      // UnDelegateResourceContract (58)
	PlanKindUnfreezeBalanceV2      = "unfreeze_balance_v2"      // UnfreezeBalanceV2Contract (55)
	PlanKindWithdrawExpireUnfreeze = "withdraw_expire_unfreeze" // WithdrawExpireUnfreezeContract (56)
)

// EnergyDelegationBudgetCapSun is the 02 energyDelegationBudgetCapSun pin (65_000 TRX).
const EnergyDelegationBudgetCapSun int64 = 65_000_000_000

// ResourceEnergy is the only resource code authorized for Stake 2.0 ENERGY ops (02 resourceCodeEnergy=1).
const ResourceEnergy = "ENERGY"

// TransferPlan freezes a TRON transaction with TAPOS reference fields.
// Numeric fields are decimal strings so JSON round-trips stay exact.
//
// Native (PlanKind empty or PlanKindNative / "transfer"):
//   - ToAddress is the TRX recipient; AmountSun is sun (int64); ContractAddress/FeeLimitSun/Data empty or fee "0".
//
// TRC-20 (PlanKindTRC20Transfer):
//   - ContractAddress is the token contract (TriggerSmartContract target).
//   - ToAddress is the token recipient encoded into transfer(address,uint256) calldata.
//   - AmountSun is the token atomic amount (uint256 decimal; may exceed int64).
//   - FeeLimitSun is a positive energy fee limit (sun).
//   - Data is optional hex calldata; when empty it is packed from ToAddress/AmountSun,
//     otherwise it must decode to those fields (Prepare rejects tamper).
//
// Energy delegation (PlanKindEnergyDelegation) — aligns with signer-basic energy_delegation:
//   - ToAddress is the ENERGY receiver (DelegateResourceContract.receiver_address).
//   - AmountSun is delegated balance in sun (int64); must be ≤ EnergyDelegationBudgetCapSun.
//   - Resource must be empty or "ENERGY"; Lock must be nil/false (wire lock=0).
//   - ContractAddress/Data empty; FeeLimitSun empty or "0".
//
// Stake 2.0 P0b (signer-basic tx_type strings verbatim):
//   - freeze_balance_v2: ToAddress empty; AmountSun>0; ENERGY; fee 0
//   - undelegate_resource: ToAddress=receiver; AmountSun>0; ENERGY; fee 0; no lock on wire
//   - unfreeze_balance_v2: ToAddress empty; AmountSun>0; ENERGY; fee 0
//   - withdraw_expire_unfreeze: ToAddress empty; AmountSun must be "0"; owner-only contract
type TransferPlan struct {
	// Network is an optional host label (mainnet / nile / shasta / private) for BindNetwork
	// and OccupancyKeys; address encoding itself is network-prefix fixed (0x41).
	Network         string `json:"network,omitempty"`
	PlanKind        string `json:"planKind,omitempty"`
	OwnerAddress    string `json:"ownerAddress"`
	ToAddress       string `json:"toAddress"`
	ContractAddress string `json:"contractAddress,omitempty"`
	AmountSun       string `json:"amountSun"`
	FeeLimitSun     string `json:"feeLimitSun,omitempty"`
	Data            string `json:"data,omitempty"`
	// Resource is for ENERGY stake/delegation ops (must be ENERGY / empty).
	Resource string `json:"resource,omitempty"`
	// Lock is only for energy_delegation; must be false/omitted (wire lock flag = 0).
	// Undelegate has no lock field on wire — Lock must be nil/false if set.
	Lock *bool `json:"lock,omitempty"`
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
	Inputs         []SigningInput
	Owner          string
	To             string // TRX recipient or TRC-20 token recipient
	AmountSun      string
	TokenContract  string // empty for native; TRC-20 contract otherwise
	TxID           string
	RawDataHex     string
}

// Signature binds a 65-byte [R || S || V] recoverable signature to an inputID.
// V must be 0 or 1 (MPC / go-ethereum crypto.Sign format).
type Signature struct {
	InputID string
	Sig     []byte
}
