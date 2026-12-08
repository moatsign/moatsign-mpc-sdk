package chainplan

// Algorithm identifiers matching nodeproc engines.
const (
	AlgorithmECDSA         = "ecdsa"
	AlgorithmFrost         = "frost"
	AlgorithmCardanoIcarus = "cardano_icarus" // P5; ≠ shared_memo frost, ≠ P3-E2 slip10
)

// Scheme identifiers persisted on accept.
const (
	SchemeSecp256k1 = "secp256k1"
	SchemeEd25519   = "ed25519"
)

// Payload kinds produced by Prepare.
const (
	PayloadDigest       = "digest"
	PayloadMessage      = "message"
	PayloadCellHash     = "cell_hash"
	PayloadIntentDigest = "intent_digest"
)

// Input is one ordered signing payload the host must obtain a signature for.
type Input struct {
	InputID        string
	Payload        []byte
	ExpectedSender string
	KeyRef         string
	Path           string
	ExpectedPubKey []byte
	Scheme         string
	PayloadKind    string
}

// Signature binds a raw signature to an InputID.
type Signature struct {
	InputID string
	Sig     []byte
}

// Occupancy is one normalized scheduling resource derived from a frozen plan.
// Hosts encode Kind|Network|Identity into durable claim keys and occupy the
// whole set atomically at claim time.
type Occupancy struct {
	Kind     string
	Network  string
	Identity string
}

// Occupancy kind identifiers (stable across adapter upgrades).
const (
	OccupancyEVMAccount      = "evm.account"
	OccupancyBTCOutpoint     = "btc.outpoint"
	OccupancyLTCOutpoint     = "ltc.outpoint"
	OccupancyDashOutpoint    = "dash.outpoint"
	OccupancyBCHOutpoint     = "bch.outpoint"
	OccupancyDogeOutpoint    = "doge.outpoint"
	OccupancyKaspaOutpoint   = "kaspa.outpoint"
	OccupancyCKBOutpoint     = "ckb.outpoint"
	OccupancyTRONAccount     = "tron.account"
	OccupancyXRPAccount      = "xrp.account"
	OccupancyCosmosAccount   = "cosmos.account"
	OccupancyCelestiaAccount = "celestia.account"
	OccupancyOsmosisAccount  = "osmosis.account"
	OccupancyAxelarAccount   = "axelar.account"
	OccupancyBabylonAccount  = "babylon.account"
	OccupancyFilecoinAccount = "filecoin.account"
	OccupancyConfluxAccount  = "conflux.account"
	OccupancySolanaAccount   = "solana.account"
	OccupancyTONAccount      = "ton.account"
	OccupancySuiObject       = "sui.object"
	OccupancyAptosAccount    = "aptos.account"
	OccupancyMovementAccount = "movement.account"
	OccupancyNearAccessKey   = "near.access_key"
	OccupancyStellarAccount  = "stellar.account"
	OccupancyAlgorandAccount = "algorand.account"
	OccupancyHederaAccount   = "hedera.account"
)

// Adapter owns one chain family's frozen-plan contract.
type Adapter interface {
	// Name is the canonical family id (evm, btc, solana, …).
	Name() string
	// Profiles lists CreateWallet profile aliases that select this adapter.
	Profiles() []string
	// Algorithm is ecdsa (TSS) or frost (Ed25519).
	Algorithm() string
	// Scheme is the accept-time scheme label (secp256k1 / ed25519).
	Scheme() string
	// Recognize reports whether body is a complete frozen plan for this family.
	Recognize(body []byte) bool
	// Prepare validates the frozen plan and returns ordered signing inputs.
	Prepare(body []byte) ([]Input, error)
	// Assemble attaches signatures and returns broadcastable raw bytes.
	Assemble(body []byte, sigs []Signature) ([]byte, error)
	// VerifySigned checks the assembled artifact against the frozen plan.
	VerifySigned(raw, body []byte) error
	// Address encodes a wallet public key for the given host network.
	Address(pub []byte, network string) (string, error)
	// BindNetwork checks host network / chain-id constraints against the plan.
	BindNetwork(hostNetwork, hostChainID string, body []byte) error
	// OccupancyKeys extracts the normalized resource set from a frozen plan.
	// Empty/invalid plans return an error; the host occupies the whole set
	// atomically after normalize. Callers must not invent keys.
	OccupancyKeys(body []byte) ([]Occupancy, error)
	// AddressesEqual compares two addresses with this family's encoding rules.
	AddressesEqual(a, b, network string) bool
}
