package conflux

// AdapterCode identifies the Conflux Core Space adapter.
const AdapterCode = "conflux_v1"

// CursorKindEpochNumber identifies an epoch-number cursor.
const CursorKindEpochNumber = "epoch_number"

// LocatorKindNativeTransfer identifies a native Core Space transfer.
const LocatorKindNativeTransfer = "conflux_native_transfer"

// ProtocolIDNative identifies the native asset protocol.
const ProtocolIDNative = "proto_conflux_native"

// DefaultPollMilliseconds is the default polling interval in milliseconds.
const DefaultPollMilliseconds = 3000

// AddressEncodingCIP37 identifies the supported Core Space address encoding.
const AddressEncodingCIP37 = "conflux_cip37"

// PlanSchemeCoreTx identifies native Core Space transaction plans.
const PlanSchemeCoreTx = "conflux_core_tx_v1"

// NetworkIDTest and NetworkIDMain are the supported Core Space network IDs.
const (
	NetworkIDTest = 1
	NetworkIDMain = 1029
)

// AddressTypeUser is the high-nibble marker for a user account address.
const AddressTypeUser byte = 0x10
