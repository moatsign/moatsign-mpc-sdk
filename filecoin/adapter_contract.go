package filecoin

// AdapterCode identifies the Filecoin adapter.
const AdapterCode = "filecoin_v1"

// CursorKindTipsetHeight identifies a tipset-height cursor.
const CursorKindTipsetHeight = "tipset_height"

// LocatorKindNativeMessage identifies a native MethodSend message.
const LocatorKindNativeMessage = "filecoin_message"

// ProtocolIDNative identifies the native FIL asset protocol.
const ProtocolIDNative = "proto_filecoin_native"

// DefaultPollMilliseconds is the default polling interval in milliseconds.
const DefaultPollMilliseconds = 5000

// AddressEncodingF1 identifies secp256k1 robust addresses.
const AddressEncodingF1 = "filecoin_f1_secp256k1"

// PlanSchemeMessage identifies native message plans.
const PlanSchemeMessage = "filecoin_message_v1"

// CalibrationChainID is the Calibration EVM-style network identifier; native message signing does not use it.
const CalibrationChainID = 314159

// SignatureTypeSecp256k1 is the Lotus secp256k1 signature type.
const SignatureTypeSecp256k1 = 1

// MethodSend is the native value-transfer method number.
const MethodSend = 0
