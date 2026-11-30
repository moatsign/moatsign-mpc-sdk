package near

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// NEP-145 storage_deposit plan (NEAR-storage-deposit-v1).
const (
	StorageDepositPlanSchemaName    = "near_storage_deposit_v1"
	StorageDepositPlanSchemaVersion = 1
	PlanKindStorageDeposit          = "storage_deposit"
	PlanSchemeStorageDeposit        = "near_storage_deposit"
	MethodStorageDeposit            = "storage_deposit"
	// DefaultStorageDepositGas is the default function-call gas budget for storage_deposit.
	DefaultStorageDepositGas = "10000000000000"
)

// StorageDepositPlan freezes a NEP-145 storage_deposit FunctionCall.
// Transaction receiver is FTContract; AccountID (empty → signer) is the
// registration subject in args.
type StorageDepositPlan struct {
	Network            string `json:"network"`
	Schema             string `json:"schema"`
	SchemaVersion      int    `json:"schema_version"`
	PlanKind           string `json:"planKind,omitempty"`
	SignerID           string `json:"signer_id"`
	FTContract         string `json:"ft_contract"`
	AccountID          string `json:"account_id,omitempty"` // empty → signer
	RegistrationOnly   bool   `json:"registration_only"`
	PublicKey          string `json:"public_key"`
	Nonce              string `json:"nonce"`
	BlockHash          string `json:"block_hash"`
	Gas                string `json:"gas"`
	AttachedDeposit    string `json:"attached_deposit"` // positive yocto; ≠ ft_transfer forced "1"
	ReplacesPlanDigest string `json:"replaces_plan_digest,omitempty"`
}

type storageDepositArgs struct {
	AccountID        *string `json:"account_id"`
	RegistrationOnly *bool   `json:"registration_only"`
}

// ValidateStorageDepositPlan checks frozen storage_deposit fields offline.
func ValidateStorageDepositPlan(plan StorageDepositPlan) error {
	net := strings.TrimSpace(plan.Network)
	switch net {
	case NetworkMainnet, NetworkTestnet, NetworkLocal:
	default:
		return fmt.Errorf("near storage_deposit: network must be %s, %s or %s", NetworkMainnet, NetworkTestnet, NetworkLocal)
	}
	if plan.Schema != StorageDepositPlanSchemaName {
		return fmt.Errorf("near storage_deposit: unsupported schema %q", plan.Schema)
	}
	if plan.SchemaVersion != StorageDepositPlanSchemaVersion {
		return fmt.Errorf("near storage_deposit: unsupported schema_version %d", plan.SchemaVersion)
	}
	if pk := strings.TrimSpace(plan.PlanKind); pk != "" && pk != PlanKindStorageDeposit {
		return fmt.Errorf("near storage_deposit: planKind must be %q or empty", PlanKindStorageDeposit)
	}
	snd := NormalizeAddress(plan.SignerID)
	if err := ValidateAddress(snd); err != nil {
		return fmt.Errorf("near storage_deposit: signer_id: %w", err)
	}
	if snd != plan.SignerID {
		return fmt.Errorf("near storage_deposit: signer_id must be normalized implicit")
	}
	ft := NormalizeAccountID(plan.FTContract)
	if err := ValidateAccountID(ft); err != nil {
		return fmt.Errorf("near storage_deposit: ft_contract: %w", err)
	}
	if ft != plan.FTContract {
		return fmt.Errorf("near storage_deposit: ft_contract must be normalized")
	}
	if snd == ft {
		return fmt.Errorf("near storage_deposit: signer_id must differ from ft_contract")
	}
	acct := strings.TrimSpace(plan.AccountID)
	if acct != "" {
		// May be implicit hex or named account (registration for another id).
		if na := NormalizeAddress(acct); na != "" {
			if na != acct {
				return fmt.Errorf("near storage_deposit: account_id must be normalized")
			}
		} else {
			na := NormalizeAccountID(acct)
			if err := ValidateAccountID(na); err != nil {
				return fmt.Errorf("near storage_deposit: account_id: %w", err)
			}
			if na != acct {
				return fmt.Errorf("near storage_deposit: account_id must be normalized")
			}
		}
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return fmt.Errorf("near storage_deposit: public_key: %w", err)
	}
	wantAddr, err := AddressFromPubKey(pub)
	if err != nil {
		return err
	}
	if wantAddr != snd {
		return fmt.Errorf("near storage_deposit: public_key does not match signer_id")
	}
	if _, err := parseUintDecimal("nonce", plan.Nonce); err != nil {
		return err
	}
	if _, err := DecodeBase58Hash32(plan.BlockHash); err != nil {
		return fmt.Errorf("near storage_deposit: block_hash: %w", err)
	}
	gas := strings.TrimSpace(plan.Gas)
	if gas == "" {
		gas = DefaultStorageDepositGas
	}
	if _, err := parsePositiveDecimal("gas", gas); err != nil {
		return err
	}
	dep := strings.TrimSpace(plan.AttachedDeposit)
	if dep == "" {
		return fmt.Errorf("near storage_deposit: attached_deposit required (positive yocto; not ft_transfer forced %q)", FTAttachedDepositYocto)
	}
	// Any positive yocto is valid; unlike ft_transfer we do NOT force deposit=="1".
	if _, err := parsePositiveDecimal("attached_deposit", dep); err != nil {
		return err
	}
	if d := strings.TrimSpace(plan.ReplacesPlanDigest); d != "" {
		if len(d) != 64 {
			return fmt.Errorf("near storage_deposit: replaces_plan_digest must be 64 hex")
		}
		if _, err := hex.DecodeString(d); err != nil {
			return fmt.Errorf("near storage_deposit: replaces_plan_digest: %w", err)
		}
	}
	return nil
}

// EncodeStorageDepositArgsJSON encodes NEP-145 args; empty account selects signer on-chain.
func EncodeStorageDepositArgsJSON(accountID string, registrationOnly bool) ([]byte, error) {
	var acct *string
	if a := strings.TrimSpace(accountID); a != "" {
		if na := NormalizeAddress(a); na != "" {
			acct = &na
		} else {
			na := NormalizeAccountID(a)
			if err := ValidateAccountID(na); err != nil {
				return nil, fmt.Errorf("near storage_deposit args: %w", err)
			}
			acct = &na
		}
	}
	ro := registrationOnly
	return json.Marshal(storageDepositArgs{AccountID: acct, RegistrationOnly: &ro})
}

// EffectiveAccountID returns account_id or signer when empty.
func EffectiveAccountID(plan StorageDepositPlan) string {
	if a := strings.TrimSpace(plan.AccountID); a != "" {
		return a
	}
	return strings.TrimSpace(plan.SignerID)
}

// EncodeUnsignedStorageDepositTransactionBorsh encodes unsigned FunctionCall txn.
func EncodeUnsignedStorageDepositTransactionBorsh(plan StorageDepositPlan) ([]byte, error) {
	if err := ValidateStorageDepositPlan(plan); err != nil {
		return nil, err
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	nonce, err := parseUintDecimal("nonce", plan.Nonce)
	if err != nil {
		return nil, err
	}
	blockHash, err := DecodeBase58Hash32(plan.BlockHash)
	if err != nil {
		return nil, err
	}
	gasStr := strings.TrimSpace(plan.Gas)
	if gasStr == "" {
		gasStr = DefaultStorageDepositGas
	}
	gas, err := parseUintDecimal("gas", gasStr)
	if err != nil {
		return nil, err
	}
	deposit, err := parsePositiveDecimal("attached_deposit", plan.AttachedDeposit)
	if err != nil {
		return nil, err
	}
	args, err := EncodeStorageDepositArgsJSON(plan.AccountID, plan.RegistrationOnly)
	if err != nil {
		return nil, err
	}
	action, err := encodeFunctionCallActionBorsh(MethodStorageDeposit, args, gas, deposit)
	if err != nil {
		return nil, err
	}
	var buf []byte
	borshString(&buf, plan.SignerID)
	buf = append(buf, 0)
	buf = append(buf, pub...)
	borshU64(&buf, nonce)
	borshString(&buf, plan.FTContract)
	buf = append(buf, blockHash...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], 1)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, action...)
	return buf, nil
}

func EncodeSignedStorageDepositTransactionBorsh(plan StorageDepositPlan, sig []byte) ([]byte, error) {
	if len(sig) != 64 {
		return nil, fmt.Errorf("near storage_deposit: ed25519 signature len %d", len(sig))
	}
	tx, err := EncodeUnsignedStorageDepositTransactionBorsh(plan)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(tx)+1+64)
	out = append(out, tx...)
	out = append(out, 0)
	out = append(out, sig...)
	return out, nil
}

// PrepareStorageDeposit builds unsigned Borsh digest for NEP-145 storage_deposit.
func PrepareStorageDeposit(plan StorageDepositPlan) (Prepared, error) {
	if err := ValidateStorageDepositPlan(plan); err != nil {
		return Prepared{}, err
	}
	raw, err := EncodeUnsignedStorageDepositTransactionBorsh(plan)
	if err != nil {
		return Prepared{}, err
	}
	sum := sha256.Sum256(raw)
	return Prepared{
		Inputs: []SigningInput{{
			InputID:        NativeInputID,
			Payload:        sum[:],
			ExpectedSender: plan.SignerID,
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadDigest,
		}},
		UnsignedBorsh: raw,
		DigestHex:     hex.EncodeToString(sum[:]),
		SignerID:      plan.SignerID,
		ReceiverID:    EffectiveAccountID(plan),
		Nonce:         plan.Nonce,
		Network:       plan.Network,
	}, nil
}

// AssembleStorageDeposit attaches signature and returns SignedTxWire JSON.
func AssembleStorageDeposit(plan StorageDepositPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareStorageDeposit(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("near storage_deposit: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("near storage_deposit: signature inputID mismatch")
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return nil, err
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("near storage_deposit: signature len %d", len(sig))
	}
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return nil, errors.New("near storage_deposit: ed25519 verify failed")
	}
	raw, err := EncodeSignedStorageDepositTransactionBorsh(plan, sig)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	wire := SignedTxWire{
		SignedTxnB64: base64.StdEncoding.EncodeToString(raw),
		TxHash:       EncodeBase58(h[:]),
	}
	return jsonMarshal(wire)
}

// VerifySignedStorageDeposit checks wire against frozen storage_deposit plan.
func VerifySignedStorageDeposit(raw []byte, plan StorageDepositPlan) error {
	prepared, err := PrepareStorageDeposit(plan)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("near storage_deposit: empty signed transaction")
	}
	var wire SignedTxWire
	if err := jsonUnmarshal(raw, &wire); err != nil {
		return fmt.Errorf("near storage_deposit: decode wire: %w", err)
	}
	signed, err := base64.StdEncoding.DecodeString(wire.SignedTxnB64)
	if err != nil {
		return fmt.Errorf("near storage_deposit: signed_txn_b64: %w", err)
	}
	if len(signed) < len(prepared.UnsignedBorsh)+1+64 {
		return errors.New("near storage_deposit: signed txn too short")
	}
	if string(signed[:len(prepared.UnsignedBorsh)]) != string(prepared.UnsignedBorsh) {
		return errors.New("near storage_deposit: unsigned txn Borsh diverges from Prepare")
	}
	pub, err := DecodeNearPublicKey(plan.PublicKey)
	if err != nil {
		return err
	}
	sig := signed[len(prepared.UnsignedBorsh)+1:]
	if !ed25519.Verify(pub, prepared.Inputs[0].Payload, sig) {
		return errors.New("near storage_deposit: signature rejected")
	}
	return nil
}

// IsStorageDepositBody reports schema/planKind recognition without full validate.
func IsStorageDepositBody(body []byte) bool {
	var probe map[string]any
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	schema, _ := probe["schema"].(string)
	if strings.TrimSpace(schema) == StorageDepositPlanSchemaName {
		return true
	}
	kind, _ := probe["planKind"].(string)
	return strings.TrimSpace(kind) == PlanKindStorageDeposit
}

// OccupancyIdentityStorageDeposit nails STATUS format (distinct from ft_transfer).
func OccupancyIdentityStorageDeposit(signerID, ftContract, publicKey, nonce string) string {
	from := NormalizeAddress(signerID)
	ft := NormalizeAccountID(ftContract)
	pub := strings.TrimSpace(strings.ToLower(publicKey))
	n := strings.TrimSpace(nonce)
	return from + "#ft:" + ft + "#storage_deposit#access_key:" + pub + "#nonce:" + n
}
