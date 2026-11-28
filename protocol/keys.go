package protocol

import "fmt"

// WalletKey locates a wallet as (tenant_id, environment, wallet_id).
type WalletKey struct {
	TenantID    TenantID
	Environment Environment
	WalletID    WalletID
}

// Validate checks tenant whitespace rules and required fields.
func (k WalletKey) Validate() error {
	if err := ValidateTenantID(k.TenantID); err != nil {
		return err
	}
	if err := ValidateNonEmpty("environment", string(k.Environment)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("wallet_id", string(k.WalletID)); err != nil {
		return err
	}
	return nil
}

// String returns a stable debug form; not used for digests.
func (k WalletKey) String() string {
	return fmt.Sprintf("%s/%s/%s", k.TenantID, k.Environment, k.WalletID)
}

// OperationKey locates a business operation as
// (tenant_id, environment, caller_scope, operation_kind, operation_id).
type OperationKey struct {
	TenantID      TenantID
	Environment   Environment
	CallerScope   CallerScope
	OperationKind OperationKind
	OperationID   OperationID
}

// Validate checks tenant whitespace rules and required fields.
func (k OperationKey) Validate() error {
	if err := ValidateTenantID(k.TenantID); err != nil {
		return err
	}
	if err := ValidateNonEmpty("environment", string(k.Environment)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("caller_scope", string(k.CallerScope)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("operation_kind", string(k.OperationKind)); err != nil {
		return err
	}
	if err := ValidateNonEmpty("operation_id", string(k.OperationID)); err != nil {
		return err
	}
	return nil
}

// String returns a stable debug form; not used for digests.
func (k OperationKey) String() string {
	return fmt.Sprintf("%s/%s/%s/%s/%s", k.TenantID, k.Environment, k.CallerScope, k.OperationKind, k.OperationID)
}
