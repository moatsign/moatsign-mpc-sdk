package mpcsdk

import "errors"

// Stable sentinel errors for the public client surface.
var (
	// ErrNotImplemented is returned by stubs whose node/MPC orchestration is
	// not wired yet (CreateWallet, GetPublic, SubmitSign, Wait, etc.).
	ErrNotImplemented = errors.New("mpcsdk: not implemented")

	// ErrTenantRequired is returned when Open is called without TenantID.
	ErrTenantRequired = errors.New("mpcsdk: tenant_id required")

	// ErrInvalidRequest is returned for malformed public API inputs.
	ErrInvalidRequest = errors.New("mpcsdk: invalid request")

	// ErrNotDerivable is returned when offline BIP32 public CKD does not apply
	// to the requested wallet profile (for example FROST / Ed25519 families).
	ErrNotDerivable = errors.New("mpcsdk: not derivable")
)
