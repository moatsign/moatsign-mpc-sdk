package protocol

// Stable error category strings observed by the Host client.
// The node implementation in 07 returns the same wire tokens.
// Callers branch on these constants rather than free-form message text.
const (
	ErrCategoryWalletAuthorityMismatch = "wallet_authority_mismatch"
	ErrCategoryConflict                = "conflict"
	ErrCategoryUnknown                 = "unknown"
	ErrCategoryUnauthorized            = "unauthorized"
	ErrCategoryInvalidRequest          = "invalid_request"
	ErrCategoryInvalidPath             = "invalid_path"
	ErrCategoryNotDerivable            = "not_derivable"
	ErrCategoryRootNotSignable         = "root_not_signable"
	ErrCategoryInsufficient            = "insufficient"
	ErrCategoryUnavailable             = "unavailable"
	ErrCategoryNotSupported            = "not_supported"
	ErrCategoryStorage                 = "storage"
	ErrCategoryReconciling             = "reconciling"
	ErrCategoryBindingDigestRequired   = "binding_digest_required"
	ErrCategoryInvalidBindingDigest    = "invalid_binding_digest"
)
