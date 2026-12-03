package nodewire

// WalletPublicMaterial is the Cardano Path-A public wallet material returned on
// DKG save-confirm (wire shape A). Binary fields use lowercase hex, matching
// Response.PublicKey and icarusmpc.WalletDescriptor account_public_key_hex /
// chain_code_hex. When every field is zero/empty the whole value is omitted
// from Response via omitempty; ECDSA/FROST paths leave it unset.
type WalletPublicMaterial struct {
	PublicKey    string `json:"public_key,omitempty"`
	ChainCode    string `json:"chain_code,omitempty"`
	EngineID     string `json:"engine_id,omitempty"`
	ShareSchema  string `json:"share_schema,omitempty"`
	AccountIndex uint32 `json:"account_index"`
}

// WalletMaterialEmpty reports whether m carries no public material on the wire.
func WalletMaterialEmpty(m WalletPublicMaterial) bool {
	return m.PublicKey == "" && m.ChainCode == "" && m.EngineID == "" && m.ShareSchema == "" && m.AccountIndex == 0
}

// WalletMaterialEqual compares two wire snapshots byte-for-byte on the JSON fields.
func WalletMaterialEqual(a, b WalletPublicMaterial) bool {
	return a.PublicKey == b.PublicKey &&
		a.ChainCode == b.ChainCode &&
		a.EngineID == b.EngineID &&
		a.ShareSchema == b.ShareSchema &&
		a.AccountIndex == b.AccountIndex
}

func walletMaterialFromResponse(r Response) WalletPublicMaterial {
	if r.WalletPublicMaterial == nil {
		return WalletPublicMaterial{}
	}
	return *r.WalletPublicMaterial
}