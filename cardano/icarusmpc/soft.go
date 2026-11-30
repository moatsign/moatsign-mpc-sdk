package icarusmpc

import (
	"encoding/hex"
	"fmt"

	"github.com/islishude/bip32/v2/bip32ed25519"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

// SoftDerivedAddress is a Path-A/B smoke result (not the public DerivePublic API).
type SoftDerivedAddress struct {
	Role    uint32 `json:"role"`
	Index   uint32 `json:"index"`
	Path    string `json:"path"`
	PubHex  string `json:"pub_hex"`
	Address string `json:"address"`
	Network string `json:"network"`
}

// SoftDeriveFromDescriptor uses cardano/icarus SoftDerive on the persisted account XPub.
func SoftDeriveFromDescriptor(desc WalletDescriptor, role, index uint32) (SoftDerivedAddress, error) {
	raw, err := hex.DecodeString(desc.AccountXPubHex)
	if err != nil {
		return SoftDerivedAddress{}, err
	}
	if len(raw) != icarus.XPubSize {
		return SoftDerivedAddress{}, fmt.Errorf("icarusmpc: account xpub len %d", len(raw))
	}
	xpub, err := bip32ed25519.NewXPubFromBytes(raw)
	if err != nil {
		return SoftDerivedAddress{}, err
	}
	child, err := icarus.SoftDerivePaymentFromAccountXPub(xpub, role, index)
	if err != nil {
		return SoftDerivedAddress{}, err
	}
	pub, err := icarus.PaymentPubFromXPub(child)
	if err != nil {
		return SoftDerivedAddress{}, err
	}
	addr, err := icarus.EnterpriseAddress(pub, icarus.Preprod)
	if err != nil {
		return SoftDerivedAddress{}, err
	}
	return SoftDerivedAddress{
		Role:    role,
		Index:   index,
		Path:    icarus.PaymentPath(desc.AccountIndex, role, index),
		PubHex:  icarus.HexEncode(pub),
		Address: addr,
		Network: icarus.Preprod.Name,
	}, nil
}
