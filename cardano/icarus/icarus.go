// Package icarus implements Cardano CIP-1852 / BIP32-Ed25519 (Icarus) derivation
// CIP-0003 / CIP-1852 Icarus helpers for account XPub soft derivation.
//
// This package is Path-B / local gold-standard material only: plaintext Icarus
// roots for dual golden vectors. It does NOT implement DKG, threshold sign, or
// claim Path-A DKG wallets match BIP39/Yoroi addresses.
//
// Soft payment derivation is always role then index in one cumulative path
// (Derive(role).Derive(index)); callers must not apply AdditiveShift twice.
package icarus

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/islishude/bip32/v2/bip32ed25519"
)

const (
	// AddressEncoding matches signer cardano.AddressEncodingIcarus.
	AddressEncoding = "cardano_bip32_ed25519_icarus"

	// XPrvSize is the Icarus extended private key size (kL‖kR‖chainCode).
	XPrvSize = bip32ed25519.XPrvSize // 96
	// XPubSize is pubkey(32)‖chainCode(32).
	XPubSize = bip32ed25519.XPubSize // 64

	PurposeCIP1852   uint32 = 1852
	CoinTypeADA      uint32 = 1815
	RoleExternal     uint32 = 0
	RoleChange       uint32 = 1
	DefaultAccount   uint32 = 0
)

// Network identifies Shelley address network parameters used by this package.
type Network struct {
	Name          string
	NetworkID     byte
	ProtocolMagic uint64
	Testnet       bool
}

var (
	// Preprod is Hub TESTNET → Cardano preprod (network_id=0, protocol_magic=1).
	Preprod = Network{Name: "preprod", NetworkID: 0, ProtocolMagic: 1, Testnet: true}
	// Mainnet is Cardano mainnet (lab defaults use preprod / test vectors).
	Mainnet = Network{Name: "mainnet", NetworkID: 1, ProtocolMagic: 764824073, Testnet: false}
)

// ForbiddenProtocolMagicOldTestnet must never be accepted (signer ValidatePlan rejects it).
const ForbiddenProtocolMagicOldTestnet uint64 = 1097911063

// MasterFromEntropy builds a 96-byte Icarus XPrv from CIP-0003 entropy + passphrase.
// Passphrase may be nil/empty. Caller must zero sensitive buffers when done; do not log XPrv.
func MasterFromEntropy(entropy, passphrase []byte) (*bip32ed25519.XPrv, error) {
	root, err := bip32ed25519.NewMasterKeyIcarus(entropy, passphrase)
	if err != nil {
		return nil, fmt.Errorf("icarus: master: %w", err)
	}
	return root, nil
}

// MasterFromXPrvBytes parses a 96-byte Icarus XPrv. Does not log material.
func MasterFromXPrvBytes(mat []byte) (*bip32ed25519.XPrv, error) {
	if len(mat) != XPrvSize {
		return nil, fmt.Errorf("icarus: xprv len %d want %d", len(mat), XPrvSize)
	}
	root, err := bip32ed25519.NewXPrvFromBytes(mat)
	if err != nil {
		return nil, fmt.Errorf("icarus: xprv: %w", err)
	}
	return root, nil
}

// AccountPath returns m/1852'/1815'/{account}'.
func AccountPath(account uint32) string {
	return fmt.Sprintf("m/%d'/%d'/%d'", PurposeCIP1852, CoinTypeADA, account)
}

// PaymentPath returns m/1852'/1815'/{account}'/{role}/{index}.
func PaymentPath(account, role, index uint32) string {
	return fmt.Sprintf("m/%d'/%d'/%d'/%d/%d", PurposeCIP1852, CoinTypeADA, account, role, index)
}

// DeriveAccountXPrv hardens to the CIP-1852 account level (Path B / local gold).
func DeriveAccountXPrv(root *bip32ed25519.XPrv, account uint32) (*bip32ed25519.XPrv, error) {
	if root == nil {
		return nil, fmt.Errorf("icarus: nil root")
	}
	acc, err := root.DerivePath(AccountPath(account))
	if err != nil {
		return nil, fmt.Errorf("icarus: account derive: %w", err)
	}
	return acc, nil
}

// AccountXPub returns the account extended public key (pub‖chainCode).
func AccountXPub(root *bip32ed25519.XPrv, account uint32) (*bip32ed25519.XPub, error) {
	acc, err := DeriveAccountXPrv(root, account)
	if err != nil {
		return nil, err
	}
	xpub, err := acc.XPub()
	if err != nil {
		return nil, fmt.Errorf("icarus: account xpub: %w", err)
	}
	return xpub, nil
}

// SoftDerivePaymentFromAccountXPub derives …/{role}/{index} from an account XPub.
// role must be 0 (external) or 1 (change). Hardened indices are rejected (no skip).
// Semantics: single cumulative soft path Derive(role).Derive(index) — do not stack Δ twice.
func SoftDerivePaymentFromAccountXPub(accountXPub *bip32ed25519.XPub, role, index uint32) (*bip32ed25519.XPub, error) {
	if accountXPub == nil {
		return nil, fmt.Errorf("icarus: nil account xpub")
	}
	if role != RoleExternal && role != RoleChange {
		return nil, fmt.Errorf("icarus: unsupported role %d (want 0 or 1)", role)
	}
	if bip32ed25519.IsHardened(role) || bip32ed25519.IsHardened(index) {
		return nil, fmt.Errorf("icarus: hardened soft-path index forbidden")
	}
	rolePub, err := accountXPub.Derive(role)
	if err != nil {
		return nil, fmt.Errorf("icarus: soft derive role: %w", err)
	}
	child, err := rolePub.Derive(index)
	if err != nil {
		return nil, fmt.Errorf("icarus: soft derive index: %w", err)
	}
	return child, nil
}

// DerivePaymentFromRoot derives a full CIP-1852 payment path from the Icarus root XPrv.
func DerivePaymentFromRoot(root *bip32ed25519.XPrv, account, role, index uint32) (*bip32ed25519.XPrv, error) {
	if root == nil {
		return nil, fmt.Errorf("icarus: nil root")
	}
	if role != RoleExternal && role != RoleChange {
		return nil, fmt.Errorf("icarus: unsupported role %d (want 0 or 1)", role)
	}
	child, err := root.DerivePath(PaymentPath(account, role, index))
	if err != nil {
		return nil, fmt.Errorf("icarus: root path derive: %w", err)
	}
	return child, nil
}

// PaymentPubFromXPrv returns the 32-byte Ed25519 payment public key.
func PaymentPubFromXPrv(child *bip32ed25519.XPrv) (ed25519.PublicKey, error) {
	if child == nil {
		return nil, fmt.Errorf("icarus: nil child")
	}
	pub, err := child.PublicKey()
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(append([]byte(nil), pub[:]...)), nil
}

// PaymentPubFromXPub returns the 32-byte Ed25519 payment public key.
func PaymentPubFromXPub(child *bip32ed25519.XPub) (ed25519.PublicKey, error) {
	if child == nil {
		return nil, fmt.Errorf("icarus: nil child xpub")
	}
	pub := child.PublicKey()
	return ed25519.PublicKey(append([]byte(nil), pub[:]...)), nil
}

// EnterpriseAddress encodes a payment pub as Shelley Enterprise bech32.
func EnterpriseAddress(pub ed25519.PublicKey, net Network) (string, error) {
	if net.ProtocolMagic == ForbiddenProtocolMagicOldTestnet {
		return "", fmt.Errorf("icarus: forbidden old testnet protocol_magic %d", ForbiddenProtocolMagicOldTestnet)
	}
	if net.Testnet && net.ProtocolMagic != Preprod.ProtocolMagic {
		return "", fmt.Errorf("icarus: testnet protocol_magic must be %d (preprod)", Preprod.ProtocolMagic)
	}
	return EnterpriseAddressFromPaymentPub(pub, net.Testnet)
}

// ParseAbsolutePaymentPath parses m/1852'/1815'/{account}'/{role}/{index}.
func ParseAbsolutePaymentPath(path string) (account, role, index uint32, err error) {
	path = strings.TrimSpace(path)
	if path == "" || !strings.HasPrefix(path, "m/") {
		return 0, 0, 0, fmt.Errorf("icarus: rejected path %q", path)
	}
	indexes, err := bip32ed25519.ParseAbsolutePath(path)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("icarus: path: %w", err)
	}
	if len(indexes) != 5 {
		return 0, 0, 0, fmt.Errorf("icarus: want 5 path segments, got %d", len(indexes))
	}
	purpose := indexes[0] ^ bip32ed25519.HardenedOffset
	coin := indexes[1] ^ bip32ed25519.HardenedOffset
	account = indexes[2] ^ bip32ed25519.HardenedOffset
	role = indexes[3]
	index = indexes[4]
	if !bip32ed25519.IsHardened(indexes[0]) || !bip32ed25519.IsHardened(indexes[1]) || !bip32ed25519.IsHardened(indexes[2]) {
		return 0, 0, 0, fmt.Errorf("icarus: purpose/coin/account must be hardened")
	}
	if bip32ed25519.IsHardened(role) || bip32ed25519.IsHardened(index) {
		return 0, 0, 0, fmt.Errorf("icarus: role/index must be soft")
	}
	if purpose != PurposeCIP1852 || coin != CoinTypeADA {
		return 0, 0, 0, fmt.Errorf("icarus: want purpose %d coin %d", PurposeCIP1852, CoinTypeADA)
	}
	if role != RoleExternal && role != RoleChange {
		return 0, 0, 0, fmt.Errorf("icarus: unsupported role %d", role)
	}
	return account, role, index, nil
}

// HexEncode is a small helper for tests/vectors (public material only).
func HexEncode(b []byte) string { return hex.EncodeToString(b) }

// ZeroBytes overwrites a buffer; use for ephemeral XPrv copies outside golden fixtures.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
