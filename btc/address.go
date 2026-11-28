package btc

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

func netParams(network string) (*chaincfg.Params, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkMainnet, "bitcoin", "btc":
		return &chaincfg.MainNetParams, nil
	case NetworkTestnet, "bitcoin_testnet", "btc_testnet":
		return &chaincfg.TestNet3Params, nil
	case NetworkRegtest, "bitcoin_regtest", "btc_regtest":
		return &chaincfg.RegressionNetParams, nil
	default:
		return nil, fmt.Errorf("btc: unsupported network %q", network)
	}
}

// P2WPKHAddress encodes a compressed secp256k1 public key as a bech32 P2WPKH
// address for the given network (bc1 / tb1 / bcrt1).
func P2WPKHAddress(compressedPubKey []byte, network string) (string, error) {
	if len(compressedPubKey) != 33 {
		return "", fmt.Errorf("btc: compressed pubkey must be 33 bytes")
	}
	params, err := netParams(network)
	if err != nil {
		return "", err
	}
	pub, err := btcec.ParsePubKey(compressedPubKey)
	if err != nil {
		return "", fmt.Errorf("btc: parse pubkey: %w", err)
	}
	addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(pub.SerializeCompressed()), params)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

// P2WPKHAddressFromUncompressed derives the compressed form then encodes P2WPKH.
func P2WPKHAddressFromUncompressed(uncompressed []byte, network string) (string, error) {
	comp, err := compressPubKey(uncompressed)
	if err != nil {
		return "", err
	}
	return P2WPKHAddress(comp, network)
}

func compressPubKey(raw []byte) ([]byte, error) {
	switch len(raw) {
	case 33:
		if _, err := btcec.ParsePubKey(raw); err != nil {
			return nil, err
		}
		return append([]byte(nil), raw...), nil
	case 65:
		pub, err := btcec.ParsePubKey(raw)
		if err != nil {
			return nil, err
		}
		return pub.SerializeCompressed(), nil
	default:
		return nil, fmt.Errorf("btc: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}

func decodeCompressedPubHex(hexStr string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, fmt.Errorf("btc: pubkey hex: %w", err)
	}
	return compressPubKey(raw)
}

func decodeP2WPKH(addrStr string, params *chaincfg.Params) (btcutil.Address, []byte, error) {
	addr, err := btcutil.DecodeAddress(strings.TrimSpace(addrStr), params)
	if err != nil {
		return nil, nil, fmt.Errorf("btc: decode address: %w", err)
	}
	wit, ok := addr.(*btcutil.AddressWitnessPubKeyHash)
	if !ok {
		return nil, nil, fmt.Errorf("btc: address is not p2wpkh")
	}
	if !addr.IsForNet(params) {
		return nil, nil, fmt.Errorf("btc: address network mismatch")
	}
	return addr, wit.WitnessProgram(), nil
}

func payToAddrScript(addrStr string, params *chaincfg.Params) ([]byte, error) {
	addr, _, err := decodeP2WPKH(addrStr, params)
	if err != nil {
		return nil, err
	}
	return txscript.PayToAddrScript(addr)
}
