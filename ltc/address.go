package ltc

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// Litecoin network params reuse btcsuite's wire/script machinery with Litecoin
// bech32 HRPs (ltc / tltc / rltc). BIP-143 P2WPKH sighashes are identical.
// Net magics must be unique vs Bitcoin so chaincfg.Register succeeds and
// btcutil.DecodeAddress recognizes the HRPs via IsBech32SegwitPrefix.
var (
	mainNetParams = func() chaincfg.Params {
		p := chaincfg.MainNetParams
		p.Name = "ltc-mainnet"
		p.Net = wire.BitcoinNet(0xdbb6c0fb) // Litecoin mainnet pchMessageStart
		p.PubKeyHashAddrID = 0x30
		p.ScriptHashAddrID = 0x32
		p.Bech32HRPSegwit = "ltc"
		p.HDPrivateKeyID = [4]byte{0x01, 0x9d, 0x9c, 0xfe} // Ltpv
		p.HDPublicKeyID = [4]byte{0x01, 0x9d, 0xa4, 0x62}  // Ltub
		return p
	}()
	testNetParams = func() chaincfg.Params {
		p := chaincfg.TestNet3Params
		p.Name = "ltc-testnet"
		p.Net = wire.BitcoinNet(0xf1c8d2fd) // Litecoin testnet4
		p.PubKeyHashAddrID = 0x6f
		p.ScriptHashAddrID = 0xc4
		p.Bech32HRPSegwit = "tltc"
		p.HDPrivateKeyID = [4]byte{0x04, 0x36, 0xef, 0x7d} // ttpv-ish unique
		p.HDPublicKeyID = [4]byte{0x04, 0x36, 0xf6, 0xe1}
		return p
	}()
	regNetParams = func() chaincfg.Params {
		p := chaincfg.RegressionNetParams
		p.Name = "ltc-regtest"
		// Distinct from Bitcoin regtest (0xdab5bffa) so Register does not collide.
		p.Net = wire.BitcoinNet(0xdab5bffb)
		p.PubKeyHashAddrID = 0x6f
		p.ScriptHashAddrID = 0xc4
		p.Bech32HRPSegwit = "rltc"
		p.HDPrivateKeyID = [4]byte{0x04, 0x35, 0x83, 0x95}
		p.HDPublicKeyID = [4]byte{0x04, 0x35, 0x87, 0xd0}
		return p
	}()
)

func init() {
	for _, p := range []*chaincfg.Params{&mainNetParams, &testNetParams, &regNetParams} {
		if err := chaincfg.Register(p); err != nil {
			panic("ltc: register network " + p.Name + ": " + err.Error())
		}
	}
}

func netParams(network string) (*chaincfg.Params, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case NetworkMainnet, "litecoin", "ltc":
		return &mainNetParams, nil
	case NetworkTestnet, "litecoin_testnet", "ltc_testnet":
		return &testNetParams, nil
	case NetworkRegtest, "litecoin_regtest", "ltc_regtest":
		return &regNetParams, nil
	default:
		return nil, fmt.Errorf("ltc: unsupported network %q", network)
	}
}

// P2WPKHAddress encodes a compressed secp256k1 public key as a bech32 P2WPKH
// address for the given network (ltc1 / tltc1 / rltc1).
func P2WPKHAddress(compressedPubKey []byte, network string) (string, error) {
	if len(compressedPubKey) != 33 {
		return "", fmt.Errorf("ltc: compressed pubkey must be 33 bytes")
	}
	params, err := netParams(network)
	if err != nil {
		return "", err
	}
	pub, err := btcec.ParsePubKey(compressedPubKey)
	if err != nil {
		return "", fmt.Errorf("ltc: parse pubkey: %w", err)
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
		return nil, fmt.Errorf("ltc: pubkey must be 33 or 65 bytes, got %d", len(raw))
	}
}

func decodeCompressedPubHex(hexStr string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		return nil, fmt.Errorf("ltc: pubkey hex: %w", err)
	}
	return compressPubKey(raw)
}

func decodeP2WPKH(addrStr string, params *chaincfg.Params) (btcutil.Address, []byte, error) {
	addr, err := btcutil.DecodeAddress(strings.TrimSpace(addrStr), params)
	if err != nil {
		return nil, nil, fmt.Errorf("ltc: decode address: %w", err)
	}
	wit, ok := addr.(*btcutil.AddressWitnessPubKeyHash)
	if !ok {
		return nil, nil, fmt.Errorf("ltc: address is not p2wpkh")
	}
	if !addr.IsForNet(params) {
		return nil, nil, fmt.Errorf("ltc: address network mismatch")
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
