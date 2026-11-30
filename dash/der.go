package dash

import (
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

func parseDERSignature(der []byte) (*ecdsa.Signature, error) {
	return ecdsa.ParseDERSignature(der)
}
