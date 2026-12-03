package nodewire

import (
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// ErrReshareParams is a deterministic rejection of reshare control parameters
// (from/to epoch, kind, roster, binding digest).
var ErrReshareParams = fmt.Errorf("reshare params")

// ValidateReshareRequest checks Host→node reshare Prepare/Coordinate fields.
// Kind must be reshare (or empty before CollectReshare sets it); Epoch is
// to_epoch and must equal FromEpoch+1; Digest is the 32-byte Prepare binding;
// roster must be non-empty and threshold ≥ 2.
func ValidateReshareRequest(req Request) error {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "" && kind != string(protocol.AttemptReshare) {
		return fmt.Errorf("%w: kind must be reshare", ErrReshareParams)
	}
	if err := validateReshareEpochs(req); err != nil {
		return fmt.Errorf("%w: %v", ErrReshareParams, err)
	}
	if len(req.Digest) != 32 {
		return fmt.Errorf("%w: Digest must be 32-byte binding", ErrReshareParams)
	}
	if req.Threshold < 2 {
		return fmt.Errorf("%w: threshold must be ≥2", ErrReshareParams)
	}
	if len(req.Members) == 0 {
		return fmt.Errorf("%w: members required", ErrReshareParams)
	}
	if len(req.Signers) == 0 {
		return fmt.Errorf("%w: signers required", ErrReshareParams)
	}
	return nil
}

// NewResharePrepareRequest builds a reshare Prepare control body.
// fromEpoch is N; toEpoch must be N+1. Digest is the Host Prepare binding.
// Callers must not put MPC share plaintext on the request.
func NewResharePrepareRequest(
	tenant, environment, wallet, operation, attempt string,
	fromEpoch, toEpoch uint64,
	threshold int,
	members []string,
	digest []byte,
	routes map[string]string,
	algorithm string,
) (Request, error) {
	req := Request{
		Action:      "prepare",
		Tenant:      strings.TrimSpace(tenant),
		Environment: strings.TrimSpace(environment),
		Wallet:      strings.TrimSpace(wallet),
		Operation:   strings.TrimSpace(operation),
		Attempt:     strings.TrimSpace(attempt),
		Kind:        string(protocol.AttemptReshare),
		Epoch:       toEpoch,
		FromEpoch:   fromEpoch,
		Threshold:   threshold,
		Members:     append([]string(nil), members...),
		Signers:     append([]string(nil), members...),
		Digest:      append([]byte(nil), digest...),
		Routes:      copyStringMap(routes),
		Algorithm:   strings.TrimSpace(algorithm),
	}
	if err := ValidateReshareRequest(req); err != nil {
		return Request{}, err
	}
	if err := ValidateDKGRoster(req.Members, req.Signers); err != nil {
		return Request{}, err
	}
	return req, nil
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
