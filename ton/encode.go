package ton

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/tlb"
	"github.com/xssnick/tonutils-go/ton/wallet"
	"github.com/xssnick/tonutils-go/tvm/cell"
)

// ValidatePlan checks TransferPlan fields offline and binds from_address to pubkey.
func ValidatePlan(plan TransferPlan) error {
	if err := validateNetworkGlobalID(plan.NetworkGlobalID); err != nil {
		return err
	}
	from := NormalizeAddress(plan.FromAddress)
	to := NormalizeAddress(plan.ToAddress)
	if from == "" {
		return fmt.Errorf("ton: invalid from_address")
	}
	if to == "" {
		return fmt.Errorf("ton: invalid to_address")
	}
	if from != strings.TrimSpace(plan.FromAddress) {
		return fmt.Errorf("ton: from_address must be normalized raw workchain:hex")
	}
	if to != strings.TrimSpace(plan.ToAddress) {
		return fmt.Errorf("ton: to_address must be normalized raw workchain:hex")
	}
	if from == to {
		return fmt.Errorf("ton: from and to must differ")
	}
	fromAddr, err := address.ParseRawAddr(from)
	if err != nil {
		return fmt.Errorf("ton: from parse: %w", err)
	}
	if fromAddr.Workchain() != int32(WorkchainBase) {
		return fmt.Errorf("ton: unsupported workchain %d", fromAddr.Workchain())
	}
	toAddr, err := address.ParseRawAddr(to)
	if err != nil {
		return fmt.Errorf("ton: to parse: %w", err)
	}
	if toAddr.Workchain() != int32(WorkchainBase) {
		return fmt.Errorf("ton: unsupported workchain %d", toAddr.Workchain())
	}
	if plan.AmountNanoTON == 0 {
		return fmt.Errorf("ton: amount_nanoton must be > 0")
	}
	if plan.ValidUntil == 0 {
		return fmt.Errorf("ton: valid_until must be > 0")
	}
	sendMode := plan.SendMode
	if sendMode == 0 {
		return fmt.Errorf("ton: send_mode must be non-zero")
	}
	comment := strings.TrimSpace(plan.Comment)
	if comment == "" {
		return fmt.Errorf("ton: memo/comment required for shared_memo")
	}
	if strings.ContainsRune(plan.Comment, 0) {
		return fmt.Errorf("ton: comment must not contain NUL")
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return err
	}
	derived, err := AddressFromPubKey(pub, plan.NetworkGlobalID)
	if err != nil {
		return err
	}
	if derived != from {
		return fmt.Errorf("ton: signing_pub_key does not match from_address")
	}
	return nil
}

type builtTransfer struct {
	payloadBuilder *cell.Builder // unsigned payload (without signature)
	toSign         *cell.Cell    // EndCell of payload — hash is signed
	bodyHash       []byte
	fromAddr       *address.Address
	toAddr         *address.Address
	pub            ed25519.PublicKey
	stateInit      *tlb.StateInit
}

func buildTransfer(plan TransferPlan) (*builtTransfer, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	pub, err := parseSigningPubKey(plan.SigningPubKeyHex)
	if err != nil {
		return nil, err
	}
	toAddr, err := address.ParseRawAddr(strings.TrimSpace(plan.ToAddress))
	if err != nil {
		return nil, fmt.Errorf("ton: to parse: %w", err)
	}
	fromAddr, err := address.ParseRawAddr(strings.TrimSpace(plan.FromAddress))
	if err != nil {
		return nil, fmt.Errorf("ton: from parse: %w", err)
	}

	var body *cell.Cell
	if comment := strings.TrimSpace(plan.Comment); comment != "" {
		body, err = wallet.CreateCommentCell(comment)
		if err != nil {
			return nil, fmt.Errorf("ton: comment cell: %w", err)
		}
	}
	msg := &wallet.Message{
		Mode: plan.SendMode,
		InternalMessage: &tlb.InternalMessage{
			IHRDisabled: true,
			Bounce:      plan.Bounce,
			DstAddr:     toAddr,
			Amount:      tlb.FromNanoTON(new(big.Int).SetUint64(plan.AmountNanoTON)),
			Body:        body,
		},
	}
	actions, err := wallet.PackV5OutActions([]*wallet.Message{msg})
	if err != nil {
		return nil, fmt.Errorf("ton: pack actions: %w", err)
	}

	walletID := wallet.V5R1ID{
		NetworkGlobalID: plan.NetworkGlobalID,
		WorkChain:       WorkchainBase,
		SubwalletNumber: uint16(SubwalletNumber),
		WalletVersion:   0,
	}.Serialized()

	payload := cell.BeginCell().
		MustStoreUInt(0x7369676e, 32).
		MustStoreUInt(uint64(walletID), 32).
		MustStoreUInt(uint64(plan.ValidUntil), 32).
		MustStoreUInt(uint64(plan.Seqno), 32).
		MustStoreBuilder(actions)
	toSign := payload.EndCell()

	var stateInit *tlb.StateInit
	if plan.IncludeStateInit {
		cfg := wallet.ConfigV5R1Final{
			NetworkGlobalID: plan.NetworkGlobalID,
			Workchain:       WorkchainBase,
		}
		stateInit, err = wallet.GetStateInit(ed25519.PublicKey(pub), cfg, SubwalletNumber)
		if err != nil {
			return nil, fmt.Errorf("ton: state init: %w", err)
		}
	}

	return &builtTransfer{
		payloadBuilder: payload,
		toSign:         toSign,
		bodyHash:       toSign.Hash(),
		fromAddr:       fromAddr,
		toAddr:         toAddr,
		pub:            ed25519.PublicKey(pub),
		stateInit:      stateInit,
	}, nil
}

func assembleBOC(built *builtTransfer, sig []byte) ([]byte, error) {
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("ton: signature len %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(built.pub, built.bodyHash, sig) {
		return nil, fmt.Errorf("ton: ed25519 verify failed for wallet pubkey")
	}
	extBody := cell.BeginCell().MustStoreBuilder(built.payloadBuilder).MustStoreSlice(sig, 512).EndCell()
	ext := &tlb.ExternalMessage{
		DstAddr:   built.fromAddr,
		StateInit: built.stateInit,
		Body:      extBody,
	}
	extCell, err := tlb.ToCell(ext)
	if err != nil {
		return nil, fmt.Errorf("ton: external cell: %w", err)
	}
	return extCell.ToBOC(), nil
}

// EncodeBOCBase64 encodes a BOC for toncenter sendBoc.
func EncodeBOCBase64(boc []byte) string {
	return base64.StdEncoding.EncodeToString(boc)
}

// DecodeBOCBase64 decodes a base64 BOC.
func DecodeBOCBase64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("ton: decode boc: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("ton: empty boc")
	}
	return raw, nil
}

// extractSignatureFromBOC parses an external-message BOC and returns the trailing 64-byte sig.
func extractSignatureFromBOC(boc []byte) ([]byte, error) {
	cells, err := cell.FromBOCMultiRoot(boc)
	if err != nil {
		// single-root fallback
		c, err2 := cell.FromBOC(boc)
		if err2 != nil {
			return nil, fmt.Errorf("ton: parse boc: %w", err)
		}
		cells = []*cell.Cell{c}
	}
	if len(cells) == 0 {
		return nil, fmt.Errorf("ton: empty boc roots")
	}
	var ext tlb.ExternalMessage
	if err := tlb.LoadFromCell(&ext, cells[0].BeginParse()); err != nil {
		return nil, fmt.Errorf("ton: decode external message: %w", err)
	}
	if ext.Body == nil {
		return nil, fmt.Errorf("ton: external message missing body")
	}
	// Body layout: unsigned payload bits + 512-bit signature at the end.
	sl := ext.Body.BeginParse()
	bits := sl.BitsLeft()
	if bits < 512 {
		return nil, fmt.Errorf("ton: body bits %d < 512", bits)
	}
	// Skip to the last 512 bits.
	skip := bits - 512
	if skip > 0 {
		if _, err := sl.LoadSlice(skip); err != nil {
			return nil, fmt.Errorf("ton: skip body payload: %w", err)
		}
	}
	sig, err := sl.LoadSlice(512)
	if err != nil {
		return nil, fmt.Errorf("ton: load signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("ton: signature slice len %d", len(sig))
	}
	return sig, nil
}
