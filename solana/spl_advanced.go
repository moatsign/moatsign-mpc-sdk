package solana

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"github.com/gagliardetto/solana-go"
	associatedtokenaccount "github.com/gagliardetto/solana-go/programs/associated-token-account"
	"github.com/gagliardetto/solana-go/programs/token"
)

// Plan kinds for SPL advanced ops (strictly distinct from PlanKindSPLTransfer).
// Schema names: solana_spl_withdrawal_v1 / solana_ata_create_v1 / solana_ata_close_v1.
const (
	PlanKindSPLWithdrawal = "spl_withdrawal"
	PlanKindATACreate     = "ata_create"
	PlanKindATAClose      = "ata_close"
)

// SchemaName* are stable plan schema names used in docs and pin summaries.
const (
	SchemaNameSPLWithdrawal = "solana_spl_withdrawal_v1"
	SchemaNameATACreate     = "solana_ata_create_v1"
	SchemaNameATAClose      = "solana_ata_close_v1"
)

// SPLWithdrawalPlan freezes CreateIdempotent + Token TransferChecked in one message
// (schema solana_spl_withdrawal_v1). Destination ATA need not exist on-chain;
// it must still equal the derived ATA for DestinationOwner+Mint.
//
// CuLimit / CuPriceMicroLamports are required for platform wire parity
// (SetComputeUnitLimit + SetComputeUnitPrice precede create+transfer).
type SPLWithdrawalPlan struct {
	Network              string `json:"network,omitempty"`
	PlanKind             string `json:"planKind"`
	RecentBlockhash      string `json:"recentBlockhash"`
	FeePayerPubKey       string `json:"feePayerPubKey"`
	SourceATA            string `json:"sourceAta"`
	DestinationATA       string `json:"destinationAta"`
	DestinationOwner     string `json:"destinationOwner"`
	Mint                 string `json:"mint"`
	Amount               uint64 `json:"amount"`
	Decimals             uint8  `json:"decimals"`
	CuLimit              uint64 `json:"cuLimit,omitempty"`
	CuPriceMicroLamports uint64 `json:"cuPriceMicroLamports,omitempty"`
}

// PreparedSPLWithdrawal is Prepare result for SPL withdrawal.
type PreparedSPLWithdrawal struct {
	Inputs           []SigningInput
	FeePayer         string
	SourceATA        string
	DestinationATA   string
	DestinationOwner string
	Mint             string
	Amount           uint64
	Decimals         uint8
	InstructionCount int
}

// ATACreatePlan freezes Associated Token Account CreateIdempotent
// (schema solana_ata_create_v1). Owner is a derivation seed, not a signer.
type ATACreatePlan struct {
	Network         string `json:"network,omitempty"`
	PlanKind        string `json:"planKind"`
	RecentBlockhash string `json:"recentBlockhash"`
	FeePayerPubKey  string `json:"feePayerPubKey"`
	Owner           string `json:"owner"`
	Mint            string `json:"mint"`
	ATA             string `json:"ata"`
	// RentLamports is an offline rent estimate for Accept-time TransferFacts
	// Used as Accept-time rent fact input. Not encoded in the CreateIdempotent wire message.
	RentLamports string `json:"rentLamports,omitempty"`
	// MaxFeeLamports is an optional fee bound for facts (not on wire).
	MaxFeeLamports string `json:"maxFeeLamports,omitempty"`
}

// PreparedATACreate is Prepare result for ATA create.
type PreparedATACreate struct {
	Inputs   []SigningInput
	FeePayer string
	Owner    string
	Mint     string
	ATA      string
}

// ATAClosePlan freezes Token CloseAccount for an owner ATA
// (schema solana_ata_close_v1). FeePayer must equal Owner.
type ATAClosePlan struct {
	Network         string `json:"network,omitempty"`
	PlanKind        string `json:"planKind"`
	RecentBlockhash string `json:"recentBlockhash"`
	FeePayerPubKey  string `json:"feePayerPubKey"`
	Owner           string `json:"owner"`
	Destination     string `json:"destination"`
	ATA             string `json:"ata"`
	Mint            string `json:"mint"`
}

// PreparedATAClose is Prepare result for ATA close.
type PreparedATAClose struct {
	Inputs      []SigningInput
	FeePayer    string
	Owner       string
	Destination string
	ATA         string
	Mint        string
}

// --- SPL withdrawal ---

// PrepareSPLWithdrawal builds the platform-aligned CreateIdempotent + TransferChecked
// message (with compute-budget ixs). Destination ATA need not exist on-chain.
func PrepareSPLWithdrawal(plan SPLWithdrawalPlan) (PreparedSPLWithdrawal, error) {
	msgBytes, feePayer, ixCount, err := buildSPLWithdrawal(plan)
	if err != nil {
		return PreparedSPLWithdrawal{}, err
	}
	return PreparedSPLWithdrawal{
		Inputs: []SigningInput{{
			InputID:        "0",
			Payload:        msgBytes,
			ExpectedSender: feePayer.String(),
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		FeePayer:         feePayer.String(),
		SourceATA:        strings.TrimSpace(plan.SourceATA),
		DestinationATA:   strings.TrimSpace(plan.DestinationATA),
		DestinationOwner: strings.TrimSpace(plan.DestinationOwner),
		Mint:             strings.TrimSpace(plan.Mint),
		Amount:           plan.Amount,
		Decimals:         plan.Decimals,
		InstructionCount: ixCount,
	}, nil
}

// AssembleSPLWithdrawal attaches one Ed25519 signature and returns wire tx bytes.
func AssembleSPLWithdrawal(plan SPLWithdrawalPlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareSPLWithdrawal(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("solana spl_withdrawal: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("solana spl_withdrawal: signature inputID mismatch")
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("solana spl_withdrawal: signature len %d", len(sig))
	}
	msgBytes, feePayer, _, err := buildSPLWithdrawal(plan)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(feePayer[:], msgBytes, sig) {
		return nil, errors.New("solana spl_withdrawal: ed25519 verify failed for fee payer")
	}
	// Single-sig legacy wire: compact-u16(1) + sig + message.
	out := make([]byte, 0, 1+ed25519.SignatureSize+len(msgBytes))
	out = append(out, 1)
	out = append(out, sig...)
	out = append(out, msgBytes...)
	return out, nil
}

// VerifySignedSPLWithdrawal checks signature and frozen withdrawal plan fields.
func VerifySignedSPLWithdrawal(rawTx []byte, plan SPLWithdrawalPlan) error {
	if len(rawTx) == 0 {
		return errors.New("solana spl_withdrawal: empty raw transaction")
	}
	prepared, err := PrepareSPLWithdrawal(plan)
	if err != nil {
		return err
	}
	msg := prepared.Inputs[0].Payload
	const messageOffset = 1 + ed25519.SignatureSize
	if len(rawTx) != messageOffset+len(msg) || rawTx[0] != 1 {
		return errors.New("solana spl_withdrawal: wire length or signature count mismatch")
	}
	if string(rawTx[messageOffset:]) != string(msg) {
		return errors.New("solana spl_withdrawal: message bytes diverge from Prepare")
	}
	feePayer, err := solana.PublicKeyFromBase58(prepared.FeePayer)
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: fee payer: %w", err)
	}
	if !ed25519.Verify(feePayer[:], msg, rawTx[1:messageOffset]) {
		return errors.New("solana spl_withdrawal: signature rejected")
	}
	if prepared.InstructionCount < 2 {
		return errors.New("solana spl_withdrawal: expected create+transfer instructions")
	}
	return nil
}

func validateSPLWithdrawalPlan(plan SPLWithdrawalPlan) error {
	if strings.TrimSpace(plan.PlanKind) != PlanKindSPLWithdrawal {
		return fmt.Errorf("solana spl_withdrawal: planKind must be %q", PlanKindSPLWithdrawal)
	}
	if plan.Amount == 0 {
		return errors.New("solana spl_withdrawal: amount must be > 0")
	}
	feePayer, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: fee payer: %w", err)
	}
	mint, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: mint: %w", err)
	}
	destOwner, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.DestinationOwner))
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: destination owner: %w", err)
	}
	if destOwner.Equals(feePayer) {
		return errors.New("solana spl_withdrawal: destination owner must differ from fee payer")
	}
	srcWant, _, err := solana.FindAssociatedTokenAddress(feePayer, mint)
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: derive source ATA: %w", err)
	}
	if srcWant.String() != strings.TrimSpace(plan.SourceATA) {
		return fmt.Errorf("solana spl_withdrawal: sourceAta is not fee_payer ATA for mint")
	}
	dstWant, _, err := solana.FindAssociatedTokenAddress(destOwner, mint)
	if err != nil {
		return fmt.Errorf("solana spl_withdrawal: derive dest ATA: %w", err)
	}
	if dstWant.String() != strings.TrimSpace(plan.DestinationATA) {
		return fmt.Errorf("solana spl_withdrawal: destinationAta is not destination_owner ATA for mint")
	}
	if _, err := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash)); err != nil {
		return fmt.Errorf("solana spl_withdrawal: blockhash: %w", err)
	}
	return nil
}

// buildSPLWithdrawal encodes the platform TypedSPLWithdrawalPlanV1 legacy message:
// keys[fee, source, dest, destOwner, mint, system, token, ata, computeBudget],
// readonlyUnsigned=6, CU limit+price, CreateIdempotent, TransferChecked.
func buildSPLWithdrawal(plan SPLWithdrawalPlan) ([]byte, solana.PublicKey, int, error) {
	if err := validateSPLWithdrawalPlan(plan); err != nil {
		return nil, solana.PublicKey{}, 0, err
	}
	cuLimit := plan.CuLimit
	cuPrice := plan.CuPriceMicroLamports
	if cuLimit == 0 {
		cuLimit = 200000
	}
	feePayer, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	source, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.SourceATA))
	dest, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.DestinationATA))
	destOwner, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.DestinationOwner))
	mint, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	blockhash, _ := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash))
	systemProg := solana.SystemProgramID
	tokenProg := solana.TokenProgramID
	ataProg := solana.SPLAssociatedTokenAccountProgramID
	budgetProg := solana.MustPublicKeyFromBase58("ComputeBudget111111111111111111111111111111")

	keys := []solana.PublicKey{feePayer, source, dest, destOwner, mint, systemProg, tokenProg, ataProg, budgetProg}
	seen := map[solana.PublicKey]bool{}
	for i, k := range keys {
		if seen[k] {
			return nil, solana.PublicKey{}, 0, fmt.Errorf("solana spl_withdrawal: repeated account at index %d", i)
		}
		seen[k] = true
	}

	type ix struct {
		programIndex uint8
		accounts     []byte
		data         []byte
	}
	amountLE := make([]byte, 8)
	for i := 0; i < 8; i++ {
		amountLE[i] = byte(plan.Amount >> (8 * i))
	}
	cuLimitLE := make([]byte, 4)
	for i := 0; i < 4; i++ {
		cuLimitLE[i] = byte(cuLimit >> (8 * i))
	}
	cuPriceLE := make([]byte, 8)
	for i := 0; i < 8; i++ {
		cuPriceLE[i] = byte(cuPrice >> (8 * i))
	}
	instructions := []ix{
		{programIndex: 8, data: append([]byte{2}, cuLimitLE...)},
		{programIndex: 8, data: append([]byte{3}, cuPriceLE...)},
		{programIndex: 7, accounts: []byte{0, 2, 3, 4, 5, 6}, data: []byte{1}}, // CreateIdempotent
		{programIndex: 6, accounts: []byte{1, 4, 2, 0}, data: append(append([]byte{12}, amountLE...), plan.Decimals)},
	}

	// Legacy message header: 1 required sig, 0 readonly signed, 6 readonly unsigned.
	out := []byte{1, 0, 6}
	out = appendCompactU16(out, len(keys))
	for _, k := range keys {
		out = append(out, k[:]...)
	}
	out = append(out, blockhash[:]...)
	out = appendCompactU16(out, len(instructions))
	for _, i := range instructions {
		out = append(out, i.programIndex)
		out = appendCompactU16(out, len(i.accounts))
		out = append(out, i.accounts...)
		out = appendCompactU16(out, len(i.data))
		out = append(out, i.data...)
	}
	return out, feePayer, len(instructions), nil
}

func appendCompactU16(dst []byte, n int) []byte {
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n == 0 {
			return append(dst, b)
		}
		dst = append(dst, b|0x80)
	}
}

// --- ATA create ---

// PrepareATACreate builds CreateIdempotent message.
func PrepareATACreate(plan ATACreatePlan) (PreparedATACreate, error) {
	tx, msgBytes, feePayer, err := buildATACreate(plan)
	if err != nil {
		return PreparedATACreate{}, err
	}
	_ = tx
	return PreparedATACreate{
		Inputs: []SigningInput{{
			InputID:        "0",
			Payload:        msgBytes,
			ExpectedSender: feePayer.String(),
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		FeePayer: feePayer.String(),
		Owner:    strings.TrimSpace(plan.Owner),
		Mint:     strings.TrimSpace(plan.Mint),
		ATA:      strings.TrimSpace(plan.ATA),
	}, nil
}

// AssembleATACreate attaches one Ed25519 signature and returns wire tx bytes.
func AssembleATACreate(plan ATACreatePlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareATACreate(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("solana ata_create: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("solana ata_create: signature inputID mismatch")
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("solana ata_create: signature len %d", len(sig))
	}
	tx, msgBytes, feePayer, err := buildATACreate(plan)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(feePayer[:], msgBytes, sig) {
		return nil, errors.New("solana ata_create: ed25519 verify failed for fee payer")
	}
	var sigArr solana.Signature
	copy(sigArr[:], sig)
	tx.Signatures = []solana.Signature{sigArr}
	return tx.MarshalBinary()
}

// VerifySignedATACreate checks signature and frozen ATA-create plan fields.
func VerifySignedATACreate(rawTx []byte, plan ATACreatePlan) error {
	if len(rawTx) == 0 {
		return errors.New("solana ata_create: empty raw transaction")
	}
	prepared, err := PrepareATACreate(plan)
	if err != nil {
		return err
	}
	tx, err := solana.TransactionFromBytes(rawTx)
	if err != nil {
		return fmt.Errorf("solana ata_create: decode tx: %w", err)
	}
	if len(tx.Signatures) != 1 {
		return fmt.Errorf("solana ata_create: signature count %d, want 1", len(tx.Signatures))
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return fmt.Errorf("solana ata_create: marshal message: %w", err)
	}
	if string(msgBytes) != string(prepared.Inputs[0].Payload) {
		return errors.New("solana ata_create: message bytes diverge from Prepare")
	}
	feePayer := tx.Message.AccountKeys[0]
	if feePayer.String() != prepared.FeePayer {
		return fmt.Errorf("solana ata_create: fee payer %s, want %s", feePayer, prepared.FeePayer)
	}
	if !ed25519.Verify(feePayer[:], msgBytes, tx.Signatures[0][:]) {
		return errors.New("solana ata_create: signature rejected")
	}
	return nil
}

func validateATACreatePlan(plan ATACreatePlan) error {
	if strings.TrimSpace(plan.PlanKind) != PlanKindATACreate {
		return fmt.Errorf("solana ata_create: planKind must be %q", PlanKindATACreate)
	}
	feePayer, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	if err != nil {
		return fmt.Errorf("solana ata_create: fee payer: %w", err)
	}
	owner, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Owner))
	if err != nil {
		return fmt.Errorf("solana ata_create: owner: %w", err)
	}
	mint, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	if err != nil {
		return fmt.Errorf("solana ata_create: mint: %w", err)
	}
	if feePayer.Equals(owner) && feePayer.Equals(mint) {
		return errors.New("solana ata_create: accounts must differ")
	}
	want, _, err := solana.FindAssociatedTokenAddress(owner, mint)
	if err != nil {
		return fmt.Errorf("solana ata_create: derive ATA: %w", err)
	}
	if want.String() != strings.TrimSpace(plan.ATA) {
		return fmt.Errorf("solana ata_create: ata is not owner ATA for mint")
	}
	if feePayer.Equals(want) || owner.Equals(want) || mint.Equals(want) {
		return errors.New("solana ata_create: accounts fee_payer/owner/mint/ata must differ")
	}
	if _, err := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash)); err != nil {
		return fmt.Errorf("solana ata_create: blockhash: %w", err)
	}
	return nil
}

func buildATACreate(plan ATACreatePlan) (*solana.Transaction, []byte, solana.PublicKey, error) {
	if err := validateATACreatePlan(plan); err != nil {
		return nil, nil, solana.PublicKey{}, err
	}
	feePayer, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	owner, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Owner))
	mint, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	blockhash, _ := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash))

	ix := associatedtokenaccount.NewCreateIdempotentInstruction(feePayer, owner, mint).Build()
	tx, err := solana.NewTransaction(
		[]solana.Instruction{ix},
		blockhash,
		solana.TransactionPayer(feePayer),
	)
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana ata_create: new tx: %w", err)
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana ata_create: marshal message: %w", err)
	}
	return tx, msgBytes, feePayer, nil
}

// --- ATA close ---

// PrepareATAClose builds Token CloseAccount message.
func PrepareATAClose(plan ATAClosePlan) (PreparedATAClose, error) {
	tx, msgBytes, feePayer, err := buildATAClose(plan)
	if err != nil {
		return PreparedATAClose{}, err
	}
	_ = tx
	return PreparedATAClose{
		Inputs: []SigningInput{{
			InputID:        "0",
			Payload:        msgBytes,
			ExpectedSender: feePayer.String(),
			Scheme:         SchemeEd25519,
			PayloadKind:    PayloadMessage,
		}},
		FeePayer:    feePayer.String(),
		Owner:       strings.TrimSpace(plan.Owner),
		Destination: strings.TrimSpace(plan.Destination),
		ATA:         strings.TrimSpace(plan.ATA),
		Mint:        strings.TrimSpace(plan.Mint),
	}, nil
}

// AssembleATAClose attaches one Ed25519 signature and returns wire tx bytes.
func AssembleATAClose(plan ATAClosePlan, signatures []Signature) ([]byte, error) {
	prepared, err := PrepareATAClose(plan)
	if err != nil {
		return nil, err
	}
	if len(signatures) != 1 {
		return nil, fmt.Errorf("solana ata_close: signature count %d, want 1", len(signatures))
	}
	if signatures[0].InputID != prepared.Inputs[0].InputID {
		return nil, fmt.Errorf("solana ata_close: signature inputID mismatch")
	}
	sig := signatures[0].Sig
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("solana ata_close: signature len %d", len(sig))
	}
	tx, msgBytes, feePayer, err := buildATAClose(plan)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(feePayer[:], msgBytes, sig) {
		return nil, errors.New("solana ata_close: ed25519 verify failed for fee payer")
	}
	var sigArr solana.Signature
	copy(sigArr[:], sig)
	tx.Signatures = []solana.Signature{sigArr}
	return tx.MarshalBinary()
}

// VerifySignedATAClose checks signature and frozen ATA-close plan fields.
func VerifySignedATAClose(rawTx []byte, plan ATAClosePlan) error {
	if len(rawTx) == 0 {
		return errors.New("solana ata_close: empty raw transaction")
	}
	prepared, err := PrepareATAClose(plan)
	if err != nil {
		return err
	}
	tx, err := solana.TransactionFromBytes(rawTx)
	if err != nil {
		return fmt.Errorf("solana ata_close: decode tx: %w", err)
	}
	if len(tx.Signatures) != 1 {
		return fmt.Errorf("solana ata_close: signature count %d, want 1", len(tx.Signatures))
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return fmt.Errorf("solana ata_close: marshal message: %w", err)
	}
	if string(msgBytes) != string(prepared.Inputs[0].Payload) {
		return errors.New("solana ata_close: message bytes diverge from Prepare")
	}
	feePayer := tx.Message.AccountKeys[0]
	if feePayer.String() != prepared.FeePayer {
		return fmt.Errorf("solana ata_close: fee payer %s, want %s", feePayer, prepared.FeePayer)
	}
	if !ed25519.Verify(feePayer[:], msgBytes, tx.Signatures[0][:]) {
		return errors.New("solana ata_close: signature rejected")
	}
	return nil
}

func validateATAClosePlan(plan ATAClosePlan) error {
	if strings.TrimSpace(plan.PlanKind) != PlanKindATAClose {
		return fmt.Errorf("solana ata_close: planKind must be %q", PlanKindATAClose)
	}
	feePayer, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	if err != nil {
		return fmt.Errorf("solana ata_close: fee payer: %w", err)
	}
	owner, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Owner))
	if err != nil {
		return fmt.Errorf("solana ata_close: owner: %w", err)
	}
	if !feePayer.Equals(owner) || strings.TrimSpace(plan.FeePayerPubKey) != strings.TrimSpace(plan.Owner) {
		return errors.New("solana ata_close: fee_payer must equal owner")
	}
	destination, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Destination))
	if err != nil {
		return fmt.Errorf("solana ata_close: destination: %w", err)
	}
	mint, err := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Mint))
	if err != nil {
		return fmt.Errorf("solana ata_close: mint: %w", err)
	}
	want, _, err := solana.FindAssociatedTokenAddress(owner, mint)
	if err != nil {
		return fmt.Errorf("solana ata_close: derive ATA: %w", err)
	}
	if want.String() != strings.TrimSpace(plan.ATA) {
		return fmt.Errorf("solana ata_close: ata is not owner ATA for mint")
	}
	if feePayer.Equals(destination) || feePayer.Equals(want) || destination.Equals(want) || mint.Equals(want) || mint.Equals(feePayer) || mint.Equals(destination) {
		return errors.New("solana ata_close: accounts fee_payer/ata/destination/mint must differ")
	}
	if _, err := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash)); err != nil {
		return fmt.Errorf("solana ata_close: blockhash: %w", err)
	}
	return nil
}

func buildATAClose(plan ATAClosePlan) (*solana.Transaction, []byte, solana.PublicKey, error) {
	if err := validateATAClosePlan(plan); err != nil {
		return nil, nil, solana.PublicKey{}, err
	}
	feePayer, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.FeePayerPubKey))
	ata, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.ATA))
	destination, _ := solana.PublicKeyFromBase58(strings.TrimSpace(plan.Destination))
	blockhash, _ := solana.HashFromBase58(strings.TrimSpace(plan.RecentBlockhash))

	ix := token.NewCloseAccountInstruction(ata, destination, feePayer, nil).Build()
	tx, err := solana.NewTransaction(
		[]solana.Instruction{ix},
		blockhash,
		solana.TransactionPayer(feePayer),
	)
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana ata_close: new tx: %w", err)
	}
	msgBytes, err := tx.Message.MarshalBinary()
	if err != nil {
		return nil, nil, solana.PublicKey{}, fmt.Errorf("solana ata_close: marshal message: %w", err)
	}
	return tx, msgBytes, feePayer, nil
}
