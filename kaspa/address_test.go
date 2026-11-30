package kaspa

import "testing"

func TestECDSAAddressOfficialMainnetVector(t *testing.T) {
	// Known-answer ECDSA P2PK address vector from kaspad.
	pub := []byte{
		0x02, 0xf1, 0xd3, 0x78, 0x05, 0x46, 0xda, 0x20, 0x72, 0x8e, 0xa8, 0xa1, 0xf5, 0xe5, 0xe5, 0x1b,
		0x84, 0x38, 0x00, 0x2c, 0xd7, 0xc8, 0x38, 0x2a, 0xaf, 0xa7, 0xdd, 0xf6, 0x80, 0xe1, 0x25, 0x57, 0xe4,
	}
	const want = "kaspa:qyp0r5mcq4rd5grj3652ra09u5dcgwqq9ntuswp247nama5quyj40eq03sc2dkx"
	got, err := ECDSAAddressFromCompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if err := ValidateAddress(got); err != nil {
		t.Fatal(err)
	}
}

func TestECDSAAddressTestnetRoundTrip(t *testing.T) {
	pub := []byte{
		0x02, 0xf1, 0xd3, 0x78, 0x05, 0x46, 0xda, 0x20, 0x72, 0x8e, 0xa8, 0xa1, 0xf5, 0xe5, 0xe5, 0x1b,
		0x84, 0x38, 0x00, 0x2c, 0xd7, 0xc8, 0x38, 0x2a, 0xaf, 0xa7, 0xdd, 0xf6, 0x80, 0xe1, 0x25, 0x57, 0xe4,
	}
	got, err := ECDSAAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	if !hasPrefix(got, "kaspatest:") {
		t.Fatalf("testnet addr=%q", got)
	}
	if err := ValidateAddress(got); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAddressRejectsForeignAndSchnorr(t *testing.T) {
	for _, addr := range []string{
		"tb1q7f0pjwhc3jzzv0w4uurm589506glv2dg2qy7ze",
		"tltc1q7f0pjwhc3jzzv0w4uurm589506glv2dgngxqjs",
		"ygwBLKbYz11dkH9WztRyTUAa8Mb791TzqF",
		"1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
		// Schnorr version-0 addresses are outside the supported address contract.
		"kaspa:qr35ennsep3hxfe7lnz5ee7j5jgmkjswsn35ennsep3hxfe7ln35cdv0dy335",
		"kaspatest:qputx94qseratdmjs0j395mq8u03er0x3l35ennsep3hxfe7ln35ckquw528z",
	} {
		if err := ValidateAddress(addr); err == nil {
			t.Fatalf("accepted %q", addr)
		}
	}
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}
