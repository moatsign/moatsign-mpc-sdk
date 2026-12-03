package protocol

import "testing"

func TestParseAttemptKind(t *testing.T) {
	k, err := ParseAttemptKind("DKG")
	if err != nil || k != AttemptDKG {
		t.Fatalf("got %q %v", k, err)
	}
	if _, err := ParseAttemptKind("derive"); err == nil {
		t.Fatal("expected reject")
	}
}

func TestAttemptKindAndStateTokensStable(t *testing.T) {
	if AttemptDKG != "dkg" || AttemptSign != "sign" || AttemptReshare != "reshare" {
		t.Fatalf("attempt kind tokens drifted: %q %q %q", AttemptDKG, AttemptSign, AttemptReshare)
	}
	want := map[AttemptState]string{
		StatePrepared:  "prepared",
		StateStarted:   "started",
		StateSucceeded: "succeeded",
		StateStopped:   "stopped",
		StateCancelled: "cancelled",
		StateDiscarded: "discarded",
	}
	for k, v := range want {
		if string(k) != v {
			t.Fatalf("state token %q != %q", k, v)
		}
	}
	// OperationKind and AttemptKind share the same dkg/sign/reshare wire tokens.
	if string(OpKindDKG) != string(AttemptDKG) || string(OpKindSign) != string(AttemptSign) || string(OpKindReshare) != string(AttemptReshare) {
		t.Fatal("OpKind and AttemptKind wire tokens must stay aligned")
	}
	if _, err := ParseAttemptKind("reshare"); err != nil {
		t.Fatalf("ParseAttemptKind(reshare): %v", err)
	}
}
