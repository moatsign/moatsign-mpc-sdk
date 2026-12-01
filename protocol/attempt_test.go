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
	if AttemptDKG != "dkg" || AttemptSign != "sign" {
		t.Fatalf("attempt kind tokens drifted: %q %q", AttemptDKG, AttemptSign)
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
	// OperationKind and AttemptKind share the same dkg/sign wire tokens.
	if string(OpKindDKG) != string(AttemptDKG) || string(OpKindSign) != string(AttemptSign) {
		t.Fatal("OpKind and AttemptKind wire tokens must stay aligned")
	}
}
