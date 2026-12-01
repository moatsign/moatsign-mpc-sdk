package protocol

import "testing"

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
