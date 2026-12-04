package auth

import (
	"testing"
	"time"
)

func TestRestorePersistedTOSState_ClearsQuotaAndSetsStatusMessage(t *testing.T) {
	auth := &Auth{
		Provider: "antigravity",
		Status:   StatusActive,
		Quota: QuotaState{
			Exceeded:   false,
			ObservedAt: time.Now(),
			Signals:    map[string]string{"remaining": "100"},
		},
		ModelStates: map[string]*ModelState{
			"gemini-flash": {
				Quota: QuotaState{Signals: map[string]string{"remaining": "50"}},
			},
		},
		Metadata: map[string]any{
			"disabled_reason": "TOS_VIOLATION",
		},
	}

	RestorePersistedTOSState(auth)

	if !auth.Disabled || auth.Status != StatusDisabled || !auth.Unavailable {
		t.Fatalf("auth flags = disabled=%v status=%q unavailable=%v", auth.Disabled, auth.Status, auth.Unavailable)
	}
	if auth.StatusMessage != "tos_violation" {
		t.Fatalf("StatusMessage = %q, want tos_violation", auth.StatusMessage)
	}
	if len(auth.Quota.Signals) != 0 || !auth.Quota.ObservedAt.IsZero() {
		t.Fatalf("auth quota not cleared: %+v", auth.Quota)
	}
	state := auth.ModelStates["gemini-flash"]
	if state == nil || len(state.Quota.Signals) != 0 || state.StatusMessage != "tos_violation" {
		t.Fatalf("model state not cleared: %+v", state)
	}
}

func TestRestorePersistedTOSState_IgnoresNonTOS(t *testing.T) {
	auth := &Auth{
		Provider:      "antigravity",
		Status:        StatusActive,
		StatusMessage: "",
		Metadata:      map[string]any{"disabled_reason": "MANUAL_HOLD"},
	}
	RestorePersistedTOSState(auth)
	if auth.Disabled || auth.Status != StatusActive || auth.StatusMessage != "" {
		t.Fatalf("non-TOS metadata mutated auth: %+v", auth)
	}
}

func TestPersistTOSViolationMetadata_SetsMarkersAndClearsQuota(t *testing.T) {
	auth := &Auth{
		Provider: "antigravity",
		Quota:    QuotaState{Signals: map[string]string{"remaining": "9"}},
	}
	persistTOSViolationMetadata(auth, &Error{
		HTTPStatus: 403,
		Code:       "tos_violation",
		Metadata:   map[string]string{"tos_appeal_url": "https://forms.gle/x"},
	})
	if got := authMetadataString(auth, antigravityTOSDisabledReasonKey); got != antigravityTOSDisabledReason {
		t.Fatalf("disabled_reason = %q", got)
	}
	if !authMetadataBool(auth, antigravityTOSViolationMetaKey) {
		t.Fatal("tos_violation metadata marker missing")
	}
	if auth.Metadata["tos_appeal_url"] != "https://forms.gle/x" {
		t.Fatalf("appeal url = %v", auth.Metadata["tos_appeal_url"])
	}
	if len(auth.Quota.Signals) != 0 {
		t.Fatalf("quota signals retained: %+v", auth.Quota.Signals)
	}
}
