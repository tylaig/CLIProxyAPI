package auth

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestApplyAuthFailureState_SafetyViolativeIsTerminal(t *testing.T) {
	now := time.Now()
	auth := &Auth{Status: StatusActive, Provider: "antigravity"}
	applyAuthFailureState(auth, &Error{
		HTTPStatus: http.StatusForbidden,
		Code:       "safety_violative",
		Message:    "antigravity safetySignals VIOLATIVE — credential disabled",
	}, nil, now, false)

	if !auth.Disabled || auth.Status != StatusDisabled {
		t.Fatalf("disabled=%v status=%q, want true / %q", auth.Disabled, auth.Status, StatusDisabled)
	}
	if auth.StatusMessage != "safety_violative" {
		t.Fatalf("StatusMessage = %q, want safety_violative", auth.StatusMessage)
	}
	if got := authMetadataString(auth, antigravityTOSDisabledReasonKey); got != antigravitySafetyViolativeReason {
		t.Fatalf("disabled_reason = %q, want %q", got, antigravitySafetyViolativeReason)
	}
	if !authMetadataBool(auth, antigravitySafetyViolativeMetaKey) {
		t.Fatal("Metadata[safety_violative] = false, want true")
	}
}

func TestMarkResult_SafetyViolative_DisablesCredential(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	ctx := context.Background()

	auth := &Auth{ID: "violative-cred", Provider: "antigravity", Status: StatusActive}
	if _, err := manager.Register(ctx, auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	manager.MarkResult(ctx, Result{
		AuthID:          auth.ID,
		Provider:        "antigravity",
		Model:           "gemini-3-pro",
		Success:         false,
		CredentialScope: true,
		Error: &Error{
			HTTPStatus: http.StatusForbidden,
			Code:       "safety_violative",
			Message:    "antigravity safetySignals VIOLATIVE — credential disabled",
		},
	})

	updated, ok := manager.GetByID(auth.ID)
	if !ok || updated == nil {
		t.Fatal("auth not found after MarkResult")
	}
	if updated.Status != StatusDisabled || !updated.Disabled {
		t.Fatalf("status=%q disabled=%v, want disabled terminal", updated.Status, updated.Disabled)
	}
	if updated.StatusMessage != "safety_violative" {
		t.Fatalf("StatusMessage = %q, want safety_violative", updated.StatusMessage)
	}
	if got := authMetadataString(updated, antigravityTOSDisabledReasonKey); got != antigravitySafetyViolativeReason {
		t.Fatalf("disabled_reason = %q, want %q", got, antigravitySafetyViolativeReason)
	}
}

func TestQuarantineViolativeAuthFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "account.json")
	if err := os.WriteFile(src, []byte(`{"type":"antigravity"}`), 0o600); err != nil {
		t.Fatalf("write auth file: %v", err)
	}

	manager := NewManager(nil, nil, nil)
	manager.SetConfig(&internalconfig.Config{})
	auth := &Auth{
		ID:       "violative-file",
		Provider: "antigravity",
		Status:   StatusDisabled,
		Disabled: true,
		Attributes: map[string]string{
			AttributePath:   src,
			AttributeSource: src,
		},
		Metadata: map[string]any{
			antigravityTOSDisabledReasonKey: antigravitySafetyViolativeReason,
			antigravitySafetyViolativeMetaKey: true,
		},
	}

	manager.quarantineViolativeAuthFile(auth)

	dst := filepath.Join(dir, tosQuarantineDirName, "account.json")
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("expected quarantined file at %s: %v", dst, err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source file should be gone, err=%v", err)
	}
	if got := auth.Attributes[AttributePath]; got != dst {
		t.Fatalf("AttributePath = %q, want %q", got, dst)
	}
	if reason, _ := auth.Metadata["quarantine_reason"].(string); reason != "SAFETY_VIOLATIVE" {
		t.Fatalf("quarantine_reason = %q, want SAFETY_VIOLATIVE", reason)
	}
}
