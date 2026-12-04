package auth

import (
	"os"
	"path/filepath"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestQuarantineTOSAuthFile_MovesJSON(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "antigravity-user@example.com.json")
	if err := os.WriteFile(src, []byte(`{"type":"antigravity","disabled":true,"disabled_reason":"TOS_VIOLATION"}`), 0o600); err != nil {
		t.Fatalf("write authfile: %v", err)
	}
	manager := &Manager{}
	auth := &Auth{
		ID:            "antigravity-user@example.com.json",
		Provider:      "antigravity",
		Disabled:      true,
		Status:        StatusDisabled,
		StatusMessage: "tos_violation",
		Attributes: map[string]string{
			AttributePath:   src,
			AttributeSource: src,
		},
		Metadata: map[string]any{
			"disabled_reason": "TOS_VIOLATION",
			"tos_violation":   true,
		},
	}

	manager.quarantineTOSAuthFile(auth)

	dst := filepath.Join(dir, "quarantine", "antigravity-user@example.com.json")
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source still present: %v", err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("quarantine destination missing: %v", err)
	}
	if auth.Attributes[AttributePath] != dst {
		t.Fatalf("path attribute = %q, want %q", auth.Attributes[AttributePath], dst)
	}
	if quarantined, _ := auth.Metadata["quarantined"].(bool); !quarantined {
		t.Fatal("quarantined metadata not set")
	}
}

func TestQuarantineTOSAuthFile_NoopWhenDisabledByConfig(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "antigravity-user@example.com.json")
	if err := os.WriteFile(src, []byte(`{"type":"antigravity"}`), 0o600); err != nil {
		t.Fatalf("write authfile: %v", err)
	}
	off := false
	manager := &Manager{}
	manager.SetConfig(&internalconfig.Config{
		Antigravity: internalconfig.AntigravityConfig{QuarantineOnTOS: &off},
	})

	auth := &Auth{
		ID:            "id",
		Provider:      "antigravity",
		Disabled:      true,
		Status:        StatusDisabled,
		StatusMessage: "tos_violation",
		Attributes:    map[string]string{AttributePath: src},
		Metadata:      map[string]any{"disabled_reason": "TOS_VIOLATION"},
	}
	manager.quarantineTOSAuthFile(auth)
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("source should remain when quarantine disabled: %v", err)
	}
}
