package management

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestBuildAuthFileEntry_SuppressesQuotaForTOS(t *testing.T) {
	h := &Handler{}
	path := filepath.Join(t.TempDir(), "antigravity-a@x.com.json")
	if err := os.WriteFile(path, []byte(`{"type":"antigravity"}`), 0o600); err != nil {
		t.Fatalf("write authfile: %v", err)
	}
	auth := &coreauth.Auth{
		ID:            "ag-1",
		Provider:      "antigravity",
		FileName:      "antigravity-a@x.com.json",
		Disabled:      true,
		Status:        coreauth.StatusDisabled,
		StatusMessage: "tos_violation",
		Quota: coreauth.QuotaState{
			ObservedAt: time.Now(),
			Signals:    map[string]string{"remaining": "80"},
		},
		ModelStates: map[string]*coreauth.ModelState{
			"gemini-flash": {Quota: coreauth.QuotaState{Signals: map[string]string{"remaining": "10"}}},
		},
		Metadata: map[string]any{
			"disabled_reason": "TOS_VIOLATION",
			"tos_violation":   true,
			"email":           "a@x.com",
		},
		Attributes: map[string]string{
			coreauth.AttributePath: path,
		},
	}

	entry := h.buildAuthFileEntry(auth, authFileQuotaContext{v8: true})
	if entry == nil {
		t.Fatal("expected entry")
	}
	if entry["tos_violation"] != true {
		t.Fatalf("tos_violation = %v", entry["tos_violation"])
	}
	if entry["disabled_reason"] != "TOS_VIOLATION" {
		t.Fatalf("disabled_reason = %v", entry["disabled_reason"])
	}
	if entry["status_message"] != "tos_violation" {
		t.Fatalf("status_message = %v", entry["status_message"])
	}
	if _, ok := entry["model_quotas"]; ok {
		t.Fatalf("model_quotas should be omitted for TOS auth: %#v", entry["model_quotas"])
	}
	if entry["supports_quota"] != nil {
		t.Fatalf("supports_quota should be omitted for TOS auth: %#v", entry["supports_quota"])
	}
	rawQuota, ok := entry["quota"]
	if !ok || rawQuota == nil {
		t.Fatal("expected empty quota object")
	}
	quotaMap, ok := rawQuota.(gin.H)
	if !ok {
		t.Fatalf("quota type = %T, want gin.H", rawQuota)
	}
	signals, _ := quotaMap["signals"].(map[string]string)
	if len(signals) != 0 {
		t.Fatalf("quota signals should be empty, got %#v", signals)
	}
	if _, hasObserved := quotaMap["observed_at"]; hasObserved {
		t.Fatalf("observed_at should be omitted for TOS auth: %#v", quotaMap)
	}
}
