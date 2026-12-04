package auth

import (
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

// RestorePersistedTOSState reapplies runtime TOS suspension flags from durable
// authfile metadata so restarts keep StatusMessage=tos_violation and drop any
// stale quota observations that would otherwise look like healthy capacity.
func RestorePersistedTOSState(auth *Auth) {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
		return
	}
	if !persistedTOSMetadataPresent(auth) {
		return
	}
	auth.Disabled = true
	auth.Status = StatusDisabled
	auth.Unavailable = true
	auth.StatusMessage = "tos_violation"
	auth.NextRetryAfter = time.Time{}
	clearResidualQuotaForTOS(auth)
}

func persistedTOSMetadataPresent(auth *Auth) bool {
	if auth == nil {
		return false
	}
	if antigravity.IsTOSViolationReason(authMetadataString(auth, antigravityTOSDisabledReasonKey)) {
		return true
	}
	return authMetadataBool(auth, antigravityTOSViolationMetaKey)
}

func clearResidualQuotaForTOS(auth *Auth) {
	if auth == nil {
		return
	}
	auth.Quota = QuotaState{}
	for _, state := range auth.ModelStates {
		if state == nil {
			continue
		}
		state.Quota = QuotaState{}
		state.Unavailable = true
		state.Status = StatusDisabled
		state.StatusMessage = "tos_violation"
		state.NextRetryAfter = time.Time{}
	}
}
