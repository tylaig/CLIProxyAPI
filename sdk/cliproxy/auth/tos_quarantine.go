package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

const tosQuarantineDirName = "quarantine"

func (m *Manager) antigravityQuarantineOnTOSEnabled() bool {
	if m == nil {
		return true
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil || cfg.Antigravity.QuarantineOnTOS == nil {
		return true
	}
	return *cfg.Antigravity.QuarantineOnTOS
}

func (m *Manager) antigravityQuarantineOnViolativeEnabled() bool {
	if m == nil {
		return true
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil || cfg.Antigravity.QuarantineOnViolative == nil {
		return true
	}
	return *cfg.Antigravity.QuarantineOnViolative
}

// quarantineTOSAuthFile moves a file-backed Antigravity credential into
// <authDir>/quarantine/ after a durable TOS persist so the watcher stops
// loading it on the next scan. No-op for runtime-only credentials.
func (m *Manager) quarantineTOSAuthFile(auth *Auth) {
	if m == nil || auth == nil || !m.antigravityQuarantineOnTOSEnabled() {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
		return
	}
	if !hasAntigravityTOSViolation(auth) {
		return
	}
	m.moveAuthFileToQuarantine(auth, "TOS_VIOLATION")
}

// quarantineViolativeAuthFile moves a file-backed Antigravity credential into
// <authDir>/quarantine/ after a safetySignals VIOLATIVE hard-stop.
func (m *Manager) quarantineViolativeAuthFile(auth *Auth) {
	if m == nil || auth == nil || !m.antigravityQuarantineOnViolativeEnabled() {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
		return
	}
	if !hasAntigravitySafetyViolative(auth) {
		return
	}
	m.moveAuthFileToQuarantine(auth, "SAFETY_VIOLATIVE")
}

func (m *Manager) moveAuthFileToQuarantine(auth *Auth, reason string) {
	if m == nil || auth == nil {
		return
	}
	src := strings.TrimSpace(authAttribute(auth, AttributePath))
	if src == "" {
		src = strings.TrimSpace(authAttribute(auth, AttributeSource))
	}
	if src == "" || !strings.EqualFold(filepath.Ext(src), ".json") {
		return
	}
	if isPathUnderQuarantine(src) {
		return
	}
	dstDir := filepath.Join(filepath.Dir(src), tosQuarantineDirName)
	if errMkdir := os.MkdirAll(dstDir, 0o700); errMkdir != nil {
		log.WithFields(log.Fields{"auth_id": auth.ID, "provider": auth.Provider, "path": src}).
			Warnf("auth quarantine: create dir failed: %v", errMkdir)
		return
	}
	dst := filepath.Join(dstDir, filepath.Base(src))
	if errRename := os.Rename(src, dst); errRename != nil {
		// Fallback copy+remove when rename crosses devices.
		if errCopy := copyFileForQuarantine(src, dst); errCopy != nil {
			log.WithFields(log.Fields{"auth_id": auth.ID, "provider": auth.Provider, "path": src}).
				Warnf("auth quarantine: move failed: %v", errRename)
			return
		}
		_ = os.Remove(src)
	}
	if auth.Attributes == nil {
		auth.Attributes = make(map[string]string)
	}
	auth.Attributes[AttributePath] = dst
	auth.Attributes[AttributeSource] = dst
	auth.FileName = filepath.Base(dst)
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata["quarantined"] = true
	auth.Metadata["quarantine_path"] = dst
	auth.Metadata["quarantine_reason"] = reason
	log.WithFields(log.Fields{"auth_id": auth.ID, "provider": auth.Provider, "from": src, "to": dst, "reason": reason}).
		Warnf("antigravity credential quarantined after %s", reason)
}

func isPathUnderQuarantine(path string) bool {
	cleaned := filepath.Clean(path)
	return strings.Contains(cleaned, string(filepath.Separator)+tosQuarantineDirName+string(filepath.Separator)) ||
		strings.HasSuffix(cleaned, string(filepath.Separator)+tosQuarantineDirName)
}

func copyFileForQuarantine(src, dst string) error {
	data, errRead := os.ReadFile(src)
	if errRead != nil {
		return errRead
	}
	if errWrite := os.WriteFile(dst, data, 0o600); errWrite != nil {
		return errWrite
	}
	info, errStat := os.Stat(src)
	if errStat == nil {
		_ = os.Chmod(dst, info.Mode().Perm())
	}
	if _, errStatDst := os.Stat(dst); errStatDst != nil {
		return fmt.Errorf("quarantine copy missing destination: %w", errStatDst)
	}
	return nil
}
