// auth_diff.go computes human-readable diffs for auth file field changes.
package diff

import (
	"fmt"
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// BuildAuthChangeDetails computes a redacted, human-readable list of auth field changes.
// Only prefix, proxy_url, and disabled fields are tracked; sensitive data is never printed.
func BuildAuthChangeDetails(oldAuth, newAuth *coreauth.Auth) []string {
	changes := make([]string, 0, 3)

	// Handle nil cases by using empty Auth as default
	if oldAuth == nil {
		oldAuth = &coreauth.Auth{}
	}
	if newAuth == nil {
		return changes
	}

	// Compare prefix
	oldPrefix := strings.TrimSpace(oldAuth.Prefix)
	newPrefix := strings.TrimSpace(newAuth.Prefix)
	if oldPrefix != newPrefix {
		changes = append(changes, fmt.Sprintf("prefix: %s -> %s", oldPrefix, newPrefix))
	}

	// Compare proxy pool (redacted); prefer proxy_urls when present.
	oldProxies := oldAuth.EffectiveProxyURLs()
	newProxies := newAuth.EffectiveProxyURLs()
	if !proxyURLListsEqual(oldProxies, newProxies) {
		if len(oldProxies) <= 1 && len(newProxies) <= 1 {
			oldProxy := ""
			newProxy := ""
			if len(oldProxies) == 1 {
				oldProxy = oldProxies[0]
			}
			if len(newProxies) == 1 {
				newProxy = newProxies[0]
			}
			changes = append(changes, fmt.Sprintf("proxy_url: %s -> %s", formatProxyURL(oldProxy), formatProxyURL(newProxy)))
		} else {
			changes = append(changes, fmt.Sprintf("proxy_urls: %s -> %s", formatProxyURLList(oldProxies), formatProxyURLList(newProxies)))
		}
	}

	// Compare disabled
	if oldAuth.Disabled != newAuth.Disabled {
		changes = append(changes, fmt.Sprintf("disabled: %t -> %t", oldAuth.Disabled, newAuth.Disabled))
	}

	return changes
}

func proxyURLListsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i]) != strings.TrimSpace(b[i]) {
			return false
		}
	}
	return true
}

func formatProxyURLList(urls []string) string {
	if len(urls) == 0 {
		return "<empty>"
	}
	parts := make([]string, 0, len(urls))
	for _, u := range urls {
		parts = append(parts, formatProxyURL(u))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
