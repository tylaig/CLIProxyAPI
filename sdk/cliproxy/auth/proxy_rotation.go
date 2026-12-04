package auth

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const defaultProxyCooldown = 5 * time.Minute

var globalProxyRotator = newProxyRotator()

type proxyRotator struct {
	mu        sync.Mutex
	counters  map[string]*uint64
	cooldowns map[string]map[string]time.Time // authKey -> proxyURL -> until
}

func newProxyRotator() *proxyRotator {
	return &proxyRotator{
		counters:  make(map[string]*uint64),
		cooldowns: make(map[string]map[string]time.Time),
	}
}

// EffectiveProxyURLs returns the ordered proxy list for this auth.
// proxy_urls wins when non-empty; otherwise a single proxy_url is wrapped.
func (a *Auth) EffectiveProxyURLs() []string {
	if a == nil {
		return nil
	}
	if len(a.ProxyURLs) > 0 {
		out := make([]string, 0, len(a.ProxyURLs))
		for _, raw := range a.ProxyURLs {
			if u := normalizeAuthProxyURL(raw); u != "" {
				out = append(out, u)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if u := normalizeAuthProxyURL(a.ProxyURL); u != "" {
		return []string{u}
	}
	return nil
}

// SelectProxyURL picks the next proxy for this auth using round-robin, skipping
// proxies currently in cooldown. Returns "" when the auth has no proxy override.
func SelectProxyURL(auth *Auth) string {
	return globalProxyRotator.Select(auth)
}

// MarkProxyBad cools a proxy for the auth so rotation skips it temporarily.
func MarkProxyBad(auth *Auth, proxyURL string, cooldown time.Duration) {
	globalProxyRotator.MarkBad(auth, proxyURL, cooldown)
}

// AdvanceProxyIndex forces the next SelectProxyURL call for this auth to move
// past the current slot (used after TOS / hard failures).
func AdvanceProxyIndex(auth *Auth) {
	globalProxyRotator.Advance(auth)
}

func (r *proxyRotator) Select(auth *Auth) string {
	urls := auth.EffectiveProxyURLs()
	if len(urls) == 0 {
		return ""
	}
	if len(urls) == 1 {
		return urls[0]
	}

	key := authProxyRotationKey(auth)
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	counter := r.counters[key]
	if counter == nil {
		var zero uint64
		counter = &zero
		r.counters[key] = counter
	}

	start := atomic.AddUint64(counter, 1) - 1
	for i := 0; i < len(urls); i++ {
		idx := int((start + uint64(i)) % uint64(len(urls)))
		candidate := urls[idx]
		if until, ok := r.cooldowns[key][candidate]; ok && now.Before(until) {
			continue
		}
		return candidate
	}
	// All cooled: still return the next RR slot so traffic continues.
	return urls[int(start%uint64(len(urls)))]
}

func (r *proxyRotator) MarkBad(auth *Auth, proxyURL string, cooldown time.Duration) {
	if auth == nil {
		return
	}
	proxyURL = normalizeAuthProxyURL(proxyURL)
	if proxyURL == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = defaultProxyCooldown
	}
	key := authProxyRotationKey(auth)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cooldowns[key] == nil {
		r.cooldowns[key] = make(map[string]time.Time)
	}
	r.cooldowns[key][proxyURL] = time.Now().Add(cooldown)
}

func (r *proxyRotator) Advance(auth *Auth) {
	if auth == nil || len(auth.EffectiveProxyURLs()) < 2 {
		return
	}
	key := authProxyRotationKey(auth)
	r.mu.Lock()
	defer r.mu.Unlock()
	counter := r.counters[key]
	if counter == nil {
		var zero uint64
		counter = &zero
		r.counters[key] = counter
	}
	atomic.AddUint64(counter, 1)
}

func authProxyRotationKey(auth *Auth) string {
	if auth == nil {
		return "anonymous"
	}
	if id := strings.TrimSpace(auth.ID); id != "" {
		return "id:" + id
	}
	if name := strings.TrimSpace(auth.FileName); name != "" {
		return "file:" + name
	}
	return fmt.Sprintf("ptr:%p", auth)
}

// ApplyProxyMetadata reads proxy_urls (preferred) or proxy_url from metadata onto auth.
func ApplyProxyMetadata(auth *Auth, metadata map[string]any) {
	if auth == nil || metadata == nil {
		return
	}
	urls := ParseProxyURLsFromMetadata(metadata)
	if len(urls) == 0 {
		return
	}
	auth.ProxyURLs = urls
	auth.ProxyURL = urls[0]
}

// ParseProxyURLsFromMetadata extracts a validated proxy list from authfile metadata.
// When proxy_urls is present and yields at least one valid entry it wins over proxy_url.
func ParseProxyURLsFromMetadata(metadata map[string]any) []string {
	if metadata == nil {
		return nil
	}
	if raw, ok := metadata["proxy_urls"]; ok {
		if urls := coerceProxyURLList(raw); len(urls) > 0 {
			return urls
		}
	}
	if p, ok := metadata["proxy_url"].(string); ok {
		if u := normalizeAuthProxyURL(p); u != "" {
			return []string{u}
		}
	}
	return nil
}

func coerceProxyURLList(raw any) []string {
	var items []any
	switch v := raw.(type) {
	case []any:
		items = v
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if u := normalizeAuthProxyURL(s); u != "" {
				out = append(out, u)
			}
		}
		return out
	default:
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			continue
		}
		if u := normalizeAuthProxyURL(s); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func normalizeAuthProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	setting, err := proxyutil.Parse(trimmed)
	if err != nil {
		return ""
	}
	switch setting.Mode {
	case proxyutil.ModeDirect:
		// Preserve the operator spelling ("direct" / "none").
		return trimmed
	case proxyutil.ModeProxy:
		if !proxyutil.ValidRequestProxy(trimmed) {
			return ""
		}
		return trimmed
	default:
		return ""
	}
}

// ResetProxyRotatorForTest clears rotation state between unit tests.
func ResetProxyRotatorForTest() {
	globalProxyRotator = newProxyRotator()
}
