package auth

import (
	"testing"
	"time"
)

func TestParseProxyURLsFromMetadata_ListWins(t *testing.T) {
	t.Parallel()
	meta := map[string]any{
		"proxy_url":  "http://legacy.example:8080",
		"proxy_urls": []any{"socks5://a.example:1080", "http://b.example:8080", "direct"},
	}
	urls := ParseProxyURLsFromMetadata(meta)
	if len(urls) != 3 {
		t.Fatalf("len=%d want 3: %#v", len(urls), urls)
	}
	if urls[0] != "socks5://a.example:1080" || urls[1] != "http://b.example:8080" || urls[2] != "direct" {
		t.Fatalf("unexpected urls: %#v", urls)
	}
}

func TestParseProxyURLsFromMetadata_LegacySingle(t *testing.T) {
	t.Parallel()
	meta := map[string]any{"proxy_url": "http://only.example:8080"}
	urls := ParseProxyURLsFromMetadata(meta)
	if len(urls) != 1 || urls[0] != "http://only.example:8080" {
		t.Fatalf("unexpected urls: %#v", urls)
	}
}

func TestParseProxyURLsFromMetadata_DropsInvalid(t *testing.T) {
	t.Parallel()
	meta := map[string]any{
		"proxy_urls": []any{"not-a-proxy", "http://ok.example:8080", ""},
	}
	urls := ParseProxyURLsFromMetadata(meta)
	if len(urls) != 1 || urls[0] != "http://ok.example:8080" {
		t.Fatalf("unexpected urls: %#v", urls)
	}
}

func TestApplyProxyMetadata(t *testing.T) {
	t.Parallel()
	auth := &Auth{}
	ApplyProxyMetadata(auth, map[string]any{
		"proxy_urls": []string{"http://one.example:8080", "socks5://two.example:1080"},
	})
	if auth.ProxyURL != "http://one.example:8080" {
		t.Fatalf("ProxyURL=%q", auth.ProxyURL)
	}
	if len(auth.ProxyURLs) != 2 {
		t.Fatalf("ProxyURLs=%#v", auth.ProxyURLs)
	}
}

func TestSelectProxyURL_RoundRobin(t *testing.T) {
	ResetProxyRotatorForTest()
	auth := &Auth{
		ID:        "auth-rr",
		ProxyURLs: []string{"http://a.example:8080", "http://b.example:8080", "http://c.example:8080"},
	}
	seen := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		seen = append(seen, SelectProxyURL(auth))
	}
	want := []string{
		"http://a.example:8080", "http://b.example:8080", "http://c.example:8080",
		"http://a.example:8080", "http://b.example:8080", "http://c.example:8080",
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("step %d: got %q want %q (full=%v)", i, seen[i], want[i], seen)
		}
	}
}

func TestSelectProxyURL_SkipsCooldown(t *testing.T) {
	ResetProxyRotatorForTest()
	auth := &Auth{
		ID:        "auth-cd",
		ProxyURLs: []string{"http://a.example:8080", "http://b.example:8080"},
	}
	first := SelectProxyURL(auth)
	if first != "http://a.example:8080" {
		t.Fatalf("first=%q", first)
	}
	MarkProxyBad(auth, "http://b.example:8080", time.Hour)
	second := SelectProxyURL(auth)
	if second != "http://a.example:8080" {
		t.Fatalf("expected skip of cooled b, got %q", second)
	}
}

func TestEffectiveProxyURLs_LegacyFallback(t *testing.T) {
	t.Parallel()
	auth := &Auth{ProxyURL: "http://legacy.example:8080"}
	urls := auth.EffectiveProxyURLs()
	if len(urls) != 1 || urls[0] != "http://legacy.example:8080" {
		t.Fatalf("%#v", urls)
	}
}

func TestProxyInfo_Multiple(t *testing.T) {
	t.Parallel()
	auth := &Auth{ProxyURLs: []string{"http://a.example:8080", "http://b.example:8080"}}
	if got := auth.ProxyInfo(); got != "via 2 proxies" {
		t.Fatalf("ProxyInfo=%q", got)
	}
}
