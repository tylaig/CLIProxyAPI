package cliproxy

import (
	"net/http"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRoundTripperForDirectBypassesProxy(t *testing.T) {
	t.Parallel()

	provider := newDefaultRoundTripperProvider()
	rt := provider.RoundTripperFor(&coreauth.Auth{ProxyURL: "direct"})
	wrapped, ok := rt.(*proxyAwareRoundTripper)
	if !ok {
		t.Fatalf("transport type = %T, want *proxyAwareRoundTripper", rt)
	}
	transport, ok := wrapped.base.(*http.Transport)
	if !ok {
		t.Fatalf("base transport type = %T, want *http.Transport", wrapped.base)
	}
	if transport.Proxy != nil {
		t.Fatal("expected direct transport to disable proxy function")
	}
}

func TestRoundTripperFor_RotatesAcrossProxyURLs(t *testing.T) {
	coreauth.ResetProxyRotatorForTest()
	provider := newDefaultRoundTripperProvider()
	auth := &coreauth.Auth{
		ID:        "rt-rotate",
		ProxyURLs: []string{"http://a.example:8080", "http://b.example:8080"},
	}
	first := provider.RoundTripperFor(auth).(*proxyAwareRoundTripper)
	second := provider.RoundTripperFor(auth).(*proxyAwareRoundTripper)
	if first.proxyURL != "http://a.example:8080" {
		t.Fatalf("first=%q", first.proxyURL)
	}
	if second.proxyURL != "http://b.example:8080" {
		t.Fatalf("second=%q", second.proxyURL)
	}
}
