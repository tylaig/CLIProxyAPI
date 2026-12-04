package cliproxy

import (
	"net/http"
	"sync"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

// defaultRoundTripperProvider returns a per-auth HTTP RoundTripper based on
// the auth proxy list (proxy_urls / proxy_url). It caches transports per proxy
// URL string and round-robins across the credential's pool.
type defaultRoundTripperProvider struct {
	mu    sync.RWMutex
	cache map[string]http.RoundTripper
}

func newDefaultRoundTripperProvider() *defaultRoundTripperProvider {
	return &defaultRoundTripperProvider{cache: make(map[string]http.RoundTripper)}
}

// RoundTripperFor implements coreauth.RoundTripperProvider.
func (p *defaultRoundTripperProvider) RoundTripperFor(auth *coreauth.Auth) http.RoundTripper {
	if auth == nil {
		return nil
	}
	proxyStr := coreauth.SelectProxyURL(auth)
	if proxyStr == "" {
		return nil
	}
	p.mu.RLock()
	rt := p.cache[proxyStr]
	p.mu.RUnlock()
	if rt == nil {
		transport, _, errBuild := proxyutil.BuildHTTPTransport(proxyStr)
		if errBuild != nil {
			log.Errorf("%v", errBuild)
			return nil
		}
		if transport == nil {
			return nil
		}
		p.mu.Lock()
		p.cache[proxyStr] = transport
		rt = transport
		p.mu.Unlock()
	}
	return &proxyAwareRoundTripper{
		auth:     auth,
		proxyURL: proxyStr,
		base:     rt,
	}
}

// proxyAwareRoundTripper cools a proxy after dial/transport failures so the
// next SelectProxyURL call for the same auth skips it briefly.
type proxyAwareRoundTripper struct {
	auth     *coreauth.Auth
	proxyURL string
	base     http.RoundTripper
}

func (r *proxyAwareRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		coreauth.MarkProxyBad(r.auth, r.proxyURL, 5*time.Minute)
		coreauth.AdvanceProxyIndex(r.auth)
		return resp, err
	}
	if resp != nil && resp.StatusCode == http.StatusForbidden {
		// TOS / blocked responses: rotate away from this egress IP next time.
		coreauth.AdvanceProxyIndex(r.auth)
	}
	return resp, err
}
