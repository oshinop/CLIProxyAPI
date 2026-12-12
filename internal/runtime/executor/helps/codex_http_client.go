package helps

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

func NewCodexHTTPClient(ctx context.Context, cfg *config.Config, auth *cliproxyauth.Auth, timeout time.Duration) *http.Client {
	proxyURL := effectiveProxyURL(ctx, cfg, auth)
	_, standard := http.DefaultTransport.(*http.Transport)
	if proxyURL == "" && (hasInjectedRoundTripper(ctx) || !standard) {
		return NewUtlsHTTPClient(ctx, cfg, auth, timeout)
	}
	var handshake time.Duration
	if cfg != nil {
		handshake = cfg.TLSHandshakeTimeout()
	}
	settings, enabled := codexPoolSettings(auth)
	if !enabled {
		return codexOptOutClient(ctx, proxyURL, handshake, timeout)
	}
	transport, pooled := pooledTransportWithSettings(proxyPoolKindStandard, settings, handshake, proxyURL, cfg, auth, func() (*http.Transport, error) {
		tr, err := buildPooledBaseTransport(proxyURL)
		if err == nil && handshake > 0 {
			tr.TLSHandshakeTimeout = handshake
		}
		return tr, err
	})
	if !pooled || transport == nil {
		return codexOptOutClient(ctx, proxyURL, handshake, timeout)
	}
	client := &http.Client{Transport: transport}
	if timeout > 0 {
		client.Timeout = timeout
	}
	return httptransport.Decorate(ctx, client)
}

func codexPoolSettings(auth *cliproxyauth.Auth) (config.ProxyConnectionPoolConfig, bool) {
	if proxyPoolOverride(auth) == nil {
		return config.ProxyConnectionPoolConfig{}, true
	}
	settings, enabled := resolveProxyPoolSettings(auth)
	if !enabled {
		return settings, false
	}
	_, _, _, bounded := proxyPoolBounds(settings)
	return settings, bounded
}

func hasInjectedRoundTripper(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	rt, ok := ctx.Value("cliproxy.roundtripper").(http.RoundTripper)
	return ok && rt != nil
}

func codexOptOutClient(ctx context.Context, proxyURL string, handshake, timeout time.Duration) *http.Client {
	rt := &codexOptOutRoundTripper{proxyURL: proxyURL}
	if _, err := proxyutil.Parse(proxyURL); err == nil {
		rt.chrome = newUtlsRoundTripper(proxyURL)
	}
	client := &http.Client{Transport: rt}
	if timeout > 0 {
		client.Timeout = timeout
	}
	client = httptransport.Decorate(ctx, client)
	if client != nil && handshake > 0 {
		client.Transport = &tlsHandshakeTimeoutRoundTripper{base: client.Transport, timeout: handshake}
	}
	return client
}

type codexOptOutRoundTripper struct {
	chrome   http.RoundTripper
	proxyURL string
	once     sync.Once
	standard *http.Transport
}

func (rt *codexOptOutRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.chrome == nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("codex: invalid proxy configuration")
	}
	if req.URL.Scheme == "https" && strings.EqualFold(req.URL.Hostname(), "chatgpt.com") {
		return rt.chrome.RoundTrip(req)
	}
	rt.once.Do(func() {
		rt.standard = unpooledTransport(func() (*http.Transport, error) { return buildPooledBaseTransport(rt.proxyURL) })
	})
	if rt.standard == nil {
		return nil, errors.New("codex http client: no standard transport available")
	}
	return rt.standard.RoundTrip(req)
}
