package helps

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

type connCounter struct {
	opened atomic.Int32
	closed chan struct{}
}

func newCodexTestServer(t *testing.T) (*httptest.Server, *connCounter) {
	t.Helper()
	counter := &connCounter{closed: make(chan struct{}, 16)}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			counter.opened.Add(1)
		case http.StateClosed:
			counter.closed <- struct{}{}
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	return server, counter
}

func codexGet(t *testing.T, client *http.Client, target string) {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func resetCodexPools(t *testing.T) {
	t.Helper()
	ResetProxyTransports()
	t.Cleanup(ResetProxyTransports)
}

func TestCodexHTTPClientReusesConnectionWithinCredentialOnly(t *testing.T) {
	resetCodexPools(t)
	server, counter := newCodexTestServer(t)
	cfg := testConfig()

	for range 3 {
		codexGet(t, NewCodexHTTPClient(context.Background(), cfg, poolAuth("codex-a", nil), 0), server.URL)
	}
	if got := counter.opened.Load(); got != 1 {
		t.Fatalf("connections for one credential = %d, want 1", got)
	}

	codexGet(t, NewCodexHTTPClient(context.Background(), cfg, poolAuth("codex-b", nil), 0), server.URL)
	if got := counter.opened.Load(); got != 2 {
		t.Fatalf("connections after a second credential = %d, want 2", got)
	}

	codexGet(t, NewCodexHTTPClient(context.Background(), cfg, poolAuth("codex-a", nil), 0), server.URL)
	if got := counter.opened.Load(); got != 2 {
		t.Fatalf("first credential lost its pooled connection: connections = %d, want 2", got)
	}
}

func TestCodexHTTPClientIsolatesRotatedSecretUnderStableID(t *testing.T) {
	resetCodexPools(t)
	cfg := testConfig()
	withToken := func(token string) *http.Transport {
		auth := poolAuth("codex-oauth", nil)
		auth.Metadata = map[string]any{"refresh_token": token}
		tr, ok := NewCodexHTTPClient(context.Background(), cfg, auth, 0).Transport.(*http.Transport)
		if !ok {
			t.Fatal("codex transport is not a pooled *http.Transport")
		}
		return tr
	}
	first := withToken("refresh-one")
	if withToken("refresh-one") != first {
		t.Fatal("same credential did not reuse its transport")
	}
	if withToken("refresh-two") == first {
		t.Fatal("rotated secret kept the old connection pool")
	}
}

func TestCodexHTTPClientPoolBounds(t *testing.T) {
	resetCodexPools(t)
	cfg := testConfig()
	tr := NewCodexHTTPClient(context.Background(), cfg, poolAuth("defaults", nil), 0).Transport.(*http.Transport)
	if tr.IdleConnTimeout != proxyPoolDefaultIdleConnTimeout || tr.MaxIdleConnsPerHost != proxyPoolDefaultMaxIdleConnsPerHost || tr.MaxIdleConns != proxyPoolDefaultMaxIdleConnsPerHost {
		t.Fatalf("default bounds = idle %s per-host %d total %d", tr.IdleConnTimeout, tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
	}
	if tr.DisableKeepAlives {
		t.Fatal("default Codex transport disables keep-alives")
	}

	maxIdle := 5
	tuned := poolBlock()
	tuned.IdleConnTimeout = "45s"
	tuned.MaxIdleConnsPerHost = &maxIdle
	tr = NewCodexHTTPClient(context.Background(), cfg, poolAuth("tuned", tuned), 0).Transport.(*http.Transport)
	if tr.IdleConnTimeout != 45*time.Second || tr.MaxIdleConnsPerHost != 5 || tr.MaxIdleConns != 5 {
		t.Fatalf("tuned bounds = idle %s per-host %d total %d", tr.IdleConnTimeout, tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
	}
}

func TestCodexHTTPClientCleanupClosesIdleConnections(t *testing.T) {
	resetCodexPools(t)
	server, counter := newCodexTestServer(t)
	codexGet(t, NewCodexHTTPClient(context.Background(), testConfig(), poolAuth("codex-a", nil), 0), server.URL)
	select {
	case <-counter.closed:
		t.Fatal("idle connection closed before cleanup")
	default:
	}
	ResetProxyTransports()
	select {
	case <-counter.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("idle pooled connection was not closed by cleanup")
	}
	if proxyTransportCache.Len() != 0 {
		t.Fatalf("pool cache holds %d transports after cleanup", proxyTransportCache.Len())
	}
}

func TestCodexHTTPClientPoolCacheIsBounded(t *testing.T) {
	resetCodexPools(t)
	cfg := testConfig()
	for i := range proxyPoolCapacity + 8 {
		NewCodexHTTPClient(context.Background(), cfg, poolAuth("codex-"+strconv.Itoa(i), nil), 0)
	}
	if got := proxyTransportCache.Len(); got != proxyPoolCapacity {
		t.Fatalf("pool cache size = %d, want %d", got, proxyPoolCapacity)
	}
}

func TestCodexHTTPClientOptOutsDoNotPoolOrShare(t *testing.T) {
	disabled := false
	zero := 0
	idleOff := poolBlock()
	idleOff.IdleConnTimeout = "0s"
	maxOff := poolBlock()
	maxOff.MaxIdleConnsPerHost = &zero
	cases := map[string]func() *http.Client{
		"disabled": func() *http.Client {
			block := poolBlock()
			block.Enabled = &disabled
			return NewCodexHTTPClient(context.Background(), testConfig(), poolAuth("codex-a", block), 0)
		},
		"zero idle timeout": func() *http.Client {
			return NewCodexHTTPClient(context.Background(), testConfig(), poolAuth("codex-a", idleOff), 0)
		},
		"zero idle cap": func() *http.Client {
			return NewCodexHTTPClient(context.Background(), testConfig(), poolAuth("codex-a", maxOff), 0)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			resetCodexPools(t)
			server, counter := newCodexTestServer(t)
			if _, ok := build().Transport.(*codexOptOutRoundTripper); !ok {
				t.Fatalf("opted-out credential did not get the opt-out client")
			}
			codexGet(t, build(), server.URL)
			codexGet(t, build(), server.URL)
			if got := counter.opened.Load(); got != 2 {
				t.Fatalf("opted-out requests opened %d connections, want 2 (no reuse, no shared default pool)", got)
			}
			if proxyTransportCache.Len() != 0 {
				t.Fatal("opted-out credential created a pool")
			}
		})
	}
}

func TestCodexOptOutRoutesChatGPTToExistingClientOnly(t *testing.T) {
	var chromeCalls atomic.Int32
	stub := roundTripFunc(func(*http.Request) (*http.Response, error) {
		chromeCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	server, counter := newCodexTestServer(t)
	rt := &codexOptOutRoundTripper{chrome: stub}
	client := &http.Client{Transport: rt}
	codexGet(t, client, "https://chatgpt.com/backend-api/codex/responses")
	codexGet(t, client, "https://CHATGPT.com/backend-api/codex/responses")
	if chromeCalls.Load() != 2 {
		t.Fatalf("chatgpt.com requests on the existing client = %d, want 2", chromeCalls.Load())
	}
	codexGet(t, client, server.URL)
	if chromeCalls.Load() != 2 {
		t.Fatal("other hosts must not use the chatgpt.com client")
	}
	if counter.opened.Load() != 1 {
		t.Fatalf("standard host connections = %d, want 1", counter.opened.Load())
	}
}

func TestCodexHTTPClientHonorsConfiguredHandshakeTimeout(t *testing.T) {
	resetCodexPools(t)
	handshakeOf := func(seconds int, id string) *http.Transport {
		cfg := testConfig()
		cfg.TLSHandshakeTimeoutSeconds = seconds
		return NewCodexHTTPClient(context.Background(), cfg, poolAuth(id, nil), 0).Transport.(*http.Transport)
	}
	disabled := handshakeOf(0, "codex-a")
	want := http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout
	if disabled.TLSHandshakeTimeout != want {
		t.Fatalf("disabled bound changed the transport handshake timeout: %s, want %s", disabled.TLSHandshakeTimeout, want)
	}
	if again := handshakeOf(0, "codex-a"); again != disabled {
		t.Fatal("unchanged config did not reuse the pool")
	}
	bounded := handshakeOf(7, "codex-a")
	if bounded.TLSHandshakeTimeout != 7*time.Second {
		t.Fatalf("handshake timeout = %s, want 7s", bounded.TLSHandshakeTimeout)
	}
	if bounded == disabled {
		t.Fatal("changed handshake timeout reused the old pool")
	}
	if handshakeOf(7, "codex-a") != bounded {
		t.Fatal("same handshake timeout did not reuse its pool")
	}
	if handshakeOf(7, "codex-b") == bounded {
		t.Fatal("credentials share a pool")
	}
}

func TestCodexHTTPClientEnforcesHandshakeTimeoutOnSilentPeer(t *testing.T) {
	resetCodexPools(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			conn, errAccept := listener.Accept()
			if errAccept != nil {
				return
			}
			go func() {
				<-release
				_ = conn.Close()
			}()
		}
	}()
	cfg := testConfig()
	cfg.TLSHandshakeTimeoutSeconds = 1
	client := NewCodexHTTPClient(context.Background(), cfg, poolAuth("codex-a", nil), 0)
	started := time.Now()
	resp, errGet := client.Get("https://" + listener.Addr().String())
	if errGet == nil {
		_ = resp.Body.Close()
		t.Fatal("request to a silent TLS peer succeeded")
	}
	if !strings.Contains(errGet.Error(), "TLS handshake timeout") {
		t.Fatalf("error = %v, want TLS handshake timeout", errGet)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("handshake bound took %s, want about 1s", elapsed)
	}
}

func TestCodexHTTPClientKeepsInjectedTransport(t *testing.T) {
	resetCodexPools(t)
	var calls atomic.Int32
	injected := roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(injected))
	client := NewCodexHTTPClient(ctx, testConfig(), poolAuth("codex-a", nil), 0)
	codexGet(t, client, "https://chatgpt.com/backend-api/codex/responses")
	if calls.Load() != 1 {
		t.Fatalf("injected transport calls = %d, want 1", calls.Load())
	}
	if proxyTransportCache.Len() != 0 {
		t.Fatal("injected transport was bypassed by a pool")
	}
}

func TestCodexHTTPClientKeepsProxyConfig(t *testing.T) {
	resetCodexPools(t)
	var viaProxy atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaProxy.Add(1)
		if r.URL.Host != "codex-upstream.invalid" {
			t.Errorf("proxy saw host %q", r.URL.Host)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(proxyServer.Close)

	auth := poolAuth("codex-a", nil)
	auth.ProxyURL = proxyServer.URL
	client := NewCodexHTTPClient(context.Background(), testConfig(), auth, 0)
	codexGet(t, client, "http://codex-upstream.invalid/responses")
	codexGet(t, client, "http://codex-upstream.invalid/responses")
	if viaProxy.Load() != 2 {
		t.Fatalf("requests through auth proxy = %d, want 2", viaProxy.Load())
	}

	otherProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("config proxy used although a request proxy is set")
	}))
	t.Cleanup(otherProxy.Close)
	cfg := testConfig()
	cfg.ProxyURL = otherProxy.URL
	ctx := cliproxyexecutor.WithRequestProxyURL(context.Background(), proxyServer.URL)
	codexGet(t, NewCodexHTTPClient(ctx, cfg, poolAuth("codex-b", nil), 0), "http://codex-upstream.invalid/responses")
	if viaProxy.Load() != 3 {
		t.Fatalf("requests through request proxy = %d, want 3", viaProxy.Load())
	}
}

func TestCodexHTTPClientAppliesDecoratorAndTimeout(t *testing.T) {
	resetCodexPools(t)
	server, _ := newCodexTestServer(t)
	var decorated atomic.Int32
	ctx := httptransport.WithDecorator(context.Background(), func(next http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			decorated.Add(1)
			return next.RoundTrip(req)
		})
	})
	client := NewCodexHTTPClient(ctx, testConfig(), poolAuth("codex-a", nil), 3*time.Second)
	if client.Timeout != 3*time.Second {
		t.Fatalf("client timeout = %s, want 3s", client.Timeout)
	}
	codexGet(t, client, server.URL)
	if decorated.Load() != 1 {
		t.Fatalf("decorator calls = %d, want 1", decorated.Load())
	}
}

func TestCodexHTTPClientRejectsInvalidProxy(t *testing.T) {
	server, counter := newCodexTestServer(t)
	auth := poolAuth("invalid-proxy", nil)
	auth.ProxyURL = "invalid"
	client := NewCodexHTTPClient(t.Context(), testConfig(), auth, 0)
	if res, err := client.Get(server.URL); err == nil {
		_ = res.Body.Close()
		t.Fatal("invalid proxy allowed a direct request")
	}
	if counter.opened.Load() != 0 {
		t.Fatal("invalid proxy reached the destination")
	}
}
