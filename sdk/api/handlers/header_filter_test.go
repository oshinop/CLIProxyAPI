package handlers

import (
	"net/http"
	"testing"

	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestCodexResponseHeadersScopedToNativeResponses(t *testing.T) {
	src := http.Header{"X-Codex-Turn-State": {"turn"}, "X-Models-Etag": {"catalog"}, "Chatgpt-Account-Id": {"account"}, "X-Codex-Primary-Used-Percent": {"42"}}
	opts := coreexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Headers: http.Header{"User-Agent": {"codex-tui/0.154.0"}}}
	providers := []string{"codex"}
	if got := codexResponseHeaders(src, providers, opts); len(got) != 2 || got.Get("X-Codex-Turn-State") != "turn" || got.Get("X-Models-Etag") != "catalog" {
		t.Fatalf("native metadata: %v", got)
	}
	src.Set("Connection", "x-codex-turn-state")
	if got := codexResponseHeaders(src, providers, opts); len(got) != 1 || got.Get("X-Models-Etag") != "catalog" {
		t.Fatalf("connection-scoped metadata: %v", got)
	}
	for _, group := range [][]string{{"other"}, {"codex", "other"}} {
		if got := codexResponseHeaders(src, group, opts); len(got) != 0 {
			t.Fatalf("unexpected metadata for %v: %v", group, got)
		}
	}
	opts.ResponseFormat = sdktranslator.FormatClaude
	if got := codexResponseHeaders(src, providers, opts); len(got) != 0 {
		t.Fatalf("metadata on translated response: %v", got)
	}
	opts.ResponseFormat = sdktranslator.FormatOpenAIResponse
	opts.Headers = nil
	if got := codexResponseHeaders(src, providers, opts); len(got) != 0 {
		t.Fatalf("metadata on generic response: %v", got)
	}
}

func TestFilterUpstreamHeaders_RemovesConnectionScopedHeaders(t *testing.T) {
	src := http.Header{}
	src.Add("Connection", "keep-alive, x-hop-a, x-hop-b")
	src.Add("Connection", "x-hop-c")
	src.Set("Keep-Alive", "timeout=5")
	src.Set("X-Hop-A", "a")
	src.Set("X-Hop-B", "b")
	src.Set("X-Hop-C", "c")
	src.Set("X-Request-Id", "req-1")
	src.Set("Set-Cookie", "session=secret")
	src.Set("x-cpa-trace-id", "upstream-trace")
	src.Set("Access-Control-Expose-Headers", "upstream-header")

	filtered := FilterUpstreamHeaders(src)
	if filtered == nil {
		t.Fatalf("expected filtered headers, got nil")
	}

	requestID := filtered.Get("X-Request-Id")
	if requestID != "req-1" {
		t.Fatalf("expected X-Request-Id to be preserved, got %q", requestID)
	}

	blockedHeaderKeys := []string{
		"Connection",
		"Keep-Alive",
		"X-Hop-A",
		"X-Hop-B",
		"X-Hop-C",
		"Set-Cookie",
		"x-cpa-trace-id",
		"Access-Control-Expose-Headers",
	}
	for _, key := range blockedHeaderKeys {
		value := filtered.Get(key)
		if value != "" {
			t.Fatalf("expected %s to be removed, got %q", key, value)
		}
	}
}

func TestFilterUpstreamHeaders_ReturnsNilWhenAllHeadersBlocked(t *testing.T) {
	src := http.Header{}
	src.Add("Connection", "x-hop-a")
	src.Set("X-Hop-A", "a")
	src.Set("Set-Cookie", "session=secret")

	filtered := FilterUpstreamHeaders(src)
	if filtered != nil {
		t.Fatalf("expected nil when all headers are filtered, got %#v", filtered)
	}
}
