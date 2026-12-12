package helps

import (
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func IsCodexResponsesClient(headers http.Header) bool {
	if cliproxyauth.IsCodexClientUserAgent(headers.Get("User-Agent")) {
		return true
	}
	origin, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(headers.Get("Originator"))), "/")
	switch origin {
	case "codex desktop", "codex-tui", "codex_cli_rs":
		return true
	}
	return strings.TrimSpace(headers.Get("X-Codex-Window-Id")) != "" || strings.TrimSpace(headers.Get("X-Codex-Turn-Metadata")) != ""
}

func codexResponsesFormats(opts cliproxyexecutor.Options) bool {
	for _, format := range []sdktranslator.Format{opts.SourceFormat, cliproxyexecutor.ResponseFormatOrSource(opts)} {
		name := strings.TrimSpace(format.String())
		if !strings.EqualFold(name, sdktranslator.FormatCodex.String()) && !strings.EqualFold(name, sdktranslator.FormatOpenAIResponse.String()) {
			return false
		}
	}
	return true
}

func IsCodexClientPayload(opts cliproxyexecutor.Options) bool {
	return codexResponsesFormats(opts) && IsCodexResponsesClient(opts.Headers)
}

func IsNativeCodexRequest(body []byte, opts cliproxyexecutor.Options) bool {
	return codexResponsesFormats(opts) && (IsCodexResponsesClient(opts.Headers) || util.IsCodexResponsesLiteRequest(body, opts.Headers))
}
