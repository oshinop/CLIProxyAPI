package helps

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
)

var codexAliasKey = func() [32]byte {
	var key [32]byte
	rand.Read(key[:])
	return key
}()

var codexInstallationID = uuid.NewString()

func codexAlias(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, codexAliasKey[:])
	_, _ = mac.Write([]byte(value))
	var digest [sha256.Size]byte
	id := uuid.UUID(mac.Sum(digest[:0])[:16])
	id[6] = id[6]&0x0f | 0x80
	id[8] = id[8]&0x3f | 0x80
	return id.String()
}

func codexTurnMetadata(raw string) string {
	src := ojson.Parse(raw)
	if !src.IsObject() {
		return ""
	}
	out := ojson.NewDocString(`{}`)
	src.ForEach(func(k, v ojson.Result) bool {
		key := k.String()
		switch key {
		case "session_id", "thread_id", "window_id", "turn_id", "parent_thread_id", "parent_turn_id", "forked_from_thread_id", "context_window_id", "root_turn_id":
			if v.Type == ojson.String {
				_ = out.Set(key, codexAlias(v.String()))
			}
		case "installation_id":
			if v.Type == ojson.String {
				_ = out.Set(key, codexInstallationID)
			}
		case "turn_started_at_unix_ms", "window_number", "forked_from_ordinal_exclusive":
			if v.Type == ojson.Number {
				_ = out.Set(key, v.Int())
			}
		case "request_kind", "subagent_kind":
			switch v.String() {
			case "turn", "regular", "compaction", "review", "collab_spawn", "compact", "memory_consolidation":
				_ = out.Set(key, v.String())
			}
		}
		return true
	})
	return out.String()
}

func codexSubagent(value string) bool {
	switch value {
	case "review", "compact", "memory_consolidation", "collab_spawn":
		return true
	}
	return false
}

type duplicateCodexMetadata string

func (field duplicateCodexMetadata) Error() string {
	return "duplicate Codex request field: " + string(field)
}
func (duplicateCodexMetadata) StatusCode() int       { return http.StatusBadRequest }
func (duplicateCodexMetadata) IsRequestScoped() bool { return true }

func ProtectCodexPayload(doc *ojson.Doc) error {
	var remove []string
	var duplicate duplicateCodexMetadata
	var cacheSeen, metadataSeen bool
	doc.Get("@this").ForEach(func(k, v ojson.Result) bool {
		key := k.String()
		switch key {
		case "prompt_cache_key":
			if cacheSeen {
				duplicate = duplicateCodexMetadata(key)
				return false
			}
			cacheSeen = true
		case "client_metadata":
			if metadataSeen {
				duplicate = duplicateCodexMetadata(key)
				return false
			}
			metadataSeen = true
		case "user", "user_id", "metadata", "safety_identifier", "prompt_cache_retention", "installation_id", "device_id", "client_id", "machine_id", "hostname", "email", "workspaces", "traceparent", "tracestate", "baggage":
			for _, name := range remove {
				if name == key {
					duplicate = duplicateCodexMetadata(key)
					return false
				}
			}
			remove = append(remove, key)
		}
		return true
	})
	if duplicate != "" {
		return duplicate
	}
	for _, key := range remove {
		if err := doc.Delete(key); err != nil {
			return err
		}
	}
	if cache := doc.Get("prompt_cache_key"); cache.Exists() {
		if err := doc.Set("prompt_cache_key", codexAlias(cache.String())); err != nil {
			return err
		}
	}
	src := doc.Get("client_metadata")
	if !src.Exists() {
		return nil
	}
	out := ojson.NewDocString(`{}`)
	if src.IsObject() {
		src.ForEach(func(k, v ojson.Result) bool {
			key := k.String()
			switch key {
			case "session_id", "thread_id", "turn_id", "parent_turn_id", "root_turn_id", "x-codex-window-id", "x-codex-parent-thread-id":
				if v.Type == ojson.String {
					_ = out.Set(key, codexAlias(v.String()))
				}
			case "x-codex-installation-id":
				if v.Type == ojson.String {
					_ = out.Set(key, codexInstallationID)
				}
			case "x-codex-turn-metadata":
				if s := codexTurnMetadata(v.String()); s != "" {
					_ = out.Set(key, s)
				}
			case "x-openai-subagent":
				if codexSubagent(v.String()) {
					_ = out.Set(key, v.String())
				}
			case "x-codex-turn-state", "parent_response_id":
				if v.Type == ojson.String {
					_ = out.Set(key, v.String())
				}
			case "ws_request_header_x_openai_internal_codex_responses_lite", "guardian_credits_requested":
				if v.Type == ojson.True || v.Type == ojson.False || v.String() == "true" || v.String() == "false" {
					_ = out.SetRaw(key, v.Raw)
				}
			}
			return true
		})
	}
	if out.String() == "{}" {
		return doc.Delete("client_metadata")
	}
	return doc.SetRaw("client_metadata", out.String())
}

const (
	CodexWorkstationUserAgent  = "codex-tui/0.154.0 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.154.0)"
	CodexWorkstationOriginator = "codex-tui"
	CodexProxyName             = "CLIProxyAPI"
)

type CodexIdentity struct {
	UserAgent   string
	Originator  string
	Workstation bool
}

var (
	CodexWorkstationIdentity = CodexIdentity{UserAgent: CodexWorkstationUserAgent, Originator: CodexWorkstationOriginator, Workstation: true}
	CodexProxyIdentity       = CodexIdentity{UserAgent: CodexProxyName, Originator: CodexProxyName}
)

func ProtectCodexHeaders(headers http.Header, id CodexIdentity) {
	hadInstallation := false
	for key, values := range headers {
		if len(values) == 0 {
			continue
		}
		value := values[0]
		switch strings.ToLower(key) {
		case "session-id", "session_id", "conversation_id", "thread-id", "x-client-request-id", "x-codex-window-id", "x-codex-parent-thread-id":
			headers[key] = []string{codexAlias(value)}
		case "x-codex-turn-metadata":
			if cleaned := codexTurnMetadata(value); cleaned != "" {
				headers[key] = []string{cleaned}
			} else {
				delete(headers, key)
			}
		case "x-openai-subagent":
			if !codexSubagent(value) {
				delete(headers, key)
			}
		case "x-codex-installation-id":
			hadInstallation = true
			delete(headers, key)
		case "user-agent", "originator", "version", "x-codex-device-id", "x-device-id", "x-forwarded-for", "x-real-ip", "forwarded", "traceparent", "tracestate", "baggage", "cookie", "referer", "origin":
			delete(headers, key)
		}
	}
	headers.Set("User-Agent", id.UserAgent)
	if id.Originator != "" {
		headers.Set("Originator", id.Originator)
	}
	if hadInstallation || id.Workstation {
		headers.Set("X-Codex-Installation-Id", codexInstallationID)
	}
}
