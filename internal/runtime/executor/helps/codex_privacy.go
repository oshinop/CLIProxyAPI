package helps

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	log "github.com/sirupsen/logrus"
)

var codexAliasKey = func() [32]byte {
	var key [32]byte
	rand.Read(key[:])
	return key
}()

const CodexInstallationFile = "installation_id"

var codexAliasEpoch = time.Now().UnixMilli()

type CodexPrivacy struct {
	installationID string
	loadErr        error
}

func NewCodexPrivacy(authDir string) CodexPrivacy {
	if authDir == "" {
		return CodexPrivacy{installationID: uuid.NewString()}
	}
	dir, err := util.ResolveAuthDir(authDir)
	var id string
	if err == nil {
		id, err = loadCodexInstallation(filepath.Join(dir, CodexInstallationFile))
	}
	if err != nil {
		log.Errorf("codex: load installation ID: %v", err)
		return CodexPrivacy{loadErr: errors.New("codex: could not read or initialize installation_id in the auth directory")}
	}
	return CodexPrivacy{installationID: id}
}

func readCodexInstallation(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("installation_id must be a regular file")
	}
	if info.Size() > 128 {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	id, err := uuid.Parse(strings.TrimSpace(string(raw)))
	if err != nil || id == uuid.Nil {
		return "", nil
	}
	return id.String(), nil
}

func loadCodexInstallation(path string) (string, error) {
	id, err := readCodexInstallation(path)
	if err != nil || id != "" {
		return id, err
	}
	err = codexauth.WithFileLock(path, func() error {
		var readErr error
		id, readErr = readCodexInstallation(path)
		if readErr != nil || id != "" {
			return readErr
		}
		id = uuid.NewString()
		return misc.WriteFileAtomic(path, []byte(id), 0o600)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func codexAlias(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, codexAliasKey[:])
	_, _ = mac.Write([]byte(value))
	var digest [sha256.Size]byte
	id := uuid.UUID(mac.Sum(digest[:0])[:16])
	if source, err := uuid.Parse(value); err == nil && source.Version() == 7 {
		copy(id[:6], source[:6])
	} else {
		var ms [8]byte
		binary.BigEndian.PutUint64(ms[:], uint64(codexAliasEpoch))
		copy(id[:6], ms[2:])
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	return id.String()
}

func codexFieldAlias(field, value string) string {
	if field == "window_id" || strings.EqualFold(field, "x-codex-window-id") {
		if base, number, ok := strings.Cut(value, ":"); ok && base != "" && number != "" && len(number) <= 10 && strings.Trim(number, "0123456789") == "" {
			return codexAlias(base) + ":" + number
		}
	}
	return codexAlias(value)
}

func codexCompactionField(key, value string) bool {
	switch key {
	case "trigger":
		return value == "manual" || value == "auto"
	case "reason":
		return value == "user_requested" || value == "context_limit" || value == "model_downshift" || value == "comp_hash_changed"
	case "implementation":
		return value == "responses" || value == "responses_compaction_v2" || value == "responses_compact"
	case "phase":
		return value == "standalone_turn" || value == "pre_turn" || value == "mid_turn"
	case "strategy":
		return value == "memento" || value == "prefix_compaction"
	}
	return false
}

func (p CodexPrivacy) turnMetadata(raw string) string {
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
				_ = out.Set(key, codexFieldAlias(key, v.String()))
			}
		case "installation_id":
			if v.Type == ojson.String {
				_ = out.Set(key, p.installationID)
			}
		case "turn_started_at_unix_ms", "window_number", "forked_from_ordinal_exclusive":
			if v.Type == ojson.Number {
				_ = out.Set(key, v.Int())
			}
		case "request_kind":
			switch v.String() {
			case "turn", "prewarm", "compaction", "memory":
				_ = out.Set(key, v.String())
			}
		case "thread_source":
			switch v.String() {
			case "user", "subagent", "guardian_review", "memory_consolidation":
				_ = out.Set(key, v.String())
			}
		case "subagent_kind":
			if codexSubagent(v.String()) {
				_ = out.Set(key, v.String())
			}
		case "agent_name":
			if v.String() == "/root" {
				_ = out.Set(key, "/root")
			}
		case "sandbox":
			if v.Type == ojson.String {
				sandbox := "seatbelt"
				if v.String() == "none" {
					sandbox = "none"
				}
				_ = out.Set(key, sandbox)
			}
		case "sandbox_mode":
			switch v.String() {
			case "read-only", "workspace-write", "danger-full-access":
				_ = out.Set(key, v.String())
			}
		case "auto_review_enabled", "node_repl_auto_review_required", "node_repl_disabled", "history_ingest_requested":
			if v.Type == ojson.True || v.Type == ojson.False {
				_ = out.SetRaw(key, v.Raw)
			}
		case "compaction":
			if v.IsObject() {
				v.ForEach(func(name, field ojson.Result) bool {
					if field.Type == ojson.String && codexCompactionField(name.String(), field.String()) {
						_ = out.Set("compaction."+name.String(), field.String())
					}
					return true
				})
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

func (p CodexPrivacy) ProtectPayload(doc *ojson.Doc) error {
	if p.loadErr != nil {
		return p.loadErr
	}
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
		case "user", "user_id", "metadata", "safety_identifier", "prompt_cache_retention", "installation_id", "device_id", "client_id", "machine_id", "hostname", "host_id", "account_id", "workspace_id", "x-codex-installation-id", "x-codex-turn-metadata", "agent_name", "tool_namespaces_info", "email", "workspaces", "traceparent", "tracestate", "baggage":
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
					_ = out.Set(key, codexFieldAlias(key, v.String()))
				}
			case "x-codex-installation-id":
				if v.Type == ojson.String {
					_ = out.Set(key, p.installationID)
				}
			case "x-codex-turn-metadata":
				if s := p.turnMetadata(v.String()); s != "" {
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
	UserAgent  string
	Originator string
}

var (
	CodexWorkstationIdentity = CodexIdentity{UserAgent: CodexWorkstationUserAgent, Originator: CodexWorkstationOriginator}
	CodexProxyIdentity       = CodexIdentity{UserAgent: CodexProxyName, Originator: CodexProxyName}
)

func (p CodexPrivacy) ProtectHeaders(headers http.Header, id CodexIdentity) {
	hadInstallation := false
	for key, values := range headers {
		if len(values) == 0 {
			continue
		}
		value := values[0]
		switch strings.ToLower(key) {
		case "session-id", "session_id", "conversation_id", "thread-id", "x-client-request-id", "x-codex-window-id", "x-codex-parent-thread-id":
			headers[key] = []string{codexFieldAlias(key, value)}
		case "x-codex-turn-metadata":
			if cleaned := p.turnMetadata(value); cleaned != "" {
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
		case "user-agent", "originator", "version", "x-codex-device-id", "x-device-id", "x-forwarded-for", "x-real-ip", "x-forwarded-host", "x-client-ip", "x-machine-id", "x-installation-id", "x-hostname", "x-client-version", "forwarded", "traceparent", "tracestate", "baggage", "cookie", "referer", "origin":
			delete(headers, key)
		}
	}
	headers.Set("User-Agent", id.UserAgent)
	if id.Originator != "" {
		headers.Set("Originator", id.Originator)
	}
	if hadInstallation {
		headers.Set("X-Codex-Installation-Id", p.installationID)
	}
}
