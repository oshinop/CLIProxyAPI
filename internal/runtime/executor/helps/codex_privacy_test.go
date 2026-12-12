package helps

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
)

func TestCodexPrivateMetadataBoundaries(t *testing.T) {
	const turn = `{"session_id":"session","thread_id":"thread","turn_id":"turn","installation_id":"PRIVATE","workspaces":{"PRIVATE":{}}}`
	headers := http.Header{"Session-Id": {"session"}, "Thread-Id": {"thread"}, "X-Codex-Turn-Metadata": {turn}, "X-Codex-Turn-State": {"opaque"}, "User-Agent": {"PRIVATE"}, "Traceparent": {"PRIVATE"}, "X-Codex-Installation-Id": {"PRIVATE"}}
	privacy := NewCodexPrivacy("")
	privacy.ProtectHeaders(headers, CodexWorkstationIdentity)
	doc := ojson.NewDocString(`{"client_metadata":{"session_id":"session","thread_id":"thread","device_id":"PRIVATE","x-codex-installation-id":"PRIVATE"},"input":"PRIVATE","prompt_cache_key":"session","metadata":{"account":"PRIVATE"},"previous_response_id":"resp_parent"}`)
	if err := doc.Set("client_metadata.x-codex-turn-metadata", turn); err != nil {
		t.Fatal(err)
	}
	if err := privacy.ProtectPayload(doc); err != nil {
		t.Fatal(err)
	}
	session, thread := headers.Get("Session-Id"), headers.Get("Thread-Id")
	if session == "session" || thread == "thread" || session == thread || session == "" || thread == "" || doc.Get("prompt_cache_key").String() != session || doc.Get("client_metadata.thread_id").String() != thread {
		t.Fatal("incorrect session aliases")
	}
	nested := doc.Get("client_metadata.x-codex-turn-metadata").String()
	if nested != headers.Get("X-Codex-Turn-Metadata") || ojson.Get(nested, "session_id").String() != session || ojson.Get(nested, "thread_id").String() != thread {
		t.Fatal("header and frame aliases differ")
	}
	if headers.Get("User-Agent") != CodexWorkstationUserAgent || headers.Get("Originator") != CodexWorkstationOriginator || headers.Get("Traceparent") != "" || strings.Count(doc.String(), "PRIVATE") != 1 || doc.Get("input").String() != "PRIVATE" {
		t.Fatal("metadata and model input not separated")
	}
	if doc.Get("previous_response_id").String() != "resp_parent" || headers.Get("X-Codex-Turn-State") != "opaque" {
		t.Fatal("provider references changed")
	}
	installation := headers.Get("X-Codex-Installation-Id")
	if installation == "" || installation == "PRIVATE" || ojson.Get(headers.Get("X-Codex-Turn-Metadata"), "installation_id").String() != installation || doc.Get("client_metadata.x-codex-installation-id").String() != installation {
		t.Fatal("installation identity is not one synthetic workstation ID")
	}
}

func TestCodexDuplicateMetadataRejected(t *testing.T) {
	for _, body := range []string{`{"client_metadata":{},"client_metadata":{"device_id":"private"}}`, `{"prompt_cache_key":"a","prompt_cache_key":"b"}`, `{"metadata":{},"metadata":{"device_id":"private"}}`} {
		err := CodexPrivacy{}.ProtectPayload(ojson.NewDocString(body))
		if status, ok := err.(duplicateCodexMetadata); !ok || status.StatusCode() != http.StatusBadRequest || !status.IsRequestScoped() {
			t.Fatalf("expected request-scoped metadata error, got %v", err)
		}
	}
}

func TestCodexAliasesKeepNativeIDShapes(t *testing.T) {
	const thread = "01a26974-a8da-79c1-8348-93562f4e6d2e"
	alias := codexAlias(thread)
	parsed, err := uuid.Parse(alias)
	if err != nil || parsed.Version() != 7 || alias[:13] != thread[:13] || alias == thread {
		t.Fatalf("thread alias %q does not keep the UUIDv7 creation time", alias)
	}
	if window := codexFieldAlias("window_id", thread+":3"); window != alias+":3" {
		t.Fatalf("window alias %q does not reference thread alias %q", window, alias)
	}
	if generic, err := uuid.Parse(codexAlias("client-session")); err != nil || generic.Version() != 7 || codexAlias("client-session") != generic.String() {
		t.Fatal("non-UUID session does not map to one stable UUIDv7")
	}
	turn := CodexPrivacy{}.turnMetadata(`{"agent_name":"/root","request_kind":"prewarm","thread_source":"user","sandbox":"landlock","sandbox_mode":"read-only","node_repl_disabled":false,"workspaces":{"/Users/private":{}}}`)
	if turn != `{"agent_name":"/root","request_kind":"prewarm","thread_source":"user","sandbox":"seatbelt","sandbox_mode":"read-only","node_repl_disabled":false}` {
		t.Fatalf("turn metadata = %s", turn)
	}
}

func TestCodexInstallationPersistsInAuthDir(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	firstPrivacy := NewCodexPrivacy(first)
	if firstPrivacy.loadErr != nil {
		t.Fatal(firstPrivacy.loadErr)
	}
	id := firstPrivacy.installationID
	raw, err := os.ReadFile(filepath.Join(first, CodexInstallationFile))
	if err != nil || string(raw) != id {
		t.Fatalf("installation file = %q, %v; want %q", raw, err, id)
	}
	const existing = "79476e2b-7e25-438f-abfe-b423f0c78b89"
	if err := os.WriteFile(filepath.Join(second, CodexInstallationFile), []byte(existing+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := NewCodexPrivacy(second)
	if other.loadErr != nil || other.installationID != existing {
		t.Fatal("existing installation not reused")
	}
	if reloaded := NewCodexPrivacy(first); reloaded.loadErr != nil || reloaded.installationID != id {
		t.Fatal("installation changed after reload")
	}
	for privacy, want := range map[CodexPrivacy]string{firstPrivacy: id, other: existing} {
		headers := http.Header{"X-Codex-Installation-Id": {"untrusted"}}
		privacy.ProtectHeaders(headers, CodexWorkstationIdentity)
		if headers.Get("X-Codex-Installation-Id") != want {
			t.Fatal("another auth directory changed an active installation")
		}
	}
}

func TestCodexInstallationConcurrentStartup(t *testing.T) {
	const dirKey = "CPA_TEST_INSTALLATION_DIR"
	if dir := os.Getenv(dirKey); dir != "" {
		id, err := loadCodexInstallation(filepath.Join(dir, CodexInstallationFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("observed-%d", os.Getpid())), []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing", "corrupt"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, CodexInstallationFile)
			if scenario == "corrupt" {
				if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const workers = 4
			done := make(chan error, workers)
			for range workers {
				go func() {
					cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestCodexInstallationConcurrentStartup$")
					cmd.Env = append(os.Environ(), dirKey+"="+dir)
					cmd.Stderr = os.Stderr
					done <- cmd.Run()
				}()
			}
			for range workers {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			id, err := uuid.ParseBytes(raw)
			if err != nil || id.Version() != 4 {
				t.Fatal("invalid persisted installation")
			}
			observations, err := filepath.Glob(filepath.Join(dir, "observed-*"))
			if err != nil || len(observations) != workers {
				t.Fatalf("observations: %d, %v", len(observations), err)
			}
			for _, name := range observations {
				if b, err := os.ReadFile(name); err != nil || string(b) != id.String() {
					t.Fatal("concurrent starts disagreed on installation")
				}
			}
		})
	}
}

func TestCodexAliasesSurviveHighCardinality(t *testing.T) {
	const key = "active-session:24680"
	first := codexAlias(key)
	if strings.Contains(first, ":") {
		t.Fatal("a numeric session suffix was exposed")
	}
	for n := range 65537 {
		codexAlias(fmt.Sprint(n))
	}
	if codexAlias(key) != first {
		t.Fatal("high cardinality changed a live session")
	}
}
