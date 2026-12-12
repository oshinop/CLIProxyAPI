package helps

import (
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
)

func TestCodexPrivateMetadataBoundaries(t *testing.T) {
	const turn = `{"session_id":"session","thread_id":"thread","turn_id":"turn","installation_id":"PRIVATE","workspaces":{"PRIVATE":{}}}`
	headers := http.Header{"Session-Id": {"session"}, "Thread-Id": {"thread"}, "X-Codex-Turn-Metadata": {turn}, "X-Codex-Turn-State": {"opaque"}, "User-Agent": {"PRIVATE"}, "Traceparent": {"PRIVATE"}, "X-Codex-Installation-Id": {"PRIVATE"}}
	ProtectCodexHeaders(headers, CodexWorkstationIdentity)
	doc := ojson.NewDocString(`{"client_metadata":{"session_id":"session","thread_id":"thread","device_id":"PRIVATE","x-codex-installation-id":"PRIVATE"},"input":"PRIVATE","prompt_cache_key":"session","metadata":{"account":"PRIVATE"},"previous_response_id":"resp_parent"}`)
	if err := doc.Set("client_metadata.x-codex-turn-metadata", turn); err != nil {
		t.Fatal(err)
	}
	if err := ProtectCodexPayload(doc); err != nil {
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
		err := ProtectCodexPayload(ojson.NewDocString(body))
		if status, ok := err.(duplicateCodexMetadata); !ok || status.StatusCode() != http.StatusBadRequest || !status.IsRequestScoped() {
			t.Fatalf("expected request-scoped metadata error, got %v", err)
		}
	}
}
