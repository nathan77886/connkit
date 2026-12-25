package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nathan77886/connkit/internal/store"
)

func TestMCPServerWithR2BackendAndHotReload(t *testing.T) {
	master := base64.StdEncoding.EncodeToString(make([]byte, 32))
	token, digest, err := store.Token("ck_")
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu   sync.Mutex
		body []byte
		etag string
	)
	putBundle := func(b store.ConfigBundle) {
		t.Helper()
		env, err := store.EncryptEnvelope(b, master)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		body = env
		sum := sha256.Sum256(env)
		etag = `"` + hex.EncodeToString(sum[:8]) + `"`
		mu.Unlock()
	}

	bundle := store.ConfigBundle{
		Version: store.BundleVersion,
		Keys: []store.BundleKey{
			{ID: 1, Name: "cf-agent", Digest: digest, Prefix: token[:8], Enabled: store.BoolPtr(true), ConnectionIDs: []uint{1, 2}},
		},
		Connections: []store.BundleConnection{
			{ID: 1, Name: "r2-ssh-target", Type: "ssh", Enabled: true, Settings: json.RawMessage(`{"host":"203.0.113.5","password":"never-expose-me"}`)},
		},
		StorageProfiles: map[string]json.RawMessage{
			"default": json.RawMessage(`{"enabled":true,"endpoint":"https://acct.r2.cloudflarestorage.com","bucket":"uploads","prefix":"connkit","access_key":"ak","secret_key":"super-secret-sk"}`),
		},
	}
	putBundle(bundle)

	r2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write(body)
	}))
	defer r2Srv.Close()

	s, err := store.OpenR2(store.R2Config{
		Endpoint:        r2Srv.URL,
		Region:          "auto",
		Bucket:          "connkit-config",
		Key:             store.DefaultR2Key,
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		ForcePathStyle:  true,
		AllowHTTP:       true,
		CacheTTL:        time.Hour,
	}, master)
	if err != nil {
		t.Fatalf("OpenR2: %v", err)
	}
	defer s.Close()

	h := New(s, false, nil, nil)

	// /healthz succeeds without token
	hw := httptest.NewRecorder()
	h.ServeHTTP(hw, httptest.NewRequest(http.MethodGet, "http://localhost/healthz", nil))
	if hw.Code != http.StatusOK {
		t.Fatalf("healthz: %d %s", hw.Code, hw.Body.String())
	}

	callTool := func(bearer, tool string) *httptest.ResponseRecorder {
		t.Helper()
		payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
		req := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Capture R2 structured JSON stdout audit logs.
	var auditBuf bytes.Buffer
	auditWriterMu.Lock()
	prevWriter := auditWriter
	auditWriter = &auditBuf
	auditWriterMu.Unlock()
	t.Cleanup(func() {
		auditWriterMu.Lock()
		auditWriter = prevWriter
		auditWriterMu.Unlock()
	})

	// Unauthenticated rejected
	if w := callTool("", "connections_list"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w.Code)
	}

	// Authenticated connections_list
	w := callTool(token, "connections_list")
	resBody, _ := io.ReadAll(w.Result().Body)
	if w.Code != http.StatusOK || !strings.Contains(string(resBody), "r2-ssh-target") || strings.Contains(string(resBody), "never-expose-me") {
		t.Fatalf("connections_list: %d %s", w.Code, resBody)
	}

	// Verify structured JSON audit log was emitted to stdout with api_key_name and tool_name.
	auditLines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(auditLines) == 0 {
		t.Fatal("expected R2 structured JSON audit log line")
	}
	var entry r2AuditEntry
	if err := json.Unmarshal([]byte(auditLines[0]), &entry); err != nil {
		t.Fatalf("invalid audit JSON %q: %v", auditLines[0], err)
	}
	if entry.Event != "mcp_tool_call" || entry.APIKeyName != "cf-agent" || entry.ToolName != "connections_list" || entry.Status != "success" {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
	// Verify sensitive argument redaction.
	redacted := summarizeArgs(json.RawMessage(`{"connection_id":1,"password":"super-secret","api_token":"tok123","path":"/etc/hosts","body":"huge secret payload"}`))
	if redacted["password"] != "[REDACTED]" || redacted["api_token"] != "[REDACTED]" || redacted["path"] != "/etc/hosts" || !strings.HasPrefix(redacted["body"].(string), "[omitted:") {
		t.Fatalf("unexpected redacted args_summary: %+v", redacted)
	}

	// Verify ssh_exec with confidential stdin never leaks stdin plaintext into R2 stdout audit logs.
	const secretStdin = "CONNKIT_SSH_SECRET_STDIN_PLAINTEXT_DO_NOT_LOG"
	sshReqBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ssh_exec","arguments":{"connection_id":1,"command":"cat >/dev/null","stdin":"` + secretStdin + `"}}}`
	sshReq := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(sshReqBody))
	sshReq.Header.Set("Content-Type", "application/json")
	sshReq.Header.Set("Accept", "application/json, text/event-stream")
	sshReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	sshReq.Header.Set("Authorization", "Bearer "+token)
	sshW := httptest.NewRecorder()
	h.ServeHTTP(sshW, sshReq)
	if strings.Contains(sshW.Body.String(), secretStdin) {
		t.Fatalf("ssh_exec response leaked stdin plaintext: %s", sshW.Body.String())
	}
	if strings.Contains(auditBuf.String(), secretStdin) {
		t.Fatalf("R2 audit log leaked ssh_exec stdin plaintext: %s", auditBuf.String())
	}
	allAuditLines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	var sshAudit r2AuditEntry
	if err := json.Unmarshal([]byte(allAuditLines[len(allAuditLines)-1]), &sshAudit); err != nil {
		t.Fatalf("invalid ssh_exec audit JSON: %v", err)
	}
	if sshAudit.ToolName != "ssh_exec" || sshAudit.ArgsSummary["stdin"] != "[REDACTED]" {
		t.Fatalf("expected ssh_exec audit entry with redacted stdin, got %+v", sshAudit)
	}

	// Verify db_execute query and params never leak into R2 stdout audit logs or responses.
	const secretSQL = "SQL_SECRET_PASSWORD_999"
	const secretParam = "SQL_SECRET_PARAM_888"
	sqlReqBody := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"db_execute","arguments":{"connection_id":1,"query":"ALTER ROLE app WITH PASSWORD '` + secretSQL + `'","params":["` + secretParam + `"]}}}`
	sqlReq := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(sqlReqBody))
	sqlReq.Header.Set("Content-Type", "application/json")
	sqlReq.Header.Set("Accept", "application/json, text/event-stream")
	sqlReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	sqlReq.Header.Set("Authorization", "Bearer "+token)
	sqlW := httptest.NewRecorder()
	h.ServeHTTP(sqlW, sqlReq)
	if strings.Contains(sqlW.Body.String(), secretSQL) || strings.Contains(sqlW.Body.String(), secretParam) {
		t.Fatalf("db_execute response leaked SQL query/params: %s", sqlW.Body.String())
	}
	if strings.Contains(auditBuf.String(), secretSQL) || strings.Contains(auditBuf.String(), secretParam) {
		t.Fatalf("R2 audit log leaked SQL query/params: %s", auditBuf.String())
	}
	allAuditLines = strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	var sqlAudit r2AuditEntry
	if err := json.Unmarshal([]byte(allAuditLines[len(allAuditLines)-1]), &sqlAudit); err != nil {
		t.Fatalf("invalid db_execute audit JSON: %v", err)
	}
	if sqlAudit.ToolName != "db_execute" || sqlAudit.ArgsSummary["query"] != "[REDACTED]" || sqlAudit.ArgsSummary["params"] != "[REDACTED]" {
		t.Fatalf("expected db_execute audit entry with redacted query/params, got %+v", sqlAudit)
	}

	// Storage profiles visible without exposing secret_key
	w = callTool(token, "files_storage_profiles")
	resBody, _ = io.ReadAll(w.Result().Body)
	if w.Code != http.StatusOK || !strings.Contains(string(resBody), "uploads") || strings.Contains(string(resBody), "super-secret-sk") {
		t.Fatalf("files_storage_profiles: %d %s", w.Code, resBody)
	}

	// Push updated bundle to R2 and hot-reload via POST /mcp/reload
	bundle.Connections = append(bundle.Connections, store.BundleConnection{
		ID: 2, Name: "hot-reloaded-k8s", Type: "k8s", Enabled: true, Settings: json.RawMessage(`{"base_url":"https://k8s.example.com"}`),
	})
	putBundle(bundle)

	reloadReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/reload", nil)
	reloadReq.Header.Set("Authorization", "Bearer "+token)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, reloadReq)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"updated":true`) {
		t.Fatalf("reload: %d %s", rw.Code, rw.Body.String())
	}

	// New connection is immediately visible
	w = callTool(token, "connections_list")
	resBody, _ = io.ReadAll(w.Result().Body)
	if w.Code != http.StatusOK || !strings.Contains(string(resBody), "hot-reloaded-k8s") {
		t.Fatalf("connections_list after reload: %d %s", w.Code, resBody)
	}

	// Calling an unknown tool must return an error cleanly without panicking.
	w = callTool(token, "nonexistent_tool_should_not_panic")
	if w.Code != http.StatusOK {
		t.Fatalf("unknown tool returned unexpected status %d: %s", w.Code, w.Body.String())
	}

	// Sanity check Ping
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestRedactURICredentialsAndAuditSummary(t *testing.T) {
	got := redactURICredentials("error on mongodb+srv://atlasuser:MyPass123@cluster0.example.mongodb.net/xiantu")
	if strings.Contains(got, "MyPass123") || strings.Contains(got, "atlasuser") {
		t.Fatalf("URI credentials leaked: %s", got)
	}
	if !strings.Contains(got, "mongodb+srv://[REDACTED]@cluster0.example.mongodb.net/xiantu") {
		t.Fatalf("unexpected redacted output: %s", got)
	}

	summary := summarizeArgs(json.RawMessage(`{"connection_id":1,"filter":"mongodb://u:p@host:27017/db","password":"secret"}`))
	if summary["password"] != "[REDACTED]" {
		t.Fatalf("password not redacted: %#v", summary)
	}
	if filter, _ := summary["filter"].(string); strings.Contains(filter, "u:p") {
		t.Fatalf("URI credentials in args not redacted: %q", filter)
	}

	sshSummary := summarizeArgs(json.RawMessage(`{"connection_id":10,"command":"cat >/tmp/secret","stdin":"SUPER_SECRET_TOKEN_XYZ"}`))
	if sshSummary["stdin"] != "[REDACTED]" {
		t.Fatalf("ssh_exec stdin not redacted: %#v", sshSummary)
	}
	encodedSummary, _ := json.Marshal(sshSummary)
	if strings.Contains(string(encodedSummary), "SUPER_SECRET_TOKEN_XYZ") {
		t.Fatalf("audit summary leaked stdin plaintext: %s", encodedSummary)
	}

	sqlSummary := summarizeArgs(json.RawMessage(`{"connection_id":53,"query":"ALTER ROLE app WITH PASSWORD 'TopSecretSQLPass!'","params":["secret-param-1",42],"limit":10}`))
	if sqlSummary["query"] != "[REDACTED]" || sqlSummary["params"] != "[REDACTED]" {
		t.Fatalf("SQL query/params not redacted: %#v", sqlSummary)
	}
	encodedSQL, _ := json.Marshal(sqlSummary)
	if strings.Contains(string(encodedSQL), "TopSecretSQLPass") || strings.Contains(string(encodedSQL), "secret-param-1") {
		t.Fatalf("audit summary leaked SQL query/params: %s", encodedSQL)
	}
}
