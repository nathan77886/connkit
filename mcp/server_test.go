package mcp

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/nathan77886/connkit/internal/files"
	"github.com/nathan77886/connkit/internal/store"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestListenerAuthenticationAndProtocolDiscovery(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "config.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	connection := store.Connection{Name: "visible-target", Type: "ssh", Enabled: true, AllowAnonymous: true, Secret: "not-a-result"}
	if err = s.DB.Create(&connection).Error; err != nil {
		t.Fatal(err)
	}
	token, digest, err := store.Token("ck_")
	if err != nil {
		t.Fatal(err)
	}
	key := store.Key{Name: "agent", Digest: digest, Enabled: true, ConnectionIDs: []uint{connection.ID}}
	if err = s.DB.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	handler := New(s, false, nil, nil)
	call := func(h http.Handler, token, origin string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", "http://localhost/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"connections_list","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := call(handler, "", ""); w.Code != 401 {
		t.Fatal("key listener allowed anonymous request")
	}
	if w := call(handler, token, "https://untrusted.example"); w.Code != 403 {
		t.Fatal("invalid origin accepted")
	}
	w := call(handler, token, "")
	body, err := io.ReadAll(w.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || !strings.Contains(string(body), "visible-target") || strings.Contains(string(body), "not-a-result") {
		t.Fatalf("MCP response %d %s", w.Code, body)
	}
	if err = s.DB.Delete(&key).Error; err != nil {
		t.Fatal(err)
	}
	if w = call(handler, token, ""); w.Code != 401 {
		t.Fatal("revoked key accepted")
	}
	if w = call(New(s, true, nil, nil), "", ""); w.Code != 200 {
		t.Fatalf("anonymous listener: %d %s", w.Code, w.Body)
	}
	if w = call(New(s, true, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil), "", ""); w.Code != 403 {
		t.Fatal("CIDR restriction ignored")
	}
}

func TestToolRegistrationAuditAndLiveCIDRPolicy(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "config.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := New(s, true, nil, nil)
	request := func(method, params string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := request("tools/list", `{}`)
	for _, name := range []string{"db_query", "ssh_exec", "https_request", "k8s_request", "k8s_get", "argo_request", "mongo_find", "redis_scan", "sftp_read", "connection_test", "onepanel_request", "onepanel_logs", "onepanel_exec", "files_upload_status", "files_site_sync_status", "files_storage_profiles", "cloudflare_tools", "cloudflare_call", "cloudflare_batch_call"} {
		if !strings.Contains(w.Body.String(), name) {
			t.Fatalf("missing %s: %s", name, w.Body)
		}
	}
	w = request("tools/call", `{"name":"db_query","arguments":{"connection_id":42,"query":"secret-query-not-for-audit"}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "access denied") {
		t.Fatalf("denied tool: %d %s", w.Code, w.Body)
	}
	w = request("tools/call", `{"name":"cloudflare_call","arguments":{"connection_id":42,"tool_name":"execute","tool_arguments":{"code":"secret-code-not-for-audit","nested":{"count":9007199254740993}}}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "access denied") {
		t.Fatalf("Cloudflare object arguments rejected by MCP schema: %d %s", w.Code, w.Body)
	}
	var calls []store.Call
	if err = s.DB.Find(&calls).Error; err != nil || len(calls) != 2 || calls[1].Tool != "cloudflare_call" || calls[1].Status != "error" || calls[0].Status != "error" || calls[0].Tool != "db_query" || calls[0].Actor != "anonymous" {
		t.Fatalf("audit: %+v %v", calls, err)
	}
	if err = s.SaveAccessPolicy(t.Context(), store.AccessPolicy{AnonymousCIDRs: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	if w = request("tools/list", `{}`); w.Code != 403 {
		t.Fatal("live CIDR policy not enforced")
	}
	if err = s.SaveAccessPolicy(t.Context(), store.AccessPolicy{AnonymousCIDRs: []string{"invalid"}}); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
}

func TestColabInputSchemaAndGrants(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "config.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	secret, err := s.Encrypt([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	c := store.Connection{Type: store.Colab, Enabled: true, Secret: secret}
	if err = s.DB.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	key := store.Key{Enabled: true, Digest: store.Digest("test"), ConnectionIDs: []uint{c.ID}}
	if err = s.DB.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	call := func(anonymous bool, method, params string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		if !anonymous {
			r.Header.Set("Authorization", "Bearer test")
		}
		w := httptest.NewRecorder()
		New(s, anonymous, nil, nil).ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("unexpected HTTP %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	for _, anonymous := range []bool{false, true} {
		list := call(anonymous, "tools/list", "{}")
		for _, name := range []string{"colab_run", "colab_exec", "colab_sessions", "colab_session_create", "colab_session_stop", "colab_file_list", "colab_file_read", "colab_file_write", "colab_usage"} {
			if !strings.Contains(list, `"name":"`+name+`"`) {
				t.Error("missing", name)
			}
		}
	}
	const job = `{"name":"colab_run","arguments":{"connection_id":1,"gpu":"T4","env":{"FOO":"bar"},"files":[{"path":"x","content":"input"}],"fetch_files":["y"],"code":"private-code","timeout_seconds":5}}`
	if got := call(true, "tools/call", job); !strings.Contains(got, "access denied") {
		t.Fatal(got)
	}
	if got := call(false, "tools/call", job); !strings.Contains(got, "missing Colab authorization") {
		t.Fatal(got)
	}
	for _, args := range []string{`{"connection_id":1}`, `{"connection_id":1,"code":"print()","proxy_id":5}`, `{"connection_id":1,"code":"print()","files":[{"path":"x"}]}`} {
		if got := call(false, "tools/call", `{"name":"colab_run","arguments":`+args+`}`); !strings.Contains(got, "validating") {
			t.Fatal(got)
		}
	}
	if got := call(false, "tools/call", `{"name":"connection_test","arguments":{"connection_id":1}}`); !strings.Contains(got, "missing Colab authorization") {
		t.Fatal(got)
	}
	var calls []store.Call
	if err = s.DB.Find(&calls).Error; err != nil || len(calls) != 6 {
		t.Fatal("audit count", len(calls), err)
	}
	for _, r := range calls {
		if r.ConnectionID != 1 || r.Status != "error" {
			t.Error("audit", r)
		}
	}
}

func TestSiteSyncHTTPRoutesAndMCPTool(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "config.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var mu sync.Mutex
	objects := map[string][]byte{}
	mockS3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>wanghu-cocos</Name><IsTruncated>false</IsTruncated></ListBucketResult>`))
		case r.Method == http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			sum := md5.Sum(body)
			key := strings.TrimPrefix(r.URL.Path, "/wanghu-cocos/")
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer mockS3.Close()

	fs := files.New(s)
	if err := fs.SaveConfig(t.Context(), files.Config{
		Profile:        "wanghu-cocos",
		Enabled:        true,
		Endpoint:       mockS3.URL,
		Region:         "auto",
		Bucket:         "wanghu-cocos",
		AccessKey:      "r2-access-secret",
		SecretKey:      "r2-secret-value",
		Prefix:            "",
		ForcePathStyle:    true,
		AllowHTTP:         true,
		MaxFileSizeMB:     512,
		ProtectedPrefixes: []string{"avatar"},
	}); err != nil {
		t.Fatal(err)
	}

	token1, digest1, err := store.Token("ck_")
	if err != nil {
		t.Fatal(err)
	}
	token2, digest2, err := store.Token("ck_")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []store.Key{
		{Name: "agent-1", Digest: digest1, Enabled: true},
		{Name: "agent-2", Digest: digest2, Enabled: true},
	} {
		if err := s.DB.Create(&k).Error; err != nil {
			t.Fatal(err)
		}
	}

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for name, content := range map[string]string{
		"web-mobile/index.html":        "<html>ok</html>",
		"web-mobile/assets/app.a1b2c.js": "console.log(1)",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Authenticated listener (8081)
	authHandler := New(s, false, nil, nil)
	unauthReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/site-sync?profile=wanghu-cocos", bytes.NewReader(zipBuf.Bytes()))
	unauthW := httptest.NewRecorder()
	authHandler.ServeHTTP(unauthW, unauthReq)
	if unauthW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthW.Code)
	}

	badParamReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/site-sync?profile=wanghu-cocos&prune=maybe", bytes.NewReader(zipBuf.Bytes()))
	badParamReq.Header.Set("Authorization", "Bearer "+token1)
	badParamW := httptest.NewRecorder()
	authHandler.ServeHTTP(badParamW, badParamReq)
	if badParamW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid prune param, got %d", badParamW.Code)
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/site-sync?profile=wanghu-cocos&prune=false&strip_root=true", bytes.NewReader(zipBuf.Bytes()))
	postReq.Header.Set("Authorization", "Bearer "+token1)
	postW := httptest.NewRecorder()
	authHandler.ServeHTTP(postW, postReq)
	if postW.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", postW.Code, postW.Body.String())
	}
	var created files.SiteSyncTask
	if err := json.Unmarshal(postW.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.TaskID == "" || created.Profile != "wanghu-cocos" || created.Bucket != "wanghu-cocos" || created.Prefix != "" {
		t.Fatalf("unexpected created task: %+v", created)
	}

	// Owner isolation: another API key cannot read token1's task.
	otherReq := httptest.NewRequest(http.MethodGet, "http://localhost/mcp/site-sync-tasks/"+created.TaskID, nil)
	otherReq.Header.Set("Authorization", "Bearer "+token2)
	otherW := httptest.NewRecorder()
	authHandler.ServeHTTP(otherW, otherReq)
	if otherW.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for another API key, got %d", otherW.Code)
	}

	// Poll GET /mcp/site-sync-tasks/{id} until succeeded.
	deadline := time.Now().Add(5 * time.Second)
	var final files.SiteSyncTask
	for time.Now().Before(deadline) {
		getReq := httptest.NewRequest(http.MethodGet, "http://localhost/mcp/site-sync-tasks/"+created.TaskID, nil)
		getReq.Header.Set("Authorization", "Bearer "+token1)
		getW := httptest.NewRecorder()
		authHandler.ServeHTTP(getW, getReq)
		if getW.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", getW.Code, getW.Body.String())
		}
		if err := json.Unmarshal(getW.Body.Bytes(), &final); err != nil {
			t.Fatal(err)
		}
		if final.Status == "succeeded" || final.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if final.Status != "succeeded" || final.UploadedFiles != 2 {
		t.Fatalf("unexpected final task: %+v", final)
	}

	// Query via MCP tool files_site_sync_status.
	mcpReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files_site_sync_status","arguments":{"task_id":"`+created.TaskID+`"}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+token1)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	mcpW := httptest.NewRecorder()
	authHandler.ServeHTTP(mcpW, mcpReq)
	if mcpW.Code != http.StatusOK || !strings.Contains(mcpW.Body.String(), `"status":"succeeded"`) || !strings.Contains(mcpW.Body.String(), `"protected_prefixes":["avatar/"]`) || strings.Contains(mcpW.Body.String(), "r2-secret-value") {
		t.Fatalf("unexpected files_site_sync_status response: %d %s", mcpW.Code, mcpW.Body.String())
	}

	// Query via MCP tool files_storage_profiles and verify protected_prefixes is exposed without secrets.
	profReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"files_storage_profiles","arguments":{}}}`))
	profReq.Header.Set("Authorization", "Bearer "+token1)
	profReq.Header.Set("Content-Type", "application/json")
	profReq.Header.Set("Accept", "application/json, text/event-stream")
	profReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
	profW := httptest.NewRecorder()
	authHandler.ServeHTTP(profW, profReq)
	if profW.Code != http.StatusOK || !strings.Contains(profW.Body.String(), `"protected_prefixes":["avatar/"]`) || strings.Contains(profW.Body.String(), "r2-secret-value") {
		t.Fatalf("unexpected files_storage_profiles response: %d %s", profW.Code, profW.Body.String())
	}

	// 2. Anonymous listener (8082) with CIDR restriction and allowed call.
	cidrBlocked := New(s, true, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)
	blockedReq := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/site-sync?profile=wanghu-cocos", bytes.NewReader(zipBuf.Bytes()))
	blockedW := httptest.NewRecorder()
	cidrBlocked.ServeHTTP(blockedW, blockedReq)
	if blockedW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on CIDR-blocked anonymous listener, got %d", blockedW.Code)
	}

	anonHandler := New(s, true, nil, nil)
	anonPost := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/site-sync?profile=wanghu-cocos&strip_root=true", bytes.NewReader(zipBuf.Bytes()))
	anonW := httptest.NewRecorder()
	anonHandler.ServeHTTP(anonW, anonPost)
	if anonW.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on anonymous listener, got %d: %s", anonW.Code, anonW.Body.String())
	}
	var anonTask files.SiteSyncTask
	if err := json.Unmarshal(anonW.Body.Bytes(), &anonTask); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		getReq := httptest.NewRequest(http.MethodGet, "http://localhost/mcp/site-sync-tasks/"+anonTask.TaskID, nil)
		getW := httptest.NewRecorder()
		anonHandler.ServeHTTP(getW, getReq)
		if getW.Code != http.StatusOK {
			t.Fatalf("expected 200 on anon status, got %d", getW.Code)
		}
		if err := json.Unmarshal(getW.Body.Bytes(), &anonTask); err != nil {
			t.Fatal(err)
		}
		if anonTask.Status == "succeeded" || anonTask.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if anonTask.Status != "succeeded" {
		t.Fatalf("expected anon task succeeded, got %+v", anonTask)
	}
}
