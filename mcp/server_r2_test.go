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
			{ID: 1, Name: "cf-agent", Digest: digest, Prefix: token[:8], Enabled: true, ConnectionIDs: []uint{1, 2}},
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

	// Sanity check Ping
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}
