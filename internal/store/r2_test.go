package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memoryR2Client struct {
	mu      sync.Mutex
	objects map[string][]byte
	etags   map[string]string
	gets    atomic.Int32
	puts    atomic.Int32
	failGet bool
}

func newMemoryR2Client() *memoryR2Client {
	return &memoryR2Client{
		objects: make(map[string][]byte),
		etags:   make(map[string]string),
	}
}

func (m *memoryR2Client) key(bucket, key string) string { return bucket + "/" + key }

func (m *memoryR2Client) GetObject(_ context.Context, bucket, key, ifNoneMatch string) ([]byte, string, error) {
	m.gets.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failGet {
		return nil, "", io.ErrUnexpectedEOF
	}
	k := m.key(bucket, key)
	body, ok := m.objects[k]
	if !ok {
		return nil, "", io.EOF
	}
	etag := m.etags[k]
	if ifNoneMatch != "" && ifNoneMatch == etag {
		return nil, etag, ErrNotModified
	}
	return append([]byte(nil), body...), etag, nil
}

func (m *memoryR2Client) PutObject(_ context.Context, bucket, key string, body []byte) (string, error) {
	m.puts.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	k := m.key(bucket, key)
	m.objects[k] = append([]byte(nil), body...)
	m.etags[k] = etag
	return etag, nil
}

func testMasterKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestEnvelopeEncryptionAndValidation(t *testing.T) {
	master := testMasterKey(1)
	wrongMaster := testMasterKey(9)

	proxyID := uint(1)
	bundle := ConfigBundle{
		Version: BundleVersion,
		Keys: []BundleKey{
			{ID: 1, Name: "agent", Token: "ck_plaintext_secret_token", Enabled: BoolPtr(true), ConnectionIDs: []uint{10}},
		},
		Proxies: []BundleProxy{
			{ID: 1, Name: "jump", Type: "http", Settings: json.RawMessage(`{"host":"proxy.example.com","port":8080,"password":"proxy-secret"}`)},
		},
		Connections: []BundleConnection{
			{ID: 10, Name: "prod-ssh", Type: "ssh", ProxyID: &proxyID, Enabled: true, Settings: json.RawMessage(`{"host":"1.2.3.4","password":"ssh-secret"}`)},
		},
		StorageProfiles: map[string]json.RawMessage{
			"default": json.RawMessage(`{"enabled":true,"endpoint":"https://r2.example.com","bucket":"b","access_key":"ak","secret_key":"sk"}`),
		},
	}

	envBytes, err := EncryptEnvelope(bundle, master)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	envStr := string(envBytes)
	for _, secret := range []string{"ck_plaintext_secret_token", "proxy-secret", "ssh-secret", "sk"} {
		if strings.Contains(envStr, secret) {
			t.Fatalf("ciphertext envelope leaked secret %q", secret)
		}
	}

	if _, err := DecryptEnvelope(envBytes, wrongMaster); err == nil {
		t.Fatal("expected decryption failure with wrong master key")
	}

	decoded, err := DecryptEnvelope(envBytes, master)
	if err != nil {
		t.Fatalf("DecryptEnvelope: %v", err)
	}
	if decoded.Keys[0].Token != "" {
		t.Fatal("plaintext token was not stripped before encryption")
	}
	if decoded.Keys[0].Digest != Digest("ck_plaintext_secret_token") {
		t.Fatalf("unexpected key digest: %s", decoded.Keys[0].Digest)
	}
	if decoded.Keys[0].Prefix != "ck_plain" {
		t.Fatalf("unexpected key prefix: %s", decoded.Keys[0].Prefix)
	}

	// Proxy cycle detection
	id1, id2 := uint(1), uint(2)
	cyclic := ConfigBundle{
		Version: BundleVersion,
		Proxies: []BundleProxy{
			{ID: 1, Name: "a", Type: "http", UpstreamID: &id2, Settings: json.RawMessage(`{}`)},
			{ID: 2, Name: "b", Type: "http", UpstreamID: &id1, Settings: json.RawMessage(`{}`)},
		},
	}
	if err := ValidateBundle(&cyclic); err == nil {
		t.Fatal("expected cycle validation error")
	}
}

func TestR2StoreCacheETagHotReloadAndExport(t *testing.T) {
	master := testMasterKey(3)
	ctx := context.Background()

	// Seed a SQLite store and export it into a ConfigBundle.
	sqliteStore, err := Open(filepath.Join(t.TempDir(), "source.db"), master, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sqliteStore.Close()

	proxySecret, err := sqliteStore.Encrypt(json.RawMessage(`{"host":"proxy.example.com","port":8080}`))
	if err != nil {
		t.Fatal(err)
	}
	proxy := Proxy{Name: "p1", Type: "http", Secret: proxySecret}
	if err := sqliteStore.DB.Create(&proxy).Error; err != nil {
		t.Fatal(err)
	}

	connSecret, err := sqliteStore.Encrypt(json.RawMessage(`{"host":"db.example.com","port":5432,"password":"db-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	conn := Connection{Name: "pg-main", Type: "postgres", ProxyID: &proxy.ID, Enabled: true, Secret: connSecret}
	if err := sqliteStore.DB.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}

	token, digest, err := Token("ck_")
	if err != nil {
		t.Fatal(err)
	}
	key := Key{Name: "primary", Digest: digest, Prefix: token[:8], Enabled: true, ConnectionIDs: []uint{conn.ID}}
	if err := sqliteStore.DB.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	if err := sqliteStore.SaveAccessPolicy(ctx, AccessPolicy{AnonymousCIDRs: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	s3Secret, err := sqliteStore.Encrypt(json.RawMessage(`{"enabled":true,"endpoint":"https://r2.example.com","bucket":"uploads","access_key":"ak","secret_key":"sk"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := sqliteStore.UpsertSetting(ctx, "s3", s3Secret); err != nil {
		t.Fatal(err)
	}

	bundle, err := sqliteStore.ExportBundle(ctx)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	envBytes, err := EncryptEnvelope(bundle, master)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}

	client := newMemoryR2Client()
	if _, err := client.PutObject(ctx, "cfg-bucket", DefaultR2Key, envBytes); err != nil {
		t.Fatal(err)
	}

	r2Store, err := OpenR2WithClient(client, "cfg-bucket", DefaultR2Key, 30*time.Second, master)
	if err != nil {
		t.Fatalf("OpenR2WithClient: %v", err)
	}
	defer r2Store.Close()

	// Verify controlled clock for TTL tests.
	now := time.Now()
	r2Store.r2.now = func() time.Time { return now }
	r2Store.r2.lastCheck = now

	if client.gets.Load() != 1 {
		t.Fatalf("expected 1 initial GetObject, got %d", client.gets.Load())
	}

	// Within TTL: should hit memory cache without calling R2.
	conns, err := r2Store.AuthorizedConnections(ctx, token, false)
	if err != nil || len(conns) != 1 || conns[0].Name != "pg-main" {
		t.Fatalf("AuthorizedConnections: %v %v", conns, err)
	}
	if client.gets.Load() != 1 {
		t.Fatalf("expected cached read without extra GetObject, got %d", client.gets.Load())
	}

	// Advance past TTL: conditional GetObject returns 304 Not Modified.
	now = now.Add(31 * time.Second)
	p, err := r2Store.ProxyByID(ctx, proxy.ID)
	if err != nil || p.Name != "p1" {
		t.Fatalf("ProxyByID: %+v %v", p, err)
	}
	if client.gets.Load() != 2 {
		t.Fatalf("expected 1 conditional refresh after TTL, got %d", client.gets.Load())
	}

	// Update R2 object with a second connection and trigger explicit Refresh.
	bundle.Connections = append(bundle.Connections, BundleConnection{
		ID: 99, Name: "redis-cache", Type: "redis", Enabled: true, Settings: json.RawMessage(`{"host":"redis.example.com"}`),
	})
	bundle.APIKeys[0].ConnectionIDs = append(bundle.APIKeys[0].ConnectionIDs, 99)
	updatedEnv, err := EncryptEnvelope(bundle, master)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PutObject(ctx, "cfg-bucket", DefaultR2Key, updatedEnv); err != nil {
		t.Fatal(err)
	}

	updated, etag, err := r2Store.Refresh(ctx)
	if err != nil || !updated || etag == "" {
		t.Fatalf("Refresh: updated=%v etag=%q err=%v", updated, etag, err)
	}
	conns, err = r2Store.AuthorizedConnections(ctx, token, false)
	if err != nil || len(conns) != 2 {
		t.Fatalf("expected 2 connections after hot refresh, got %d (%v)", len(conns), err)
	}

	// Verify transient R2 outage falls back to cached snapshot.
	client.failGet = true
	now = now.Add(60 * time.Second)
	conns, err = r2Store.AuthorizedConnections(ctx, token, false)
	if err != nil || len(conns) != 2 {
		t.Fatalf("expected cached fallback on transient R2 error, got %d (%v)", len(conns), err)
	}
	client.failGet = false

	// Verify file transfer state & call audit in R2 mode.
	file := File{ID: "file_1", Owner: "owner1", ConnectionID: conn.ID, Status: "prepared", ExpiresAt: now.Add(time.Hour)}
	if err := r2Store.CreateFile(ctx, &file); err != nil {
		t.Fatal(err)
	}
	ok, err := r2Store.TransitionFileStatus(ctx, "file_1", "prepared", "delivering")
	if err != nil || !ok {
		t.Fatalf("TransitionFileStatus: ok=%v err=%v", ok, err)
	}
	ok, err = r2Store.TransitionFileStatus(ctx, "file_1", "prepared", "delivering")
	if err != nil || ok {
		t.Fatalf("expected second transition from prepared to fail")
	}

	call := Call{Actor: "key:1", ConnectionID: conn.ID, Tool: "db_query", Status: "running"}
	if err := r2Store.RecordCall(ctx, &call); err != nil || call.ID == 0 {
		t.Fatalf("RecordCall: %+v %v", call, err)
	}
	if err := r2Store.FinishCall(ctx, call.ID, "success", 42); err != nil {
		t.Fatalf("FinishCall: %v", err)
	}

	// Verify write-through of settings (e.g. Cloudflare OAuth refresh token rotation).
	putsBefore := client.puts.Load()
	oauthSecret, err := r2Store.Encrypt(json.RawMessage(`{"token":{"access_token":"new-tok"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := r2Store.UpsertSetting(ctx, "cloudflare_mcp:auth:22", oauthSecret); err != nil {
		t.Fatalf("UpsertSetting: %v", err)
	}
	if client.puts.Load() != putsBefore+1 {
		t.Fatalf("expected write-through PutObject on UpsertSetting")
	}
}

func TestS3R2ClientHTTPProtocol(t *testing.T) {
	var (
		mu   sync.Mutex
		body []byte
		etag string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			body = data
			sum := sha256.Sum256(data)
			etag = `"` + hex.EncodeToString(sum[:8]) + `"`
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.Header.Get("If-None-Match") == etag && etag != "" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	cfg := R2Config{
		Endpoint:        srv.URL,
		Region:          "auto",
		Bucket:          "connkit-config",
		Key:             DefaultR2Key,
		AccessKeyID:     "test-ak",
		SecretAccessKey: "test-sk",
		ForcePathStyle:  true,
		AllowHTTP:       true,
		CacheTTL:        time.Minute,
	}
	client, err := NewR2Client(cfg)
	if err != nil {
		t.Fatalf("NewR2Client: %v", err)
	}
	ctx := context.Background()
	putETag, err := client.PutObject(ctx, cfg.Bucket, cfg.Key, []byte(`{"ok":true}`))
	if err != nil || putETag == "" {
		t.Fatalf("PutObject: etag=%q err=%v", putETag, err)
	}
	got, getETag, err := client.GetObject(ctx, cfg.Bucket, cfg.Key, "")
	if err != nil || string(got) != `{"ok":true}` || getETag != putETag {
		t.Fatalf("GetObject: body=%q etag=%q err=%v", got, getETag, err)
	}
	_, _, err = client.GetObject(ctx, cfg.Bucket, cfg.Key, getETag)
	if err != ErrNotModified {
		t.Fatalf("expected ErrNotModified on matching ETag, got %v", err)
	}
}

func TestR2PlaintextMultiTokenWildcardAndWriteThrough(t *testing.T) {
	ctx := context.Background()
	rawJSON := []byte(`{
  "version": 1,
  "api_keys": [
    {
      "name": "primary-agent",
      "token": "ck_primary_plaintext_token_123456",
      "connections": ["*"]
    },
    {
      "name": "scoped-agent",
      "token": "ck_scoped_plaintext_token_789012",
      "connections": [10]
    },
    {
      "name": "legacy-hash-agent",
      "token_hash": "` + Digest("ck_legacy_hashed_token_345678") + `",
      "connections": [20]
    },
    {
      "name": "disabled-agent",
      "token": "ck_disabled_token_999999",
      "enabled": false,
      "connections": ["*"]
    }
  ],
  "proxies": [],
  "connections": [
    {"id": 10, "name": "ssh-1", "type": "ssh", "enabled": true, "settings": {"host": "1.1.1.1"}},
    {"id": 20, "name": "pg-1", "type": "postgres", "enabled": true, "settings": {"host": "2.2.2.2"}},
    {"id": 30, "name": "off-1", "type": "ssh", "enabled": false, "settings": {"host": "3.3.3.3"}}
  ]
}`)

	client := newMemoryR2Client()
	if _, err := client.PutObject(ctx, "connkit-config", DefaultR2Key, rawJSON); err != nil {
		t.Fatal(err)
	}

	// OpenR2WithClient with EMPTY masterKey must succeed for plaintext JSON.
	s, err := OpenR2WithClient(client, "connkit-config", DefaultR2Key, time.Minute, "")
	if err != nil {
		t.Fatalf("OpenR2WithClient without masterKey: %v", err)
	}
	defer s.Close()

	// Primary wildcard token sees all enabled connections (10 and 20, not disabled 30).
	conns, err := s.AuthorizedConnections(ctx, "ck_primary_plaintext_token_123456", false)
	if err != nil || len(conns) != 2 {
		t.Fatalf("wildcard token: len=%d err=%v", len(conns), err)
	}
	// Scoped plaintext token sees only connection 10.
	conns, err = s.AuthorizedConnections(ctx, "ck_scoped_plaintext_token_789012", false)
	if err != nil || len(conns) != 1 || conns[0].ID != 10 {
		t.Fatalf("scoped token: conns=%+v err=%v", conns, err)
	}
	// Legacy token_hash sees only connection 20.
	conns, err = s.AuthorizedConnections(ctx, "ck_legacy_hashed_token_345678", false)
	if err != nil || len(conns) != 1 || conns[0].ID != 20 {
		t.Fatalf("legacy hash token: conns=%+v err=%v", conns, err)
	}
	// Disabled token is rejected.
	if _, err := s.AuthorizedConnections(ctx, "ck_disabled_token_999999", false); err == nil {
		t.Fatal("expected disabled token to be rejected")
	}

	// OAuth setting write-through stays plaintext JSON and preserves plaintext tokens.
	sec, err := s.Encrypt(json.RawMessage(`{"Token":{"access_token":"refreshed"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertSetting(ctx, "colab:auth:39", sec); err != nil {
		t.Fatalf("UpsertSetting: %v", err)
	}
	written, _, err := client.GetObject(ctx, "connkit-config", DefaultR2Key, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "ck_primary_plaintext_token_123456") || !strings.Contains(string(written), "colab:auth:39") {
		t.Fatalf("write-through lost plaintext token or setting: %s", string(written))
	}

	// Colab lease lifecycle in R2 mode (no DB).
	lease := ColabLease{ConnectionID: 39, Endpoint: "m-s-abc", Owner: "key:1", ExpiresAt: time.Now().Add(-time.Second)}
	if err := s.CreateColabLease(ctx, &lease); err != nil {
		t.Fatalf("CreateColabLease: %v", err)
	}
	expired, err := s.ListExpiredColabLeases(ctx, time.Now())
	if err != nil || len(expired) != 1 || expired[0].Endpoint != "m-s-abc" {
		t.Fatalf("ListExpiredColabLeases: %+v %v", expired, err)
	}
	if err := s.DeleteColabLease(ctx, 39, "m-s-abc"); err != nil {
		t.Fatalf("DeleteColabLease: %v", err)
	}
	leases, err := s.ListColabLeases(ctx, 39)
	if err != nil || len(leases) != 0 {
		t.Fatalf("ListColabLeases after delete: %+v %v", leases, err)
	}
}
