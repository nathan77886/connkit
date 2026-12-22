package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nathan77886/connkit/internal/store"
)

func TestCLIInitKeygenValidatePushPullExport(t *testing.T) {
	dir := t.TempDir()
	master := base64.StdEncoding.EncodeToString(make([]byte, 32))

	// Mock R2 S3 endpoint.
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
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	t.Setenv("CONNKIT_MASTER_KEY", master)
	t.Setenv("CONNKIT_R2_ENDPOINT", srv.URL)
	t.Setenv("CONNKIT_R2_BUCKET", "connkit-test")
	t.Setenv("CONNKIT_R2_KEY", "connkit/config.json")
	t.Setenv("CONNKIT_R2_ACCESS_KEY_ID", "ak")
	t.Setenv("CONNKIT_R2_SECRET_ACCESS_KEY", "sk")
	t.Setenv("CONNKIT_R2_ALLOW_HTTP", "true")

	cfgPath := filepath.Join(dir, "config.local.json")
	if err := run([]string{"init", "--out", cfgPath}); err != nil {
		t.Fatalf("init: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions, got %v (%v)", info.Mode().Perm(), err)
	}

	// Add a connection and append a second key via keygen.
	bundle, err := readBundleFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Connections = append(bundle.Connections, store.BundleConnection{
		ID:       7,
		Name:     "demo-ssh",
		Type:     "ssh",
		Enabled:  true,
		Settings: json.RawMessage(`{"host":"203.0.113.10","port":22}`),
	})
	if err := writeJSONFile(cfgPath, bundle); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{"keygen", "--file", cfgPath, "--name", "ci-bot", "--connections", "all"}); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if err := run([]string{"validate", "--in", cfgPath}); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// Push to mock R2 and pull back to a different file.
	if err := run([]string{"push", "--in", cfgPath}); err != nil {
		t.Fatalf("push: %v", err)
	}
	pulledPath := filepath.Join(dir, "pulled.local.json")
	if err := run([]string{"pull", "--out", pulledPath}); err != nil {
		t.Fatalf("pull: %v", err)
	}
	pulled, err := readBundleFile(pulledPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(pulled.Connections) != 1 || pulled.Connections[0].ID != 7 || len(pulled.AllKeys()) != 2 {
		t.Fatalf("unexpected pulled bundle: %+v", pulled)
	}
	if pulled.APIKeys[0].Token == "" || pulled.APIKeys[1].Token == "" {
		t.Fatalf("expected plaintext tokens preserved in api_keys: %+v", pulled.APIKeys)
	}

	// Export from SQLite directly to R2.
	dbPath := filepath.Join(dir, "legacy.db")
	s, err := store.Open(dbPath, master, true)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := s.Encrypt(json.RawMessage(`{"host":"198.51.100.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&store.Connection{Name: "from-sqlite", Type: "https", Enabled: true, Secret: sec}).Error; err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	exportedPath := filepath.Join(dir, "exported.local.json")
	if err := run([]string{"export", "--driver", "sqlite", "--db-path", dbPath, "--out", exportedPath, "--push-r2"}); err != nil {
		t.Fatalf("export: %v", err)
	}
	exported, err := readBundleFile(exportedPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Connections) != 1 || exported.Connections[0].Name != "from-sqlite" {
		t.Fatalf("unexpected exported bundle: %+v", exported)
	}
}
