package operations

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func selfSignedCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mongo.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestResolveMongoConfigURIAndHostPort(t *testing.T) {
	proxyID := uint(7)

	t.Run("direct mongodb:// URI with database override", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			URI:      "mongodb://user:pass@mongo.example.net:27017/from_uri?authSource=admin",
			Database: "override_db",
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.isSRV {
			t.Fatal("expected isSRV=false")
		}
		if got.database != "override_db" {
			t.Fatalf("database = %q, want override_db", got.database)
		}
		if got.authSource != "admin" {
			t.Fatalf("authSource = %q, want admin", got.authSource)
		}
	})

	t.Run("proxied mongodb:// URI allowed", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			URI: "mongodb://mongo1.internal:27017,mongo2.internal:27017/app?replicaSet=rs0",
		}, &proxyID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.database != "app" {
			t.Fatalf("database = %q, want app", got.database)
		}
	})

	t.Run("direct mongodb+srv:// Atlas URI", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			URI: "mongodb+srv://atlasuser:s3cr3t%21@cluster0.abcde.mongodb.net/xiantu?retryWrites=true&w=majority&appName=Cluster0",
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.isSRV {
			t.Fatal("expected isSRV=true")
		}
		if got.database != "xiantu" {
			t.Fatalf("database = %q, want xiantu", got.database)
		}
	})

	t.Run("direct mongodb+srv:// Atlas URI without database path", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			URI:        "mongodb+srv://atlasuser:s3cr3t@cluster0.abcde.mongodb.net/?retryWrites=true&w=majority",
			AuthSource: "admin",
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.isSRV || got.database != "" || got.authSource != "admin" {
			t.Fatalf("unexpected resolved config: %+v", got)
		}
	})

	t.Run("proxied mongodb+srv:// rejected", func(t *testing.T) {
		_, err := resolveMongoConfig(Settings{
			URI: "mongodb+srv://atlasuser:s3cr3t@cluster0.abcde.mongodb.net/xiantu",
		}, &proxyID)
		if err == nil || !strings.Contains(err.Error(), "direct connection") {
			t.Fatalf("expected direct connection error, got %v", err)
		}
	})

	t.Run("mongodb+srv:// with port or multiple hosts rejected", func(t *testing.T) {
		for _, uri := range []string{
			"mongodb+srv://cluster0.abcde.mongodb.net:27017/app",
			"mongodb+srv://a.mongodb.net,b.mongodb.net/app",
		} {
			if _, err := resolveMongoConfig(Settings{URI: uri}, nil); err == nil {
				t.Fatalf("expected error for %s", uri)
			}
		}
	})

	t.Run("host and port backward compatibility", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			Host:     "mongo.example.net",
			Database: "app",
			Username: "u",
			Password: "p",
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.isSRV || got.uri != "mongodb://mongo.example.net:27017/" || got.database != "app" {
			t.Fatalf("unexpected resolved config: %+v", got)
		}

		gotCustom, err := resolveMongoConfig(Settings{
			Host: "mongo.example.net",
			Port: 27018,
		}, &proxyID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotCustom.uri != "mongodb://mongo.example.net:27018/" {
			t.Fatalf("uri = %q", gotCustom.uri)
		}
	})

	t.Run("host with srv:true", func(t *testing.T) {
		got, err := resolveMongoConfig(Settings{
			Host:       "cluster0.abcde.mongodb.net",
			SRV:        true,
			Database:   "xiantu",
			AuthSource: "admin",
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.isSRV || got.uri != "mongodb+srv://cluster0.abcde.mongodb.net/" {
			t.Fatalf("unexpected resolved config: %+v", got)
		}

		if _, err := resolveMongoConfig(Settings{Host: "cluster0.abcde.mongodb.net", SRV: true, Port: 27017}, nil); err == nil {
			t.Fatal("expected error when SRV has port")
		}
		if _, err := resolveMongoConfig(Settings{Host: "cluster0.abcde.mongodb.net", SRV: true}, &proxyID); err == nil {
			t.Fatal("expected error when SRV has proxy")
		}
	})

	t.Run("missing uri and host", func(t *testing.T) {
		if _, err := resolveMongoConfig(Settings{}, nil); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("unsupported scheme", func(t *testing.T) {
		if _, err := resolveMongoConfig(Settings{URI: "http://mongo.example.net"}, nil); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestResolveMongoConfigTLSPolicy(t *testing.T) {
	forbidden := []string{
		"mongodb://mongo.example.net:27017/app?tlsInsecure=true",
		"mongodb://mongo.example.net:27017/app?sslInsecure=true",
		"mongodb+srv://cluster0.example.mongodb.net/app?tlsAllowInvalidCertificates=true",
		"mongodb+srv://cluster0.example.mongodb.net/app?tlsAllowInvalidHostnames=1",
		"mongodb://mongo.example.net:27017/app?tlsCAFile=/etc/ssl/cert.pem",
		"mongodb://mongo.example.net:27017/app?tlsCertificateKeyFile=/tmp/key.pem",
	}
	for _, uri := range forbidden {
		if _, err := resolveMongoConfig(Settings{URI: uri}, nil); err == nil {
			t.Fatalf("expected forbidden TLS option to fail: %s", uri)
		}
	}

	// Explicit false on insecure flags is permitted.
	if _, err := resolveMongoConfig(Settings{
		URI: "mongodb+srv://cluster0.example.mongodb.net/app?tlsInsecure=FALSE&tlsAllowInvalidCertificates=false",
	}, nil); err != nil {
		t.Fatalf("expected false insecure flags to pass, got %v", err)
	}

	// Conflicting cfg.TLS=true with URI tls=false is rejected.
	if _, err := resolveMongoConfig(Settings{
		URI: "mongodb://mongo.example.net:27017/app?tls=false",
		TLS: true,
	}, nil); err == nil {
		t.Fatal("expected conflicting TLS config error")
	}
}

func TestApplyMongoOptionsAuthAndTLS(t *testing.T) {
	t.Run("separate credentials with auth_source override", func(t *testing.T) {
		cfg := Settings{
			URI:        "mongodb://mongo.example.net:27017/app?tls=true",
			Username:   "alice",
			Password:   "supersecret",
			AuthSource: "admin",
		}
		resolved, err := resolveMongoConfig(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		opts := options.Client().ApplyURI(resolved.uri)
		if err := applyMongoOptions(opts, resolved, cfg); err != nil {
			t.Fatal(err)
		}
		if opts.Auth == nil || opts.Auth.Username != "alice" || opts.Auth.Password != "supersecret" || opts.Auth.AuthSource != "admin" {
			t.Fatalf("unexpected auth: %+v", opts.Auth)
		}
		if opts.TLSConfig == nil || opts.TLSConfig.MinVersion < tls.VersionTLS12 || opts.TLSConfig.InsecureSkipVerify {
			t.Fatalf("unexpected TLS config: %+v", opts.TLSConfig)
		}
	})

	t.Run("separate credentials default authSource to database for backward compatibility", func(t *testing.T) {
		cfg := Settings{
			Host:     "mongo.example.net",
			Database: "legacy_db",
			Username: "bob",
			Password: "pw",
			CA:       selfSignedCertPEM(t),
		}
		resolved, err := resolveMongoConfig(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		opts := options.Client().ApplyURI(resolved.uri)
		if err := applyMongoOptions(opts, resolved, cfg); err != nil {
			t.Fatal(err)
		}
		if opts.Auth == nil || opts.Auth.AuthSource != "legacy_db" {
			t.Fatalf("expected authSource=legacy_db, got %+v", opts.Auth)
		}
		if opts.TLSConfig == nil || opts.TLSConfig.RootCAs == nil {
			t.Fatal("expected custom RootCAs when ca_pem is set")
		}
	})

	t.Run("URI credentials with settings auth_source override", func(t *testing.T) {
		cfg := Settings{
			URI:        "mongodb://uriuser:uripass@mongo.example.net:27017/app",
			AuthSource: "external_auth",
			TLS:        true,
		}
		resolved, err := resolveMongoConfig(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		opts := options.Client().ApplyURI(resolved.uri)
		if err := applyMongoOptions(opts, resolved, cfg); err != nil {
			t.Fatal(err)
		}
		if opts.Auth == nil || opts.Auth.Username != "uriuser" || opts.Auth.AuthSource != "external_auth" {
			t.Fatalf("unexpected auth: %+v", opts.Auth)
		}
		if opts.TLSConfig == nil || opts.TLSConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("unexpected TLS config: %+v", opts.TLSConfig)
		}
	})
}

func TestMongoCredentialRedactionAndErrors(t *testing.T) {
	redacted := redactMongoURI("failed connecting to mongodb+srv://atlasuser:TopSecret99@cluster0.abcde.mongodb.net/xiantu?retryWrites=true")
	if strings.Contains(redacted, "TopSecret99") || strings.Contains(redacted, "atlasuser") {
		t.Fatalf("credentials leaked: %s", redacted)
	}
	if !strings.Contains(redacted, "mongodb+srv://[REDACTED]@cluster0.abcde.mongodb.net/xiantu") {
		t.Fatalf("unexpected redacted URI: %s", redacted)
	}

	s, actor, c, _ := fixture(t)
	c.Type = "mongodb"
	secretPassword := "SuperSecretAtlasPass2026"
	raw, _ := json.Marshal(Settings{
		URI: "mongodb+srv://atlasuser:" + secretPassword + "@nonexistent.invalid/xiantu?retryWrites=true",
	})
	c.Secret, _ = s.Store.Encrypt(raw)
	s.Store.DB.Save(&c)

	_, err := s.Run(t.Context(), actor, "connection_test", Input{ConnectionID: c.ID})
	if err == nil {
		t.Fatal("expected error for nonexistent SRV host")
	}
	if strings.Contains(err.Error(), secretPassword) || strings.Contains(err.Error(), "atlasuser") {
		t.Fatalf("error leaked credentials: %v", err)
	}

	// Non-test tool without database fails before network with clean error.
	rawNoDB, _ := json.Marshal(Settings{
		URI: "mongodb+srv://atlasuser:" + secretPassword + "@cluster0.example.mongodb.net/?retryWrites=true",
	})
	c.Secret, _ = s.Store.Encrypt(rawNoDB)
	s.Store.DB.Save(&c)
	_, err = s.Run(t.Context(), actor, "mongo_collections", Input{ConnectionID: c.ID})
	if err == nil || !strings.Contains(err.Error(), "database required") {
		t.Fatalf("expected database required error, got %v", err)
	}
	if strings.Contains(err.Error(), secretPassword) {
		t.Fatalf("error leaked credentials: %v", err)
	}
}
