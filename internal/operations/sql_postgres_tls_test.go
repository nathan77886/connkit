package operations

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func generateTestCertAndCA(t *testing.T, dnsName string) (caPEM string, leafDER []byte, leafPEM string, keyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return caPEM, leafDER, leafPEM, keyPEM
}

func TestResolvePostgresTLSModes(t *testing.T) {
	caPEM, leafDER, leafPEM, keyPEM := generateTestCertAndCA(t, "pg-internal.example.local")
	_, otherLeafDER, _, _ := generateTestCertAndCA(t, "untrusted.example.local")

	t.Run("default empty ssl_mode preserves backward compatibility", func(t *testing.T) {
		mode, tc, err := resolvePostgresTLS(Settings{Host: "db.example.net", TLS: false})
		if err != nil || mode != "disable" || tc != nil {
			t.Fatalf("got mode=%q tc=%v err=%v", mode, tc, err)
		}

		mode, tc, err = resolvePostgresTLS(Settings{Host: "db.example.net", TLS: true})
		if err != nil || mode != "verify-full" || tc == nil || tc.ServerName != "db.example.net" || tc.InsecureSkipVerify || tc.MinVersion < tls.VersionTLS12 {
			t.Fatalf("got mode=%q tc=%+v err=%v", mode, tc, err)
		}
	})

	t.Run("explicit disable overrides tls=true", func(t *testing.T) {
		mode, tc, err := resolvePostgresTLS(Settings{Host: "db.example.net", TLS: true, SSLMode: "disable"})
		if err != nil || mode != "disable" || tc != nil {
			t.Fatalf("got mode=%q tc=%v err=%v", mode, tc, err)
		}
	})

	t.Run("require enables TLS 1.2+ with optional client cert", func(t *testing.T) {
		mode, tc, err := resolvePostgresTLS(Settings{
			Host:       "34.141.153.130",
			SSLMode:    "require",
			ClientCert: leafPEM,
			ClientKey:  keyPEM,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != "require" || tc == nil || !tc.InsecureSkipVerify || tc.MinVersion != tls.VersionTLS12 || len(tc.Certificates) != 1 {
			t.Fatalf("unexpected require config: mode=%q tc=%+v", mode, tc)
		}

		if _, _, err := resolvePostgresTLS(Settings{Host: "34.141.153.130", SSLMode: "require", ClientCert: "bad"}); err == nil {
			t.Fatal("expected invalid client certificate error")
		}
	})

	t.Run("verify-ca checks cert chain without hostname verification", func(t *testing.T) {
		mode, tc, err := resolvePostgresTLS(Settings{
			Host:    "34.141.153.130",
			SSLMode: "verify-ca",
			CA:      caPEM,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != "verify-ca" || tc == nil || !tc.InsecureSkipVerify || tc.VerifyPeerCertificate == nil || tc.MinVersion != tls.VersionTLS12 {
			t.Fatalf("unexpected verify-ca config: mode=%q tc=%+v", mode, tc)
		}
		// Leaf cert signed by trusted CA with non-matching DNS name must pass verify-ca.
		if err := tc.VerifyPeerCertificate([][]byte{leafDER}, nil); err != nil {
			t.Fatalf("expected trusted CA cert to pass verify-ca: %v", err)
		}
		// Leaf cert signed by untrusted CA must fail verify-ca.
		if err := tc.VerifyPeerCertificate([][]byte{otherLeafDER}, nil); err == nil {
			t.Fatal("expected untrusted CA cert to fail verify-ca")
		}
		// Empty certificate list must fail.
		if err := tc.VerifyPeerCertificate(nil, nil); err == nil {
			t.Fatal("expected empty cert list to fail verify-ca")
		}
	})

	t.Run("verify-full enforces hostname and CA", func(t *testing.T) {
		mode, tc, err := resolvePostgresTLS(Settings{
			Host:    "pg.example.net",
			SSLMode: "VERIFY-FULL",
			CA:      caPEM,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != "verify-full" || tc == nil || tc.InsecureSkipVerify || tc.ServerName != "pg.example.net" || tc.RootCAs == nil {
			t.Fatalf("unexpected verify-full config: mode=%q tc=%+v", mode, tc)
		}
	})

	t.Run("invalid ssl_mode rejected", func(t *testing.T) {
		for _, bad := range []string{"prefer", "allow", "invalid", "verify-none"} {
			if _, _, err := resolvePostgresTLS(Settings{Host: "db.example.net", SSLMode: bad}); err == nil || !strings.Contains(err.Error(), "unsupported PostgreSQL ssl_mode") {
				t.Fatalf("expected rejection for ssl_mode=%q, got %v", bad, err)
			}
		}
	})
}
