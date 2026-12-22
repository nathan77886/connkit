package colab

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nathan77886/connkit/internal/store"
	"golang.org/x/oauth2"
)

func fixture(t *testing.T, h http.Handler) (Service, store.Connection) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	raw, err := db.Encrypt([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	c := store.Connection{Type: store.Colab, Enabled: true, Secret: raw}
	if err = db.DB.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	d := tls.Dialer{Config: srv.Client().Transport.(*http.Transport).TLSClientConfig}
	svc := Service{Store: db, testTLS: func(ctx context.Context, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	return svc, c
}

var adc = ADC{Type: "authorized_user", ClientID: "test.apps.googleusercontent.com", ClientSecret: "adc-secret", RefreshToken: "adc-refresh", QuotaProject: "test"}

func TestOAuthAndADC(t *testing.T) {
	var challenge string
	var refresh, exchange atomic.Int32
	svc, c := fixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "oauth2.googleapis.com" || r.URL.Path != "/token" || r.Method != "POST" {
			t.Error("unexpected token request")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.FormValue("grant_type") {
		case "authorization_code":
			exchange.Add(1)
			if oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge || r.FormValue("code") != "one-time" || r.FormValue("redirect_uri") != google.RedirectURL {
				t.Error("invalid PKCE exchange")
			}
			fmt.Fprintf(w, `{"access_token":"first-access","refresh_token":"first-refresh","expires_in":3600,"token_type":"Bearer","id_token":"x.%s.x"}`, base64.RawURLEncoding.EncodeToString([]byte(`{"email":"test@example.org"}`)))
		case "refresh_token":
			refresh.Add(1)
			if r.FormValue("client_id") != adc.ClientID || r.FormValue("client_secret") != adc.ClientSecret || r.FormValue("refresh_token") != adc.RefreshToken {
				t.Error("incorrect ADC refresh")
			}
			fmt.Fprint(w, `{"access_token":"second-access","refresh_token":"rotated-refresh","expires_in":3600,"token_type":"Bearer"}`)
		default:
			t.Error("unexpected OAuth grant")
		}
	}))
	ctx := t.Context()
	flow, err := svc.Start(ctx, c.ID, "owner")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(flow.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	challenge = q.Get("code_challenge")
	if u.Host != "accounts.google.com" || q.Get("state") != flow.State || q.Get("token_usage") != "remote" || q.Get("code_challenge_method") != "S256" || challenge == "" || len(strings.Fields(q.Get("scope"))) != 4 || strings.Contains(q.Get("scope"), "drive") {
		t.Fatal("incorrect OAuth URL")
	}
	for _, pair := range [][2]string{{"other", flow.State}, {"owner", "bad"}} {
		if svc.Exchange(ctx, c.ID, pair[0], pair[1], "one-time") == nil {
			t.Fatal("invalid state accepted")
		}
	}
	if err = svc.Exchange(ctx, c.ID, "owner", flow.State, "one-time"); err != nil {
		t.Fatal(err)
	}
	if svc.Exchange(ctx, c.ID, "owner", flow.State, "one-time") == nil || exchange.Load() != 1 {
		t.Fatal("replayed exchange")
	}
	st, err := svc.Status(ctx, c.ID)
	wire, _ := json.Marshal(st)
	if err != nil || !st.Authorized || !st.Refreshable || st.Expiry == nil || st.Email != "test@example.org" || strings.Contains(string(wire), "first-") {
		t.Fatalf("bad status %+v %v", st, err)
	}
	if err = svc.Import(ctx, c.ID, ADC{Type: "service_account"}); err == nil {
		t.Fatal("bad ADC")
	}
	if err = svc.Import(ctx, c.ID, adc); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			tok, e := svc.access(ctx, c)
			if e != nil || tok != "second-access" {
				t.Errorf("access: %v", e)
			}
		})
	}
	group.Wait()
	if refresh.Load() != 1 {
		t.Fatalf("refresh count %d", refresh.Load())
	}
	var row store.Setting
	var saved authorization
	if err = svc.Store.DB.First(&row, "name = ?", key(c.ID)).Error; err != nil || strings.Contains(row.Secret, "adc-secret") || svc.Store.Decrypt(row.Secret, &saved) != nil || saved.Token.RefreshToken != "rotated-refresh" || saved.QuotaProject != "test" {
		t.Fatal("bad encrypted round-trip", err)
	}
	if err = svc.Clear(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.access(ctx, c); err == nil {
		t.Error("cleared credentials reused")
	}
}

func TestDestinationsAndProxyEnforcement(t *testing.T) {
	for _, raw := range []string{"http://ok.googleusercontent.com", "https://127.0.0.1", "https://a.googleusercontent.com.evil.test", "https://a.googleusercontent.com:8443", "https://name@x.googleusercontent.com", "https://evilgoogleusercontent.com", "https://oauth2.googleapis.com", "https://x.googleusercontent.com/?secret=1"} {
		if _, err := (proxy{URL: raw, Token: "secret"}).endpoint("kernels", nil); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	var count atomic.Int32
	svc, c := fixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		http.Redirect(w, r, "https://other.googleusercontent.com/new", http.StatusFound)
	}))
	if _, err := svc.dialTLS(t.Context(), c, "example.org:443"); err == nil {
		t.Fatal("unlisted host permitted")
	}
	if _, err := svc.forConnection(c).read(t.Context(), proxy{"https://test.googleusercontent.com", "sensitive-token"}, "hello"); !errors.Is(err, statusError(302)) || count.Load() != 1 {
		t.Fatal("followed redirect", err)
	}
	targets := make(chan string, 3)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			t.Error("expected CONNECT")
		}
		targets <- r.Host
		w.WriteHeader(403)
	}))
	defer proxyServer.Close()
	addr := proxyServer.Listener.Addr().(*net.TCPAddr)
	secret, err := svc.Store.Encrypt([]byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, addr.Port)))
	if err != nil {
		t.Fatal(err)
	}
	p := store.Proxy{Type: "http", Secret: secret}
	if err = svc.Store.DB.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	c.ProxyID = &p.ID
	if err = svc.Store.DB.Save(&c).Error; err != nil {
		t.Fatal(err)
	}
	svc.testTLS = nil
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err = svc.Import(ctx, c.ID, adc); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.access(ctx, c); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatal("refresh bypassed proxy", err)
	}
	if err = svc.update(ctx, c.ID, func(_ Service, _ store.Connection, a *authorization) error { a.Token.AccessToken = "dummy"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.forConnection(c).usage(ctx); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatal("usage bypassed proxy", err)
	}
	if _, err = svc.dialTLS(ctx, c, "a.prod.colab.googleusercontent.com:443"); err == nil {
		t.Fatal("WebSocket bypassed proxy")
	}
	for _, want := range []string{"oauth2.googleapis.com:443", "colab.research.google.com:443", "a.prod.colab.googleusercontent.com:443"} {
		select {
		case got := <-targets:
			if got != want {
				t.Errorf("got %s want %s", got, want)
			}
		case <-ctx.Done():
			t.Fatal("missing CONNECT", want)
		}
	}
}
