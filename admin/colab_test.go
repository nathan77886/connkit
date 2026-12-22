package admin

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nathan77886/connkit/internal/store"
)

func TestColabManagement(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "config.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	app, err := New(s, "admin", "a-test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err = app.Build(); err != nil {
		t.Fatal(err)
	}
	token := ""
	call := func(method, path, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), "private-value") {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if status == 200 && strings.Contains(path, "/colab/") && w.Header().Get("Cache-Control") != "no-store" {
			t.Error("cacheable response")
		}
		return w.Body.String()
	}
	const root = "/api/v1/connections"
	const base = root + "/1/colab"
	for _, prefix := range []string{base, "/api/connections/1/colab"} {
		for path, method := range map[string]string{"/status": "GET", "/oauth/start": "POST", "/oauth/exchange": "POST", "/credentials/import": "POST", "/credentials": "DELETE"} {
			call(method, prefix+path, "{}", 401)
		}
	}
	var auth struct{ Data struct{ Token string } }
	if err = json.Unmarshal([]byte(call("POST", "/api/v1/auth/login", `{"username":"admin","password":"a-test-password-123"}`, 200)), &auth); err != nil {
		t.Fatal(err)
	}
	token = auth.Data.Token
	call("POST", root, `{"name":"bad","type":"colab","settings":{"max_session_ttl_minutes":721}}`, 400)
	call("POST", root, `{"name":"bad","type":"colab","settings":{"base_url":"http://evil"}}`, 400)
	call("POST", root, `{"name":"test","group":"ml","type":"colab","enabled":true,"settings":{"default_accelerator":"L4"}}`, 200)
	st := call("GET", "/api/connections/1/colab/status", "", 200)
	if !strings.Contains(st, `"max_session_ttl_minutes":60`) || !strings.Contains(st, `"authorized":false`) {
		t.Error(st)
	}
	call("POST", root+"/1/test", "{}", 400)
	if !strings.Contains(call("POST", base+"/oauth/start", "{}", 200), "accounts.google.com") {
		t.Error("missing Google link")
	}
	call("POST", base+"/oauth/exchange", `{"code":"private-value","state":"wrong"}`, 400)
	call("POST", base+"/credentials/import", `{"type":"authorized_user"}`, 400)
	const adc = `{"type":"authorized_user","client_id":"test","client_secret":"private-value","refresh_token":"private-value"}`
	call("POST", base+"/credentials/import", adc, 200)
	if !strings.Contains(call("GET", base+"/status", "", 200), `"refreshable":true`) {
		t.Error("missing ADC")
	}
	call("DELETE", base+"/credentials", "", 200)
	if !strings.Contains(call("GET", base+"/status", "", 200), `"authorized":false`) {
		t.Error("not cleared")
	}
	call("POST", base+"/credentials/import", adc, 200)
	call("DELETE", root+"/1", "", 200)
	var count int64
	if err = s.DB.Model(&store.Setting{}).Where("name like ?", "colab:%").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("orphaned authorization %d %v", count, err)
	}
}
