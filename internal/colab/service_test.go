package colab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nathan77886/connkit/internal/store"
	"golang.org/x/net/websocket"
)

const assigned = `{"endpoint":"runtime-1","accelerator":"T4","variant":1,"machineShape":1,"runtimeProxyInfo":{"url":"https://vm.prod.colab.googleusercontent.com","token":"runtime-secret","tokenExpiresInSeconds":900}}`

type backend struct {
	t                    *testing.T
	stop, assign, writes atomic.Int32
	failStop             atomic.Bool
	lostReply            atomic.Bool
	badHost              atomic.Bool
	cancel               context.CancelFunc
}

func newBackend(t *testing.T) (Service, store.Connection, *backend) {
	b := &backend{t: t}
	s, c := fixture(t, b)
	if err := s.Import(t.Context(), c.ID, adc); err != nil {
		t.Fatal(err)
	}
	return s, c, b
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := b.t
	if r.URL.Path == "/token" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"oauth-secret","expires_in":3600,"token_type":"Bearer"}`)
		return
	}
	q := r.URL.Query()
	if r.Header.Get("X-Colab-Client-Agent") != "colab-cli" || q.Get("authuser") != "0" {
		t.Error("missing Colab request metadata")
	}
	if strings.HasPrefix(r.URL.Path, "/tun/m/") {
		if r.Host != "colab.research.google.com" || r.Header.Get("Authorization") != "Bearer oauth-secret" {
			t.Error("bad control credentials")
		}
		if b.failStop.Load() && r.URL.Path == "/tun/m/unassign/runtime-1" && r.Method == "POST" {
			http.Error(w, "runtime-secret", http.StatusServiceUnavailable)
			return
		}
		if b.lostReply.Load() && r.URL.Path == "/tun/m/assign" {
			if r.Method == "POST" {
				b.assign.Add(1)
				w.WriteHeader(504)
				return
			}
			if b.assign.Load() != 0 {
				fmt.Fprint(w, assigned)
				return
			}
		}
		fmt.Fprint(w, ")]}'\n")
		switch r.URL.Path {
		case "/tun/m/ccu-info":
			fmt.Fprint(w, `{"currentBalance":99.75,"consumptionRateHourly":2.2,"assignmentsCount":1,"eligibleAccelerators":["T4"]}`)
		case "/tun/m/assignments":
			fmt.Fprint(w, `{"assignments":[`+assigned+`]}`)
		case "/tun/m/assign", "/tun/m/unassign/runtime-1":
			if r.Method == "GET" {
				fmt.Fprint(w, `{"token":"xsrf"}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.Header.Get("X-Goog-Colab-Token") != "xsrf" || string(body) != "{}" {
				t.Error("bad XSRF request")
			}
			if r.URL.Path == "/tun/m/assign" {
				if q.Get("variant") != "GPU" || q.Get("accelerator") != "T4" || q.Get("shape") != "hm" || len(q.Get("nbh")) != 44 {
					t.Errorf("bad assignment %v", q)
				}
				b.assign.Add(1)
				if b.badHost.Load() {
					fmt.Fprint(w, strings.Replace(assigned, "vm.prod.colab.googleusercontent.com", "127.0.0.1", 1))
					return
				}
				fmt.Fprint(w, assigned)
			} else {
				b.stop.Add(1)
				fmt.Fprint(w, "{}")
			}
		default:
			t.Error("unknown Colab path")
		}
		return
	}
	if r.Host != "vm.prod.colab.googleusercontent.com" || r.Header.Get("Authorization") == "Bearer oauth-secret" || q.Get("colab-runtime-proxy-token") != "runtime-secret" || r.Header.Get("X-Colab-Runtime-Proxy-Token") != "runtime-secret" {
		t.Error("bad runtime credentials")
	}
	switch r.URL.Path {
	case "/api/kernels":
		if r.Header.Get("Authorization") != "Bearer runtime-secret" {
			t.Error("kernel authorization missing")
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `[{"id":"python"}]`)
		} else {
			fmt.Fprint(w, `{"id":"python"}`)
		}
	case "/api/kernels/python/channels":
		if q.Get("session_id") == "" || q.Get("token") != "runtime-secret" {
			t.Error("missing kernel session")
		}
		websocket.Handler(b.socket).ServeHTTP(w, r)
	case "/api/contents/":
		fmt.Fprint(w, `{"type":"directory","content":[{"type":"file","name":"hello","path":"hello","size":2}]}`)
	case "/api/contents/hello":
		if r.Method == "PUT" {
			var f File
			if json.NewDecoder(r.Body).Decode(&f) != nil || f.Content != "aGk=" || f.Format != "base64" {
				t.Error("bad upload")
			}
			b.writes.Add(1)
			fmt.Fprint(w, "{}")
		} else {
			fmt.Fprint(w, `{"type":"file","content":"aGk=","format":"base64"}`)
		}
	default:
		http.NotFound(w, r)
	}
}

func (b *backend) socket(ws *websocket.Conn) {
	var req struct {
		Header  header
		Channel string
		Content struct {
			Code  string
			Stdin bool `json:"allow_stdin"`
		}
	}
	if err := websocket.JSON.Receive(ws, &req); err != nil {
		b.t.Error(err)
		return
	}
	if req.Channel != "shell" || req.Header.ID == "" || req.Header.Type != "execute_request" || req.Content.Stdin {
		b.t.Error("invalid execute_request")
	}
	code := req.Content.Code
	if strings.Contains(code, "wait") {
		if b.cancel != nil {
			b.cancel()
		}
		var discard string
		_ = websocket.Message.Receive(ws, &discard)
		return
	}
	emit := func(id, kind string, c map[string]any) {
		err := websocket.JSON.Send(ws, map[string]any{"header": map[string]string{"msg_type": kind}, "parent_header": map[string]string{"msg_id": id}, "content": c})
		if err != nil {
			b.t.Error(err)
		}
	}
	id := req.Header.ID
	// An unsolicited widget buffer must not interrupt the execution stream.
	widget := []byte(`{"header":{"msg_type":"comm_msg"}}`)
	frame := append([]byte{0, 0, 0, 2, 0, 0, 0, 12, 0, 0, 0, byte(12 + len(widget))}, widget...)
	if err := websocket.Message.Send(ws, append(frame, 42)); err != nil {
		b.t.Error(err)
	}
	emit("someone-else", "stream", map[string]any{"name": "stdout", "text": "unrelated"})
	if strings.Contains(code, "raise") {
		emit(id, "error", map[string]any{"ename": "ValueError", "evalue": "bad", "traceback": []string{"line 1", "line 2"}})
		emit(id, "status", map[string]any{"execution_state": "idle"})
		emit(id, "execute_reply", map[string]any{"status": "error"})
		return
	}
	if strings.Contains(code, "!echo") && !strings.Contains(code, `os.environ.update({"X":"hello"})`) {
		b.t.Error("missing env")
	}
	text := "ok"
	if code == "huge" {
		text = strings.Repeat("界", 100000)
	}
	emit(id, "stream", map[string]any{"name": "stdout", "text": text})
	emit(id, "stream", map[string]any{"name": "stderr", "text": "warn"})
	emit(id, "execute_result", map[string]any{"data": map[string]string{"text/plain": "42"}})
	emit(id, "execute_reply", map[string]any{"status": "ok"})
	emit(id, "status", map[string]any{"execution_state": "idle"})
}

var defaults = Settings{Accelerator: "T4", HighMem: true, MaxTTL: 10}

func TestSessionLifecycleAndConnectionTest(t *testing.T) {
	s, c, b := newBackend(t)
	ctx := t.Context()
	run := func(tool string, in Input) any {
		t.Helper()
		v, err := s.Run(ctx, c, "owner", tool, defaults, in)
		if err != nil {
			t.Fatal(tool, err)
		}
		return v
	}
	for _, name := range []string{"colab_usage", "connection_test"} {
		u := run(name, Input{}).(Usage)
		if *u.Balance != 99.75 || *u.Hourly != 2.2 || *u.Count != 1 || u.Accelerators[0] != "T4" {
			t.Error("bad usage")
		}
	}
	session := run("colab_session_create", Input{TTL: 2}).(Session)
	if session.ID != "runtime-1" || time.Until(*session.ExpiresAt) > 2*time.Minute || b.stop.Load() != 0 {
		t.Fatal("bad creation")
	}
	list := run("colab_sessions", Input{})
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "secret") || !strings.Contains(string(raw), "expires_at") {
		t.Error("unsafe list", string(raw))
	}
	in := Input{SessionID: session.ID}
	if _, err := s.Run(ctx, c, "other", "colab_session_stop", defaults, in); err == nil {
		t.Fatal("wrong owner")
	}
	if run("colab_file_list", in).([]entry)[0].Path != "hello" {
		t.Fatal("bad dir")
	}
	in.File = File{"hello", "hi", "text"}
	run("colab_file_write", in)
	if run("colab_file_read", in).(File).Content != "aGk=" {
		t.Fatal("bad read")
	}
	in.Code = "huge"
	ex := run("colab_exec", in).(Execution)
	if !ex.Truncated || len(ex.Stdout) > 96<<10 {
		t.Error("output not bounded")
	}
	run("colab_session_stop", in)
	run("colab_session_create", Input{TTL: 1})
	if err := s.Store.DB.Model(&store.ColabLease{}).Where("connection_id = ?", c.ID).Update("expires_at", time.Now().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	closeReaper := s.StartReaper(ctx)
	deadline := time.Now().Add(3 * time.Second)
	var n int64
	for time.Now().Before(deadline) {
		if err := s.Store.DB.Model(&store.ColabLease{}).Count(&n).Error; err == nil && n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	closeReaper()
	if err := s.Store.DB.Model(&store.ColabLease{}).Count(&n).Error; err != nil || n != 0 || b.stop.Load() != 2 {
		t.Fatal("lease not released", err, n)
	}
}

func TestRunAlwaysReleases(t *testing.T) {
	for _, code := range []string{"!echo $X", "raise", "wait timeout", "wait cancel", "bad fetch"} {
		t.Run(code, func(t *testing.T) {
			s, c, b := newBackend(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if code == "wait cancel" {
				b.cancel = cancel
			}
			in := Input{Job: Job{Script: Script{Code: code, Timeout: 1}, Env: map[string]string{"X": "hello"}, Files: []File{{"hello", "aGk=", "base64"}}, Fetch: []string{"hello"}}}
			if code == "bad fetch" {
				in.Fetch = []string{"missing"}
			}
			v, err := s.Run(ctx, c, "owner", "colab_run", defaults, in)
			if err != nil {
				t.Fatal(err)
			}
			r := v.(*RunResult)
			if !r.Terminated || b.stop.Load() != 1 || b.assign.Load() != 1 || b.writes.Load() != 1 || r.Duration <= 0 {
				t.Fatalf("job not released %+v", r)
			}
			switch code {
			case "!echo $X":
				if r.Stdout != "ok" || r.Stderr != "warn" || r.Result != "42" || len(r.Files) != 1 || r.Files[0].Content != "aGk=" {
					t.Fatalf("bad result %+v", r)
				}
			case "raise":
				if r.ErrorName != "ValueError" || r.ErrorValue != "bad" || r.Traceback != "line 1\nline 2" {
					t.Fatalf("lost error %+v", r)
				}
			default:
				if r.Failure == "" || strings.Contains(r.Failure, "runtime-secret") {
					t.Fatalf("bad failure %+v", r)
				}
			}
		})
	}
}

func TestValidationBeforeAllocation(t *testing.T) {
	s, c, b := newBackend(t)
	for _, h := range []Hardware{{GPU: "bad"}, {TPU: "T4"}, {GPU: "T4", TPU: "V5E1"}} {
		if _, err := defaults.options(h); err == nil {
			t.Error("invalid hardware")
		}
	}
	for _, h := range []Hardware{{GPU: "L4"}, {TPU: "V6E1"}} {
		q, err := defaults.options(h)
		if err != nil || q.Has("shape") {
			t.Error("invalid shape")
		}
	}
	for _, in := range []Input{{TTL: 11}, {Job: Job{Fetch: []string{"../a"}}}, {Job: Job{Files: []File{{"x", "@@", "base64"}}}}, {Job: Job{Files: []File{{"x", strings.Repeat("a", fileLimit+1), "text"}}}}, {Job: Job{Script: Script{Timeout: 241}}}} {
		in.Code = "pass"
		if _, err := s.Run(t.Context(), c, "owner", "colab_run", defaults, in); err == nil {
			t.Error("accepted invalid job")
		}
	}
	if b.assign.Load() != 0 {
		t.Fatal("allocated before validating job")
	}
}

func TestReleaseRecovery(t *testing.T) {
	for _, scenario := range []string{"failed stop", "allocation response lost", "untrusted runtime"} {
		t.Run(scenario, func(t *testing.T) {
			s, c, b := newBackend(t)
			b.failStop.Store(scenario == "failed stop")
			b.lostReply.Store(scenario == "allocation response lost")
			b.badHost.Store(scenario == "untrusted runtime")
			out, err := s.Run(t.Context(), c, "owner", "colab_run", defaults, Input{Job: Job{Script: Script{Code: "pass"}}})
			if err != nil {
				t.Fatal(err)
			}
			r := out.(*RunResult)
			if b.assign.Load() != 1 {
				t.Fatalf("allocation replayed %d times", b.assign.Load())
			}
			if scenario == "failed stop" {
				if r.Terminated || r.CleanupError == "" || strings.Contains(r.CleanupError, "runtime-secret") {
					t.Fatalf("bad cleanup result %+v", r)
				}
				b.failStop.Store(false)
				if err = s.Store.DB.Model(&store.ColabLease{}).Where("connection_id = ?", c.ID).Update("expires_at", time.Now().Add(-time.Second)).Error; err != nil {
					t.Fatal(err)
				}
				s.reap(t.Context())
			} else if !r.Terminated || r.Failure == "" || r.Stdout != "" {
				t.Fatalf("unsafe job %+v", r)
			}
			if b.stop.Load() != 1 {
				t.Fatal("expected one successful release")
			}
		})
	}
}

func TestRuntimeProxyHostWhitelist(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://8080-gpu-t4-s-use1c0-2jqpuiszdoo3t-c.us-east1.prod.r.colab.dev", true},
		{"https://vm.prod.colab.googleusercontent.com", true},
		{"https://colab.dev", false},
		{"https://evilcolab.dev", false},
		{"https://127.0.0.1", false},
		{"http://vm.prod.r.colab.dev", false},
	}
	for _, tc := range cases {
		_, err := (proxy{URL: tc.url, Token: "tok"}).endpoint("kernels", nil)
		if got := err == nil; got != tc.want {
			t.Errorf("endpoint(%q) ok=%v, want %v (err=%v)", tc.url, got, tc.want, err)
		}
	}
}

func TestColabUsageEligibleListsAnd503CapacityError(t *testing.T) {
	s, c := fixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"oauth-secret","expires_in":3600,"token_type":"Bearer"}`)
		case r.URL.Path == "/tun/m/ccu-info":
			fmt.Fprint(w, ")]}'\n{\"currentBalance\":123.5,\"consumptionRateHourly\":0,\"assignmentsCount\":0,\"eligibleGpus\":[\"H100\",\"A100\",\"T4\"],\"eligibleTpus\":[\"V6E1\",\"V5E1\"]}")
		case r.URL.Path == "/tun/m/assign" && r.Method == "GET":
			fmt.Fprint(w, ")]}'\n{\"token\":\"xsrf-ok\"}")
		case r.URL.Path == "/tun/m/assign" && r.Method == "POST":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	if err := s.Import(t.Context(), c.ID, adc); err != nil {
		t.Fatal(err)
	}
	v, err := s.Run(t.Context(), c, "owner", "colab_usage", defaults, Input{})
	if err != nil {
		t.Fatalf("colab_usage failed: %v", err)
	}
	u := v.(Usage)
	if len(u.GPUs) != 3 || u.GPUs[0] != "H100" || len(u.TPUs) != 2 || u.TPUs[0] != "V6E1" {
		t.Fatalf("unexpected eligible lists: %+v", u)
	}
	hm := true
	_, err = s.Run(t.Context(), c, "owner", "colab_run", defaults, Input{Job: Job{Hardware: Hardware{GPU: "H100", HighMem: &hm}, Script: Script{Code: "print(1)"}}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") || !strings.Contains(err.Error(), "H100 (high-mem)") || !strings.Contains(err.Error(), "verified no runtime allocated") {
		t.Fatalf("expected clear 503 capacity error, got: %v", err)
	}
}
