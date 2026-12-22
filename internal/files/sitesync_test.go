package files

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockS3Object struct {
	Body         []byte
	ETag         string
	ContentType  string
	CacheControl string
}

type mockS3Server struct {
	server        *httptest.Server
	bucket        string
	mu            sync.Mutex
	objects       map[string]mockS3Object
	putOrder      []string
	deleteBatches [][]string
	failKeys      map[string]int // key -> remaining failures (negative = always fail 500)
	listPageSize  int
	putDelay      map[string]time.Duration
}

func newMockS3Server(bucket string) *mockS3Server {
	m := &mockS3Server{
		bucket:       bucket,
		objects:      make(map[string]mockS3Object),
		failKeys:     make(map[string]int),
		putDelay:     make(map[string]time.Duration),
		listPageSize: 3, // small page size to exercise ListObjectsV2 pagination
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

func (m *mockS3Server) close() {
	m.server.Close()
}

func (m *mockS3Server) seed(key string, data []byte, customETag string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	etag := customETag
	if etag == "" {
		sum := md5.Sum(data)
		etag = `"` + hex.EncodeToString(sum[:]) + `"`
	}
	m.objects[key] = mockS3Object{Body: append([]byte(nil), data...), ETag: etag}
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	prefixPath := "/" + m.bucket
	if r.URL.Path == prefixPath || r.URL.Path == prefixPath+"/" {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			m.handleListV2(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			m.handleDeleteObjects(w, r)
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, prefixPath+"/") {
		key := strings.TrimPrefix(r.URL.Path, prefixPath+"/")
		if r.Method == http.MethodPut {
			m.handlePutObject(w, r, key)
			return
		}
	}
	http.Error(w, "unsupported mock S3 request: "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
}

func (m *mockS3Server) handleListV2(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	token := r.URL.Query().Get("continuation-token")
	startIdx := 0
	if token != "" {
		var err error
		startIdx, err = strconv.Atoi(token)
		if err != nil {
			http.Error(w, "bad token", http.StatusBadRequest)
			return
		}
	}

	m.mu.Lock()
	var keys []string
	for k := range m.objects {
		if prefix == "" || strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	pageSize := m.listPageSize
	if pageSize <= 0 {
		pageSize = 1000
	}
	endIdx := startIdx + pageSize
	truncated := false
	nextToken := ""
	if endIdx < len(keys) {
		truncated = true
		nextToken = strconv.Itoa(endIdx)
	} else {
		endIdx = len(keys)
	}
	type xmlObj struct {
		Key  string `xml:"Key"`
		Size int    `xml:"Size"`
		ETag string `xml:"ETag"`
	}
	type listResult struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Xmlns                 string   `xml:"xmlns,attr"`
		Name                  string   `xml:"Name"`
		Prefix                string   `xml:"Prefix"`
		KeyCount              int      `xml:"KeyCount"`
		IsTruncated           bool     `xml:"IsTruncated"`
		NextContinuationToken string   `xml:"NextContinuationToken,omitempty"`
		Contents              []xmlObj `xml:"Contents"`
	}
	res := listResult{
		Xmlns:                 "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:                  m.bucket,
		Prefix:                prefix,
		KeyCount:              endIdx - startIdx,
		IsTruncated:           truncated,
		NextContinuationToken: nextToken,
	}
	for _, k := range keys[startIdx:endIdx] {
		obj := m.objects[k]
		res.Contents = append(res.Contents, xmlObj{
			Key:  k,
			Size: len(obj.Body),
			ETag: obj.ETag,
		})
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(res)
}

func (m *mockS3Server) handlePutObject(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	delay := m.putDelay[key]
	rem, hasFail := m.failKeys[key]
	if hasFail {
		if rem < 0 {
			m.mu.Unlock()
			http.Error(w, "injected persistent error", http.StatusInternalServerError)
			return
		}
		if rem > 0 {
			m.failKeys[key] = rem - 1
			m.mu.Unlock()
			http.Error(w, "injected transient throttle", http.StatusTooManyRequests)
			return
		}
	}
	m.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	sum := md5.Sum(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`

	m.mu.Lock()
	m.objects[key] = mockS3Object{
		Body:         body,
		ETag:         etag,
		ContentType:  r.Header.Get("Content-Type"),
		CacheControl: r.Header.Get("Cache-Control"),
	}
	m.putOrder = append(m.putOrder, key)
	m.mu.Unlock()

	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}

func (m *mockS3Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request) {
	type delReq struct {
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	var req delReq
	if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad delete xml", http.StatusBadRequest)
		return
	}
	var deleted []string
	m.mu.Lock()
	for _, o := range req.Objects {
		delete(m.objects, o.Key)
		deleted = append(deleted, o.Key)
	}
	m.deleteBatches = append(m.deleteBatches, deleted)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(`<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`))
}

func buildZipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func waitSiteSync(t *testing.T, s *Service, actor Actor, taskID string) SiteSyncTask {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.SiteSyncStatus(t.Context(), actor, taskID)
		if err != nil {
			t.Fatal(err)
		}
		if st.Status == "succeeded" || st.Status == "failed" {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("site sync task %s did not finish in time", taskID)
	return SiteSyncTask{}
}

func TestStorageConfigEmptyPrefixAndValidation(t *testing.T) {
	s := testStore(t)
	service := New(s)

	rootCfg := testConfig("https://r2.example")
	rootCfg.Profile = "wanghu-cocos"
	rootCfg.Bucket = "wanghu-cocos"
	rootCfg.Prefix = ""
	if err := service.SaveConfig(t.Context(), rootCfg); err != nil {
		t.Fatalf("save empty prefix failed: %v", err)
	}
	loaded, _, err := service.LoadConfig(t.Context(), "wanghu-cocos")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Prefix != "" {
		t.Fatalf("expected empty prefix to be preserved, got %q", loaded.Prefix)
	}

	profiles, err := service.ListProfiles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].Profile != "wanghu-cocos" || profiles[0].Prefix != "" || profiles[0].Bucket != "wanghu-cocos" {
		t.Fatalf("unexpected profiles: %+v", profiles)
	}

	for _, badPrefix := range []string{".", "..", "../escape", "a/../b", "bad\\slash", "bad\nline"} {
		bad := rootCfg
		bad.Prefix = badPrefix
		if err := service.SaveConfig(t.Context(), bad); err == nil {
			t.Fatalf("expected invalid prefix %q to be rejected", badPrefix)
		}
	}

	if got := joinObjectKey("", "assets", "a.png"); got != "assets/a.png" {
		t.Fatalf("joinObjectKey empty prefix = %q", got)
	}
	if got := joinObjectKey("connkit", "assets", "a.png"); got != "connkit/assets/a.png" {
		t.Fatalf("joinObjectKey non-empty prefix = %q", got)
	}
}

func TestSiteSyncIncrementalTwoPhaseAndPruneRootBucket(t *testing.T) {
	mockS3 := newMockS3Server("wanghu-cocos")
	defer mockS3.close()

	// Seed existing remote objects:
	// 1. unchanged asset (exact MD5 + size) -> skipped
	mockS3.seed("assets/logo.a1b2c.png", []byte("png-bytes-unchanged"), "")
	// 2. changed content (same size, different content) -> re-uploaded
	mockS3.seed("assets/main.12345.js", []byte("old-js-content"), "")
	// 3. changed size -> re-uploaded
	mockS3.seed("assets/data.bin", []byte("short"), "")
	// 4. multipart ETag (contains '-') -> must re-upload even if size matches
	mockS3.seed("assets/bundle.cconb", []byte("same-len"), `"deadbeefdeadbeefdeadbeefdeadbeef-2"`)
	// 5. stale remote object not in ZIP -> pruned
	mockS3.seed("assets/old-stale.js", []byte("stale"), "")
	mockS3.seed("old-page.html", []byte("stale-html"), "")

	// Delay a Phase 1 asset slightly to verify Phase 2 (settings.json, index.html) strictly waits for Phase 1.
	mockS3.mu.Lock()
	mockS3.putDelay["assets/main.12345.js"] = 40 * time.Millisecond
	// Also inject 2 transient 429s on assets/data.bin to verify retry recovery!
	mockS3.failKeys["assets/data.bin"] = 2
	mockS3.mu.Unlock()

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "wanghu-cocos"
	cfg.Bucket = "wanghu-cocos"
	cfg.Prefix = ""
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	zipData := buildZipBytes(t, map[string]string{
		"web-mobile/assets/logo.a1b2c.png": "png-bytes-unchanged",
		"web-mobile/assets/main.12345.js":  "new-js-content",
		"web-mobile/assets/data.bin":       "much-longer-binary-payload",
		"web-mobile/assets/bundle.cconb":   "same-len",
		"web-mobile/assets/plain.png":      "unhashed-png",
		"web-mobile/src/settings.json":     `{"version":2}`,
		"web-mobile/application.js":        `console.log("app")`,
		"web-mobile/index.html":            `<!doctype html><html></html>`,
	})

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
		Profile:   "wanghu-cocos",
		Prune:     true,
		StripRoot: true,
	}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	if task.Profile != "wanghu-cocos" || task.Bucket != "wanghu-cocos" || task.Prefix != "" || !task.Prune || !task.StripRoot {
		t.Fatalf("unexpected initial task: %+v", task)
	}

	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %+v", final)
	}
	if final.TotalFiles != 8 || final.SkippedFiles != 1 || final.UploadedFiles != 7 || final.DeletedFiles != 2 || final.FailedFiles != 0 {
		t.Fatalf("unexpected stats: %+v", final)
	}
	if final.SkippedBytes != int64(len("png-bytes-unchanged")) || final.UploadedBytes+final.SkippedBytes != final.TotalBytes {
		t.Fatalf("unexpected byte stats: %+v", final)
	}
	if final.FinishedAt == nil || final.DurationMs < 0 {
		t.Fatalf("missing timing fields: %+v", final)
	}

	mockS3.mu.Lock()
	order := append([]string(nil), mockS3.putOrder...)
	objs := make(map[string]mockS3Object, len(mockS3.objects))
	for k, v := range mockS3.objects {
		objs[k] = v
	}
	mockS3.mu.Unlock()

	// Verify pruned keys are gone.
	if _, exists := objs["assets/old-stale.js"]; exists {
		t.Fatal("stale object was not pruned")
	}
	if _, exists := objs["old-page.html"]; exists {
		t.Fatal("stale html was not pruned")
	}

	// Verify two-phase upload order:
	// All Phase 1 assets must appear before settings.json / application.js, and index.html must be last.
	idxOf := func(key string) int {
		for i, k := range order {
			if k == key {
				return i
			}
		}
		return -1
	}
	idxMain := idxOf("assets/main.12345.js")
	idxData := idxOf("assets/data.bin")
	idxSettings := idxOf("src/settings.json")
	idxApp := idxOf("application.js")
	idxHTML := idxOf("index.html")
	if idxMain < 0 || idxData < 0 || idxSettings < 0 || idxApp < 0 || idxHTML < 0 {
		t.Fatalf("missing expected keys in putOrder: %v", order)
	}
	if idxMain >= idxSettings || idxMain >= idxApp || idxData >= idxSettings || idxData >= idxApp {
		t.Fatalf("phase 1 assets were not uploaded before phase 2 manifests: %v", order)
	}
	if idxHTML != len(order)-1 {
		t.Fatalf("index.html was not uploaded last: %v", order)
	}

	// Verify Content-Type & Cache-Control headers.
	checks := []struct {
		key string
		ct  string
		cc  string
	}{
		{"index.html", "text/html; charset=utf-8", "no-cache, must-revalidate"},
		{"src/settings.json", "application/json; charset=utf-8", "no-cache, must-revalidate"},
		{"application.js", "application/javascript; charset=utf-8", "no-cache, must-revalidate"},
		{"assets/main.12345.js", "application/javascript; charset=utf-8", "public, max-age=31536000, immutable"},
		{"assets/plain.png", "image/png", "public, max-age=3600"},
		{"assets/bundle.cconb", "application/octet-stream", "public, max-age=3600"},
		{"assets/data.bin", "application/octet-stream", "public, max-age=3600"},
	}
	for _, tc := range checks {
		got, ok := objs[tc.key]
		if !ok {
			t.Fatalf("missing uploaded object %s", tc.key)
		}
		if got.ContentType != tc.ct {
			t.Errorf("%s Content-Type = %q, want %q", tc.key, got.ContentType, tc.ct)
		}
		if got.CacheControl != tc.cc {
			t.Errorf("%s Cache-Control = %q, want %q", tc.key, got.CacheControl, tc.cc)
		}
	}
}

func TestSiteSyncNonEmptyPrefixIsolation(t *testing.T) {
	mockS3 := newMockS3Server("shared-bucket")
	defer mockS3.close()

	// Seed an object outside the profile prefix and a stale object inside the profile prefix.
	mockS3.seed("other-site/keep.html", []byte("keep-me"), "")
	mockS3.seed("game/stale.js", []byte("delete-me"), "")

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "game"
	cfg.Bucket = "shared-bucket"
	cfg.Prefix = "game"
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	zipData := buildZipBytes(t, map[string]string{
		"index.html": "<html>game</html>",
	})

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
		Profile: "game",
		Prune:   true,
	}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "succeeded" || final.UploadedFiles != 1 || final.DeletedFiles != 1 {
		t.Fatalf("unexpected result: %+v", final)
	}

	mockS3.mu.Lock()
	defer mockS3.mu.Unlock()
	if _, ok := mockS3.objects["game/index.html"]; !ok {
		t.Fatal("missing game/index.html")
	}
	if _, ok := mockS3.objects["game/stale.js"]; ok {
		t.Fatal("game/stale.js was not pruned")
	}
	if _, ok := mockS3.objects["other-site/keep.html"]; !ok {
		t.Fatal("object outside prefix was wrongly pruned")
	}
}

func TestSiteSyncPartialFailureSkipsPhase2AndPrune(t *testing.T) {
	mockS3 := newMockS3Server("wanghu-cocos")
	defer mockS3.close()

	mockS3.seed("old-keep.js", []byte("must-not-be-pruned"), "")
	mockS3.mu.Lock()
	mockS3.failKeys["assets/broken.bin"] = -1 // persistent 500
	mockS3.mu.Unlock()

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "wanghu-cocos"
	cfg.Bucket = "wanghu-cocos"
	cfg.Prefix = ""
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	zipData := buildZipBytes(t, map[string]string{
		"assets/ok.js":      "ok",
		"assets/broken.bin": "fail",
		"index.html":        "<html>new</html>",
	})

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
		Profile: "wanghu-cocos",
		Prune:   true,
	}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "failed" {
		t.Fatalf("expected failed, got %+v", final)
	}
	if final.FailedFiles != 1 || final.DeletedFiles != 0 {
		t.Fatalf("unexpected counts: %+v", final)
	}
	if !strings.Contains(final.Error, "assets/broken.bin") {
		t.Fatalf("expected failed key in error, got %q", final.Error)
	}
	if strings.Contains(final.Error, cfg.SecretKey) || strings.Contains(final.Error, cfg.AccessKey) {
		t.Fatalf("credentials leaked in error: %q", final.Error)
	}

	mockS3.mu.Lock()
	defer mockS3.mu.Unlock()
	if _, exists := mockS3.objects["index.html"]; exists {
		t.Fatal("Phase 2 index.html must not upload when Phase 1 failed")
	}
	if _, exists := mockS3.objects["old-keep.js"]; !exists {
		t.Fatal("Phase 3 prune must not run when uploads failed")
	}
}

func TestSiteSyncZipSecurityRejections(t *testing.T) {
	s := testStore(t)
	service := New(s)
	cfg := testConfig("https://r2.example")
	cfg.Prefix = ""
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	badCases := []struct {
		name  string
		build func() []byte
	}{
		{
			name: "dotdot traversal",
			build: func() []byte {
				return buildZipBytes(t, map[string]string{"../evil.html": "x"})
			},
		},
		{
			name: "nested dotdot traversal",
			build: func() []byte {
				return buildZipBytes(t, map[string]string{"a/../../evil.html": "x"})
			},
		},
		{
			name: "absolute path",
			build: func() []byte {
				return buildZipBytes(t, map[string]string{"/etc/passwd": "x"})
			},
		},
		{
			name: "windows drive prefix",
			build: func() []byte {
				return buildZipBytes(t, map[string]string{"C:/Windows/win.ini": "x"})
			},
		},
		{
			name: "control character",
			build: func() []byte {
				return buildZipBytes(t, map[string]string{"bad\x00name.js": "x"})
			},
		},
		{
			name: "symlink entry",
			build: func() []byte {
				var buf bytes.Buffer
				zw := zip.NewWriter(&buf)
				hdr := &zip.FileHeader{Name: "link.txt", Method: zip.Store}
				hdr.SetMode(os.ModeSymlink | 0777)
				w, err := zw.CreateHeader(hdr)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write([]byte("/etc/passwd"))
				_ = zw.Close()
				return buf.Bytes()
			},
		},
		{
			name: "not a zip",
			build: func() []byte {
				return []byte("not a zip archive")
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := filepath.Glob(filepath.Join(os.TempDir(), "connkit-sitesync-*.zip"))
			_, err := service.StartSiteSync(t.Context(), Actor{Admin: true}, SiteSyncOptions{}, bytes.NewReader(tc.build()))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			after, _ := filepath.Glob(filepath.Join(os.TempDir(), "connkit-sitesync-*.zip"))
			if len(after) > len(before) {
				t.Fatalf("temp zip leaked for %s", tc.name)
			}
		})
	}
}

func TestSiteSyncContentTypesAndCacheControl(t *testing.T) {
	ctCases := map[string]string{
		"index.html":         "text/html; charset=utf-8",
		"app.mjs":            "application/javascript; charset=utf-8",
		"style.css":          "text/css; charset=utf-8",
		"cocos.wasm":         "application/wasm",
		"hero.webp":          "image/webp",
		"bg.avif":            "image/avif",
		"icon.svg":           "image/svg+xml",
		"bgm.mp3":            "audio/mpeg",
		"sfx.ogg":            "audio/ogg",
		"font.woff2":         "font/woff2",
		"scene.cconb":        "application/octet-stream",
		"tex.astc":           "application/octet-stream",
		"tex.pkm":            "application/octet-stream",
		"tex.ktx":            "application/octet-stream",
		"spine.atlas":        "text/plain; charset=utf-8",
		"bitmap.fnt":         "text/plain; charset=utf-8",
		"sprites.plist":      "application/xml; charset=utf-8",
		"bundle.js.map":      "application/json; charset=utf-8",
		"unknown.weirdext99": "application/octet-stream",
	}
	for p, want := range ctCases {
		if got := contentTypeForPath(p); got != want {
			t.Errorf("contentTypeForPath(%q) = %q, want %q", p, got, want)
		}
	}

	ccCases := map[string]string{
		"index.html":                "no-cache, must-revalidate",
		"sub/page.html":             "no-cache, must-revalidate",
		"src/settings.json":         "no-cache, must-revalidate",
		"manifest.json":             "no-cache, must-revalidate",
		"version.json":              "no-cache, must-revalidate",
		"src/import-map.json":       "no-cache, must-revalidate",
		"application.js":            "no-cache, must-revalidate",
		"sw.js":                     "no-cache, must-revalidate",
		"assets/main.a1b2c.js":      "public, max-age=31536000, immutable",
		"assets/01.0a1b2c3d.cconb":  "public, max-age=31536000, immutable",
		"assets/short.1234.js":      "public, max-age=3600",
		"assets/plain.png":          "public, max-age=3600",
		"assets/nothex.zzzzz.png":   "public, max-age=3600",
	}
	for p, want := range ccCases {
		if got := cacheControlForPath(p); got != want {
			t.Errorf("cacheControlForPath(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestSiteSyncConcurrentLargeBatch(t *testing.T) {
	mockS3 := newMockS3Server("batch-bucket")
	defer mockS3.close()
	mockS3.listPageSize = 20

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "batch"
	cfg.Bucket = "batch-bucket"
	cfg.Prefix = ""
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	entries := make(map[string]string, 65)
	for i := 0; i < 64; i++ {
		entries[fmt.Sprintf("assets/chunk_%03d.%05x.bin", i, i+0x10000)] = fmt.Sprintf("payload-%d", i)
	}
	entries["index.html"] = "<html>batch</html>"
	zipData := buildZipBytes(t, entries)

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{Profile: "batch"}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "succeeded" || final.TotalFiles != 65 || final.UploadedFiles != 65 || final.FailedFiles != 0 {
		t.Fatalf("unexpected batch result: %+v", final)
	}
}

func TestProtectedPrefixNormalizationAndValidation(t *testing.T) {
	got, err := normalizeProtectedPrefixes([]string{"avatar", "/avatar/", "  avatar/  ", "media\\uploads", "/media/uploads/"})
	if err != nil {
		t.Fatalf("normalizeProtectedPrefixes unexpected error: %v", err)
	}
	want := []string{"avatar/", "media/uploads/"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}

	empty, err := normalizeProtectedPrefixes(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty non-nil slice, got %#v, err=%v", empty, err)
	}

	invalid := []string{
		"",
		"   ",
		"/",
		"///",
		"\\",
		".",
		"./",
		"./avatar",
		"..",
		"../avatar",
		"avatar/../other",
		"avatar/./sub",
		"avatar//sub",
		"avatar\x00",
		"avatar\n",
	}
	for _, raw := range invalid {
		if _, err := normalizeProtectedPrefixes([]string{raw}); err == nil {
			t.Errorf("expected error for invalid protected prefix %q, got nil", raw)
		}
	}

	matchCases := map[string]bool{
		"avatar":           true,
		"avatar/":          true,
		"avatar/a.png":     true,
		"avatar/sub/b.png": true,
		"avatars/a.png":    false,
		"avatar_v2/b.png":  false,
		"index.html":       false,
		"sub/avatar/a.png": false,
	}
	for rel, expected := range matchCases {
		if actual := isProtectedRelPath(rel, []string{"avatar/"}); actual != expected {
			t.Errorf("isProtectedRelPath(%q) = %v, want %v", rel, actual, expected)
		}
	}
}

func TestStorageProfileProtectedPrefixesPersistenceAndCredentialPreservation(t *testing.T) {
	s := testStore(t)
	service := New(s)

	cfg := testConfig("https://r2.example")
	cfg.Profile = "wanghu-cocos"
	cfg.Bucket = "wanghu-cocos"
	cfg.Prefix = ""
	cfg.AccessKey = "orig-ak"
	cfg.SecretKey = "orig-sk"
	cfg.SessionToken = "orig-token"
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	loaded, _, err := service.LoadConfig(t.Context(), "wanghu-cocos")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ProtectedPrefixes == nil || len(loaded.ProtectedPrefixes) != 0 {
		t.Fatalf("expected empty non-nil protected_prefixes, got %#v", loaded.ProtectedPrefixes)
	}

	// Update protected_prefixes without passing credentials -> credentials must be preserved.
	update := loaded
	update.AccessKey = ""
	update.SecretKey = ""
	update.SessionToken = ""
	update.ProtectedPrefixes = []string{"avatar", "/avatar/", "user-uploads"}
	if err := service.SaveConfig(t.Context(), update); err != nil {
		t.Fatal(err)
	}

	reloaded, _, err := service.LoadConfig(t.Context(), "wanghu-cocos")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.AccessKey != "orig-ak" || reloaded.SecretKey != "orig-sk" || reloaded.SessionToken != "orig-token" {
		t.Fatalf("credentials were not preserved: ak=%q sk=%q tok=%q", reloaded.AccessKey, reloaded.SecretKey, reloaded.SessionToken)
	}
	if len(reloaded.ProtectedPrefixes) != 2 || reloaded.ProtectedPrefixes[0] != "avatar/" || reloaded.ProtectedPrefixes[1] != "user-uploads/" {
		t.Fatalf("unexpected protected_prefixes: %#v", reloaded.ProtectedPrefixes)
	}

	profiles, err := service.ListProfiles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].Profile != "wanghu-cocos" {
		t.Fatalf("unexpected profiles: %+v", profiles)
	}
	if len(profiles[0].ProtectedPrefixes) != 2 || profiles[0].ProtectedPrefixes[0] != "avatar/" || profiles[0].ProtectedPrefixes[1] != "user-uploads/" {
		t.Fatalf("unexpected listed protected_prefixes: %#v", profiles[0].ProtectedPrefixes)
	}

	// Reject invalid protected prefix without overwriting existing config.
	bad := reloaded
	bad.AccessKey = ""
	bad.SecretKey = ""
	bad.ProtectedPrefixes = []string{"/"}
	if err := service.SaveConfig(t.Context(), bad); err == nil {
		t.Fatal("expected error when saving root / as protected prefix")
	}
}

func TestSiteSyncProtectedPrefixesPrune(t *testing.T) {
	mockS3 := newMockS3Server("wanghu-cocos")
	defer mockS3.close()

	mockS3.seed("avatar/", nil, "")
	mockS3.seed("avatar/a.png", []byte("png-a"), "")
	mockS3.seed("avatar/sub/b.png", []byte("png-b"), "")
	mockS3.seed("avatars/old.png", []byte("sibling-1"), "")
	mockS3.seed("avatar_v2/old.png", []byte("sibling-2"), "")
	mockS3.seed("old.js", []byte("stale-js"), "")
	mockS3.seed("index.html", []byte("<html>old</html>"), "")

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "wanghu-cocos"
	cfg.Bucket = "wanghu-cocos"
	cfg.Prefix = ""
	cfg.ProtectedPrefixes = []string{"avatar/"}
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	zipData := buildZipBytes(t, map[string]string{
		"index.html": "<html>new</html>",
	})

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
		Profile:   "wanghu-cocos",
		Prune:     true,
		StripRoot: false,
	}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %+v", final)
	}
	if final.UploadedFiles != 1 || final.DeletedFiles != 3 || final.ProtectedPrunedSkipped != 3 || final.ProtectedSkippedFiles != 0 {
		t.Fatalf("unexpected stats: %+v", final)
	}
	if len(final.ProtectedPrefixes) != 1 || final.ProtectedPrefixes[0] != "avatar/" {
		t.Fatalf("unexpected protected_prefixes on task: %+v", final.ProtectedPrefixes)
	}

	mockS3.mu.Lock()
	defer mockS3.mu.Unlock()
	for _, keep := range []string{"avatar/", "avatar/a.png", "avatar/sub/b.png", "index.html"} {
		if _, ok := mockS3.objects[keep]; !ok {
			t.Errorf("expected key %q to remain in bucket", keep)
		}
	}
	if string(mockS3.objects["index.html"].Body) != "<html>new</html>" {
		t.Errorf("index.html was not updated: %q", string(mockS3.objects["index.html"].Body))
	}
	for _, gone := range []string{"avatars/old.png", "avatar_v2/old.png", "old.js"} {
		if _, ok := mockS3.objects[gone]; ok {
			t.Errorf("expected key %q to be pruned", gone)
		}
	}
}

func TestSiteSyncProtectedPrefixesUploadSkip(t *testing.T) {
	for _, stripRoot := range []bool{false, true} {
		t.Run(fmt.Sprintf("strip_root=%v", stripRoot), func(t *testing.T) {
			mockS3 := newMockS3Server("wanghu-cocos")
			defer mockS3.close()

			mockS3.seed("avatar/", nil, "")
			mockS3.seed("avatar/a.png", []byte("remote-original"), "")
			mockS3.seed("old.js", []byte("stale"), "")

			s := testStore(t)
			service := New(s)
			service.retryBackoff = 5 * time.Millisecond
			cfg := testConfig(mockS3.server.URL)
			cfg.Profile = "wanghu-cocos"
			cfg.Bucket = "wanghu-cocos"
			cfg.Prefix = ""
			cfg.ProtectedPrefixes = []string{"avatar"}
			if err := service.SaveConfig(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}

			var zipEntries map[string]string
			if stripRoot {
				zipEntries = map[string]string{
					"web-mobile/index.html":     "<html>new</html>",
					"web-mobile/avatar/a.png":   "overwrite-attempt",
					"web-mobile/avatar/new.png": "new-attempt",
				}
			} else {
				zipEntries = map[string]string{
					"index.html":     "<html>new</html>",
					"avatar/a.png":   "overwrite-attempt",
					"avatar/new.png": "new-attempt",
				}
			}
			zipData := buildZipBytes(t, zipEntries)

			actor := Actor{Admin: true}
			task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
				Profile:   "wanghu-cocos",
				Prune:     true,
				StripRoot: stripRoot,
			}, bytes.NewReader(zipData))
			if err != nil {
				t.Fatal(err)
			}
			final := waitSiteSync(t, service, actor, task.TaskID)
			if final.Status != "succeeded" {
				t.Fatalf("expected succeeded, got %+v", final)
			}
			if final.TotalFiles != 3 || final.UploadedFiles != 1 || final.ProtectedSkippedFiles != 2 || final.SkippedFiles != 2 || final.ProtectedPrunedSkipped != 2 || final.DeletedFiles != 1 {
				t.Fatalf("unexpected stats: %+v", final)
			}

			mockS3.mu.Lock()
			defer mockS3.mu.Unlock()
			if obj, ok := mockS3.objects["avatar/a.png"]; !ok || string(obj.Body) != "remote-original" {
				t.Errorf("avatar/a.png was altered or deleted: exists=%v body=%q", ok, string(obj.Body))
			}
			if _, ok := mockS3.objects["avatar/"]; !ok {
				t.Errorf("avatar/ directory placeholder was deleted")
			}
			if _, ok := mockS3.objects["avatar/new.png"]; ok {
				t.Errorf("avatar/new.png should not have been uploaded")
			}
			if _, ok := mockS3.objects["old.js"]; ok {
				t.Errorf("old.js should have been pruned")
			}
			if obj, ok := mockS3.objects["index.html"]; !ok || string(obj.Body) != "<html>new</html>" {
				t.Errorf("index.html not synced properly: exists=%v body=%q", ok, string(obj.Body))
			}
		})
	}
}

func TestSiteSyncProtectedPrefixesWithNonEmptyProfilePrefix(t *testing.T) {
	mockS3 := newMockS3Server("prefixed-bucket")
	defer mockS3.close()

	mockS3.seed("site/avatar/", nil, "")
	mockS3.seed("site/avatar/a.png", []byte("orig-a"), "")
	mockS3.seed("site/avatar/sub/b.png", []byte("orig-b"), "")
	mockS3.seed("site/avatars/old.png", []byte("sibling"), "")
	mockS3.seed("site/old.js", []byte("stale"), "")

	s := testStore(t)
	service := New(s)
	service.retryBackoff = 5 * time.Millisecond
	cfg := testConfig(mockS3.server.URL)
	cfg.Profile = "prefixed"
	cfg.Bucket = "prefixed-bucket"
	cfg.Prefix = "site"
	cfg.ProtectedPrefixes = []string{"/avatar/"}
	if err := service.SaveConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	zipData := buildZipBytes(t, map[string]string{
		"index.html":   "<html>site</html>",
		"avatar/a.png": "should-not-overwrite",
	})

	actor := Actor{Admin: true}
	task, err := service.StartSiteSync(t.Context(), actor, SiteSyncOptions{
		Profile:   "prefixed",
		Prune:     true,
		StripRoot: false,
	}, bytes.NewReader(zipData))
	if err != nil {
		t.Fatal(err)
	}
	final := waitSiteSync(t, service, actor, task.TaskID)
	if final.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %+v", final)
	}
	if final.UploadedFiles != 1 || final.ProtectedSkippedFiles != 1 || final.ProtectedPrunedSkipped != 3 || final.DeletedFiles != 2 {
		t.Fatalf("unexpected stats: %+v", final)
	}

	mockS3.mu.Lock()
	defer mockS3.mu.Unlock()
	if obj, ok := mockS3.objects["site/avatar/a.png"]; !ok || string(obj.Body) != "orig-a" {
		t.Errorf("site/avatar/a.png was altered or deleted: exists=%v body=%q", ok, string(obj.Body))
	}
	if _, ok := mockS3.objects["site/avatar/"]; !ok {
		t.Errorf("site/avatar/ was deleted")
	}
	if _, ok := mockS3.objects["site/avatar/sub/b.png"]; !ok {
		t.Errorf("site/avatar/sub/b.png was deleted")
	}
	if _, ok := mockS3.objects["site/avatars/old.png"]; ok {
		t.Errorf("site/avatars/old.png should have been pruned")
	}
	if _, ok := mockS3.objects["site/old.js"]; ok {
		t.Errorf("site/old.js should have been pruned")
	}
	if obj, ok := mockS3.objects["site/index.html"]; !ok || string(obj.Body) != "<html>site</html>" {
		t.Errorf("site/index.html not synced: exists=%v body=%q", ok, string(obj.Body))
	}
}
