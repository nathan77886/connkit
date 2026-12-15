package files

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nathan77886/connkit/internal/store"
)

const (
	// MaxSiteSyncZipBytes caps the uploaded ZIP archive size at 1 GiB.
	MaxSiteSyncZipBytes = int64(1 << 30)
	// maxSiteSyncUncompressedBytes caps total decompressed bytes at 2 GiB.
	maxSiteSyncUncompressedBytes = int64(2 << 30)
	// maxSiteSyncFiles caps the number of files inside one static site archive.
	maxSiteSyncFiles = 50000

	siteSyncWorkers             = 16
	siteSyncMaxRetries          = 3
	siteSyncDeleteBatchSize     = 1000
	siteSyncMaxRetainedTasks    = 200
	defaultSiteSyncRetryBackoff = 250 * time.Millisecond
)

// SiteSyncOptions controls static site archive synchronization behavior.
type SiteSyncOptions struct {
	Profile   string
	Prune     bool
	StripRoot bool
}

// SiteSyncTask describes the state and statistics of an asynchronous static site sync task.
type SiteSyncTask struct {
	TaskID                 string     `json:"task_id"`
	Profile                string     `json:"profile"`
	Bucket                 string     `json:"bucket"`
	Prefix                 string     `json:"prefix"`
	ProtectedPrefixes      []string   `json:"protected_prefixes"`
	Status                 string     `json:"status"`
	Prune                  bool       `json:"prune"`
	StripRoot              bool       `json:"strip_root"`
	TotalFiles             int        `json:"total_files"`
	UploadedFiles          int        `json:"uploaded_files"`
	SkippedFiles           int        `json:"skipped_files"`
	ProtectedSkippedFiles  int        `json:"protected_skipped_files"`
	ProtectedPrunedSkipped int        `json:"protected_pruned_skipped"`
	DeletedFiles           int        `json:"deleted_files"`
	FailedFiles            int        `json:"failed_files"`
	TotalBytes             int64      `json:"total_bytes"`
	UploadedBytes          int64      `json:"uploaded_bytes"`
	SkippedBytes           int64      `json:"skipped_bytes"`
	StartedAt              time.Time  `json:"started_at"`
	FinishedAt             *time.Time `json:"finished_at,omitempty"`
	DurationMs             int64      `json:"duration_ms"`
	Error                  string     `json:"error,omitempty"`
}

type siteSyncTask struct {
	SiteSyncTask
	Owner string
	Path  string
}

func (t *siteSyncTask) snapshot() SiteSyncTask {
	out := t.SiteSyncTask
	out.ProtectedPrefixes = cloneStrings(t.ProtectedPrefixes)
	if t.FinishedAt != nil {
		ts := *t.FinishedAt
		out.FinishedAt = &ts
	}
	return out
}

type siteSyncTasks struct {
	mu    sync.RWMutex
	items map[string]*siteSyncTask
	order []string
}

func (s *Service) siteTaskStore() *siteSyncTasks {
	if s.siteTasks == nil {
		s.siteTasks = &siteSyncTasks{items: make(map[string]*siteSyncTask)}
	}
	return s.siteTasks
}

func (s *Service) openSiteSyncCloud(ctx context.Context, config Config) (Cloud, error) {
	if s.siteCloud != nil {
		return s.siteCloud(ctx, s.Store, config)
	}
	return s.cloud(ctx, s.Store, config)
}

func (s *Service) siteRetryBackoff() time.Duration {
	if s.retryBackoff > 0 {
		return s.retryBackoff
	}
	return defaultSiteSyncRetryBackoff
}

type siteSyncEntry struct {
	File    *zip.File
	RelPath string
	Key     string
	Size    int64
	MD5Hex  string
}

// StartSiteSync streams an incoming ZIP archive to a temp file, validates its structure,
// and launches an asynchronous incremental sync to the configured S3/R2 bucket.
func (s *Service) StartSiteSync(ctx context.Context, actor Actor, opts SiteSyncOptions, source io.Reader) (SiteSyncTask, error) {
	config, _, err := s.LoadConfig(ctx, opts.Profile)
	if err != nil {
		return SiteSyncTask{}, err
	}
	if !config.Enabled {
		return SiteSyncTask{}, errors.New("S3 storage is disabled")
	}

	tmp, err := os.CreateTemp("", "connkit-sitesync-*.zip")
	if err != nil {
		return SiteSyncTask{}, errors.New("cannot create site sync spool")
	}
	tmpPath := tmp.Name()
	removeTmp := func() { _ = os.Remove(tmpPath) }

	written, err := io.Copy(tmp, io.LimitReader(source, MaxSiteSyncZipBytes+1))
	closeErr := tmp.Close()
	if err != nil {
		removeTmp()
		return SiteSyncTask{}, errors.New("cannot spool site sync archive")
	}
	if closeErr != nil {
		removeTmp()
		return SiteSyncTask{}, errors.New("cannot finalize site sync spool")
	}
	if written == 0 || written > MaxSiteSyncZipBytes {
		removeTmp()
		return SiteSyncTask{}, errors.New("archive must be non-empty and at most 1 GiB")
	}

	// Validate ZIP structure and entry paths synchronously before accepting the task.
	f, err := os.Open(tmpPath)
	if err != nil {
		removeTmp()
		return SiteSyncTask{}, errors.New("cannot open spooled archive")
	}
	reader, err := zip.NewReader(f, written)
	if err != nil {
		_ = f.Close()
		removeTmp()
		return SiteSyncTask{}, errors.New("invalid ZIP archive")
	}
	entries, totalDeclaredBytes, err := validateSiteSyncZip(reader, opts.StripRoot)
	_ = f.Close()
	if err != nil {
		removeTmp()
		return SiteSyncTask{}, err
	}

	id, _, err := store.Token("sync_")
	if err != nil {
		removeTmp()
		return SiteSyncTask{}, err
	}

	prefix := strings.Trim(config.Prefix, "/")
	protectedPrefixes := cloneStrings(config.ProtectedPrefixes)
	now := time.Now()
	task := &siteSyncTask{
		SiteSyncTask: SiteSyncTask{
			TaskID:            id,
			Profile:           config.Profile,
			Bucket:            config.Bucket,
			Prefix:            prefix,
			ProtectedPrefixes: protectedPrefixes,
			Status:            "queued",
			Prune:             opts.Prune,
			StripRoot:         opts.StripRoot,
			TotalFiles:        len(entries),
			TotalBytes:        totalDeclaredBytes,
			StartedAt:         now,
		},
		Owner: actor.owner(),
		Path:  tmpPath,
	}

	m := s.siteTaskStore()
	m.mu.Lock()
	m.items[id] = task
	m.order = append(m.order, id)
	m.evictLocked()
	out := task.snapshot()
	m.mu.Unlock()

	go s.runSiteSync(task, config)
	return out, nil
}

func (m *siteSyncTasks) evictLocked() {
	if len(m.order) <= siteSyncMaxRetainedTasks {
		return
	}
	kept := m.order[:0]
	excess := len(m.order) - siteSyncMaxRetainedTasks
	for _, id := range m.order {
		if excess > 0 {
			if t, ok := m.items[id]; ok && (t.Status == "succeeded" || t.Status == "failed") {
				delete(m.items, id)
				excess--
				continue
			}
		}
		kept = append(kept, id)
	}
	m.order = kept
}

// SiteSyncStatus returns the latest status snapshot for an owned static site sync task.
func (s *Service) SiteSyncStatus(_ context.Context, actor Actor, id string) (SiteSyncTask, error) {
	if id == "" {
		return SiteSyncTask{}, errors.New("site sync task not found")
	}
	m := s.siteTaskStore()
	m.mu.RLock()
	task, ok := m.items[id]
	var out SiteSyncTask
	ownerMatch := false
	if ok {
		out = task.snapshot()
		ownerMatch = task.Owner == actor.owner()
	}
	m.mu.RUnlock()
	if !ok || !ownerMatch {
		return SiteSyncTask{}, errors.New("site sync task not found")
	}
	return out, nil
}

func (s *Service) runSiteSync(task *siteSyncTask, config Config) {
	defer func() { _ = os.Remove(task.Path) }()

	m := s.siteTaskStore()
	set := func(fn func(*SiteSyncTask)) {
		m.mu.Lock()
		fn(&task.SiteSyncTask)
		m.mu.Unlock()
	}
	finish := func(status, errMsg string) {
		now := time.Now()
		set(func(v *SiteSyncTask) {
			v.Status = status
			v.Error = errMsg
			v.FinishedAt = &now
			v.DurationMs = now.Sub(v.StartedAt).Milliseconds()
		})
	}

	set(func(v *SiteSyncTask) { v.Status = "scanning" })

	f, err := os.Open(task.Path)
	if err != nil {
		finish("failed", "cannot open spooled archive")
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		finish("failed", "cannot stat spooled archive")
		return
	}
	reader, err := zip.NewReader(f, info.Size())
	if err != nil {
		finish("failed", "invalid ZIP archive")
		return
	}
	entries, _, err := validateSiteSyncZip(reader, task.StripRoot)
	if err != nil {
		finish("failed", err.Error())
		return
	}

	// Stream-hash all entries to compute MD5 and enforce uncompressed byte ceiling.
	var totalBytes int64
	prefix := task.Prefix
	for i := range entries {
		rc, err := entries[i].File.Open()
		if err != nil {
			finish("failed", fmt.Sprintf("cannot read archive entry %s", entries[i].RelPath))
			return
		}
		remaining := maxSiteSyncUncompressedBytes - totalBytes
		hasher := md5.New()
		n, copyErr := io.Copy(hasher, io.LimitReader(rc, remaining+1))
		closeErr := rc.Close()
		if copyErr != nil || closeErr != nil {
			finish("failed", fmt.Sprintf("cannot decompress archive entry %s", entries[i].RelPath))
			return
		}
		if n > remaining {
			finish("failed", "archive uncompressed size exceeds 2 GiB limit")
			return
		}
		if uint64(n) != entries[i].File.UncompressedSize64 {
			finish("failed", fmt.Sprintf("archive entry size mismatch for %s", entries[i].RelPath))
			return
		}
		entries[i].Size = n
		entries[i].MD5Hex = hex.EncodeToString(hasher.Sum(nil))
		entries[i].Key = joinObjectKey(prefix, entries[i].RelPath)
		totalBytes += n
	}

	set(func(v *SiteSyncTask) {
		v.TotalFiles = len(entries)
		v.TotalBytes = totalBytes
	})

	ctx := context.Background()
	rawCloud, err := s.openSiteSyncCloud(ctx, config)
	if err != nil {
		finish("failed", "storage client initialization failed")
		return
	}
	if closer, ok := rawCloud.(io.Closer); ok {
		defer closer.Close()
	}
	cloud, ok := rawCloud.(siteSyncCloud)
	if !ok {
		finish("failed", "storage backend does not support static site sync")
		return
	}

	backoff := s.siteRetryBackoff()
	var remoteList []RemoteObject
	err = retryTransient(ctx, backoff, func() error {
		var listErr error
		remoteList, listErr = cloud.ListObjects(ctx, prefix)
		return listErr
	})
	if err != nil {
		finish("failed", "failed to list remote objects")
		return
	}

	remoteMap := make(map[string]RemoteObject, len(remoteList))
	for _, obj := range remoteList {
		remoteMap[obj.Key] = obj
	}

	protectedPrefixes := cloneStrings(task.ProtectedPrefixes)
	desiredKeys := make(map[string]struct{}, len(entries))
	var phase1 []siteSyncEntry
	var phase2Manifest []siteSyncEntry
	var phase2HTML []siteSyncEntry
	var skippedFiles int
	var skippedBytes int64
	var protectedSkippedFiles int

	for _, entry := range entries {
		if isProtectedRelPath(entry.RelPath, protectedPrefixes) {
			protectedSkippedFiles++
			skippedFiles++
			skippedBytes += entry.Size
			continue
		}
		desiredKeys[entry.Key] = struct{}{}
		if remote, exists := remoteMap[entry.Key]; exists && remoteObjectMatches(remote, entry.Size, entry.MD5Hex) {
			skippedFiles++
			skippedBytes += entry.Size
			continue
		}
		switch siteSyncPhase(entry.RelPath) {
		case 3:
			phase2HTML = append(phase2HTML, entry)
		case 2:
			phase2Manifest = append(phase2Manifest, entry)
		default:
			phase1 = append(phase1, entry)
		}
	}

	set(func(v *SiteSyncTask) {
		v.Status = "syncing"
		v.SkippedFiles = skippedFiles
		v.SkippedBytes = skippedBytes
		v.ProtectedSkippedFiles = protectedSkippedFiles
	})

	var failedMu sync.Mutex
	var failedSamples []string
	recordFailure := func(key string) {
		failedMu.Lock()
		if len(failedSamples) < 10 {
			failedSamples = append(failedSamples, key)
		}
		failedMu.Unlock()
		set(func(v *SiteSyncTask) { v.FailedFiles++ })
	}
	recordSuccess := func(size int64) {
		set(func(v *SiteSyncTask) {
			v.UploadedFiles++
			v.UploadedBytes += size
		})
	}

	runPhase := func(items []siteSyncEntry) bool {
		if len(items) == 0 {
			return true
		}
		workers := siteSyncWorkers
		if len(items) < workers {
			workers = len(items)
		}
		ch := make(chan siteSyncEntry, workers*2)
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				for entry := range ch {
					opts := PutObjectOptions{
						ContentType:  contentTypeForPath(entry.RelPath),
						CacheControl: cacheControlForPath(entry.RelPath),
					}
					uploadErr := retryTransient(ctx, backoff, func() error {
						var body io.Reader
						var closer io.Closer
						if entry.Size == 0 {
							body = bytes.NewReader(nil)
						} else {
							rc, openErr := entry.File.Open()
							if openErr != nil {
								return nonRetryableError{err: openErr}
							}
							body = rc
							closer = rc
						}
						putErr := cloud.PutObject(ctx, entry.Key, body, entry.Size, opts)
						if closer != nil {
							_ = closer.Close()
						}
						return putErr
					})
					if uploadErr != nil {
						recordFailure(entry.Key)
					} else {
						recordSuccess(entry.Size)
					}
				}
			}()
		}
		for _, item := range items {
			ch <- item
		}
		close(ch)
		wg.Wait()

		m.mu.RLock()
		failed := task.FailedFiles
		m.mu.RUnlock()
		return failed == 0
	}

	// Phase 1: static assets first.
	if !runPhase(phase1) {
		finish("failed", formatUploadFailures(task.FailedFiles, failedSamples))
		return
	}
	// Phase 2a: manifests / entry JS / service workers after all assets succeed.
	if !runPhase(phase2Manifest) {
		finish("failed", formatUploadFailures(task.FailedFiles, failedSamples))
		return
	}
	// Phase 2b: HTML entrypoints very last.
	if !runPhase(phase2HTML) {
		finish("failed", formatUploadFailures(task.FailedFiles, failedSamples))
		return
	}

	// Phase 3: prune stale remote objects only when explicitly requested and 0 upload failures.
	if task.Prune {
		var toDelete []string
		var protectedPrunedSkipped int
		for key := range remoteMap {
			if _, keep := desiredKeys[key]; keep {
				continue
			}
			if rel, ok := relativeKeyUnderPrefix(key, prefix); ok && isProtectedRelPath(rel, protectedPrefixes) {
				protectedPrunedSkipped++
				continue
			}
			toDelete = append(toDelete, key)
		}
		if protectedPrunedSkipped > 0 {
			set(func(v *SiteSyncTask) { v.ProtectedPrunedSkipped = protectedPrunedSkipped })
		}
		if len(toDelete) > 0 {
			set(func(v *SiteSyncTask) { v.Status = "pruning" })
			sort.Strings(toDelete)
			for start := 0; start < len(toDelete); start += siteSyncDeleteBatchSize {
				end := start + siteSyncDeleteBatchSize
				if end > len(toDelete) {
					end = len(toDelete)
				}
				batch := toDelete[start:end]
				delErr := retryTransient(ctx, backoff, func() error {
					return cloud.DeleteObjects(ctx, batch)
				})
				if delErr != nil {
					finish("failed", fmt.Sprintf("prune failed while deleting stale objects (batch starting at %s)", batch[0]))
					return
				}
				deleted := len(batch)
				set(func(v *SiteSyncTask) { v.DeletedFiles += deleted })
			}
		}
	}

	finish("succeeded", "")
}

func formatUploadFailures(count int, samples []string) string {
	if len(samples) == 0 {
		return fmt.Sprintf("%d file(s) failed to upload", count)
	}
	return fmt.Sprintf("%d file(s) failed to upload (e.g. %s)", count, strings.Join(samples, ", "))
}

func relativeKeyUnderPrefix(key, prefix string) (string, bool) {
	trimmed := strings.Trim(prefix, "/")
	if trimmed == "" {
		return strings.TrimPrefix(key, "/"), true
	}
	want := trimmed + "/"
	if !strings.HasPrefix(key, want) {
		return "", false
	}
	return strings.TrimPrefix(key, want), true
}

func isProtectedRelPath(rel string, protectedPrefixes []string) bool {
	if len(protectedPrefixes) == 0 {
		return false
	}
	rel = strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "/")
	for _, p := range protectedPrefixes {
		base := strings.TrimSuffix(p, "/")
		if base == "" {
			continue
		}
		if rel == base || rel == p || strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

func remoteObjectMatches(remote RemoteObject, size int64, md5Hex string) bool {
	if remote.Size != size {
		return false
	}
	etag := strings.Trim(strings.TrimSpace(remote.ETag), "\"")
	if etag == "" || strings.Contains(etag, "-") {
		return false
	}
	return strings.EqualFold(etag, md5Hex)
}

func validateSiteSyncZip(reader *zip.Reader, stripRoot bool) ([]siteSyncEntry, int64, error) {
	if len(reader.File) == 0 {
		return nil, 0, errors.New("ZIP archive is empty")
	}

	entries := make([]siteSyncEntry, 0, len(reader.File))
	var totalUncompressed uint64

	for _, f := range reader.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, 0, errors.New("symbolic links are not allowed in site archive")
		}
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		rel, err := normalizeSiteSyncPath(f.Name, isDir)
		if err != nil {
			return nil, 0, err
		}
		if isDir {
			continue
		}
		if len(entries) >= maxSiteSyncFiles {
			return nil, 0, fmt.Errorf("archive exceeds maximum file count (%d)", maxSiteSyncFiles)
		}
		if f.UncompressedSize64 > uint64(maxSiteSyncUncompressedBytes) || totalUncompressed+f.UncompressedSize64 > uint64(maxSiteSyncUncompressedBytes) {
			return nil, 0, errors.New("archive uncompressed size exceeds 2 GiB limit")
		}
		totalUncompressed += f.UncompressedSize64
		entries = append(entries, siteSyncEntry{
			File:    f,
			RelPath: rel,
		})
	}

	if len(entries) == 0 {
		return nil, 0, errors.New("ZIP archive contains no files")
	}

	if stripRoot {
		applyStripRoot(entries)
	}

	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if _, dup := seen[e.RelPath]; dup {
			return nil, 0, fmt.Errorf("duplicate archive entry path: %s", e.RelPath)
		}
		seen[e.RelPath] = struct{}{}
	}

	return entries, int64(totalUncompressed), nil
}

func normalizeSiteSyncPath(raw string, isDir bool) (string, error) {
	if raw == "" {
		return "", errors.New("empty archive entry path")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("archive entry path contains control characters")
		}
	}
	p := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(p, "/") {
		return "", errors.New("absolute paths are not allowed in archive")
	}
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return "", errors.New("drive-prefixed paths are not allowed in archive")
	}
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	if isDir {
		trimmed := strings.TrimRight(p, "/")
		if trimmed == "" || trimmed == "." {
			return "", nil
		}
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == ".." {
				return "", errors.New("path traversal is not allowed in archive")
			}
		}
		return "", nil
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("path traversal is not allowed in archive")
		}
	}
	clean := path.Clean(p)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return "", errors.New("invalid archive entry path")
	}
	return clean, nil
}

func applyStripRoot(entries []siteSyncEntry) {
	if len(entries) == 0 {
		return
	}
	var root string
	for i, e := range entries {
		idx := strings.IndexByte(e.RelPath, '/')
		if idx <= 0 {
			return
		}
		top := e.RelPath[:idx]
		if i == 0 {
			root = top
		} else if top != root {
			return
		}
	}
	prefix := root + "/"
	for i := range entries {
		entries[i].RelPath = strings.TrimPrefix(entries[i].RelPath, prefix)
	}
}

// siteSyncPhase returns upload ordering phase:
// 1 = regular static assets, 2 = non-HTML manifests/entrypoints, 3 = HTML files (uploaded last).
func siteSyncPhase(relPath string) int {
	base := strings.ToLower(path.Base(relPath))
	ext := strings.ToLower(path.Ext(base))
	if ext == ".html" || ext == ".htm" {
		return 3
	}
	switch base {
	case "settings.json", "application.js", "manifest.json", "version.json", "import-map.json", "asset-manifest.json", "sw.js", "service-worker.js":
		return 2
	default:
		return 1
	}
}

func isManifestOrEntryFile(relPath string) bool {
	return siteSyncPhase(relPath) >= 2
}

var hashedAssetPattern = regexp.MustCompile(`^.+\.[0-9a-fA-F]{5,}$`)

func hasContentHash(relPath string) bool {
	base := path.Base(relPath)
	ext := path.Ext(base)
	if ext == "" {
		return false
	}
	stem := strings.TrimSuffix(base, ext)
	return hashedAssetPattern.MatchString(stem)
}

func cacheControlForPath(relPath string) string {
	if isManifestOrEntryFile(relPath) {
		return "no-cache, must-revalidate"
	}
	if hasContentHash(relPath) {
		return "public, max-age=31536000, immutable"
	}
	return "public, max-age=3600"
}

var staticSiteMIMETypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".htm":   "text/html; charset=utf-8",
	".js":    "application/javascript; charset=utf-8",
	".mjs":   "application/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".wasm":  "application/wasm",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".webp":  "image/webp",
	".avif":  "image/avif",
	".svg":   "image/svg+xml",
	".ico":   "image/x-icon",
	".gif":   "image/gif",
	".mp3":   "audio/mpeg",
	".ogg":   "audio/ogg",
	".wav":   "audio/wav",
	".m4a":   "audio/mp4",
	".mp4":   "video/mp4",
	".webm":  "video/webm",
	".ttf":   "font/ttf",
	".otf":   "font/otf",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".bin":   "application/octet-stream",
	".cconb": "application/octet-stream",
	".astc":  "application/octet-stream",
	".pkm":   "application/octet-stream",
	".ktx":   "application/octet-stream",
	".atlas": "text/plain; charset=utf-8",
	".fnt":   "text/plain; charset=utf-8",
	".txt":   "text/plain; charset=utf-8",
	".plist": "application/xml; charset=utf-8",
	".xml":   "application/xml; charset=utf-8",
}

func contentTypeForPath(relPath string) string {
	ext := strings.ToLower(path.Ext(relPath))
	if ct, ok := staticSiteMIMETypes[ext]; ok {
		return ct
	}
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

type nonRetryableError struct {
	err error
}

func (e nonRetryableError) Error() string { return e.err.Error() }
func (e nonRetryableError) Unwrap() error { return e.err }

type httpStatusCoder interface {
	HTTPStatusCode() int
}

func isTransientError(err error) bool {
	if err == nil {
		return false
	}
	var nr nonRetryableError
	if errors.As(err, &nr) {
		return false
	}
	var statusErr httpStatusCoder
	if errors.As(err, &statusErr) {
		code := statusErr.HTTPStatusCode()
		return code == 408 || code == 429 || (code >= 500 && code <= 599)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return false
}

func retryTransient(ctx context.Context, baseBackoff time.Duration, fn func() error) error {
	var err error
	for attempt := 0; attempt <= siteSyncMaxRetries; attempt++ {
		err = fn()
		if err == nil {
			return nil
		}
		if attempt == siteSyncMaxRetries || !isTransientError(err) {
			return err
		}
		delay := baseBackoff << attempt
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}
