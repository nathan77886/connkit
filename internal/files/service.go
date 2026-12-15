package files

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nathan77886/connkit/internal/route"
	"github.com/nathan77886/connkit/internal/store"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

var ErrNotConfigured = errors.New("S3 storage is not configured")

// Actor identifies the invoking Admin, MCP key, or shared anonymous listener.
type Actor struct {
	Admin     bool
	Token     string
	Anonymous bool
}

func (a Actor) owner() string {
	if a.Admin {
		return "admin"
	}
	if a.Anonymous {
		return "anonymous"
	}
	return store.Digest(a.Token)
}

// Service coordinates storage grants and one-time target delivery.
type Service struct {
	Store        *store.Store
	cloud        func(context.Context, *store.Store, Config) (Cloud, error)
	siteCloud    func(context.Context, *store.Store, Config) (Cloud, error)
	deliver      func(context.Context, *store.Store, store.Connection, store.File, string) error
	tasks        *archiveTasks
	siteTasks    *siteSyncTasks
	retryBackoff time.Duration
}

// New constructs the S3 and SSH implementation.
func New(s *store.Store) *Service {
	return &Service{
		Store:     s,
		cloud:     newCloud,
		siteCloud: newSiteSyncCloud,
		deliver:   deliverSSH,
		tasks:     &archiveTasks{items: make(map[string]*archiveTask)},
		siteTasks: &siteSyncTasks{items: make(map[string]*siteSyncTask)},
	}
}

func joinObjectKey(prefix string, parts ...string) string {
	trimmed := strings.Trim(prefix, "/")
	all := make([]string, 0, len(parts)+1)
	if trimmed != "" {
		all = append(all, trimmed)
	}
	for _, p := range parts {
		if p != "" {
			all = append(all, strings.TrimPrefix(p, "/"))
		}
	}
	return strings.Join(all, "/")
}

const maxArchiveBytes = int64(200 << 30)
const maxArchiveEntries = 10000

// ArchiveUpload describes an asynchronous ZIP-to-R2 upload task.
type ArchiveUpload struct {
	ID        string    `json:"id"`
	Profile   string    `json:"profile"`
	Status    string    `json:"status"`
	Total     int       `json:"total"`
	Uploaded  int       `json:"uploaded"`
	Failed    int       `json:"failed"`
	Bytes     int64     `json:"bytes"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProfileInfo exposes storage routing metadata without credentials.
type ProfileInfo struct {
	Profile           string   `json:"profile"`
	Enabled           bool     `json:"enabled"`
	Endpoint          string   `json:"endpoint"`
	Bucket            string   `json:"bucket"`
	Prefix            string   `json:"prefix"`
	ProtectedPrefixes []string `json:"protected_prefixes"`
}

type archiveTask struct {
	ArchiveUpload
	Owner  string
	Path   string
	Prefix string
	Store  *store.Store
}

type archiveTasks struct {
	mu    sync.RWMutex
	items map[string]*archiveTask
}

func (s *Service) taskStore() *archiveTasks {
	if s.tasks == nil {
		s.tasks = &archiveTasks{items: make(map[string]*archiveTask)}
	}
	return s.tasks
}

// UploadArchive stores the incoming ZIP and starts a detached upload worker.
// The request returns after the archive is durably spooled to a local temp file.
func (s *Service) UploadArchive(ctx context.Context, actor Actor, profile string, source io.Reader) (ArchiveUpload, error) {
	config, _, err := s.LoadConfig(ctx, profile)
	if err != nil {
		return ArchiveUpload{}, err
	}
	if !config.Enabled {
		return ArchiveUpload{}, errors.New("S3 storage is disabled")
	}
	tmp, err := os.CreateTemp("", "connkit-r2-*.zip")
	if err != nil {
		return ArchiveUpload{}, errors.New("cannot create archive spool")
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpPath) }
	limited := io.LimitReader(source, maxArchiveBytes+1)
	if _, err = io.Copy(tmp, limited); err != nil {
		cleanup()
		return ArchiveUpload{}, errors.New("cannot spool archive")
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return ArchiveUpload{}, errors.New("cannot finalize archive spool")
	}
	info, err := os.Stat(tmpPath)
	if err != nil || info.Size() == 0 || info.Size() > maxArchiveBytes {
		_ = os.Remove(tmpPath)
		return ArchiveUpload{}, errors.New("archive must be non-empty and at most 200 GiB")
	}
	var stat syscall.Statfs_t
	if err = syscall.Statfs(filepath.Dir(tmpPath), &stat); err != nil || uint64(info.Size()) > stat.Bavail*uint64(stat.Bsize) {
		_ = os.Remove(tmpPath)
		return ArchiveUpload{}, errors.New("insufficient local disk space for archive")
	}
	id, _, err := store.Token("r2task_")
	if err != nil {
		_ = os.Remove(tmpPath)
		return ArchiveUpload{}, err
	}
	now := time.Now()
	task := &archiveTask{ArchiveUpload: ArchiveUpload{ID: id, Profile: config.Profile, Status: "queued", CreatedAt: now, UpdatedAt: now}, Owner: actor.owner(), Path: tmpPath, Prefix: strings.Trim(config.Prefix, "/"), Store: s.Store}
	m := s.taskStore()
	m.mu.Lock()
	m.items[id] = task
	out := task.snapshot()
	m.mu.Unlock()
	go s.runArchive(task, config)
	return out, nil
}

func (t *archiveTask) snapshot() ArchiveUpload {
	return t.ArchiveUpload
}

func (s *Service) ArchiveStatus(ctx context.Context, actor Actor, id string) (ArchiveUpload, error) {
	m := s.taskStore()
	m.mu.RLock()
	task, ok := m.items[id]
	var out ArchiveUpload
	if ok {
		out = task.snapshot()
	}
	m.mu.RUnlock()
	if !ok || task.Owner != actor.owner() {
		return ArchiveUpload{}, errors.New("upload task not found")
	}
	return out, nil
}

func (s *Service) runArchive(task *archiveTask, config Config) {
	set := func(fn func(*ArchiveUpload)) {
		s.taskStore().mu.Lock()
		fn(&task.ArchiveUpload)
		task.UpdatedAt = time.Now()
		s.taskStore().mu.Unlock()
	}
	set(func(v *ArchiveUpload) { v.Status = "running" })
	f, err := os.Open(task.Path)
	if err == nil {
		defer f.Close()
	}
	if err != nil {
		set(func(v *ArchiveUpload) { v.Status, v.Error = "failed", "cannot open archive" })
		return
	}
	reader, err := zip.NewReader(f, fileSize(f))
	if err != nil {
		set(func(v *ArchiveUpload) { v.Status, v.Error = "failed", "invalid ZIP archive" })
		_ = os.Remove(task.Path)
		return
	}
	if len(reader.File) == 0 || len(reader.File) > maxArchiveEntries {
		set(func(v *ArchiveUpload) { v.Status, v.Error = "failed", "archive entry count exceeds limit" })
		_ = os.Remove(task.Path)
		return
	}
	set(func(v *ArchiveUpload) { v.Total = countArchiveFiles(reader.File) })
	cloud, err := s.cloud(context.Background(), s.Store, config)
	uploader, ok := cloud.(archiveUploader)
	if err != nil || !ok {
		set(func(v *ArchiveUpload) { v.Status, v.Error = "failed", "archive upload is unavailable" })
		_ = os.Remove(task.Path)
		return
	}
	maxObjectBytes := config.MaxFileSizeMB * 1024 * 1024
	if maxObjectBytes <= 0 {
		maxObjectBytes = 512 * 1024 * 1024
	}
	for _, entry := range reader.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		name, err := archiveName(entry.Name)
		if err != nil || entry.UncompressedSize64 > uint64(maxObjectBytes) {
			set(func(v *ArchiveUpload) { v.Failed++ })
			continue
		}
		body, err := entry.Open()
		if err != nil {
			set(func(v *ArchiveUpload) { v.Failed++ })
			continue
		}
		key := joinObjectKey(task.Prefix, task.ID, name)
		err = uploader.Upload(context.Background(), key, body, int64(entry.UncompressedSize64))
		_ = body.Close()
		if err != nil {
			set(func(v *ArchiveUpload) { v.Failed++ })
			continue
		}
		set(func(v *ArchiveUpload) { v.Uploaded++; v.Bytes += int64(entry.UncompressedSize64) })
	}
	set(func(v *ArchiveUpload) {
		if v.Failed > 0 {
			v.Status, v.Error = "failed", "one or more archive entries failed"
		} else {
			v.Status = "completed"
		}
	})
	_ = os.Remove(task.Path)
}

func fileSize(f *os.File) int64 {
	info, err := f.Stat()
	if err != nil {
		return 0
	}
	return info.Size()
}

func countArchiveFiles(entries []*zip.File) int {
	n := 0
	for _, entry := range entries {
		if !entry.FileInfo().IsDir() {
			n++
		}
	}
	return n
}

func archiveName(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "\\\x00\r\n") || path.IsAbs(name) {
		return "", errors.New("invalid archive name")
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("archive path escapes prefix")
	}
	return clean, nil
}

func storageSettingName(profile string) string {
	if profile == "default" {
		return "s3"
	}
	return "s3:" + profile
}

// LoadConfig returns internal settings and their revision digest.
func (s *Service) LoadConfig(ctx context.Context, requested ...string) (Config, string, error) {
	profile := "default"
	if len(requested) > 0 && requested[0] != "" {
		profile = requested[0]
	}
	var err error
	profile, err = normalizeProfile(profile)
	if err != nil {
		return Config{}, "", err
	}
	var row store.Setting
	if err = s.Store.DB.WithContext(ctx).First(&row, "name = ?", storageSettingName(profile)).Error; err != nil && profile == "default" {
		// Read legacy/default settings written before profiles were introduced.
		err = s.Store.DB.WithContext(ctx).First(&row, "name = ?", "s3").Error
	}
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Config{}, "", ErrNotConfigured
		}
		return Config{}, "", errors.New("cannot load storage configuration")
	}
	var config Config
	if err := s.Store.Decrypt(row.Secret, &config); err != nil {
		return Config{}, "", err
	}
	config.Profile = profile
	if normalized, normErr := normalizeProtectedPrefixes(config.ProtectedPrefixes); normErr == nil {
		config.ProtectedPrefixes = normalized
	} else {
		config.ProtectedPrefixes = []string{}
	}
	return config, store.Digest(row.Secret), nil
}

// SaveConfig preserves omitted credentials, keeping secrets out of configuration responses.
func (s *Service) SaveConfig(ctx context.Context, c Config) error {
	if c.Profile == "" {
		c.Profile = "default"
	}
	old, _, err := s.LoadConfig(ctx, c.Profile)
	if err != nil && !errors.Is(err, ErrNotConfigured) {
		return err
	}
	if err == nil {
		if c.AccessKey == "" {
			c.AccessKey = old.AccessKey
		}
		if c.SecretKey == "" {
			c.SecretKey = old.SecretKey
		}
		if c.SessionToken == "" {
			c.SessionToken = old.SessionToken
		}
	}
	if c.ClearSessionToken {
		c.SessionToken = ""
	}
	c.ClearSessionToken = false
	if err := c.Normalize(); err != nil {
		return err
	}
	if c.ProxyID != nil {
		var p store.Proxy
		if err := s.Store.DB.WithContext(ctx).First(&p, *c.ProxyID).Error; err != nil {
			return errors.New("unknown storage proxy")
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	secret, err := s.Store.Encrypt(raw)
	if err != nil {
		return err
	}
	return s.Store.DB.WithContext(ctx).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "name"}}, DoUpdates: clause.AssignmentColumns([]string{"secret", "updated_at"})}).Create(&store.Setting{Name: storageSettingName(c.Profile), Secret: secret, UpdatedAt: time.Now()}).Error
}

// ListProfiles returns configured storage profiles without exposing secrets.
func (s *Service) ListProfiles(ctx context.Context) ([]ProfileInfo, error) {
	var rows []store.Setting
	if err := s.Store.DB.WithContext(ctx).Where("name = ? OR name LIKE ?", "s3", "s3:%").Order("name").Find(&rows).Error; err != nil {
		return nil, errors.New("cannot list storage profiles")
	}
	out := make([]ProfileInfo, 0, len(rows))
	for _, row := range rows {
		profile := "default"
		if row.Name != "s3" {
			profile = strings.TrimPrefix(row.Name, "s3:")
		}
		var config Config
		if err := s.Store.Decrypt(row.Secret, &config); err != nil {
			return nil, err
		}
		protectedPrefixes, normErr := normalizeProtectedPrefixes(config.ProtectedPrefixes)
		if normErr != nil {
			protectedPrefixes = []string{}
		}
		out = append(out, ProfileInfo{
			Profile:           profile,
			Enabled:           config.Enabled,
			Endpoint:          config.Endpoint,
			Bucket:            config.Bucket,
			Prefix:            config.Prefix,
			ProtectedPrefixes: protectedPrefixes,
		})
	}
	return out, nil
}

// PrepareInput binds an upload to one authorized SSH target and absolute destination.
type PrepareInput struct {
	ConnectionID   uint   `json:"connection_id"`
	StorageProfile string `json:"storage_profile,omitempty"`
	Name           string `json:"name"`
	Destination    string `json:"destination"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
}

// Prepared contains the record and a temporary, object-specific PUT grant.
type Prepared struct {
	File   store.File  `json:"file"`
	Upload UploadGrant `json:"upload"`
}

// Prepare authorizes the target before issuing a storage grant.
func (s *Service) Prepare(ctx context.Context, actor Actor, in PrepareInput) (Prepared, error) {
	if _, err := s.target(ctx, actor, in.ConnectionID); err != nil {
		return Prepared{}, err
	}
	dest, ok := normalizeDestination(in.Destination)
	hash, err := hex.DecodeString(in.SHA256)
	if err != nil || len(hash) != 32 || in.Size <= 0 || in.Name == "" || in.Name == "." || in.Name == ".." || strings.Contains(in.Name, "/") || path.Base(in.Name) != in.Name || strings.ContainsAny(in.Name, "\\\r\n\x00") || len(in.Name) > 255 || !ok {
		return Prepared{}, errors.New("valid name, positive size, SHA-256 and absolute destination required")
	}
	config, revision, err := s.LoadConfig(ctx, in.StorageProfile)
	if err != nil {
		return Prepared{}, err
	}
	if !config.Enabled {
		return Prepared{}, errors.New("S3 storage is disabled")
	}
	if in.Size > config.MaxFileSizeMB*1024*1024 {
		return Prepared{}, errors.New("file exceeds configured size limit")
	}
	id, _, err := store.Token("file_")
	if err != nil {
		return Prepared{}, err
	}
	file := store.File{ID: id, Owner: actor.owner(), ConnectionID: in.ConnectionID, StorageProfile: config.Profile, Destination: dest, Name: in.Name, Size: in.Size, SHA256: strings.ToLower(in.SHA256), ObjectKey: joinObjectKey(config.Prefix, id, in.Name), ConfigDigest: revision, Status: "prepared", ExpiresAt: time.Now().Add(24 * time.Hour)}
	cloud, err := s.cloud(ctx, s.Store, config)
	if err != nil {
		return Prepared{}, err
	}
	grant, err := cloud.SignPut(ctx, file.ObjectKey, file.Size)
	if err != nil {
		return Prepared{}, err
	}
	if err = s.Store.DB.WithContext(ctx).Create(&file).Error; err != nil {
		return Prepared{}, errors.New("cannot record upload")
	}
	return Prepared{File: file, Upload: grant}, nil
}

func (s *Service) target(ctx context.Context, actor Actor, id uint) (store.Connection, error) {
	if actor.Admin {
		var target store.Connection
		if err := s.Store.DB.WithContext(ctx).Where("id = ? AND enabled = ?", id, true).First(&target).Error; err == nil && target.Type == "ssh" {
			return target, nil
		}
	} else {
		targets, err := s.Store.AuthorizedConnections(ctx, actor.Token, actor.Anonymous)
		if err == nil {
			for _, target := range targets {
				if target.ID == id && target.Type == "ssh" {
					return target, nil
				}
			}
		}
	}
	return store.Connection{}, errors.New("SSH connection access denied")
}
func (s *Service) owned(ctx context.Context, actor Actor, id string) (store.File, store.Connection, error) {
	var file store.File
	if err := s.Store.DB.WithContext(ctx).Where("id = ? AND owner = ?", id, actor.owner()).First(&file).Error; err != nil {
		return file, store.Connection{}, errors.New("file not found")
	}
	target, err := s.target(ctx, actor, file.ConnectionID)
	return file, target, err
}

// Status revalidates ownership and current connection access, without exposing storage URLs.
func (s *Service) Status(ctx context.Context, actor Actor, id string) (store.File, error) {
	file, _, err := s.owned(ctx, actor, id)
	return file, err
}

// Deliver verifies the uploaded object, atomically claims delivery and runs a bounded target download.
// Failed/interrupted transfers are never automatically retried because the target may have committed.
func (s *Service) Deliver(ctx context.Context, actor Actor, id string) (store.File, error) {
	file, target, err := s.owned(ctx, actor, id)
	if err != nil {
		return file, err
	}
	if file.Status == "delivered" {
		return file, nil
	}
	if file.Status != "prepared" {
		return file, errors.New("transfer already claimed; inspect its status before preparing another upload")
	}
	if !time.Now().Before(file.ExpiresAt) {
		return file, errors.New("transfer expired")
	}
	config, revision, err := s.LoadConfig(ctx, file.StorageProfile)
	if err != nil {
		return file, err
	}
	if !config.Enabled || revision != file.ConfigDigest {
		return file, errors.New("storage configuration changed; prepare a new upload")
	}
	cloud, err := s.cloud(ctx, s.Store, config)
	if err != nil {
		return file, err
	}
	size, err := cloud.Size(ctx, file.ObjectKey)
	if err != nil {
		return file, err
	}
	if size != file.Size {
		return file, errors.New("uploaded object size mismatch")
	}
	signed, err := cloud.SignGet(ctx, file.ObjectKey)
	if err != nil {
		return file, err
	}
	claimed := s.Store.DB.WithContext(ctx).Model(&store.File{}).Where("id = ? AND status = ?", file.ID, "prepared").Update("status", "delivering")
	if claimed.Error != nil || claimed.RowsAffected != 1 {
		return file, errors.New("transfer already claimed or unavailable")
	}
	status := "delivered"
	if err = s.deliver(ctx, s.Store, target, file, signed); err != nil {
		status = "unknown"
	}
	// Preserve the outcome even when the client disconnects; this cleanup is bounded.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	result := s.Store.DB.WithContext(cleanup).Model(&store.File{}).Where("id = ? AND status = ?", file.ID, "delivering").Update("status", status)
	if result.Error != nil {
		return file, errors.New("target outcome could not be recorded; inspect target before retrying")
	}
	file.Status = status
	if err != nil {
		return file, fmt.Errorf("target download failed or was interrupted; target outcome is unknown: %w", err)
	}
	// Storage cleanup is explicit so that a storage outage cannot disguise a successful delivery.
	return file, nil
}

// Remove deletes the staged object; a retained PUT grant remains valid until its expiry.
func (s *Service) Remove(ctx context.Context, actor Actor, id string) error {
	file, _, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	if file.Status == "delivering" {
		return errors.New("transfer is running")
	}
	config, revision, err := s.LoadConfig(ctx, file.StorageProfile)
	if err != nil {
		return err
	}
	if revision != file.ConfigDigest {
		return errors.New("storage configuration changed")
	}
	cloud, err := s.cloud(ctx, s.Store, config)
	if err != nil {
		return err
	}
	// Claim the object against a concurrent delivery before deleting it.
	result := s.Store.DB.WithContext(ctx).Model(&store.File{}).Where("id = ? AND status = ?", file.ID, file.Status).Update("status", "removing")
	if result.Error != nil || result.RowsAffected != 1 {
		return errors.New("transfer status changed")
	}
	if err = cloud.Delete(ctx, file.ObjectKey); err != nil {
		return err
	}
	return s.Store.DB.WithContext(ctx).Model(&store.File{}).Where("id = ? AND status = ?", file.ID, "removing").Update("status", "removed").Error
}

func deliverSSH(ctx context.Context, s *store.Store, target store.Connection, file store.File, signed string) error {
	client, err := (&route.Dialer{Store: s}).OpenSSH(ctx, target)
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return errors.New("cannot open target session")
	}
	defer session.Close()
	session.Stdout = io.Discard
	session.Stderr = io.Discard
	isWindows := windowsDestination(file.Destination)
	var command string
	if isWindows {
		command, err = windowsDownloadCommand(file, signed)
		if err != nil {
			return err
		}
	} else {
		script, err := downloadScript(file, signed)
		if err != nil {
			return err
		}
		session.Stdin = strings.NewReader(script)
		command = "sh -s"
	}
	if err = session.Run(command); err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			if isWindows {
				return windowsDeliveryError(exitErr.ExitStatus())
			}
			return fmt.Errorf("remote download failed with exit code %d", exitErr.ExitStatus())
		}
		return errors.New("remote download failed")
	}
	return nil
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
func downloadScript(file store.File, signed string) (string, error) {
	u, err := url.Parse(signed)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid storage download URL")
	}
	protocols := "=https"
	if u.Scheme == "http" {
		protocols = "=http"
	}
	// All substituted values are quoted data. No-overwrite hard linking commits atomically
	// on the destination filesystem and rejects existing files and symbolic links.
	return fmt.Sprintf(`set -eu
umask 077
dest=%s
dir=$(dirname -- "$dest")
tmp=$(mktemp "$dir/.connkit-XXXXXXXX")
trap 'rm -f -- "$tmp"' 0
trap 'exit 1' 1 2 15
curl --fail --silent --show-error --max-time 240 --proto %s --output "$tmp" --url %s
[ "$(wc -c < "$tmp" | tr -d '[:space:]')" = %s ]
printf '%%s  %%s\n' %s "$tmp" | sha256sum --check --status
chmod 600 -- "$tmp"
ln -- "$tmp" "$dest"
`, shellQuote(file.Destination), shellQuote(protocols), shellQuote(signed), shellQuote(strconv.FormatInt(file.Size, 10)), shellQuote(file.SHA256)), nil
}

// List returns a bounded transfer history for an invoking identity.
func (s *Service) List(ctx context.Context, actor Actor) ([]store.File, error) {
	out := []store.File{}
	err := s.Store.DB.WithContext(ctx).Where("owner = ?", actor.owner()).Order("created_at DESC").Limit(100).Find(&out).Error
	return out, err
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isWindowsReservedName(segment string) bool {
	base := segment
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

// windowsDestination reports whether value is an explicit Windows drive path
// (D:\..., D:/..., or /D:/...); UNC/device paths are rejected.
func windowsDestination(value string) bool {
	if len(value) >= 4 && value[0] == '/' && isASCIIAlpha(value[1]) && value[2] == ':' && value[3] == '/' {
		return true
	}
	return len(value) >= 3 && isASCIIAlpha(value[0]) && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

// normalizeDestination validates and normalizes POSIX and Windows absolute file destinations.
// POSIX paths are kept as-is; Windows drive paths are normalized to D:\dir\file form.
func normalizeDestination(value string) (string, bool) {
	if value == "" || len(value) > 4096 || hasControlChar(value) {
		return "", false
	}
	if windowsDestination(value) {
		raw := value
		if raw[0] == '/' {
			raw = raw[1:]
		}
		if len(raw) <= 3 {
			return "", false
		}
		drive := strings.ToUpper(raw[:1])
		rest := raw[3:]
		segments := strings.Split(strings.ReplaceAll(rest, "\\", "/"), "/")
		if len(segments) == 0 {
			return "", false
		}
		for _, seg := range segments {
			if seg == "" || seg == "." || seg == ".." {
				return "", false
			}
			if strings.ContainsAny(seg, "<>:\"|?*") {
				return "", false
			}
			if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
				return "", false
			}
			if isWindowsReservedName(seg) {
				return "", false
			}
		}
		return drive + `:\` + strings.Join(segments, `\`), true
	}
	if strings.Contains(value, "\\") {
		return "", false
	}
	if !path.IsAbs(value) || path.Clean(value) != value || value == "/" {
		return "", false
	}
	return value, true
}

func validDestination(value string) bool {
	_, ok := normalizeDestination(value)
	return ok
}

func windowsDeliveryError(code int) error {
	switch code {
	case 21:
		return errors.New("destination already exists")
	case 22:
		return errors.New("destination directory does not exist")
	case 23:
		return errors.New("remote download failed")
	case 24:
		return errors.New("remote file size mismatch")
	case 25:
		return errors.New("remote file SHA-256 mismatch")
	case 26:
		return errors.New("remote atomic commit failed")
	default:
		return fmt.Errorf("remote download failed with exit code %d", code)
	}
}

func psQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
func windowsDownloadCommand(file store.File, signed string) (string, error) {
	dest, ok := normalizeDestination(file.Destination)
	u, err := url.Parse(signed)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || !ok || !windowsDestination(dest) {
		return "", errors.New("invalid windows destination or storage URL")
	}
	script := fmt.Sprintf(`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$dest=%s
$dir=[IO.Path]::GetDirectoryName($dest)
$tmp=[IO.Path]::Combine($dir,'.connkit-'+[Guid]::NewGuid().ToString('N'))
$phase=1
try {
if([IO.File]::Exists($dest) -or [IO.Directory]::Exists($dest)){exit 21}
$phase=2
if(-not [IO.Directory]::Exists($dir)){exit 22}
$phase=3
$proto=[Net.SecurityProtocolType]::Tls12
if([Enum]::IsDefined([Net.SecurityProtocolType],12288)){$proto=$proto -bor [Net.SecurityProtocolType]12288}
[Net.ServicePointManager]::SecurityProtocol=$proto
$req=[Net.HttpWebRequest]::Create(%s)
$req.Method='GET'
$req.AllowAutoRedirect=$false
$req.Timeout=240000
$req.ReadWriteTimeout=240000
$resp=$null;$rs=$null;$os=$null
try {
$resp=$req.GetResponse()
$code=[int]$resp.StatusCode
if($code -lt 200 -or $code -ge 300){throw 'bad status'}
$rs=$resp.GetResponseStream()
$os=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
$rs.CopyTo($os)
} finally {
if($os){$os.Dispose()}
if($rs){$rs.Dispose()}
if($resp){$resp.Dispose()}
}
$phase=4
if((New-Object IO.FileInfo $tmp).Length -ne %d){exit 24}
$phase=5
$sha=[Security.Cryptography.SHA256]::Create()
$is=[IO.File]::OpenRead($tmp)
try {
$actual=[BitConverter]::ToString($sha.ComputeHash($is)).Replace('-','')
} finally {
$is.Dispose()
$sha.Dispose()
}
if(-not [String]::Equals($actual,%s,[StringComparison]::OrdinalIgnoreCase)){exit 25}
$phase=6
try {
[IO.File]::Move($tmp,$dest)
} catch {
if([IO.File]::Exists($dest) -or [IO.Directory]::Exists($dest)){exit 21}
throw
}
} catch {exit (20+$phase)} finally {
if($tmp -and [IO.File]::Exists($tmp)){try{[IO.File]::Delete($tmp)}catch{}}
}
exit 0`, psQuote(dest), psQuote(signed), file.Size, psQuote(file.SHA256))
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, v := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(raw), nil
}
