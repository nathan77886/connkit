package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	EnvelopeFormat  = "connkit-config-envelope"
	EnvelopeVersion = 1
	BundleVersion   = 1
	DefaultR2Key    = "connkit/config.json"
	DefaultR2TTL    = 60 * time.Second
)

// ErrNotModified indicates the remote R2 object matches the cached ETag.
var ErrNotModified = errors.New("not modified")

// R2Config configures the Cloudflare R2 (S3-compatible) configuration store.
type R2Config struct {
	Endpoint       string
	Region         string
	Bucket         string
	Key            string
	AccessKeyID    string
	SecretAccessKey string
	SessionToken   string
	ForcePathStyle bool
	AllowHTTP      bool
	CacheTTL       time.Duration
}

// R2ConfigFromEnv reads R2 configuration store settings from environment variables.
func R2ConfigFromEnv() (R2Config, error) {
	cfg := R2Config{
		Endpoint:        strings.TrimSpace(os.Getenv("CONNKIT_R2_ENDPOINT")),
		Region:          strings.TrimSpace(os.Getenv("CONNKIT_R2_REGION")),
		Bucket:          strings.TrimSpace(os.Getenv("CONNKIT_R2_BUCKET")),
		Key:             strings.TrimSpace(os.Getenv("CONNKIT_R2_KEY")),
		AccessKeyID:     strings.TrimSpace(os.Getenv("CONNKIT_R2_ACCESS_KEY_ID")),
		SecretAccessKey: strings.TrimSpace(os.Getenv("CONNKIT_R2_SECRET_ACCESS_KEY")),
		SessionToken:    strings.TrimSpace(os.Getenv("CONNKIT_R2_SESSION_TOKEN")),
		ForcePathStyle:  true,
		CacheTTL:        DefaultR2TTL,
	}
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	if cfg.Key == "" {
		cfg.Key = DefaultR2Key
	}
	if v := strings.TrimSpace(os.Getenv("CONNKIT_R2_FORCE_PATH_STYLE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return R2Config{}, errors.New("invalid CONNKIT_R2_FORCE_PATH_STYLE")
		}
		cfg.ForcePathStyle = b
	}
	if v := strings.TrimSpace(os.Getenv("CONNKIT_R2_ALLOW_HTTP")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return R2Config{}, errors.New("invalid CONNKIT_R2_ALLOW_HTTP")
		}
		cfg.AllowHTTP = b
	}
	if v := strings.TrimSpace(os.Getenv("CONNKIT_R2_CACHE_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return R2Config{}, errors.New("invalid CONNKIT_R2_CACHE_TTL")
		}
		cfg.CacheTTL = d
	}
	return cfg, cfg.Validate()
}

// Validate checks that R2Config has all required fields.
func (c *R2Config) Validate() error {
	if c.Region == "" {
		c.Region = "auto"
	}
	if c.Key == "" {
		c.Key = DefaultR2Key
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && (u.Scheme != "http" || !c.AllowHTTP)) {
		return errors.New("CONNKIT_R2_ENDPOINT must be a valid HTTPS URL (set CONNKIT_R2_ALLOW_HTTP=true for HTTP)")
	}
	if c.Bucket == "" || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return errors.New("CONNKIT_R2_BUCKET, CONNKIT_R2_ACCESS_KEY_ID, and CONNKIT_R2_SECRET_ACCESS_KEY are required")
	}
	c.Endpoint = strings.TrimRight(c.Endpoint, "/")
	c.Key = strings.TrimLeft(c.Key, "/")
	return nil
}

// EncryptedEnvelope is the ciphertext wrapper persisted in R2.
type EncryptedEnvelope struct {
	Format     string    `json:"format"`
	Version    int       `json:"version"`
	Alg        string    `json:"alg"`
	UpdatedAt  time.Time `json:"updated_at"`
	Ciphertext string    `json:"ciphertext"`
}

// ConfigBundle is the configuration document stored in R2 (plaintext JSON by
// default, or wrapped in an EncryptedEnvelope for legacy encrypted deployments).
type ConfigBundle struct {
	Version         int                        `json:"version"`
	ExportedAt      time.Time                  `json:"exported_at,omitempty"`
	AccessPolicy    AccessPolicy               `json:"access_policy"`
	APIKeys         []BundleKey                `json:"api_keys,omitempty"`
	Keys            []BundleKey                `json:"keys,omitempty"`
	Proxies         []BundleProxy              `json:"proxies"`
	Connections     []BundleConnection         `json:"connections"`
	StorageProfiles map[string]json.RawMessage `json:"storage_profiles,omitempty"`
	Settings        map[string]json.RawMessage `json:"settings,omitempty"`
}

// ConnectionRef represents either a wildcard ("*") or a numeric connection ID
// in an api_keys[].connections array.
type ConnectionRef struct {
	Wildcard bool
	ID       uint
}

// MarshalJSON encodes a wildcard as "*" and a connection ID as a JSON number.
func (r ConnectionRef) MarshalJSON() ([]byte, error) {
	if r.Wildcard {
		return []byte(`"*"`), nil
	}
	return []byte(strconv.FormatUint(uint64(r.ID), 10)), nil
}

// UnmarshalJSON accepts "*", numeric connection IDs (e.g. 15), or string IDs (e.g. "15").
func (r *ConnectionRef) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty connection reference")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "*" {
			r.Wildcard = true
			r.ID = 0
			return nil
		}
		id, err := strconv.ParseUint(s, 10, 64)
		if err != nil || id == 0 {
			return fmt.Errorf("invalid connection reference %q", s)
		}
		r.Wildcard = false
		r.ID = uint(id)
		return nil
	}
	var id uint
	if err := json.Unmarshal(trimmed, &id); err != nil || id == 0 {
		return fmt.Errorf("invalid connection reference %s", string(trimmed))
	}
	r.Wildcard = false
	r.ID = id
	return nil
}

// BoolPtr returns a pointer to b, convenient for BundleKey.Enabled.
func BoolPtr(b bool) *bool { return &b }

// BundleKey represents an MCP API key in ConfigBundle.
// Plaintext R2 configs can specify `token` and `connections: ["*"]` directly;
// legacy `token_hash`, `digest`, and `connection_ids` remain fully supported.
type BundleKey struct {
	ID            uint            `json:"id,omitempty"`
	Name          string          `json:"name"`
	Token         string          `json:"token,omitempty"`
	TokenHash     string          `json:"token_hash,omitempty"`
	Digest        string          `json:"digest,omitempty"`
	Prefix        string          `json:"prefix,omitempty"`
	Enabled       *bool           `json:"enabled,omitempty"`
	Connections   []ConnectionRef `json:"connections,omitempty"`
	ConnectionIDs []uint          `json:"connection_ids,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at,omitempty"`
}

// IsEnabled reports whether the key is active (defaults to true when omitted).
func (k BundleKey) IsEnabled() bool {
	return k.Enabled == nil || *k.Enabled
}

func (k BundleKey) effectiveDigest() string {
	if k.Token != "" {
		return Digest(k.Token)
	}
	if k.TokenHash != "" {
		return strings.ToLower(strings.TrimSpace(k.TokenHash))
	}
	return strings.ToLower(strings.TrimSpace(k.Digest))
}

func (k BundleKey) effectivePrefix() string {
	if k.Prefix != "" {
		return k.Prefix
	}
	if len(k.Token) >= 8 {
		return k.Token[:8]
	}
	return k.Token
}

func (k BundleKey) effectiveAccess() (wildcard bool, ids []uint) {
	seen := make(map[uint]bool)
	for _, ref := range k.Connections {
		if ref.Wildcard {
			return true, nil
		}
		if ref.ID != 0 && !seen[ref.ID] {
			seen[ref.ID] = true
			ids = append(ids, ref.ID)
		}
	}
	for _, id := range k.ConnectionIDs {
		if id != 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if ids == nil {
		ids = []uint{}
	}
	return false, ids
}

// AllKeys returns all keys declared in APIKeys and legacy Keys.
func (b ConfigBundle) AllKeys() []BundleKey {
	out := make([]BundleKey, 0, len(b.APIKeys)+len(b.Keys))
	out = append(out, b.APIKeys...)
	out = append(out, b.Keys...)
	return out
}

// BundleProxy represents an outbound proxy definition with plaintext settings.
type BundleProxy struct {
	ID         uint            `json:"id"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	UpstreamID *uint           `json:"upstream_id,omitempty"`
	Settings   json.RawMessage `json:"settings"`
	CreatedAt  time.Time       `json:"created_at,omitempty"`
	UpdatedAt  time.Time       `json:"updated_at,omitempty"`
}

// BundleConnection represents a target connection with plaintext settings.
type BundleConnection struct {
	Group          string          `json:"group,omitempty"`
	ID             uint            `json:"id"`
	Name           string          `json:"name"`
	Type           string          `json:"type"`
	ProxyID        *uint           `json:"proxy_id,omitempty"`
	Enabled        bool            `json:"enabled"`
	AllowAnonymous bool            `json:"allow_anonymous"`
	Settings       json.RawMessage `json:"settings"`
	CreatedAt      time.Time       `json:"created_at,omitempty"`
	UpdatedAt      time.Time       `json:"updated_at,omitempty"`
}

// ValidateBundle validates and normalizes a ConfigBundle in place.
func ValidateBundle(b *ConfigBundle) error {
	if b.Version == 0 {
		b.Version = BundleVersion
	}
	if b.Version != BundleVersion {
		return fmt.Errorf("unsupported bundle version %d", b.Version)
	}
	if len(b.AccessPolicy.AnonymousCIDRs) > 256 {
		return errors.New("too many anonymous_cidrs")
	}
	for _, cidr := range b.AccessPolicy.AnonymousCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid access_policy CIDR %q", cidr)
		}
	}

	proxyIDs := make(map[uint]BundleProxy, len(b.Proxies))
	for i := range b.Proxies {
		p := &b.Proxies[i]
		if p.ID == 0 {
			return fmt.Errorf("proxy %q must have a non-zero id", p.Name)
		}
		if _, dup := proxyIDs[p.ID]; dup {
			return fmt.Errorf("duplicate proxy id %d", p.ID)
		}
		if len(p.Settings) == 0 {
			p.Settings = json.RawMessage(`{}`)
		}
		if !json.Valid(p.Settings) {
			return fmt.Errorf("proxy %d has invalid settings JSON", p.ID)
		}
		proxyIDs[p.ID] = *p
	}
	// Check proxy upstream references and cycles.
	for _, p := range b.Proxies {
		seen := map[uint]bool{p.ID: true}
		cur := p.UpstreamID
		for cur != nil {
			if seen[*cur] {
				return fmt.Errorf("proxy %d has a cycle in upstream_id chain", p.ID)
			}
			up, ok := proxyIDs[*cur]
			if !ok {
				return fmt.Errorf("proxy %d references unknown upstream_id %d", p.ID, *cur)
			}
			seen[*cur] = true
			cur = up.UpstreamID
		}
	}

	connIDs := make(map[uint]bool, len(b.Connections))
	for i := range b.Connections {
		c := &b.Connections[i]
		if c.ID == 0 {
			return fmt.Errorf("connection %q must have a non-zero id", c.Name)
		}
		if connIDs[c.ID] {
			return fmt.Errorf("duplicate connection id %d", c.ID)
		}
		if c.ProxyID != nil {
			if _, ok := proxyIDs[*c.ProxyID]; !ok {
				return fmt.Errorf("connection %d references unknown proxy_id %d", c.ID, *c.ProxyID)
			}
		}
		if len(c.Settings) == 0 {
			c.Settings = json.RawMessage(`{}`)
		}
		if !json.Valid(c.Settings) {
			return fmt.Errorf("connection %d has invalid settings JSON", c.ID)
		}
		connIDs[c.ID] = true
	}

	keyIDs := make(map[uint]bool, len(b.APIKeys)+len(b.Keys))
	for _, k := range b.APIKeys {
		if k.ID != 0 {
			if keyIDs[k.ID] {
				return fmt.Errorf("duplicate key id %d", k.ID)
			}
			keyIDs[k.ID] = true
		}
	}
	for _, k := range b.Keys {
		if k.ID != 0 {
			if keyIDs[k.ID] {
				return fmt.Errorf("duplicate key id %d", k.ID)
			}
			keyIDs[k.ID] = true
		}
	}
	var nextKeyID uint = 1
	allocKeyID := func() uint {
		for keyIDs[nextKeyID] {
			nextKeyID++
		}
		id := nextKeyID
		keyIDs[id] = true
		nextKeyID++
		return id
	}
	digests := make(map[string]bool, len(b.APIKeys)+len(b.Keys))
	validateKeyList := func(list []BundleKey) error {
		for i := range list {
			k := &list[i]
			if k.ID == 0 {
				k.ID = allocKeyID()
			}
			digest := k.effectiveDigest()
			if digest == "" {
				return fmt.Errorf("key %d (%q) must specify token, token_hash, or digest", k.ID, k.Name)
			}
			if digests[digest] {
				return fmt.Errorf("duplicate key token/digest for key %d", k.ID)
			}
			digests[digest] = true
			if k.Token != "" && k.Prefix == "" {
				k.Prefix = k.effectivePrefix()
			}
		}
		return nil
	}
	if err := validateKeyList(b.APIKeys); err != nil {
		return err
	}
	if err := validateKeyList(b.Keys); err != nil {
		return err
	}

	for name, raw := range b.StorageProfiles {
		if name == "" {
			return errors.New("storage_profiles contains empty profile name")
		}
		if !json.Valid(raw) {
			return fmt.Errorf("storage profile %q has invalid JSON", name)
		}
	}
	for name, raw := range b.Settings {
		if name == "" {
			return errors.New("settings contains empty key")
		}
		if !json.Valid(raw) {
			return fmt.Errorf("setting %q has invalid JSON", name)
		}
	}
	return nil
}

func newEphemeralAEAD() (cipher.AEAD, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newAEAD(masterKey string) (cipher.AEAD, error) {
	raw, err := base64.StdEncoding.DecodeString(masterKey)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("CONNKIT_MASTER_KEY must be a base64-encoded 32-byte key")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func stripPlaintextTokens(keys []BundleKey) []BundleKey {
	if len(keys) == 0 {
		return keys
	}
	out := make([]BundleKey, len(keys))
	for i, k := range keys {
		if k.Token != "" {
			k.Digest = Digest(k.Token)
			k.Prefix = k.effectivePrefix()
			k.Token = ""
		}
		out[i] = k
	}
	return out
}

// MarshalPlaintextBundle validates and formats a ConfigBundle as indented plaintext JSON.
func MarshalPlaintextBundle(bundle ConfigBundle) ([]byte, error) {
	if err := ValidateBundle(&bundle); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// EncryptEnvelope validates and encrypts a ConfigBundle into a JSON EncryptedEnvelope.
func EncryptEnvelope(bundle ConfigBundle, masterKey string) ([]byte, error) {
	seal, err := newAEAD(masterKey)
	if err != nil {
		return nil, err
	}
	return encryptEnvelopeWithSeal(bundle, seal)
}

func encryptEnvelopeWithSeal(bundle ConfigBundle, seal cipher.AEAD) ([]byte, error) {
	if err := ValidateBundle(&bundle); err != nil {
		return nil, err
	}
	bundle.APIKeys = stripPlaintextTokens(bundle.APIKeys)
	bundle.Keys = stripPlaintextTokens(bundle.Keys)
	plain, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := base64.StdEncoding.EncodeToString(seal.Seal(nonce, nonce, plain, nil))
	env := EncryptedEnvelope{
		Format:     EnvelopeFormat,
		Version:    EnvelopeVersion,
		Alg:        "AES-256-GCM",
		UpdatedAt:  time.Now().UTC(),
		Ciphertext: ct,
	}
	return json.MarshalIndent(env, "", "  ")
}

// DecryptEnvelope authenticates and decrypts an EncryptedEnvelope JSON payload.
func DecryptEnvelope(data []byte, masterKey string) (ConfigBundle, error) {
	seal, err := newAEAD(masterKey)
	if err != nil {
		return ConfigBundle{}, err
	}
	return decryptEnvelopeWithSeal(data, seal)
}

// ParseBundle auto-detects whether data is a plaintext ConfigBundle JSON or a
// legacy EncryptedEnvelope. masterKey is only required for encrypted envelopes.
func ParseBundle(data []byte, masterKey string) (ConfigBundle, bool, error) {
	var masterSeal cipher.AEAD
	if strings.TrimSpace(masterKey) != "" {
		var err error
		masterSeal, err = newAEAD(masterKey)
		if err != nil {
			return ConfigBundle{}, false, err
		}
	}
	return parseR2Payload(data, masterSeal)
}

func parseR2Payload(data []byte, masterSeal cipher.AEAD) (ConfigBundle, bool, error) {
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return ConfigBundle{}, false, fmt.Errorf("invalid R2 config JSON: %w", err)
	}
	if probe.Format == EnvelopeFormat {
		if masterSeal == nil {
			return ConfigBundle{}, true, errors.New("encrypted R2 config envelope requires CONNKIT_MASTER_KEY")
		}
		bundle, err := decryptEnvelopeWithSeal(data, masterSeal)
		return bundle, true, err
	}
	var bundle ConfigBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return ConfigBundle{}, false, fmt.Errorf("invalid plaintext config bundle JSON: %w", err)
	}
	if err := ValidateBundle(&bundle); err != nil {
		return ConfigBundle{}, false, err
	}
	return bundle, false, nil
}

func decryptEnvelopeWithSeal(data []byte, seal cipher.AEAD) (ConfigBundle, error) {
	var env EncryptedEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return ConfigBundle{}, errors.New("invalid encrypted config envelope JSON")
	}
	if env.Format != EnvelopeFormat || env.Version != EnvelopeVersion {
		return ConfigBundle{}, fmt.Errorf("unsupported config envelope format %q v%d", env.Format, env.Version)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(raw) < seal.NonceSize() {
		return ConfigBundle{}, errors.New("invalid config envelope ciphertext")
	}
	size := seal.NonceSize()
	plain, err := seal.Open(nil, raw[:size], raw[size:], nil)
	if err != nil {
		return ConfigBundle{}, errors.New("config envelope decryption failed (check CONNKIT_MASTER_KEY)")
	}
	var bundle ConfigBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return ConfigBundle{}, errors.New("invalid decrypted config bundle JSON")
	}
	if err := ValidateBundle(&bundle); err != nil {
		return ConfigBundle{}, err
	}
	return bundle, nil
}

// R2ObjectClient abstracts R2 GetObject/PutObject for testability.
type R2ObjectClient interface {
	GetObject(ctx context.Context, bucket, key, ifNoneMatch string) (body []byte, etag string, err error)
	PutObject(ctx context.Context, bucket, key string, body []byte) (etag string, err error)
}

type s3R2Client struct {
	client *s3.Client
}

// NewR2Client builds an S3-compatible client targeting Cloudflare R2.
func NewR2Client(cfg R2Config) (R2ObjectClient, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(aws.Config{
		Region:                      cfg.Region,
		Credentials:                 credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken),
		HTTPClient:                  &http.Client{Timeout: 30 * time.Second},
		RequestChecksumCalculation:  aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation:  aws.ResponseChecksumValidationWhenRequired,
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(cfg.Endpoint)
		o.UsePathStyle = cfg.ForcePathStyle
		o.RetryMaxAttempts = 2
	})
	return &s3R2Client{client: client}, nil
}

func (c *s3R2Client) GetObject(ctx context.Context, bucket, key, ifNoneMatch string) ([]byte, string, error) {
	in := &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	if ifNoneMatch != "" {
		in.IfNoneMatch = aws.String(ifNoneMatch)
	}
	out, err := c.client.GetObject(ctx, in)
	if err != nil {
		var respErr *smithyhttp.ResponseError
		if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotModified {
			return nil, ifNoneMatch, ErrNotModified
		}
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "NotModified" {
			return nil, ifNoneMatch, ErrNotModified
		}
		return nil, "", fmt.Errorf("R2 GetObject failed: %w", err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(io.LimitReader(out.Body, 16<<20))
	if err != nil {
		return nil, "", fmt.Errorf("R2 GetObject read failed: %w", err)
	}
	return body, aws.ToString(out.ETag), nil
}

func (c *s3R2Client) PutObject(ctx context.Context, bucket, key string, body []byte) (string, error) {
	out, err := c.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(body),
		ContentLength: aws.Int64(int64(len(body))),
		ContentType:   aws.String("application/json"),
	})
	if err != nil {
		return "", fmt.Errorf("R2 PutObject failed: %w", err)
	}
	return aws.ToString(out.ETag), nil
}

type r2Snapshot struct {
	bundle          ConfigBundle
	keysByDigest    map[string]Key
	wildcardDigests map[string]bool
	connsByID       map[uint]Connection
	connsOrdered    []Connection
	proxiesByID     map[uint]Proxy
	settingsByKey   map[string]Setting
}

type r2Backend struct {
	client     R2ObjectClient
	bucket     string
	key        string
	ttl        time.Duration
	seal       cipher.AEAD
	masterSeal cipher.AEAD
	now        func() time.Time

	mu          sync.RWMutex
	snap        *r2Snapshot
	isEncrypted bool
	etag        string
	lastCheck   time.Time
	files       map[string]File
	calls       map[uint]Call
	colabLeases map[string]ColabLease
	nextCall    uint

	refreshMu sync.Mutex
	oauthMu   sync.Mutex
}

// OpenR2 initializes a stateless R2-backed Store with in-memory ETag/TTL caching.
// masterKey is optional when the R2 object is plaintext JSON; it is required only
// for legacy encrypted envelopes.
func OpenR2(cfg R2Config, masterKey string) (*Store, error) {
	client, err := NewR2Client(cfg)
	if err != nil {
		return nil, err
	}
	return OpenR2WithClient(client, cfg.Bucket, cfg.Key, cfg.CacheTTL, masterKey)
}

// OpenR2WithClient initializes an R2-backed Store using a provided R2ObjectClient.
func OpenR2WithClient(client R2ObjectClient, bucket, key string, ttl time.Duration, masterKey string) (*Store, error) {
	var (
		seal       cipher.AEAD
		masterSeal cipher.AEAD
		err        error
	)
	if strings.TrimSpace(masterKey) != "" {
		masterSeal, err = newAEAD(masterKey)
		if err != nil {
			return nil, err
		}
		seal = masterSeal
	} else {
		seal, err = newEphemeralAEAD()
		if err != nil {
			return nil, err
		}
	}
	b := &r2Backend{
		client:      client,
		bucket:      bucket,
		key:         key,
		ttl:         ttl,
		seal:        seal,
		masterSeal:  masterSeal,
		now:         time.Now,
		files:       make(map[string]File),
		calls:       make(map[uint]Call),
		colabLeases: make(map[string]ColabLease),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, _, err := b.refresh(ctx); err != nil {
		return nil, fmt.Errorf("initial R2 configuration load failed: %w", err)
	}
	return &Store{seal: seal, r2: b}, nil
}

func (b *r2Backend) buildSnapshot(bundle ConfigBundle) (*r2Snapshot, error) {
	s := &Store{seal: b.seal}
	allKeys := bundle.AllKeys()
	snap := &r2Snapshot{
		bundle:          bundle,
		keysByDigest:    make(map[string]Key, len(allKeys)),
		wildcardDigests: make(map[string]bool),
		connsByID:       make(map[uint]Connection, len(bundle.Connections)),
		connsOrdered:    make([]Connection, 0, len(bundle.Connections)),
		proxiesByID:     make(map[uint]Proxy, len(bundle.Proxies)),
		settingsByKey:   make(map[string]Setting),
	}
	for _, bk := range allKeys {
		digest := bk.effectiveDigest()
		wildcard, ids := bk.effectiveAccess()
		k := Key{
			ID:            bk.ID,
			Name:          bk.Name,
			Digest:        digest,
			Prefix:        bk.effectivePrefix(),
			Enabled:       bk.IsEnabled(),
			ConnectionIDs: ids,
			ExpiresAt:     bk.ExpiresAt,
			CreatedAt:     bk.CreatedAt,
		}
		snap.keysByDigest[k.Digest] = k
		if wildcard {
			snap.wildcardDigests[k.Digest] = true
		}
	}
	for _, bp := range bundle.Proxies {
		secret, err := s.Encrypt(bp.Settings)
		if err != nil {
			return nil, fmt.Errorf("encrypt proxy %d: %w", bp.ID, err)
		}
		p := Proxy{
			ID:         bp.ID,
			Name:       bp.Name,
			Type:       bp.Type,
			UpstreamID: bp.UpstreamID,
			Secret:     secret,
			CreatedAt:  bp.CreatedAt,
			UpdatedAt:  bp.UpdatedAt,
		}
		snap.proxiesByID[p.ID] = p
	}
	for _, bc := range bundle.Connections {
		secret, err := s.Encrypt(bc.Settings)
		if err != nil {
			return nil, fmt.Errorf("encrypt connection %d: %w", bc.ID, err)
		}
		c := Connection{
			Group:          bc.Group,
			ID:             bc.ID,
			Name:           bc.Name,
			Type:           bc.Type,
			ProxyID:        bc.ProxyID,
			Enabled:        bc.Enabled,
			AllowAnonymous: bc.AllowAnonymous,
			Secret:         secret,
			CreatedAt:      bc.CreatedAt,
			UpdatedAt:      bc.UpdatedAt,
		}
		snap.connsByID[c.ID] = c
		snap.connsOrdered = append(snap.connsOrdered, c)
	}
	sort.Slice(snap.connsOrdered, func(i, j int) bool {
		return snap.connsOrdered[i].ID < snap.connsOrdered[j].ID
	})

	// AccessPolicy -> Setting("access")
	apRaw, err := json.Marshal(bundle.AccessPolicy)
	if err != nil {
		return nil, err
	}
	apSecret, err := s.Encrypt(apRaw)
	if err != nil {
		return nil, err
	}
	snap.settingsByKey["access"] = Setting{Name: "access", Secret: apSecret, UpdatedAt: b.now().UTC()}

	// StorageProfiles -> Setting("s3") or Setting("s3:<profile>")
	for profile, raw := range bundle.StorageProfiles {
		settingName := "s3"
		if profile != "default" {
			settingName = "s3:" + profile
		}
		secret, err := s.Encrypt(raw)
		if err != nil {
			return nil, fmt.Errorf("encrypt storage profile %q: %w", profile, err)
		}
		snap.settingsByKey[settingName] = Setting{Name: settingName, Secret: secret, UpdatedAt: b.now().UTC()}
	}

	// Extra settings (e.g. cloudflare_mcp:auth:<id>)
	for name, raw := range bundle.Settings {
		secret, err := s.Encrypt(raw)
		if err != nil {
			return nil, fmt.Errorf("encrypt setting %q: %w", name, err)
		}
		snap.settingsByKey[name] = Setting{Name: name, Secret: secret, UpdatedAt: b.now().UTC()}
	}
	return snap, nil
}

func (b *r2Backend) refresh(ctx context.Context) (bool, string, error) {
	b.refreshMu.Lock()
	defer b.refreshMu.Unlock()

	b.mu.RLock()
	currentETag := b.etag
	b.mu.RUnlock()

	body, etag, err := b.client.GetObject(ctx, b.bucket, b.key, currentETag)
	if errors.Is(err, ErrNotModified) {
		b.mu.Lock()
		b.lastCheck = b.now()
		b.mu.Unlock()
		return false, currentETag, nil
	}
	if err != nil {
		return false, currentETag, err
	}
	bundle, isEncrypted, err := parseR2Payload(body, b.masterSeal)
	if err != nil {
		return false, currentETag, err
	}
	snap, err := b.buildSnapshot(bundle)
	if err != nil {
		return false, currentETag, err
	}
	b.mu.Lock()
	b.snap = snap
	b.isEncrypted = isEncrypted
	b.etag = etag
	b.lastCheck = b.now()
	b.mu.Unlock()
	return true, etag, nil
}

func (b *r2Backend) ensureFresh(ctx context.Context) (*r2Snapshot, error) {
	b.mu.RLock()
	snap := b.snap
	fresh := snap != nil && b.ttl > 0 && b.now().Sub(b.lastCheck) < b.ttl
	b.mu.RUnlock()
	if fresh {
		return snap, nil
	}
	if _, _, err := b.refresh(ctx); err != nil {
		b.mu.RLock()
		fallback := b.snap
		b.mu.RUnlock()
		if fallback != nil {
			// Keep serving cached snapshot on transient R2 errors; back off next check slightly.
			log.Printf("connkit r2 config refresh failed (serving cached snapshot): %v", err)
			b.mu.Lock()
			b.lastCheck = b.now()
			b.mu.Unlock()
			return fallback, nil
		}
		return nil, err
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.snap, nil
}

func (b *r2Backend) persistSetting(ctx context.Context, name, secret string) error {
	// Update in-memory snapshot immediately.
	b.mu.Lock()
	if b.snap == nil {
		b.mu.Unlock()
		return errors.New("R2 configuration not loaded")
	}
	b.snap.settingsByKey[name] = Setting{Name: name, Secret: secret, UpdatedAt: b.now().UTC()}
	// Also update bundle copy so write-back stays consistent.
	s := &Store{seal: b.seal}
	var raw json.RawMessage
	if err := s.Decrypt(secret, &raw); err == nil {
		switch {
		case name == "access":
			var ap AccessPolicy
			if json.Unmarshal(raw, &ap) == nil {
				b.snap.bundle.AccessPolicy = ap
			}
		case name == "s3":
			if b.snap.bundle.StorageProfiles == nil {
				b.snap.bundle.StorageProfiles = make(map[string]json.RawMessage)
			}
			b.snap.bundle.StorageProfiles["default"] = raw
		case strings.HasPrefix(name, "s3:"):
			if b.snap.bundle.StorageProfiles == nil {
				b.snap.bundle.StorageProfiles = make(map[string]json.RawMessage)
			}
			b.snap.bundle.StorageProfiles[strings.TrimPrefix(name, "s3:")] = raw
		default:
			if b.snap.bundle.Settings == nil {
				b.snap.bundle.Settings = make(map[string]json.RawMessage)
			}
			b.snap.bundle.Settings[name] = raw
		}
	}
	bundleCopy := b.snap.bundle
	isEncrypted := b.isEncrypted
	b.mu.Unlock()

	// Best-effort write-through to R2 (so rotated OAuth tokens survive restarts).
	var (
		payload []byte
		err     error
	)
	if isEncrypted && b.masterSeal != nil {
		payload, err = encryptEnvelopeWithSeal(bundleCopy, b.masterSeal)
	} else {
		payload, err = MarshalPlaintextBundle(bundleCopy)
	}
	if err != nil {
		return err
	}
	etag, err := b.client.PutObject(ctx, b.bucket, b.key, payload)
	if err != nil {
		log.Printf("connkit r2 write-through for setting %q failed (kept in memory): %v", name, err)
		return nil
	}
	b.mu.Lock()
	b.etag = etag
	b.lastCheck = b.now()
	b.mu.Unlock()
	return nil
}

// ExportBundle exports all connections, proxies, keys, storage profiles, and settings
// from any Store backend (sqlite, postgres, or r2) into a decrypted ConfigBundle.
func (s *Store) ExportBundle(ctx context.Context) (ConfigBundle, error) {
	if s.r2 != nil {
		snap, err := s.r2.ensureFresh(ctx)
		if err != nil {
			return ConfigBundle{}, err
		}
		out := snap.bundle
		out.ExportedAt = time.Now().UTC()
		return out, nil
	}
	var (
		keys     []Key
		proxies  []Proxy
		conns    []Connection
		settings []Setting
	)
	if err := s.DB.WithContext(ctx).Order("id").Find(&keys).Error; err != nil {
		return ConfigBundle{}, err
	}
	if err := s.DB.WithContext(ctx).Order("id").Find(&proxies).Error; err != nil {
		return ConfigBundle{}, err
	}
	if err := s.DB.WithContext(ctx).Order("id").Find(&conns).Error; err != nil {
		return ConfigBundle{}, err
	}
	if err := s.DB.WithContext(ctx).Order("name").Find(&settings).Error; err != nil {
		return ConfigBundle{}, err
	}

	bundle := ConfigBundle{
		Version:         BundleVersion,
		ExportedAt:      time.Now().UTC(),
		APIKeys:         make([]BundleKey, 0, len(keys)),
		Proxies:         make([]BundleProxy, 0, len(proxies)),
		Connections:     make([]BundleConnection, 0, len(conns)),
		StorageProfiles: make(map[string]json.RawMessage),
		Settings:        make(map[string]json.RawMessage),
	}
	for _, k := range keys {
		ids := k.ConnectionIDs
		if ids == nil {
			ids = []uint{}
		}
		enabled := k.Enabled
		bundle.APIKeys = append(bundle.APIKeys, BundleKey{
			ID:            k.ID,
			Name:          k.Name,
			TokenHash:     k.Digest,
			Prefix:        k.Prefix,
			Enabled:       &enabled,
			ConnectionIDs: ids,
			ExpiresAt:     k.ExpiresAt,
			CreatedAt:     k.CreatedAt,
		})
	}
	for _, p := range proxies {
		var raw json.RawMessage
		if err := s.Decrypt(p.Secret, &raw); err != nil {
			return ConfigBundle{}, fmt.Errorf("decrypt proxy %d: %w", p.ID, err)
		}
		bundle.Proxies = append(bundle.Proxies, BundleProxy{
			ID:         p.ID,
			Name:       p.Name,
			Type:       p.Type,
			UpstreamID: p.UpstreamID,
			Settings:   raw,
			CreatedAt:  p.CreatedAt,
			UpdatedAt:  p.UpdatedAt,
		})
	}
	for _, c := range conns {
		var raw json.RawMessage
		if err := s.Decrypt(c.Secret, &raw); err != nil {
			return ConfigBundle{}, fmt.Errorf("decrypt connection %d: %w", c.ID, err)
		}
		bundle.Connections = append(bundle.Connections, BundleConnection{
			Group:          c.Group,
			ID:             c.ID,
			Name:           c.Name,
			Type:           c.Type,
			ProxyID:        c.ProxyID,
			Enabled:        c.Enabled,
			AllowAnonymous: c.AllowAnonymous,
			Settings:       raw,
			CreatedAt:      c.CreatedAt,
			UpdatedAt:      c.UpdatedAt,
		})
	}
	for _, row := range settings {
		var raw json.RawMessage
		if err := s.Decrypt(row.Secret, &raw); err != nil {
			return ConfigBundle{}, fmt.Errorf("decrypt setting %q: %w", row.Name, err)
		}
		switch {
		case row.Name == "access":
			var ap AccessPolicy
			if err := json.Unmarshal(raw, &ap); err != nil {
				return ConfigBundle{}, err
			}
			bundle.AccessPolicy = ap
		case row.Name == "s3":
			bundle.StorageProfiles["default"] = raw
		case strings.HasPrefix(row.Name, "s3:"):
			bundle.StorageProfiles[strings.TrimPrefix(row.Name, "s3:")] = raw
		default:
			bundle.Settings[row.Name] = raw
		}
	}
	if len(bundle.StorageProfiles) == 0 {
		bundle.StorageProfiles = nil
	}
	if len(bundle.Settings) == 0 {
		bundle.Settings = nil
	}
	return bundle, nil
}
