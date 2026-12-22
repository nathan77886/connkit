// Command connkit-config manages ConnKit's R2 configuration bundles (plaintext JSON by default).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nathan77886/connkit/internal/config"
	"github.com/nathan77886/connkit/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "connkit-config: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}
	switch args[0] {
	case "init":
		return runInit(args[1:])
	case "export":
		return runExport(args[1:])
	case "push":
		return runPush(args[1:])
	case "pull":
		return runPull(args[1:])
	case "validate":
		return runValidate(args[1:])
	case "keygen":
		return runKeygen(args[1:])
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Print(`connkit-config - Manage ConnKit configuration in Cloudflare R2 (plaintext JSON by default)

Usage:
  connkit-config init     [--out config.local.json] [--key-name primary-agent]
  connkit-config export   [--driver sqlite|postgres|r2] [--db-path PATH] [--dsn DSN] [--out config.local.json] [--push-r2] [--encrypt]
  connkit-config push     --in config.local.json [--encrypt] [--out-enc file.enc.json]
  connkit-config pull     --out config.local.json
  connkit-config validate --in config.local.json
  connkit-config keygen   [--file config.local.json] [--name agent] [--connections "*"]

Environment variables:
  CONNKIT_MASTER_KEY            Base64-encoded 32-byte key (optional for plaintext R2; required for sqlite/postgres export or --encrypt)
  CONNKIT_DB_DRIVER             Source driver for export: sqlite (default), postgres, or r2
  CONNKIT_DB_PATH               SQLite file path for export
  CONNKIT_DB_DSN                PostgreSQL DSN for export
  CONNKIT_R2_ENDPOINT           R2 S3 endpoint, e.g. https://<account_id>.r2.cloudflarestorage.com
  CONNKIT_R2_BUCKET             R2 bucket name
  CONNKIT_R2_KEY                R2 object key (default: connkit/config.json)
  CONNKIT_R2_ACCESS_KEY_ID      R2 S3 Access Key ID
  CONNKIT_R2_SECRET_ACCESS_KEY  R2 S3 Secret Access Key
  CONNKIT_R2_REGION             R2 region (default: auto)
  CONNKIT_R2_ALLOW_HTTP         Allow http:// endpoint for local testing (default: false)
`)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("out", "config.local.json", "output plaintext config file (mode 0600)")
	keyName := fs.String("key-name", "primary-agent", "initial API key name")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", *outPath)
		}
	}
	token, _, err := store.Token("ck_")
	if err != nil {
		return err
	}
	bundle := store.ConfigBundle{
		Version: store.BundleVersion,
		APIKeys: []store.BundleKey{
			{
				ID:          1,
				Name:        *keyName,
				Token:       token,
				Enabled:     store.BoolPtr(true),
				Connections: []store.ConnectionRef{{Wildcard: true}},
				CreatedAt:   time.Now().UTC(),
			},
		},
		Proxies:     []store.BundleProxy{},
		Connections: []store.BundleConnection{},
	}
	if err := writeJSONFile(*outPath, bundle); err != nil {
		return err
	}
	fmt.Printf("Wrote plaintext template bundle to %s (mode 0600)\n", *outPath)
	fmt.Printf("Generated Bearer token (stored in api_keys[0].token):\n%s\n", token)
	return nil
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	driver := fs.String("driver", config.Env("CONNKIT_DB_DRIVER", "sqlite"), "source driver (sqlite, postgres, r2)")
	dbPath := fs.String("db-path", config.Env("CONNKIT_DB_PATH", "data/connkit.db"), "SQLite database path")
	dsn := fs.String("dsn", os.Getenv("CONNKIT_DB_DSN"), "PostgreSQL DSN")
	masterKey := fs.String("master-key", os.Getenv("CONNKIT_MASTER_KEY"), "base64 32-byte master key (optional for plaintext R2)")
	outPath := fs.String("out", "", "write bundle JSON to this file (mode 0600)")
	pushR2 := fs.Bool("push-r2", false, "upload exported bundle directly to R2")
	encrypt := fs.Bool("encrypt", false, "encrypt R2 payload as legacy AES-256-GCM envelope (default: plaintext JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outPath == "" && !*pushR2 {
		return errors.New("specify --out <path> and/or --push-r2")
	}
	source := *dbPath
	if *driver == "postgres" {
		source = *dsn
	}
	s, err := store.OpenDatabase(*driver, source, *masterKey, false)
	if err != nil {
		return err
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bundle, err := s.ExportBundle(ctx)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeJSONFile(*outPath, bundle); err != nil {
			return err
		}
		fmt.Printf("Exported %d connections, %d proxies, %d keys to %s (mode 0600)\n",
			len(bundle.Connections), len(bundle.Proxies), len(bundle.AllKeys()), *outPath)
	}
	if *pushR2 {
		etag, cfg, err := pushBundleToR2(ctx, bundle, *encrypt, *masterKey)
		if err != nil {
			return err
		}
		mode := "plaintext JSON"
		if *encrypt {
			mode = "encrypted envelope"
		}
		fmt.Printf("Uploaded %s bundle to r2://%s/%s (etag=%s)\n", mode, cfg.Bucket, cfg.Key, etag)
	}
	return nil
}

func runPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	inPath := fs.String("in", "config.local.json", "input plaintext bundle JSON")
	masterKey := fs.String("master-key", os.Getenv("CONNKIT_MASTER_KEY"), "base64 32-byte master key (only required with --encrypt)")
	encrypt := fs.Bool("encrypt", false, "encrypt payload as legacy AES-256-GCM envelope (default: plaintext JSON)")
	outEnc := fs.String("out-enc", "", "optional path to write encoded payload locally instead of (or in addition to) R2")
	localOnly := fs.Bool("local-only", false, "only write --out-enc without uploading to R2")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bundle, err := readBundleFile(*inPath)
	if err != nil {
		return err
	}
	var payload []byte
	if *encrypt {
		payload, err = store.EncryptEnvelope(bundle, *masterKey)
	} else {
		payload, err = store.MarshalPlaintextBundle(bundle)
	}
	if err != nil {
		return err
	}
	if *outEnc != "" {
		if err := os.WriteFile(*outEnc, payload, 0600); err != nil {
			return err
		}
		fmt.Printf("Wrote payload to %s (%d bytes)\n", *outEnc, len(payload))
	}
	if *localOnly {
		if *outEnc == "" {
			return errors.New("--local-only requires --out-enc")
		}
		return nil
	}
	cfg, err := store.R2ConfigFromEnv()
	if err != nil {
		return err
	}
	client, err := store.NewR2Client(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	etag, err := client.PutObject(ctx, cfg.Bucket, cfg.Key, payload)
	if err != nil {
		return err
	}
	mode := "plaintext JSON"
	if *encrypt {
		mode = "encrypted"
	}
	fmt.Printf("Uploaded %s config (%d bytes, %d connections, %d proxies, %d keys) to r2://%s/%s (etag=%s)\n",
		mode, len(payload), len(bundle.Connections), len(bundle.Proxies), len(bundle.AllKeys()), cfg.Bucket, cfg.Key, etag)
	return nil
}

func runPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	outPath := fs.String("out", "config.local.json", "output plaintext bundle JSON (mode 0600)")
	masterKey := fs.String("master-key", os.Getenv("CONNKIT_MASTER_KEY"), "base64 32-byte master key (only required for legacy encrypted envelopes)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := store.R2ConfigFromEnv()
	if err != nil {
		return err
	}
	client, err := store.NewR2Client(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, etag, err := client.GetObject(ctx, cfg.Bucket, cfg.Key, "")
	if err != nil {
		return err
	}
	bundle, wasEncrypted, err := store.ParseBundle(body, *masterKey)
	if err != nil {
		return err
	}
	if err := writeJSONFile(*outPath, bundle); err != nil {
		return err
	}
	mode := "plaintext JSON"
	if wasEncrypted {
		mode = "decrypted envelope"
	}
	fmt.Printf("Pulled %s r2://%s/%s (etag=%s) -> %s (mode 0600)\n", mode, cfg.Bucket, cfg.Key, etag, *outPath)
	return nil
}

func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	inPath := fs.String("in", "config.local.json", "input plaintext bundle JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bundle, err := readBundleFile(*inPath)
	if err != nil {
		return err
	}
	if err := store.ValidateBundle(&bundle); err != nil {
		return err
	}
	fmt.Printf("Valid bundle: %d connections, %d proxies, %d keys, %d storage profiles\n",
		len(bundle.Connections), len(bundle.Proxies), len(bundle.AllKeys()), len(bundle.StorageProfiles))
	return nil
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	filePath := fs.String("file", "", "optional bundle JSON to append the generated key into")
	name := fs.String("name", "agent", "key name")
	connList := fs.String("connections", "*", "comma-separated connection IDs, 'all', or '*'")
	hashOnly := fs.Bool("hash-only", false, "store only token_hash instead of plaintext token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token, digest, err := store.Token("ck_")
	if err != nil {
		return err
	}
	prefix := token[:8]
	if *filePath == "" {
		fmt.Printf("token:      %s\nprefix:     %s\ntoken_hash: %s\n", token, prefix, digest)
		return nil
	}
	bundle, err := readBundleFile(*filePath)
	if err != nil {
		return err
	}
	var refs []store.ConnectionRef
	spec := strings.TrimSpace(*connList)
	if spec == "*" || spec == "all" {
		refs = []store.ConnectionRef{{Wildcard: true}}
	} else if spec != "" {
		for _, part := range strings.Split(spec, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if part == "*" {
				refs = []store.ConnectionRef{{Wildcard: true}}
				break
			}
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid connection id %q", part)
			}
			refs = append(refs, store.ConnectionRef{ID: uint(n)})
		}
	}
	var nextID uint = 1
	for _, k := range bundle.AllKeys() {
		if k.ID >= nextID {
			nextID = k.ID + 1
		}
	}
	newKey := store.BundleKey{
		ID:          nextID,
		Name:        *name,
		Prefix:      prefix,
		Enabled:     store.BoolPtr(true),
		Connections: refs,
		CreatedAt:   time.Now().UTC(),
	}
	if *hashOnly {
		newKey.TokenHash = digest
	} else {
		newKey.Token = token
	}
	bundle.APIKeys = append(bundle.APIKeys, newKey)
	if err := store.ValidateBundle(&bundle); err != nil {
		return err
	}
	if err := writeJSONFile(*filePath, bundle); err != nil {
		return err
	}
	fmt.Printf("Added api_key #%d (%s, prefix=%s) to %s\n", nextID, *name, prefix, *filePath)
	fmt.Printf("Bearer token:\n%s\n", token)
	return nil
}

func pushBundleToR2(ctx context.Context, bundle store.ConfigBundle, encrypt bool, masterKey string) (string, store.R2Config, error) {
	cfg, err := store.R2ConfigFromEnv()
	if err != nil {
		return "", store.R2Config{}, err
	}
	var payload []byte
	if encrypt {
		payload, err = store.EncryptEnvelope(bundle, masterKey)
	} else {
		payload, err = store.MarshalPlaintextBundle(bundle)
	}
	if err != nil {
		return "", store.R2Config{}, err
	}
	client, err := store.NewR2Client(cfg)
	if err != nil {
		return "", store.R2Config{}, err
	}
	etag, err := client.PutObject(ctx, cfg.Bucket, cfg.Key, payload)
	if err != nil {
		return "", store.R2Config{}, err
	}
	return etag, cfg, nil
}

func readBundleFile(path string) (store.ConfigBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return store.ConfigBundle{}, err
	}
	var bundle store.ConfigBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return store.ConfigBundle{}, fmt.Errorf("invalid bundle JSON: %w", err)
	}
	return bundle, nil
}

func writeJSONFile(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0600)
}
