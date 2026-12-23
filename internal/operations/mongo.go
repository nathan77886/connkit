package operations

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nathan77886/connkit/internal/route"
	"github.com/nathan77886/connkit/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

type mongoDialer struct {
	s         *store.Store
	proxyID   *uint
	operation context.Context
}

func (d mongoDialer) DialContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	return (&route.Dialer{Store: d.s}).DialForOperation(d.operation, ctx, d.proxyID, addr)
}

type resolvedMongoConfig struct {
	uri        string
	isSRV      bool
	database   string
	authSource string
}

var mongoURICredPattern = regexp.MustCompile(`(?i)(mongodb(?:\+srv)?://)([^/@\s]+)@`)

// redactMongoURI strips embedded userinfo from any mongodb:// or mongodb+srv:// URI.
func redactMongoURI(raw string) string {
	return mongoURICredPattern.ReplaceAllString(raw, "${1}[REDACTED]@")
}

func resolveMongoConfig(cfg Settings, proxyID *uint) (resolvedMongoConfig, error) {
	rawURI := strings.TrimSpace(cfg.URI)
	var out resolvedMongoConfig

	if rawURI != "" {
		lowerURI := strings.ToLower(rawURI)
		switch {
		case strings.HasPrefix(lowerURI, "mongodb://"):
			out.isSRV = false
		case strings.HasPrefix(lowerURI, "mongodb+srv://"):
			out.isSRV = true
		default:
			return resolvedMongoConfig{}, errors.New("MongoDB URI must use mongodb:// or mongodb+srv://")
		}
		if out.isSRV && proxyID != nil {
			return resolvedMongoConfig{}, errors.New("mongodb+srv:// requires a direct connection (proxy_id must be unset); use mongodb:// with explicit hosts when routing through a proxy")
		}
		u, err := url.Parse(rawURI)
		if err != nil || (u.Scheme != "mongodb" && u.Scheme != "mongodb+srv") || u.Host == "" {
			return resolvedMongoConfig{}, errors.New("invalid MongoDB URI")
		}
		if out.isSRV {
			if strings.Contains(u.Host, ",") || u.Port() != "" {
				return resolvedMongoConfig{}, errors.New("mongodb+srv:// URI must contain a single hostname without a port")
			}
		}
		q := u.Query()
		uriAuthSource := ""
		uriTLSDisabled := false
		for k, vs := range q {
			key := strings.ToLower(strings.TrimSpace(k))
			switch key {
			case "tlsinsecure", "sslinsecure", "tlsallowinvalidcertificates", "tlsallowinvalidhostnames":
				for _, v := range vs {
					if strings.ToLower(strings.TrimSpace(v)) != "false" {
						return resolvedMongoConfig{}, errors.New("insecure MongoDB TLS is forbidden")
					}
				}
			case "tlscafile", "sslcafile", "tlscertificatekeyfile", "sslcertificatekeyfile", "sslcertificatefile", "sslprivatekeyfile":
				return resolvedMongoConfig{}, errors.New("use ca_pem/client_cert_pem/client_key_pem instead of TLS file path URI options")
			case "tls", "ssl":
				for _, v := range vs {
					if strings.ToLower(strings.TrimSpace(v)) == "false" {
						uriTLSDisabled = true
					}
				}
			case "authsource":
				if len(vs) > 0 && strings.TrimSpace(vs[len(vs)-1]) != "" {
					uriAuthSource = strings.TrimSpace(vs[len(vs)-1])
				}
			}
		}
		if (cfg.TLS || cfg.CA != "" || cfg.ClientCert != "" || cfg.ClientKey != "") && uriTLSDisabled {
			return resolvedMongoConfig{}, errors.New("conflicting MongoDB TLS configuration: TLS settings cannot be combined with tls=false/ssl=false in URI")
		}
		out.uri = rawURI
		out.database = strings.TrimSpace(cfg.Database)
		if out.database == "" {
			pathDB := strings.TrimPrefix(u.Path, "/")
			if strings.Contains(pathDB, "/") {
				return resolvedMongoConfig{}, errors.New("invalid MongoDB database in URI path")
			}
			out.database = strings.TrimSpace(pathDB)
		}
		out.authSource = strings.TrimSpace(cfg.AuthSource)
		if out.authSource == "" {
			out.authSource = uriAuthSource
		}
		return out, nil
	}

	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return resolvedMongoConfig{}, errors.New("MongoDB uri or host required")
	}
	if strings.ContainsAny(host, "\r\n\x00/@? ") {
		return resolvedMongoConfig{}, errors.New("invalid MongoDB host")
	}
	if cfg.SRV {
		if proxyID != nil {
			return resolvedMongoConfig{}, errors.New("MongoDB SRV requires a direct connection (proxy_id must be unset)")
		}
		if cfg.Port != 0 {
			return resolvedMongoConfig{}, errors.New("MongoDB SRV cannot specify a port")
		}
		if strings.Contains(host, ",") {
			return resolvedMongoConfig{}, errors.New("MongoDB SRV requires a single hostname")
		}
		out.isSRV = true
		out.uri = "mongodb+srv://" + host + "/"
	} else {
		port := cfg.Port
		if port == 0 {
			port = 27017
		}
		if port < 1 || port > 65535 {
			return resolvedMongoConfig{}, errors.New("invalid MongoDB port")
		}
		out.isSRV = false
		out.uri = "mongodb://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
	}
	out.database = strings.TrimSpace(cfg.Database)
	out.authSource = strings.TrimSpace(cfg.AuthSource)
	return out, nil
}

func isMongoDNSError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "lookup ") || strings.Contains(msg, "srv") || strings.Contains(msg, "txt")
}

func applyMongoOptions(opts *options.ClientOptions, resolved resolvedMongoConfig, cfg Settings) error {
	if err := opts.Validate(); err != nil {
		if resolved.isSRV && isMongoDNSError(err) {
			return errors.New("MongoDB SRV DNS resolution failed")
		}
		return errors.New("invalid MongoDB configuration")
	}
	if cfg.Username != "" {
		authSource := resolved.authSource
		if authSource == "" {
			if resolved.database != "" {
				authSource = resolved.database
			} else {
				authSource = "admin"
			}
		}
		cred := options.Credential{
			Username:   cfg.Username,
			Password:   cfg.Password,
			AuthSource: authSource,
		}
		if opts.Auth != nil {
			cred.AuthMechanism = opts.Auth.AuthMechanism
			cred.AuthMechanismProperties = opts.Auth.AuthMechanismProperties
		}
		opts.SetAuth(cred)
	} else if opts.Auth != nil && strings.TrimSpace(cfg.AuthSource) != "" {
		opts.Auth.AuthSource = strings.TrimSpace(cfg.AuthSource)
	}
	if cfg.TLS || cfg.CA != "" || cfg.ClientCert != "" || cfg.ClientKey != "" {
		tc, err := tlsConfig(cfg, "")
		if err != nil {
			return err
		}
		opts.SetTLSConfig(tc)
	} else if opts.TLSConfig != nil {
		if opts.TLSConfig.MinVersion < tls.VersionTLS12 {
			opts.TLSConfig.MinVersion = tls.VersionTLS12
		}
		opts.TLSConfig.InsecureSkipVerify = false
	}
	return nil
}

func (s *Service) mongo(ctx context.Context, c store.Connection, cfg Settings, tool string, in Input) (any, error) {
	resolved, err := resolveMongoConfig(cfg, c.ProxyID)
	if err != nil {
		return nil, err
	}
	if tool != "mongo_test" && resolved.database == "" {
		return nil, errors.New("MongoDB database required")
	}
	opts := options.Client().
		ApplyURI(resolved.uri).
		SetDialer(mongoDialer{s.Store, c.ProxyID, ctx}).
		SetMaxPoolSize(1).
		SetRetryReads(false).
		SetRetryWrites(false)
	if err := applyMongoOptions(opts, resolved, cfg); err != nil {
		return nil, err
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, errors.New("invalid MongoDB configuration")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = client.Disconnect(cleanup)
	}()
	if tool == "mongo_test" {
		if client.Ping(ctx, readpref.Primary()) != nil {
			return nil, errors.New("MongoDB authentication/ping failed")
		}
		return map[string]any{"ok": true, "stage": "authenticated"}, nil
	}
	db := client.Database(resolved.database)
	if tool == "mongo_collections" {
		names, err := db.ListCollectionNames(ctx, bson.D{})
		if err != nil {
			return nil, errors.New("MongoDB collection discovery failed")
		}
		return map[string]any{"collections": names}, nil
	}
	if in.Collection == "" {
		return nil, errors.New("collection required")
	}
	filter := bson.D{}
	if in.Filter != "" {
		if bson.UnmarshalExtJSON([]byte(in.Filter), false, &filter) != nil {
			return nil, errors.New("invalid Extended JSON filter")
		}
	}
	collection := db.Collection(in.Collection)
	var cursor *mongo.Cursor
	switch tool {
	case "mongo_find":
		cursor, err = collection.Find(ctx, filter, options.Find().SetLimit(int64(in.Limit)))
	case "mongo_count":
		n, err := collection.CountDocuments(ctx, filter)
		if err != nil {
			return nil, errors.New("MongoDB count failed")
		}
		return map[string]any{"count": n}, nil
	case "mongo_aggregate":
		pipeline, err := aggregatePipeline(in.Pipeline, in.Limit)
		if err != nil {
			return nil, err
		}
		cursor, err = collection.Aggregate(ctx, pipeline)
		if err != nil {
			return nil, errors.New("MongoDB aggregation failed; outcome may be unknown, do not automatically retry")
		}
	case "mongo_insert", "mongo_update", "mongo_delete":
		document := bson.D{}
		if tool != "mongo_delete" && bson.UnmarshalExtJSON([]byte(in.Document), false, &document) != nil {
			return nil, errors.New("invalid Extended JSON document")
		}
		switch tool {
		case "mongo_insert":
			_, err = collection.InsertOne(ctx, document)
		case "mongo_update":
			_, err = collection.UpdateOne(ctx, filter, document)
		case "mongo_delete":
			_, err = collection.DeleteOne(ctx, filter)
		}
		if err != nil {
			return nil, errors.New("MongoDB write failed; outcome may be unknown, do not automatically retry")
		}
		return map[string]any{"completed": true}, nil
	default:
		return nil, errors.New("unsupported MongoDB operation")
	}
	if err != nil {
		return nil, errors.New("MongoDB query failed")
	}
	defer cursor.Close(ctx)
	docs := []string{}
	size := 0
	truncated := false
	for cursor.Next(ctx) {
		raw, err := bson.MarshalExtJSON(cursor.Current, true, false)
		if err != nil {
			return nil, errors.New("MongoDB result encoding failed")
		}
		if len(docs) >= in.Limit || size+len(raw) > MaxBytes/2 {
			truncated = true
			break
		}
		docs = append(docs, string(raw))
		size += len(raw)
	}
	if cursor.Err() != nil {
		return nil, errors.New("MongoDB result interrupted")
	}
	return map[string]any{"documents": docs, "format": "canonical_extended_json", "truncated": truncated}, nil
}

// Output stages must remain last; response limits never truncate documents written by a pipeline.
func aggregatePipeline(raw string, limit int) (mongo.Pipeline, error) {
	var pipeline mongo.Pipeline
	if bson.UnmarshalExtJSON([]byte(raw), false, &pipeline) != nil {
		return nil, errors.New("invalid Extended JSON pipeline")
	}
	if len(pipeline) > 0 {
		for _, stage := range pipeline[len(pipeline)-1] {
			if stage.Key == "$out" || stage.Key == "$merge" {
				return pipeline, nil
			}
		}
	}
	return append(pipeline, bson.D{{Key: "$limit", Value: limit}}), nil
}
