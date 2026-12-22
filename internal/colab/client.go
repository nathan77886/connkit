package colab

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nathan77886/connkit/internal/route"
	"github.com/nathan77886/connkit/internal/store"
)

const tunnel = "https://colab.research.google.com/tun/m/"

var runtimeHost = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*\.)+(googleusercontent\.com|colab\.dev)$`)
var identifier = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,255}$`)

func (s Service) dialTLS(ctx context.Context, c store.Connection, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" || (host != "oauth2.googleapis.com" && host != "colab.research.google.com" && !runtimeHost.MatchString(host)) {
		return nil, errors.New("non-Colab destination denied")
	}
	if s.testTLS != nil {
		return s.testTLS(ctx, addr)
	}
	raw, err := (&route.Dialer{Store: s.Store}).DialContext(ctx, c.ProxyID, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err = conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// An HTTP transport normally detaches a dial from request cancellation for
// connection pooling. Bind these single-use proxy tunnels to the request so a
// stalled CONNECT cannot outlive the call or its credential transaction.
type transport struct {
	Service
	conn store.Connection
}

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, errors.New("HTTPS required")
	}
	tr := http.Transport{DisableKeepAlives: true,
		DialTLSContext: func(_ context.Context, _ string, addr string) (net.Conn, error) {
			return t.dialTLS(req.Context(), t.conn, addr)
		},
	}
	return tr.RoundTrip(req)
}

func (s Service) client(c store.Connection) *http.Client {
	return &http.Client{
		Timeout:       60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     transport{s, c},
	}
}

type client struct {
	Service
	conn store.Connection
	http *http.Client
}

func (s Service) forConnection(c store.Connection) client { return client{s, c, s.client(c)} }

type proxy struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

// The only dynamic origin comes from a Google assignment. Never attach OAuth
// credentials to a runtime or include its signed query in errors.
func (p proxy) endpoint(path string, q url.Values) (*url.URL, error) {
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || !runtimeHost.MatchString(u.Host) || u.RawQuery != "" || u.Fragment != "" || p.Token == "" || strings.ContainsAny(p.Token, "\r\n") {
		return nil, errors.New("invalid Colab runtime proxy")
	}
	if q == nil {
		q = url.Values{}
	}
	q.Set("authuser", "0")
	q.Set("colab-runtime-proxy-token", p.Token)
	u.RawQuery = q.Encode()
	u.Path = strings.TrimRight(u.Path, "/") + "/api/" + path
	u.RawPath = ""
	return u, nil
}

func (p proxy) headers() http.Header {
	return http.Header{"X-Colab-Client-Agent": {"colab-cli"}, "X-Colab-Runtime-Proxy-Token": {p.Token}}
}

type statusError int

func (e statusError) Error() string {
	switch e {
	case 401, 403:
		return fmt.Sprintf("Colab HTTP %d; check account, scopes and authorization", e)
	case 412:
		return "Colab allocation refused (412); check capacity and active assignments"
	}
	return fmt.Sprintf("Colab HTTP %d", e)
}

func (cl client) request(ctx context.Context, method, path string, q url.Values, p *proxy, xsrf string, body, out any) error {
	var target string
	var headers http.Header
	if p == nil {
		token, err := cl.access(ctx, cl.conn)
		if err != nil {
			return err
		}
		if q == nil {
			q = url.Values{}
		}
		q.Set("authuser", "0")
		target = tunnel + path + "?" + q.Encode()
		headers = http.Header{"Authorization": {"Bearer " + token}, "X-Colab-Client-Agent": {"colab-cli"}}
		if xsrf != "" {
			headers.Set("X-Goog-Colab-Token", xsrf)
		}
	} else {
		u, err := p.endpoint(path, q)
		if err != nil {
			return err
		}
		target = u.String()
		headers = p.headers()
		if path == "kernels" {
			headers.Set("Authorization", "Bearer "+p.Token)
		}
	}
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return err
		}
		headers.Set("Content-Type", "application/json")
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(raw))
	if err != nil {
		return errors.New("invalid Colab request")
	}
	req.Header = headers
	req.Header.Set("Accept", "application/json")
	resp, err := cl.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("cannot reach Colab, check proxy and TLS")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return statusError(resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	if err != nil || len(data) > 2<<20 {
		return errors.New("incomplete or oversized Colab response")
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte(")]}'\n")), out) != nil {
		return errors.New("invalid Colab response")
	}
	return nil
}

type Usage struct {
	Balance      *float64 `json:"currentBalance"`
	Hourly       *float64 `json:"consumptionRateHourly"`
	Count        *int     `json:"assignmentsCount"`
	GPUs         []string `json:"eligibleGpus,omitempty"`
	TPUs         []string `json:"eligibleTpus,omitempty"`
	Accelerators []string `json:"eligibleAccelerators,omitempty"`
}

func (cl client) usage(ctx context.Context) (Usage, error) {
	var u Usage
	err := cl.request(ctx, "GET", "ccu-info", nil, nil, "", nil, &u)
	if err == nil && (u.Balance == nil || u.Hourly == nil || u.Count == nil) {
		err = errors.New("incomplete Colab usage response")
	}
	return u, err
}

type assignment struct {
	Endpoint    string `json:"endpoint"`
	Accelerator string `json:"accelerator"`
	Proxy       proxy  `json:"runtimeProxyInfo"`
}

func (cl client) assignments(ctx context.Context) ([]assignment, error) {
	var r struct{ Assignments []assignment }
	err := cl.request(ctx, "GET", "assignments", nil, nil, "", nil, &r)
	if err == nil && r.Assignments == nil {
		return nil, errors.New("missing Colab assignments")
	}
	return r.Assignments, err
}

func (cl client) mutate(ctx context.Context, path string, q url.Values, out *assignment) error {
	var challenge struct {
		Token    string
		Endpoint string
		Proxy    proxy `json:"runtimeProxyInfo"`
	}
	if err := cl.request(ctx, "GET", path, q, nil, "", nil, &challenge); err != nil {
		return err
	}
	if out != nil && challenge.Endpoint != "" {
		out.Endpoint, out.Proxy = challenge.Endpoint, challenge.Proxy
		return nil
	}
	if challenge.Token == "" {
		return errors.New("missing Colab XSRF token")
	}
	if out == nil {
		return cl.request(ctx, "POST", path, q, nil, challenge.Token, struct{}{}, nil)
	}
	err := cl.request(ctx, "POST", path, q, nil, challenge.Token, struct{}{}, out)
	if err == nil && identifier.MatchString(out.Endpoint) {
		return nil
	}
	*out = assignment{}
	var status statusError
	if errors.As(err, &status) && status < 500 {
		return err
	}
	// A lost POST response can still mean a billable allocation. Look up the
	// same notebook hash once, without replaying the allocation or running code.
	lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var existing assignment
	lookupErr := cl.request(lookup, "GET", path, q, nil, "", nil, &existing)
	if lookupErr == nil && identifier.MatchString(existing.Endpoint) {
		*out = existing
		return errors.New("lost Colab allocation response, releasing recovered runtime")
	}
	if lookupErr == nil && existing.Endpoint == "" {
		if errors.Is(err, statusError(http.StatusServiceUnavailable)) {
			spec := q.Get("accelerator")
			if spec == "" {
				spec = "CPU"
			}
			if q.Get("shape") == "hm" {
				spec += " (high-mem)"
			}
			return fmt.Errorf("Colab accelerator %s temporarily unavailable (HTTP 503): no capacity right now; verified no runtime allocated", spec)
		}
		if err != nil {
			return fmt.Errorf("Colab allocation failed (%v); verified no runtime allocated", err)
		}
	}
	return errors.New("unknown Colab allocation outcome, check colab_sessions before retrying")
}

func (cl client) assign(ctx context.Context, q url.Values) (assignment, error) {
	var a assignment
	q.Set("nbh", strings.ReplaceAll(uuid.NewString(), "-", "_")+"........")
	err := cl.mutate(ctx, "assign", q, &a)
	if err != nil {
		if !identifier.MatchString(a.Endpoint) {
			return assignment{}, err
		}
		return a, err
	}
	if !identifier.MatchString(a.Endpoint) {
		return assignment{}, errors.New("missing or invalid Colab endpoint; check colab_sessions")
	}
	if a.Accelerator == "" {
		a.Accelerator = q.Get("accelerator")
	}
	return a, nil
}

func (cl client) stop(ctx context.Context, id string) error {
	if !identifier.MatchString(id) {
		return errors.New("invalid Colab session_id")
	}
	err := cl.mutate(ctx, "unassign/"+id, nil, nil)
	if err != nil && !errors.Is(err, statusError(404)) {
		return err
	}
	return cl.Store.DB.WithContext(ctx).Where("connection_id = ? AND endpoint = ?", cl.conn.ID, id).Delete(&store.ColabLease{}).Error
}
