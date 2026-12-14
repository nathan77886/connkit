package colab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/nathan77886/connkit/internal/store"
)

type Settings struct {
	Accelerator string `json:"default_accelerator"`
	HighMem     bool   `json:"default_high_mem"`
	MaxTTL      int    `json:"max_session_ttl_minutes"`
}

func (cfg *Settings) Validate() error {
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = 60
	}
	if cfg.MaxTTL < 1 || cfg.MaxTTL > 720 {
		return errors.New("max_session_ttl_minutes must be 1..720")
	}
	_, err := cfg.options(Hardware{})
	return err
}

type Hardware struct {
	GPU     string `json:"gpu,omitempty"`
	TPU     string `json:"tpu,omitempty"`
	HighMem *bool  `json:"high_mem,omitempty"`
}

func (cfg Settings) options(h Hardware) (url.Values, error) {
	if h.GPU != "" && h.TPU != "" {
		return nil, errors.New("choose gpu or tpu")
	}
	acc := cfg.Accelerator
	if h.GPU != "" {
		acc = h.GPU
	}
	if h.TPU != "" {
		acc = h.TPU
	}
	acc = strings.ToUpper(acc)
	variant := "DEFAULT"
	switch acc {
	case "", "NONE":
		acc = "NONE"
	case "T4", "L4", "G4", "A100", "H100":
		variant = "GPU"
	case "V5E1", "V6E1":
		variant = "TPU"
	default:
		return nil, errors.New("unknown Colab accelerator")
	}
	if h.GPU != "" && variant == "TPU" || h.TPU != "" && variant != "TPU" {
		return nil, errors.New("incorrect accelerator type")
	}
	q := url.Values{"variant": {variant}, "accelerator": {acc}}
	high := cfg.HighMem
	if h.HighMem != nil {
		high = *h.HighMem
	}
	if high && acc != "L4" && variant != "TPU" {
		q.Set("shape", "hm")
	}
	return q, nil
}

type Script struct {
	Code    string `json:"code"`
	Timeout int    `json:"timeout_seconds,omitempty"`
}

type Job struct {
	Hardware
	Script
	Env   map[string]string `json:"env,omitempty"`
	Files []File            `json:"files,omitempty"`
	Fetch []string          `json:"fetch_files,omitempty"`
}

type Input struct {
	Job
	SessionID string
	TTL       int
	File      File
}

type Session struct {
	ID          string     `json:"session_id"`
	Accelerator string     `json:"accelerator"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

type RunResult struct {
	Execution
	SessionID    string `json:"session_id"`
	Files        []File `json:"files,omitempty"`
	Duration     int64  `json:"duration_ms"`
	Terminated   bool   `json:"terminated"`
	Failure      string `json:"failure,omitempty"`
	CleanupError string `json:"cleanup_error,omitempty"`
}

var envKey = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func (j Job) validate() error {
	if strings.TrimSpace(j.Code) == "" || len(j.Code) > 256<<10 {
		return errors.New("code required (max 256 KiB)")
	}
	if len(j.Files) > 16 || len(j.Fetch) > 16 {
		return errors.New("maximum 16 input and 16 output files")
	}
	size := 0
	for _, f := range j.Files {
		b, err := f.bytes()
		if err != nil {
			return err
		}
		size += len(b)
	}
	if size > fileLimit {
		return errors.New("inputs exceed 256 KiB")
	}
	for _, name := range j.Fetch {
		if !validPath(name) {
			return errors.New("invalid fetch_files path")
		}
	}
	for k, v := range j.Env {
		if !envKey.MatchString(k) || strings.ContainsRune(v, 0) {
			return errors.New("invalid environment variable")
		}
	}
	return nil
}

func (s Service) Run(ctx context.Context, c store.Connection, owner, tool string, cfg Settings, in Input) (any, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cl := s.forConnection(c)
	if tool == "colab_run" || tool == "colab_exec" {
		if err := in.validate(); err != nil {
			return nil, err
		}
		if in.Timeout == 0 {
			in.Timeout = min(120, cfg.MaxTTL*60)
		}
		if in.Timeout < 1 || in.Timeout > 240 || in.Timeout > cfg.MaxTTL*60 {
			return nil, errors.New("timeout_seconds must be 1..240 and within connection TTL")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(in.Timeout)*time.Second)
		defer cancel()
	}
	switch tool {
	case "connection_test", "colab_usage":
		return cl.usage(ctx)
	case "colab_session_create", "colab_run":
		if in.TTL == 0 {
			in.TTL = cfg.MaxTTL
		}
		if in.TTL < 1 || in.TTL > cfg.MaxTTL {
			return nil, fmt.Errorf("ttl_minutes must be 1..%d", cfg.MaxTTL)
		}
		q, err := cfg.options(in.Hardware)
		if err != nil {
			return nil, err
		}
		return cl.create(ctx, q, owner, in, tool == "colab_run")
	case "colab_sessions", "colab_session_stop", "colab_file_read", "colab_file_list", "colab_file_write", "colab_exec":
		return cl.active(ctx, owner, tool, in)
	default:
		return nil, errors.New("unsupported Colab operation")
	}
}

func (cl client) active(ctx context.Context, owner, tool string, in Input) (any, error) {
	var leases []store.ColabLease
	if err := cl.Store.DB.WithContext(ctx).Where("connection_id = ?", cl.conn.ID).Find(&leases).Error; err != nil {
		return nil, err
	}
	managed := make(map[string]store.ColabLease)
	for _, l := range leases {
		managed[l.Endpoint] = l
	}
	if tool != "colab_sessions" {
		if !identifier.MatchString(in.SessionID) {
			return nil, errors.New("invalid Colab session_id")
		}
		if l, ok := managed[in.SessionID]; ok {
			if l.Owner != owner {
				return nil, errors.New("this Colab session belongs to another caller")
			}
			if tool != "colab_session_stop" {
				if time.Now().After(l.ExpiresAt) {
					return nil, errors.New("expired Colab session")
				}
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, l.ExpiresAt)
				defer cancel()
			}
		}
		if tool == "colab_session_stop" {
			err := cl.stop(ctx, in.SessionID)
			return map[string]bool{"terminated": err == nil}, err
		}
	}
	all, err := cl.assignments(ctx)
	if err != nil {
		return nil, err
	}
	sessions := []Session{}
	for _, a := range all {
		if tool == "colab_sessions" {
			session := Session{ID: a.Endpoint, Accelerator: a.Accelerator}
			if l, ok := managed[a.Endpoint]; ok {
				session.ExpiresAt = &l.ExpiresAt
			}
			sessions = append(sessions, session)
			continue
		}
		if a.Endpoint != in.SessionID {
			continue
		}
		switch tool {
		case "colab_exec":
			return cl.execute(ctx, a.Proxy, in.Code, false)
		case "colab_file_list":
			return cl.list(ctx, a.Proxy, in.File.Path)
		case "colab_file_read":
			return cl.read(ctx, a.Proxy, in.File.Path)
		case "colab_file_write":
			err = cl.write(ctx, a.Proxy, in.File)
			return map[string]bool{"written": err == nil}, err
		}
	}
	if tool == "colab_sessions" {
		return sessions, nil
	}
	return nil, errors.New("unknown Colab session")
}

func (cl client) create(ctx context.Context, q url.Values, owner string, in Input, ephemeral bool) (any, error) {
	start := time.Now()
	a, assignErr := cl.assign(ctx, q)
	if assignErr != nil && a.Endpoint == "" {
		return nil, assignErr
	}
	result := &RunResult{SessionID: a.Endpoint}
	keep := false
	defer func() {
		if keep {
			return
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		if err := cl.stop(clean, a.Endpoint); err != nil {
			result.CleanupError = "release failed; check colab_sessions and stop the runtime"
			slog.Error("Colab release failed", "connection_id", cl.conn.ID)
		} else {
			result.Terminated = true
		}
		result.Duration = time.Since(start).Milliseconds()
	}()
	expires := start.Add(time.Duration(in.TTL) * time.Minute)
	if ephemeral {
		// Leave the deferred release a chance to finish before the reaper
		// intervenes, while still honoring the configured lifetime.
		expires = start.Add(time.Duration(min(in.Timeout+20, in.TTL*60)) * time.Second)
	}
	if assignErr != nil {
		expires = time.Now()
	}
	lease := store.ColabLease{ConnectionID: cl.conn.ID, Endpoint: a.Endpoint, Owner: owner, ExpiresAt: expires}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := cl.Store.DB.WithContext(saveCtx).Create(&lease).Error; err != nil {
		result.Failure = "cannot track Colab session"
		return result, nil
	}
	if assignErr != nil {
		result.Failure = assignErr.Error()
		return result, nil
	}
	if ctx.Err() != nil {
		result.Failure = ctx.Err().Error()
		return result, nil
	}
	if _, err := a.Proxy.endpoint("kernels", nil); err != nil {
		result.Failure = err.Error()
		return result, nil
	}
	if !ephemeral {
		keep = true
		return Session{a.Endpoint, a.Accelerator, &expires}, nil
	}
	if err := cl.runJob(ctx, a.Proxy, in.Job, result); err != nil {
		result.Failure = err.Error()
	}
	return result, nil
}

func (cl client) runJob(ctx context.Context, p proxy, j Job, result *RunResult) error {
	for _, f := range j.Files {
		if err := cl.write(ctx, p, f); err != nil {
			return err
		}
	}
	code := j.Code
	if len(j.Env) > 0 {
		// JSON string maps are valid Python literals. No shell interpolation.
		env, err := json.Marshal(j.Env)
		if err != nil {
			return err
		}
		code = "import os\nos.environ.update(" + string(env) + ")\n" + code
	}
	var err error
	result.Execution, err = cl.execute(ctx, p, code, true)
	if err != nil {
		return err
	}
	size := 0
	for _, name := range j.Fetch {
		f, err := cl.read(ctx, p, name)
		if err != nil {
			return err
		}
		size += len(f.Content)/4*3 - (len(f.Content) - len(strings.TrimRight(f.Content, "=")))
		if size > fileLimit {
			return errors.New("fetched files exceed 256 KiB")
		}
		result.Files = append(result.Files, f)
	}
	return nil
}

// StartReaper runs once per MCP process for both listeners. Failed releases
// stay in the shared database for a later pass, including after a restart.
func (s Service) StartReaper(parent context.Context) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			s.reap(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (s Service) reap(ctx context.Context) {
	var leases []store.ColabLease
	if err := s.Store.DB.WithContext(ctx).Where("expires_at <= ?", time.Now()).Find(&leases).Error; err != nil {
		if ctx.Err() == nil {
			slog.Error("cannot load expired Colab sessions")
		}
		return
	}
	for _, l := range leases {
		if ctx.Err() != nil {
			return
		}
		timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
		var c store.Connection
		err := s.Store.DB.WithContext(timeout).First(&c, "id = ? AND type = ?", l.ConnectionID, store.Colab).Error
		if err == nil {
			err = s.forConnection(c).stop(timeout, l.Endpoint)
		}
		cancel()
		if err != nil {
			slog.Error("cannot release expired Colab session", "connection_id", l.ConnectionID)
		}
	}
}
