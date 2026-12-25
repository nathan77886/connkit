package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nathan77886/connkit/internal/colab"
	"github.com/nathan77886/connkit/internal/operations"
	"github.com/nathan77886/connkit/internal/store"
)

func registerOperations(server *sdk.Server, s *store.Store, token string, anonymous bool, caller string, service *operations.Service) {
	tools := map[string]string{
		"cloudflare_tools":      "List tools and schemas from the registered official Cloudflare MCP OAuth connection. Optional page_cursor from nextCursor. Does not prove domain or R2 permissions.",
		"cloudflare_call":       "Call an official Cloudflare MCP tool using tool_name and tool_arguments (JSON object). Follow the user task instructions and upstream OAuth permissions. Never retry an unknown outcome.",
		"cloudflare_batch_call": "Forward up to 100 Cloudflare MCP tool calls over one authenticated session. Calls run in order and return one result per call. Never retry an unknown outcome.",
		"onepanel_request":      "Call a relative 1Panel v2 API path using method and JSON body. Calls use the registered panel account permissions. Authentication and terminal endpoints are reserved. No automatic retries.",
		"onepanel_logs":         "Read bounded 1Panel container logs using container and optional limit (tail lines).",
		"onepanel_exec":         "Execute command inside a 1Panel container using container ID and command. Returns output and exit_code only after a completion marker. Never retry an unknown outcome.",
		"rdp_open":              "Open a real RDP desktop; optional width (640..1280), height (480..1024). Returns private session_id. Max lifetime 600s, idle 120s.",
		"rdp_screenshot":        "Capture real desktop PNG using connection_id and session_id; returns bounded data_base64. Retry if no frame has arrived yet.",
		"rdp_input":             "Send input using connection_id, session_id, action: mouse_move (x,y), mouse_button (x,y,button:left/right/middle,down), key (scan_code,down). No retries for unknown results.",
		"rdp_close":             "Close private RDP session using connection_id and session_id; releases backend and route.",
		"connection_test":       "Test protocol authentication through the configured route. HTTP returns the real status; successful transport alone does not prove business acceptance.",
		"db_tables":             "List tables of a registered SQLite/MySQL/PostgreSQL database.",
		"db_schema":             "Inspect columns using table and connection_id.",
		"db_query":              "Run parameterized SQL using query, params and optional limit. Statements run with the target account's permissions; the caller decides whether to read or modify. Placeholder syntax follows the target driver.",
		"db_execute":            "Execute parameterized SQL. Never automatically retry a failed or unknown mutation.",
		"ssh_exec":              "Run command on SSH target with optional confidential stdin (up to 512 KiB, delivered via SSH stdin instead of command-line arguments and redacted from audit logs). Returns exit_code, stdout and stderr. Do not retry unknown outcomes.",
		"sftp_read":             "Read a bounded remote file at path; returns base64 bytes.",
		"https_request":         "Request a relative path under configured HTTPS base_url using method and body. Redirects are returned without following.",
		"redis_scan":            "Scan keys with optional cursor, pattern and limit; repeat returned cursor until zero.",
		"redis_read":            "Run a Redis command with args; target ACLs apply. Compatible alias of redis_command.",
		"redis_command":         "Arbitrary Redis command and args; target ACLs apply. No automatic retries.",
		"mongo_collections":     "List MongoDB collection names.",
		"mongo_find":            "Find documents using collection, optional Extended JSON filter, and limit.",
		"mongo_count":           "Count documents using collection and Extended JSON filter.",
		"mongo_aggregate":       "Run an Extended JSON pipeline, including output stages when requested. Output uses canonical Extended JSON.",
		"mongo_insert":          "Insert document (Extended JSON) into collection.",
		"mongo_update":          "Update one matching document using filter and document (update operators in Extended JSON).",
		"mongo_delete":          "Delete one matching document using collection and filter.",
		"k8s_request":           "Send an HTTP request through a Kubernetes connection to an allowed Kubernetes API path. The method, path and body are passed through; target authentication and RBAC apply.",
		"k8s_get":               "GET a Kubernetes resource, discovery endpoint, or list at path under /version, /api, or /apis. Responses are bounded; use returned continue tokens for pagination.",
		"k8s_logs":              "Read bounded pod logs using a /api/v1/namespaces/.../pods/.../log path.",
		"k8s_exec":              "Execute a command in a Kubernetes pod through the exec WebSocket. Use namespace, pod, command, optional args, container, stdin and tty; Kubernetes RBAC applies and ConnKit adds no execution restriction.",
		"k8s_apply":             "Server-side apply YAML/JSON body at an exact Kubernetes resource path; RBAC applies.",
		"k8s_delete":            "Delete an exact Kubernetes resource path; RBAC applies. No automatic retry.",
		"argo_request":          "Call a relative Argo CD API path under /api/v1 using the registered Argo credentials. Redirects are not followed; writes have no automatic retry.",
	}
	for name, description := range tools {
		sdk.AddTool(server, &sdk.Tool{Name: name, Description: description}, func(ctx context.Context, _ *sdk.CallToolRequest, in operations.Input) (*sdk.CallToolResult, any, error) {
			out, err := service.Run(ctx, operations.Actor{Token: token, Anonymous: anonymous, Caller: caller}, name, in)
			if result, ok := out.(*sdk.CallToolResult); ok && err == nil {
				return result, nil, nil
			}
			return nil, out, err
		})
	}
	server.AddReceivingMiddleware(func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			params, ok := req.GetParams().(*sdk.CallToolParamsRaw)
			if !ok {
				return next(ctx, method, req)
			}
			var in struct {
				ConnectionID uint   `json:"connection_id"`
				ID           string `json:"id"`
			}
			_ = json.Unmarshal(params.Arguments, &in)
			if in.ConnectionID == 0 && in.ID != "" {
				if file, err := s.GetFile(ctx, in.ID); err == nil {
					in.ConnectionID = file.ConnectionID
				}
			}
			actor := "anonymous"
			apiKeyName := "anonymous"
			if !anonymous {
				key, err := s.KeyByDigest(ctx, store.Digest(token))
				if err != nil {
					return nil, errors.New("access denied")
				}
				actor = "key:" + strconv.FormatUint(uint64(key.ID), 10)
				apiKeyName = key.Name
			}
			name := params.Name
			if len(name) > 100 {
				name = name[:100]
			}
			record := store.Call{Actor: actor, ConnectionID: in.ConnectionID, Tool: name, Status: "running"}
			if s.RecordCall(ctx, &record) != nil {
				return nil, errors.New("cannot record tool invocation")
			}
			started := time.Now()
			result, err := func() (res sdk.Result, callErr error) {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("connkit mcp tool %q panicked: %v\n%s", name, rec, debug.Stack())
						res = nil
						callErr = errors.New("internal tool error")
					}
				}()
				return next(ctx, method, req)
			}()
			status := "success"
			errMsg := ""
			if err != nil {
				status = "error"
				errMsg = truncateString(err.Error(), 256)
			}
			if r, ok := result.(*sdk.CallToolResult); ok && r != nil && r.IsError {
				status = "error"
				if errMsg == "" {
					errMsg = extractToolErrorText(r)
				}
			}
			if ctx.Err() != nil {
				status = "unknown"
				if errMsg == "" {
					errMsg = truncateString(ctx.Err().Error(), 256)
				}
			}
			durationMS := time.Since(started).Milliseconds()
			saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if s.FinishCall(saveCtx, record.ID, status, durationMS) != nil {
				return nil, errors.New("cannot record tool result; side effects may have completed, do not retry")
			}
			if s.IsR2() {
				emitR2AuditLog(r2AuditEntry{
					Event:        "mcp_tool_call",
					Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
					Actor:        actor,
					APIKeyName:   apiKeyName,
					ToolName:     name,
					ConnectionID: in.ConnectionID,
					Status:       status,
					DurationMS:   durationMS,
					Error:        redactURICredentials(errMsg),
					ArgsSummary:  summarizeArgs(params.Arguments),
				})
			}
			return result, err
		}
	})
}

// Each tool advertises only the arguments it actually consumes. All listeners
// use the same authorization, output checks and metadata-only audit middleware.
func registerColab(server *sdk.Server, service *operations.Service, actor operations.Actor) {
	type Target struct {
		ID uint `json:"connection_id"`
	}
	type Session struct {
		Target
		SessionID string `json:"session_id"`
	}
	type Create struct {
		Target
		colab.Hardware
		TTL int `json:"ttl_minutes,omitempty"`
	}
	type Run struct {
		Target
		colab.Job
	}
	type Exec struct {
		Session
		colab.Script
	}
	type List struct {
		Session
		Path string `json:"path,omitempty"`
	}
	type Read struct {
		Session
		Path string `json:"path"`
	}
	type Write struct {
		Session
		colab.File
	}
	call := func(ctx context.Context, id uint, name string, in colab.Input) (*sdk.CallToolResult, any, error) {
		out, err := service.Run(ctx, actor, name, operations.Input{ConnectionID: id, Colab: in})
		switch v := out.(type) {
		case *colab.RunResult:
			return &sdk.CallToolResult{IsError: !v.Terminated || v.Failure != "" || v.ErrorName != ""}, out, err
		case colab.Execution:
			return &sdk.CallToolResult{IsError: v.ErrorName != ""}, out, err
		}
		return nil, out, err
	}
	for name, desc := range map[string]string{
		"colab_usage":    "Get Google Colab Compute Units balance, hourly rate, active assignment count and available accelerators if reported.",
		"colab_sessions": "List active Colab runtime session IDs, accelerator and managed expiry. Account sessions may consume Compute Units.",
	} {
		sdk.AddTool(server, &sdk.Tool{Name: name, Description: desc}, func(ctx context.Context, _ *sdk.CallToolRequest, in Target) (*sdk.CallToolResult, any, error) {
			return call(ctx, in.ID, name, colab.Input{})
		})
	}
	const hardware = " Choose gpu (NONE, T4, L4, G4, A100, H100) or tpu (V5E1, V6E1) and optional high_mem. Omitted options use connection defaults."
	sdk.AddTool(server, &sdk.Tool{Name: "colab_session_create", Description: "Allocate a persistent Colab VM. Costs Compute Units until stopped or ttl_minutes expires (connection maximum by default). Prefer colab_run for one job." + hardware}, func(ctx context.Context, _ *sdk.CallToolRequest, in Create) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_session_create", colab.Input{Job: colab.Job{Hardware: in.Hardware}, TTL: in.TTL})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_session_stop", Description: "Terminate a Colab runtime and discard its local files."}, func(ctx context.Context, _ *sdk.CallToolRequest, in Session) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_session_stop", colab.Input{SessionID: in.SessionID})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_exec", Description: "Execute Python or !shell on a Colab session. Timeout 1..240 seconds (default 120). Timeout may leave code running. Stop explicitly."}, func(ctx context.Context, _ *sdk.CallToolRequest, in Exec) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_exec", colab.Input{SessionID: in.SessionID, Job: colab.Job{Script: in.Script}})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_run", Description: "Run Python or !shell on a fresh Colab VM with env, inline files (format text/base64), and fetch_files returned as base64. Costs Compute Units. Timeout 1..240s (default 120). Always attempts release. Check terminated before retrying." + hardware}, func(ctx context.Context, _ *sdk.CallToolRequest, in Run) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_run", colab.Input{Job: in.Job})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_file_list", Description: "List up to 1000 entries in a Colab runtime directory (root by default)."}, func(ctx context.Context, _ *sdk.CallToolRequest, in List) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_file_list", colab.Input{SessionID: in.SessionID, File: colab.File{Path: in.Path}})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_file_read", Description: "Read up to 256 KiB from a Colab runtime file as base64."}, func(ctx context.Context, _ *sdk.CallToolRequest, in Read) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_file_read", colab.Input{SessionID: in.SessionID, File: colab.File{Path: in.Path}})
	})
	sdk.AddTool(server, &sdk.Tool{Name: "colab_file_write", Description: "Create or replace a Colab runtime file (format text or base64, up to 256 KiB)."}, func(ctx context.Context, _ *sdk.CallToolRequest, in Write) (*sdk.CallToolResult, any, error) {
		return call(ctx, in.ID, "colab_file_write", colab.Input{SessionID: in.SessionID, File: in.File})
	})
}

var (
	auditWriterMu sync.Mutex
	auditWriter   io.Writer = os.Stdout
)

type r2AuditEntry struct {
	Event        string         `json:"event"`
	Timestamp    string         `json:"timestamp"`
	Actor        string         `json:"actor"`
	APIKeyName   string         `json:"api_key_name"`
	ToolName     string         `json:"tool_name"`
	ConnectionID uint           `json:"connection_id,omitempty"`
	Status       string         `json:"status"`
	DurationMS   int64          `json:"duration_ms"`
	Error        string         `json:"error,omitempty"`
	ArgsSummary  map[string]any `json:"args_summary,omitempty"`
}

func emitR2AuditLog(entry r2AuditEntry) {
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	auditWriterMu.Lock()
	defer auditWriterMu.Unlock()
	if auditWriter != nil {
		_, _ = auditWriter.Write(line)
	}
}

var uriCredPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@`)

func redactURICredentials(s string) string {
	return uriCredPattern.ReplaceAllString(s, "${1}[REDACTED]@")
}

func truncateString(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func extractToolErrorText(r *sdk.CallToolResult) string {
	if r == nil {
		return ""
	}
	for _, c := range r.Content {
		if tc, ok := c.(*sdk.TextContent); ok && tc != nil && tc.Text != "" {
			return truncateString(tc.Text, 256)
		}
	}
	return ""
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(k)
	if lower == "query" || lower == "params" {
		return true
	}
	for _, needle := range []string{
		"password", "passwd", "secret", "token", "apikey", "api_key",
		"authorization", "auth", "cookie", "credential", "passphrase",
		"private_key", "privatekey", "access_key", "secret_key", "stdin",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// summarizeArgs builds a bounded, redacted summary of top-level MCP tool arguments
// suitable for stdout audit logging without leaking credentials or large payloads.
func summarizeArgs(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		switch k {
		case "body", "code", "content", "document", "env", "files", "tool_arguments":
			out[k] = summarizeOpaque(v)
		default:
			out[k] = sanitizeValue(v, 0)
		}
	}
	return out
}

func summarizeOpaque(v any) any {
	switch x := v.(type) {
	case string:
		return "[omitted:" + strconv.Itoa(len(x)) + "B]"
	case []any:
		return "[items:" + strconv.Itoa(len(x)) + "]"
	case map[string]any:
		return "[fields:" + strconv.Itoa(len(x)) + "]"
	default:
		return "[omitted]"
	}
}

func sanitizeValue(v any, depth int) any {
	if depth >= 2 {
		return summarizeOpaque(v)
	}
	switch x := v.(type) {
	case nil, bool, float64:
		return x
	case string:
		return truncateString(redactURICredentials(x), 120)
	case []any:
		if len(x) > 8 {
			return "[items:" + strconv.Itoa(len(x)) + "]"
		}
		res := make([]any, 0, len(x))
		for _, item := range x {
			res = append(res, sanitizeValue(item, depth+1))
		}
		return res
	case map[string]any:
		res := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				res[k] = "[REDACTED]"
			} else {
				res[k] = sanitizeValue(val, depth+1)
			}
		}
		return res
	default:
		return "[omitted]"
	}
}
