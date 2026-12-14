package colab

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/net/websocket"
)

const fileLimit = 256 << 10

type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Format  string `json:"format,omitempty"`
}

func validPath(name string) bool {
	return len(name) <= 1024 && strings.Trim(name, "/") != "" && !strings.ContainsAny(name, "\\\x00\r\n") && !strings.Contains("/"+name+"/", "/../") && !strings.Contains("/"+name+"/", "/./")
}

func (f File) bytes() ([]byte, error) {
	if !validPath(f.Path) {
		return nil, errors.New("invalid Colab file path")
	}
	var b []byte
	switch f.Format {
	case "", "text":
		b = []byte(f.Content)
	case "base64":
		var err error
		b, err = base64.StdEncoding.DecodeString(f.Content)
		if err != nil {
			return nil, errors.New("invalid base64 file")
		}
	default:
		return nil, errors.New("file format must be text or base64")
	}
	if len(b) > fileLimit {
		return nil, errors.New("requested Colab file exceeds 256 KiB")
	}
	return b, nil
}

func (cl client) write(ctx context.Context, p proxy, f File) error {
	b, err := f.bytes()
	if err != nil {
		return err
	}
	name := strings.Trim(f.Path, "/")
	body := map[string]any{"name": path.Base(name), "path": name, "type": "file", "format": "base64", "content": base64.StdEncoding.EncodeToString(b), "chunk": 1}
	return cl.request(ctx, "PUT", "contents/"+name, nil, &p, "", body, nil)
}

func (cl client) read(ctx context.Context, p proxy, name string) (File, error) {
	if !validPath(name) {
		return File{}, errors.New("invalid Colab file path")
	}
	var data struct {
		Type, Format string
		Content      *string
	}
	err := cl.request(ctx, "GET", "contents/"+strings.Trim(name, "/"), url.Values{"content": {"1"}, "format": {"base64"}}, &p, "", nil, &data)
	if err != nil {
		return File{}, err
	}
	if data.Type == "directory" || data.Content == nil {
		return File{}, errors.New("expected a Colab file")
	}
	b, err := (File{name, *data.Content, data.Format}).bytes()
	if err != nil {
		return File{}, err
	}
	return File{name, base64.StdEncoding.EncodeToString(b), "base64"}, nil
}

type entry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
	Size *int64 `json:"size,omitempty"`
}

func (cl client) list(ctx context.Context, p proxy, name string) ([]entry, error) {
	name = strings.Trim(name, "/")
	if name != "" && !validPath(name) {
		return nil, errors.New("invalid directory path")
	}
	var dir struct {
		Type    string
		Content []entry
	}
	err := cl.request(ctx, "GET", "contents/"+name, nil, &p, "", nil, &dir)
	if err != nil {
		return nil, err
	}
	if dir.Type != "directory" || len(dir.Content) > 1000 {
		return nil, errors.New("expected a directory with at most 1000 entries")
	}
	return dir.Content, nil
}

type Execution struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Result     string `json:"result"`
	ErrorName  string `json:"error_name,omitempty"`
	ErrorValue string `json:"error_value,omitempty"`
	Traceback  string `json:"traceback,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

type header struct {
	ID       string    `json:"msg_id"`
	Type     string    `json:"msg_type"`
	Session  string    `json:"session"`
	Username string    `json:"username"`
	Date     time.Time `json:"date"`
	Version  string    `json:"version"`
}

type message struct {
	Header struct {
		Type string `json:"msg_type"`
	}
	Parent struct {
		ID string `json:"msg_id"`
	} `json:"parent_header"`
	Content struct {
		Name, Text, Ename, Evalue, Status string
		Traceback                         []string
		Data                              struct {
			Plain string `json:"text/plain"`
		}
		State string `json:"execution_state"`
	}
}

func send(ws *websocket.Conn, session, id, kind string, content any) error {
	return websocket.JSON.Send(ws, map[string]any{
		"channel": "shell", "header": header{id, kind, session, "connkit", time.Now().UTC(), "5.3"},
		"parent_header": struct{}{}, "metadata": struct{}{}, "content": content, "buffers": []any{},
	})
}

func (cl client) execute(ctx context.Context, p proxy, code string, fresh bool) (Execution, error) {
	var out Execution
	type kernel struct{ ID string }
	var kernels []kernel
	if !fresh {
		if err := cl.request(ctx, "GET", "kernels", nil, &p, "", nil, &kernels); err != nil {
			return out, err
		}
	}
	var k kernel
	if len(kernels) > 0 {
		k = kernels[0]
	} else {
		if err := cl.request(ctx, "POST", "kernels", nil, &p, "", map[string]string{"name": "python3"}, &k); err != nil {
			return out, err
		}
	}
	if !identifier.MatchString(k.ID) {
		return out, errors.New("invalid Colab kernel id")
	}
	session, id := uuid.NewString(), uuid.NewString()
	u, err := p.endpoint("kernels/"+k.ID+"/channels", url.Values{"session_id": {session}, "token": {p.Token}})
	if err != nil {
		return out, err
	}
	u.Scheme = "wss"
	cfg, err := websocket.NewConfig(u.String(), "https://"+u.Host+"/")
	if err != nil {
		return out, errors.New("invalid Colab WebSocket URL")
	}
	cfg.Header = p.headers()
	conn, err := cl.dialTLS(ctx, cl.conn, u.Host+":443")
	if err != nil {
		return out, errors.New("cannot connect to Colab WebSocket, check proxy and TLS")
	}
	defer conn.Close()
	cancelClose := context.AfterFunc(ctx, func() { conn.Close() })
	defer cancelClose()
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		return out, errors.New("failed Colab WebSocket handshake")
	}
	defer ws.Close()
	ws.MaxPayloadBytes = 2 << 20
	if err = send(ws, session, id, "execute_request", map[string]any{"code": code, "silent": false, "store_history": true, "allow_stdin": false, "stop_on_error": true, "user_expressions": struct{}{}}); err != nil {
		return out, errors.New("failed to send Colab execute_request, outcome unknown")
	}
	keep, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-keep.Done():
				return
			case <-tick.C:
				if send(ws, session, uuid.NewString(), "kernel_info_request", struct{}{}) != nil {
					conn.Close()
					return
				}
			}
		}
	}()
	return receive(ctx, ws, id)
}

// Default Jupyter messages are JSON text or a binary envelope containing an
// offset table, a JSON message and auxiliary buffers. Only text outputs are
// returned to MCP, so widget buffers can be skipped.
func decodeMessage(frame []byte, m *message) error {
	if len(frame) >= 12 && frame[0] == 0 {
		count := binary.BigEndian.Uint32(frame)
		start := binary.BigEndian.Uint32(frame[4:])
		end := binary.BigEndian.Uint32(frame[8:])
		if count < 2 || count > uint32(len(frame)/4-1) || start != 4*(count+1) || end < start || end > uint32(len(frame)) {
			return errors.New("invalid Jupyter buffer offsets")
		}
		frame = frame[start:end]
	}
	return json.Unmarshal(frame, m)
}

// Reserve room for JSON escaping, the error summary and fetched files. Keep
// draining after truncation so idle and execute_reply still determine success.
func receive(ctx context.Context, ws *websocket.Conn, id string) (out Execution, err error) {
	var stdout, stderr, result strings.Builder
	defer func() { out.Stdout, out.Stderr, out.Result = stdout.String(), stderr.String(), result.String() }()
	remaining := 96 << 10
	take := func(s string) string {
		if len(s) > remaining {
			out.Truncated = true
			s = s[:remaining]
			for !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		}
		remaining -= len(s)
		return s
	}
	var idle, reply bool
	for !idle || !reply {
		var m message
		var frame []byte
		if websocket.Message.Receive(ws, &frame) != nil || decodeMessage(frame, &m) != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			return out, errors.New("lost Colab WebSocket or invalid message, outcome unknown")
		}
		c := m.Content
		if m.Header.Type == "status" && (c.State == "dead" || c.State == "restarting") {
			return out, errors.New("unexpected Colab kernel shutdown")
		}
		if m.Parent.ID != id {
			continue
		}
		switch m.Header.Type {
		case "status":
			idle = c.State == "idle"
		case "stream":
			if c.Name == "stderr" {
				stderr.WriteString(take(c.Text))
			} else {
				stdout.WriteString(take(c.Text))
			}
		case "execute_result", "display_data":
			result.WriteString(take(c.Data.Plain))
		case "execute_reply", "error":
			if m.Header.Type == "execute_reply" {
				reply = true
			}
			if out.ErrorName == "" && (m.Header.Type == "error" || c.Status != "ok") {
				out.ErrorName = take(c.Ename)
				if out.ErrorName == "" {
					out.ErrorName = "ExecutionFailed"
				}
				out.ErrorValue = take(c.Evalue)
				out.Traceback = take(strings.Join(c.Traceback, "\n"))
			}
		}
	}
	return out, nil
}
