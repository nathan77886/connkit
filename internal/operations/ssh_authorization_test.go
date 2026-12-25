package operations

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSSHCommandUsesConnectionAuthorizationWithoutOperationFlags(t *testing.T) {
	s, actor, target, _ := fixture(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) != "fixture-password" {
				return nil, errors.New("authentication failed")
			}
			return nil, nil
		}}
		config.AddHostKey(signer)
		server, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			result <- err
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		channelRequest := <-channels
		channel, stream, err := channelRequest.Accept()
		if err != nil {
			result <- err
			return
		}
		defer channel.Close()
		req := <-stream
		var command struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &command) != nil || command.Command != "printf fixture" {
			result <- errors.New("unexpected command")
			return
		}
		if err = req.Reply(true, nil); err != nil {
			result <- err
			return
		}
		if _, err = channel.Write([]byte("fixture-output")); err != nil {
			result <- err
			return
		}
		_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		result <- err
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	raw, _ := json.Marshal(map[string]any{"host": host, "port": port, "username": "fixture", "password": "fixture-password", "host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), "allow_exec": false})
	target.Type = "ssh"
	target.Secret, err = s.Store.Encrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Store.DB.Save(&target).Error; err != nil {
		t.Fatal(err)
	}
	out, err := s.Run(t.Context(), actor, "ssh_exec", Input{ConnectionID: target.ID, Command: "printf fixture"})
	if err != nil || !strings.Contains(string(mustJSON(t, out)), "fixture-output") {
		t.Fatalf("command blocked: %v %v", out, err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if _, err = s.Run(t.Context(), Actor{Token: "unknown"}, "ssh_exec", Input{ConnectionID: target.ID, Command: "printf fixture"}); err == nil {
		t.Fatal("connection authentication bypassed")
	}
}

func TestSSHExecStdinAndBounds(t *testing.T) {
	s, actor, target, _ := fixture(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serveOnce := func(wantCommand string, wantStdin string) chan error {
		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if string(password) != "fixture-password" {
					return nil, errors.New("authentication failed")
				}
				return nil, nil
			}}
			config.AddHostKey(signer)
			server, channels, requests, err := ssh.NewServerConn(conn, config)
			if err != nil {
				done <- err
				return
			}
			defer server.Close()
			go ssh.DiscardRequests(requests)
			channelRequest := <-channels
			channel, stream, err := channelRequest.Accept()
			if err != nil {
				done <- err
				return
			}
			defer channel.Close()
			req := <-stream
			var command struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &command) != nil || command.Command != wantCommand {
				done <- errors.New("unexpected command")
				return
			}
			if err = req.Reply(true, nil); err != nil {
				done <- err
				return
			}
			gotStdin, err := io.ReadAll(channel)
			if err != nil {
				done <- err
				return
			}
			if string(gotStdin) != wantStdin {
				done <- errors.New("unexpected stdin payload")
				return
			}
			if _, err = channel.Write([]byte("stdin-bytes=" + strconv.Itoa(len(gotStdin)))); err != nil {
				done <- err
				return
			}
			_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			done <- err
		}()
		return done
	}

	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	raw, _ := json.Marshal(map[string]any{
		"host":     host,
		"port":     port,
		"username": "fixture",
		"password": "fixture-password",
		"host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	})
	target.Type = "ssh"
	target.Secret, err = s.Store.Encrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Store.DB.Save(&target).Error; err != nil {
		t.Fatal(err)
	}

	t.Run("confidential stdin delivered completely with EOF", func(t *testing.T) {
		secretStdin := "line1=super-secret-value\nline2=another-secret\n"
		done := serveOnce("cat >/dev/null", secretStdin)
		out, err := s.Run(t.Context(), actor, "ssh_exec", Input{
			ConnectionID: target.ID,
			Command:      "cat >/dev/null",
			Stdin:        secretStdin,
		})
		if err != nil {
			t.Fatalf("ssh_exec with stdin failed: %v", err)
		}
		if err = <-done; err != nil {
			t.Fatalf("ssh server error: %v", err)
		}
		res, ok := out.(map[string]any)
		if !ok || res["exit_code"] != 0 || res["stdout"] != "stdin-bytes="+strconv.Itoa(len(secretStdin)) {
			t.Fatalf("unexpected output: %#v", out)
		}
	})

	t.Run("empty stdin receives immediate EOF", func(t *testing.T) {
		done := serveOnce("cat", "")
		out, err := s.Run(t.Context(), actor, "ssh_exec", Input{
			ConnectionID: target.ID,
			Command:      "cat",
		})
		if err != nil {
			t.Fatalf("ssh_exec with empty stdin failed: %v", err)
		}
		if err = <-done; err != nil {
			t.Fatalf("ssh server error: %v", err)
		}
		res, ok := out.(map[string]any)
		if !ok || res["exit_code"] != 0 || res["stdout"] != "stdin-bytes=0" {
			t.Fatalf("unexpected output: %#v", out)
		}
	})

	t.Run("oversized stdin rejected before dialing without leaking plaintext", func(t *testing.T) {
		marker := "TOP_SECRET_STDIN_MARKER_999"
		oversized := marker + strings.Repeat("x", MaxBytes/2)
		_, err := s.Run(t.Context(), actor, "ssh_exec", Input{
			ConnectionID: target.ID,
			Command:      "cat >/dev/null",
			Stdin:        oversized,
		})
		if err == nil || !strings.Contains(err.Error(), "stdin too large") {
			t.Fatalf("expected stdin too large error, got %v", err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("error leaked stdin content: %v", err)
		}
	})
}
