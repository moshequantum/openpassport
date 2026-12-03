package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// RemoteBridge forwards newline-delimited JSON-RPC 2.0 messages from stdin
// to a remote HTTP MCP endpoint and writes responses back to stdout.
type RemoteBridge struct {
	RemoteURL string
	Token     string
	Client    *http.Client
}

// NewRemoteBridge constructs a RemoteBridge targeting remoteURL with an optional Bearer token.
func NewRemoteBridge(remoteURL, token string) *RemoteBridge {
	return &RemoteBridge{
		RemoteURL: remoteURL,
		Token:     token,
		Client:    &http.Client{Timeout: 30 * time.Second},
	}
}

// ServeStdio runs the remote bridge on os.Stdin and os.Stdout.
func (b *RemoteBridge) ServeStdio() error {
	fmt.Fprintf(os.Stderr, "[openpassport-mcp] Bridge stdio->HTTP iniciado hacia: %s\n", b.RemoteURL)
	return b.Serve(os.Stdin, os.Stdout)
}

// Serve forwards JSON-RPC 2.0 lines from r to RemoteURL and writes responses to w.
func (b *RemoteBridge) Serve(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			errResp, _ := json.Marshal(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "Parse error: " + err.Error()},
			})
			_, _ = fmt.Fprintf(w, "%s\n", errResp)
			continue
		}

		isNotification := len(req.ID) == 0 || string(req.ID) == "null"

		httpReq, err := http.NewRequest(http.MethodPost, b.RemoteURL, bytes.NewBufferString(line))
		if err != nil {
			if !isNotification {
				b.writeError(w, req.ID, -32603, "creating remote request: "+err.Error())
			}
			continue
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "application/json")
		if b.Token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+b.Token)
		}

		resp, err := b.Client.Do(httpReq)
		if err != nil {
			if !isNotification {
				b.writeError(w, req.ID, -32603, "remote request failed: "+err.Error())
			}
			continue
		}

		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			if !isNotification {
				b.writeError(w, req.ID, -32603, "reading remote response: "+readErr.Error())
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if !isNotification {
				b.writeError(w, req.ID, -32603, fmt.Sprintf("remote HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
			}
			continue
		}

		trimmed := strings.TrimSpace(string(body))
		if trimmed == "" || isNotification {
			continue
		}

		if _, err := fmt.Fprintf(w, "%s\n", trimmed); err != nil {
			return fmt.Errorf("writing bridge response: %w", err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	return nil
}

func (b *RemoteBridge) writeError(w io.Writer, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	raw, _ := json.Marshal(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
	_, _ = fmt.Fprintf(w, "%s\n", raw)
}
