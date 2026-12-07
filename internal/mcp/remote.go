package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const maxRemoteResponseBytes = 16 << 20 // 16 MiB

// RemoteBridge forwards newline-delimited JSON-RPC 2.0 messages from stdin
// to a remote HTTP MCP endpoint and writes responses back to stdout.
type RemoteBridge struct {
	RemoteURL     string
	Token         string
	TokenProvider func() (string, error)
	Client        *http.Client
	SessionID     string
}

// ValidateRemoteURL enforces HTTPS for all non-loopback endpoints to protect Bearer tokens in transit.
func ValidateRemoteURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid remote URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("insecure remote URL %q: plaintext http:// is forbidden for non-loopback hosts; use https://", rawURL)
	}
	return fmt.Errorf("unsupported URL scheme %q in %q", u.Scheme, rawURL)
}

// NewRemoteBridge constructs a RemoteBridge targeting remoteURL with an optional Bearer token.
func NewRemoteBridge(remoteURL, token string) *RemoteBridge {
	return &RemoteBridge{
		RemoteURL: remoteURL,
		Token:     token,
		Client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// ServeStdio runs the remote bridge on os.Stdin and os.Stdout.
func (b *RemoteBridge) ServeStdio() error {
	fmt.Fprintf(os.Stderr, "[openpassport-mcp] Bridge stdio->HTTP iniciado hacia: %s\n", b.RemoteURL)
	return b.Serve(os.Stdin, os.Stdout)
}

// Serve forwards JSON-RPC 2.0 lines from r to RemoteURL and writes responses to w.
func (b *RemoteBridge) Serve(r io.Reader, w io.Writer) error {
	if err := ValidateRemoteURL(b.RemoteURL); err != nil {
		return err
	}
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

		resp, body, err := b.doWithRetry(line, 2)
		if err != nil {
			if !isNotification {
				b.writeError(w, req.ID, -32603, "remote request failed: "+err.Error())
			}
			continue
		}

		if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
			b.SessionID = sid
		}

		if resp.StatusCode == http.StatusUnauthorized {
			if !isNotification {
				b.writeError(w, req.ID, -32001, fmt.Sprintf("remote HTTP 401 Unauthorized: token inválido o expirado (%s)", strings.TrimSpace(string(body))))
			}
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if !isNotification {
				b.writeError(w, req.ID, -32603, fmt.Sprintf("remote HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
			}
			continue
		}

		if isNotification {
			continue
		}

		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		var payloads []string
		if strings.Contains(ct, "text/event-stream") {
			payloads = extractSSEPayloads(body)
		} else {
			trimmed := strings.TrimSpace(string(body))
			if trimmed != "" {
				payloads = []string{trimmed}
			}
		}

		for _, payload := range payloads {
			if _, err := fmt.Fprintf(w, "%s\n", payload); err != nil {
				return fmt.Errorf("writing bridge response: %w", err)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	return nil
}

func (b *RemoteBridge) resolveToken() (string, error) {
	if b.Token != "" {
		return b.Token, nil
	}
	if b.TokenProvider != nil {
		return b.TokenProvider()
	}
	return "", nil
}

func (b *RemoteBridge) doWithRetry(line string, maxRetries int) (*http.Response, []byte, error) {
	if err := ValidateRemoteURL(b.RemoteURL); err != nil {
		return nil, nil, err
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 200 * time.Millisecond)
		}
		tok, err := b.resolveToken()
		if err != nil {
			return nil, nil, fmt.Errorf("resolving auth token: %w", err)
		}
		httpReq, err := http.NewRequest(http.MethodPost, b.RemoteURL, bytes.NewBufferString(line))
		if err != nil {
			return nil, nil, fmt.Errorf("creating remote request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "application/json, text/event-stream")
		if tok != "" {
			httpReq.Header.Set("Authorization", "Bearer "+tok)
		}
		if b.SessionID != "" {
			httpReq.Header.Set("Mcp-Session-Id", b.SessionID)
		}

		resp, err := b.Client.Do(httpReq)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRemoteResponseBytes+1))
		_ = resp.Body.Close()
		if len(body) > maxRemoteResponseBytes {
			return nil, nil, fmt.Errorf("remote response exceeded %d bytes limit", maxRemoteResponseBytes)
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout {
			lastErr = fmt.Errorf("remote HTTP %d", resp.StatusCode)
			if attempt < maxRetries {
				continue
			}
		}
		return resp, body, nil
	}
	return nil, nil, lastErr
}

func extractSSEPayloads(body []byte) []string {
	var out []string
	var current []string
	for _, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			if len(current) > 0 {
				out = append(out, strings.Join(current, "\n"))
				current = nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if data != "" && data != "[DONE]" {
				current = append(current, data)
			}
		}
	}
	if len(current) > 0 {
		out = append(out, strings.Join(current, "\n"))
	}
	return out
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
