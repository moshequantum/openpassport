package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moshequantum/openpassport/internal/store"
)

func TestValidateRemoteURL(t *testing.T) {
	if err := ValidateRemoteURL("https://mcp.multiversa.group/mcp"); err != nil {
		t.Fatalf("expected https URL to be valid, got: %v", err)
	}
	if err := ValidateRemoteURL("http://127.0.0.1:8787/mcp"); err != nil {
		t.Fatalf("expected loopback http URL to be valid, got: %v", err)
	}
	if err := ValidateRemoteURL("http://localhost:8787/mcp"); err != nil {
		t.Fatalf("expected localhost http URL to be valid, got: %v", err)
	}
	if err := ValidateRemoteURL("http://mcp.multiversa.group/mcp"); err == nil {
		t.Fatalf("expected plaintext http:// to remote host to be rejected")
	}
	if err := ValidateRemoteURL("ftp://mcp.multiversa.group/mcp"); err == nil {
		t.Fatalf("expected ftp:// scheme to be rejected")
	}
}

func TestServerReadOnlyBlocksMutations(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	tpl, err := filepath.Abs(filepath.Join("..", "..", "templates", "open-passport-template"))
	if err != nil {
		t.Fatalf("resolving template dir: %v", err)
	}
	if err := st.SyncFromDir(tpl); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}

	srv := NewServer(st)
	srv.SetReadOnly(true)

	listResp := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	rawList, _ := json.Marshal(listResp.Result)
	if strings.Contains(string(rawList), "update_passport_layer") {
		t.Fatalf("expected tools/list in read-only mode to omit update_passport_layer, got: %s", string(rawList))
	}

	callResp := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"update_passport_layer","arguments":{"layer":"identity","content":"# Hacked\n"}}`),
	})
	res, ok := callResp.Result.(*CallToolResult)
	if !ok || !res.IsError {
		t.Fatalf("expected read-only update_passport_layer call to fail closed, got: %+v", callResp)
	}
}

func TestOAuthPKCEFlowAndRefresh(t *testing.T) {
	var savedChallenge string
	var savedRedirect string
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ProtectedResourceMetadata{
			Resource:             srvURL + "/mcp",
			AuthorizationServers: []string{srvURL},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(AuthServerMetadata{
			Issuer:                srvURL,
			AuthorizationEndpoint: srvURL + "/oauth/authorize",
			TokenEndpoint:         srvURL + "/oauth/token",
			RegistrationEndpoint:  srvURL + "/oauth/register",
		})
	})
	mux.HandleFunc("/oauth/register", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		uris, _ := body["redirect_uris"].([]any)
		if len(uris) > 0 {
			savedRedirect, _ = uris[0].(string)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "mcp_test_client"})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gt := r.Form.Get("grant_type")
		if gt == "authorization_code" {
			verifier := r.Form.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != savedChallenge {
				http.Error(w, "invalid_pkce", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc_initial",
				"refresh_token": "ref_initial",
				"expires_in":    10, // force immediate refresh window (< 60s)
			})
			return
		}
		if gt == "refresh_token" && r.Form.Get("refresh_token") == "ref_initial" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc_refreshed",
				"refresh_token": "ref_rotated",
				"expires_in":    3600,
			})
			return
		}
		http.Error(w, "invalid_grant", http.StatusBadRequest)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	srvURL = ts.URL

	credPath := filepath.Join(t.TempDir(), "credentials.json")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cred, err := LoginOAuth(ctx, srvURL+"/mcp", credPath, func(authURL string) error {
		u, err := url.Parse(authURL)
		if err != nil {
			return err
		}
		savedChallenge = u.Query().Get("code_challenge")
		state := u.Query().Get("state")
		cbURL := savedRedirect + "?code=auth_code_123&state=" + url.QueryEscape(state)
		go func() {
			resp, err := http.Get(cbURL)
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	})
	if err != nil {
		t.Fatalf("LoginOAuth failed: %v", err)
	}
	if cred.AccessToken != "acc_initial" {
		t.Fatalf("unexpected initial access token: %q", cred.AccessToken)
	}

	// Because expires_in=10 (<60s buffer), LoadOrRefreshToken should automatically refresh
	tok, err := LoadOrRefreshToken(ctx, credPath, srvURL+"/mcp")
	if err != nil {
		t.Fatalf("LoadOrRefreshToken failed: %v", err)
	}
	if tok != "acc_refreshed" {
		t.Fatalf("expected refreshed token acc_refreshed, got %q", tok)
	}

	// Verify rotated refresh_token was persisted to disk
	rawCreds, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("reading credentials file: %v", err)
	}
	var saved map[string]OAuthCredential
	if err := json.Unmarshal(rawCreds, &saved); err != nil {
		t.Fatalf("parsing credentials file: %v", err)
	}
	if got := saved[srvURL+"/mcp"].RefreshToken; got != "ref_rotated" {
		t.Fatalf("expected persisted refresh_token ref_rotated, got %q", got)
	}

	// Verify non-loopback remote cannot redirect OAuth to loopback
	if err := validateOAuthTarget("https://mcp.multiversa.group/mcp", "http://127.0.0.1:9999/oauth/token"); err == nil {
		t.Fatalf("expected non-loopback remote redirecting to loopback target to be rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiscoverOAuthMetadataLoopbackRejection(t *testing.T) {
	makeClient := func(tokenEndpoint string) *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body string
				switch {
				case strings.Contains(r.URL.Path, "oauth-protected-resource"):
					body = `{"resource":"https://mcp.multiversa.group/mcp","authorization_servers":["https://auth.multiversa.group"]}`
				case strings.Contains(r.URL.Path, "oauth-authorization-server"):
					body = `{"issuer":"https://auth.multiversa.group","authorization_endpoint":"https://auth.multiversa.group/oauth/authorize","token_endpoint":"` + tokenEndpoint + `","registration_endpoint":"https://auth.multiversa.group/oauth/register"}`
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     http.Header{"Content-Type": []string{"application/json"}},
				}, nil
			}),
		}
	}

	ctx := context.Background()
	if _, err := DiscoverOAuthMetadata(ctx, makeClient("http://127.0.0.1:9999/oauth/token"), "https://mcp.multiversa.group/mcp"); err == nil {
		t.Fatalf("expected DiscoverOAuthMetadata to reject loopback token_endpoint for non-loopback remote")
	}

	meta, err := DiscoverOAuthMetadata(ctx, makeClient("https://auth.multiversa.group/oauth/token"), "https://mcp.multiversa.group/mcp")
	if err != nil {
		t.Fatalf("expected DiscoverOAuthMetadata to accept valid HTTPS metadata, got: %v", err)
	}
	if meta.TokenEndpoint != "https://auth.multiversa.group/oauth/token" {
		t.Fatalf("unexpected TokenEndpoint: %q", meta.TokenEndpoint)
	}
}

func TestResolveContextPrecedenceAndFailClosed(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	tpl, err := filepath.Abs(filepath.Join("..", "..", "templates", "open-passport-template"))
	if err != nil {
		t.Fatalf("resolving template dir: %v", err)
	}
	if err := st.SyncFromDir(tpl); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}

	srv := NewServer(st)

	// 1. Unknown profile must fail closed
	badProfile := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("10"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"resolve_context","arguments":{"profile":"non-existent"}}`),
	})
	if res, ok := badProfile.Result.(*CallToolResult); !ok || !res.IsError {
		t.Fatalf("expected unknown profile to fail closed, got: %+v", badProfile)
	}

	// 2. Invalid layer_keys must fail closed
	badKeys := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("11"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"resolve_context","arguments":{"profile":"full","layer_keys":["does-not-exist"]}}`),
	})
	if res, ok := badKeys.Result.(*CallToolResult); !ok || !res.IsError {
		t.Fatalf("expected invalid layer_keys to fail closed, got: %+v", badKeys)
	}

	// 3. Query matching offer must still preserve 05-GOVERNANCE.md ahead of 04-OFFER.md in full profile
	okResp := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("12"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"resolve_context","arguments":{"profile":"full","query":"04-OFFER"}}`),
	})
	res, ok := okResp.Result.(*CallToolResult)
	if !ok || res.IsError || len(res.Content) == 0 {
		t.Fatalf("expected valid resolve_context response, got: %+v", okResp)
	}
	text := res.Content[0].Text
	govIdx := strings.Index(text, "05-GOVERNANCE.md")
	offerIdx := strings.Index(text, "04-OFFER.md")
	if govIdx == -1 || offerIdx == -1 || govIdx > offerIdx {
		t.Fatalf("expected 05-GOVERNANCE.md before 04-OFFER.md, govIdx=%d offerIdx=%d", govIdx, offerIdx)
	}
}
