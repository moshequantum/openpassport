package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrNoCredentials indicates no saved OAuth credentials exist for the target remote.
var ErrNoCredentials = errors.New("no oauth credentials found")

// ProtectedResourceMetadata follows RFC 9728 /.well-known/oauth-protected-resource.
type ProtectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

// AuthServerMetadata follows RFC 8414 /.well-known/oauth-authorization-server.
type AuthServerMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RevocationEndpoint            string   `json:"revocation_endpoint"`
	RegistrationEndpoint          string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
}

// OAuthCredential stores a tenant's OAuth 2.1 tokens for a remote MCP endpoint.
type OAuthCredential struct {
	RemoteURL     string `json:"remote_url"`
	ClientID      string `json:"client_id"`
	TokenEndpoint string `json:"token_endpoint"`
	AccessToken   string `json:"access_token"`
	RefreshToken  string `json:"refresh_token,omitempty"`
	ExpiresAt     int64  `json:"expires_at"`
}

// DefaultCredentialsPath returns ~/.openpassport/credentials.json.
func DefaultCredentialsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolving home directory: %w", err)
	}
	return filepath.Join(home, ".openpassport", "credentials.json"), nil
}

// GeneratePKCE produces a cryptographically random verifier, S256 challenge, and state token.
func GeneratePKCE() (verifier, challenge, state string, err error) {
	vBytes := make([]byte, 32)
	if _, err = rand.Read(vBytes); err != nil {
		return "", "", "", fmt.Errorf("generating PKCE verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(vBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	sBytes := make([]byte, 16)
	if _, err = rand.Read(sBytes); err != nil {
		return "", "", "", fmt.Errorf("generating OAuth state: %w", err)
	}
	state = hex.EncodeToString(sBytes)
	return verifier, challenge, state, nil
}

func newHardenedOAuthClient() *http.Client {
	return newHardenedOAuthClientForRemote("")
}

func newHardenedOAuthClientForRemote(remoteURL string) *http.Client {
	allowLoopback := true
	if strings.TrimSpace(remoteURL) != "" {
		if ru, err := url.Parse(strings.TrimSpace(remoteURL)); err == nil {
			allowLoopback = isLoopbackHost(ru.Hostname())
		}
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !allowLoopback {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				var nonLoopback []string
				for _, ip := range ips {
					if ip.IP.IsLoopback() {
						return nil, fmt.Errorf("non-loopback remote %q cannot connect to loopback address %s", remoteURL, ip.IP.String())
					}
					nonLoopback = append(nonLoopback, net.JoinHostPort(ip.IP.String(), port))
				}
				if len(nonLoopback) > 0 {
					return dialer.DialContext(ctx, network, nonLoopback[0])
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}

	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func validateOAuthTarget(remoteURL, targetURL string) error {
	if err := ValidateRemoteURL(targetURL); err != nil {
		return err
	}
	ru, err := url.Parse(strings.TrimSpace(remoteURL))
	if err != nil {
		return err
	}
	tu, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return err
	}
	if !isLoopbackHost(ru.Hostname()) && isLoopbackHost(tu.Hostname()) {
		return fmt.Errorf("non-loopback remote %q cannot redirect OAuth to loopback target %q", remoteURL, targetURL)
	}
	return nil
}

func extractResourceMetadataURL(headerVal string) string {
	if headerVal == "" {
		return ""
	}
	lower := strings.ToLower(headerVal)
	idx := strings.Index(lower, "resource_metadata=")
	if idx == -1 {
		return ""
	}
	rest := strings.TrimSpace(headerVal[idx+len("resource_metadata="):])
	if strings.HasPrefix(rest, "\"") {
		rest = rest[1:]
		if end := strings.Index(rest, "\""); end != -1 {
			return strings.TrimSpace(rest[:end])
		}
		return ""
	}
	if end := strings.IndexAny(rest, ",; \t"); end != -1 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}

// DiscoverOAuthMetadata resolves authorization server endpoints for remoteURL.
func DiscoverOAuthMetadata(ctx context.Context, client *http.Client, remoteURL string) (*AuthServerMetadata, error) {
	if err := ValidateRemoteURL(remoteURL); err != nil {
		return nil, err
	}
	if client == nil {
		client = newHardenedOAuthClientForRemote(remoteURL)
	}
	u, err := url.Parse(remoteURL)
	if err != nil {
		return nil, err
	}
	origin := u.Scheme + "://" + u.Host

	// 1. Try RFC 9728 Protected Resource Metadata:
	// first check WWW-Authenticate resource_metadata from the resource, then path-scoped & origin root fallbacks.
	var prmCandidates []string
	if probeReq, pErr := http.NewRequestWithContext(ctx, http.MethodGet, remoteURL, nil); pErr == nil {
		if probeResp, pDoErr := client.Do(probeReq); pDoErr == nil {
			_ = probeResp.Body.Close()
			if advertised := extractResourceMetadataURL(probeResp.Header.Get("WWW-Authenticate")); advertised != "" {
				if err := validateOAuthTarget(remoteURL, advertised); err == nil {
					prmCandidates = append(prmCandidates, advertised)
				}
			}
		}
	}
	escapedPath := u.EscapedPath()
	resourceSuffix := escapedPath
	if u.RawQuery != "" {
		resourceSuffix += "?" + u.RawQuery
	}
	if resourceSuffix != "" && resourceSuffix != "/" {
		prmCandidates = append(prmCandidates, origin+"/.well-known/oauth-protected-resource"+resourceSuffix)
	}
	prmCandidates = append(prmCandidates, origin+"/.well-known/oauth-protected-resource")

	authServerURL := origin
	for _, prmURL := range prmCandidates {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, prmURL, nil)
		if rErr != nil {
			continue
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var prm ProtectedResourceMetadata
			if json.Unmarshal(body, &prm) == nil && len(prm.AuthorizationServers) > 0 {
				if prm.Resource != remoteURL {
					return nil, fmt.Errorf("protected resource mismatch: expected %q, got %q", remoteURL, prm.Resource)
				}
				authServerURL = prm.AuthorizationServers[0]
				break
			}
		}
	}

	if err := validateOAuthTarget(remoteURL, authServerURL); err != nil {
		return nil, fmt.Errorf("unsafe authorization server %q: %w", authServerURL, err)
	}

	// 2. Fetch RFC 8414 Authorization Server Metadata (path-scoped if issuer has path, else origin root)
	authU, err := url.Parse(authServerURL)
	if err != nil {
		return nil, fmt.Errorf("parsing authorization server URL %q: %w", authServerURL, err)
	}
	authOrigin := authU.Scheme + "://" + authU.Host
	authEscapedPath := authU.EscapedPath()
	var asmCandidates []string
	if authEscapedPath != "" && authEscapedPath != "/" {
		asmCandidates = append(asmCandidates, authOrigin+"/.well-known/oauth-authorization-server"+authEscapedPath)
	}
	asmCandidates = append(asmCandidates, authOrigin+"/.well-known/oauth-authorization-server")

	var meta AuthServerMetadata
	var lastAsmErr error
	for _, asmURL := range asmCandidates {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, asmURL, nil)
		if rErr != nil {
			lastAsmErr = rErr
			continue
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			lastAsmErr = fmt.Errorf("fetching %s: %w", asmURL, dErr)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastAsmErr = fmt.Errorf("reading %s: %w", asmURL, readErr)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastAsmErr = fmt.Errorf("authorization server metadata HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			continue
		}
		if uErr := json.Unmarshal(body, &meta); uErr != nil {
			return nil, fmt.Errorf("parsing authorization server metadata: %w", uErr)
		}
		lastAsmErr = nil
		break
	}
	if lastAsmErr != nil {
		return nil, lastAsmErr
	}

	if meta.Issuer == "" || meta.Issuer != authServerURL {
		return nil, fmt.Errorf("authorization server issuer mismatch: expected %q, got %q", authServerURL, meta.Issuer)
	}
	if meta.AuthorizationEndpoint == "" || meta.TokenEndpoint == "" || meta.RegistrationEndpoint == "" {
		return nil, errors.New("authorization server metadata missing required endpoints")
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("authorization server metadata does not advertise S256 PKCE support")
	}
	for _, ep := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint, meta.RegistrationEndpoint} {
		if err := validateOAuthTarget(remoteURL, ep); err != nil {
			return nil, fmt.Errorf("unsafe OAuth endpoint %q: %w", ep, err)
		}
	}
	return &meta, nil
}

// RegisterDynamicClient registers an ephemeral public PKCE client via RFC 7591.
func RegisterDynamicClient(ctx context.Context, client *http.Client, regEndpoint, redirectURI string) (string, error) {
	if err := ValidateRemoteURL(regEndpoint); err != nil {
		return "", err
	}
	if client == nil {
		client = newHardenedOAuthClient()
	}
	payload, _ := json.Marshal(map[string]any{
		"client_name":                "openpassport-cli",
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regEndpoint, strings.NewReader(string(payload)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("dynamic client registration failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("client registration HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ClientID == "" {
		return "", fmt.Errorf("invalid client registration response")
	}
	return out.ClientID, nil
}

// LoginOAuth runs the full OAuth 2.1 + PKCE (S256) flow against remoteURL and persists credentials.
func LoginOAuth(ctx context.Context, remoteURL, credPath string, openBrowser func(string) error) (*OAuthCredential, error) {
	client := newHardenedOAuthClientForRemote(remoteURL)
	meta, err := DiscoverOAuthMetadata(ctx, client, remoteURL)
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("starting local OAuth callback listener: %w", err)
	}
	defer func() { _ = ln.Close() }()

	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())
	clientID, err := RegisterDynamicClient(ctx, client, meta.RegistrationEndpoint, redirectURI)
	if err != nil {
		return nil, err
	}

	verifier, challenge, state, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}

	type cbResult struct {
		code string
		err  error
	}
	resCh := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		gotState := q.Get("state")
		if len(gotState) != len(state) || subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			return
		}
		if oauthErr := q.Get("error"); oauthErr != "" {
			http.Error(w, "Authentication failed: "+oauthErr, http.StatusBadRequest)
			resCh <- cbResult{err: fmt.Errorf("OAuth error: %s (%s)", oauthErr, q.Get("error_description"))}
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			resCh <- cbResult{err: errors.New("missing authorization code in callback")}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h2>Authorization code received.</h2><p>You can close this window and check your terminal for the authentication result.</p></body></html>")
		resCh <- cbResult{code: code}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	authURL, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return nil, err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("scope", "mcp:read mcp:tools")
	q.Set("resource", remoteURL)
	authURL.RawQuery = q.Encode()

	fmt.Fprintf(os.Stderr, "[openpassport] Open this URL to authenticate:\n%s\n", authURL.String())
	if openBrowser != nil {
		_ = openBrowser(authURL.String())
	} else {
		_ = openSystemBrowser(authURL.String())
	}

	var code string
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	}

	cred, err := exchangeOAuthToken(ctx, client, meta.TokenEndpoint, remoteURL, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"resource":      {remoteURL},
	}, clientID)
	if err != nil {
		return nil, err
	}

	if credPath == "" {
		credPath, err = DefaultCredentialsPath()
		if err != nil {
			return nil, err
		}
	}
	if err := SaveCredential(credPath, cred); err != nil {
		return nil, err
	}
	return cred, nil
}

func exchangeOAuthToken(ctx context.Context, client *http.Client, tokenEndpoint, remoteURL string, form url.Values, clientID string) (*OAuthCredential, error) {
	if err := ValidateRemoteURL(tokenEndpoint); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return nil, errors.New("invalid token response")
	}
	ttl := tok.ExpiresIn
	if ttl <= 0 {
		ttl = 3600
	}
	return &OAuthCredential{
		RemoteURL:     remoteURL,
		ClientID:      clientID,
		TokenEndpoint: tokenEndpoint,
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		ExpiresAt:     time.Now().Unix() + ttl,
	}, nil
}

func saveCredentialUnlocked(credPath string, cred *OAuthCredential) error {
	dir := filepath.Dir(credPath)
	storeMap := map[string]OAuthCredential{}
	raw, err := os.ReadFile(credPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("reading existing credentials %s: %w", credPath, err)
		}
	} else if len(strings.TrimSpace(string(raw))) > 0 {
		if uErr := json.Unmarshal(raw, &storeMap); uErr != nil {
			return fmt.Errorf("existing credentials file %s is corrupt: %w", credPath, uErr)
		}
		if storeMap == nil {
			return fmt.Errorf("existing credentials file %s decoded to null", credPath)
		}
	}

	storeMap[cred.RemoteURL] = *cred
	encoded, err := json.MarshalIndent(storeMap, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := createPrivateTempFile(dir)
	if err != nil {
		return fmt.Errorf("creating temp credentials file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing temp credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temp credentials: %w", err)
	}
	if err := os.Rename(tmpPath, credPath); err != nil {
		return fmt.Errorf("replacing credentials file: %w", err)
	}
	cleanup = false
	_ = os.Chmod(credPath, 0o600)
	return nil
}

var (
	rotatedCacheMu    sync.Mutex
	rotatedTokenCache = map[string]OAuthCredential{}
)

func rotatedCacheKey(credPath, remoteURL string) string {
	return credPath + "\x00" + remoteURL
}

// SaveCredential atomically persists OAuthCredential with strict 0600 permissions and a cross-process lock.
func SaveCredential(credPath string, cred *OAuthCredential) error {
	dir := filepath.Dir(credPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating credentials dir: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	unlock, err := acquireCredLock(ctx, credPath)
	if err != nil {
		return err
	}
	defer unlock()
	if err := saveCredentialUnlocked(credPath, cred); err != nil {
		return err
	}
	rotatedCacheMu.Lock()
	delete(rotatedTokenCache, rotatedCacheKey(credPath, cred.RemoteURL))
	rotatedCacheMu.Unlock()
	return nil
}

// LoadOrRefreshToken returns a valid Bearer access token for remoteURL, refreshing if needed.
func LoadOrRefreshToken(ctx context.Context, credPath, remoteURL string) (string, error) {
	if credPath == "" {
		var err error
		credPath, err = DefaultCredentialsPath()
		if err != nil {
			return "", err
		}
	}
	if _, err := os.Stat(credPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w at %s", ErrNoCredentials, credPath)
		}
		return "", fmt.Errorf("checking credentials %s: %w", credPath, err)
	}
	unlock, err := acquireCredLock(ctx, credPath)
	if err != nil {
		return "", err
	}
	defer unlock()

	raw, err := os.ReadFile(credPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w at %s", ErrNoCredentials, credPath)
		}
		return "", fmt.Errorf("reading credentials %s: %w", credPath, err)
	}
	storeMap := map[string]OAuthCredential{}
	if err := json.Unmarshal(raw, &storeMap); err != nil {
		return "", fmt.Errorf("parsing credentials: %w", err)
	}
	if storeMap == nil {
		return "", fmt.Errorf("parsing credentials: decoded to null")
	}
	cred, ok := storeMap[remoteURL]
	if !ok {
		return "", fmt.Errorf("%w for %s", ErrNoCredentials, remoteURL)
	}

	// If a prior refresh rotated the token in memory but disk persistence failed, prefer the
	// cached replacement and retry persisting it so we never reuse a revoked refresh_token.
	cacheKey := rotatedCacheKey(credPath, remoteURL)
	rotatedCacheMu.Lock()
	cached, hasCached := rotatedTokenCache[cacheKey]
	rotatedCacheMu.Unlock()
	if hasCached {
		if err := saveCredentialUnlocked(credPath, &cached); err == nil {
			rotatedCacheMu.Lock()
			delete(rotatedTokenCache, cacheKey)
			rotatedCacheMu.Unlock()
		}
		cred = cached
	}

	now := time.Now().Unix()
	if cred.RefreshToken == "" {
		if now < cred.ExpiresAt {
			return cred.AccessToken, nil
		}
		return "", fmt.Errorf("OAuth access token expired and no refresh_token available (re-run 'openpassport login --remote %s')", remoteURL)
	}

	if now < cred.ExpiresAt-60 {
		return cred.AccessToken, nil
	}

	refreshed, err := exchangeOAuthToken(ctx, newHardenedOAuthClientForRemote(cred.RemoteURL), cred.TokenEndpoint, cred.RemoteURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cred.ClientID},
		"refresh_token": {cred.RefreshToken},
		"resource":      {cred.RemoteURL},
	}, cred.ClientID)
	if err != nil {
		if time.Now().Unix() < cred.ExpiresAt {
			return cred.AccessToken, nil
		}
		return "", fmt.Errorf("refreshing OAuth token (re-run 'openpassport login --remote %s'): %w", remoteURL, err)
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = cred.RefreshToken
	}
	if err := saveCredentialUnlocked(credPath, refreshed); err != nil {
		rotatedCacheMu.Lock()
		rotatedTokenCache[cacheKey] = *refreshed
		rotatedCacheMu.Unlock()
		if time.Now().Unix() < refreshed.ExpiresAt {
			return refreshed.AccessToken, nil
		}
		return "", fmt.Errorf("persisting rotated OAuth token (re-run 'openpassport login --remote %s'): %w", remoteURL, err)
	}
	rotatedCacheMu.Lock()
	delete(rotatedTokenCache, cacheKey)
	rotatedCacheMu.Unlock()
	return refreshed.AccessToken, nil
}

func openSystemBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	case "darwin":
		cmd = exec.Command("open", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}
