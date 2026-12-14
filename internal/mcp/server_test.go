package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moshequantum/openpassport/internal/passport"
	"github.com/moshequantum/openpassport/internal/store"
)

func setupTemplateSQLiteServer(t *testing.T) *Server {
	t.Helper()
	tpl, err := filepath.Abs(filepath.Join("..", "..", "templates", "open-passport-template"))
	if err != nil {
		t.Fatalf("resolving template dir: %v", err)
	}
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SyncFromDir(tpl); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}
	return NewServer(st)
}

func sendRPC(t *testing.T, srv *Server, id int, method string, params any) jsonRPCResponse {
	t.Helper()
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("marshaling params: %v", err)
		}
		rawParams = b
	}
	idRaw, _ := json.Marshal(id)
	resp := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      idRaw,
		Method:  method,
		Params:  rawParams,
	})
	if resp == nil {
		t.Fatalf("expected non-nil response for %s", method)
	}
	return *resp
}

func decodeToolResult(t *testing.T, resp jsonRPCResponse) CallToolResult {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}
	b, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshaling result: %v", err)
	}
	var out CallToolResult
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshaling CallToolResult: %v", err)
	}
	return out
}

func TestInitializeAndNotification(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	resp := sendRPC(t, srv, 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]any{"name": "test", "version": "1.0"},
	})
	if resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp.Error)
	}

	notif := srv.HandleRequest(jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	})
	if notif != nil {
		t.Fatalf("expected nil response for notification, got: %+v", notif)
	}
}

func TestListAndReadAllResources(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	listResp := sendRPC(t, srv, 1, "resources/list", nil)
	if listResp.Error != nil {
		t.Fatalf("resources/list error: %+v", listResp.Error)
	}
	b, _ := json.Marshal(listResp.Result)
	var listPayload struct {
		Resources []Resource `json:"resources"`
	}
	if err := json.Unmarshal(b, &listPayload); err != nil {
		t.Fatalf("unmarshaling resources/list: %v", err)
	}

	expectedURIs := []string{
		"passport://identity",
		"passport://doctrine",
		"passport://voice",
		"passport://offer",
		"passport://governance",
		"passport://current-state",
		"passport://state",
		"passport://evidence",
		"passport://manifest",
		"passport://master-prompt",
	}
	if len(listPayload.Resources) != len(expectedURIs) {
		t.Fatalf("got %d resources, want %d", len(listPayload.Resources), len(expectedURIs))
	}

	gotSet := make(map[string]bool)
	for _, r := range listPayload.Resources {
		gotSet[r.URI] = true
	}
	for _, uri := range expectedURIs {
		if !gotSet[uri] {
			t.Fatalf("missing resource URI: %s", uri)
		}
		readResp := sendRPC(t, srv, 2, "resources/read", map[string]string{"uri": uri})
		if readResp.Error != nil {
			t.Fatalf("resources/read(%s) error: %+v", uri, readResp.Error)
		}
	}

	// Unknown resource returns JSON-RPC error
	badResp := sendRPC(t, srv, 3, "resources/read", map[string]string{"uri": "passport://unknown"})
	if badResp.Error == nil {
		t.Fatalf("expected error for unknown resource URI")
	}
}

func TestListAndCallAllTools(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	listResp := sendRPC(t, srv, 1, "tools/list", nil)
	b, _ := json.Marshal(listResp.Result)
	var listPayload struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(b, &listPayload); err != nil {
		t.Fatalf("unmarshaling tools/list: %v", err)
	}

	expectedTools := []string{
		"get_passport_manifest",
		"get_passport_layer",
		"get_layer_content",
		"check_claim_evidence",
		"resolve_context",
		"verify_passport_integrity",
		"update_passport_layer",
		"render_unified_passport",
	}
	if len(listPayload.Tools) != len(expectedTools) {
		t.Fatalf("got %d tools, want %d", len(listPayload.Tools), len(expectedTools))
	}
	for _, tool := range listPayload.Tools {
		if tool.Annotations == nil {
			t.Fatalf("tool %s missing MCP annotations", tool.Name)
		}
		wantReadOnly := tool.Name != "update_passport_layer"
		if tool.Annotations.ReadOnlyHint != wantReadOnly || tool.Annotations.DestructiveHint || !tool.Annotations.IdempotentHint || tool.Annotations.OpenWorldHint {
			t.Fatalf("unexpected annotations for %s: %+v", tool.Name, tool.Annotations)
		}
	}

	// 1. get_passport_manifest
	mRes := decodeToolResult(t, sendRPC(t, srv, 2, "tools/call", map[string]any{
		"name":      "get_passport_manifest",
		"arguments": map[string]any{},
	}))
	if mRes.IsError || !strings.Contains(mRes.Content[0].Text, `"PASSPORT-CONTEXT"`) {
		t.Fatalf("unexpected get_passport_manifest result: %+v", mRes)
	}

	// 2 & 3. get_passport_layer & get_layer_content
	for _, toolName := range []string{"get_passport_layer", "get_layer_content"} {
		lRes := decodeToolResult(t, sendRPC(t, srv, 3, "tools/call", map[string]any{
			"name":      toolName,
			"arguments": map[string]any{"layer": "identity"},
		}))
		if lRes.IsError || !strings.Contains(lRes.Content[0].Text, "01-IDENTITY.md") {
			t.Fatalf("unexpected %s result: %+v", toolName, lRes)
		}
	}

	badLayer := decodeToolResult(t, sendRPC(t, srv, 4, "tools/call", map[string]any{
		"name":      "get_layer_content",
		"arguments": map[string]any{"layer": "nonexistent"},
	}))
	if !badLayer.IsError {
		t.Fatalf("expected IsError=true for invalid layer")
	}

	// 4. check_claim_evidence
	eRes := decodeToolResult(t, sendRPC(t, srv, 5, "tools/call", map[string]any{
		"name":      "check_claim_evidence",
		"arguments": map[string]any{"claim": "System is deterministic"},
	}))
	if eRes.IsError || !strings.Contains(eRes.Content[0].Text, "07-EVIDENCE.md") {
		t.Fatalf("unexpected check_claim_evidence result: %+v", eRes)
	}

	// 5. verify_passport_integrity
	vRes := decodeToolResult(t, sendRPC(t, srv, 6, "tools/call", map[string]any{
		"name":      "verify_passport_integrity",
		"arguments": map[string]any{},
	}))
	if vRes.IsError {
		t.Fatalf("unexpected verify_passport_integrity error: %+v", vRes)
	}
	var report store.IntegrityReport
	if err := json.Unmarshal([]byte(vRes.Content[0].Text), &report); err != nil {
		t.Fatalf("decoding integrity report: %v", err)
	}
	if !report.Valid || !report.SelfHashMatches {
		t.Fatalf("expected valid=true and selfHashMatches=true, got: %+v", report)
	}
}

func TestResolveContextFailClosedAndVisibility(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	// 1. Non-existent profile fails closed
	missingRes := decodeToolResult(t, sendRPC(t, srv, 1, "tools/call", map[string]any{
		"name":      "resolve_context",
		"arguments": map[string]any{"profile": "non-existent-profile"},
	}))
	if !missingRes.IsError || !strings.Contains(missingRes.Content[0].Text, "Fail-Closed") {
		t.Fatalf("expected Fail-Closed error on non-existent profile, got: %+v", missingRes)
	}

	// 2. core-public does not leak private layers
	pubRes := decodeToolResult(t, sendRPC(t, srv, 2, "tools/call", map[string]any{
		"name":      "resolve_context",
		"arguments": map[string]any{"profile": "core-public"},
	}))
	if pubRes.IsError {
		t.Fatalf("unexpected error on core-public: %+v", pubRes)
	}
	if !strings.Contains(pubRes.Content[0].Text, "01-IDENTITY.md") {
		t.Fatalf("expected 01-IDENTITY.md in core-public output")
	}
	if strings.Contains(pubRes.Content[0].Text, "05-GOVERNANCE.md") || strings.Contains(pubRes.Content[0].Text, "06-CURRENT-STATE.md") {
		t.Fatalf("private layers leaked into core-public!")
	}

	// 3. Even if a manifest profile "core-public" explicitly lists a private file,
	// Fail-Closed visibility enforcement MUST filter it out.
	workDir := t.TempDir()
	if err := passport.InitPassport(workDir, "Strict Test", "Moshe"); err != nil {
		t.Fatalf("InitPassport failed: %v", err)
	}
	m, err := passport.BuildPassport(workDir, passport.BuildOptions{Name: "Strict Test", Originator: "Moshe"})
	if err != nil {
		t.Fatalf("BuildPassport failed: %v", err)
	}
	// Mark 05-GOVERNANCE.md as private AND inject it into core-public profile list
	// to verify Fail-Closed visibility enforcement filters out non-public files.
	for i := range m.Files {
		if m.Files[i].Path == "05-GOVERNANCE.md" {
			m.Files[i].Visibility = "private"
		}
	}
	for i := range m.Profiles {
		if m.Profiles[i].ID == "core-public" {
			m.Profiles[i].Files = append(m.Profiles[i].Files, "05-GOVERNANCE.md")
		}
	}
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(workDir, "manifest.json"), raw, 0o644); err != nil {
		t.Fatalf("writing modified manifest: %v", err)
	}

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SyncFromDir(workDir); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}
	strictSrv := NewServer(st)

	strictRes := decodeToolResult(t, sendRPC(t, strictSrv, 3, "tools/call", map[string]any{
		"name":      "resolve_context",
		"arguments": map[string]any{"profile": "core-public"},
	}))
	if strictRes.IsError {
		t.Fatalf("unexpected error: %+v", strictRes)
	}
	if strings.Contains(strictRes.Content[0].Text, "05-GOVERNANCE.md") {
		t.Fatalf("SECURITY VIOLATION: non-public 05-GOVERNANCE.md leaked into core-public despite visibility check")
	}

	// 4. Empty store (missing manifest.json) fails closed
	emptyStore, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = emptyStore.Close() }()
	emptySrv := NewServer(emptyStore)
	noManifestRes := decodeToolResult(t, sendRPC(t, emptySrv, 4, "tools/call", map[string]any{
		"name":      "resolve_context",
		"arguments": map[string]any{"profile": "core-public"},
	}))
	if !noManifestRes.IsError || !strings.Contains(noManifestRes.Content[0].Text, "Fail-Closed") {
		t.Fatalf("expected Fail-Closed error on missing manifest, got: %+v", noManifestRes)
	}
}

func TestStdioServeStream(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses (notification suppressed), got %d:\n%s", len(lines), out.String())
	}
}

func TestRemoteBridge(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		var req jsonRPCRequest
		_ = json.Unmarshal(body, &req)
		resp := jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"ok": true},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ts.Close()

	bridge := NewRemoteBridge(ts.URL, "secret-tok")
	var out bytes.Buffer
	err := bridge.Serve(strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"ping"}`+"\n"), &out)
	if err != nil {
		t.Fatalf("RemoteBridge.Serve failed: %v", err)
	}
	if gotAuth != "Bearer secret-tok" {
		t.Fatalf("expected Bearer token, got %q", gotAuth)
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("unexpected bridge output: %s", out.String())
	}
}

func TestCloudSchemaCompatibilityAndFTS5(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	// layer_key alias on get_passport_layer
	layerRes := decodeToolResult(t, sendRPC(t, srv, 1, "tools/call", map[string]any{
		"name":      "get_passport_layer",
		"arguments": map[string]any{"layer_key": "identity"},
	}))
	if layerRes.IsError || !strings.Contains(layerRes.Content[0].Text, "01-IDENTITY.md") {
		t.Fatalf("expected layer_key compatibility, got: %+v", layerRes)
	}

	// check_claim_evidence uses FTS5 matches
	evRes := decodeToolResult(t, sendRPC(t, srv, 2, "tools/call", map[string]any{
		"name":      "check_claim_evidence",
		"arguments": map[string]any{"claim": "evidencia epistémica"},
	}))
	if evRes.IsError || !strings.Contains(evRes.Content[0].Text, "AUDITORÍA DE EVIDENCIA EPISTÉMICA (FTS5)") {
		t.Fatalf("expected FTS5 evidence output, got: %+v", evRes)
	}

	// resolve_context with layer_keys and query stays bounded by core-public visibility
	ctxRes := decodeToolResult(t, sendRPC(t, srv, 3, "tools/call", map[string]any{
		"name": "resolve_context",
		"arguments": map[string]any{
			"profile":    "core-public",
			"layer_keys": []string{"identity", "governance"},
		},
	}))
	if ctxRes.IsError {
		t.Fatalf("unexpected resolve_context error: %+v", ctxRes)
	}
	if !strings.Contains(ctxRes.Content[0].Text, "01-IDENTITY.md") {
		t.Fatalf("expected 01-IDENTITY.md in filtered context")
	}
	if strings.Contains(ctxRes.Content[0].Text, "05-GOVERNANCE.md") {
		t.Fatalf("SECURITY VIOLATION: 05-GOVERNANCE.md leaked via layer_keys in core-public")
	}
}

func TestRemoteBridgeSSEAndSessionID(t *testing.T) {
	var seenSession string
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		seenSession = r.Header.Get("Mcp-Session-Id")
		w.Header().Set("Mcp-Session-Id", "sess-123")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":" + string(rune('0'+calls)) + ",\"result\":{\"sse\":true}}\n\n"))
	}))
	defer ts.Close()

	bridge := NewRemoteBridge(ts.URL, "tok")
	var out bytes.Buffer
	input := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
	if err := bridge.Serve(strings.NewReader(input), &out); err != nil {
		t.Fatalf("RemoteBridge SSE Serve failed: %v", err)
	}
	if seenSession != "sess-123" {
		t.Fatalf("expected Mcp-Session-Id 'sess-123' on second request, got %q", seenSession)
	}
	if !strings.Contains(out.String(), `"sse":true`) {
		t.Fatalf("expected parsed SSE JSON payload, got: %s", out.String())
	}
}

func TestMCPUpdateLayerAndRenderUnified(t *testing.T) {
	srv := setupTemplateSQLiteServer(t)

	upd := decodeToolResult(t, sendRPC(t, srv, 1, "tools/call", map[string]any{
		"name": "update_passport_layer",
		"arguments": map[string]any{
			"layer":   "identity",
			"content": "# 01 — Identidad\n\nActualizada desde MCP SQLite-First.\n",
			"reason":  "test mutation",
		},
	}))
	if upd.IsError || !strings.Contains(upd.Content[0].Text, "manifestSelfHash") {
		t.Fatalf("expected update_passport_layer success, got: %+v", upd)
	}

	ver := decodeToolResult(t, sendRPC(t, srv, 2, "tools/call", map[string]any{
		"name":      "verify_passport_integrity",
		"arguments": map[string]any{},
	}))
	if ver.IsError || !strings.Contains(ver.Content[0].Text, `"valid": true`) {
		t.Fatalf("expected valid integrity after MCP update, got: %+v", ver)
	}

	ren := decodeToolResult(t, sendRPC(t, srv, 3, "tools/call", map[string]any{
		"name":      "render_unified_passport",
		"arguments": map[string]any{"profile": "full"},
	}))
	if ren.IsError || !strings.Contains(ren.Content[0].Text, "Actualizada desde MCP SQLite-First.") {
		t.Fatalf("expected unified rendered document to include update, got: %+v", ren)
	}
}
