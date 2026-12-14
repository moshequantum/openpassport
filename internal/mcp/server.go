package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/moshequantum/openpassport/internal/store"
)

const (
	ServerName    = "multiversa/mcp-passport"
	ServerVersion = "1.4.2"
	ProtocolVer   = "2024-11-05"
)

// MutablePassportStore is implemented by SQLiteStore for atomic transactional mutations.
type MutablePassportStore interface {
	UpdateLayer(relPath, newContent, author, reason string) (*store.UpdateResult, error)
}

// JSON-RPC 2.0 structures

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCP protocol types

type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type Tool struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

var (
	readOnlyToolAnnotations = &ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
	mutationToolAnnotations = &ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
)

type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type CallToolResult struct {
	Content []TextContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Server implements the OpenPassport MCP server over JSON-RPC 2.0 stdio.
type Server struct {
	store    store.PassportStore
	version  string
	readOnly bool
}

// SetReadOnly toggles read-only mode, disabling mutation tools such as update_passport_layer.
func (s *Server) SetReadOnly(ro bool) {
	s.readOnly = ro
}

// NewServer creates a new MCP Server backed by the provided PassportStore.
func NewServer(st store.PassportStore) *Server {
	return &Server{store: st, version: ServerVersion}
}

// NewServerWithVersion creates a new MCP Server with an explicit serverInfo version.
func NewServerWithVersion(st store.PassportStore, version string) *Server {
	v := strings.TrimSpace(version)
	if v == "" || v == "dev" {
		v = ServerVersion
	}
	return &Server{store: st, version: v}
}

var canonicalResources = []Resource{
	{
		URI:         "passport://identity",
		Name:        "01-IDENTITY.md",
		Description: "Identidad estable, pilares, qué es y qué NO es",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://doctrine",
		Name:        "02-DOCTRINE.md",
		Description: "Axiomas innegociables, principios y militancia anti-slop",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://voice",
		Name:        "03-VOICE.md",
		Description: "Matriz de contraste, whitelist de autor y palabras tabú",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://offer",
		Name:        "04-OFFER.md",
		Description: "Catálogo cerrado de entregables con límites estrictos",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://governance",
		Name:        "05-GOVERNANCE.md",
		Description: "Reparto de autoridad, deslindes legales e invariante de privacidad",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://current-state",
		Name:        "06-CURRENT-STATE.md",
		Description: "Invariante temporal con fecha de corte estricta (asOf)",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://state",
		Name:        "06-CURRENT-STATE.md",
		Description: "Invariante temporal (alias)",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://evidence",
		Name:        "07-EVIDENCE.md",
		Description: "Clasificación epistemológica en 5 niveles de certeza",
		MimeType:    "text/markdown",
	},
	{
		URI:         "passport://manifest",
		Name:        "manifest.json",
		Description: "Manifiesto criptográfico determinista OpenPassport v1.0",
		MimeType:    "application/json",
	},
	{
		URI:         "passport://master-prompt",
		Name:        "MASTER-PROMPT.md",
		Description: "Prompt intérprete de IA con fórmula matemática de precedencia",
		MimeType:    "text/markdown",
	},
}

var resourceFileMap = map[string]string{
	"passport://identity":      "01-IDENTITY.md",
	"passport://doctrine":      "02-DOCTRINE.md",
	"passport://voice":         "03-VOICE.md",
	"passport://offer":         "04-OFFER.md",
	"passport://governance":    "05-GOVERNANCE.md",
	"passport://current-state": "06-CURRENT-STATE.md",
	"passport://state":         "06-CURRENT-STATE.md",
	"passport://evidence":      "07-EVIDENCE.md",
	"passport://manifest":      "manifest.json",
	"passport://master-prompt": "MASTER-PROMPT.md",
}

var layerFileMap = map[string]string{
	"identity":      "01-IDENTITY.md",
	"doctrine":      "02-DOCTRINE.md",
	"voice":         "03-VOICE.md",
	"offer":         "04-OFFER.md",
	"governance":    "05-GOVERNANCE.md",
	"state":         "06-CURRENT-STATE.md",
	"current-state": "06-CURRENT-STATE.md",
	"evidence":      "07-EVIDENCE.md",
	"master-prompt": "MASTER-PROMPT.md",
}

var canonicalTools = []Tool{
	{
		Name:        "get_passport_manifest",
		Description: "Obtiene el manifiesto criptográfico y los metadatos de OpenPassport v1.0.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "get_passport_layer",
		Description: "Recupera una capa semántica específica del pasaporte.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"layer": map[string]any{
					"type":        "string",
					"description": "Nombre de capa: identity, doctrine, voice, offer, governance, state, evidence, master-prompt",
				},
				"layer_key": map[string]any{
					"type":        "string",
					"description": "Alias compatible con Cloud MCP para el nombre de capa.",
				},
			},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "get_layer_content",
		Description: "Alias de get_passport_layer: Recupera el contenido textual de una capa canónica.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"layer": map[string]any{
					"type":        "string",
					"description": "Nombre de capa: identity, doctrine, voice, offer, governance, state, evidence, master-prompt",
				},
				"layer_key": map[string]any{
					"type":        "string",
					"description": "Alias compatible con Cloud MCP para el nombre de capa.",
				},
			},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "check_claim_evidence",
		Description: "Contrasta una afirmación o hecho contra las evidencias indexadas (FTS5) y 07-EVIDENCE.md.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"claim": map[string]any{
					"type":        "string",
					"description": "Afirmación a verificar con evidencia epistémica.",
				},
				"layer_key": map[string]any{
					"type":        "string",
					"description": "Capa opcional para restringir la búsqueda (por defecto busca en todo el pasaporte).",
				},
			},
			"required": []string{"claim"},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "resolve_context",
		Description: "Resuelve y consolida el contexto bajo la estricta jerarquía de precedencia matemática (Fail-Closed).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"profile": map[string]any{
					"type":        "string",
					"description": "Perfil de exportación (ej. core-public, operational-private, full)",
					"default":     "core-public",
				},
				"query": map[string]any{
					"type":        "string",
					"description": "Consulta o intención opcional para filtrar capas relevantes dentro del perfil.",
				},
				"intent": map[string]any{
					"type":        "string",
					"description": "Alias de query.",
				},
				"layer_keys": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Lista opcional de capas específicas dentro del perfil.",
				},
			},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "verify_passport_integrity",
		Description: "Audita la integridad criptográfica SHA-256 y normalización LF del pasaporte.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Annotations: readOnlyToolAnnotations,
	},
	{
		Name:        "update_passport_layer",
		Description: "Actualiza una capa del pasaporte directamente en SQLite, guarda revisión previa, re-indexa FTS5 y re-sella manifestSelfHash atómicamente.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"layer": map[string]any{
					"type":        "string",
					"description": "Nombre de capa: identity, doctrine, voice, offer, governance, state, evidence, master-prompt",
				},
				"layer_key": map[string]any{
					"type":        "string",
					"description": "Alias compatible con Cloud MCP para el nombre de capa.",
				},
				"content": map[string]any{
					"type":        "string",
					"description": "Contenido Markdown completo de la capa.",
				},
				"reason": map[string]any{
					"type":        "string",
					"description": "Motivo del cambio para el historial de revisiones.",
				},
			},
			"required": []string{"content"},
		},
		Annotations: mutationToolAnnotations,
	},
	{
		Name:        "render_unified_passport",
		Description: "Compila todo el pasaporte desde SQLite en un único documento maestro unificado.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"profile": map[string]any{
					"type":        "string",
					"description": "Perfil a compilar (core-public, full). Por defecto full.",
					"default":     "full",
				},
			},
		},
		Annotations: readOnlyToolAnnotations,
	},
}

// ServeStdio runs the JSON-RPC 2.0 MCP server on os.Stdin and os.Stdout.
func (s *Server) ServeStdio() error {
	fmt.Fprintln(os.Stderr, "[openpassport-mcp] Servidor MCP iniciado sobre stdio")
	return s.Serve(os.Stdin, os.Stdout)
}

// Serve reads newline-delimited JSON-RPC 2.0 messages from r and writes responses to w.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	// Allow up to 16MB per JSON-RPC message
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "Parse error: " + err.Error()},
			})
			continue
		}

		// Notifications have no ID; do not send a response.
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"
		resp := s.HandleRequest(req)
		if isNotification && resp == nil {
			continue
		}
		if resp != nil {
			if err := enc.Encode(resp); err != nil {
				return fmt.Errorf("writing response: %w", err)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	return nil
}

// HandleRequest dispatches a single JSON-RPC 2.0 request.
// Returns nil for notifications that require no response.
func (s *Server) HandleRequest(req jsonRPCRequest) *jsonRPCResponse {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		ver := ProtocolVer
		if params.ProtocolVersion != "" {
			ver = params.ProtocolVersion
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools":     map[string]any{},
					"resources": map[string]any{},
				},
				"serverInfo": map[string]string{
					"name":    ServerName,
					"version": s.version,
				},
			},
		}

	case "notifications/initialized", "initialized":
		if isNotification {
			return nil
		}
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "ping":
		return &jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "resources/list":
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": canonicalResources},
		}

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.URI == "" {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid params: uri is required"},
			}
		}
		fileName, ok := resourceFileMap[params.URI]
		if !ok {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: fmt.Sprintf("Recurso no reconocido: %s", params.URI)},
			}
		}
		content, err := s.store.ReadFile(fileName)
		if err != nil {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32603, Message: fmt.Sprintf("El archivo %s no existe en el store: %v", fileName, err)},
			}
		}
		mimeType := "text/markdown"
		if strings.HasSuffix(fileName, ".json") {
			mimeType = "application/json"
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []ResourceContent{
					{
						URI:      params.URI,
						MimeType: mimeType,
						Text:     content,
					},
				},
			},
		}

	case "tools/list":
		tools := canonicalTools
		if s.readOnly {
			filtered := make([]Tool, 0, len(canonicalTools))
			for _, t := range canonicalTools {
				if t.Name != "update_passport_layer" {
					filtered = append(filtered, t)
				}
			}
			tools = filtered
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": tools},
		}

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid params: tool name is required"},
			}
		}
		res, rpcErr := s.callTool(params.Name, params.Arguments)
		if rpcErr != nil {
			return &jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}

	default:
		if isNotification {
			return nil
		}
		return &jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		}
	}
}

func (s *Server) callTool(name string, args map[string]any) (*CallToolResult, *jsonRPCError) {
	switch name {
	case "get_passport_manifest":
		content, err := s.store.ReadFile("manifest.json")
		if err != nil {
			return textError("Error: manifest.json no encontrado."), nil
		}
		return textResult(content), nil

	case "get_layer_content", "get_passport_layer":
		layerKey := strings.ToLower(strings.TrimSpace(firstNonEmpty(stringArg(args, "layer"), stringArg(args, "layer_key"))))
		if layerKey == "" {
			return textError("Error: se requiere el parámetro 'layer' o 'layer_key'."), nil
		}
		fileName, ok := layerFileMap[layerKey]
		if !ok {
			return textError(fmt.Sprintf("Capa no válida: %s", layerKey)), nil
		}
		text, err := s.store.ReadFile(fileName)
		if err != nil {
			return textError(fmt.Sprintf("Archivo %s no encontrado.", fileName)), nil
		}
		return textResult(text), nil

	case "check_claim_evidence":
		claim := strings.TrimSpace(stringArg(args, "claim"))
		if claim == "" {
			return textError("Error: el parámetro 'claim' es obligatorio."), nil
		}
		layerFilter := strings.ToLower(strings.TrimSpace(firstNonEmpty(stringArg(args, "layer_key"), stringArg(args, "layer"))))
		matches, searchErr := s.store.Search(claim, layerFilter, 5)
		if searchErr != nil {
			return textError(fmt.Sprintf("Error buscando evidencia: %v", searchErr)), nil
		}

		evidenceContent, evErr := s.store.ReadFile("07-EVIDENCE.md")
		if evErr != nil && len(matches) == 0 {
			return textError("Error: 07-EVIDENCE.md no encontrado en el pasaporte."), nil
		}

		var sb strings.Builder
		sb.WriteString("# AUDITORÍA DE EVIDENCIA EPISTÉMICA (FTS5)\n\n")
		sb.WriteString(fmt.Sprintf("**Afirmación a Contrastar:**\n> %q\n\n", claim))
		if len(matches) > 0 {
			sb.WriteString(fmt.Sprintf("**Coincidencias Verificadas (%d):**\n\n", len(matches)))
			for _, m := range matches {
				sb.WriteString(fmt.Sprintf("- **%s** (capa `%s`, score `%.2f`):\n  > %s\n\n", m.Path, m.Layer, m.Score, m.Excerpt))
			}
		} else {
			sb.WriteString("**Coincidencias Directas:** Ninguna coincidencia indexada para los términos de la afirmación.\n\n")
		}
		if evidenceContent != "" {
			sb.WriteString("**Referencia Canónica (07-EVIDENCE.md):**\n\n")
			sb.WriteString(evidenceContent)
		}
		return textResult(sb.String()), nil

	case "resolve_context":
		return s.resolveContext(args), nil

	case "verify_passport_integrity":
		report, err := s.store.VerifyIntegrity()
		if err != nil {
			return textError(fmt.Sprintf("Error verificando integridad: %v", err)), nil
		}
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return textError(fmt.Sprintf("Error serializando reporte: %v", err)), nil
		}
		return textResult(string(encoded)), nil

	case "update_passport_layer":
		if s.readOnly {
			return textError("Error (Fail-Closed): servidor MCP en modo --read-only; mutaciones bloqueadas."), nil
		}
		mut, ok := s.store.(MutablePassportStore)
		if !ok {
			return textError("Error (Fail-Closed): el store actual es de solo lectura; usa SQLite (--db) para mutaciones transaccionales."), nil
		}
		layerKey := strings.ToLower(strings.TrimSpace(firstNonEmpty(stringArg(args, "layer"), stringArg(args, "layer_key"))))
		fileName, ok := layerFileMap[layerKey]
		if !ok {
			return textError(fmt.Sprintf("Capa no válida: %s", layerKey)), nil
		}
		content := stringArg(args, "content")
		if strings.TrimSpace(content) == "" {
			return textError("Error: el parámetro 'content' no puede estar vacío."), nil
		}
		reason := strings.TrimSpace(stringArg(args, "reason"))
		res, err := mut.UpdateLayer(fileName, content, "mcp", reason)
		if err != nil {
			return textError(fmt.Sprintf("Error actualizando capa en SQLite: %v", err)), nil
		}
		encoded, _ := json.MarshalIndent(res, "", "  ")
		return textResult(string(encoded)), nil

	case "render_unified_passport":
		profile := strings.TrimSpace(stringArg(args, "profile"))
		if profile == "" {
			profile = "full"
		}
		doc, err := store.RenderUnifiedMarkdown(s.store, profile)
		if err != nil {
			return textError(fmt.Sprintf("Error compilando documento unificado: %v", err)), nil
		}
		return textResult(doc), nil

	default:
		return nil, &jsonRPCError{Code: -32601, Message: fmt.Sprintf("Herramienta no implementada: %s", name)}
	}
}

func (s *Server) resolveContext(args map[string]any) *CallToolResult {
	profileID := strings.ToLower(strings.TrimSpace(stringArg(args, "profile")))
	if profileID == "" {
		profileID = "core-public"
	}

	manifest, _, err := s.store.ReadManifest()
	if err != nil {
		if strings.Contains(err.Error(), "parsing manifest.json") {
			return textError(fmt.Sprintf("Error de seguridad (Fail-Closed): manifest.json corrupto o inválido: %v", err))
		}
		return textError("Error de seguridad (Fail-Closed): manifest.json no encontrado.")
	}

	var targetProfileFiles []string
	foundProfile := false
	for _, p := range manifest.Profiles {
		if strings.ToLower(p.ID) == profileID {
			foundProfile = true
			targetProfileFiles = p.Files
			break
		}
	}
	if !foundProfile {
		return textError(fmt.Sprintf("Error de seguridad (Fail-Closed): perfil '%s' no existe en manifest.json.", profileID))
	}

	profileFileSet := make(map[string]bool, len(targetProfileFiles))
	for _, f := range targetProfileFiles {
		profileFileSet[f] = true
	}

	isPublicProfile := strings.Contains(profileID, "public")
	allowedFiles := make(map[string]bool)

	for _, fileEntry := range manifest.Files {
		if !profileFileSet[fileEntry.Path] {
			continue
		}
		// Strict visibility invariant: public profiles NEVER receive non-public files
		if isPublicProfile && fileEntry.Visibility != "public" {
			continue
		}
		allowedFiles[fileEntry.Path] = true
	}

	if profileFileSet["MASTER-PROMPT.md"] {
		allowedFiles["MASTER-PROMPT.md"] = true
	}

	// Optional layer_keys filter (still strictly bounded by profile + visibility)
	if requestedKeys := stringSliceArg(args, "layer_keys"); len(requestedKeys) > 0 {
		wantedFiles := make(map[string]bool)
		for _, k := range requestedKeys {
			if fn, ok := layerFileMap[strings.ToLower(strings.TrimSpace(k))]; ok {
				wantedFiles[fn] = true
			}
		}
		if len(wantedFiles) == 0 {
			return textError("Error de seguridad (Fail-Closed): ninguna de las claves en layer_keys es válida.")
		}
		for p := range allowedFiles {
			if !wantedFiles[p] {
				delete(allowedFiles, p)
			}
		}
		if len(allowedFiles) == 0 {
			return textError(fmt.Sprintf("Error de seguridad (Fail-Closed): las capas solicitadas no están habilitadas en el perfil '%s'.", profileID))
		}
	}

	// Optional query/intent filter via store.Search (still bounded by profile + visibility).
	// Governance (05) and MASTER-PROMPT are always preserved when allowed by the profile so
	// safety/escalation gates are never bypassed by keyword mismatch.
	query := strings.TrimSpace(firstNonEmpty(stringArg(args, "query"), stringArg(args, "intent")))
	if query != "" {
		matches, sErr := s.store.Search(query, "", 16)
		if sErr == nil {
			matchedPaths := make(map[string]bool, len(matches))
			for _, m := range matches {
				matchedPaths[m.Path] = true
			}
			for p := range allowedFiles {
				if p != "MASTER-PROMPT.md" && p != "05-GOVERNANCE.md" && !matchedPaths[p] {
					delete(allowedFiles, p)
				}
			}
		}
	}

	precedenceOrder := []string{
		"MASTER-PROMPT.md",
		"05-GOVERNANCE.md",
		"01-IDENTITY.md",
		"02-DOCTRINE.md",
		"04-OFFER.md",
		"03-VOICE.md",
		"07-EVIDENCE.md",
		"06-CURRENT-STATE.md",
	}

	var sb strings.Builder
	sb.WriteString("# CONTEXTO RESUELTO BAJO JERARQUÍA DE PRECEDENCIA (OPENPASSPORT v1.0)\n\n")
	sb.WriteString(fmt.Sprintf("> Perfil Activo: %s\n", profileID))
	if strings.TrimSpace(manifest.AsOf) != "" {
		sb.WriteString(fmt.Sprintf("> Fecha de corte (asOf): %s\n", manifest.AsOf))
	}
	sb.WriteString("> Fórmula de Precedencia: Titular > Gobernanza (05) > Identidad/Doctrina (01,02) > Oferta (04) > Voz (03) > Evidencia (07) > Estado (06)\n\n---\n\n")

	for _, layerPath := range precedenceOrder {
		if !allowedFiles[layerPath] {
			continue
		}
		content, err := s.store.ReadFile(layerPath)
		if err != nil {
			continue
		}
		sb.WriteString(fmt.Sprintf("\n<!-- INICIO DE CAPA: %s -->\n%s\n<!-- FIN DE CAPA: %s -->\n\n---\n", layerPath, content, layerPath))
	}

	return textResult(sb.String())
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func stringSliceArg(args map[string]any, key string) []string {
	if args == nil {
		return nil
	}
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	switch arr := v.(type) {
	case []string:
		return arr
	case []any:
		var out []string
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func stringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func textResult(text string) *CallToolResult {
	return &CallToolResult{
		Content: []TextContent{{Type: "text", Text: text}},
	}
}

func textError(text string) *CallToolResult {
	return &CallToolResult{
		Content: []TextContent{{Type: "text", Text: text}},
		IsError: true,
	}
}
