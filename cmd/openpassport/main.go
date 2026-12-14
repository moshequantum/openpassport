package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/moshequantum/openpassport/internal/mcp"
	"github.com/moshequantum/openpassport/internal/passport"
	"github.com/moshequantum/openpassport/internal/store"
)

// Version is injected at build time via -ldflags "-X main.Version=..."
var Version = "dev"

var noEmoji = false

func formatMsg(emoji, text string) string {
	if noEmoji {
		return text
	}
	return emoji + " " + text
}

func stripGlobalFlags(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "--no-emoji" {
			noEmoji = true
			continue
		}
		out = append(out, a)
	}
	return out
}

func main() {
	rawArgs := stripGlobalFlags(os.Args[1:])
	if len(rawArgs) < 1 {
		printUsage()
		os.Exit(2)
	}

	cmd := rawArgs[0]
	rest := rawArgs[1:]

	switch cmd {
	case "version", "--version", "-v":
		fmt.Printf("openpassport CLI v%s (OpenPassport v1.0 standard)\n", Version)
		return

	case "passport":
		handlePassport(rest)

	case "init", "lint", "build", "verify", "export", "diff":
		handlePassport(rawArgs)

	case "update":
		handleUpdate(rest)

	case "mcp":
		handleMCP(rest)

	case "login":
		handleLogin(rest)

	case "import", "set", "history", "rollback", "render":
		handleSQLiteCmd(cmd, rest)

	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)

	default:
		fmt.Fprintf(os.Stderr, "Comando desconocido: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`openpassport — Plano de control y compilador determinista para OpenPassport v1.0

Uso:
  openpassport [comando] [argumentos]

Comandos disponibles:
  init [dir]       Inicializa las 7 capas, .gitattributes y MASTER-PROMPT.md
  lint [dir]       Audita el directorio (CRLF, capas ausentes, consistencia)
  build [dir]      Compila, calcula SHA-256, sella manifestSelfHash y emite receipt
  verify [dir|db]  Verificación criptográfica read-only de integridad (directorio o SQLite)
  diff [dir]       Muestra diferencias entre el directorio y manifest.json
  export [dir]     Empaqueta un perfil de seguridad (.tar.gz) determinista
  mcp [opciones]   Inicia el servidor MCP sobre stdio (SQLite, directorio o bridge --remote)
  login --remote   Autentica vía OAuth 2.1 + PKCE contra un endpoint MCP remoto
  import [dir]     Importa un directorio a passport.db (SQLite-First)
  set [db]         Actualiza una capa en SQLite y re-sella manifestSelfHash
  history [db]     Muestra el historial de revisiones en SQLite
  rollback [db]    Revierte una capa a una revisión anterior en SQLite
  render [db]      Compila el pasaporte en un único documento maestro
  update           Verifica nuevas versiones y manifiestos criptográficos SHA256SUMS
  version          Muestra la versión de openpassport CLI

Códigos de salida:
  0: Éxito / Verificación PASS
  1: Fallo de verificación, linting o integridad
  2: Error de sintaxis, parámetros o uso

Opciones generales:
  --no-emoji       Desactiva pictogramas y emojis en la salida estándar`)
}

func handlePassport(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Error: Falta el subcomando de passport (init, lint, build, verify, diff, export).")
		os.Exit(2)
	}

	sub := args[0]
	subArgs := args[1:]

	// Check global --no-emoji flag
	var filteredArgs []string
	for _, a := range subArgs {
		if a == "--no-emoji" {
			noEmoji = true
		} else {
			filteredArgs = append(filteredArgs, a)
		}
	}
	subArgs = filteredArgs

	targetDir := "."
	if len(subArgs) > 0 && !isFlag(subArgs[0]) {
		targetDir = subArgs[0]
		subArgs = subArgs[1:]
	}

	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolviendo ruta: %v\n", err)
		os.Exit(2)
	}

	switch sub {
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		name := fs.String("name", "Nuevo Pasaporte", "Nombre canónico del pasaporte")
		originator := fs.String("originator", "Fundador", "Nombre del originador / titular")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}

		fmt.Println(formatMsg("🚀", fmt.Sprintf("Inicializando OpenPassport v1.0 en: %s", absDir)))
		if err := passport.InitPassport(absDir, *name, *originator); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error al inicializar: %v", err)))
			os.Exit(1)
		}
		fmt.Println(formatMsg("✅", "7 Capas, .gitattributes y MASTER-PROMPT.md creados exitosamente."))

	case "lint":
		fs := flag.NewFlagSet("lint", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "Salida en formato JSON estructurado")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}

		if !*jsonOut {
			fmt.Println(formatMsg("🔍", fmt.Sprintf("Auditando pasaporte en: %s", absDir)))
		}
		issues, err := passport.LintPassport(absDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error durante linting: %v", err)))
			os.Exit(1)
		}

		if *jsonOut {
			res := map[string]interface{}{
				"valid":  len(issues) == 0,
				"issues": issues,
				"dir":    absDir,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			if len(issues) == 0 {
				fmt.Println(formatMsg("✅", "[PASS] El directorio cumple estrictamente con el estándar OpenPassport v1.0."))
			} else {
				fmt.Printf("%s\n", formatMsg("⚠️", fmt.Sprintf("Se detectaron %d problemas:", len(issues))))
				for _, iss := range issues {
					fmt.Printf("  - %s\n", iss)
				}
			}
		}

		if len(issues) > 0 {
			os.Exit(1)
		}

	case "build":
		fs := flag.NewFlagSet("build", flag.ContinueOnError)
		name := fs.String("name", "Pasaporte de Contexto", "Nombre canónico del pasaporte")
		originator := fs.String("originator", "Originador", "Titular del contexto")
		authority := fs.String("authority", "", "Autoridad técnica del contexto")
		asOf := fs.String("as-of", "", "Fecha canónica asOf (YYYY-MM-DD)")
		fixCRLF := fs.Bool("fix-crlf", false, "Normaliza automáticamente CRLF a LF (desactivado por defecto)")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}

		fmt.Println(formatMsg("⚙️", fmt.Sprintf("Compilando pasaporte en: %s", absDir)))
		m, err := passport.BuildPassport(absDir, passport.BuildOptions{
			Name:               *name,
			Originator:         *originator,
			TechnicalAuthority: *authority,
			AsOf:               *asOf,
			AutoFixCRLF:        *fixCRLF,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error durante la compilación: %v", err)))
			os.Exit(1)
		}
		fmt.Println(formatMsg("✅", "[PASS] Compilación determinista completada."))
		fmt.Println(formatMsg("🔒", fmt.Sprintf("Manifest Self-Hash: %s", m.Files[0].Sha256)))
		fmt.Println(formatMsg("📄", fmt.Sprintf("Archivos procesados: %d", len(m.Files))))
		fmt.Println(formatMsg("📜", "generation.receipt.json generado con éxito."))

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "Salida en formato JSON estructurado")
		dbFlag := fs.String("db", "", "Ruta a la base de datos SQLite local (ej. passport.db)")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}

		dbPath := strings.TrimSpace(*dbFlag)
		if dbPath == "" && targetDir != "." {
			if fi, statErr := os.Stat(absDir); (statErr == nil && !fi.IsDir()) || strings.HasSuffix(strings.ToLower(targetDir), ".db") {
				dbPath = absDir
			}
		}

		var ok bool
		var errs []string
		var err error
		targetLabel := absDir

		if dbPath != "" {
			absDB, absErr := filepath.Abs(dbPath)
			if absErr != nil {
				fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error resolviendo ruta: %v", absErr)))
				os.Exit(2)
			}
			targetLabel = absDB
			if !*jsonOut {
				fmt.Println(formatMsg("🔒", fmt.Sprintf("Verificando integridad criptográfica SQLite en: %s", absDB)))
			}
			ok, errs, err = verifySQLiteFile(absDB)
		} else {
			if !*jsonOut {
				fmt.Println(formatMsg("🔒", fmt.Sprintf("Verificando integridad criptográfica en: %s", absDir)))
			}
			ok, errs, err = passport.VerifyPassport(absDir)
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error: %v", err)))
			os.Exit(1)
		}

		if *jsonOut {
			res := map[string]interface{}{
				"valid":  ok,
				"errors": errs,
				"dir":    targetLabel,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			if ok {
				fmt.Println(formatMsg("🎉", "[100% PASS] Todos los archivos verificados con hashes SHA-256 e integridad LF determinista."))
			} else {
				fmt.Println(formatMsg("💥", "Falló la verificación de integridad:"))
				for _, e := range errs {
					fmt.Printf("  - %s\n", e)
				}
			}
		}

		if !ok {
			os.Exit(1)
		}

	case "diff":
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "Salida en formato JSON estructurado")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}
		rep, err := passport.DiffPassport(absDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error ejecutando diff: %v", err)))
			os.Exit(1)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else if rep.Clean {
			fmt.Println(formatMsg("✅", "[CLEAN] Sin cambios respecto a manifest.json."))
		} else {
			fmt.Printf("%s\n", formatMsg("⚠️", fmt.Sprintf("Se detectaron %d archivos con diferencias:", len(rep.Changes))))
			for _, ch := range rep.Changes {
				fmt.Printf("  - [%s] %s\n", ch.Status, ch.Path)
			}
		}
		if !rep.Clean {
			os.Exit(1)
		}

	case "export":
		fs := flag.NewFlagSet("export", flag.ContinueOnError)
		profile := fs.String("profile", "core-public", "ID del perfil a exportar (core-public, full)")
		out := fs.String("out", "passport-bundle.tar.gz", "Archivo de salida")
		if err := fs.Parse(subArgs); err != nil {
			os.Exit(2)
		}

		fmt.Println(formatMsg("📦", fmt.Sprintf("Exportando perfil '%s' hacia '%s'...", *profile, *out)))
		if err := passport.ExportProfile(absDir, *profile, *out); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error exportando: %v", err)))
			os.Exit(1)
		}
		fmt.Println(formatMsg("✅", fmt.Sprintf("Paquete generado exitosamente en %s", *out)))

	default:
		fmt.Fprintf(os.Stderr, "Subcomando no reconocido: %s\n", sub)
		os.Exit(2)
	}
}

func isFlag(s string) bool {
	return len(s) > 0 && s[0] == '-'
}

func verifySQLiteFile(dbPath string) (bool, []string, error) {
	fi, err := os.Stat(dbPath)
	if err != nil {
		return false, []string{fmt.Sprintf("Base de datos no encontrada: %s", dbPath)}, err
	}
	if fi.IsDir() {
		return false, []string{fmt.Sprintf("La ruta %s es un directorio, no un archivo SQLite", dbPath)}, fmt.Errorf("expected SQLite file, got directory: %s", dbPath)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return false, []string{fmt.Sprintf("Error abriendo SQLite (%s): %v", dbPath, err)}, err
	}
	defer func() { _ = st.Close() }()

	rep, err := st.VerifyIntegrity()
	if err != nil {
		return false, nil, err
	}
	return rep.Valid, rep.Errors, nil
}

func handleUpdate(args []string) {
	var filteredArgs []string
	for _, a := range args {
		if a == "--no-emoji" {
			noEmoji = true
		} else {
			filteredArgs = append(filteredArgs, a)
		}
	}

	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "Solo verifica si existe una actualización firmada con SHA256SUMS")
	jsonOut := fs.Bool("json", false, "Salida en formato JSON estructurado")
	if err := fs.Parse(filteredArgs); err != nil {
		os.Exit(2)
	}
	_ = checkOnly

	apiURL := os.Getenv("OPENPASSPORT_RELEASES_URL")
	rep, err := passport.CheckUpdate(context.Background(), Version, apiURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error verificando actualizaciones: %v", err)))
		os.Exit(1)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	if rep.UpdateNeeded {
		fmt.Println(formatMsg("🔄", fmt.Sprintf("Nueva versión disponible: %s (actual: %s)", rep.LatestVersion, rep.CurrentVersion)))
		fmt.Printf("  • Verificación SHA256SUMS: %v\n", rep.HasSHA256Sums)
		fmt.Printf("  • Actualizar con Go:       %s\n", rep.InstallCommand)
	} else {
		fmt.Println(formatMsg("✅", fmt.Sprintf("openpassport está actualizado (%s).", rep.LatestVersion)))
	}
}

func handleLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	remoteURL := fs.String("remote", "https://mcp.multiversa.group/mcp", "URL remota HTTPS del servidor MCP")
	credPath := fs.String("credentials", "", "Ruta opcional al archivo de credenciales (por defecto ~/.openpassport/credentials.json)")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if err := mcp.ValidateRemoteURL(*remoteURL); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", err.Error()))
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cred, err := mcp.LoginOAuth(ctx, *remoteURL, *credPath, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", formatMsg("❌", fmt.Sprintf("Error en autenticación OAuth 2.1: %v", err)))
		os.Exit(1)
	}
	fmt.Println(formatMsg("✅", fmt.Sprintf("Sesión OAuth 2.1 guardada para %s (client_id=%s)", cred.RemoteURL, cred.ClientID)))
}

func handleMCP(args []string) {
	posDir, flagArgs := splitPositionalTarget(args, "")
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	passportDir := fs.String("passport", "", "Directorio del pasaporte OpenPassport a sincronizar/leer")
	dbPath := fs.String("db", "", "Ruta a la base de datos SQLite local (ej. passport.db)")
	remoteURL := fs.String("remote", "", "URL remota HTTPS MCP para modo bridge stdio-to-HTTP")
	token := fs.String("token", "", "Token Bearer opcional para el modo --remote")
	credPath := fs.String("credentials", "", "Ruta opcional al archivo de credenciales OAuth")
	readOnly := fs.Bool("read-only", false, "Modo solo lectura (oculta y bloquea update_passport_layer)")
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "Error: argumentos inesperados en mcp: %v\n", fs.Args())
		os.Exit(2)
	}
	if posDir == "" && fs.NArg() == 1 {
		posDir = fs.Arg(0)
	}

	if *remoteURL != "" {
		if *readOnly {
			fmt.Fprintln(os.Stderr, "Error: --read-only no está soportado junto con --remote (el bridge no filtra mutaciones remotas).")
			os.Exit(2)
		}
		if err := mcp.ValidateRemoteURL(*remoteURL); err != nil {
			fmt.Fprintf(os.Stderr, "Error de seguridad en --remote: %v\n", err)
			os.Exit(2)
		}
		tok := *token
		if tok == "" {
			tok = os.Getenv("OPENPASSPORT_MCP_TOKEN")
		}
		bridge := mcp.NewRemoteBridge(*remoteURL, tok)
		if tok == "" {
			rURL := *remoteURL
			cPath := *credPath
			bridge.TokenProvider = func() (string, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				resolved, err := mcp.LoadOrRefreshToken(ctx, cPath, rURL)
				if errors.Is(err, mcp.ErrNoCredentials) {
					return "", nil
				}
				return resolved, err
			}
		}
		if err := bridge.ServeStdio(); err != nil {
			fmt.Fprintf(os.Stderr, "Error en bridge MCP remoto: %v\n", err)
			os.Exit(1)
		}
		return
	}

	dir := *passportDir
	if dir == "" && posDir != "" {
		dir = posDir
	}
	if dir == "" && *dbPath == "" {
		dir = "."
	}

	var st store.PassportStore
	var err error

	if *dbPath != "" {
		sqlStore, openErr := store.OpenSQLite(*dbPath)
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", *dbPath, openErr)
			os.Exit(1)
		}
		if dir != "" {
			if syncErr := sqlStore.SyncFromDir(dir); syncErr != nil {
				_ = sqlStore.Close()
				fmt.Fprintf(os.Stderr, "Error sincronizando pasaporte desde %s: %v\n", dir, syncErr)
				os.Exit(1)
			}
		}
		st = sqlStore
	} else {
		// In-memory SQLite synced from passport directory if manifest.json exists,
		// falling back to DirStore if manifest.json is missing so Fail-Closed tools can report cleanly.
		sqlStore, openErr := store.OpenSQLite(":memory:")
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "Error inicializando store en memoria: %v\n", openErr)
			os.Exit(1)
		}
		if syncErr := sqlStore.SyncFromDir(dir); syncErr != nil {
			_ = sqlStore.Close()
			dirStore, dErr := store.NewDirStore(dir)
			if dErr != nil {
				fmt.Fprintf(os.Stderr, "Error abriendo directorio %s: %v\n", dir, dErr)
				os.Exit(1)
			}
			st = dirStore
		} else {
			st = sqlStore
		}
	}
	defer func() {
		_ = st.Close()
	}()

	srv := mcp.NewServerWithVersion(st, Version)
	if *readOnly {
		srv.SetReadOnly(true)
	}
	if err = srv.ServeStdio(); err != nil {
		fmt.Fprintf(os.Stderr, "Error en servidor MCP: %v\n", err)
		os.Exit(1)
	}
}

func splitPositionalTarget(args []string, defaultTarget string) (string, []string) {
	if len(args) > 0 && !isFlag(args[0]) {
		return args[0], args[1:]
	}
	return defaultTarget, args
}

func handleSQLiteCmd(cmd string, args []string) {
	switch cmd {
	case "import":
		dir, flagArgs := splitPositionalTarget(args, ".")
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		dbPath := fs.String("db", "passport.db", "Ruta de la base de datos SQLite de salida")
		if err := fs.Parse(flagArgs); err != nil {
			os.Exit(2)
		}
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		st, err := store.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", *dbPath, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		if err := st.SyncFromDir(dir); err != nil {
			fmt.Fprintf(os.Stderr, "Error importando %s: %v\n", dir, err)
			os.Exit(1)
		}
		rep, err := st.VerifyIntegrity()
		if err != nil || !rep.Valid {
			fmt.Fprintf(os.Stderr, "Importado con advertencias de integridad: %+v %v\n", rep, err)
			os.Exit(1)
		}
		fmt.Println(formatMsg("✅", fmt.Sprintf("Pasaporte importado y verificado en %s (selfHash=%s)", *dbPath, rep.ComputedSelfHash)))

	case "set":
		dbPath, flagArgs := splitPositionalTarget(args, "passport.db")
		fs := flag.NewFlagSet("set", flag.ContinueOnError)
		layer := fs.String("layer", "", "Capa a actualizar (identity, doctrine, voice, offer, governance, state, evidence, master-prompt)")
		filePath := fs.String("file", "", "Archivo con el nuevo contenido")
		text := fs.String("text", "", "Nuevo contenido directo")
		reason := fs.String("reason", "", "Motivo del cambio")
		author := fs.String("author", "cli", "Autor del cambio")
		if err := fs.Parse(flagArgs); err != nil {
			os.Exit(2)
		}
		if fs.NArg() > 0 {
			dbPath = fs.Arg(0)
		}
		layerMap := map[string]string{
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
		relPath, ok := layerMap[strings.ToLower(strings.TrimSpace(*layer))]
		if !ok {
			fmt.Fprintf(os.Stderr, "Capa no válida (--layer): %s\n", *layer)
			os.Exit(2)
		}
		content := *text
		if *filePath != "" {
			raw, err := os.ReadFile(*filePath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error leyendo archivo %s: %v\n", *filePath, err)
				os.Exit(1)
			}
			content = string(raw)
		}
		if content == "" {
			fmt.Fprintln(os.Stderr, "Error: especifica --file o --text.")
			os.Exit(2)
		}
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", dbPath, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		res, err := st.UpdateLayer(relPath, content, *author, *reason)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error actualizando capa: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)

	case "history":
		dbPath, flagArgs := splitPositionalTarget(args, "passport.db")
		fs := flag.NewFlagSet("history", flag.ContinueOnError)
		limit := fs.Int("limit", 20, "Máximo de revisiones")
		if err := fs.Parse(flagArgs); err != nil {
			os.Exit(2)
		}
		if fs.NArg() > 0 {
			dbPath = fs.Arg(0)
		}
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", dbPath, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		revs, err := st.ListRevisions("", *limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error leyendo historial: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(revs)

	case "rollback":
		dbPath, flagArgs := splitPositionalTarget(args, "passport.db")
		fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
		rev := fs.Int64("rev", 0, "ID de revisión a restaurar")
		author := fs.String("author", "cli", "Autor del rollback")
		if err := fs.Parse(flagArgs); err != nil {
			os.Exit(2)
		}
		if *rev <= 0 {
			fmt.Fprintln(os.Stderr, "Error: --rev es obligatorio (> 0).")
			os.Exit(2)
		}
		if fs.NArg() > 0 {
			dbPath = fs.Arg(0)
		}
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", dbPath, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		res, err := st.RollbackRevision(*rev, *author)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error en rollback: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)

	case "render":
		dbPath, flagArgs := splitPositionalTarget(args, "passport.db")
		fs := flag.NewFlagSet("render", flag.ContinueOnError)
		profile := fs.String("profile", "full", "Perfil a renderizar (core-public, full)")
		outPath := fs.String("out", "", "Archivo de salida opcional (.md)")
		if err := fs.Parse(flagArgs); err != nil {
			os.Exit(2)
		}
		if fs.NArg() > 0 {
			dbPath = fs.Arg(0)
		}
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error abriendo SQLite (%s): %v\n", dbPath, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		doc, err := store.RenderUnifiedMarkdown(st, *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error renderizando pasaporte: %v\n", err)
			os.Exit(1)
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, []byte(doc), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "Error escribiendo %s: %v\n", *outPath, err)
				os.Exit(1)
			}
			fmt.Println(formatMsg("✅", fmt.Sprintf("Documento maestro guardado en %s", *outPath)))
			return
		}
		fmt.Print(doc)
	}
}
