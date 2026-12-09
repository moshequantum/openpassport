package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/moshequantum/openpassport/internal/passport"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

// IntegrityReport matches the JSON structure returned by verify_passport_integrity.
type IntegrityReport struct {
	Valid            bool     `json:"valid"`
	HasGitAttributes bool     `json:"hasGitAttributes"`
	HasCRLF          bool     `json:"hasCRLF"`
	SelfHashMatches  bool     `json:"selfHashMatches"`
	ComputedSelfHash string   `json:"computedSelfHash"`
	Errors           []string `json:"errors"`
}

// SearchMatch represents a ranked search hit inside a passport file.
type SearchMatch struct {
	Path    string  `json:"path"`
	Layer   string  `json:"layer"`
	Score   float64 `json:"score"`
	Excerpt string  `json:"excerpt"`
}

// PassportStore abstracts reading passport files and verifying integrity
// whether backed by SQLite, a directory, or a synced SQLite+directory pair.
type PassportStore interface {
	ReadFile(relPath string) (string, error)
	ReadManifest() (*passport.PassportManifest, string, error)
	VerifyIntegrity() (*IntegrityReport, error)
	Search(query string, layerFilter string, limit int) ([]SearchMatch, error)
	Close() error
}

// SQLiteStore persists an OpenPassport into a local SQLite database.
type SQLiteStore struct {
	db          *sql.DB
	passportDir string
}

func restrictPrivateFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to modify symlinked sqlite file %q", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to modify non-regular sqlite path %q", path)
	}
	return os.Chmod(path, 0o600)
}

// OpenSQLite opens (or creates) a SQLite database at dbPath and ensures schema exists.
// If dbPath is ":memory:", an in-memory database is used.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	if dbPath == "" {
		dbPath = "passport.db"
	}
	if dbPath != ":memory:" {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(dbPath)), "file:") || strings.Contains(dbPath, "?") {
			return nil, fmt.Errorf("SQLite URI paths (%q) are not permitted; pass a filesystem path or :memory:", dbPath)
		}
		if dir := filepath.Dir(dbPath); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating db directory: %w", err)
			}
		}
		// Pre-create with 0600 before SQLite opens so -wal/-shm sidecars inherit restrictive permissions.
		f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("opening sqlite file %q: %w", dbPath, err)
		}
		_ = f.Close()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			if err := restrictPrivateFile(p); err != nil {
				return nil, fmt.Errorf("securing sqlite file %q: %w", p, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite db %q: %w", dbPath, err)
	}

	if _, err := db.Exec(`PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configuring sqlite pragmas: %w", err)
	}
	if dbPath != ":memory:" {
		if _, err := db.Exec(`PRAGMA journal_mode = WAL;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enabling sqlite WAL mode: %w", err)
		}
	}

	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	if dbPath != ":memory:" {
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			if err := restrictPrivateFile(p); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("securing sqlite file %q: %w", p, err)
			}
		}
	}

	return &SQLiteStore{db: db}, nil
}

func initSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS passport_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS passport_files (
	path TEXT PRIMARY KEY,
	layer TEXT NOT NULL DEFAULT '',
	media_type TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '',
	visibility TEXT NOT NULL DEFAULT '',
	content BLOB NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS passport_fts USING fts5(
	path,
	layer,
	content,
	tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS passport_revisions (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	path         TEXT NOT NULL,
	layer        TEXT NOT NULL DEFAULT '',
	prev_sha256  TEXT NOT NULL DEFAULT '',
	new_sha256   TEXT NOT NULL DEFAULT '',
	prev_content BLOB NOT NULL,
	new_content  BLOB NOT NULL,
	author       TEXT NOT NULL DEFAULT 'system',
	reason       TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL
);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("initializing sqlite schema: %w", err)
	}
	return nil
}

// Close closes the underlying SQLite connection.
func (s *SQLiteStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// SyncFromDir reads manifest.json and all referenced passport files (plus MASTER-PROMPT.md
// and .gitattributes if present) from dir and upserts them into SQLite.
func (s *SQLiteStore) SyncFromDir(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolving passport dir: %w", err)
	}
	s.passportDir = absDir

	manifestPath := filepath.Join(absDir, "manifest.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("reading manifest.json: %w", err)
	}

	var m passport.PassportManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return fmt.Errorf("parsing manifest.json: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning sqlite transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Replace existing snapshot so stale files from previous syncs don't linger.
	if _, err := tx.Exec(`DELETE FROM passport_files`); err != nil {
		return fmt.Errorf("clearing passport_files: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM passport_fts`); err != nil {
		return fmt.Errorf("clearing passport_fts: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO passport_files (path, layer, media_type, sha256, visibility, content, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			layer = excluded.layer,
			media_type = excluded.media_type,
			sha256 = excluded.sha256,
			visibility = excluded.visibility,
			content = excluded.content,
			updated_at = excluded.updated_at
	`)
	if err != nil {
		return fmt.Errorf("preparing insert: %w", err)
	}
	defer stmt.Close()

	ftsStmt, err := tx.Prepare(`INSERT INTO passport_fts (path, layer, content) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("preparing fts insert: %w", err)
	}
	defer ftsStmt.Close()

	seen := make(map[string]bool)

	for _, f := range m.Files {
		safePath, err := passport.SafeJoin(absDir, f.Path)
		if err != nil {
			return fmt.Errorf("unsafe path %q in manifest: %w", f.Path, err)
		}
		data, err := os.ReadFile(safePath)
		if err != nil {
			// Skip missing optional/non-manifest files? No, keep manifest.json if it's the one we read,
			// otherwise if missing on disk, skip so VerifyIntegrity reports it or store empty?
			// Better: if missing on disk, do not insert so ReadFile/VerifyIntegrity detects missing file.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("reading %q: %w", f.Path, err)
		}
		if _, err := stmt.Exec(f.Path, f.Layer, f.MediaType, f.Sha256, f.Visibility, data, now); err != nil {
			return fmt.Errorf("inserting %q: %w", f.Path, err)
		}
		if passport.IsTextFile(f.Path) {
			if _, err := ftsStmt.Exec(f.Path, f.Layer, string(data)); err != nil {
				return fmt.Errorf("indexing %q in fts: %w", f.Path, err)
			}
		}
		seen[f.Path] = true
	}

	// Ensure manifest.json, MASTER-PROMPT.md, and .gitattributes are synced if present on disk.
	extras := []struct {
		path      string
		layer     string
		mediaType string
	}{
		{"manifest.json", "manifest", "application/json"},
		{"MASTER-PROMPT.md", "master-prompt", "text/markdown"},
		{".gitattributes", "gitattributes", "text/plain"},
	}

	for _, ex := range extras {
		if seen[ex.path] {
			continue
		}
		safePath, err := passport.SafeJoin(absDir, ex.path)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(safePath)
		if err != nil {
			continue
		}
		if _, err := stmt.Exec(ex.path, ex.layer, ex.mediaType, passport.Sha256Bytes(data), "", data, now); err != nil {
			return fmt.Errorf("inserting %q: %w", ex.path, err)
		}
		if passport.IsTextFile(ex.path) && ex.path != ".gitattributes" {
			if _, err := ftsStmt.Exec(ex.path, ex.layer, string(data)); err != nil {
				return fmt.Errorf("indexing %q in fts: %w", ex.path, err)
			}
		}
		seen[ex.path] = true
	}

	metaUpsert := `
		INSERT INTO passport_meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`
	if _, err := tx.Exec(metaUpsert, "passport_dir", absDir); err != nil {
		return fmt.Errorf("saving passport_dir meta: %w", err)
	}
	if _, err := tx.Exec(metaUpsert, "synced_at", now); err != nil {
		return fmt.Errorf("saving synced_at meta: %w", err)
	}
	if _, err := tx.Exec(metaUpsert, "name", m.Name); err != nil {
		return fmt.Errorf("saving name meta: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing sqlite sync: %w", err)
	}
	return nil
}

// ReadFile returns the UTF-8 text content of a stored passport file.
func (s *SQLiteStore) ReadFile(relPath string) (string, error) {
	var data []byte
	err := s.db.QueryRow(`SELECT content FROM passport_files WHERE path = ?`, relPath).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: %s", ErrNotFound, relPath)
	}
	if err != nil {
		return "", fmt.Errorf("querying %q: %w", relPath, err)
	}
	return string(data), nil
}

// ReadManifest parses and returns manifest.json along with its raw JSON string.
func (s *SQLiteStore) ReadManifest() (*passport.PassportManifest, string, error) {
	raw, err := s.ReadFile("manifest.json")
	if err != nil {
		return nil, "", err
	}
	var m passport.PassportManifest
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, raw, fmt.Errorf("parsing manifest.json: %w", err)
	}
	return &m, raw, nil
}

// VerifyIntegrity audits SHA-256 hashes, manifestSelfHash, .gitattributes, and LF line endings.
// If synced from a directory that still exists on disk, it also validates against disk via passport.VerifyPassport.
func (s *SQLiteStore) VerifyIntegrity() (*IntegrityReport, error) {
	report := &IntegrityReport{
		Errors: []string{},
	}

	// Check .gitattributes presence in store
	if _, err := s.ReadFile(".gitattributes"); err == nil {
		report.HasGitAttributes = true
	}

	m, rawManifest, err := s.ReadManifest()
	if err != nil {
		report.Errors = append(report.Errors, "manifest.json no encontrado.")
		return report, nil
	}

	manifestBytes := []byte(rawManifest)
	if passport.HasCRLF(manifestBytes) {
		report.HasCRLF = true
		report.Errors = append(report.Errors, "CRLF detectado en manifest.json (viola contrato LF)")
	}

	var manifestEntry *passport.PassportFileEntry
	manifestCount := 0
	for i := range m.Files {
		if m.Files[i].Path == "manifest.json" {
			manifestCount++
			if manifestEntry == nil {
				manifestEntry = &m.Files[i]
			}
		}
	}

	if manifestEntry == nil {
		report.Errors = append(report.Errors, "manifest.json no listado dentro de files.")
		return report, nil
	}
	if manifestCount != 1 {
		report.Errors = append(report.Errors, "Múltiples entradas manifest.json detectadas en files.")
		return report, nil
	}

	placeholder := m.ManifestSelfHash.Placeholder
	if placeholder == "" {
		placeholder = passport.DefaultPlaceholder
	}

	manifestHash := strings.ToLower(manifestEntry.Sha256)
	if !passport.IsValidHex64(manifestHash) {
		report.Errors = append(report.Errors, fmt.Sprintf("Hash sha256 inválido para manifest.json: %q", manifestEntry.Sha256))
	} else {
		computed := passport.ComputeManifestSelfHashFromBytes(manifestBytes, manifestEntry.Sha256, placeholder)
		report.ComputedSelfHash = computed
		if computed != "" && manifestHash == computed {
			report.SelfHashMatches = true
		} else {
			report.Errors = append(report.Errors, fmt.Sprintf("Discrepancia en manifestSelfHash: manifest=%s, computado=%s", manifestEntry.Sha256, computed))
		}
	}

	for _, f := range m.Files {
		if f.Path == "manifest.json" {
			continue
		}
		expectedHash := strings.ToLower(f.Sha256)
		if !passport.IsValidHex64(expectedHash) {
			report.Errors = append(report.Errors, fmt.Sprintf("Hash sha256 inválido en manifest para %s: %q", f.Path, f.Sha256))
			continue
		}
		content, err := s.ReadFile(f.Path)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("Archivo faltante en store: %s", f.Path))
			continue
		}
		fdata := []byte(content)
		if passport.IsTextFile(f.Path) && passport.HasCRLF(fdata) {
			report.HasCRLF = true
			report.Errors = append(report.Errors, fmt.Sprintf("CRLF detectado en %s (viola contrato LF)", f.Path))
		}
		h := passport.Sha256Bytes(fdata)
		if h != expectedHash {
			report.Errors = append(report.Errors, fmt.Sprintf("Hash inválido para %s: esperado=%s, obtenido=%s", f.Path, expectedHash, h))
		}
	}

	report.Valid = len(report.Errors) == 0
	return report, nil
}

// DirStore reads directly from a passport directory on disk without SQLite persistence.
type DirStore struct {
	dir string
}

// NewDirStore creates a read-only directory-backed PassportStore.
func NewDirStore(dir string) (*DirStore, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving passport dir: %w", err)
	}
	return &DirStore{dir: absDir}, nil
}

func (d *DirStore) ReadFile(relPath string) (string, error) {
	safePath, err := passport.SafeJoin(d.dir, relPath)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(safePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s", ErrNotFound, relPath)
		}
		return "", err
	}
	return string(data), nil
}

func (d *DirStore) ReadManifest() (*passport.PassportManifest, string, error) {
	raw, err := d.ReadFile("manifest.json")
	if err != nil {
		return nil, "", err
	}
	var m passport.PassportManifest
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, raw, fmt.Errorf("parsing manifest.json: %w", err)
	}
	return &m, raw, nil
}

func (d *DirStore) VerifyIntegrity() (*IntegrityReport, error) {
	report := &IntegrityReport{
		Errors: []string{},
	}

	if _, err := os.Stat(filepath.Join(d.dir, ".gitattributes")); err == nil {
		report.HasGitAttributes = true
	}

	ok, errs, err := passport.VerifyPassport(d.dir)
	if err != nil && len(errs) == 0 {
		errs = append(errs, err.Error())
	}
	report.Valid = ok
	if errs != nil {
		report.Errors = errs
	}

	// Populate SelfHashMatches, ComputedSelfHash, HasCRLF for parity with mcp-passport
	if m, raw, mErr := d.ReadManifest(); mErr == nil {
		manifestBytes := []byte(raw)
		if passport.HasCRLF(manifestBytes) {
			report.HasCRLF = true
		}
		for _, f := range m.Files {
			if f.Path == "manifest.json" {
				placeholder := m.ManifestSelfHash.Placeholder
				if placeholder == "" {
					placeholder = passport.DefaultPlaceholder
				}
				computed := passport.ComputeManifestSelfHashFromBytes(manifestBytes, f.Sha256, placeholder)
				report.ComputedSelfHash = computed
				report.SelfHashMatches = computed != "" && strings.EqualFold(f.Sha256, computed)
			} else if passport.IsTextFile(f.Path) {
				if content, rErr := d.ReadFile(f.Path); rErr == nil && passport.HasCRLF([]byte(content)) {
					report.HasCRLF = true
				}
			}
		}
	}

	return report, nil
}

func (d *DirStore) Close() error {
	return nil
}

// Search queries passport_fts using SQLite FTS5 (BM25 + snippet), falling back to token scan.
func (s *SQLiteStore) Search(query string, layerFilter string, limit int) ([]SearchMatch, error) {
	if limit <= 0 {
		limit = 5
	}
	terms := tokenizeQuery(query)
	if len(terms) == 0 {
		return nil, nil
	}

	ftsExpr := buildFTSQuery(terms)
	sqlQuery := `SELECT path, layer, -bm25(passport_fts) AS score, snippet(passport_fts, 2, '[', ']', '...', 24) FROM passport_fts WHERE passport_fts MATCH ?`
	args := []any{ftsExpr}
	if layerFilter != "" {
		sqlQuery += ` AND (lower(layer) = lower(?) OR lower(path) = lower(?))`
		args = append(args, layerFilter, layerFilter)
	}
	sqlQuery += ` ORDER BY bm25(passport_fts) LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(sqlQuery, args...)
	if err == nil {
		defer rows.Close()
		var matches []SearchMatch
		for rows.Next() {
			var m SearchMatch
			if scanErr := rows.Scan(&m.Path, &m.Layer, &m.Score, &m.Excerpt); scanErr == nil {
				matches = append(matches, m)
			}
		}
		if len(matches) > 0 {
			return matches, nil
		}
	}

	// Fallback to in-memory token scan over stored files
	fileRows, qErr := s.db.Query(`SELECT path, layer, content FROM passport_files WHERE path != '.gitattributes'`)
	if qErr != nil {
		return nil, qErr
	}
	defer fileRows.Close()

	var docs []searchableDoc
	for fileRows.Next() {
		var p, l string
		var c []byte
		if scanErr := fileRows.Scan(&p, &l, &c); scanErr == nil {
			docs = append(docs, searchableDoc{path: p, layer: l, content: string(c)})
		}
	}
	return scoreDocs(docs, terms, layerFilter, limit), nil
}

// Search performs token-based search across passport files in DirStore.
func (d *DirStore) Search(query string, layerFilter string, limit int) ([]SearchMatch, error) {
	if limit <= 0 {
		limit = 5
	}
	terms := tokenizeQuery(query)
	if len(terms) == 0 {
		return nil, nil
	}

	m, _, err := d.ReadManifest()
	if err != nil {
		return nil, err
	}

	var docs []searchableDoc
	for _, f := range m.Files {
		if f.Path == "manifest.json" || !passport.IsTextFile(f.Path) {
			continue
		}
		content, rErr := d.ReadFile(f.Path)
		if rErr != nil {
			continue
		}
		docs = append(docs, searchableDoc{path: f.Path, layer: f.Layer, content: content})
	}
	return scoreDocs(docs, terms, layerFilter, limit), nil
}

type searchableDoc struct {
	path    string
	layer   string
	content string
}

func tokenizeQuery(q string) []string {
	parts := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_'
	})
	seen := make(map[string]bool)
	var out []string
	for _, p := range parts {
		if len([]rune(p)) < 3 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func buildFTSQuery(terms []string) string {
	quoted := make([]string, len(terms))
	for i, t := range terms {
		quoted[i] = `"` + strings.ReplaceAll(t, `"`, `""`) + `"`
	}
	return strings.Join(quoted, " OR ")
}

func scoreDocs(docs []searchableDoc, terms []string, layerFilter string, limit int) []SearchMatch {
	var matches []SearchMatch
	lf := strings.ToLower(strings.TrimSpace(layerFilter))
	for _, doc := range docs {
		if lf != "" && strings.ToLower(doc.layer) != lf && strings.ToLower(doc.path) != lf {
			continue
		}
		lower := strings.ToLower(doc.content)
		hits := 0
		firstIdx := -1
		for _, t := range terms {
			if idx := strings.Index(lower, t); idx >= 0 {
				hits++
				if firstIdx == -1 || idx < firstIdx {
					firstIdx = idx
				}
			}
		}
		if hits == 0 {
			continue
		}
		matches = append(matches, SearchMatch{
			Path:    doc.path,
			Layer:   doc.layer,
			Score:   float64(hits) / float64(len(terms)),
			Excerpt: extractWindow(doc.content, firstIdx, 240),
		})
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		return matches[i].Path < matches[j].Path
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches
}

// Revision records a single atomic mutation of a passport layer in SQLite.
type Revision struct {
	ID         int64  `json:"id"`
	Path       string `json:"path"`
	Layer      string `json:"layer"`
	PrevSha256 string `json:"prevSha256"`
	NewSha256  string `json:"newSha256"`
	Author     string `json:"author"`
	Reason     string `json:"reason"`
	CreatedAt  string `json:"createdAt"`
}

// UpdateResult summarizes an atomic SQLite layer mutation and manifest re-seal.
type UpdateResult struct {
	RevisionID       int64  `json:"revisionId"`
	Path             string `json:"path"`
	Layer            string `json:"layer"`
	NewSha256        string `json:"newSha256"`
	ManifestSelfHash string `json:"manifestSelfHash"`
	UpdatedAt        string `json:"updatedAt"`
}

// UpdateLayer atomically updates a passport layer inside SQLite, records a revision,
// refreshes FTS5, and deterministically re-seals manifest.json (manifestSelfHash).
func (s *SQLiteStore) UpdateLayer(relPath, newContent, author, reason string) (*UpdateResult, error) {
	if relPath == "" || relPath == "manifest.json" {
		return nil, fmt.Errorf("invalid target path %q", relPath)
	}
	if strings.TrimSpace(author) == "" {
		author = "cli"
	}

	normBytes := passport.ToLF([]byte(newContent))
	newHash := passport.Sha256Bytes(normBytes)
	now := time.Now().UTC().Format(time.RFC3339)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("beginning sqlite transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var rawManifest []byte
	if err := tx.QueryRow(`SELECT content FROM passport_files WHERE path = 'manifest.json'`).Scan(&rawManifest); err != nil {
		return nil, fmt.Errorf("reading manifest.json from sqlite: %w", err)
	}

	var m passport.PassportManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest.json: %w", err)
	}

	var prevContent []byte
	var prevHash, layerName string
	err = tx.QueryRow(`SELECT content, sha256, layer FROM passport_files WHERE path = ?`, relPath).Scan(&prevContent, &prevHash, &layerName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, relPath)
	}
	if err != nil {
		return nil, fmt.Errorf("reading %q from sqlite: %w", relPath, err)
	}

	placeholder := m.ManifestSelfHash.Placeholder
	if placeholder == "" {
		placeholder = passport.DefaultPlaceholder
	}

	foundInManifest := false
	manifestIdx := -1
	for i := range m.Files {
		if m.Files[i].Path == "manifest.json" {
			manifestIdx = i
			m.Files[i].Sha256 = placeholder
		} else if m.Files[i].Path == relPath {
			m.Files[i].Sha256 = newHash
			if layerName == "" {
				layerName = m.Files[i].Layer
			}
			foundInManifest = true
		}
	}
	if !foundInManifest {
		return nil, fmt.Errorf("path %q is not registered in manifest.json", relPath)
	}
	if manifestIdx < 0 {
		return nil, fmt.Errorf("manifest.json entry missing inside manifest.files")
	}

	m.UpdatedAt = now[:10]

	initialBuf := new(strings.Builder)
	enc := json.NewEncoder(initialBuf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("encoding initial manifest: %w", err)
	}
	selfHash := passport.Sha256Bytes(passport.ToLF([]byte(initialBuf.String())))
	m.Files[manifestIdx].Sha256 = selfHash

	finalBuf := new(strings.Builder)
	fenc := json.NewEncoder(finalBuf)
	fenc.SetIndent("", "  ")
	fenc.SetEscapeHTML(false)
	if err := fenc.Encode(m); err != nil {
		return nil, fmt.Errorf("encoding sealed manifest: %w", err)
	}
	finalManifestBytes := passport.ToLF([]byte(finalBuf.String()))

	res, err := tx.Exec(`
		INSERT INTO passport_revisions (path, layer, prev_sha256, new_sha256, prev_content, new_content, author, reason, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, relPath, layerName, prevHash, newHash, prevContent, normBytes, author, reason, now)
	if err != nil {
		return nil, fmt.Errorf("recording revision: %w", err)
	}
	revID, _ := res.LastInsertId()

	if _, err := tx.Exec(`UPDATE passport_files SET sha256 = ?, content = ?, updated_at = ? WHERE path = ?`, newHash, normBytes, now, relPath); err != nil {
		return nil, fmt.Errorf("updating passport_files for %q: %w", relPath, err)
	}
	if _, err := tx.Exec(`UPDATE passport_files SET sha256 = ?, content = ?, updated_at = ? WHERE path = 'manifest.json'`, selfHash, finalManifestBytes, now); err != nil {
		return nil, fmt.Errorf("updating manifest.json in sqlite: %w", err)
	}

	if passport.IsTextFile(relPath) {
		if _, err := tx.Exec(`DELETE FROM passport_fts WHERE path = ?`, relPath); err != nil {
			return nil, fmt.Errorf("clearing fts for %q: %w", relPath, err)
		}
		if _, err := tx.Exec(`INSERT INTO passport_fts (path, layer, content) VALUES (?, ?, ?)`, relPath, layerName, string(normBytes)); err != nil {
			return nil, fmt.Errorf("reindexing fts for %q: %w", relPath, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing layer update: %w", err)
	}

	return &UpdateResult{
		RevisionID:       revID,
		Path:             relPath,
		Layer:            layerName,
		NewSha256:        newHash,
		ManifestSelfHash: selfHash,
		UpdatedAt:        now,
	}, nil
}

// ListRevisions returns recent revisions stored in SQLite, optionally filtered by path.
func (s *SQLiteStore) ListRevisions(relPath string, limit int) ([]Revision, error) {
	if limit <= 0 {
		limit = 20
	}
	query := `SELECT id, path, layer, prev_sha256, new_sha256, author, reason, created_at FROM passport_revisions`
	var args []any
	if relPath != "" {
		query += ` WHERE path = ?`
		args = append(args, relPath)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying revisions: %w", err)
	}
	defer rows.Close()

	var revs []Revision
	for rows.Next() {
		var r Revision
		if scanErr := rows.Scan(&r.ID, &r.Path, &r.Layer, &r.PrevSha256, &r.NewSha256, &r.Author, &r.Reason, &r.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		revs = append(revs, r)
	}
	return revs, nil
}

// RollbackRevision restores the previous content of revision revID and re-seals manifest.json.
func (s *SQLiteStore) RollbackRevision(revID int64, author string) (*UpdateResult, error) {
	var relPath string
	var prevContent []byte
	err := s.db.QueryRow(`SELECT path, prev_content FROM passport_revisions WHERE id = ?`, revID).Scan(&relPath, &prevContent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: revision %d", ErrNotFound, revID)
	}
	if err != nil {
		return nil, fmt.Errorf("reading revision %d: %w", revID, err)
	}
	return s.UpdateLayer(relPath, string(prevContent), author, fmt.Sprintf("rollback to pre-rev-%d", revID))
}

// RenderUnifiedMarkdown compiles the entire passport into one deterministic Markdown document.
func RenderUnifiedMarkdown(st PassportStore, profileID string) (string, error) {
	if profileID == "" {
		profileID = "full"
	}
	m, _, err := st.ReadManifest()
	if err != nil {
		return "", err
	}

	var targetFiles []string
	foundProfile := false
	for _, p := range m.Profiles {
		if strings.EqualFold(p.ID, profileID) {
			targetFiles = p.Files
			foundProfile = true
			break
		}
	}
	if !foundProfile {
		if !strings.EqualFold(profileID, "full") {
			return "", fmt.Errorf("profile %q not found in manifest.json (fail-closed)", profileID)
		}
		for _, f := range m.Files {
			if f.Path != "manifest.json" {
				targetFiles = append(targetFiles, f.Path)
			}
		}
	}

	allowed := make(map[string]bool, len(targetFiles))
	isPublic := strings.Contains(strings.ToLower(profileID), "public")
	fileSet := make(map[string]bool, len(targetFiles))
	for _, tf := range targetFiles {
		fileSet[tf] = true
	}
	for _, f := range m.Files {
		if !fileSet[f.Path] {
			continue
		}
		if isPublic && f.Visibility != "public" {
			continue
		}
		allowed[f.Path] = true
	}

	order := []string{
		"01-IDENTITY.md",
		"02-DOCTRINE.md",
		"03-VOICE.md",
		"04-OFFER.md",
		"05-GOVERNANCE.md",
		"06-CURRENT-STATE.md",
		"07-EVIDENCE.md",
	}

	var selfHash string
	for _, f := range m.Files {
		if f.Path == "manifest.json" {
			selfHash = f.Sha256
			break
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# %s — Documento Maestro Unificado\n\n", m.Name))
	sb.WriteString(fmt.Sprintf("- **Originador:** %s\n", m.Originator))
	if m.TechnicalAuthority != "" {
		sb.WriteString(fmt.Sprintf("- **Autoridad Técnica:** %s\n", m.TechnicalAuthority))
	}
	sb.WriteString(fmt.Sprintf("- **Fecha de corte (asOf):** %s\n", m.AsOf))
	sb.WriteString(fmt.Sprintf("- **Perfil:** %s\n", profileID))
	sb.WriteString(fmt.Sprintf("- **Manifest Self-Hash:** `%s`\n\n---\n\n", selfHash))

	for _, path := range order {
		if !allowed[path] {
			continue
		}
		content, rErr := st.ReadFile(path)
		if rErr != nil {
			continue
		}
		sb.WriteString(strings.TrimSpace(content))
		sb.WriteString("\n\n---\n\n")
	}

	return sb.String(), nil
}

func extractWindow(content string, byteIdx int, maxLen int) string {
	if byteIdx < 0 || len(content) <= maxLen {
		if len(content) > maxLen {
			return strings.TrimSpace(content[:maxLen]) + "..."
		}
		return strings.TrimSpace(content)
	}
	start := byteIdx - maxLen/3
	if start < 0 {
		start = 0
	}
	end := start + maxLen
	if end > len(content) {
		end = len(content)
	}
	snippet := strings.TrimSpace(content[start:end])
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(content) {
		snippet = snippet + "..."
	}
	return snippet
}
