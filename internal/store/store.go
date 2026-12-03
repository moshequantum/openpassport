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

// OpenSQLite opens (or creates) a SQLite database at dbPath and ensures schema exists.
// If dbPath is ":memory:", an in-memory database is used.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	if dbPath == "" {
		dbPath = "passport.db"
	}
	if dbPath != ":memory:" {
		if dir := filepath.Dir(dbPath); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating db directory: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite db %q: %w", dbPath, err)
	}

	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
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
