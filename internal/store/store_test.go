package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moshequantum/openpassport/internal/passport"
)

func templateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "templates", "open-passport-template"))
	if err != nil {
		t.Fatalf("resolving template dir: %v", err)
	}
	return dir
}

func TestSQLiteRoundTripAndVerify(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "passport.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}

	tpl := templateDir(t)
	if err := st.SyncFromDir(tpl); err != nil {
		_ = st.Close()
		t.Fatalf("SyncFromDir failed: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open the persisted SQLite database without SyncFromDir
	reopened, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopening SQLite failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	manifest, raw, err := reopened.ReadManifest()
	if err != nil {
		t.Fatalf("ReadManifest failed: %v", err)
	}
	if manifest.Kind != "PASSPORT-CONTEXT" || raw == "" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	for _, name := range []string{
		"01-IDENTITY.md",
		"02-DOCTRINE.md",
		"03-VOICE.md",
		"04-OFFER.md",
		"05-GOVERNANCE.md",
		"06-CURRENT-STATE.md",
		"07-EVIDENCE.md",
		"MASTER-PROMPT.md",
	} {
		content, err := reopened.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%s) failed: %v", name, err)
		}
		if strings.TrimSpace(content) == "" {
			t.Fatalf("ReadFile(%s) returned empty content", name)
		}
	}

	report, err := reopened.VerifyIntegrity()
	if err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}
	if !report.Valid || !report.SelfHashMatches || report.HasCRLF || !report.HasGitAttributes {
		t.Fatalf("expected valid integrity report, got: %+v", report)
	}
}

func TestSQLiteTamperedDetectsMismatch(t *testing.T) {
	workDir := t.TempDir()
	if err := passport.InitPassport(workDir, "Test Passport", "Moshe"); err != nil {
		t.Fatalf("InitPassport failed: %v", err)
	}
	if _, err := passport.BuildPassport(workDir, passport.BuildOptions{
		Name:       "Test Passport",
		Originator: "Moshe",
		AsOf:       "2026-12-03",
	}); err != nil {
		t.Fatalf("BuildPassport failed: %v", err)
	}

	// Tamper with 01-IDENTITY.md after build
	if err := os.WriteFile(filepath.Join(workDir, "01-IDENTITY.md"), []byte("# TAMPERED\n"), 0o644); err != nil {
		t.Fatalf("tampering file: %v", err)
	}

	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.SyncFromDir(workDir); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}

	report, err := st.VerifyIntegrity()
	if err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}
	if report.Valid {
		t.Fatalf("expected VerifyIntegrity to fail on tampered file, got valid=true")
	}
	if len(report.Errors) == 0 {
		t.Fatalf("expected non-empty errors for tampered file")
	}
}

func TestDirStoreReadsAndVerifies(t *testing.T) {
	ds, err := NewDirStore(templateDir(t))
	if err != nil {
		t.Fatalf("NewDirStore failed: %v", err)
	}
	defer func() { _ = ds.Close() }()

	content, err := ds.ReadFile("01-IDENTITY.md")
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !strings.Contains(content, "01-IDENTITY.md") {
		t.Fatalf("expected 01-IDENTITY.md content, got: %q", content[:min(80, len(content))])
	}

	report, err := ds.VerifyIntegrity()
	if err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}
	if !report.Valid || !report.SelfHashMatches {
		t.Fatalf("expected valid DirStore integrity report, got: %+v", report)
	}
}

func TestSQLiteAndDirStoreSearch(t *testing.T) {
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SyncFromDir(templateDir(t)); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}

	sqlMatches, err := st.Search("OpenPassport", "", 5)
	if err != nil {
		t.Fatalf("SQLiteStore.Search failed: %v", err)
	}
	if len(sqlMatches) == 0 {
		t.Fatalf("expected FTS5 search matches in SQLiteStore")
	}

	ds, err := NewDirStore(templateDir(t))
	if err != nil {
		t.Fatalf("NewDirStore failed: %v", err)
	}
	defer func() { _ = ds.Close() }()

	dirMatches, err := ds.Search("OpenPassport", "", 5)
	if err != nil {
		t.Fatalf("DirStore.Search failed: %v", err)
	}
	if len(dirMatches) == 0 {
		t.Fatalf("expected search matches in DirStore")
	}
}

func TestSQLiteTransactionalUpdateRollbackAndRender(t *testing.T) {
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SyncFromDir(templateDir(t)); err != nil {
		t.Fatalf("SyncFromDir failed: %v", err)
	}

	origIdentity, err := st.ReadFile("01-IDENTITY.md")
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	// Update 01-IDENTITY.md atomically with CRLF input (should normalize to LF and re-seal)
	res, err := st.UpdateLayer("01-IDENTITY.md", "# Updated Identity\r\nNew deterministic truth.\r\n", "moshe", "v1.3 test")
	if err != nil {
		t.Fatalf("UpdateLayer failed: %v", err)
	}
	if res.RevisionID <= 0 || res.ManifestSelfHash == "" {
		t.Fatalf("unexpected UpdateResult: %+v", res)
	}

	rep, err := st.VerifyIntegrity()
	if err != nil || !rep.Valid || !rep.SelfHashMatches || rep.HasCRLF {
		t.Fatalf("expected valid re-sealed integrity after UpdateLayer, got: %+v (err=%v)", rep, err)
	}

	// FTS5 should find the new content
	hits, err := st.Search("deterministic", "identity", 5)
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected FTS5 to reflect updated content, got hits=%v err=%v", hits, err)
	}

	// Render unified document
	doc, err := RenderUnifiedMarkdown(st, "full")
	if err != nil || !strings.Contains(doc, "New deterministic truth.") {
		t.Fatalf("expected rendered document to include updated identity, err=%v", err)
	}

	// Unknown profile should fail closed
	if _, err := RenderUnifiedMarkdown(st, "nonexistent-profile"); err == nil {
		t.Fatalf("expected RenderUnifiedMarkdown to fail closed on unknown profile")
	}

	// Rollback to pre-rev-1
	if _, err := st.RollbackRevision(res.RevisionID, "moshe"); err != nil {
		t.Fatalf("RollbackRevision failed: %v", err)
	}
	restored, err := st.ReadFile("01-IDENTITY.md")
	if err != nil || restored != origIdentity {
		t.Fatalf("expected rollback to restore original identity")
	}
	revs, err := st.ListRevisions("01-IDENTITY.md", 10)
	if err != nil || len(revs) != 2 {
		t.Fatalf("expected 2 revisions in history, got %d (err=%v)", len(revs), err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
