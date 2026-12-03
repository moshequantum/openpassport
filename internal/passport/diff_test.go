package passport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiffPassportDetectsCleanModifiedMissingAndUntracked(t *testing.T) {
	workDir := t.TempDir()
	if err := InitPassport(workDir, "Diff Test", "Moshe"); err != nil {
		t.Fatalf("InitPassport failed: %v", err)
	}
	if _, err := BuildPassport(workDir, BuildOptions{
		Name:       "Diff Test",
		Originator: "Moshe",
		AsOf:       "2026-12-03",
	}); err != nil {
		t.Fatalf("BuildPassport failed: %v", err)
	}

	rep, err := DiffPassport(workDir)
	if err != nil {
		t.Fatalf("DiffPassport failed: %v", err)
	}
	if !rep.Clean || len(rep.Changes) != 0 {
		t.Fatalf("expected clean diff right after build, got: %+v", rep)
	}

	// Modify 01-IDENTITY.md, delete 02-DOCTRINE.md, add untracked 99-EXTRA.md
	if err := os.WriteFile(filepath.Join(workDir, "01-IDENTITY.md"), []byte("# Modified\n"), 0o644); err != nil {
		t.Fatalf("modify failed: %v", err)
	}
	if err := os.Remove(filepath.Join(workDir, "02-DOCTRINE.md")); err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "99-EXTRA.md"), []byte("# Extra\n"), 0o644); err != nil {
		t.Fatalf("extra failed: %v", err)
	}

	rep2, err := DiffPassport(workDir)
	if err != nil {
		t.Fatalf("DiffPassport after edits failed: %v", err)
	}
	if rep2.Clean {
		t.Fatalf("expected dirty diff")
	}
	statusByPath := make(map[string]string)
	for _, c := range rep2.Changes {
		statusByPath[c.Path] = c.Status
	}
	if statusByPath["01-IDENTITY.md"] != "modified" {
		t.Fatalf("expected modified for 01-IDENTITY.md, got %q", statusByPath["01-IDENTITY.md"])
	}
	if statusByPath["02-DOCTRINE.md"] != "missing" {
		t.Fatalf("expected missing for 02-DOCTRINE.md, got %q", statusByPath["02-DOCTRINE.md"])
	}
	if statusByPath["99-EXTRA.md"] != "untracked" {
		t.Fatalf("expected untracked for 99-EXTRA.md, got %q", statusByPath["99-EXTRA.md"])
	}
}
