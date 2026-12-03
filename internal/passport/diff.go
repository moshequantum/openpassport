package passport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiffEntry describes a single file's drift between disk and manifest.json.
type DiffEntry struct {
	Path         string `json:"path"`
	Status       string `json:"status"` // modified, missing, untracked, crlf
	ManifestHash string `json:"manifestHash,omitempty"`
	DiskHash     string `json:"diskHash,omitempty"`
}

// DiffReport summarizes all differences between a passport directory and its manifest.json.
type DiffReport struct {
	Dir     string      `json:"dir"`
	Clean   bool        `json:"clean"`
	Changes []DiffEntry `json:"changes"`
}

// DiffPassport compares the current files on disk in dir against manifest.json.
func DiffPassport(dir string) (*DiffReport, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving passport dir: %w", err)
	}

	manifestPath := filepath.Join(absDir, "manifest.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}

	var m PassportManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest.json: %w", err)
	}

	report := &DiffReport{
		Dir:     absDir,
		Changes: []DiffEntry{},
	}

	manifestFiles := make(map[string]string, len(m.Files))
	for _, f := range m.Files {
		if f.Path == "manifest.json" {
			continue
		}
		manifestFiles[f.Path] = strings.ToLower(f.Sha256)

		safePath, sErr := SafeJoin(absDir, f.Path)
		if sErr != nil {
			report.Changes = append(report.Changes, DiffEntry{
				Path:         f.Path,
				Status:       "unsafe",
				ManifestHash: f.Sha256,
			})
			continue
		}

		data, rErr := os.ReadFile(safePath)
		if rErr != nil {
			report.Changes = append(report.Changes, DiffEntry{
				Path:         f.Path,
				Status:       "missing",
				ManifestHash: f.Sha256,
			})
			continue
		}

		diskHash := Sha256Bytes(data)
		if diskHash != strings.ToLower(f.Sha256) {
			status := "modified"
			if IsTextFile(f.Path) && HasCRLF(data) {
				status = "crlf"
			}
			report.Changes = append(report.Changes, DiffEntry{
				Path:         f.Path,
				Status:       status,
				ManifestHash: f.Sha256,
				DiskHash:     diskHash,
			})
		}
	}

	// Detect untracked canonical markdown files on disk not yet in manifest.json
	entries, err := os.ReadDir(absDir)
	if err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if name == "manifest.json" || name == "generation.receipt.json" || name == ".gitattributes" {
				continue
			}
			if !strings.HasSuffix(name, ".md") {
				continue
			}
			if _, ok := manifestFiles[name]; !ok {
				data, rErr := os.ReadFile(filepath.Join(absDir, name))
				diskHash := ""
				if rErr == nil {
					diskHash = Sha256Bytes(data)
				}
				report.Changes = append(report.Changes, DiffEntry{
					Path:     name,
					Status:   "untracked",
					DiskHash: diskHash,
				})
			}
		}
	}

	sort.Slice(report.Changes, func(i, j int) bool {
		return report.Changes[i].Path < report.Changes[j].Path
	})
	report.Clean = len(report.Changes) == 0
	return report, nil
}
