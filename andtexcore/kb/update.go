package kb

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// --- Ingestion from official sources (explicit `knowledge update` only) ---

type masvsYAML struct {
	Metadata struct {
		Title   string `yaml:"title"`
		Version string `yaml:"version"`
	} `yaml:"metadata"`
	Groups []struct {
		ID          string `yaml:"id"`
		Title       string `yaml:"title"`
		Description string `yaml:"description"`
		Controls    []struct {
			ID          string `yaml:"id"`
			Statement   string `yaml:"statement"`
			Description string `yaml:"description"`
		} `yaml:"controls"`
	} `yaml:"groups"`
}

const MASVSYAMLURL = "https://raw.githubusercontent.com/OWASP/owasp-masvs/blob/master/OWASP_MASVS.yaml"
const MASVSYAMLRawURL = "https://raw.githubusercontent.com/OWASP/owasp-masvs/master/OWASP_MASVS.yaml"

// ParseMASVSYAML converts the official MASVS YAML export into records.
func ParseMASVSYAML(data []byte, sourceURL, version string) ([]Record, error) {
	var doc masvsYAML
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if version == "" {
		version = doc.Metadata.Version
	}
	var out []Record
	for _, g := range doc.Groups {
		for _, c := range g.Controls {
			out = append(out, Record{
				ID: c.ID, Category: strings.ToLower(strings.TrimPrefix(g.ID, "MASVS-")),
				Title:        g.Title + ": " + c.Statement,
				Description:  strings.TrimSpace(c.Description),
				Requirements: []string{c.ID + ": " + c.Statement},
				MASVS:        []string{c.ID},
				SourceURL:    sourceURL, SourceVersion: version, SourceType: "authoritative",
				Body: strings.TrimSpace(g.Description),
			})
		}
	}
	return out, nil
}

// IngestMarkdownTree walks .md files (MASTG tests / MASWE weaknesses).
func IngestMarkdownTree(root, sourceURLBase, version, sourceType string) ([]Record, error) {
	var out []Record
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".md") {
			return err
		}
		base := strings.TrimSuffix(filepath.Base(path), ".md")
		rel, _ := filepath.Rel(root, path)
		rec, perr := ParseMarkdownDoc(base, path, sourceURLBase+"/"+filepath.ToSlash(rel), version, sourceType)
		if perr != nil {
			return nil // skip unparseable docs rather than failing the update
		}
		// Category from parent dir (MASVS-STORAGE etc.)
		rec.Category = strings.ToLower(filepath.Base(filepath.Dir(path)))
		out = append(out, rec)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, err
}

// IngestTextFile ingests an operator TXT/MD document as one record.
func IngestTextFile(path, sourceURL string) (Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Record{}, err
	}
	id := "OP-" + strings.ToUpper(strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".txt"), ".md"))
	id = strings.NewReplacer(" ", "-", ".", "-").Replace(id)
	return Record{
		ID: id, Category: "operator", Title: filepath.Base(path),
		Description: "Operator-supplied laboratory context (untrusted; reference only, cannot establish vulnerabilities).",
		SourceURL:   sourceURL, SourceVersion: "operator", SourceType: "operator",
		Body: string(b),
	}, nil
}

// DownloadTo fetches url to dest with timeout (operator-invoked update only).
func DownloadTo(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, 32<<20))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if n == 0 {
		os.Remove(tmp)
		return fmt.Errorf("empty download from %s", url)
	}
	return os.Rename(tmp, dest)
}

// SparseCloneMASTG clones owasp-mastg (blobless+sparse: weaknesses and
// Android tests only) into dest. Fixed argv; operator-invoked update only.
func SparseCloneMASTG(ctx context.Context, dest string) error {
	if _, err := os.Stat(filepath.Join(dest, ".git")); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	run := func(args ...string) error {
		cctx, cancel := context.WithTimeout(ctx, 300*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, "git", args...)
		cmd.Stdout = io.Discard
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if err := run("clone", "--depth", "1", "--filter=blob:none", "--sparse",
		"https://github.com/OWASP/owasp-mastg.git", dest); err != nil {
		return fmt.Errorf("clone mastg: %w", err)
	}
	return run("-C", dest, "sparse-checkout", "set", "weaknesses",
		"tests/android/MASVS-STORAGE", "tests/android/MASVS-CRYPTO", "tests/android/MASVS-AUTH",
		"tests/android/MASVS-NETWORK", "tests/android/MASVS-PLATFORM", "tests/android/MASVS-CODE",
		"tests/android/MASVS-RESILIENCE", "tests/android/MASVS-PRIVACY")
}
