package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/andtexcore/kb"
	artexkb "github.com/Autumn-27/artex/knowledge"
)

// ./andtex knowledge <init|update|status|search|validate|rebuild>
// Knowledge updates happen ONLY here, never during APK analysis (§8).

func cmdKnowledge(args []string) int {
	if len(args) == 0 {
		fmt.Println("usage: ./andtex knowledge <init|update|status|search <query>|validate|rebuild> [--index path] [--from dir]")
		return 2
	}
	indexPath := os.Getenv("ANDTEX_KB_INDEX")
	if indexPath == "" {
		indexPath = "knowledge/index/security.db"
	}
	fromDir := ""
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch {
		case rest[i] == "--index" && i+1 < len(rest):
			indexPath = rest[i+1]
			i++
		case strings.HasPrefix(rest[i], "--index="):
			indexPath = strings.TrimPrefix(rest[i], "--index=")
		case rest[i] == "--from" && i+1 < len(rest):
			fromDir = rest[i+1]
			i++
		case strings.HasPrefix(rest[i], "--from="):
			fromDir = strings.TrimPrefix(rest[i], "--from=")
		}
	}
	switch args[0] {
	case "init":
		// Offline init: seed records + embedded ARTEX pack/CWE/WSTG taxonomy.
		store, err := kb.Open(indexPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		return ingestOffline(store, fromDir, true)
	case "update":
		// Network update: MASVS YAML + MASTG sparse clone + Android tips.
		return knowledgeUpdate(indexPath, fromDir)
	case "rebuild":
		_ = os.Remove(indexPath)
		store, err := kb.Open(indexPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		fmt.Println("rebuilt index from seed + ARTEX pack (+ on-disk sources)")
		return ingestOffline(store, fromDir, true)
	case "status":
		store, err := openExisting(indexPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		st, err := store.Stats()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("index: %s\nversion: %s\nrecords: %d\nchunks: %d\nby_source_type: %v\n", st.Path, st.Version, st.Records, st.Chunks, st.BySource)
		return 0
	case "search":
		query := strings.Join(args[1:], " ")
		// strip flag-like trailing args already handled loosely; query is positional text
		store, err := openExisting(indexPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		hits, toks, err := store.Search(query, 6, 4000)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, h := range hits {
			fmt.Printf("[%s] %s (%s) %s\n    %s\n", h.RecordID, h.Title, h.SourceType, h.SourceURL, clipStr(h.Snippet, 220))
		}
		fmt.Printf("\n%d hit(s), ~%d tokens\n", len(hits), toks)
		return 0
	case "validate":
		store, err := openExisting(indexPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		problems, err := store.ValidateIntegrity()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if len(problems) > 0 {
			for _, p := range problems {
				fmt.Println("PROBLEM:", p)
			}
			return 1
		}
		st, _ := store.Stats()
		fmt.Printf("OK: %d chunks, %d records, all hashes verified (offline)\n", st.Chunks, st.Records)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown knowledge command %q\n", args[0])
		return 2
	}
}

func openExisting(path string) (*kb.Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("knowledge index not found at %s — run ./andtex knowledge init", path)
	}
	return kb.Open(path)
}

func ingestOffline(store *kb.Store, fromDir string, includeArtex bool) int {
	total := 0
	if seed, err := kb.LoadSeedRecords("knowledge/records/seed.json"); err == nil {
		n, d, err := store.AddRecords(seed)
		fmt.Printf("seed: +%d chunks (%d deduped) err=%v\n", n, d, err)
		total += n
	} else {
		fmt.Printf("seed: skipped (%v)\n", err)
	}
	if includeArtex {
		if pack, err := artexkb.Default(); err == nil && pack != nil {
			var recs []kb.Record
			for _, src := range pack.SourceNames() {
				// Pack.Search requires a query and caps at 20 hits: sweep
				// common single tokens across sources (dedup by hash later).
				var entries []artexkb.Entry
				seenIDs := map[string]bool{}
				for _, q := range []string{"a", "e", "security", "password", "injection", "authentication", "the", "access", "data", "network", "crypto", "web", "session", "token"} {
					got, _, _ := pack.Search(src, q, 20)
					for _, e := range got {
						if !seenIDs[e.ID] {
							seenIDs[e.ID] = true
							entries = append(entries, e)
						}
					}
				}
				for _, e := range entries {
					recs = append(recs, kb.Record{
						ID: "ARTEX-" + strings.ToUpper(src) + "-" + e.ID, Category: src,
						Title: e.Name, Description: e.Description, CWE: []string{e.ID},
						SourceURL: e.URL, SourceVersion: "embedded artex knowledge pack", SourceType: "authoritative",
					})
				}
			}
			// Fill any missing URLs with source-level attribution.
			for i := range recs {
				if recs[i].SourceURL == "" {
					recs[i].SourceURL = "https://github.com/OWASP/wstg (via ARTEX knowledge pack; see knowledge/NOTICE)"
				}
			}
			n, d, err := store.AddRecords(recs)
			fmt.Printf("artex pack: +%d chunks (%d deduped) err=%v\n", n, d, err)
			total += n
		}
	}
	if fromDir != "" {
		n, err := ingestDir(store, fromDir)
		fmt.Printf("operator dir %s: +%d chunks err=%v\n", fromDir, n, err)
		total += n
	}
	store.SetMeta("kb_version", "seed-1.0+masvs")
	store.SetMeta("indexed_from", time.Now().UTC().Format(time.RFC3339))
	st, _ := store.Stats()
	fmt.Printf("index ready: %d records, %d chunks\n", st.Records, st.Chunks)
	return 0
}

func ingestDir(store *kb.Store, dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		lower := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(lower, ".json"):
			recs, err := kb.LoadJSONRecords(p)
			if err != nil {
				return total, err
			}
			n, _, err := store.AddRecords(recs)
			total += n
			if err != nil {
				return total, err
			}
		case strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".md"):
			rec, err := kb.IngestTextFile(p, "operator-supplied:"+e.Name())
			if err != nil {
				return total, err
			}
			n, _, err := store.AddRecords([]kb.Record{rec})
			total += n
			if err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func knowledgeUpdate(indexPath, fromDir string) int {
	ctx := context.Background()
	srcDir := "knowledge/sources"
	fmt.Println("downloading official sources (operator-invoked update)...")
	// 1. MASVS YAML
	masvsDest := filepath.Join(srcDir, "OWASP_MASVS.yaml")
	if err := kb.DownloadTo(ctx, kb.MASVSYAMLRawURL, masvsDest); err != nil {
		fmt.Fprintln(os.Stderr, "MASVS download failed:", err)
		return 1
	}
	// 2. MASTG sparse clone
	mastgDest := filepath.Join(srcDir, "mastg")
	if err := kb.SparseCloneMASTG(ctx, mastgDest); err != nil {
		fmt.Fprintln(os.Stderr, "MASTG clone failed:", err)
		return 1
	}
	// 3. Android security tips
	tipsDest := filepath.Join(srcDir, "android-security-tips.html")
	if err := kb.DownloadTo(ctx, "https://developer.android.com/privacy-and-security/security-tips", tipsDest); err != nil {
		fmt.Fprintln(os.Stderr, "Android tips download failed:", err)
		return 1
	}

	store, err := kb.Open(indexPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer store.Close()

	if data, err := os.ReadFile(masvsDest); err == nil {
		recs, err := kb.ParseMASVSYAML(data, kb.MASVSYAMLURL, "")
		if err == nil {
			n, d, _ := store.AddRecords(recs)
			fmt.Printf("MASVS: +%d chunks (%d deduped)\n", n, d)
		}
	}
	for _, sub := range []string{"weaknesses", "tests/android"} {
		recs, err := kb.IngestMarkdownTree(filepath.Join(mastgDest, sub),
			"https://github.com/OWASP/owasp-mastg/blob/master/"+sub, "mastg-master", "authoritative")
		if err == nil {
			n, d, _ := store.AddRecords(recs)
			fmt.Printf("MASTG %s: +%d chunks (%d deduped)\n", sub, n, d)
		}
	}
	if b, err := os.ReadFile(tipsDest); err == nil {
		rec := kb.Record{
			ID: "ANDROID-SECURITY-TIPS", Category: "android", Title: "Android Security Tips (official)",
			Description:   "Official Android security guidance page (text extracted at update time).",
			SourceURL:     "https://developer.android.com/privacy-and-security/security-tips",
			SourceVersion: "fetched " + time.Now().UTC().Format("2006-01-02"), SourceType: "authoritative",
			Body: kb.StripHTMLToText(string(b)),
		}
		n, d, _ := store.AddRecords([]kb.Record{rec})
		fmt.Printf("Android tips: +%d chunks (%d deduped)\n", n, d)
	}
	_ = ingestOffline(store, fromDir, true)
	store.SetMeta("kb_version", "seed-1.0+masvs+mastg+android")
	store.SetMeta("indexed_from", time.Now().UTC().Format(time.RFC3339))
	st, _ := store.Stats()
	fmt.Printf("update complete: %d records, %d chunks (offline-ready)\n", st.Records, st.Chunks)
	return 0
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
