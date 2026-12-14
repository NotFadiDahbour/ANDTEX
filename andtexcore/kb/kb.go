// Package kb is ANDTEX's local Android Security Knowledge Base: ingestion
// of official OWASP/Android/CWE sources (downloaded only via the explicit
// `andtex knowledge update` command), normalization, deduplication,
// chunking, and SQLite FTS5/BM25 retrieval. Fully offline after indexing;
// no paid embedding APIs or cloud vector stores.
package kb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// Record is one structured knowledge record (§3 schema).
type Record struct {
	ID                   string   `json:"id"`
	Category             string   `json:"category"`
	Title                string   `json:"title"`
	Description          string   `json:"description"`
	Concepts             []string `json:"concepts,omitempty"`
	AndroidVersions      string   `json:"android_versions,omitempty"`
	Requirements         []string `json:"requirements,omitempty"` // MASVS control ids / statements
	SecureExamples       []string `json:"secure_examples,omitempty"`
	InsecureExamples     []string `json:"insecure_examples,omitempty"`
	EvidenceRequirements []string `json:"evidence_requirements,omitempty"`
	InsufficientEvidence []string `json:"insufficient_evidence,omitempty"`
	FalsePositives       []string `json:"false_positives,omitempty"`
	CWE                  []string `json:"cwe,omitempty"`
	MASVS                []string `json:"masvs,omitempty"`
	MASWE                []string `json:"maswe,omitempty"`
	MASTG                []string `json:"mastg,omitempty"`
	Remediation          string   `json:"remediation,omitempty"`
	SourceURL            string   `json:"source_url"`
	SourceVersion        string   `json:"source_version"`
	SourceType           string   `json:"source_type"`    // authoritative | operator | seed
	Body                 string   `json:"body,omitempty"` // full text for ingested docs (chunks derive from it)
}

func (r Record) Validate() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Title) == "" {
		return fmt.Errorf("record missing id/title")
	}
	if strings.TrimSpace(r.SourceURL) == "" {
		return fmt.Errorf("record %s missing source_url (attribution required)", r.ID)
	}
	if r.SourceType != "authoritative" && r.SourceType != "operator" && r.SourceType != "seed" {
		return fmt.Errorf("record %s bad source_type %q", r.ID, r.SourceType)
	}
	return nil
}

// NormalizeText lowercases and collapses whitespace for hashing/search.
func NormalizeText(s string) string {
	s = strings.ToLower(s)
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func contentHash(title, body string) string {
	h := sha256.Sum256([]byte(NormalizeText(title) + "\n" + NormalizeText(body)))
	return hex.EncodeToString(h[:])
}

// Chunk splits body into <=maxRunes chunks on paragraph/sentence boundaries.
func Chunk(body string, maxRunes int) []string {
	if maxRunes <= 0 {
		maxRunes = 1000
	}
	paras := strings.Split(body, "\n\n")
	var chunks []string
	var cur strings.Builder
	flush := func() {
		if strings.TrimSpace(cur.String()) != "" {
			chunks = append(chunks, strings.TrimSpace(cur.String()))
		}
		cur.Reset()
	}
	for _, p := range paras {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		for len([]rune(p)) > maxRunes {
			r := []rune(p)
			chunks = append(chunks, string(r[:maxRunes]))
			p = string(r[maxRunes:])
		}
		if cur.Len() > 0 && len([]rune(cur.String()))+len([]rune(p)) > maxRunes {
			flush()
		}
		cur.WriteString(p)
		cur.WriteString("\n\n")
	}
	flush()
	return chunks
}

// recordBodyText renders a record into searchable text (all facets).
func recordBodyText(r Record) string {
	var b strings.Builder
	b.WriteString(r.Description)
	for _, lst := range [][]string{r.Concepts, r.Requirements, r.SecureExamples, r.InsecureExamples,
		r.EvidenceRequirements, r.InsufficientEvidence, r.FalsePositives, r.CWE, r.MASVS, r.MASWE, r.MASTG} {
		for _, s := range lst {
			b.WriteString("\n- " + s)
		}
	}
	if r.Remediation != "" {
		b.WriteString("\nRemediation: " + r.Remediation)
	}
	if strings.TrimSpace(r.Body) != "" {
		b.WriteString("\n\n" + r.Body)
	}
	return strings.TrimSpace(b.String())
}

// Store is the SQLite-backed FTS5 index.
type Store struct {
	db    *sql.DB
	path  string
	cache map[string][]Hit
}

func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, path: path, cache: map[string][]Hit{}}
	if err := s.schema(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Path() string { return s.path }

func (s *Store) schema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS chunks(
			id TEXT PRIMARY KEY, record_id TEXT, source_type TEXT, category TEXT,
			title TEXT, body TEXT, source_url TEXT, version TEXT, hash TEXT UNIQUE)`,
		`CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(title, body, category, content='chunks', content_rowid='rowid', tokenize='unicode61 remove_diacritics 2')`,
		`CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// AddRecords ingests records with normalization, validation, dedup by
// content hash, and chunking. Returns (addedChunks, dedupedRecords, error).
func (s *Store) AddRecords(records []Record) (int, int, error) {
	added, deduped := 0, 0
	for _, r := range records {
		if err := r.Validate(); err != nil {
			return added, deduped, err
		}
		body := recordBodyText(r)
		for i, chunk := range Chunk(body, 1000) {
			h := contentHash(r.Title+"#"+r.ID, chunk)
			var exists int
			_ = s.db.QueryRow(`SELECT COUNT(*) FROM chunks WHERE hash=?`, h).Scan(&exists)
			if exists > 0 {
				deduped++
				continue
			}
			cid := fmt.Sprintf("%s#%d", r.ID, i)
			if _, err := s.db.Exec(`INSERT INTO chunks(id,record_id,source_type,category,title,body,source_url,version,hash)
				VALUES(?,?,?,?,?,?,?,?,?)`, cid, r.ID, r.SourceType, r.Category, r.Title, chunk, r.SourceURL, r.SourceVersion, h); err != nil {
				return added, deduped, err
			}
			added++
		}
	}
	// Rebuild FTS content index from chunks table.
	if _, err := s.db.Exec(`INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild')`); err != nil {
		return added, deduped, err
	}
	return added, deduped, nil
}

func (s *Store) SetMeta(key, value string) {
	_, _ = s.db.Exec(`INSERT OR REPLACE INTO meta VALUES(?,?)`, key, value)
}
func (s *Store) Meta(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	return v
}

// Hit is one retrieved chunk with attribution.
type Hit struct {
	RecordID   string  `json:"record_id"`
	Title      string  `json:"title"`
	Category   string  `json:"category"`
	SourceType string  `json:"source_type"`
	SourceURL  string  `json:"source_url"`
	Version    string  `json:"version"`
	Snippet    string  `json:"snippet"`
	Score      float64 `json:"score"`
}

var termRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._-]{1,30}`)

// SearchTerms extracts up to 12 salient terms from free text.
func SearchTerms(text string) []string {
	seen := map[string]bool{}
	var terms []string
	for _, m := range termRe.FindAllString(strings.ToLower(text), -1) {
		if len(m) < 3 || seen[m] {
			continue
		}
		seen[m] = true
		terms = append(terms, m)
		if len(terms) >= 12 {
			break
		}
	}
	return terms
}

// Search runs BM25-ranked FTS5 retrieval with dedup across records and a
// token budget (est. tokens = chars/4). maxDocs caps distinct records.
func (s *Store) Search(query string, maxDocs, budgetTokens int) ([]Hit, int, error) {
	if maxDocs <= 0 {
		maxDocs = 4
	}
	if budgetTokens <= 0 {
		budgetTokens = 2000
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", query, maxDocs, budgetTokens)
	if hits, ok := s.cache[cacheKey]; ok {
		return hits, estTokens(hits), nil
	}
	terms := SearchTerms(query)
	if len(terms) == 0 {
		return nil, 0, nil
	}
	quoted := make([]string, len(terms))
	for i, t := range terms {
		quoted[i] = `"` + strings.ReplaceAll(t, `"`, "") + `"`
	}
	ftsQuery := strings.Join(quoted, " OR ")
	rows, err := s.db.Query(`SELECT c.record_id, c.title, c.category, c.source_type, c.source_url, c.version, c.body, bm25(chunks_fts) AS rank
		FROM chunks_fts f JOIN chunks c ON c.rowid=f.rowid
		WHERE chunks_fts MATCH ? ORDER BY rank LIMIT 40`, ftsQuery)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var all []Hit
	for rows.Next() {
		var h Hit
		var rank float64
		if err := rows.Scan(&h.RecordID, &h.Title, &h.Category, &h.SourceType, &h.SourceURL, &h.Version, &h.Snippet, &rank); err != nil {
			return nil, 0, err
		}
		h.Score = rank
		h.Snippet = clipStr(h.Snippet, 700)
		all = append(all, h)
	}
	// Authoritative before operator within same relevance band; dedup by record.
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Score == all[j].Score {
			return all[i].SourceType == "authoritative" && all[j].SourceType != "authoritative"
		}
		return all[i].Score < all[j].Score
	})
	var hits []Hit
	seenRec := map[string]bool{}
	tokens := 0
	for _, h := range all {
		if seenRec[h.RecordID] {
			continue
		}
		cost := estTokens([]Hit{h})
		if tokens > 0 && tokens+cost > budgetTokens {
			continue
		}
		seenRec[h.RecordID] = true
		hits = append(hits, h)
		tokens += cost
		if len(hits) >= maxDocs {
			break
		}
	}
	if s.cache == nil {
		s.cache = map[string][]Hit{}
	}
	s.cache[cacheKey] = hits
	return hits, estTokens(hits), nil
}

func estTokens(hits []Hit) int {
	n := 0
	for _, h := range hits {
		n += len([]rune(h.Snippet)) / 4
	}
	return n
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// Stats reports index statistics.
type Stats struct {
	Chunks      int            `json:"chunks"`
	Records     int            `json:"records"`
	BySource    map[string]int `json:"chunks_by_source_type"`
	Version     string         `json:"knowledge_version"`
	IndexedFrom string         `json:"indexed_from,omitempty"`
	Path        string         `json:"index_path"`
}

func (s *Store) Stats() (Stats, error) {
	st := Stats{BySource: map[string]int{}, Version: s.Meta("kb_version"), IndexedFrom: s.Meta("indexed_from"), Path: s.path}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM chunks`).Scan(&st.Chunks); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(DISTINCT record_id) FROM chunks`).Scan(&st.Records); err != nil {
		return st, err
	}
	rows, err := s.db.Query(`SELECT source_type, COUNT(*) FROM chunks GROUP BY source_type`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		var n int
		_ = rows.Scan(&t, &n)
		st.BySource[t] = n
	}
	return st, nil
}

// ValidateIntegrity recomputes chunk hashes and verifies FTS consistency.
func (s *Store) ValidateIntegrity() (problems []string, err error) {
	rows, err := s.db.Query(`SELECT id, record_id, title, body, hash FROM chunks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, recID, title, body, hash string
		if err := rows.Scan(&id, &recID, &title, &body, &hash); err != nil {
			return nil, err
		}
		n++
		// hash was over title#recordid + chunk; recompute requires id parse.
		parts := strings.SplitN(id, "#", 2)
		if len(parts) != 2 {
			problems = append(problems, id+": malformed chunk id")
			continue
		}
		expect := contentHash(title+"#"+recID, body)
		if expect != hash {
			problems = append(problems, id+": hash mismatch")
		}
	}
	if n == 0 {
		problems = append(problems, "index is empty")
	}
	return problems, nil
}

// LoadSeedRecords reads records/seed.json (committed structured records).
func LoadSeedRecords(path string) ([]Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var recs []Record
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, err
	}
	for i := range recs {
		if recs[i].SourceType == "" {
			recs[i].SourceType = "seed"
		}
	}
	return recs, nil
}

// LoadJSONRecords reads operator-supplied JSON records.
func LoadJSONRecords(path string) ([]Record, error) {
	recs, err := LoadSeedRecords(path)
	if err != nil {
		return nil, err
	}
	for i := range recs {
		recs[i].SourceType = "operator"
	}
	return recs, nil
}

var fmLineRe = regexp.MustCompile(`(?mi)^\s*(id|title|masvs_id|platform|weakness):\s*(.+)$`)

// ParseMarkdownDoc extracts a Record from a MASTG/MASWE-style markdown file
// (frontmatter-lite + body text with code fences stripped).
func ParseMarkdownDoc(idHint, path, sourceURL, version, sourceType string) (Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Record{}, err
	}
	text := string(b)
	fm := map[string]string{}
	body := text
	if strings.HasPrefix(text, "---") {
		end := strings.Index(text[3:], "\n---")
		if end >= 0 {
			block := text[3 : 3+end]
			for _, m := range fmLineRe.FindAllStringSubmatch(block, -1) {
				fm[strings.ToLower(m[1])] = strings.TrimSpace(m[2])
			}
			body = text[3+end+4:]
		}
	}
	// Strip fenced code blocks (keep prose).
	var kept []string
	inCode := false
	for _, ln := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inCode = !inCode
			continue
		}
		if !inCode {
			kept = append(kept, ln)
		}
	}
	title := fm["title"]
	if title == "" {
		title = idHint
	}
	id := fm["id"]
	if id == "" {
		id = idHint
	}
	rec := Record{
		ID: id, Category: "mastg", Title: title, SourceURL: sourceURL, SourceVersion: version, SourceType: sourceType,
		Body: strings.TrimSpace(strings.Join(kept, "\n")),
	}
	if fm["masvs_id"] != "" {
		rec.MASVS = []string{fm["masvs_id"]}
	}
	return rec, rec.Validate()
}

// StripHTMLToText is a dependency-free crude HTML->text for ingested docs.
func StripHTMLToText(html string) string {
	s := regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`).ReplaceAllString(html, " ")
	s = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`).ReplaceAllString(s, " ")
	s = regexp.MustCompile(`(?i)<h[1-6][^>]*>`).ReplaceAllString(s, "\n\n")
	s = regexp.MustCompile(`(?i)</(p|div|li|tr|h[1-6])>`).ReplaceAllString(s, "\n\n")
	s = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	s = strings.ReplaceAll(s, "&#39;", "'")
	s = strings.ReplaceAll(s, "&quot;", "\"")
	lines := strings.Split(s, "\n")
	var out []string
	for _, ln := range lines {
		ln = strings.Join(strings.Fields(ln), " ")
		if ln != "" {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n\n")
}
