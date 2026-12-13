package andtexcore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Evidence is one collected artifact bound to a session. Adapted from the
// original ARTEX evidence store (evidence/store.go): content-addressed blobs
// named by lowercase SHA-256 hex under blobs/xx/, verified on read.
type Evidence struct {
	ID        string    `json:"id"` // EV-0001, session-local sequential
	SHA256    string    `json:"sha256"`
	Kind      string    `json:"kind"` // apk-metadata|manifest|logcat|screenshot|ui-hierarchy|runtime|frida|context|ai-note
	Label     string    `json:"label"`
	Path      string    `json:"path"` // relative to session dir
	Size      int64     `json:"size"`
	Collected time.Time `json:"collected_at"`
}

// Session owns an output directory, its evidence index, and a log buffer.
type Session struct {
	ID        string
	Dir       string
	StartedAt time.Time
	APKPath   string
	Package   string
	Device    string

	mu       sync.Mutex
	evidence []*Evidence
	seq      int
	logLines []string
	Verbose  bool
	secrets  []string
	events   []SessionEvent
}

// SessionEvent is one entry in the structured session history. Event types
// distinguish AI observation, AI-proposed tests, operator approval, test
// execution/results, AI evaluation, and reporting — machine-readable proof
// of AI participation during testing (not just final reporting).
type SessionEvent struct {
	Seq    int    `json:"seq"`
	Time   string `json:"time"`
	Type   string `json:"type"`
	TestID string `json:"test_id,omitempty"`
	Detail string `json:"detail"`
}

// RecordEvent appends a structured event to the session history.
func (s *Session) RecordEvent(typ, testID, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, SessionEvent{
		Seq: len(s.events) + 1, Time: time.Now().Format(time.RFC3339),
		Type: typ, TestID: testID, Detail: clip(s.Redact(detail), 600),
	})
}

func (s *Session) Events() []SessionEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SessionEvent(nil), s.events...)
}

func NewSession(dir, apkPath, device string) (*Session, error) {
	if err := os.MkdirAll(filepath.Join(dir, "evidence", "blobs"), 0o755); err != nil {
		return nil, err
	}
	id := "andtex-" + time.Now().UTC().Format("20060102T150405Z")
	_ = id
	s := &Session{Dir: dir, StartedAt: time.Now(), APKPath: apkPath, Device: device}
	return s, nil
}

func (s *Session) SetSecrets(secrets ...string) {
	for _, v := range secrets {
		if strings.TrimSpace(v) != "" {
			s.secrets = append(s.secrets, v)
		}
	}
}

// Redact replaces known secrets and common credential shapes in text destined
// for logs/reports. Reuses github.com/Autumn-27/artex/config.Redact semantics
// for URLs plus API-key masking.
func (s *Session) Redact(text string) string {
	for _, sec := range s.secrets {
		text = strings.ReplaceAll(text, sec, "****")
	}
	return RedactText(text)
}

func (s *Session) Logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	line = s.Redact(line)
	s.mu.Lock()
	s.logLines = append(s.logLines, line)
	s.mu.Unlock()
	fmt.Println(line)
	if s.Verbose {
		// verbose lines are already printed above with timestamps
	}
}

func (s *Session) LogLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.logLines...)
}

// AddEvidence writes data as a content-addressed blob and indexes it.
func (s *Session) AddEvidence(kind, label string, data []byte) (*Evidence, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	rel := filepath.Join("evidence", "blobs", hash[:2], hash+".bin")
	abs := filepath.Join(s.Dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); os.IsNotExist(err) {
		if err := os.WriteFile(abs, data, 0o644); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// De-duplicate identical content: reuse the first ID for the same hash.
	for _, e := range s.evidence {
		if e.SHA256 == hash {
			return e, nil
		}
	}
	s.seq++
	ev := &Evidence{
		ID: fmt.Sprintf("EV-%04d", s.seq), SHA256: hash, Kind: kind, Label: label,
		Path: rel, Size: int64(len(data)), Collected: time.Now(),
	}
	s.evidence = append(s.evidence, ev)
	return ev, nil
}

func (s *Session) EvidenceByID(id string) *Evidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.evidence {
		if e.ID == id {
			return e
		}
	}
	return nil
}

func (s *Session) Evidence() []*Evidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]*Evidence(nil), s.evidence...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ReadEvidence returns the bytes of a collected evidence artifact after
// verifying its SHA-256 integrity against the recorded hash (§5 integrity).
func (s *Session) ReadEvidence(ev *Evidence) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, ev.Path))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != ev.SHA256 {
		return nil, fmt.Errorf("evidence %s integrity check failed (sha256 mismatch)", ev.ID)
	}
	return b, nil
}

func (s *Session) WriteEvidenceIndex() error {
	b, err := json.MarshalIndent(map[string]any{
		"session_id": s.ID, "generated_at": time.Now().UTC().Format(time.RFC3339),
		"evidence": s.Evidence(),
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Dir, "evidence", "index.json"), b, 0o644)
}

func (s *Session) WriteLog() error {
	if err := s.WriteEvidenceIndex(); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Dir, "analysis.log"), []byte(strings.Join(s.LogLines(), "\n")+"\n"), 0o644)
}
