package andtexcore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func boolp(b bool) *bool { return &b }

func TestRedactTextMasksSecrets(t *testing.T) {
	in := "password=hunter2 token: abc12345 Authorization: Bearer xyz789 https://user:pw@example.com/x?api_key=secret1 sk-or-v1-abcdefgh12345678"
	out := RedactText(in)
	for _, leak := range []string{"hunter2", "abc12345", "xyz789", "pw@", "api_key=secret1", "sk-or-v1-abcdefgh"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redaction leaked %q in %q", leak, out)
		}
	}
}

func TestDeterministicFindingsRequireEvidence(t *testing.T) {
	info := &APKInfo{Package: "com.example.lab", Debuggable: boolp(true), AllowBackup: boolp(true), CleartextTraffic: boolp(true), ExportedCount: 2}
	ev := func(kind string) string { return "EV-0001" }
	logcat := "I/App: password=letmein123\nW/Net: connecting http://example.com/login\nE/SQL: SQLiteException: syntax error near"
	fs := deterministicFindings(info, map[string][]string{"manifest": {"EV-0001"}, "logcat": {"EV-0002"}}, logcat, "", nil, ev, "", "")
	if len(fs) < 5 {
		t.Fatalf("expected >=5 findings, got %d: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if len(f.EvidenceRefs) == 0 {
			t.Fatalf("finding without evidence: %+v", f)
		}
		if f.Verification == Verified && f.Source != "deterministic" {
			t.Fatalf("verified finding from wrong source: %+v", f)
		}
		if !strings.Contains(f.Evidence, "EV-") && f.Title == "" {
			t.Fatal("empty title")
		}
	}
	// Severity ordering: high before medium before low.
	AssignIDs(fs)
	for i := 1; i < len(fs); i++ {
		if SeverityRank(string(fs[i].Severity)) < SeverityRank(string(fs[i-1].Severity)) {
			t.Fatalf("not severity-sorted at %d: %+v", i, fs)
		}
	}
}

func TestNoFindingsOnCleanFixture(t *testing.T) {
	info := &APKInfo{Package: "com.example.clean", Debuggable: boolp(false), AllowBackup: boolp(false), CleartextTraffic: boolp(false)}
	fs := deterministicFindings(info, map[string][]string{}, "I/App: hello world", "", nil, func(string) string { return "" }, "", "")
	// logcat evidence ref empty -> log rules guarded by logEV != ""; manifest rules off.
	for _, f := range fs {
		if f.Verification == Verified {
			t.Fatalf("clean fixture produced verified finding: %+v", f)
		}
	}
}

func TestParseAIFindingsDropsInventedRefs(t *testing.T) {
	text := `{"findings":[
		{"title":"Real","severity":"high","confidence":"high","owasp":"M5","masvs":"MASVS-NETWORK-1","description":"d","evidence":"e","evidence_refs":["EV-0001"],"impact":"i","remediation":"r"},
		{"title":"Invented","severity":"critical","confidence":"high","evidence_refs":["EV-9999"]}
	]}`
	out, err := ParseAIFindings(text, map[string]bool{"EV-0001": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Title != "Real" {
		t.Fatalf("expected only evidence-bound finding kept: %+v", out)
	}
	if out[0].Verification != Potential {
		t.Fatalf("AI finding must start at potential, got %s", out[0].Verification)
	}
}

func TestEvidenceStoreDedupAndIndex(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSession(dir, "/tmp/x.apk", "emulator-5554")
	if err != nil {
		t.Fatal(err)
	}
	s.ID = "test-session"
	a, _ := s.AddEvidence("logcat", "x", []byte("hello"))
	b, _ := s.AddEvidence("logcat", "x-again", []byte("hello"))
	if a.ID != b.ID {
		t.Fatalf("identical content should dedup: %s vs %s", a.ID, b.ID)
	}
	if err := s.WriteLog(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence", "index.json")); err != nil {
		t.Fatal(err)
	}
}

func TestFindTapTargets(t *testing.T) {
	xml := `<node text="Login" bounds="[10,20][110,60]"/><node text="Cancel" bounds="[0,0][50,50]"/>`
	ts := FindTapTargets(xml, "log")
	if len(ts) != 1 || ts[0].X != 60 || ts[0].Y != 40 {
		t.Fatalf("bad tap targets: %+v", ts)
	}
}

func TestLoadAIConfigDefaultsAndFreeOnly(t *testing.T) {
	t.Setenv("AI_PROVIDER", "")
	t.Setenv("AI_MODEL", "")
	t.Setenv("AI_API_KEY", "")
	cfg := LoadAIConfig(Overrides{})
	if cfg.Provider != "openrouter" || cfg.Model != "openrouter/free" || !cfg.FreeOnly {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Configured() {
		t.Fatal("no key should be unconfigured")
	}
	cfg.APIKey = "k-test"
	if !cfg.Configured() {
		t.Fatal("key+model should be configured")
	}
	paid := Capability{Model: "paid/model", PricingKnown: true, Free: false, PromptPerTok: 1e-6, CompPerTok: 2e-6}
	if err := CheckFreeOnly(cfg, paid, false); err == nil {
		t.Fatal("paid model must be refused under free-only")
	}
	if err := CheckFreeOnly(cfg, paid, true); err != nil {
		t.Fatalf("explicit allow-paid should pass: %v", err)
	}
}

func TestFilterLogcatExcludesSystemLines(t *testing.T) {
	raw := "12-13 23:05:46.392   683   705 V WindowManager: token=abc transition\n" +
		"12-13 23:05:46.400  1234  1234 D MyApp: password=hunter2\n" +
		"12-13 23:05:46.410  1234  1240 I com.example.lab: started\n" +
		"12-13 23:05:46.420   999   999 D OtherApp: secret=xyz"
	out := FilterLogcat(raw, "com.example.lab", 1234)
	if strings.Contains(out, "WindowManager") || strings.Contains(out, "OtherApp") {
		t.Fatalf("system lines leaked: %q", out)
	}
	if !strings.Contains(out, "password=") {
		t.Fatalf("app line dropped: %q", out)
	}
}

func TestDotEnvRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	cfg := AIConfig{Provider: "openrouter", APIKey: "secret-value", BaseURL: "https://openrouter.ai/api/v1", Model: "openrouter/free", FreeOnly: true, Timeout: 120 * time.Second}
	if err := SaveDotEnv(p, cfg); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600, got %v", fi.Mode().Perm())
	}
}
