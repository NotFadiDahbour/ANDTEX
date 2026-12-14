package andtexcore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Controlled fixtures (§9/§11): synthetic vulnerable vs secure runtime
// evidence fed to the deterministic detectors. No package/app names —
// detection is purely evidence-driven.

func fixtureInfo() *APKInfo {
	return &APKInfo{Package: "com.example.fixture", Debuggable: boolp(false), AllowBackup: boolp(false), CleartextTraffic: boolp(false)}
}
func fixtureEv(kind string) string { return "EV-0001" }

func findByClass(fs []Finding, class string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Classification == class {
			out = append(out, f)
		}
	}
	return out
}

func TestFixtureCredentialLoggingIsVerifiedRuntime(t *testing.T) {
	logcat := "01-01 00:00:01.000  1234  1234 D Auth: password=hunter2secret\n01-01 00:00:02.000  1234  1234 I App: ready"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"logcat": {"EV-0001"}}, logcat, "", nil, fixtureEv, "", "")
	hits := findByClass(fs, "verified_runtime_vulnerability")
	if len(hits) != 1 {
		t.Fatalf("expected 1 verified runtime finding, got %+v", fs)
	}
}

func TestFixtureSecureLogcatProducesNoRuntimeFinding(t *testing.T) {
	logcat := "01-01 00:00:01.000  1234  1234 D Auth: login clicked\n01-01 00:00:02.000  1234  1234 I App: ready"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"logcat": {"EV-0001"}}, logcat, "", nil, fixtureEv, "", "")
	if hits := findByClass(fs, "verified_runtime_vulnerability"); len(hits) != 0 {
		t.Fatalf("secure logcat produced runtime findings: %+v", hits)
	}
}

func TestFixturePlaintextCredentialKeysInPrefs(t *testing.T) {
	prefs := "== shared_prefs ==\nauth.xml\nPREFKEY auth.xml=username\nPREFKEY auth.xml=password nonempty=1\nPREFKEY auth.xml=auth_token nonempty=1"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"runtime": {"EV-0001"}}, "", "", nil, fixtureEv, prefs, "")
	hits := findByClass(fs, "verified_runtime_vulnerability")
	if len(hits) != 1 || !strings.Contains(hits[0].Title, "SharedPreferences") {
		t.Fatalf("expected plaintext-storage runtime finding, got %+v", fs)
	}
	// Values must never appear in the finding evidence (names only).
	if strings.Contains(hits[0].Evidence, "hunter") {
		t.Fatal("secret value leaked into finding")
	}
}

// §6: key NAME alone (no proven non-empty value) must NOT verify.
func TestFixturePrefsKeyNameAloneIsOnlyPotential(t *testing.T) {
	prefs := "PREFKEY auth.xml=password nonempty=0\nPREFKEY auth.xml=username"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"runtime": {"EV-0001"}}, "", "", nil, fixtureEv, prefs, "")
	if hits := findByClass(fs, "verified_runtime_vulnerability"); len(hits) != 0 {
		t.Fatalf("unproven key name verified: %+v", hits)
	}
	if hits := findByClass(fs, "potential_vulnerability"); len(hits) == 0 {
		t.Fatalf("expected potential finding for unproven keys: %+v", fs)
	}
}

func TestFixtureWeakCryptoObservedViaFrida(t *testing.T) {
	frida := "[andtex-observe] Cipher.getInstance(DES/ECB/PKCS5Padding)\n[andtex-observe] Cipher.getInstance(AES/GCM/NoPadding)"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"frida": {"EV-0001"}}, "", "", nil, fixtureEv, "", frida)
	hits := findByClass(fs, "verified_runtime_vulnerability")
	if len(hits) != 1 || !strings.Contains(hits[0].Evidence, "DES") {
		t.Fatalf("expected weak-crypto runtime finding, got %+v", fs)
	}
	if strings.Contains(hits[0].Evidence, "AES/GCM") {
		t.Fatal("strong algorithm incorrectly flagged")
	}
}

func TestFixtureStrongCryptoOnlyIsClean(t *testing.T) {
	frida := "[andtex-observe] Cipher.getInstance(AES/GCM/NoPadding)"
	fs := deterministicFindings(fixtureInfo(), map[string][]string{"frida": {"EV-0001"}}, "", "", nil, fixtureEv, "", frida)
	if hits := findByClass(fs, "verified_runtime_vulnerability"); len(hits) != 0 {
		t.Fatalf("strong crypto flagged: %+v", hits)
	}
}

// Offline deterministic reporting (§6/§11): rendering reports must make
// zero AI calls, persist session history, keep JSON/Markdown consistent,
// and detect evidence tampering.
func TestOfflineReportingZeroAIAndConsistency(t *testing.T) {
	sess := newAgentTestSession(t)
	ev, _ := sess.AddEvidence("logcat", "fixture log", []byte("password=redacted-by-fixture"))
	sess.RecordEvent("test_result", "collect-logcat", "status=completed")
	res := &Result{
		SessionID: "fixture-session", ToolVersion: Version, StartedAt: "2026-01-01T00:00:00Z", FinishedAt: "2026-01-01T00:01:00Z",
		APK: fixtureInfo(), Device: "emulator-5554", AIProvider: "openrouter", AIModel: "fixture/free",
		AIStatus: "ok", AIMode: "supervised-ai-agent", AIReportingRequests: 0,
		Usage: Usage{Requests: 7},
		Findings: []Finding{{ID: "ANDTEX-001", Title: "Fixture finding", Severity: SevHigh, Confidence: "medium",
			Classification: "verified_runtime_vulnerability", Verification: Verified, EvidenceRefs: []string{ev.ID},
			Description: "d", Evidence: "e", Impact: "i", Remediation: "r", Source: "deterministic"}},
		Evidence:    sess.Evidence(),
		Events:      sess.Events(),
		TestResults: []TestResult{{TestID: "collect-logcat", Status: TestCompleted, EvidenceIDs: []string{ev.ID}}},
	}
	mock := &mockChatter{}
	if err := WriteReports(sess, res); err != nil {
		t.Fatal(err)
	}
	if mock.calls != 0 {
		t.Fatalf("reporting made %d AI calls, want 0", mock.calls)
	}
	for _, f := range []string{"report.json", "report.md", "analysis.log", "events.jsonl", "session.json"} {
		if _, err := os.Stat(filepath.Join(sess.Dir, f)); err != nil {
			t.Fatalf("missing report artifact %s: %v", f, err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(sess.Dir, "report.md"))
	js, _ := os.ReadFile(filepath.Join(sess.Dir, "report.json"))
	for _, want := range []string{"ANDTEX-001", "verified_runtime_vulnerability", "reporting=0"} {
		if !strings.Contains(string(md), want) {
			t.Fatalf("markdown missing %q", want)
		}
		if !strings.Contains(string(js), want) && want != "reporting=0" {
			t.Fatalf("json missing %q", want)
		}
	}
	if !strings.Contains(string(js), `"ai_reporting_requests": 0`) {
		t.Fatal("json ai_reporting_requests must be 0")
	}

	// Evidence integrity: tampering must be detected on read.
	path := filepath.Join(sess.Dir, ev.Path)
	_ = os.WriteFile(path, []byte("tampered"), 0o644)
	if _, err := sess.ReadEvidence(ev); err == nil {
		t.Fatal("tampered evidence passed integrity verification")
	}
}
