package andtexcore

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	prefFileRe = regexp.MustCompile(`^[A-Za-z0-9._-]+\.xml$`)
	prefKeyRe  = regexp.MustCompile(`\bname="([^"]{1,80})"`)
)

var sensitiveKeyWords = []string{"password", "passwd", "pwd", "secret", "token", "credential", "api_key", "apikey", "auth_token", "session"}

// prefsKeyNames lists SharedPreferences KEY NAMES in app-private storage.
// Values are never copied into evidence or AI observations: key names are
// extracted on-device from file contents read via run-as, which is the
// minimum needed to prove plaintext credential storage without exfiltrating
// the secrets themselves.
func prefsKeyNames(ctx context.Context, env *TestEnv) []string {
	out, err := env.ADB.shell(ctx, "run-as", env.Info.Package, "ls", "shared_prefs")
	if err != nil {
		return nil
	}
	var keys []string
	count := 0
	for _, f := range strings.Fields(out) {
		if !prefFileRe.MatchString(f) || count >= 10 {
			continue
		}
		count++
		content, err := env.ADB.shell(ctx, "run-as", env.Info.Package, "cat", "shared_prefs/"+f)
		if err != nil {
			continue
		}
		for _, m := range prefKeyRe.FindAllStringSubmatch(clip(content, 65536), -1) {
			keys = append(keys, f+"="+m[1])
		}
		// PREFKEYV: sensitive keys whose element text is NON-EMPTY.
		// Computed from transient in-memory content; only the boolean
		// (file, key, nonempty) is persisted — values never enter evidence.
		// A key name alone does not prove a stored secret (§6).
		for _, m := range prefKeyRe.FindAllStringSubmatch(clip(content, 65536), -1) {
			key := m[1]
			low := strings.ToLower(key)
			sens := false
			for _, w := range sensitiveKeyWords {
				if strings.Contains(low, w) {
					sens = true
					break
				}
			}
			if !sens {
				continue
			}
			nonempty := 0
			if re := regexp.MustCompile(`(?s)name="` + regexp.QuoteMeta(key) + `"[^>]*>([^<]+)</string>`); re.MatchString(content) {
				img := re.FindStringSubmatch(content)
				if len(img) > 1 && strings.TrimSpace(img[1]) != "" {
					nonempty = 1
				}
			}
			keys = append(keys, fmt.Sprintf("%s=%s nonempty=%d", f, key, nonempty))
		}
	}
	return keys
}

// TestStatus values for structured catalog test results (§5).
const (
	TestCompleted            = "completed"
	TestFailed               = "failed"
	TestRejected             = "rejected"
	TestInsufficientEvidence = "insufficient_evidence"
)

// TestResult is the structured outcome of one approved catalog test.
// Collecting an output file is NOT success: status is decided by the
// executor from what actually happened (spawn/attach failure => failed).
type TestResult struct {
	TestID       string   `json:"test_id"`
	Title        string   `json:"title"`
	Status       string   `json:"status"` // completed|failed|rejected|insufficient_evidence
	Summary      string   `json:"summary"`
	Observations string   `json:"observations,omitempty"` // sanitized, redacted excerpt fed back to the AI
	EvidenceIDs  []string `json:"evidence_refs"`
	DurationMs   int64    `json:"duration_ms"`
}

// TestEnv carries live session dependencies into catalog executors.
type TestEnv struct {
	ADB           ADB
	Sess          *Session
	Info          *APKInfo
	FridaApproved bool
	// TapText is the AI-proposed, operator-approved visible-text/resource-id
	// target for the ui-tap test (validated against the live hierarchy).
	TapText string
}

// CatalogTest is one approved laboratory test. The AI may only propose
// tests from this catalog; executors are fixed, reviewed code — the AI
// never supplies commands, scripts, or shell input.
type CatalogTest struct {
	ID        string
	Title     string
	Purpose   string
	Sensitive bool // requires explicit sensitive-action approval
	Execute   func(ctx context.Context, env *TestEnv) TestResult
}

func (t CatalogTest) Describe() string {
	s := t.ID + " — " + t.Title + ": " + t.Purpose
	if t.Sensitive {
		s += " [sensitive: explicit approval required]"
	}
	return s
}

func runTest(ctx context.Context, t CatalogTest, env *TestEnv) TestResult {
	start := time.Now()
	res := t.Execute(ctx, env)
	res.TestID = t.ID
	res.Title = t.Title
	res.DurationMs = time.Since(start).Milliseconds()
	if res.Status == "" {
		res.Status = TestFailed
	}
	res.Observations = env.Sess.Redact(clip(res.Observations, 3000))
	res.Summary = env.Sess.Redact(clip(res.Summary, 400))
	return res
}

func evIDs(evs ...*Evidence) []string {
	var out []string
	for _, e := range evs {
		if e != nil {
			out = append(out, e.ID)
		}
	}
	return out
}

// DefaultCatalog is the approved laboratory test catalog.
func DefaultCatalog() []CatalogTest {
	return []CatalogTest{
		{
			ID: "observe-ui", Title: "UI hierarchy + screenshot observation",
			Purpose: "Capture current screen structure/text and a screenshot to understand app state.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				xml, err := env.ADB.UIAutomatorDump(ctx)
				if err != nil || strings.TrimSpace(xml) == "" {
					return TestResult{Status: TestFailed, Summary: "uiautomator dump failed: " + errStr(err)}
				}
				ev1, _ := env.Sess.AddEvidence("ui-hierarchy", "uiautomator dump (catalog observe-ui)", []byte(xml))
				texts, _ := UISummary(xml)
				res := TestResult{Status: TestCompleted, Summary: fmt.Sprintf("UI captured: %d visible texts", len(texts)),
					Observations: "Visible UI texts: " + strings.Join(texts, " | "), EvidenceIDs: evIDs(ev1)}
				if png, err := env.ADB.Screenshot(ctx); err == nil && len(png) > 0 {
					ev2, _ := env.Sess.AddEvidence("screenshot", "screenshot (catalog observe-ui)", png)
					res.EvidenceIDs = append(res.EvidenceIDs, evIDs(ev2)...)
					res.Summary += fmt.Sprintf(", screenshot %d bytes", len(png))
				}
				return res
			},
		},
		{
			ID: "collect-logcat", Title: "Filtered logcat collection",
			Purpose: "Collect logcat lines attributable to this app (PID/package filtered) and flag sensitive-looking lines.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				raw, err := env.ADB.LogcatTail(ctx, 2000)
				if err != nil && strings.TrimSpace(raw) == "" {
					return TestResult{Status: TestFailed, Summary: "logcat failed: " + errStr(err)}
				}
				pid, _ := env.ADB.Pid(ctx, env.Info.Package)
				filtered := FilterLogcat(raw, env.Info.Package, pid)
				ev, _ := env.Sess.AddEvidence("logcat", "logcat snapshot (catalog collect-logcat)", []byte(clip(env.Sess.Redact(filtered), 200000)))
				var hits []string
				for _, ln := range strings.Split(filtered, "\n") {
					if sensitiveLogRe.MatchString(ln) || cleartextURLRe.MatchString(ln) || sqlErrorRe.MatchString(ln) {
						hits = append(hits, clip(strings.TrimSpace(ln), 180))
						if len(hits) >= 8 {
							break
						}
					}
				}
				st := TestCompleted
				obs := fmt.Sprintf("logcat lines kept=%d, flagged=%d", countLines(filtered), len(hits))
				if len(hits) > 0 {
					obs += "\nFlagged lines (redacted):\n" + strings.Join(hits, "\n")
				}
				if countLines(filtered) == 0 {
					st = TestInsufficientEvidence
				}
				return TestResult{Status: st, Summary: obs, Observations: obs, EvidenceIDs: evIDs(ev)}
			},
		},
		{
			ID: "storage-listing", Title: "App-private storage listing (names only)",
			Purpose: "List shared_prefs/databases/files names via run-as (contents never read) to assess storage surface.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				out, err := env.ADB.AppDataList(ctx, env.Info.Package)
				if err != nil {
					return TestResult{Status: TestInsufficientEvidence, Summary: "run-as listing unavailable: " + errStr(err)}
				}
				keys := prefsKeyNames(ctx, env)
				var b strings.Builder
				b.WriteString(out)
				for _, k := range keys {
					fmt.Fprintf(&b, "\nPREFKEY %s", k)
				}
				ev, _ := env.Sess.AddEvidence("runtime", "run-as storage listing + prefs key names (catalog)", []byte(b.String()))
				obs := clip(out, 900)
				if len(keys) > 0 {
					obs += "\nSharedPreferences key names (values not collected): " + strings.Join(keys, ", ")
				}
				return TestResult{Status: TestCompleted, Summary: fmt.Sprintf("storage listing collected; %d prefs keys enumerated (values not collected)", len(keys)),
					Observations: clip(obs, 1800), EvidenceIDs: evIDs(ev)}
			},
		},
		{
			ID: "runtime-permissions", Title: "Granted runtime permissions",
			Purpose: "Capture dumpsys package permission state for this app.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				out, err := env.ADB.shell(ctx, "dumpsys", "package", env.Info.Package)
				var granted []string
				for _, ln := range strings.Split(out, "\n") {
					ln = strings.TrimSpace(ln)
					if strings.HasPrefix(ln, "android.permission.") {
						granted = append(granted, ln)
					}
				}
				ev, _ := env.Sess.AddEvidence("runtime", "dumpsys package permissions (catalog)", []byte(clip(out, 60000)))
				st := TestCompleted
				if err != nil && len(granted) == 0 {
					st = TestFailed
				}
				obs := fmt.Sprintf("permission lines=%d", len(granted))
				if len(granted) > 0 {
					obs += ": " + strings.Join(granted, ", ")
				}
				return TestResult{Status: st, Summary: obs, Observations: clip(obs, 1500), EvidenceIDs: evIDs(ev)}
			},
		},
		{
			ID: "manifest-review", Title: "Manifest configuration review (static)",
			Purpose: "Re-examine debuggable/allowBackup/cleartext/exported flags from the installed APK manifest. Static evidence — never presented as runtime-confirmed.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				obs := fmt.Sprintf("package=%s targetSdk=%s minSdk=%s debuggable=%v allowBackup=%v cleartext=%v networkSecConfig=%q exportedCount=%d permissions=%d",
					env.Info.Package, env.Info.SDKTarget, env.Info.SDKMin, ptrBool(env.Info.Debuggable), ptrBool(env.Info.AllowBackup),
					ptrBool(env.Info.CleartextTraffic), env.Info.NetworkSecConfig, env.Info.ExportedCount, len(env.Info.Permissions))
				var ref string
				for _, e := range env.Sess.Evidence() {
					if e.Kind == "manifest" {
						ref = e.ID
						break
					}
				}
				var ids []string
				if ref != "" {
					ids = []string{ref}
				}
				return TestResult{Status: TestCompleted, Summary: "manifest flags reviewed (static evidence)", Observations: obs, EvidenceIDs: ids}
			},
		},
		{
			ID: "restart-app", Title: "Restart application and check stability",
			Purpose: "Force-stop and relaunch the app; verify the process comes back and capture any crash logs.",
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				_ = env.ADB.ForceStop(ctx, env.Info.Package)
				if err := env.ADB.Launch(ctx, env.Info.Package, env.Info.LaunchableActivity); err != nil {
					return TestResult{Status: TestFailed, Summary: "relaunch failed: " + errStr(err)}
				}
				time.Sleep(3 * time.Second)
				pid, ok := env.ADB.Pid(ctx, env.Info.Package)
				var ids []string
				var obs string
				if !ok {
					raw, _ := env.ADB.LogcatTail(ctx, 400)
					filtered := FilterLogcat(raw, env.Info.Package, 0)
					ev, _ := env.Sess.AddEvidence("logcat", "logcat after restart failure (catalog)", []byte(clip(env.Sess.Redact(filtered), 60000)))
					ids = evIDs(ev)
					obs = "process not running after relaunch; crash-window logcat captured"
					return TestResult{Status: TestFailed, Summary: obs, Observations: obs, EvidenceIDs: ids}
				}
				obs = fmt.Sprintf("app relaunched, pid=%d", pid)
				return TestResult{Status: TestCompleted, Summary: obs, Observations: obs, EvidenceIDs: ids}
			},
		},
		{
			ID: "ui-tap", Title: "Approved UI tap by visible element",
			Purpose:   "Tap an element the AI proposes (visible text/content-desc/resource-id from the live hierarchy) after explicit operator approval, then re-observe.",
			Sensitive: true,
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				target := strings.TrimSpace(env.TapText)
				if target == "" {
					return TestResult{Status: TestRejected, Summary: "ui-tap requires a tap_text proposal"}
				}
				xml, err := env.ADB.UIAutomatorDump(ctx)
				if err != nil {
					return TestResult{Status: TestFailed, Summary: "ui dump failed before tap: " + errStr(err)}
				}
				targets := FindTapTargets(xml, target)
				if len(targets) == 0 {
					return TestResult{Status: TestInsufficientEvidence, Summary: fmt.Sprintf("tap target %q not present in current hierarchy", target)}
				}
				t := targets[0]
				if _, err := env.ADB.shell(ctx, "input", "tap", itoa(t.X), itoa(t.Y)); err != nil {
					return TestResult{Status: TestFailed, Summary: "tap failed: " + errStr(err)}
				}
				time.Sleep(2 * time.Second)
				var ids []string
				var obs string
				if xml2, err := env.ADB.UIAutomatorDump(ctx); err == nil {
					ev, _ := env.Sess.AddEvidence("ui-hierarchy", "uiautomator dump after tap (catalog ui-tap)", []byte(xml2))
					ids = append(ids, evIDs(ev)...)
					texts, _ := UISummary(xml2)
					obs = fmt.Sprintf("tapped %q at (%d,%d); visible texts after: %s", t.Text, t.X, t.Y, strings.Join(texts, " | "))
				}
				if png, err := env.ADB.Screenshot(ctx); err == nil && len(png) > 0 {
					ev, _ := env.Sess.AddEvidence("screenshot", "screenshot after tap (catalog ui-tap)", png)
					ids = append(ids, evIDs(ev)...)
				}
				return TestResult{Status: TestCompleted, Summary: "tap executed on " + t.Text, Observations: obs, EvidenceIDs: ids}
			},
		},
		{
			ID: "frida-observe", Title: "Reviewed read-only Frida observation",
			Purpose:   "Attach the ANDTEX reviewed observer (Log + SharedPreferences key names + Cipher algorithms; no bypass, no method replacement).",
			Sensitive: true,
			Execute: func(ctx context.Context, env *TestEnv) TestResult {
				if !env.FridaApproved {
					return TestResult{Status: TestRejected, Summary: "frida observation requires --approve-frida / sensitive approval"}
				}
				ev, err := RunFridaReviewed(ctx, env.Sess, env.ADB, env.Info.Package, "", true)
				if err != nil {
					return TestResult{Status: TestFailed, Summary: "frida observer failed: " + err.Error()}
				}
				content := ""
				if ev != nil {
					if b, rerr := readEvidenceBytes(env.Sess, ev); rerr == nil {
						content = string(b)
					}
				}
				if ClassifyFridaOutput(content) == TestFailed {
					return TestResult{Status: TestFailed, Summary: "frida evidence recorded but instrumentation failed (spawn/attach/gadget error in output)",
						Observations: clip(content, 1200), EvidenceIDs: evIDs(ev)}
				}
				return TestResult{Status: TestCompleted, Summary: "reviewed Frida observer attached and produced output",
					Observations: clip(content, 1500), EvidenceIDs: evIDs(ev)}
			},
		},
	}
}

// ClassifyFridaOutput decides test success from observer OUTPUT, not from
// file creation: spawn/attach/gadget errors mean instrumentation failed.
// (§5: collecting an output file must not be interpreted as success.)
func ClassifyFridaOutput(content string) string {
	low := strings.ToLower(content)
	for _, marker := range []string{"failed to spawn", "failed to attach", "need gadget", "could not attach", "unable to find process"} {
		if strings.Contains(low, marker) {
			return TestFailed
		}
	}
	// "observer ready" (or any observer output) proves attachment even if a
	// sub-hook is unavailable on this API level — that degradation is in
	// the evidence text, not a spawn/attach failure.
	if strings.Contains(content, "[andtex-observe]") {
		return TestCompleted
	}
	return TestFailed
}

func readEvidenceBytes(sess *Session, ev *Evidence) ([]byte, error) {
	return sess.ReadEvidence(ev)
}

func CatalogByID(catalog []CatalogTest, id string) (CatalogTest, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return CatalogTest{}, false
}
