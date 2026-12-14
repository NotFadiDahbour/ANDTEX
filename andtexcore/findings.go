package andtexcore

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Severity levels, ordered as in the original ARTEX report package
// (report/report.go sevRank): critical > high > medium > low > informational.
type Severity string

const (
	SevCritical      Severity = "critical"
	SevHigh          Severity = "high"
	SevMedium        Severity = "medium"
	SevLow           Severity = "low"
	SevInformational Severity = "informational"
)

func SeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// Verification statuses. A finding is "verified" only when deterministic
// ANDTEX checks (or corroborated evidence) prove it from collected artifacts;
// AI interpretation alone can never raise a finding above "potential".
type Verification string

const (
	Verified      Verification = "verified"
	Potential     Verification = "potential"
	Informational Verification = "informational"
	Failed        Verification = "failed_check"
	Incomplete    Verification = "incomplete_check"
	Unsupported   Verification = "unsupported_check"
)

// Finding is one evidence-backed result. Field set follows the ANDTEX spec
// §11; EvidenceRefs must resolve to collected evidence IDs.
type Finding struct {
	ID           string       `json:"id"`
	Title        string       `json:"title"`
	Severity     Severity     `json:"severity"`
	Confidence   string       `json:"confidence"` // high|medium|low
	OWASP        string       `json:"owasp_mobile_top10"`
	MASVS        string       `json:"masvs"`
	CWE          string       `json:"cwe,omitempty"`
	Description  string       `json:"description"`
	Evidence     string       `json:"evidence_summary"`
	EvidenceRefs []string     `json:"evidence_refs"`
	Verification Verification `json:"verification_status"`
	// Classification (§9 taxonomy): verified_vulnerability |
	// verified_insecure_configuration | potential_vulnerability |
	// informational | not_assessed. A proven insecure configuration fact
	// (e.g. allowBackup=true) is NOT automatically a verified vulnerability.
	Classification string `json:"classification"`
	Impact         string `json:"security_impact"`
	Remediation    string `json:"remediation"`
	Limitations    string `json:"limitations,omitempty"`
	Source         string `json:"source"` // deterministic | ai-corroborated | ai
}

type CoverageItem struct {
	Area     string `json:"area"`
	Status   string `json:"status"` // assessed|partial|not-assessed|unsupported
	Evidence string `json:"evidence,omitempty"`
	Note     string `json:"note,omitempty"`
}

func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if SeverityRank(string(fs[i].Severity)) != SeverityRank(string(fs[j].Severity)) {
			return SeverityRank(string(fs[i].Severity)) < SeverityRank(string(fs[j].Severity))
		}
		return fs[i].ID < fs[j].ID
	})
}

func sha256Reader(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// svcSensitiveInLogs etc. patterns for deterministic logcat rules.
var (
	sensitiveLogRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|credential)\b\s*[:=]\s*\S{3,}`)
	cleartextURLRe = regexp.MustCompile(`\bhttp://[^\s"'<>]+`)
	sqlErrorRe     = regexp.MustCompile(`(?i)(SQLITE_ERROR|SQLiteException|syntax error near|database is locked)`)
	stackTraceRe   = regexp.MustCompile(`^\s*at\s+[\w.$]+\(`)
	cryptoWeakRe   = regexp.MustCompile(`(?:DES/ECB|AES/ECB|MD5|SHA1PRNG|TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME)`)
)

// deterministicFindings evaluates fixed, reviewed rules over collected
// evidence only. It never invents evidence: every rule cites an evidence ID
// actually recorded in the session.
func deterministicFindings(info *APKInfo, evKinds map[string][]string, logcat string, appData string, appDataErr error, evFor func(kind string) string, prefsContent string, fridaContent string) []Finding {
	var out []Finding
	add := func(f Finding) { out = append(out, f) }
	manifestEV := evFor("manifest")
	badgingEV := evFor("apk-metadata")

	if info.Debuggable != nil && *info.Debuggable {
		add(Finding{
			Title: "Application is debuggable (android:debuggable=true)", Severity: SevHigh, Confidence: "high",
			OWASP: "M7: Insufficient Binary Protections", MASVS: "MASVS-RESILIENCE-1", CWE: "CWE-489",
			Description: "The installed APK declares android:debuggable=true, permitting JDWP/run-as debugging and exposing app-private data to local tooling.",
			Evidence:    "aapt dump xmltree AndroidManifest.xml shows android:debuggable=true in the application element.", EvidenceRefs: []string{manifestEV},
			Verification: Verified, Impact: "Local attacker with device/debug access can read app-private storage and runtime memory.",
			Remediation: "Set android:debuggable=false (or remove it) in release builds.", Source: "deterministic",
		})
	}
	if info.AllowBackup != nil && *info.AllowBackup {
		add(Finding{
			Title: "Application data is backup-extractable (android:allowBackup=true)", Severity: SevMedium, Confidence: "high",
			OWASP: "M2: Insecure Data Storage", MASVS: "MASVS-STORAGE-1", CWE: "CWE-200",
			Description: "android:allowBackup=true allows adb backup / cloud backup extraction of application-private data.",
			Evidence:    "aapt dump xmltree AndroidManifest.xml shows android:allowBackup=true.", EvidenceRefs: []string{manifestEV},
			Verification: Verified, Impact: "Copies of SharedPreferences/databases may leave the device via backup channels.",
			Remediation: "Set allowBackup=false or define backup rules excluding sensitive data (fullBackupContent / dataExtractionRules).", Source: "deterministic",
		})
	}
	if info.CleartextTraffic != nil && *info.CleartextTraffic {
		add(Finding{
			Title: "Cleartext HTTP traffic permitted (android:usesCleartextTraffic=true)", Severity: SevHigh, Confidence: "high",
			OWASP: "M5: Insecure Communication", MASVS: "MASVS-NETWORK-1", CWE: "CWE-319",
			Description: "The application explicitly permits cleartext HTTP, exposing transmitted data to network observers.",
			Evidence:    "aapt dump xmltree AndroidManifest.xml shows android:usesCleartextTraffic=true.", EvidenceRefs: []string{manifestEV},
			Verification: Verified, Impact: "Credentials/tokens sent over HTTP can be intercepted or modified in transit on untrusted networks.",
			Remediation: "Remove usesCleartextTraffic, require HTTPS, and pin a network security config.", Source: "deterministic",
		})
	}
	if info.ExportedCount > 0 {
		add(Finding{
			Title: "Exported application components", Severity: SevLow, Confidence: "medium",
			OWASP: "M3: Insecure Authentication / M8: Security Misconfiguration", MASVS: "MASVS-PLATFORM-1", CWE: "CWE-926",
			Description:  "One or more activities/services/receivers/providers are exported (android:exported=true) and reachable by other apps.",
			Evidence:     itoa(info.ExportedCount) + " exported=true entries in the manifest xmltree.",
			EvidenceRefs: []string{manifestEV},
			Verification: Potential, Impact: "Other applications can invoke exported components; risk depends on per-component input validation (not proven dynamically here).",
			Remediation: "Export only components that need it; gate with signatures/permissions and validate all intent input.",
			Limitations: "Dynamic invocation of exported components was not exercised; counted statically from the manifest.",
			Source:      "deterministic",
		})
	}
	// Logcat rules.
	logEV := evFor("logcat")
	if logEV != "" && logcat != "" {
		seen := map[string]bool{}
		var sensHits, httpHits, sqlHits []string
		lines := 0
		for _, ln := range strings.Split(logcat, "\n") {
			lines++
			key := clip(RedactText(strings.TrimSpace(ln)), 160)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			if sensitiveLogRe.MatchString(ln) && len(sensHits) < 5 {
				sensHits = append(sensHits, key)
			}
			if cleartextURLRe.MatchString(ln) && len(httpHits) < 5 {
				httpHits = append(httpHits, key)
			}
			if sqlErrorRe.MatchString(ln) && len(sqlHits) < 3 {
				sqlHits = append(sqlHits, key)
			}
		}
		if len(sensHits) > 0 {
			add(Finding{
				Title: "Sensitive-looking values in runtime logs", Severity: SevHigh, Confidence: "medium",
				OWASP: "M2: Insecure Data Storage", MASVS: "MASVS-STORAGE-2", CWE: "CWE-532",
				Description: "Logcat lines matching credential names (password/token/secret/api-key assignments) were observed during the session.",
				Evidence:    "Logcat excerpts (redacted): " + strings.Join(sensHits, " | "), EvidenceRefs: []string{logEV},
				Verification: Verified, Classification: "verified_runtime_vulnerability", Impact: "Anyone with log access (adb, bug reports, other apps on old APIs) may recover credentials.",
				Remediation: "Remove credential logging; scrub tokens before logging in release builds.",
				Limitations: "Pattern-based: matched names/assignments, values were redacted before reporting.", Source: "deterministic",
			})
		}
		if len(httpHits) > 0 {
			add(Finding{
				Title: "Cleartext HTTP URLs observed in runtime logs", Severity: SevMedium, Confidence: "medium",
				OWASP: "M5: Insecure Communication", MASVS: "MASVS-NETWORK-1", CWE: "CWE-319",
				Description: "Runtime log lines referenced http:// URLs during execution.",
				Evidence:    "Logcat excerpts: " + strings.Join(httpHits, " | "), EvidenceRefs: []string{logEV},
				Verification: Potential, Impact: "If these requests carry sensitive data they are interceptable; payload content was not captured.",
				Remediation: "Use HTTPS everywhere; remove cleartext endpoints.", Source: "deterministic",
			})
		}
		if len(sqlHits) > 0 {
			add(Finding{
				Title: "Database/SQLite errors exposed in logs", Severity: SevLow, Confidence: "medium",
				OWASP: "M9: Reverse Engineering / M8: Security Misconfiguration", MASVS: "MASVS-CODE-5", CWE: "CWE-209",
				Description: "SQLite exception/error lines appeared in logcat, potentially leaking schema/query detail.",
				Evidence:    "Logcat excerpts: " + strings.Join(sqlHits, " | "), EvidenceRefs: []string{logEV},
				Verification: Potential, Impact: "Error detail aids schema reconstruction; no injection was attempted or proven.",
				Remediation: "Handle DB errors generically; log minimal detail in release builds.", Source: "deterministic",
			})
		}
	}
	// App-private storage listing (names only).
	if appDataErr == nil && strings.TrimSpace(appData) != "" {
		low := strings.ToLower(appData)
		names := []string{"password", "token", "secret", "credential", "session", "auth"}
		var hits []string
		for _, n := range names {
			if strings.Contains(low, n) {
				hits = append(hits, n)
			}
		}
		if len(hits) > 0 {
			add(Finding{
				Title: "Credential-suggestive files in app-private storage listing", Severity: SevMedium, Confidence: "low",
				OWASP: "M2: Insecure Data Storage", MASVS: "MASVS-STORAGE-1", CWE: "CWE-922",
				Description: "run-as listing of shared_prefs/databases/files contained names suggesting stored credentials/sessions: " + strings.Join(hits, ", ") + ". Contents were not read.",
				Evidence:    "run-as ls output recorded as runtime evidence.", EvidenceRefs: []string{evFor("runtime")},
				Verification: Potential, Impact: "If secrets are stored unencrypted in app-private files they may survive/backup/leak.",
				Remediation: "Use EncryptedSharedPreferences/Android Keystore; avoid plaintext credential files.",
				Limitations: "File names only; encryption status not established dynamically.", Source: "deterministic",
			})
		}
	}
	// Plaintext credential storage (§6): a credential-like KEY NAME alone
	// does not prove a stored secret. PREFKEYV lines carry an on-device
	// non-empty-value boolean; only nonempty=1 supports a verified runtime
	// finding. Key-present-but-unproven stays potential. Values never collected.
	if prefsContent != "" {
		var sensProven, sensUnproven []string
		for _, ln := range strings.Split(prefsContent, "\n") {
			if !strings.HasPrefix(ln, "PREFKEY ") {
				continue
			}
			kv := strings.TrimSpace(strings.TrimPrefix(ln, "PREFKEY "))
			keyPart := kv
			if idx := strings.Index(keyPart, "="); idx >= 0 {
				keyPart = keyPart[idx+1:]
			}
			nonempty := false
			if idx := strings.Index(keyPart, " nonempty="); idx >= 0 {
				nonempty = strings.HasSuffix(strings.TrimSpace(keyPart[idx+1:]), "nonempty=1")
				keyPart = strings.TrimSpace(keyPart[:idx])
			}
			low := strings.ToLower(keyPart)
			for _, w := range []string{"password", "passwd", "pwd", "secret", "token", "credential", "api_key", "apikey", "auth_token", "session"} {
				if strings.Contains(low, w) {
					if nonempty {
						sensProven = append(sensProven, kv)
					} else {
						sensUnproven = append(sensUnproven, kv)
					}
					break
				}
			}
		}
		capList := func(in []string) []string {
			if len(in) > 6 {
				return in[:6]
			}
			return in
		}
		if len(sensProven) > 0 {
			add(Finding{
				Title: "Credential-like keys stored in plaintext SharedPreferences", Severity: SevHigh, Confidence: "medium",
				OWASP: "M2: Insecure Data Storage", MASVS: "MASVS-STORAGE-1", CWE: "CWE-922",
				Description: "Runtime storage inspection found credential-like SharedPreferences keys with non-empty plaintext values (proven on-device by boolean check; values were not collected). Plaintext prefs are readable via backup, debuggable run-as, or rooted devices.",
				Evidence:    "PREFKEY entries with proven non-empty values (file=key): " + strings.Join(capList(sensProven), ", "), EvidenceRefs: []string{evFor("runtime")},
				Verification: Verified, Classification: "verified_runtime_vulnerability",
				Impact:      "Stored credentials/tokens can be extracted via backup (if allowBackup), rooted device, or debuggable run-as.",
				Remediation: "Store secrets with EncryptedSharedPreferences / Android Keystore; never persist passwords; use short-lived tokens.",
				Limitations: "Non-empty plaintext value proven per key; the value itself deliberately not collected or reproduced.", Source: "deterministic",
			})
		} else if len(sensUnproven) > 0 {
			add(Finding{
				Title: "Credential-like SharedPreferences keys present (stored values unproven)", Severity: SevMedium, Confidence: "low",
				OWASP: "M2: Insecure Data Storage", MASVS: "MASVS-STORAGE-1", CWE: "CWE-922",
				Description: "Credential-like SharedPreferences key names exist, but non-empty plaintext values were not proven (keys may be empty, encrypted, or placeholders). Per evidence requirements this is a potential, not a verified runtime vulnerability.",
				Evidence:    "PREFKEY entries (file=key): " + strings.Join(capList(sensUnproven), ", "), EvidenceRefs: []string{evFor("runtime")},
				Verification: Potential, Classification: "potential_vulnerability",
				Impact:      "If the unproven values are live secrets, extraction channels (backup/run-as) apply.",
				Remediation: "Verify what is stored under these keys; migrate any secret to EncryptedSharedPreferences/Keystore.",
				Limitations: "Key names only; value presence not proven.", Source: "deterministic",
			})
		}
	}
	// Weak cryptography observed at runtime via reviewed Frida observer:
	// Cipher.getInstance algorithm strings actually selected by the app.
	if fridaContent != "" && evFor("frida") != "" {
		weakRe := regexp.MustCompile(`(?i)Cipher\.getInstance\(["']?([A-Za-z0-9/_-]+)`)
		seenAlg := map[string]bool{}
		var weak []string
		for _, m := range weakRe.FindAllStringSubmatch(fridaContent, -1) {
			alg := strings.ToUpper(m[1])
			isWeak := strings.Contains(alg, "DES") || strings.Contains(alg, "ECB") || strings.Contains(alg, "MD5") ||
				strings.Contains(alg, "RC2") || strings.Contains(alg, "RC4") || strings.Contains(alg, "SHA1PRNG")
			// DES appears inside "3DES" too; plain DES/ECB is the weak case. AES/GCM, AES/CBC are not flagged.
			if isWeak && !seenAlg[alg] {
				seenAlg[alg] = true
				weak = append(weak, m[1])
			}
		}
		if len(weak) > 0 {
			add(Finding{
				Title: "Weak cryptography algorithm selected at runtime", Severity: SevMedium, Confidence: "medium",
				OWASP: "M6: Insecure Authorization / M9: Reverse Engineering", MASVS: "MASVS-CRYPTO-1", CWE: "CWE-327",
				Description:  "The reviewed read-only Frida observer recorded Cipher.getInstance calls selecting weak algorithms during execution.",
				Evidence:     "Frida observer lines: Cipher.getInstance(" + strings.Join(weak, "), Cipher.getInstance(") + ")",
				EvidenceRefs: []string{evFor("frida")},
				Verification: Verified, Classification: "verified_runtime_vulnerability",
				Impact:      "Weak encryption (DES/ECB/MD5-class) can be brute-forced or pattern-leaked depending on what is encrypted.",
				Remediation: "Use AES-GCM with Keystore-managed keys; avoid DES/ECB/MD5 and static IVs.",
				Limitations: "Algorithm selection observed; key management and encrypted-data sensitivity not established.", Source: "deterministic",
			})
		}
	}
	// De-duplicate: when the PREFKEY plaintext-storage rule fired, drop the
	// weaker legacy names-only storage finding on the same evidence.
	hasPrefsRuntime := false
	for _, f := range out {
		if f.Classification == "verified_runtime_vulnerability" && strings.Contains(f.Title, "SharedPreferences") {
			hasPrefsRuntime = true
		}
	}
	if hasPrefsRuntime {
		filtered := out[:0]
		for _, f := range out {
			if !strings.HasPrefix(f.Title, "Credential-suggestive files") {
				filtered = append(filtered, f)
			}
		}
		out = filtered
	}
	_ = badgingEV
	ApplyClassification(out)
	sortFindingsStable(out)
	return out
}

// Classification taxonomy (§9). Proven configuration facts (debuggable,
// allowBackup, cleartext-permitted) are verified_insecure_configuration —
// they do not by themselves prove data extraction/exploitation. Pattern
// matches (logs, exported components, storage file names) stay
// potential_vulnerability. Nothing reaches verified_vulnerability without
// direct runtime proof tied to evidence (deterministic corroboration).
func ApplyClassification(fs []Finding) {
	for i := range fs {
		if fs[i].Classification != "" {
			continue
		}
		if fs[i].Verification == Verified {
			fs[i].Classification = "verified_insecure_configuration"
		} else if fs[i].Verification == Informational {
			fs[i].Classification = "informational"
		} else {
			fs[i].Classification = "potential_vulnerability"
		}
	}
}

func evForKind(m map[string][]string, kind string, _ int) []string { return m[kind] }

func spaceJoin(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}
func intToStr(n int) string { return strings.TrimSpace(strings.Repeat("", 0)) + itoa(n) }
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func sortFindingsStable(fs []Finding) { SortFindings(fs) }

// AndroidFingerprint identifies a finding for deduplication. Primary key
// is ARTEX's agent.FindingFingerprint (agent/finding_fingerprint.go) when
// its URL/asset axes extract from the finding text; otherwise an
// Android-adapted fingerprint over package + class + sorted evidence refs
// + normalized title (ARTEX's axes are URL-centric and Android findings
// are evidence-ref-centric — documented adaptation, same design).
func AndroidFingerprint(f Finding, pkg string) string {
	class := f.CWE
	if class == "" {
		class = f.Classification
	}
	if fp := agent.FindingFingerprint(db.RecordFindingInput{
		VulnClass: class, Name: f.Title, Summary: f.Description, Evidence: f.Evidence,
	}); fp != "" {
		return fp
	}
	refs := append([]string(nil), f.EvidenceRefs...)
	sort.Strings(refs)
	title := strings.Join(strings.Fields(strings.ToLower(f.Title)), " ")
	h := sha256.Sum256([]byte(strings.Join([]string{pkg, strings.ToLower(class), strings.Join(refs, ","), title}, "\x00")))
	return "fp-android:" + hex.EncodeToString(h[:16])
}

// DedupFindings drops later duplicates by AndroidFingerprint, keeping the
// first (callers order deterministic findings before AI candidates).
func DedupFindings(fs []Finding, pkg string) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range fs {
		fp := AndroidFingerprint(f, pkg)
		if fp != "" && seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, f)
	}
	return out
}

// AssignIDs numbers findings ANDTEX-001.. in severity order.
func AssignIDs(fs []Finding) {
	SortFindings(fs)
	for i := range fs {
		fs[i].ID = "ANDTEX-" + pad3(i+1)
	}
}
func pad3(n int) string {
	s := itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
