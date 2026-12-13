package andtexcore

import (
	"strings"
)

// SecurityKB is a compact, structured slice of OWASP MASVS / MASTG / CWE
// guidance used to ground AI evaluations. Only the entries relevant to the
// current test/observations are sent (never the whole base), keeping token
// cost bounded. Sources: OWASP MASVS (storage/network/crypto/code/vuln
// requirements), OWASP MASTG test cases, CWE-200/319/327/359/532/798/926,
// Android platform security guidance — paraphrased, generic, no
// application-specific content.
type kbEntry struct {
	Keywords []string
	Text     string
}

var securityKB = []kbEntry{
	{[]string{"logcat", "password", "token", "secret", "credential", "log"},
		"MASVS-STORAGE-2 / CWE-532: sensitive data must not be logged. A log line from the app PID containing a credential name assigned a value is runtime proof of the logging weakness; pattern-only similarity is not. MASTG: check log output during sensitive flows."},
	{[]string{"shared_prefs", "storage", "preference", "plaintext", "stored"},
		"MASVS-STORAGE-1 / CWE-922: sensitive data at rest must be encrypted (Android Keystore / EncryptedSharedPreferences). Key NAMES like password/token present in plaintext prefs is strong evidence; proving value secrecy needs content, which ANDTEX records only as key names."},
	{[]string{"http://", "cleartext", "network", "traffic", "tls", "ssl"},
		"MASVS-NETWORK-1/2 / CWE-319: cleartext HTTP must not carry sensitive data; usesCleartextTraffic=true is an insecure configuration, an observed http:// request in app logs is a potential issue unless payload sensitivity is shown. TLS pinning bypass is out of scope."},
	{[]string{"cipher", "crypto", "des", "ecb", "md5", "sha1", "encrypt", "hash"},
		"MASVS-CRYPTO-1/2 / CWE-327 CWE-338: weak algorithms (DES, ECB mode, MD5 for security, static IV/keys, SHA1PRNG) are insecure crypto. Observing Cipher.getInstance(\"DES/ECB...\") at runtime is runtime proof the algorithm was selected; it does not alone prove keys/data sensitivity."},
	{[]string{"exported", "intent", "component", "provider", "receiver", "service"},
		"MASVS-PLATFORM-1 / CWE-926: exported components must validate input and be permission-gated. Exported=true alone is only a potential; unauthorized access requires invocation evidence, which ANDTEX does not perform."},
	{[]string{"backup", "allowbackup", "fullbackup"},
		"MASVS-STORAGE-1 / CWE-200: allowBackup=true permits adb/cloud backup of app data — an insecure configuration when sensitive data may be present. It does not prove any specific secret was extracted."},
	{[]string{"debuggable", "jdwp", "run-as"},
		"MASVS-RESILIENCE-1 / CWE-489: debuggable release builds expose app-private data and runtime to local tooling — verified insecure configuration. Impact requires local/debug access."},
	{[]string{"sql", "sqlite", "database", "query"},
		"MASVS-CODE-5 / CWE-209: verbose DB errors aid schema reconstruction (potential). SQL injection requires query-level proof with attacker-controlled input reaching a query — error text alone is not injection."},
	{[]string{"webview", "xss", "javascript"},
		"MASVS-CODE-4 / CWE-79: WebViews with JavaScript enabled on untrusted content risk XSS/bridge abuse. Requires observing the WebView loading untrusted content with JS enabled."},
	{[]string{"permission", "runtime-permissions"},
		"MASVS-PLATFORM-2: dangerous permissions should be requested at runtime with justification. Over-privilege is assessed against actual functionality — a granted permission alone is not a vulnerability."},
	{[]string{"frida", "hook", "instrument"},
		"MASTG Frida guidance: runtime hooks reveal actual API/algorithm usage. Hook output proves the hooked call happened; never treat hook presence or file creation as a weakness by itself."},
}

// KBFor returns capped relevant guidance for a collection of context strings
// (test ids + observation text). Bounded to ~1100 chars total.
func KBFor(contexts ...string) string {
	joined := strings.ToLower(strings.Join(contexts, " "))
	var hits []string
	total := 0
	for _, e := range securityKB {
		for _, kw := range e.Keywords {
			if strings.Contains(joined, kw) {
				hits = append(hits, e.Text)
				total += len(e.Text)
				break
			}
		}
		if total > 1100 {
			break
		}
	}
	if len(hits) == 0 {
		return ""
	}
	return "Relevant security requirements (grounding, not findings):\n" + strings.Join(hits, "\n")
}
