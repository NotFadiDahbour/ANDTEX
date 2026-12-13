package andtexcore

import (
	"regexp"

	"github.com/Autumn-27/artex/config"
)

// RedactText masks credential-shaped substrings in free-form text destined
// for logs/reports. URL userinfo/query secrets are handled per-URL by the
// original ARTEX config.Redact (config/config.go); bearer tokens, key=value
// secrets, and provider keys are masked here.
var (
	kvSecretRe   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization)\b\s*[:=]\s*("([^"]*)"|'([^']*)'|[^\s,;]+)`)
	bearerRe     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+`)
	urlTokRe     = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	skKeyRe      = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{8,}\b`)
	openRouterRe = regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9_\-]{8,}\b`)
)

func RedactText(s string) string {
	// Per-URL redaction via ARTEX config.Redact (DSN-aware), leaving prose intact.
	s = urlTokRe.ReplaceAllStringFunc(s, func(u string) string { return config.Redact(u) })
	s = bearerRe.ReplaceAllString(s, "Bearer ****")
	s = skKeyRe.ReplaceAllString(s, "sk-****")
	s = openRouterRe.ReplaceAllString(s, "sk-or-v1-****")
	s = kvSecretRe.ReplaceAllString(s, "$1=****")
	return s
}
