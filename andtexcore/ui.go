package andtexcore

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	nodeTextRe = regexp.MustCompile(`text="([^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"`)
	nodeDescRe = regexp.MustCompile(`content-desc="([^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"`)
	passwordRe = regexp.MustCompile(`(?i)password`)
)

// TapTarget is a uiautomator node center point matched by visible text.
type TapTarget struct {
	Text string
	X, Y int
}

var (
	nodeTagRe  = regexp.MustCompile(`<node [^>]*>`)
	attrTextRe = regexp.MustCompile(`\btext="([^"]*)"`)
	attrDescRe = regexp.MustCompile(`content-desc="([^"]*)"`)
	attrIDRe   = regexp.MustCompile(`resource-id="([^"]*)"`)
	attrBndRe  = regexp.MustCompile(`bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"`)
)

// FindTapTargets returns center points for nodes whose text, content-desc,
// or resource-id contains substr (case-insensitive). This is the ONLY
// interaction primitive ANDTEX offers: tapping operator-approved UI elements
// in the lab app.
func FindTapTargets(xml string, substr string) []TapTarget {
	needle := strings.ToLower(strings.TrimSpace(substr))
	if needle == "" {
		return nil
	}
	var out []TapTarget
	for _, node := range nodeTagRe.FindAllString(xml, -1) {
		label := ""
		for _, re := range []*regexp.Regexp{attrTextRe, attrDescRe, attrIDRe} {
			if m := re.FindStringSubmatch(node); m != nil && strings.Contains(strings.ToLower(m[1]), needle) {
				label = m[1]
				break
			}
		}
		if label == "" {
			continue
		}
		bm := attrBndRe.FindStringSubmatch(node)
		if bm == nil {
			continue
		}
		x1, _ := strconv.Atoi(bm[1])
		y1, _ := strconv.Atoi(bm[2])
		x2, _ := strconv.Atoi(bm[3])
		y2, _ := strconv.Atoi(bm[4])
		out = append(out, TapTarget{Text: label, X: (x1 + x2) / 2, Y: (y1 + y2) / 2})
	}
	return out
}

// escapeInputText prepares user-supplied lab text for `adb shell input text`:
// spaces become %s and shell metacharacters are backslash-escaped. The value
// comes only from the operator's CLI, never from the AI or the app.
func escapeInputText(s string) string {
	r := strings.NewReplacer("\\", "\\\\", " ", "%s", "\"", "\\\"", "'", "\\'", ";", "\\;", "&", "\\&", "|", "\\|", "`", "\\`", "$", "\\$")
	return r.Replace(s)
}

// UISummary extracts visible texts (first 40, capped) for evidence/AI context
// and flags unmasked password-looking fields.
func UISummary(xml string) (texts []string, passwordFieldUnmasked bool) {
	seen := map[string]bool{}
	for _, m := range nodeTextRe.FindAllStringSubmatch(xml, -1) {
		t := strings.TrimSpace(m[1])
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		texts = append(texts, t)
		if len(texts) >= 40 {
			break
		}
	}
	// Best effort: a password-labelled node whose text is non-empty literal
	// suggests unmasked display (inputType is not in the text regex above).
	for _, t := range texts {
		if passwordRe.MatchString(t) && len(t) > len("password")+2 {
			// "Password: hunter2" style literal
			passwordFieldUnmasked = true
		}
	}
	return texts, passwordFieldUnmasked
}
