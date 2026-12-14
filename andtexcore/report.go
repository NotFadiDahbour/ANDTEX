package andtexcore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WriteReports emits report.json, report.md, analysis.log, evidence/index.json
// and session.json into the session directory. Secrets are redacted and the
// API key is never written.
func WriteReports(sess *Session, res *Result) error {
	// Scrub: findings text passes through RedactText.
	for i := range res.Findings {
		f := &res.Findings[i]
		f.Description = RedactText(f.Description)
		f.Evidence = RedactText(f.Evidence)
		f.Impact = RedactText(f.Impact)
		f.Remediation = RedactText(f.Remediation)
	}
	if err := writeJSONIndent(filepath.Join(sess.Dir, "report.json"), res); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sess.Dir, "report.md"), []byte(RenderMarkdown(res)), 0o644); err != nil {
		return err
	}
	// Structured session history (events.jsonl): machine-readable proof of
	// AI participation during testing, for non-terminal consumers.
	if evBytes, err := json.MarshalIndent(res.Events, "", "  "); err == nil {
		var evl strings.Builder
		for _, e := range res.Events {
			b, _ := json.Marshal(e)
			evl.Write(b)
			evl.WriteString("\n")
		}
		_ = evBytes
		_ = os.WriteFile(filepath.Join(sess.Dir, "events.jsonl"), []byte(evl.String()), 0o644)
	}
	if err := writeJSONIndent(filepath.Join(sess.Dir, "session.json"), map[string]any{
		"session_id": res.SessionID, "andtex_version": res.ToolVersion,
		"started_at": res.StartedAt, "finished_at": res.FinishedAt,
		"apk": res.APK, "device": res.Device, "ai_provider": res.AIProvider,
		"ai_model": res.AIModel, "ai_status": res.AIStatus,
		"evidence_count": len(res.Evidence), "output_dir": res.OutputDir,
	}); err != nil {
		return err
	}
	return sess.WriteLog()
}

// RenderMarkdown renders the deliverable report, grouped by severity.
func RenderMarkdown(res *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ANDTEX Dynamic Security Analysis Report\n\n")
	fmt.Fprintf(&b, "- **Session**: `%s`\n- **ANDTEX version**: %s\n- **Started**: %s\n- **Finished**: %s\n", res.SessionID, res.ToolVersion, res.StartedAt, res.FinishedAt)
	if res.APK != nil {
		fmt.Fprintf(&b, "- **APK**: `%s` (package `%s`, version %s, sha256 `%s…`)\n", res.APK.Path, res.APK.Package, res.APK.VersionName, clip(res.APK.SHA256, 16))
		fmt.Fprintf(&b, "- **Permissions**: %s\n", strings.Join(res.APK.Permissions, ", "))
	}
	fmt.Fprintf(&b, "- **Emulator**: `%s` (%s)\n- **AI provider / model**: %s / %s (status: %s)\n- **AI mode**: %s\n", res.Device, res.Emulator, res.AIProvider, res.AIModel, res.AIStatus, nz(res.AIMode, "deterministic-only"))
	if res.KnowledgeVersion != "" || len(res.KnowledgeRefs) > 0 {
		fmt.Fprintf(&b, "- **Knowledge base**: version %s; records cited during testing: %s (retrieved tokens est. %d)\n", nz(res.KnowledgeVersion, "static-fallback"), strings.Join(res.KnowledgeRefs, ", "), res.Usage.KnowledgeTokens)
	}
	fmt.Fprintf(&b, "- **Token usage**: input %d, output %d; estimated API cost: %s\n- **AI requests**: testing=%d, reporting=%d (reporting is deterministic Go templates — always zero AI requests)\n\n", res.Usage.InputTokens, res.Usage.OutputTokens, costStr(res), res.Usage.Requests, res.AIReportingRequests)

	verified := 0
	for _, f := range res.Findings {
		if f.Verification == Verified {
			verified++
		}
	}
	fmt.Fprintf(&b, "## Summary\n\n%d finding(s), %d verified. Findings without collected evidence are never reported as verified; AI-only interpretations stay at \"potential\".\n\n", len(res.Findings), verified)

	order := []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInformational}
	sorted := append([]Finding(nil), res.Findings...)
	SortFindings(sorted)
	for _, sev := range order {
		var group []Finding
		for _, f := range sorted {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", strings.ToUpper(string(sev)))
		for _, f := range group {
			fmt.Fprintf(&b, "### %s — %s\n\n", f.ID, f.Title)
			fmt.Fprintf(&b, "- **Verification**: %s (source: %s, confidence: %s)\n- **Classification**: %s\n- **OWASP Mobile Top 10**: %s\n- **MASVS**: %s", f.Verification, f.Source, f.Confidence, nz(f.Classification, "potential_vulnerability"), nz(f.OWASP, "—"), nz(f.MASVS, "—"))
			if f.CWE != "" {
				fmt.Fprintf(&b, "\n- **CWE**: %s", f.CWE)
			}
			fmt.Fprintf(&b, "\n- **Description**: %s\n- **Evidence**: %s\n- **Evidence refs**: %s\n- **Impact**: %s\n- **Remediation**: %s\n", f.Description, f.Evidence, strings.Join(f.EvidenceRefs, ", "), f.Impact, f.Remediation)
			if f.Limitations != "" {
				fmt.Fprintf(&b, "- **Limitations**: %s\n", f.Limitations)
			}
			b.WriteString("\n")
		}
	}
	if len(res.Findings) == 0 {
		b.WriteString("## Informational\n\n_No security findings were verified from the collected evidence in this session._\n\n")
	}

	// Supervised testing timeline + executed catalog tests (§4/§6).
	if len(res.TestResults) > 0 || len(res.Events) > 0 {
		b.WriteString("## Supervised AI testing session\n\n")
		if res.AIMode == "ai-unavailable" {
			fmt.Fprintf(&b, "AI mode: **ai-unavailable**. AI-driven testing could NOT be performed in this session (provider unreachable/not configured); findings below are deterministic-only and are not presented as AI testing.\n\n")
		} else {
			fmt.Fprintf(&b, "AI mode: **%s**. The AI proposed tests from the approved catalog, each gated by operator approval; results below are the session's evidence base.\n\n", nz(res.AIMode, "deterministic-only"))
		}
		if len(res.TestResults) > 0 {
			b.WriteString("### Tests executed\n\n")
			for _, tr := range res.TestResults {
				fmt.Fprintf(&b, "- `%s` — status `%s` (%dms) evidence %s: %s\n", tr.TestID, tr.Status, tr.DurationMs, strings.Join(tr.EvidenceIDs, ","), tr.Summary)
			}
			b.WriteString("\n")
		}
		if len(res.Events) > 0 {
			b.WriteString("### Session timeline (structured history in `events.jsonl`)\n\n")
			for _, e := range res.Events {
				fmt.Fprintf(&b, "- `%s` **%s**", e.Time, e.Type)
				if e.TestID != "" {
					fmt.Fprintf(&b, " `%s`", e.TestID)
				}
				fmt.Fprintf(&b, " — %s\n", e.Detail)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## Analysis coverage\n\n")
	for _, c := range res.Coverage {
		fmt.Fprintf(&b, "- **%s**: `%s`", c.Area, c.Status)
		if c.Evidence != "" {
			fmt.Fprintf(&b, " (evidence %s)", c.Evidence)
		}
		if c.Note != "" {
			fmt.Fprintf(&b, " — %s", c.Note)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Evidence\n\n")
	for _, e := range res.Evidence {
		fmt.Fprintf(&b, "- `%s` [%s] %s — sha256 `%s…`, %d bytes, `%s`\n", e.ID, e.Kind, e.Label, clip(e.SHA256, 12), e.Size, e.Path)
	}
	if len(res.Errors) > 0 {
		b.WriteString("\n## Errors and incomplete checks\n\n")
		for _, e := range res.Errors {
			fmt.Fprintf(&b, "- %s\n", RedactText(e))
		}
	}
	b.WriteString("\n## Limitations\n\nDynamic analysis on one emulator, without TLS interception or credentialed flows unless supplied via --context/--tap-text. Absence of a finding is not proof of absence of a vulnerability.\n")
	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func costStr(res *Result) string {
	if !res.Usage.CostKnown {
		return "unknown (provider pricing unavailable)"
	}
	return fmt.Sprintf("$%.6f (estimated)", res.Usage.EstimatedCost)
}

// PrintTerminalSummary is the primary human output: findings by severity.
func PrintTerminalSummary(res *Result) {
	fmt.Println()
	fmt.Println("── ANDTEX findings ─────────────────────────────────────────")
	if len(res.Findings) == 0 {
		fmt.Println("  No vulnerabilities verified from collected evidence.")
	}
	order := []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInformational}
	sorted := append([]Finding(nil), res.Findings...)
	SortFindings(sorted)
	labels := map[Severity]string{SevCritical: "CRITICAL", SevHigh: "HIGH", SevMedium: "MEDIUM", SevLow: "LOW", SevInformational: "INFORMATIONAL"}
	for _, sev := range order {
		var group []Finding
		for _, f := range sorted {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Printf("  %s (%d)\n", labels[sev], len(group))
		for _, f := range group {
			fmt.Printf("    • [%s] %s  (%s, %s, evidence: %s)\n", f.ID, f.Title, f.Verification, f.Confidence, strings.Join(f.EvidenceRefs, ","))
		}
	}
	if len(res.TestResults) > 0 {
		fmt.Println("── Supervised tests executed ───────────────────────────────")
		for _, tr := range res.TestResults {
			fmt.Printf("  %-22s %-22s evidence=%s\n", tr.TestID, tr.Status, strings.Join(tr.EvidenceIDs, ","))
		}
	}
	fmt.Printf("  AI mode: %s (events: %d, see events.jsonl)\n", nz(res.AIMode, "deterministic-only"), len(res.Events))
	fmt.Println("── Coverage ────────────────────────────────────────────────")
	for _, c := range res.Coverage {
		fmt.Printf("  %-38s %s\n", c.Area, c.Status)
	}
	fmt.Println("── Usage ───────────────────────────────────────────────────")
	fmt.Printf("  AI: %s / %s (status %s)\n  Tokens: in=%d out=%d  Estimated cost: %s\n", res.AIProvider, res.AIModel, res.AIStatus, res.Usage.InputTokens, res.Usage.OutputTokens, costStr(res))
	fmt.Printf("  AI requests: testing=%d reporting=%d (reporting is deterministic, zero AI)\n", res.Usage.Requests, res.AIReportingRequests)
	fmt.Printf("  Session: %s\n  Report:  %s/report.md\n  JSON:    %s/report.json\n", res.SessionID, res.OutputDir, res.OutputDir)
	// Ensure deterministic ordering helper imported/used.
	_ = sort.Strings
}
