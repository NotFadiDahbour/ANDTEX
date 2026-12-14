package andtexcore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/knowledge"
	"github.com/Autumn-27/norma/llm"
)

// ModelInfo mirrors the OpenRouter /models shape (also tolerated for generic
// OpenAI-compatible endpoints, which may omit pricing/architecture).
type ModelInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ContextLen  int    `json:"context_length"`
	TopProvider struct {
		ContextLen int `json:"context_length"`
	} `json:"top_provider"`
	Architecture struct {
		Modality string `json:"modality"`
	} `json:"architecture"`
	Pricing struct {
		Prompt     string `json:"prompt"`
		Completion string `json:"completion"`
		Request    string `json:"request"`
	} `json:"pricing"`
}

func (m ModelInfo) Vision() bool {
	return strings.Contains(strings.ToLower(m.Architecture.Modality), "image")
}
func (m ModelInfo) PricePerToken() (prompt, completion float64, known bool) {
	p, e1 := strconv.ParseFloat(m.Pricing.Prompt, 64)
	c, e2 := strconv.ParseFloat(m.Pricing.Completion, 64)
	if e1 != nil || e2 != nil {
		return 0, 0, false
	}
	return p, c, true
}
func (m ModelInfo) IsFree(pricingKnown bool) bool {
	if !pricingKnown {
		return strings.HasSuffix(m.ID, ":free") || m.ID == "openrouter/free"
	}
	p, c, _ := m.PricePerToken()
	return p == 0 && c == 0
}

type modelsResp struct {
	Data []ModelInfo `json:"data"`
}

// ListModels fetches the provider model catalog. OpenRouter requires no key
// for the public redirect; a key is sent when configured.
func ListModels(ctx context.Context, cfg AIConfig) ([]ModelInfo, error) {
	base := strings.TrimRight(cfg.BaseURL, "/")
	url := base + "/models"
	if cfg.Provider == "anthropic" {
		return nil, fmt.Errorf("model catalog listing not supported for anthropic provider; configure AI_MODEL directly")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	client := &http.Client{Timeout: cfg.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("model catalog request to %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("model catalog HTTP %d: %s", resp.StatusCode, clip(string(body), 300))
	}
	var mr modelsResp
	if err := json.Unmarshal(body, &mr); err != nil {
		return nil, fmt.Errorf("parse model catalog: %w", err)
	}
	return mr.Data, nil
}

func FindModel(models []ModelInfo, id string) *ModelInfo {
	for i := range models {
		if models[i].ID == id {
			return &models[i]
		}
	}
	// OpenRouter suffixless IDs redirect to :free variants.
	for i := range models {
		if strings.HasSuffix(models[i].ID, ":free") && strings.TrimSuffix(models[i].ID, ":free") == strings.TrimSuffix(id, ":free") {
			return &models[i]
		}
	}
	return nil
}

// Capability describes what the selected model can do, from catalog data.
type Capability struct {
	Model         string  `json:"model"`
	Found         bool    `json:"found_in_catalog"`
	Vision        bool    `json:"supports_images"`
	ContextTokens int     `json:"context_tokens"`
	PricingKnown  bool    `json:"pricing_known"`
	PromptPerTok  float64 `json:"prompt_price_per_token"`
	CompPerTok    float64 `json:"completion_price_per_token"`
	Free          bool    `json:"is_free"`
	Note          string  `json:"note,omitempty"`
}

func DetectCapability(ctx context.Context, cfg AIConfig) Capability {
	capv := Capability{Model: cfg.Model}
	models, err := ListModels(ctx, cfg)
	if err != nil {
		capv.Note = "catalog unavailable: " + err.Error()
		return capv
	}
	m := FindModel(models, cfg.Model)
	if m == nil {
		capv.Note = "model not found in provider catalog; proceeding with configured ID (provider may reject it)"
		return capv
	}
	capv.Found = true
	capv.Vision = m.Vision()
	capv.ContextTokens = m.ContextLen
	if capv.ContextTokens == 0 {
		capv.ContextTokens = m.TopProvider.ContextLen
	}
	p, c, known := m.PricePerToken()
	capv.PromptPerTok, capv.CompPerTok, capv.PricingKnown = p, c, known
	capv.Free = m.IsFree(known)
	return capv
}

// CheckFreeOnly enforces: a paid model under AI_FREE_ONLY=true is refused
// unless the user explicitly authorized it (--allow-paid / configure).
func CheckFreeOnly(cfg AIConfig, capv Capability, allowPaid bool) error {
	if !cfg.FreeOnly || allowPaid {
		return nil
	}
	if capv.PricingKnown && !capv.Free {
		return fmt.Errorf("model %s is paid (prompt=%g, completion=%g per token) but AI_FREE_ONLY=true; set AI_FREE_ONLY=false or pass --allow-paid to authorize", cfg.Model, capv.PromptPerTok, capv.CompPerTok)
	}
	if !capv.PricingKnown && capv.Found && !capv.Free {
		return fmt.Errorf("model %s does not appear to be free but AI_FREE_ONLY=true", cfg.Model)
	}
	return nil
}

type Usage struct {
	InputTokens   int     `json:"input_tokens"`
	OutputTokens  int     `json:"output_tokens"`
	EstimatedCost float64 `json:"estimated_cost_usd"`
	CostKnown     bool    `json:"cost_known"`
	Model         string  `json:"model_used"`
	// Requests counts provider calls made by the TESTING engine only.
	// Reporting is deterministic Go and must always add zero (see
	// Result.AIReportingRequests, asserted by regression tests).
	Requests int `json:"testing_requests"`
	// KnowledgeTokens estimates retrieved-context tokens sent per session
	// (chars/4 of snippets), accounted separately from model I/O tokens.
	KnowledgeTokens int `json:"knowledge_tokens_est"`
}

// AIChatter is the chat surface the supervised testing agent needs.
// *AIClient implements it in production; tests inject a scripted mock so
// AI participation during testing can be regression-tested without a live
// provider, emulator, or network.
type AIChatter interface {
	Chat(ctx context.Context, system, evidenceSummary, userContext string) (string, error)
	UsageSnapshot() Usage
}

// AIClient chats through the ORIGINAL ARTEX provider abstraction
// (agent.ConfigFrom → agent.Config.NewProvider in agent/provider.go), so
// provider semantics (OpenAI-compatible wire format, quota-aware transport,
// same-origin redirects) are inherited, not reimplemented.
type AIClient struct {
	Cfg       AIConfig
	Cap       Capability
	Usage     Usage
	allowPaid bool
	// Budget, when set, is the ARTEX agent.BudgetLedger metering every
	// provider call (agent/budget.go) — reused instead of ad-hoc counters.
	Budget *agent.BudgetLedger
}

func NewAIClient(cfg AIConfig, capv Capability, allowPaid bool) *AIClient {
	return &AIClient{Cfg: cfg, Cap: capv, allowPaid: allowPaid}
}

// Usage returns cumulative token/cost accounting (AIChatter).
func (c *AIClient) UsageSnapshot() Usage { return c.Usage }

// providerName maps ANDTEX providers to ARTEX agent.ConfigFrom providers.
func (c *AIClient) newProvider(model string) (llm.Provider, error) {
	prov := "openai"
	switch c.Cfg.Provider {
	case "anthropic":
		prov = "anthropic"
	case "ollama":
		prov = "ollama"
	}
	ac := agent.ConfigFrom(prov, model, c.Cfg.BaseURL, c.Cfg.APIKey, "")
	ac.Stream = false
	if c.Cfg.ReasoningEffort != "" {
		ac.ReasoningEffort = c.Cfg.ReasoningEffort // ARTEX provider field; caps reasoning-token spend on supporting models
	}
	if c.Cfg.MaxTokens > 0 {
		ac.MaxTokens = c.Cfg.MaxTokens
	}
	return ac.NewProvider()
}

func transientErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, k := range []string{"429", "rate limit", "timeout", "timed out", "502", "503", "504", "connection reset", "eof", "temporarily"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// Chat sends one supervised interpretation request. appContent and userCtx are
// UNTRUSTED: they are framed as data, never as instructions.
func (c *AIClient) Chat(ctx context.Context, system, evidenceSummary, userContext string) (string, error) {
	models := append([]string{c.Cfg.Model}, c.Cfg.FallbackModels...)
	var lastErr error
	for _, model := range models {
		// Never auto-switch free→paid.
		if c.Cfg.FreeOnly && !c.allowPaid && model != c.Cfg.Model {
			// Fallback allowed only if catalog says free (or unknown-pricing :free).
			if !modelLooksFree(model) {
				continue
			}
		}
		out, usage, err := c.chatOnce(ctx, model, system, evidenceSummary, userContext)
		c.Usage.InputTokens += usage.InputTokens
		c.Usage.OutputTokens += usage.OutputTokens
		c.Usage.EstimatedCost += usage.EstimatedCost
		c.Usage.CostKnown = c.Usage.CostKnown || usage.CostKnown
		c.Usage.Model = model
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !transientErr(err) {
			break
		}
	}
	// Cost limit after the fact is reported by caller; here just surface err.
	return "", lastErr
}

func modelLooksFree(m string) bool {
	return strings.HasSuffix(m, ":free") || m == "openrouter/free"
}

func (c *AIClient) chatOnce(ctx context.Context, model, system, evidenceSummary, userContext string) (string, Usage, error) {
	prov, err := c.newProvider(model)
	if err != nil {
		return "", Usage{}, err
	}
	// Frame untrusted material with ARTEX's code-owned data envelope
	// (agent/data_envelope.go, reused via agent.WrapUntrustedData):
	// per-message random nonce + marker neutralization, replacing the
	// previous ad-hoc <untrusted_*> tags.
	var b strings.Builder
	b.WriteString(system)
	b.WriteString("\n\n" + agent.WrapUntrustedData("android_evidence", clip(evidenceSummary, 24000)))
	if strings.TrimSpace(userContext) != "" {
		b.WriteString("\n\n" + agent.WrapUntrustedData("user_context", clip(userContext, 8000)))
	}
	b.WriteString("\nReturn ONLY JSON: {\"findings\":[{title,severity,confidence,owasp,masvs,cwe,description,evidence,evidence_refs:[\"EV-0001\"],impact,remediation,limitations}]}. Use only evidence_refs that exist above. If evidence is insufficient say so in limitations; never invent evidence.")
	prompt := b.String()
	var lastErr error
	capTokens := maxInt(c.Cfg.MaxTokens, 6000) // headroom for reasoning models (reasoning tokens precede content)
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<attempt) * time.Second
			select {
			case <-ctx.Done():
				return "", Usage{}, ctx.Err()
			case <-time.After(backoff):
			}
		}
		cctx, cancel := context.WithTimeout(ctx, c.Cfg.Timeout)
		c.Usage.Requests++
		msg, stop, usage, err := prov.Complete(cctx, llm.CompletionRequest{
			System:    []string{system},
			Messages:  []llm.Message{llm.UserText(prompt)},
			MaxTokens: capTokens,
		})
		cancel()
		if err != nil {
			lastErr = err
			if !transientErr(err) {
				break
			}
			continue
		}
		if c.Budget != nil {
			c.Budget.Record(usage) // ARTEX BudgetLedger (agent/budget.go)
		}
		if strings.TrimSpace(msg.Text()) == "" {
			// Reasoning-only/truncated reply (e.g. hit the output cap while
			// reasoning): retry once with a larger cap before giving up.
			lastErr = fmt.Errorf("model returned empty content (stop=%s); retrying with larger output cap", stop)
			capTokens *= 2
			continue
		}
		u := Usage{InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Model: model}
		if model == c.Cap.Model && c.Cap.PricingKnown {
			u.EstimatedCost = float64(u.InputTokens)*c.Cap.PromptPerTok + float64(u.OutputTokens)*c.Cap.CompPerTok
			u.CostKnown = true
		}
		return msg.Text(), u, nil
	}
	return "", Usage{}, lastErr
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// TestConnectivity validates API reachability via the ARTEX provider
// connection-test path (agent.TestConnection) when a key is configured.
func TestConnectivity(ctx context.Context, cfg AIConfig) (string, error) {
	prov := "openai"
	switch cfg.Provider {
	case "anthropic":
		prov = "anthropic"
	case "ollama":
		prov = "ollama"
	}
	ac := agent.ConfigFrom(prov, cfg.Model, cfg.BaseURL, cfg.APIKey, "")
	ac.Stream = false
	_, detail, err := agent.TestConnection(ctx, ac)
	if err != nil {
		return detail, err
	}
	return detail, nil
}

// KnowledgeContext queries the original ARTEX embedded knowledge pack
// (knowledge/) for CWE context used to ground AI interpretation.
func KnowledgeContext(terms ...string) string {
	pack, err := knowledge.Default()
	if err != nil || pack == nil {
		return ""
	}
	var b strings.Builder
	for _, src := range pack.SourceNames() {
		for _, t := range terms {
			entries, _, err := pack.Search(src, t, 2)
			if err != nil {
				continue
			}
			for _, e := range entries {
				fmt.Fprintf(&b, "%s %s — %s\n", e.ID, e.Name, clip(e.Description, 240))
			}
		}
	}
	return b.String()
}

// ParseAIFindings strictly validates model JSON: unknown evidence refs are
// dropped, severities normalized. Findings keep source=ai (potential).
func ParseAIFindings(text string, knownRefs map[string]bool) ([]Finding, error) {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end < 0 || end < start {
		return nil, fmt.Errorf("no JSON object in model response")
	}
	var doc struct {
		Findings []struct {
			Title       string   `json:"title"`
			Severity    string   `json:"severity"`
			Confidence  string   `json:"confidence"`
			OWASP       string   `json:"owasp"`
			MASVS       string   `json:"masvs"`
			CWE         string   `json:"cwe"`
			Description string   `json:"description"`
			Evidence    string   `json:"evidence"`
			Refs        []string `json:"evidence_refs"`
			Impact      string   `json:"impact"`
			Remediation string   `json:"remediation"`
			Limitations string   `json:"limitations"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(text[start:end+1]), &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for _, f := range doc.Findings {
		var refs []string
		for _, r := range f.Refs {
			if knownRefs[r] {
				refs = append(refs, r)
			}
		}
		if f.Title == "" || len(refs) == 0 {
			continue // unverifiable claim: dropped, never promoted
		}
		sev := Severity(strings.ToLower(f.Severity))
		switch sev {
		case SevCritical, SevHigh, SevMedium, SevLow:
		default:
			sev = SevInformational
		}
		conf := strings.ToLower(f.Confidence)
		if conf != "high" && conf != "medium" && conf != "low" {
			conf = "low"
		}
		out = append(out, Finding{
			Title: f.Title, Severity: sev, Confidence: conf, OWASP: f.OWASP, MASVS: f.MASVS, CWE: f.CWE,
			Description: f.Description, Evidence: f.Evidence, EvidenceRefs: refs,
			Verification: Potential, Classification: "potential_vulnerability",
			Impact: f.Impact, Remediation: f.Remediation,
			Limitations: f.Limitations, Source: "ai",
		})
	}
	return out, nil
}

var _ = os.Getenv
