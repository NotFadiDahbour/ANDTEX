// Package andtex adapts ARTEX reusable infrastructure (model-provider
// abstraction in agent/, knowledge pack, evidence content-addressing, report
// severity ordering, config redaction) to Android dynamic analysis on a
// designated laboratory emulator. See ARCHITECTURE_ANALYSIS.md.
package andtexcore

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// AIConfig is the model-provider configuration, loaded from the environment,
// a .env file, or CLI overrides (in that precedence order).
type AIConfig struct {
	Provider        string // openrouter (default) | openai-compatible | nvidia | anthropic | ollama
	BaseURL         string
	APIKey          string
	Model           string
	FreeOnly        bool
	MaxCostUSD      float64
	Timeout         time.Duration
	MaxTokens       int
	ReasoningEffort string // ""=provider default; "low" caps reasoning spend (token efficiency)
	FallbackModels  []string
	KBEnabled       bool
	KBMaxDocs       int
	KBBudgetTokens  int
	KBIndexPath     string
	TokenBudget     int // ARTEX BudgetLedger task token cap; 0 = unlimited
}

func (c AIConfig) Configured() bool { return c.Model != "" && (c.APIKey != "" || c.isKeyless()) }
func (c AIConfig) isKeyless() bool  { return c.Provider == "ollama" }

// LoadDotEnv reads KEY=VALUE lines (with optional quotes/comments) from path
// and sets them in the process environment only when unset. Returns keys set.
func LoadDotEnv(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var set []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if os.Getenv(k) == "" && v != "" {
			os.Setenv(k, v)
			set = append(set, k)
		}
	}
	return set, nil
}

// DefaultDotEnvPath returns .env next to the executable (via ARTEX config
// BaseDir semantics: CWD when run via `go run`) or in the working directory.
func DefaultDotEnvPath() string {
	if v := os.Getenv("ANDTEX_ENV_FILE"); v != "" {
		return v
	}
	return ".env"
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return def
}

// LoadAIConfig resolves AI settings: env/.env defaults, then CLI overrides.
// Empty override fields keep the configured value.
type Overrides struct {
	Provider, BaseURL, APIKey, Model string
	FreeOnly                         *bool
	MaxCost                          *float64
	Timeout                          time.Duration
	MaxTokens                        int
	FallbackModels                   []string
}

func LoadAIConfig(ov Overrides) AIConfig {
	c := AIConfig{
		Provider:       "openrouter",
		BaseURL:        "https://openrouter.ai/api/v1",
		Model:          "openrouter/free",
		FreeOnly:       true,
		MaxCostUSD:     0,
		Timeout:        120 * time.Second,
		KBEnabled:      true,
		KBMaxDocs:      4,
		KBBudgetTokens: 2000,
		KBIndexPath:    "knowledge/index/security.db",
	}
	if v := os.Getenv("ANDTEX_KB_INDEX"); v != "" {
		c.KBIndexPath = v
	}
	c.KBEnabled = envBool("AI_KB_ENABLED", c.KBEnabled)
	if v := os.Getenv("AI_KB_MAX_DOCS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.KBMaxDocs = n
		}
	}
	if v := os.Getenv("AI_KB_BUDGET_TOKENS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.KBBudgetTokens = n
		}
	}
	if v := os.Getenv("AI_PROVIDER"); v != "" {
		c.Provider = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("AI_BASE_URL"); v != "" {
		c.BaseURL = v
	}
	if v := os.Getenv("AI_API_KEY"); v != "" {
		c.APIKey = v
	} else if v := os.Getenv("OPENROUTER_API_KEY"); v != "" {
		c.APIKey = v
	}
	if v := os.Getenv("AI_MODEL"); v != "" {
		c.Model = v
	}
	c.FreeOnly = envBool("AI_FREE_ONLY", c.FreeOnly)
	if v := os.Getenv("AI_MAX_COST"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			c.MaxCostUSD = f
		}
	}
	if v := os.Getenv("AI_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.Timeout = time.Duration(n) * time.Second
		}
	}
	if v := os.Getenv("AI_MAX_TOKENS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.MaxTokens = n
		}
	}
	if v := os.Getenv("AI_TOKEN_BUDGET"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.TokenBudget = n
		}
	}
	if v := os.Getenv("AI_REASONING_EFFORT"); v != "" {
		c.ReasoningEffort = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("AI_FALLBACK_MODELS"); v != "" {
		for _, m := range strings.Split(v, ",") {
			if m = strings.TrimSpace(m); m != "" {
				c.FallbackModels = append(c.FallbackModels, m)
			}
		}
	}
	// Provider defaults for non-OpenRouter providers.
	switch c.Provider {
	case "nvidia":
		if os.Getenv("AI_BASE_URL") == "" {
			c.BaseURL = "https://integrate.api.nvidia.com/v1"
		}
		if c.Model == "openrouter/free" {
			c.Model = ""
		}
	case "openai-compatible", "openai":
		c.Provider = "openai-compatible"
		if os.Getenv("AI_BASE_URL") == "" {
			c.BaseURL = "https://api.openai.com/v1"
		}
	case "anthropic":
		if os.Getenv("AI_BASE_URL") == "" {
			c.BaseURL = "https://api.anthropic.com"
		}
	}
	apply := func(dst *string, v string) {
		if strings.TrimSpace(v) != "" {
			*dst = v
		}
	}
	apply(&c.Provider, ov.Provider)
	c.Provider = strings.ToLower(c.Provider)
	apply(&c.BaseURL, ov.BaseURL)
	apply(&c.APIKey, ov.APIKey)
	apply(&c.Model, ov.Model)
	if ov.FreeOnly != nil {
		c.FreeOnly = *ov.FreeOnly
	}
	if ov.MaxCost != nil {
		c.MaxCostUSD = *ov.MaxCost
	}
	if ov.Timeout > 0 {
		c.Timeout = ov.Timeout
	}
	if ov.MaxTokens > 0 {
		c.MaxTokens = ov.MaxTokens
	}
	if len(ov.FallbackModels) > 0 {
		c.FallbackModels = ov.FallbackModels
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	return c
}

// SaveDotEnv writes the AI configuration to path with 0600 permissions.
func SaveDotEnv(path string, c AIConfig) error {
	fallbacks := strings.Join(c.FallbackModels, ",")
	content := fmt.Sprintf(`# ANDTEX AI configuration — never commit real credentials.
AI_PROVIDER=%s
AI_API_KEY=%s
AI_BASE_URL=%s
AI_MODEL=%s
AI_FREE_ONLY=%t
AI_MAX_COST=%g
AI_TIMEOUT=%d
AI_MAX_TOKENS=%d
AI_FALLBACK_MODELS=%s
`, c.Provider, c.APIKey, c.BaseURL, c.Model, c.FreeOnly, c.MaxCostUSD, int(c.Timeout/time.Second), c.MaxTokens, fallbacks)
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o600)
}
