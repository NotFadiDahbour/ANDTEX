// Command andtex is the ANDTEX command-line Android dynamic security
// analysis framework, adapted from the original ARTEX repository (see
// ARCHITECTURE_ANALYSIS.md). It requires no web server, dashboard, or
// database: configuration lives in .env, sessions are directories.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/andtexcore"
)

const usage = `ANDTEX — Android Dynamic Security Analysis Framework (adapted from ARTEX)

Usage:
  ./andtex analyze --apk <path.apk> --device <emulator-serial> [options]
  ./andtex doctor
  ./andtex devices
  ./andtex models [--free-only]
  ./andtex configure
  ./andtex knowledge <init|update|status|search <q>|validate|rebuild>
  ./andtex --help | --version

analyze options:
  --apk <path>            APK file to analyze (required)
  --device <serial>       ADB emulator identifier, e.g. emulator-5554 (required)
  --provider <name>       AI provider: openrouter|openai-compatible|nvidia|anthropic|ollama
  --model <id>            AI model id (default: from .env, else openrouter/free)
  --base-url <url>        AI API base URL
  --api-key <key>         AI API key (prefer .env; never commit it)
  --allow-paid            authorize a paid model even when AI_FREE_ONLY=true
  --max-cost <usd>        estimated-cost ceiling for the AI phase
  --duration <minutes>    observation window in minutes (default 0.75)
  --output-dir <dir>      output base directory (default ./andtex-output)
  --context <file>        optional text file: docs/test instructions (untrusted)
  --tap-text <text>       approved UI tap by visible text (repeatable)
  --type-text <text>      lab text typed after the tap at the same position (repeatable; operator-supplied only)
  --frida <script.js>     reviewed frida script (requires --approve-frida)
  --approve-frida         human approval for instrumented checks
  --no-ai                 skip AI entirely (deterministic only)
  --no-agent              disable the supervised AI testing agent (AI reviewer only)
  --auto-approve          pre-approve AI-proposed catalog tests (scripted lab runs)
  --approve-sensitive     pre-approve sensitive tests (frida-observe, ui-tap)
  --max-turns <n>         max supervised agent turns (default 6)
  --no-kb                 disable RAG knowledge retrieval
  --kb-max-docs <n>       max knowledge records per AI turn
  --kb-budget-tokens <n>  knowledge context budget per turn (default 2000)
  --kb-index <path>       knowledge SQLite index path
  --token-budget <n>      ARTEX BudgetLedger token cap for AI testing (0=unlimited)
  --no-free-only          allow paid models on this run
  --uninstall             uninstall the APK after analysis
  -v                      verbose logging
`

func main() { os.Exit(run(os.Args[1:])) }

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Print(usage)
		return 2
	}
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Print(usage)
		return 0
	case "--version", "-v", "version":
		fmt.Printf("ANDTEX %s (adapted from ARTEX)\n", andtexcore.Version)
		return 0
	case "analyze":
		return cmdAnalyze(args[1:])
	case "doctor":
		return cmdDoctor()
	case "devices":
		return cmdDevices()
	case "models":
		return cmdModels(args[1:])
	case "knowledge":
		return cmdKnowledge(args[1:])
	case "configure":
		return cmdConfigure(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func withDotEnv() {
	if _, err := os.Stat(andtexcore.DefaultDotEnvPath()); err == nil {
		_, _ = andtexcore.LoadDotEnv(andtexcore.DefaultDotEnvPath())
	}
}

func cmdAnalyze(args []string) int {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	apk := fs.String("apk", "", "APK path (required)")
	device := fs.String("device", "", "ADB emulator identifier (required)")
	provider := fs.String("provider", "", "AI provider")
	model := fs.String("model", "", "AI model")
	baseURL := fs.String("base-url", "", "AI base URL")
	apiKey := fs.String("api-key", "", "AI API key")
	allowPaid := fs.Bool("allow-paid", false, "authorize paid model")
	noFreeOnly := fs.Bool("no-free-only", false, "allow paid models this run")
	maxCost := fs.Float64("max-cost", -1, "max estimated AI cost USD")
	durationMin := fs.Float64("duration", 0, "observation minutes")
	outputDir := fs.String("output-dir", "", "output base dir")
	contextFile := fs.String("context", "", "context text file")
	fridaScript := fs.String("frida", "", "frida script (reviewed/approved)")
	approveFrida := fs.Bool("approve-frida", false, "approve frida instrumentation")
	noAI := fs.Bool("no-ai", false, "deterministic only")
	noAgent := fs.Bool("no-agent", false, "disable supervised AI testing agent (AI reviewer only)")
	autoApprove := fs.Bool("auto-approve", false, "pre-approve catalog tests proposed by the AI (scripted lab runs)")
	approveSensitive := fs.Bool("approve-sensitive", false, "pre-approve sensitive catalog tests (frida-observe, ui-tap)")
	maxTurns := fs.Int("max-turns", 6, "max supervised agent turns")
	noKB := fs.Bool("no-kb", false, "disable RAG knowledge retrieval (static KB fallback)")
	kbMaxDocs := fs.Int("kb-max-docs", 0, "max knowledge records per turn (default from env/config)")
	kbBudget := fs.Int("kb-budget-tokens", 0, "knowledge context token budget per turn")
	kbIndex := fs.String("kb-index", "", "knowledge index path")
	tokenBudget := fs.Int("token-budget", 0, "ARTEX BudgetLedger task token cap (0 = AI_TOKEN_BUDGET env / unlimited)")
	uninstall := fs.Bool("uninstall", false, "uninstall after analysis")
	verbose := fs.Bool("v", false, "verbose")
	// Repeatable --tap-text/--type-text are collected manually from raw args
	// (stdlib flag has no repeatable string); registered here so Parse accepts them.
	_ = fs.String("tap-text", "", "approved UI tap by visible text (repeatable)")
	_ = fs.String("type-text", "", "lab text typed after tap (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *apk == "" || *device == "" {
		fmt.Fprintln(os.Stderr, "analyze requires --apk and --device")
		fmt.Fprintln(os.Stderr, "example: ./andtex analyze --apk ./app.apk --device emulator-5554")
		return 2
	}
	withDotEnv()
	var freeOnly *bool
	if *noFreeOnly {
		v := false
		freeOnly = &v
		*allowPaid = true
	}
	var maxCostP *float64
	if *maxCost >= 0 {
		maxCostP = maxCost
	}
	ov := andtexcore.Overrides{
		Provider: *provider, BaseURL: *baseURL, APIKey: *apiKey, Model: *model,
		FreeOnly: freeOnly, MaxCost: maxCostP,
	}
	// Repeatable --tap-text is captured before flag parsing order issues:
	// stdlib flag supports only one; collect manually from raw args.
	var taps andtexTapList = collectTaps(args)
	types := collectFlagValues(args, "--type-text")
	aiCfg := andtexcore.LoadAIConfig(ov)
	if *noKB {
		aiCfg.KBEnabled = false
	}
	if *kbMaxDocs > 0 {
		aiCfg.KBMaxDocs = *kbMaxDocs
	}
	if *kbBudget > 0 {
		aiCfg.KBBudgetTokens = *kbBudget
	}
	if *kbIndex != "" {
		aiCfg.KBIndexPath = *kbIndex
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dur := time.Duration(*durationMin * float64(time.Minute))
	res, err := andtexcore.Analyze(ctx, andtexcore.AnalyzeOptions{
		APK: *apk, Device: *device, OutputDir: *outputDir, Duration: dur,
		ContextFile: *contextFile, TapTexts: taps, TypeTexts: types, FridaScript: *fridaScript,
		ApproveFrida: *approveFrida, NoAI: *noAI, AllowPaid: *allowPaid,
		NoAgent: *noAgent, AutoApprove: *autoApprove, ApproveSensitive: *approveSensitive, MaxTurns: *maxTurns, TokenBudget: *tokenBudget,
		AI: aiCfg, Verbose: *verbose, Uninstall: *uninstall,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ANDTEX analyze failed: %v\n", err)
		return 1
	}
	_ = res
	return 0
}

type andtexTapList []string

func collectTaps(args []string) []string { return collectFlagValues(args, "--tap-text") }

func collectFlagValues(args []string, name string) []string {
	var out []string
	for i, a := range args {
		if a == name && i+1 < len(args) {
			out = append(out, args[i+1])
		}
		if strings.HasPrefix(a, name+"=") {
			out = append(out, strings.TrimPrefix(a, name+"="))
		}
	}
	return out
}

func cmdDoctor() int {
	withDotEnv()
	fmt.Printf("ANDTEX %s doctor\n\n", andtexcore.Version)
	ok := true
	check := func(name string, err error) {
		if err == nil {
			fmt.Printf("  [ok] %s\n", name)
		} else {
			ok = false
			fmt.Printf("  [missing] %s: %v\n", name, err)
		}
	}
	adb, adbErr := andtexcore.LookADB()
	check("adb ("+or(adb, "not found")+")", adbErr)
	err := adbErr
	aapt, err := andtexcore.LookAAPT()
	check("aapt ("+or(aapt, "not found")+")", err)
	emu, err := andtexcore.LookEmulator()
	check("emulator ("+or(emu, "not found")+")", err)
	frida, fridaErr := andtexcore.LookFrida()
	if fridaErr != nil {
		fmt.Printf("  [optional] frida: %v\n", fridaErr)
	} else {
		fmt.Printf("  [ok] frida (%s)\n", frida)
	}
	if err == nil {
		devs, derr := andtexcore.ListDevices(context.Background(), adb)
		if derr != nil {
			fmt.Printf("  [warn] adb devices: %v\n", derr)
			ok = false
		} else if len(devs) == 0 {
			fmt.Println("  [warn] no devices/emulators attached — start an Android Studio Emulator, then `./andtex devices`")
		} else {
			for _, d := range devs {
				fmt.Printf("  [ok] device %s (%s, %s)\n", d.Serial, d.State, d.Model)
			}
		}
		if avds, aerr := listAVDs(emu); aerr == nil && len(avds) > 0 {
			fmt.Printf("  AVDs: %s\n", strings.Join(avds, ", "))
		}
	}
	cfg := andtexcore.LoadAIConfig(andtexcore.Overrides{})
	if cfg.Configured() {
		fmt.Printf("  [ok] AI configured: %s / %s (free_only=%v)\n", cfg.Provider, cfg.Model, cfg.FreeOnly)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if detail, err := andtexcore.TestConnectivity(ctx, cfg); err != nil {
			fmt.Printf("  [warn] AI connectivity: %v %s\n", err, andtexcore.RedactText(detail))
		} else {
			fmt.Printf("  [ok] AI connectivity: %s\n", andtexcore.RedactText(detail))
		}
	} else {
		fmt.Println("  [missing] AI API key/model — run `./andtex configure` (OpenRouter free tier works with AI_FREE_ONLY=true)")
	}
	if !ok {
		fmt.Println("\nInstall missing Android SDK components via Android Studio → SDK Manager, or see INSTALL / README.md.")
		return 1
	}
	fmt.Println("\nANDTEX is ready for: ./andtex analyze --apk <app.apk> --device <emulator-serial>")
	return 0
}

func listAVDs(emu string) ([]string, error) {
	if emu == "" {
		return nil, fmt.Errorf("no emulator")
	}
	r := andtexcore.Runner{Timeout: 30 * time.Second}
	out, err := r.RunPath(emu, "-list-avds")
	if err != nil {
		return nil, err
	}
	var avds []string
	for _, ln := range strings.Split(string(out), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			avds = append(avds, ln)
		}
	}
	return avds, nil
}

func cmdDevices() int {
	withDotEnv()
	adb, err := andtexcore.LookADB()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	devs, err := andtexcore.ListDevices(context.Background(), adb)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(devs) == 0 {
		fmt.Println("No devices attached. Start an Android Studio Emulator (AVD) and re-run.")
	} else {
		for _, d := range devs {
			fmt.Printf("%s\t%s\t%s\n", d.Serial, d.State, d.Model)
		}
	}
	emu, _ := andtexcore.LookEmulator()
	if avds, err := listAVDs(emu); err == nil && len(avds) > 0 {
		fmt.Printf("\nAvailable AVDs: %s\n(boot one in Android Studio, then pass its emulator-XXXX serial to --device)\n", strings.Join(avds, ", "))
	}
	return 0
}

func cmdModels(args []string) int {
	fs := flag.NewFlagSet("models", flag.ContinueOnError)
	freeOnly := fs.Bool("free-only", false, "only free models")
	provider := fs.String("provider", "", "AI provider")
	model := fs.String("model", "", "unused filter")
	_ = model
	if err := fs.Parse(args); err != nil {
		return 2
	}
	withDotEnv()
	cfg := andtexcore.LoadAIConfig(andtexcore.Overrides{Provider: *provider})
	models, err := andtexcore.ListModels(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "models: %v\n", err)
		return 1
	}
	fo := *freeOnly || cfg.FreeOnly
	fmt.Printf("%-45s %-14s %-7s %s\n", "MODEL", "CONTEXT", "VISION", "PRICING (prompt/completion per tok)")
	n := 0
	for _, m := range models {
		p, c, known := m.PricePerToken()
		isFree := m.IsFree(known)
		if fo && !isFree {
			continue
		}
		vis := "no"
		if m.Vision() {
			vis = "yes"
		}
		price := "unknown"
		if known {
			price = fmt.Sprintf("%g/%g", p, c)
		}
		fmt.Printf("%-45s %-14d %-7s %s\n", clip(m.ID, 45), m.ContextLen, vis, price)
		n++
	}
	fmt.Printf("\n%d model(s)%s. Set one with: ./andtex configure  (or AI_MODEL=... in .env)\n", n, map[bool]string{true: " (free only)", false: ""}[fo])
	return 0
}

func cmdConfigure(args []string) int {
	_ = args
	withDotEnv()
	cfg := andtexcore.LoadAIConfig(andtexcore.Overrides{})
	path := andtexcore.DefaultDotEnvPath()
	fmt.Printf("ANDTEX configure — writes %s (0600). Enter to keep current.\n\n", path)
	r := bufio.NewReader(os.Stdin)
	ask := func(label, def string) string {
		fmt.Printf("%s [%s]: ", label, def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	cfg.Provider = ask("AI provider (openrouter|openai-compatible|nvidia|anthropic|ollama)", cfg.Provider)
	// Base URL default per provider.
	defBase := cfg.BaseURL
	if os.Getenv("AI_BASE_URL") == "" {
		switch cfg.Provider {
		case "nvidia":
			defBase = "https://integrate.api.nvidia.com/v1"
		case "openai-compatible":
			defBase = "https://api.openai.com/v1"
		case "anthropic":
			defBase = "https://api.anthropic.com"
		default:
			defBase = "https://openrouter.ai/api/v1"
		}
	}
	cfg.BaseURL = ask("AI base URL", defBase)
	// Key entry: never echoed back.
	fmt.Print("AI API key (hidden, Enter to keep): ")
	keyBytes, _ := readHiddenLine()
	if strings.TrimSpace(string(keyBytes)) != "" {
		cfg.APIKey = strings.Trim(string(keyBytes), "\r\n")
	}
	cfg.Model = ask("AI model", cfg.Model)
	fo := ask(fmt.Sprintf("Free only? (true/false, current=%v)", cfg.FreeOnly), strconv.FormatBool(cfg.FreeOnly))
	cfg.FreeOnly = fo == "true" || fo == "1" || fo == "yes"
	mc := ask("Max cost USD (0 = free only / no explicit cap)", fmt.Sprintf("%g", cfg.MaxCostUSD))
	if v, err := strconv.ParseFloat(mc, 64); err == nil {
		cfg.MaxCostUSD = v
	}
	to := ask("Timeout seconds", strconv.Itoa(int(cfg.Timeout/time.Second)))
	if v, err := strconv.Atoi(to); err == nil && v > 0 {
		cfg.Timeout = time.Duration(v) * time.Second
	}
	fb := ask("Fallback models (comma-separated, same pricing tier; Enter to keep)", strings.Join(cfg.FallbackModels, ","))
	if strings.TrimSpace(fb) != "" {
		cfg.FallbackModels = nil
		for _, m := range strings.Split(fb, ",") {
			if m = strings.TrimSpace(m); m != "" {
				cfg.FallbackModels = append(cfg.FallbackModels, m)
			}
		}
	}
	if err := andtexcore.SaveDotEnv(path, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "configure: %v\n", err)
		return 1
	}
	fmt.Printf("\nSaved %s (permissions 0600). Test with ./andtex doctor; list models with ./andtex models.\n", filepath.Clean(path))
	return 0
}

func or(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
