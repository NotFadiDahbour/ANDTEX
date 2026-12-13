package andtexcore

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- Allowlisted external-tool execution ------------------------------------
// Every ANDTEX tool call is a fixed argv (no shell, no AI-generated commands),
// bounded by a timeout, with structured output. This replaces ARTEX's
// unrestricted sandbox shell for the Android CLI scope.

type Runner struct {
	Timeout time.Duration
}

// RunPath runs an allowlisted binary by path (exported for cmd/andtex).
func (r Runner) RunPath(path string, args ...string) ([]byte, error) {
	return r.run(context.Background(), path, args...)
}

func (r Runner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	to := r.Timeout
	if to <= 0 {
		to = 60 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if cctx.Err() == context.DeadlineExceeded {
			return out.Bytes(), fmt.Errorf("%s %s: timed out after %s: %s", name, strings.Join(args, " "), to, clip(msg, 300))
		}
		return out.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, clip(msg, 500))
	}
	return out.Bytes(), nil
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// --- Tool discovery -----------------------------------------------------------

func LookADB() (string, error) {
	if v := os.Getenv("ANDROID_ADB"); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v, nil
		}
	}
	if p, err := exec.LookPath("adb"); err == nil {
		return p, nil
	}
	for _, c := range sdkCandidates() {
		p := filepath.Join(c, "platform-tools", "adb")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("adb not found (install Android SDK Platform-Tools or set ANDROID_ADB)")
}

func sdkCandidates() []string {
	var out []string
	for _, e := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if v := os.Getenv(e); v != "" {
			out = append(out, v)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(home, "Android", "Sdk"), filepath.Join(home, "Android", "android-sdk"))
	}
	out = append(out, "/usr/lib/android-sdk", "/opt/android-sdk")
	return out
}

// LookAAPT returns the newest build-tools aapt (preferred) or aapt2.
func LookAAPT() (string, error) {
	if v := os.Getenv("ANDROID_AAPT"); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v, nil
		}
	}
	for _, sdk := range sdkCandidates() {
		bt := filepath.Join(sdk, "build-tools")
		entries, err := os.ReadDir(bt)
		if err != nil {
			continue
		}
		var versions []string
		for _, e := range entries {
			if e.IsDir() {
				versions = append(versions, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(versions)))
		for _, ver := range versions {
			for _, name := range []string{"aapt", "aapt2"} {
				p := filepath.Join(bt, ver, name)
				if _, err := os.Stat(p); err == nil {
					return p, nil
				}
			}
		}
	}
	if p, err := exec.LookPath("aapt"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("aapt not found (install Android SDK Build-Tools)")
}

func LookEmulator() (string, error) {
	for _, sdk := range sdkCandidates() {
		p := filepath.Join(sdk, "emulator", "emulator")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath("emulator"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("emulator binary not found (Android Studio Emulator / SDK Emulator)")
}

func LookFrida() (string, error) {
	if p, err := exec.LookPath("frida"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("frida CLI not found (optional; pip install frida-tools)")
}

// --- APK metadata ---------------------------------------------------------------

type APKInfo struct {
	Path               string   `json:"path"`
	Package            string   `json:"package"`
	VersionName        string   `json:"version_name"`
	VersionCode        string   `json:"version_code"`
	Label              string   `json:"label"`
	SDKMin             string   `json:"sdk_min"`
	SDKTarget          string   `json:"sdk_target"`
	Permissions        []string `json:"permissions"`
	LaunchableActivity string   `json:"launchable_activity"`
	Debuggable         *bool    `json:"debuggable,omitempty"`
	AllowBackup        *bool    `json:"allow_backup,omitempty"`
	CleartextTraffic   *bool    `json:"uses_cleartext_traffic,omitempty"`
	NetworkSecConfig   string   `json:"network_security_config,omitempty"`
	ExportedCount      int      `json:"exported_components"`
	NativeABIs         []string `json:"native_abis,omitempty"`
	ZipEntries         int      `json:"zip_entries"`
	SHA256             string   `json:"sha256"`
	SizeBytes          int64    `json:"size_bytes"`
	RawBadging         string   `json:"-"`
	RawManifest        string   `json:"-"`
}

var (
	pkgRe    = regexp.MustCompile(`(?m)^package: name='([^']+)' versionCode='([^']*)' versionName='([^']*)'`)
	permRe   = regexp.MustCompile(`(?m)^uses-permission: name='([^']+)'`)
	launchRe = regexp.MustCompile(`(?m)^launchable-activity: name='([^']+)'`)
	labelRe  = regexp.MustCompile(`(?m)^application-label:'([^']+)'`)
	sdkMinRe = regexp.MustCompile(`(?m)^sdkVersion:'([^']+)'`)
	sdkTgtRe = regexp.MustCompile(`(?m)^targetSdkVersion:'([^']+)'`)
	attrRe   = func(name string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)android:` + name + `\([^)]*\)=(?:\(type 0x12\))?0x([0-9a-fA-F]+)`)
	}
	netSecRe   = regexp.MustCompile(`android:networkSecurityConfig\([^)]*\)="@[^"]*/([^"/]+)"`)
	exportedRe = regexp.MustCompile(`android:exported\([^)]*\)=\(type 0x12\)0xffffffff`)
)

func boolAttr(re *regexp.Regexp, raw string) *bool {
	m := re.FindStringSubmatch(raw)
	if m == nil {
		return nil
	}
	v, err := strconv.ParseUint(m[1], 16, 32)
	if err != nil {
		return nil
	}
	b := v != 0
	return &b
}

// ParseAPK validates the APK (zip), hashes it, and extracts metadata with
// aapt. No APK code is executed here.
func ParseAPK(ctx context.Context, r Runner, apk string) (*APKInfo, error) {
	fi, err := os.Stat(apk)
	if err != nil {
		return nil, fmt.Errorf("APK not found: %s", apk)
	}
	if fi.IsDir() || !strings.HasSuffix(strings.ToLower(apk), ".apk") {
		return nil, fmt.Errorf("not an .apk file: %s", apk)
	}
	zr, err := zip.OpenReader(apk)
	if err != nil {
		return nil, fmt.Errorf("invalid APK (not a zip): %w", err)
	}
	entries := len(zr.File)
	var abis []string
	seenABI := map[string]bool{}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "lib/") {
			parts := strings.Split(f.Name, "/")
			if len(parts) > 1 && !seenABI[parts[1]] {
				seenABI[parts[1]] = true
				abis = append(abis, parts[1])
			}
		}
	}
	zr.Close()

	aapt, err := LookAAPT()
	if err != nil {
		return nil, err
	}
	isAapt2 := strings.HasSuffix(aapt, "aapt2")
	var badgingArgv []string
	if isAapt2 {
		badgingArgv = []string{"dump", "badging", apk}
	} else {
		badgingArgv = []string{"dump", "badging", apk}
	}
	badging, err := r.run(ctx, aapt, badgingArgv...)
	if err != nil {
		return nil, fmt.Errorf("aapt badging failed: %w", err)
	}
	info := &APKInfo{Path: apk, SizeBytes: fi.Size(), ZipEntries: entries, NativeABIs: abis, RawBadging: string(badging)}
	if m := pkgRe.FindStringSubmatch(string(badging)); m != nil {
		info.Package, info.VersionCode, info.VersionName = m[1], m[2], m[3]
	}
	if m := permRe.FindAllStringSubmatch(string(badging), -1); m != nil {
		for _, x := range m {
			info.Permissions = append(info.Permissions, x[1])
		}
		sort.Strings(info.Permissions)
	}
	if m := launchRe.FindStringSubmatch(string(badging)); m != nil {
		info.LaunchableActivity = m[1]
	}
	if m := labelRe.FindStringSubmatch(string(badging)); m != nil {
		info.Label = m[1]
	}
	if m := sdkMinRe.FindStringSubmatch(string(badging)); m != nil {
		info.SDKMin = m[1]
	}
	if m := sdkTgtRe.FindStringSubmatch(string(badging)); m != nil {
		info.SDKTarget = m[1]
	}
	if info.Package == "" {
		return nil, fmt.Errorf("aapt found no package name in %s", apk)
	}
	// Manifest flags (aapt1 xmltree; best effort on aapt2).
	if !isAapt2 {
		if raw, err := r.run(ctx, aapt, "dump", "xmltree", apk, "AndroidManifest.xml"); err == nil {
			s := string(raw)
			info.RawManifest = s
			info.Debuggable = boolAttr(attrRe("debuggable"), s)
			info.AllowBackup = boolAttr(attrRe("allowBackup"), s)
			info.CleartextTraffic = boolAttr(attrRe("usesCleartextTraffic"), s)
			if m := netSecRe.FindStringSubmatch(s); m != nil {
				info.NetworkSecConfig = m[1]
			}
			info.ExportedCount = len(exportedRe.FindAllString(s, -1))
		}
	}
	h, err := fileSHA256(apk)
	if err == nil {
		info.SHA256 = h
	}
	return info, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return sha256Reader(f)
}
