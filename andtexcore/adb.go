package andtexcore

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ADB wraps the allowlisted adb operations ANDTEX performs on ONE designated
// emulator serial. No shell strings are built from user/AI input: every call
// is a fixed argv with validated parameters.
type ADB struct {
	Path   string
	Serial string
	R      Runner
}

func (a ADB) adb(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"-s", a.Serial}, args...)
	return a.R.run(ctx, a.Path, full...)
}

// shell runs `adb -s <serial> shell <fixed argv...>`.
func (a ADB) shell(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"shell"}, args...)
	out, err := a.adb(ctx, full...)
	return string(out), err
}

type Device struct {
	Serial string
	State  string
	Model  string
}

func ListDevices(ctx context.Context, adbPath string) ([]Device, error) {
	r := Runner{Timeout: 30 * time.Second}
	out, err := r.run(ctx, adbPath, "devices", "-l")
	if err != nil {
		return nil, err
	}
	var devs []Device
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		d := Device{Serial: fields[0], State: fields[1]}
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "model:") {
				d.Model = strings.TrimPrefix(f, "model:")
			}
		}
		devs = append(devs, d)
	}
	return devs, nil
}

var serialRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

// ValidateDevice confirms the serial exists, is in state "device", and that
// Android has finished booting. ANDTEX only ever talks to this one serial.
func (a ADB) ValidateDevice(ctx context.Context) error {
	if !serialRe.MatchString(a.Serial) {
		return fmt.Errorf("invalid device identifier %q", a.Serial)
	}
	devs, err := ListDevices(ctx, a.Path)
	if err != nil {
		return err
	}
	found := false
	for _, d := range devs {
		if d.Serial == a.Serial {
			found = true
			if d.State != "device" {
				return fmt.Errorf("device %s is %q (not ready; state=%s)", a.Serial, d.State, d.State)
			}
		}
	}
	if !found {
		var ids []string
		for _, d := range devs {
			ids = append(ids, d.Serial+"("+d.State+")")
		}
		return fmt.Errorf("emulator %q not found in `adb devices` (attached: %s)", a.Serial, strings.Join(ids, ", "))
	}
	// Wait briefly for boot completion.
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := a.shell(ctx, "getprop", "sys.boot_completed")
		if err == nil && strings.TrimSpace(out) == "1" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("device %s booted but sys.boot_completed never became 1", a.Serial)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (a ADB) Install(ctx context.Context, apk string) error {
	abs, err := absPath(apk)
	if err != nil {
		return err
	}
	long := ADB{Path: a.Path, Serial: a.Serial, R: Runner{Timeout: 300 * time.Second}}
	out, err := long.adb(ctx, "install", "-r", "-g", abs)
	if err != nil {
		return fmt.Errorf("adb install: %w (%s)", err, clip(string(out), 300))
	}
	if !strings.Contains(string(out), "Success") {
		if strings.Contains(string(out), "INSTALL_FAILED_DEPRECATED_SDK_VERSION") {
			return fmt.Errorf("APK targets an SDK too old for this emulator (use an older-API AVD, e.g. API ≤33 for targetSdk 22): %s", clip(string(out), 300))
		}
		return fmt.Errorf("adb install did not report Success: %s", clip(string(out), 300))
	}
	return nil
}

func (a ADB) Uninstall(ctx context.Context, pkg string) error {
	_, err := a.adb(ctx, "uninstall", pkg)
	return err
}

func (a ADB) Launch(ctx context.Context, pkg, activity string) error {
	if activity != "" {
		fq := activity
		if strings.HasPrefix(fq, ".") {
			fq = pkg + fq
		} else if !strings.Contains(fq, ".") {
			fq = pkg + "." + fq
		}
		out, err := a.shell(ctx, "am", "start", "-W", "-n", pkg+"/"+fq)
		if err == nil && !strings.Contains(string(out), "Error") {
			return nil
		}
	}
	// Generic launcher-category launch (no app-specific hardcoding).
	_, err := a.shell(ctx, "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
	if err != nil {
		return fmt.Errorf("launch %s: %w", pkg, err)
	}
	return nil
}

func (a ADB) ForceStop(ctx context.Context, pkg string) error {
	_, err := a.shell(ctx, "am", "force-stop", pkg)
	return err
}

func (a ADB) Pid(ctx context.Context, pkg string) (int, bool) {
	out, err := a.shell(ctx, "pidof", pkg)
	if err != nil {
		return 0, false
	}
	fs := strings.Fields(string(out))
	if len(fs) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(fs[0])
	if err != nil || n == 0 {
		// Fields on empty output would panic; guarded above by err path.
		return 0, false
	}
	return n, true
}

func (a ADB) Screenshot(ctx context.Context) ([]byte, error) {
	long := ADB{Path: a.Path, Serial: a.Serial, R: Runner{Timeout: 60 * time.Second}}
	return long.adb(ctx, "exec-out", "screencap", "-p")
}

func (a ADB) UIAutomatorDump(ctx context.Context) (string, error) {
	remote := "/sdcard/andtex-ui.xml"
	if _, err := a.shell(ctx, "uiautomator", "dump", remote); err != nil {
		return "", err
	}
	out, err := a.shell(ctx, "cat", remote)
	_ = err
	return out, nil
}

func (a ADB) Logcat(ctx context.Context, lines int) (string, error) {
	_, _ = a.shell(ctx, "logcat", "-c")
	out, err := a.shell(ctx, "logcat", "-d", "-v", "threadtime", "-t", strconv.Itoa(lines))
	return out, err
}

func (a ADB) LogcatTail(ctx context.Context, lines int) (string, error) {
	out, err := a.shell(ctx, "logcat", "-d", "-v", "threadtime", "-t", strconv.Itoa(lines))
	return out, err
}

// AppDataList lists app-private (run-as) file names only — never contents of
// credential-shaped files. Best effort: fails on non-debuggable apps.
func (a ADB) AppDataList(ctx context.Context, pkg string) (string, error) {
	var b strings.Builder
	var firstErr error
	for _, dir := range []string{"shared_prefs", "databases", "files", "cache"} {
		out, err := a.shell(ctx, "run-as", pkg, "ls", dir)
		fmt.Fprintf(&b, "== %s ==\n%s\n", dir, out)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil && (strings.Contains(b.String(), "not debuggable") || strings.Contains(b.String(), "Permission denied") || strings.Contains(b.String(), "run-as:")) {
		return "", firstErr
	}
	if firstErr != nil && strings.TrimSpace(b.String()) == "" {
		return "", firstErr
	}
	// Partial listings are still evidence; callers check names only.
	return b.String(), nil
}

func (a ADB) Prop(ctx context.Context, name string) string {
	out, _ := a.shell(ctx, "getprop", name)
	return strings.TrimSpace(out)
}

func absPath(p string) (string, error) {
	if filepathIsAbs(p) {
		return p, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return wd + "/" + p, nil
}

func filepathIsAbs(p string) bool { return strings.HasPrefix(p, "/") }
