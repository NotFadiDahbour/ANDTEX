package andtexcore

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

// ReviewedFridaScript is the ANDTEX-approved read-only observer. It hooks
// android.util.Log and SharedPreferences.Editor.putString (key NAMES only)
// and Cipher.getInstance algorithms. It never replaces methods, never hooks
// TLS/crypto checks to bypass them, and never executes AI-generated code.
const ReviewedFridaScript = `
// ANDTEX reviewed read-only observer. No method replacement, no security
// control bypass, no return-value tampering.
'use strict';
function tag(s) { try { send('[andtex-observe] ' + s); } catch (e) {} }
try {
  var Log = Java.use('android.util.Log');
  ['i', 'w', 'e', 'd'].forEach(function (m) {
    try {
      Log[m].overload('java.lang.String', 'java.lang.String').implementation = function (t, msg) {
        tag(m.toUpperCase() + '/' + t + ': ' + String(msg).substring(0, 240));
        return Log[m].overload('java.lang.String', 'java.lang.String').call(this, t, msg);
      };
    } catch (e) {}
  });
} catch (e) { tag('Log hook unavailable: ' + e); }
try {
  var EditorImpl = null;
  try { EditorImpl = Java.use('android.app.SharedPreferencesImpl$EditorImpl'); } catch (e1) {}
  if (EditorImpl === null) { try { EditorImpl = Java.use('android.content.SharedPreferencesImpl$EditorImpl'); } catch (e2) {} }
  if (EditorImpl === null) throw new Error('EditorImpl class not found');
  EditorImpl.putString.implementation = function (k, v) {
    tag('SharedPreferences.putString key=' + k + ' value_len=' + (v === null ? 0 : String(v).length));
    return this.putString(k, v);
  };
} catch (e) { tag('SharedPreferences hook unavailable: ' + e); }
try {
  var Cipher = Java.use('javax.crypto.Cipher');
  Cipher.getInstance.overload('java.lang.String').implementation = function (a) {
    tag('Cipher.getInstance(' + a + ')');
    return this.getInstance(a);
  };
} catch (e) { tag('Cipher hook unavailable: ' + e); }
tag('observer ready');
`

// RunFridaReviewed runs the embedded reviewed observer (or a user-supplied
// script file ONLY after explicit human approval) for a bounded window.
// Requires the frida CLI and a frida-server matching the emulator; absence is
// reported as an unsupported check, never faked.
func RunFridaReviewed(ctx context.Context, sess *Session, adb ADB, pkg string, userScript string, approved bool) (*Evidence, error) {
	if userScript != "" && !approved {
		return nil, fmt.Errorf("frida script %s requires explicit human approval (--approve-frida)", userScript)
	}
	frida, err := LookFrida()
	if err != nil {
		return nil, err
	}
	script := ReviewedFridaScript
	label := "reviewed read-only frida observer"
	if userScript != "" {
		b, err := os.ReadFile(userScript)
		if err != nil {
			return nil, err
		}
		if len(b) > 64<<10 {
			return nil, fmt.Errorf("frida script too large (>64KiB): %s", userScript)
		}
		script = string(b)
		label = "user-supplied frida script (human-approved): " + userScript
	}
	tmp := "/tmp/andtex-observe.js"
	if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	r := Runner{Timeout: 45 * time.Second}
	cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	// Prefer TCP transport (adb forward to frida-server on 27042): frida's
	// `-U` USB backend mis-detects some emulators as "jailed" and demands a
	// Gadget, while `-H 127.0.0.1:27042` attaches to the real server.
	// Attach to the already-launched app when possible; spawn as fallback.
	fridaArgs := []string{"-H", "127.0.0.1:27042"}
	forwardOK := false
	_, _ = r.run(cctx, adb.Path, "forward", "--remove", "tcp:27042") // clear stale forward (host port binds once)
	if _, ferr := r.run(cctx, adb.Path, "-s", adb.Serial, "forward", "tcp:27042", "tcp:27042"); ferr == nil {
		forwardOK = true
		defer func() {
			_, _ = r.run(context.Background(), adb.Path, "-s", adb.Serial, "forward", "--remove", "tcp:27042")
		}()
	}
	if pid, ok := adb.Pid(ctx, pkg); ok && pid > 0 {
		fridaArgs = append(fridaArgs, "-p", itoa(pid))
	} else {
		fridaArgs = append(fridaArgs, "-f", pkg)
	}
	if !forwardOK {
		fridaArgs = []string{"-U", "-f", pkg}
	}
	fridaArgs = append(fridaArgs, "-l", tmp, "--runtime=v8", "-q")
	out, err := r.run(cctx, frida, fridaArgs...)
	ev, eerr := sess.AddEvidence("frida", label, []byte(RedactText(clip(string(out)+"\n"+errStr(err), 20000))))
	if eerr != nil {
		return nil, eerr
	}
	if err != nil {
		sess.Logf("frida observer ended with error (recorded as evidence %s): %v", ev.ID, err)
	}
	return ev, nil
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return "error: " + err.Error()
}

var _ = strings.TrimSpace
