package andtexcore

import (
	"regexp"
	"strconv"
	"strings"
)

// threadtime header: "12-13 23:05:46.392   683   705 V WindowManager: ..."
var threadtimeRe = regexp.MustCompile(`^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(\d+)\s+\d+\s+`)

// FilterLogcat keeps only lines attributable to the analyzed app: lines from
// its PID (when known) or lines naming its package. System-process lines
// (WindowManager, InputMethodManager, ...) are excluded so ANDTEX never
// attributes another process's "token=" log to the target app.
func FilterLogcat(raw, pkg string, pid int) string {
	var kept []string
	for _, ln := range strings.Split(raw, "\n") {
		if pid > 0 {
			// PID-only when known: system services (WindowManager etc.)
			// mention the package in transition lines and must not leak in.
			if m := threadtimeRe.FindStringSubmatch(ln); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n == pid {
					kept = append(kept, ln)
				}
			}
			continue
		}
		if strings.Contains(ln, pkg) {
			kept = append(kept, ln)
		}
	}
	return strings.Join(kept, "\n")
}

func countLines(s string) int {
	if strings.TrimSpace(s) == "" {
		return 0
	}
	return strings.Count(strings.TrimRight(s, "\n"), "\n") + 1
}
