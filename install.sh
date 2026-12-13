#!/usr/bin/env bash
# ANDTEX installer (Linux). Builds the ./andtex CLI from the ARTEX-derived
# Go sources, validates Android SDK tooling, and prepares .env.example.
# It does NOT install a dashboard, frontend, web server, or database.
set -euo pipefail
cd "$(dirname "$0")"

echo "==> ANDTEX installer"
go="${GO:-go}"
if ! command -v "$go" >/dev/null 2>&1; then
  echo "ERROR: Go toolchain not found (need Go >= 1.26 for this module)." >&2
  echo "  Install: https://go.dev/dl/  (or: sudo apt install golang-go on Debian/Ubuntu)" >&2
  exit 1
fi

# Android tooling checks (validate, never silently modify system config).
missing=0
for tool in adb; do
  if ! command -v "$tool" >/dev/null 2>&1 && [ ! -x "${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb" ]; then
    echo "MISSING: $tool — install Android SDK Platform-Tools (Android Studio > SDK Manager) or apt install adb" >&2
    missing=1
  fi
done
if [ ! -d "${ANDROID_HOME:-$HOME/Android/Sdk}/build-tools" ] && ! command -v aapt >/dev/null 2>&1; then
  echo "MISSING: aapt (Android SDK Build-Tools) — install via Android Studio > SDK Manager > Build-Tools" >&2
  missing=1
fi
if command -v frida >/dev/null 2>&1; then
  echo "    frida: $(command -v frida) (optional instrumentation available)"
else
  echo "    frida: not found (optional; pip install frida-tools — only the reviewed read-only observer is used)"
fi
if [ "$missing" -ne 0 ]; then
  echo "ERROR: required Android SDK tools are missing (see above). ANDTEX will not install them silently." >&2
  exit 1
fi

echo "==> Building ./andtex"
"$go" build -o andtex ./cmd/andtex
chmod +x andtex

if [ ! -f .env ]; then
  echo "==> Creating .env from .env.example (fill in your AI key; never commit it)"
  cp .env.example .env
  chmod 600 .env
else
  echo "==> .env already exists; leaving it untouched"
fi

echo "==> Validating"
./andtex --version
./andtex doctor || true

cat <<'EOF'

ANDTEX installed.

Next steps:
  1. Edit .env (AI_API_KEY, AI_MODEL) or run:  ./andtex configure
  2. List free models:                          ./andtex models --free-only
  3. Start an Android Studio Emulator (AVD), then check: ./andtex devices
  4. Analyze:  ./andtex analyze --apk /path/to/app.apk --device emulator-5554

Notes:
  - No dashboard/web server/database is required or installed.
  - Legacy laboratory APKs (targetSdk < 24) need an older-API emulator (API <= 33).
EOF
