#!/usr/bin/env bash
# run.sh — prepare the complete ANDTEX test environment in one step:
#   1. ensures ./andtex binary exists (builds it if missing/stale sources)
#   2. boots the Android Studio Emulator AVD (default: API-31 rooted AVD,
#      which accepts legacy lab APKs and allows frida-server as root)
#   3. pushes/starts a frida-server matching the installed Frida CLI
#   4. validates everything with ./andtex doctor
#   5. optionally runs an analysis when --apk is given
#
# Usage:
#   ./run.sh                                  # environment only, then print commands
#   ./run.sh --apk /path/to/app.apk           # environment + analyze (AI on)
#   ./run.sh --apk app.apk --duration 1 --approve-frida
#   ANDTEX_AVD=Pixel_6 ANDTEX_DEVICE=emulator-5554 ./run.sh
#
# Idempotent: already-running emulator/frida-server are reused.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$PATH"

AVD="${ANDTEX_AVD:-UdemyCourse-Pixel_6-Rooted}"
GPU="${ANDTEX_GPU:-swiftshader_indirect}"
APK=""
ANALYZE_REST=()
while [ $# -gt 0 ]; do
  case "$1" in
    --apk) APK="${2:?--apk needs a value}"; shift 2 ;;
    --apk=*) APK="${1#--apk=}"; shift ;;
    *) ANALYZE_REST+=("$1"); shift ;;
  esac
done

log() { printf '[run] %s\n' "$*"; }
die() { printf '[run] ERROR: %s\n' "$*" >&2; exit 1; }

find_go() {
  if command -v go >/dev/null 2>&1; then command -v go; return; fi
  for c in /tmp/andtex-gotest.*/go/bin/go "$HOME"/sdk/go/bin/go /usr/local/go/bin/go; do
    [ -x "$c" ] && { echo "$c"; return; }
  done
  return 1
}

ensure_binary() {
  if [ -x ./andtex ] && [ -z "$(find andtexcore cmd/andtex -name '*.go' -newer ./andtex 2>/dev/null | head -1)" ]; then
    log "using existing ./andtex binary"
    return
  fi
  GO="$(find_go || true)"
  [ -n "$GO" ] || die "Go toolchain not found and ./andtex binary missing. Install Go >= 1.26 or run ./install.sh"
  log "building ./andtex with $GO"
  "$GO" build -o andtex ./cmd/andtex
}

find_adb() {
  if command -v adb >/dev/null 2>&1; then command -v adb; return; fi
  for c in "${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb" "$HOME/Android/Sdk/platform-tools/adb"; do
    [ -x "$c" ] && { echo "$c"; return; }
  done
  return 1
}
ADB="$(find_adb || true)"; [ -n "$ADB" ] || die "adb not found (install Android SDK Platform-Tools)"
EMU_BIN="${ANDROID_HOME:-$HOME/Android/Sdk}/emulator/emulator"
[ -x "$EMU_BIN" ] || EMU_BIN="$(command -v emulator || true)"
[ -n "$EMU_BIN" ] || die "emulator binary not found (install via Android Studio SDK Manager)"

serials() { "$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device" && $1 ~ /^emulator-/ {print $1}'; }

boot_completed() { [ "$("$ADB" -s "$1" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; }

wait_ready() { # $1=serial $2=timeout_s
  local end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    boot_completed "$1" && return 0
    sleep 3
  done
  return 1
}

ensure_emulator() {
  # Reuse explicitly requested / already-running emulator if usable.
  if [ -n "${ANDTEX_DEVICE:-}" ] && boot_completed "${ANDTEX_DEVICE}"; then
    SERIAL="$ANDTEX_DEVICE"; log "reusing running emulator $SERIAL"; return
  fi
  # Prefer an already-running instance of the requested AVD (API-31 rooted
  # default accepts legacy lab APKs; a random other AVD may not).
  for s in $(serials); do
    local name; name="$("$ADB" -s "$s" emu avd name 2>/dev/null | tr -d '\r' | awk 'NR==1{print $1}')"
    if [ "$name" = "$AVD" ] && boot_completed "$s"; then
      SERIAL="$s"; log "reusing running emulator $s (AVD $AVD)"; return
    fi
  done
  if [ "${ANDTEX_REUSE_ANY:-0}" = "1" ]; then
    for s in $(serials); do
      if boot_completed "$s"; then SERIAL="$s"; log "reusing running emulator $s (ANDTEX_REUSE_ANY=1)"; return; fi
    done
  fi
  local before; before="$(serials | sort | tr '\n' ' ')"
  log "starting emulator AVD '$AVD' (headless, gpu=$GPU) ..."
  nohup "$EMU_BIN" -avd "$AVD" -no-window -no-audio -no-snapshot-load -gpu "$GPU" \
    > /tmp/andtex-emulator.log 2>&1 &
  log "emulator process started (pid $!), log: /tmp/andtex-emulator.log"
  local end=$(( $(date +%s) + 240 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    for s in $(serials); do
      case " $before " in *" $s "*) continue ;; esac
      if boot_completed "$s"; then SERIAL="$s"; log "emulator $s booted"; return; fi
    done
    sleep 3
  done
  tail -20 /tmp/andtex-emulator.log >&2 || true
  die "emulator did not finish booting within 240s (see /tmp/andtex-emulator.log)"
}

frida_binary_candidates() {
  [ -n "${FRIDA_SERVER_BIN:-}" ] && [ -f "$FRIDA_SERVER_BIN" ] && echo "$FRIDA_SERVER_BIN"
  ls -t ./frida-server* /tmp/opencode/frida-server-*-android-* "$HOME"/Projects/Nvidia/tools/frida-server-*-android-* 2>/dev/null | grep -v '\.xz$' || true
}

ensure_frida_server() {
  command -v frida >/dev/null 2>&1 || { log "frida CLI not found — skipping instrumentation (pip install frida-tools)"; return; }
  local ver; ver="$(frida --version 2>/dev/null | head -1 | tr -d '[:space:]')"
  if [ -n "$("$ADB" -s "$SERIAL" shell pidof frida-server 2>/dev/null)" ]; then
    log "frida-server ${ver:+v$ver }already running on $SERIAL"; return
  fi
  log "starting frida-server on $SERIAL ..."
  # Root is required to ptrace app processes.
  "$ADB" -s "$SERIAL" root >/dev/null 2>&1 || true
  for _ in 1 2 3 4 5; do "$ADB" -s "$SERIAL" wait-for-device >/dev/null 2>&1 && boot_completed "$SERIAL" && break; sleep 2; done
  local abi arch bin=""
  abi="$("$ADB" -s "$SERIAL" shell getprop ro.product.cpu.abi | tr -d '\r')"
  case "$abi" in arm64*) arch="arm64" ;; x86_64*) arch="x86_64" ;; *) arch="$abi" ;; esac
  if "$ADB" -s "$SERIAL" shell test -f /data/local/tmp/frida-server 2>/dev/null; then
    log "frida-server binary already on device"
  else
    bin="$(frida_binary_candidates | grep -E "android-${arch}\$" | head -1 || true)"
    if [ -z "$bin" ] && [ -n "$ver" ]; then
      log "downloading matching frida-server $ver (android-$arch) ..."
      local url="https://github.com/frida/frida/releases/download/${ver}/frida-server-${ver}-android-${arch}.xz"
      curl -fsSL -o "/tmp/frida-server-${ver}-android-${arch}.xz" "$url" || die "frida-server download failed: $url"
      xz -dkf "/tmp/frida-server-${ver}-android-${arch}" 2>/dev/null || unxz -kf "/tmp/frida-server-${ver}-android-${arch}.xz"
      bin="/tmp/frida-server-${ver}-android-${arch}"
    fi
    [ -n "$bin" ] && [ -f "$bin" ] || die "no frida-server binary for android-$arch found (set FRIDA_SERVER_BIN)"
    log "pushing $bin ..."
    "$ADB" -s "$SERIAL" push "$bin" /data/local/tmp/frida-server >/dev/null
  fi
  "$ADB" -s "$SERIAL" shell chmod 755 /data/local/tmp/frida-server
  "$ADB" -s "$SERIAL" shell "setsid /data/local/tmp/frida-server >/dev/null 2>&1 &" || \
    "$ADB" -s "$SERIAL" shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"
  for _ in $(seq 1 10); do
    [ -n "$("$ADB" -s "$SERIAL" shell pidof frida-server 2>/dev/null)" ] && break; sleep 1
  done
  [ -n "$("$ADB" -s "$SERIAL" shell pidof frida-server 2>/dev/null)" ] || \
    log "WARNING: frida-server did not start (emulator may be a non-rootable image); Frida checks will be reported unsupported"
  "$ADB" forward --remove tcp:27042 >/dev/null 2>&1 || true  # host port can bind only once (stale forwards from other emulators)
  "$ADB" -s "$SERIAL" forward tcp:27042 tcp:27042 >/dev/null 2>&1 || true
  if timeout 20 frida-ps -H 127.0.0.1:27042 >/dev/null 2>&1; then
    log "frida-server reachable (attach via TCP 27042 verified)"
  else
    log "WARNING: frida-server not reachable via frida-ps -H"
  fi
}

ensure_binary
ensure_emulator
ensure_frida_server

if [ ! -f .env ]; then
  log "no .env found — copying .env.example (run ./andtex configure to set your key)"
  cp .env.example .env; chmod 600 .env
fi
if grep -q '^AI_API_KEY=.\+' .env; then log "AI key configured (value hidden)"; else log "WARNING: AI_API_KEY empty in .env — run ./andtex configure (deterministic-only until set)"; fi

log "running ./andtex doctor ..."
./andtex doctor || true

export ANDTEX_DEVICE="$SERIAL"
log "environment READY: device=$SERIAL avd=$AVD"
if [ -n "$APK" ]; then
  [ -f "$APK" ] || die "APK not found: $APK"
  log "starting analysis: $APK on $SERIAL (extra args: ${ANALYZE_REST[*]:-none})"
  exec ./andtex analyze --apk "$APK" --device "$SERIAL" "${ANALYZE_REST[@]}"
fi
cat <<EOF

Ready. Examples:
  ./andtex analyze --apk /path/to/app.apk --device $SERIAL
  ./andtex analyze --apk /path/to/app.apk --device $SERIAL --approve-frida
  ./run.sh --apk /path/to/app.apk --duration 1 --approve-frida   # env + analyze in one command
  ./andtex models --free-only
EOF
