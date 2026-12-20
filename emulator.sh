#!/usr/bin/env bash
# Boot the emulator
set -e
source "$(dirname "$0")/config.sh"

# Due to constant issues with performance, this flag allows running the emulator without a window.
# Usage: ./emulator.sh [--headless]
WINDOW_FLAG=""
if [ "$1" = "--headless" ]; then
    WINDOW_FLAG="-no-window"
fi

if adb get-state > /dev/null 2>&1; then
    echo "[!] A device is already running. Stop it first (only one at a time)."
    exit 1
fi

# Writable /system is only needed (and only allowed) on the adb-rooted image.
WRITABLE_FLAG=""
if [ "$ROOT_METHOD" = "adb" ]; then
    WRITABLE_FLAG="-writable-system"
fi

echo "[+] Starting emulator: '$AVD_NAME' (logs are written in emulator.log)..."
emulator -avd "$AVD_NAME" $WRITABLE_FLAG -no-snapshot-load -no-boot-anim $WINDOW_FLAG \
    > "$BASE_DIR/emulator.log" 2>&1 &
EMU_PID=$!

echo "[+] Android is booting..."
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do
    if ! kill -0 "$EMU_PID" 2>/dev/null; then
        echo "[!] Emulator exited. Last lines of emulator.log:"
        tail -5 "$BASE_DIR/emulator.log"
        exit 1
    fi
    sleep 2
done

if [ "$ROOT_METHOD" = "adb" ]; then
    echo "[+] Restarting adb as root..."
    adb root
    adb wait-for-device
    adb remount
elif ! as_root id | grep -q "uid=0"; then
    echo "[!] No root through Magisk. Open Magisk > Superuser and allow Shell."
    exit 1
fi

# One-time installs: only mention them if they're missing.
if adb shell test -s /data/local/tmp/frida-server; then      # -s: exists and is not empty
    echo "[+] Starting frida-server..."
    as_root "nohup /data/local/tmp/frida-server > /dev/null 2>&1 < /dev/null &"   # run in background, fully detached
else
    echo "[!] frida-server not on the phone yet. Run ./install-frida.sh"
fi

CERT_HASH=$(openssl x509 -inform PEM -subject_hash_old -noout -in "$MITM_DIR/mitmproxy-ca-cert.pem" 2>/dev/null || true)
if [ -z "$CERT_HASH" ] || ! adb shell test -f "/system/etc/security/cacerts/$CERT_HASH.0"; then
    echo "[!] mitmproxy CA not on the phone yet. Run ./install-cert.sh"
fi

echo "[+] Ready."
