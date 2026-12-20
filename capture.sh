#!/usr/bin/env bash
# Capture one app's traffic and walk through the prompt.   Usage: ./capture.sh <package> [--proxy]
# Default is WireGuard (every process, TCP and UDP); --proxy uses the old global Android proxy.
# Output goes to captures/<package>-<time>/.
set -e
source "$(dirname "$0")/config.sh"

PKG="" WIREGUARD=1
for arg in "$@"; do
    case "$arg" in
        --proxy) WIREGUARD=0 ;;
        *) PKG="$arg" ;;
    esac
done
if [ -z "$PKG" ]; then
    echo "Usage: ./capture.sh <package> [--proxy]    (list apps: adb shell pm list packages -3)"
    exit 1
fi

RUN_DIR="$BASE_DIR/captures/$PKG-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"

# frida/config.js keeps a placeholder; each run gets a copy with our CA filled in.
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" fill-config "$BASE_DIR/frida/config.js" \
    "$MITM_DIR/mitmproxy-ca-cert.pem" "$RUN_DIR/config.js"
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" upstream-bundle "$CONTROL_CA" "$RUN_DIR/upstream-ca.pem"

# Frida logs why it detached. Any reason but the runner's own stop means the app's process ended
# and the app ran without hooks or taps from then on.
detached() {
    grep -oE "detached: [a-z-]+" "$RUN_DIR/frida.log" 2>/dev/null | grep -v application-requested || true
}

cleanup() {
    echo "[+] Stopping..."
    adb shell settings put global http_proxy :0 || true
    if [ -n "$FRIDA_PID" ]; then
        kill "$FRIDA_PID" 2>/dev/null || true
        wait "$FRIDA_PID" 2>/dev/null || true
        if [ -n "$(detached)" ]; then
            echo "[+] Frida $(detached): expected if the app was closed in step 4; not before that."
        fi
    fi
    if [ -n "$MITM_PID" ]; then stop_mitm "$MITM_PID"; fi
    echo "[+] Saved to $RUN_DIR"
    if [ -f "$RUN_DIR/prompts.json" ] && [ "$PKG" != aitrace.control ]; then
        "$VENV_DIR/bin/python" "$BASE_DIR/analyze.py" "$RUN_DIR" --summary
    fi
}
trap cleanup EXIT

export PYTHONUNBUFFERED=1    # so the mitmweb link shows up in the log right away

if [ "$WIREGUARD" = 1 ]; then
    MODE=(--mode wireguard@51820)
else
    MODE=(--listen-host 127.0.0.1 --listen-port 8080)
fi

echo "[+] Starting mitmweb (live view opens in your browser)..."
"$VENV_DIR/bin/mitmweb" -s "$BASE_DIR/mitmcapture.py" "${MODE[@]}" \
    --set capture_file="$RUN_DIR/flows.jsonl" --set confdir="$MITM_DIR" \
    --set ssl_verify_upstream_trusted_ca="$RUN_DIR/upstream-ca.pem" > "$RUN_DIR/mitmweb.log" 2>&1 &
MITM_PID=$!

for i in $(seq 10); do
    WEB_URL=$(grep -m1 -oE "http://127\.0\.0\.1:8081/[^ ]*" "$RUN_DIR/mitmweb.log" || true)
    [ -n "$WEB_URL" ] && break
    sleep 1
done
echo "[+] mitmweb: ${WEB_URL:-see $RUN_DIR/mitmweb.log}"

if [ "$WIREGUARD" = 1 ]; then
    adb shell settings put global http_proxy :0
    if as_root "ip addr show tun0" > /dev/null 2>&1; then     # ip needs root on this image
        echo "[+] WireGuard tunnel (tun0) is up."
        # The tunnel config names this PC's LAN address; after a network change it points nowhere.
        ENDPOINT=$(as_root "cat /data/data/com.wireguard.android/files/aitrace.conf" \
            | grep -oE "Endpoint *= *[0-9.]+" | grep -oE "[0-9.]+" || true)
        HOST_IP=$("$VENV_DIR/bin/python" "$BASE_DIR/tools.py" local-ip)
        if [ "$ENDPOINT" != "$HOST_IP" ]; then
            echo "[!] The tunnel points at ${ENDPOINT:-?}, but this PC is $HOST_IP - nothing will be captured."
            echo "    Run ./install-wireguard.sh, then adb shell sync && adb emu kill, and boot again."
        fi
    else
        echo "[!] No WireGuard tunnel (tun0) on the phone - nothing will be captured."
        echo "    Switch the \"aitrace\" tunnel on in the WireGuard app."
    fi
else
    adb shell settings put global http_proxy 10.0.2.2:8080
fi
adb shell am force-stop "$PKG"

# Spawning with Frida (-f) crashes zygote on the Play image, so open the app normally and attach.
echo "[+] Launching $PKG..."
adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 > /dev/null 2>&1
for i in $(seq 30); do
    PID=$(adb shell pidof "$PKG" | tr -d '\r' || true)
    [ -n "$PID" ] && break
    sleep 1
done
if [ -z "$PID" ]; then
    echo "[!] $PKG did not start."
    exit 1
fi
sleep 3

echo "[+] Attaching Frida hooks to PID $PID..."
F="$BASE_DIR/frida"
SCRIPTS=(
    "$RUN_DIR/config.js"
    "$F/android-system-certificate-injection.js"
    "$F/android-certificate-unpinning.js"
    "$F/android-certificate-unpinning-fallback.js"
    "$F/android-disable-flutter-certificate-pinning.js"
    "$F/native-tls-hook.js"
    "$F/native-taps.js"
    "$F/java-taps.js"
)
[ "$WIREGUARD" = 0 ] && SCRIPTS+=("$F/forceproxy.js")
"$VENV_DIR/bin/python" "$BASE_DIR/frida_runner.py" --usb --pid "$PID" --out "$RUN_DIR" "${SCRIPTS[@]}" \
    > "$RUN_DIR/frida-runner.out" 2>&1 &
FRIDA_PID=$!

# The runner logs "loaded into PID" once all scripts are in. If it dies, Frida detaches and the
# app runs unhooked, so check that it is still alive.
for i in $(seq 30); do
    grep -q "loaded into PID" "$RUN_DIR/frida.log" 2>/dev/null && break
    kill -0 "$FRIDA_PID" 2>/dev/null || break
    sleep 1
done
if ! kill -0 "$FRIDA_PID" 2>/dev/null || ! grep -q "loaded into PID" "$RUN_DIR/frida.log"; then
    echo "[!] Frida did not load - this capture is not valid. See $RUN_DIR/frida-runner.out"
elif grep -q "System certificate trust injected" "$RUN_DIR/frida.log"; then
    echo "[+] Frida hooks active."
else
    echo "[!] Frida hooks NOT active - this capture is not valid. See $RUN_DIR/frida.log"
fi
if grep -q "Plaintext tap on" "$RUN_DIR/frida.log"; then
    echo "[+] Plaintext taps active."
else
    echo "[!] Plaintext taps NOT active (no libssl hooked). See $RUN_DIR/frida.log"
fi
for i in $(seq 30); do
    grep -q "Java taps:" "$RUN_DIR/frida.log" && break
    sleep 1
done
JAVA_TAPS=$(grep -m1 -oE "Java taps: [^=]*" "$RUN_DIR/frida.log" || true)
if [ -n "$JAVA_TAPS" ]; then
    echo "[+] ${JAVA_TAPS% }"
else
    echo "[!] Java taps did not report. See $RUN_DIR/frida.log"
fi
if [ -n "$(detached)" ]; then
    echo "[!] Frida $(detached): the app crashed or closed and now runs without hooks or taps."
    echo "    This capture is not valid: stop it (Ctrl+C) and run it again."
fi

# The control app is driven by control-run.sh, which writes its own prompts.json.
if [ "$PKG" = aitrace.control ]; then
    echo "[+] Capturing. Press Enter here to stop."
    read -r
    exit 0
fi

PROMPT=$("$VENV_DIR/bin/python" "$BASE_DIR/tools.py" prompt "$RUN_DIR" "$BASE_DIR/prompt.txt")
echo "[+] Capturing. Live view in another terminal: venv/bin/python watch.py"
echo "    Wait about 30 seconds, then paste this into the app and send it (${#PROMPT} characters):"
echo
echo "$PROMPT"
echo
read -r -p "Press Enter right after sending: "
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" sent "$RUN_DIR"
echo
echo "Wait about 60 seconds, close and reopen the app, wait about 20 seconds, then press Enter to stop."
read -r
