#!/usr/bin/env bash
# Check that the WireGuard setup works on this emulator (PASS / FAIL / INFO per check).
# Needs the emulator running, install-wireguard.sh done, and ../control-app built.
# Results go to captures/feasibility-<time>/.
set -e
source "$(dirname "$0")/config.sh"

if [ "$(adb get-state 2>/dev/null)" != device ]; then
    echo "[!] No phone connected. Start it first: ./emulator.sh --headless"
    exit 1
fi

OUT="$BASE_DIR/captures/feasibility-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
RESULTS="$OUT/results.txt"
CONTROL="$BASE_DIR/../control-app"
SENT=/sdcard/Android/data/aitrace.control/files/sent.jsonl
IP=$("$VENV_DIR/bin/python" "$BASE_DIR/tools.py" local-ip)

result() {
    printf '%-4s  %-34s %s\n' "$1" "$2" "$3" | tee -a "$RESULTS"
}


control() {
    local canary="feas$RANDOM$RANDOM"
    adb shell am start -n aitrace.control/.MainActivity --es server "$IP" --es canary "$canary" \
        --es channels "$1" > /dev/null
    sleep "${2:-10}"
    echo "$canary"
}
outcome() {                                        # ok / fail / none, from the app's own log
    local line
    line=$(adb shell "grep $1 $SENT" 2>/dev/null | tail -n 1)
    if [ -z "$line" ]; then echo none
    elif echo "$line" | grep -q '"ok":true'; then echo ok
    else echo fail; fi
}

cleanup() {
    if [ -n "$MITM_PID" ]; then stop_mitm "$MITM_PID"; fi
    kill "$SERVER_PID" 2>/dev/null || true
    as_root "iptables -D OUTPUT -o tun0 -m conntrack --ctstate NEW -j LOG --log-uid --log-prefix aitrace:" \
        > /dev/null 2>&1 || true
    echo "[+] Results: $RESULTS"
}
trap cleanup EXIT

start_capture() {
    "$VENV_DIR/bin/mitmdump" -q -s "$BASE_DIR/mitmcapture.py" --mode wireguard@51820 \
        --set confdir="$MITM_DIR" --set capture_file="$OUT/flows.jsonl" \
        --set ssl_verify_upstream_trusted_ca="$OUT/upstream-ca.pem" > "$OUT/mitmdump.log" 2>&1 &
    MITM_PID=$!
    sleep 4
}
stop_capture() {
    stop_mitm "$MITM_PID"
    MITM_PID=""
}

echo "== Setup" | tee "$RESULTS"
result INFO "build" "$(adb shell getprop ro.build.fingerprint | tr -d '\r')"
result INFO "kernel" "$(adb shell uname -r | tr -d '\r')"
result INFO "PC address (tunnel endpoint)" "$IP"
for apk in "$CONTROL/app/build/outputs/apk/debug/app-debug.apk" \
           "$CONTROL/receiver/build/outputs/apk/debug/receiver-debug.apk"; do
    adb install -r "$apk" > /dev/null && result INFO "installed" "$(basename "$apk")"
done
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" upstream-bundle "$CONTROL_CA" "$OUT/upstream-ca.pem"
APP=$(adb shell settings get secure always_on_vpn_app | tr -d '\r')
LOCK=$(adb shell settings get secure always_on_vpn_lockdown | tr -d '\r')
[ "$APP" = com.wireguard.android ] && [ "$LOCK" = 1 ] \
    && result PASS "always-on + lockdown" "$APP, lockdown=$LOCK" \
    || result FAIL "always-on + lockdown" "app=$APP lockdown=$LOCK (run ./install-wireguard.sh, restart)"
if as_root "ip link show tun0" > /dev/null 2>&1; then
    result PASS "tunnel interface" "tun0 present"
else
    result FAIL "tunnel interface" "no tun0: open WireGuard and switch the aitrace tunnel on"
    echo "    Switch it on in the WireGuard app, then press Enter."; read -r
fi
# tun0 means the userspace backend (lockdown applies); wg0 would be the kernel one.
if as_root "ip link show wg0" > /dev/null 2>&1; then
    result FAIL "userspace backend" "wg0 exists: the kernel backend bypasses lockdown"
else
    result PASS "userspace backend" "tunnel on tun0, no wg0"
fi
as_root "test -d /sys/module/wireguard" \
    && result INFO "kernel WireGuard" "built into this kernel (unused unless enabled in the app)" || true

echo "== Lockdown" | tee -a "$RESULTS"
LOCKDOWN=$(adb shell dumpsys connectivity | grep -im1 lockdown | tr -d '\r' | xargs)
result INFO "system lockdown state" "$LOCKDOWN"
CANARY=$(control https 20)                         # mitmproxy isn't running yet, so this must fail
case $(outcome "$CANARY") in
    fail) result PASS "nothing escapes the tunnel" "https failed with mitmproxy down, as it should" ;;
    ok)   result FAIL "nothing escapes the tunnel" "the app reached the server outside the VPN" ;;
    none) result FAIL "nothing escapes the tunnel" "the control app recorded nothing (is it installed?)" ;;
esac

echo "== Capture through WireGuard" | tee -a "$RESULTS"
(cd "$CONTROL" && exec "$VENV_DIR/bin/python" -I control_server.py run > "$OUT/control_server.log" 2>&1) &
SERVER_PID=$!
start_capture
CANARY=$(control https)
[ "$(outcome "$CANARY")" = ok ] && result PASS "https through tunnel" "server answered" \
    || result FAIL "https through tunnel" "see $SENT on the phone and $OUT/mitmdump.log"
grep -q "$CANARY" "$OUT/flows.jsonl" 2>/dev/null \
    && result PASS "canary in flows.jsonl" "$CANARY" \
    || result FAIL "canary in flows.jsonl" "$CANARY not recorded"

echo "== IPv6" | tee -a "$RESULTS"
# Android keeps routes in per-network tables, and the emulator's IPv6 addresses are site-local.
as_root "ip -6 route show table all" | grep -qE "^default dev tun0" \
    && result INFO "IPv6 into tunnel" "tun0 has an IPv6 default route (::/0 in AllowedIPs)" || true
if as_root "ip -6 route show table all" | grep -qE "^default via .* dev (wlan0|eth0)"; then
    adb shell "ping6 -c 2 -W 3 2001:4860:4860::8888" > /dev/null 2>&1 \
        && result FAIL "IPv6 blocked" "ping6 got out: IPv6 leaks around the tunnel" \
        || result PASS "IPv6 blocked" "ping6 failed"
else
    result INFO "IPv6 blocked" "no IPv6 default route on this network: leak not testable here"
fi

echo "== Independent capture" | tee -a "$RESULTS"
PROBE="selftest$RANDOM.example.com"
TCPDUMP=$(as_root "command -v tcpdump" | tr -d '\r' || true)
if [ -n "$TCPDUMP" ]; then
    as_root "$TCPDUMP -i any -w /data/local/tmp/self.pcap -U not port 5555 > /dev/null 2>&1 &"
    sleep 2
    as_root "ping -c 1 -W 3 $PROBE" > /dev/null 2>&1 || true
    sleep 2
    as_root "pkill tcpdump" || true
    adb pull /data/local/tmp/self.pcap "$OUT/self.pcap" > /dev/null || true
    grep -qa "${PROBE%%.*}" "$OUT/self.pcap" \
        && result PASS "tcpdump self-test" "$TCPDUMP saw the probe lookup" \
        || result FAIL "tcpdump self-test" "probe not in $OUT/self.pcap"
else
    result INFO "tcpdump" "not on this image: choose a binary source (DESIGN.md layer 4)"
fi
adb emu network capture start "$OUT/emulator.pcap" > /dev/null || true
as_root "ping -c 1 -W 3 emu$PROBE" > /dev/null 2>&1 || true
control https > /dev/null
adb emu network capture stop > /dev/null || true
SIZE=$(stat -c %s "$OUT/emulator.pcap" 2>/dev/null || echo 0)
SEEN=$(grep -qa "emu${PROBE%%.*}" "$OUT/emulator.pcap" 2>/dev/null && echo yes || echo no)
result INFO "emulator capture" "$SIZE bytes; probe seen: $SEEN"
as_root "ping -c 1 -W 3 1.1.1.1" > /dev/null 2>&1 \
    && result INFO "root bypasses VPN" "yes: root traffic leaves outside the tunnel (exempt class)" \
    || result INFO "root bypasses VPN" "no"

echo "== UID attribution" | tee -a "$RESULTS"
UID_=$(adb shell dumpsys package aitrace.control | grep -m1 -oE "userId=[0-9]+" | cut -d= -f2 || true)
if as_root "iptables -I OUTPUT -o tun0 -m conntrack --ctstate NEW -j LOG --log-uid --log-prefix aitrace:" \
        > "$OUT/iptables.log" 2>&1; then
    control https > /dev/null
    as_root "dmesg" | grep "aitrace:" > "$OUT/uid-log.txt" || true
    grep -q "UID=$UID_ " "$OUT/uid-log.txt" \
        && result PASS "iptables LOG --log-uid" "control app UID $UID_ logged with its source port" \
        || result FAIL "iptables LOG --log-uid" "rule accepted but no UID=$UID_ line in dmesg"
else
    result FAIL "iptables LOG --log-uid" "rule refused: $(head -1 "$OUT/iptables.log")"
fi
as_root "cat /proc/net/tcp6" > "$OUT/proc-net-tcp6.txt" || true
result INFO "/proc/net fallback" "$(grep -c ':' "$OUT/proc-net-tcp6.txt") socket lines saved"

echo "== Control app: every channel (no Frida, so pinned channels are BLOCKED)" | tee -a "$RESULTS"
bash "$BASE_DIR/control-run.sh" "$OUT" > "$OUT/control-run.log" 2>&1 \
    || result FAIL "control run" "see $OUT/control-run.log"
stop_capture
if [ -f "$OUT/control-run.json" ]; then           # again, now that mitmproxy has flushed everything
    "$VENV_DIR/bin/python" "$BASE_DIR/recall.py" "$OUT" > /dev/null
    tee -a "$RESULTS" < "$OUT/recall.txt"
fi
