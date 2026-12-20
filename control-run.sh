#!/usr/bin/env bash
# Run every control-app channel once, each with its own canary, then print the recall table.
# Needs a running capture (./capture.sh aitrace.control) and control_server.py.
# Usage: ./control-run.sh RUN_DIR
set -e
source "$(dirname "$0")/config.sh"

RUN_DIR="$1"
if [ ! -d "$RUN_DIR" ]; then
    echo "Usage: ./control-run.sh RUN_DIR    (the folder of a running capture)"
    exit 1
fi
CONTROL="$BASE_DIR/../control-app"
SENT=/sdcard/Android/data/aitrace.control/files/sent.jsonl
IP=$("$VENV_DIR/bin/python" "$BASE_DIR/tools.py" local-ip)

# channel:seconds to wait
CHANNELS="https:10 websocket:10 tcp:8 udp:8 dns:8 gzip-base64:10 protobuf:10 utf16:10 sha256:10 split:12
pinned-okhttp:10 pinned-trust:10 delayed:5 handoff:12 file:5"

# The first 6 characters must differ between channels: analyze.py also searches for 6-char prefixes.
declare -A CANARY SENT_AT
used=" "
for entry in $CHANNELS; do
    name=${entry%%:*}
    while :; do
        head6=$(tr -dc a-z < /dev/urandom | head -c 6)
        case "$used" in *" $head6 "*) ;; *) break ;; esac
    done
    used="$used$head6 "
    CANARY[$name]="$head6$((RANDOM % 9000 + 1000))"
done

for entry in $CHANNELS; do
    name=${entry%%:*} wait=${entry##*:}
    echo "[+] $name (canary ${CANARY[$name]})"
    SENT_AT[$name]=$(date +%s.%N)
    adb shell am start -n aitrace.control/.MainActivity --es server "$IP" --es canary "${CANARY[$name]}" \
        --es channels "$name" --es delay_minutes 2 > /dev/null
    sleep "$wait"
done

# Force the delayed channel's WorkManager job instead of waiting 2 minutes.
JOB=$(adb shell dumpsys jobscheduler | grep -oE "JOB #u0a[0-9]+/[0-9]+: [0-9a-f]+ aitrace\.control/" \
      | head -n 1 | sed -E 's|JOB #u0a[0-9]+/([0-9]+):.*|\1|' || true)
if [ -n "$JOB" ]; then
    echo "[+] Forcing the delayed upload (job $JOB)..."
    adb shell cmd jobscheduler run -f aitrace.control "$JOB" > /dev/null || true
fi
for _ in $(seq 36); do
    adb shell "grep delayed-ran $SENT" 2>/dev/null | grep -q "${CANARY[delayed]}" && break
    sleep 5
done

FILE_ON_DEVICE=no
adb shell "test -f /sdcard/Download/aitrace-control-${CANARY[file]}.txt" && FILE_ON_DEVICE=yes

adb shell "cat $SENT" > "$RUN_DIR/sent.jsonl" || true
cp "$CONTROL/server-logs/received.jsonl" "$RUN_DIR/received.jsonl" 2>/dev/null \
    || : > "$RUN_DIR/received.jsonl"

RESULTS=()
for entry in $CHANNELS; do
    name=${entry%%:*}
    RESULTS+=("$name:${CANARY[$name]}:${SENT_AT[$name]}")
done
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" control-run "$RUN_DIR" "$FILE_ON_DEVICE" "${RESULTS[@]}"

"$VENV_DIR/bin/python" "$BASE_DIR/recall.py" "$RUN_DIR"
echo "    (Run recall.py again after the capture stops.)"
