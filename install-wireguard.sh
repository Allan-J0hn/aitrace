#!/usr/bin/env bash
# One-time: send all of the phone's traffic through mitmproxy's WireGuard mode.
#   ./install-wireguard.sh       install WireGuard, add the "aitrace" tunnel, always-on + lockdown
#   ./install-wireguard.sh off   remove always-on and lockdown
# With lockdown on there is no internet unless capture.sh is running.
set -e
source "$(dirname "$0")/config.sh"

APK="com.wireguard.android-1.0.20260315.apk"
PKG=com.wireguard.android
TUNNEL=aitrace

if [ "$1" = "off" ]; then
    adb shell settings delete secure always_on_vpn_app
    adb shell settings put secure always_on_vpn_lockdown 0
    echo "[+] Always-on and lockdown removed. Restart to apply: adb emu kill && ./emulator.sh"
    exit 0
fi


if adb shell pm list packages "$PKG" | tr -d '\r' | grep -qx "package:$PKG"; then
    echo "[=] WireGuard app already installed."
else
    mkdir -p "$DOWNLOAD_DIR"
    if [ ! -f "$DOWNLOAD_DIR/$APK" ]; then
        echo "[+] Downloading $APK..."
        curl -fL -o "$DOWNLOAD_DIR/$APK" "https://download.wireguard.com/android-client/$APK"
    fi
    echo "[+] Installing $APK (sha256 $(sha256sum "$DOWNLOAD_DIR/$APK" | cut -c1-16)...)"
    adb install "$DOWNLOAD_DIR/$APK"
fi

# mitmproxy writes its WireGuard keys the first time WireGuard mode starts.
KEYS="$MITM_DIR/wireguard.conf"
if [ ! -f "$KEYS" ]; then
    echo "[+] Generating mitmproxy WireGuard keys in $MITM_DIR..."
    "$VENV_DIR/bin/mitmdump" -q --mode wireguard@51820 --set confdir="$MITM_DIR" &
    MITM_PID=$!
    until [ -f "$KEYS" ]; do sleep 1; done
    kill $MITM_PID
fi

# ::/0 sends IPv6 into the tunnel too, where it is dropped, instead of letting it go around.
CONF="$MITM_DIR/$TUNNEL.conf"
"$VENV_DIR/bin/python" "$BASE_DIR/tools.py" wireguard-conf "$KEYS" "$CONF"

# WireGuard reads tunnels from <name>.conf in its files folder, which Android only creates once the
# app saves something. The copy in Download/ is for importing by hand if this doesn't work.
adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 > /dev/null 2>&1
sleep 3
adb shell am force-stop "$PKG"
adb push "$CONF" "/data/local/tmp/$TUNNEL.conf" > /dev/null
adb push "$CONF" "/sdcard/Download/$TUNNEL.conf" > /dev/null
DATA="/data/data/$PKG"
FILES="$DATA/files"
OWNER=$(as_root "stat -c %u:%g $DATA" | tr -d '\r')
LABEL=$(as_root "stat -c %C $DATA" | tr -d '\r')
as_root "mkdir -p $FILES && chown $OWNER $FILES && chmod 771 $FILES && chcon $LABEL $FILES"
TARGET="$FILES/$TUNNEL.conf"
as_root "cp /data/local/tmp/$TUNNEL.conf $TARGET && rm /data/local/tmp/$TUNNEL.conf"
as_root "chown $OWNER $TARGET && chmod 600 $TARGET && chcon $LABEL $TARGET"
as_root "ls -lZ $FILES/$TUNNEL.conf"

# The appop skips the "Connection request" dialog.
adb shell appops set "$PKG" ACTIVATE_VPN allow
adb shell settings put secure always_on_vpn_app "$PKG"
adb shell settings put secure always_on_vpn_lockdown 1

# Killing the emulator right after an install can truncate the APK; Android then drops the app.
adb shell sync

echo "[+] Done. Restart to apply: adb emu kill && ./emulator.sh"
echo "    Then open WireGuard: the \"$TUNNEL\" tunnel should be listed and on. If it isn't listed,"
echo "    import /sdcard/Download/$TUNNEL.conf (+ > Import from file) and switch it on once."
echo "    Undo with: ./install-wireguard.sh off"
