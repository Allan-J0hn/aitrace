#!/usr/bin/env bash
# Putting mitmproxy's CA certificate into Android's system trust store.
set -e
source "$(dirname "$0")/config.sh"

CERT="$MITM_DIR/mitmproxy-ca-cert.pem"

# mitmproxy creates its CA the first time it starts.
if [ ! -f "$CERT" ]; then
    echo "[+] Generating mitmproxy CA in $MITM_DIR..."
    "$VENV_DIR/bin/mitmdump" -q --set confdir="$MITM_DIR" --set server=false &
    MITM_PID=$!
    until [ -f "$CERT" ]; do sleep 1; done
    kill $MITM_PID
fi

# Android finds CAs by a hash of their subject name: the file must be named <hash>.0
HASH=$(openssl x509 -inform PEM -subject_hash_old -noout -in "$CERT")
TARGET="/system/etc/security/cacerts/$HASH.0"

if [ "$ROOT_METHOD" = "adb" ]; then
    echo "[+] Installing CA as $TARGET..."
    adb push "$CERT" "$TARGET"
    adb shell chmod 644 "$TARGET"          # Makes it readable
    adb shell chown root:root "$TARGET"

    adb shell ls -l "$TARGET"
    echo "[+] Done."
    exit 0
fi

# Magisk: /system is read-only, so a Magisk module overlays the cert into it at boot.
MODULE=/data/adb/modules/aitrace_ca
CERTS="$MODULE/system/etc/security/cacerts"

if as_root "test -f $CERTS/$HASH.0 && test -f $MODULE/module.prop"; then
    echo "[=] CA module already installed."
    exit 0
fi

echo "[+] Installing CA as Magisk module $MODULE..."
PROP=$(mktemp)
printf 'id=aitrace_ca\nname=aitrace mitmproxy CA\nversion=1\nversionCode=1\nauthor=aitrace\ndescription=Adds the mitmproxy CA to the system store\n' > "$PROP"
adb push "$CERT" "/data/local/tmp/$HASH.0"
adb push "$PROP" /data/local/tmp/module.prop
rm "$PROP"

as_root "mkdir -p $CERTS && cp /data/local/tmp/$HASH.0 $CERTS/ && cp /data/local/tmp/module.prop $MODULE/"
as_root "chmod 644 $CERTS/$HASH.0 && chcon u:object_r:system_file:s0 $CERTS/$HASH.0"   # readable, labeled as a system file

as_root "ls -lZ $CERTS"
echo "[+] Done. Restart to activate: adb emu kill && ./emulator.sh"
