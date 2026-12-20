#!/usr/bin/env bash
# One-time: download frida-server and copy it onto the phone.
set -e
source "$(dirname "$0")/config.sh"

ABI=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
FILE="frida-server-$FRIDA_VERSION-android-$ABI"
mkdir -p "$DOWNLOAD_DIR"

if [ ! -f "$DOWNLOAD_DIR/$FILE" ]; then
    echo "[+] Downloading $FILE..."
    curl -fL -o "$DOWNLOAD_DIR/$FILE.xz" \
        "https://github.com/frida/frida/releases/download/$FRIDA_VERSION/$FILE.xz"
    xz -d "$DOWNLOAD_DIR/$FILE.xz"           # unpack: leaves $FILE
fi

echo "[+] Copying to the phone..."
adb push "$DOWNLOAD_DIR/$FILE" /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
echo "[+] Done."
