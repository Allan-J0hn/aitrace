#!/usr/bin/env bash
set -e                                   # stop at the first command that fails
source "$(dirname "$0")/config.sh"

echo "[+] Installing SDK packages..."
android sdk install platform-tools emulator "platforms/android-${API_LEVEL}" "$SYSTEM_IMAGE"

if android emulator list | grep -qx "$AVD_NAME"; then
    echo "[=] Emulator '$AVD_NAME' found."
else
    echo "[!] Emulator '$AVD_NAME' not found. Create it:"
    echo "    avdmanager create avd -n $AVD_NAME -k '${SYSTEM_IMAGE//\//;}' -d $DEVICE"
    exit 1
fi

if [ ! -d "$VENV_DIR" ]; then
    echo "[+] Creating Python venv..."
    python3 -m venv "$VENV_DIR"
fi
echo "[+] Installing mitmproxy, frida, pytest and ruff..."
"$VENV_DIR/bin/pip" install --quiet mitmproxy frida-tools "frida==$FRIDA_VERSION" pytest ruff

echo "[+] Done. Next: ./emulator.sh"
