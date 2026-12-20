# Shared settings

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Android SDK
SDK_DIR="$HOME/Android/Sdk"

# Which emulator to use.
API_LEVEL="33"
SYSTEM_IMAGE="system-images/android-${API_LEVEL}/google_apis_playstore/x86_64"
AVD_NAME="aitrace_play33"
DEVICE="pixel"
ROOT_METHOD="magisk"        # "magisk" for aitrace_play33, "adb" for aitrace_api33

# Run a command on the phone as root. The command must not contain single quotes.
as_root() {
    if [ "$ROOT_METHOD" = "magisk" ]; then adb shell "su -c '$1'"; else adb shell "$1"; fi
}

# Let the Android tools find each other, and call adb/emulator.
export ANDROID_HOME="$SDK_DIR"
export ANDROID_SDK_ROOT="$SDK_DIR"
export PATH="$SDK_DIR/cmdline-tools/latest/bin:$SDK_DIR/platform-tools:$SDK_DIR/emulator:$PATH"

# Python tools (mitmproxy, frida) live in this project-only folder.
VENV_DIR="$BASE_DIR/venv"
FRIDA_VERSION="17.5.2"      # PC-side frida and phone-side frida-server must match
MITM_DIR="$BASE_DIR/mitmconfig"     # mitmproxy's CA (incl. private key) here
DOWNLOAD_DIR="$BASE_DIR/downloads"  # downloaded binaries (frida-server)
CONTROL_CA="$BASE_DIR/../control-app/certs/ca.pem"   # control server's CA, if present

# Ctrl+C first so the addon can finish, then force it: a Ctrl+C sent while mitmproxy is still
# starting is ignored.
stop_mitm() {
    kill -INT "$1" 2>/dev/null || return 0
    for _ in $(seq 20); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.5
    done
    echo "[!] mitmproxy did not stop on Ctrl+C; terminating it."
    kill -TERM "$1" 2>/dev/null || true
    sleep 2
    kill -KILL "$1" 2>/dev/null || true
}
