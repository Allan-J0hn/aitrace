# aitrace

aitrace checks whether Android AI apps send your prompts off the device. It runs an app on an emulator, captures all of its network traffic (mitmproxy over WireGuard, plus Frida taps that read data before it is encrypted), and searches the capture for the prompt text and for metadata about it, such as its length.
