#!/usr/bin/env bash
set -euo pipefail

DEST="${DEST:-./web/downloads}"
WG_WINDOWS_VERSION="${WG_WINDOWS_VERSION:-1.1}"
WG_ANDROID_VERSION="${WG_ANDROID_VERSION:-1.0.20260315}"

mkdir -p "$DEST"

download() {
  local url="$1"
  local file="$2"
  echo "Downloading $file"
  curl -fL --retry 3 --retry-delay 2 "$url" -o "$DEST/$file"
}

download "https://download.wireguard.com/windows-client/wireguard-amd64-${WG_WINDOWS_VERSION}.msi" "wireguard-amd64-${WG_WINDOWS_VERSION}.msi"
download "https://download.wireguard.com/windows-client/wireguard-x86-${WG_WINDOWS_VERSION}.msi" "wireguard-x86-${WG_WINDOWS_VERSION}.msi"
download "https://download.wireguard.com/windows-client/wireguard-arm64-${WG_WINDOWS_VERSION}.msi" "wireguard-arm64-${WG_WINDOWS_VERSION}.msi"
download "https://download.wireguard.com/windows-client/wireguard-installer.exe" "wireguard-installer.exe"
download "https://download.wireguard.com/android-client/com.wireguard.android-${WG_ANDROID_VERSION}.apk" "com.wireguard.android-${WG_ANDROID_VERSION}.apk"

(cd "$DEST" && sha256sum * > SHA256SUMS.txt)
echo "Done. Files are in $DEST"
