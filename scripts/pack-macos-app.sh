#!/bin/sh
# Builds vpnsplit.app for a darwin binary. Other targets are left unchanged.
# Usage: pack-macos-app.sh <go-target> <binary> [version]
set -eu
target=$1
bin=$2
version=${3:-dev}
# GoReleaser passes targets such as darwin_arm64_v8.0.
case "$target" in
darwin_amd64*) arch=amd64 ;;
darwin_arm64*) arch=arm64 ;;
darwin_*)
	echo "unsupported darwin target: $target" >&2
	exit 1
	;;
*) exit 0 ;;
esac

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out="$root/packaging/out/darwin_${arch}/vpnsplit.app"
rm -rf "$out"
mkdir -p "$out/Contents/MacOS" "$out/Contents/Resources"
cp "$bin" "$out/Contents/MacOS/vpnsplit-bin"
cp "$root/internal/desktop/launcher.sh" "$out/Contents/MacOS/vpnsplit"
cp "$root/internal/desktop/logo.icns" "$out/Contents/Resources/logo.icns"
# The version is written into XML text; keep it to the characters a release tag uses.
case "$version" in
*[!A-Za-z0-9._+-]*)
	echo "invalid version: $version" >&2
	exit 1
	;;
esac
sed "s/@VERSION@/${version}/g" "$root/internal/desktop/Info.plist" > "$out/Contents/Info.plist"
printf 'vpnsplit-managed\n' > "$out/Contents/Resources/vpnsplit.managed"
chmod 755 "$out/Contents/MacOS/vpnsplit" "$out/Contents/MacOS/vpnsplit-bin"
chmod 644 "$out/Contents/Info.plist" "$out/Contents/Resources/logo.icns" "$out/Contents/Resources/vpnsplit.managed"
