#!/bin/bash
set -euo pipefail
app=${1:?Pass the built Flow.app}
out=${2:?Pass an output directory}
version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p "$out"
name="Flow-$version.dmg"
if [[ -e "$out/$name" || -L "$out/$name" ]]; then
    echo "Refusing to overwrite an existing disk image." >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/volume"
ditto "$app" "$work/volume/Flow.app"
codesign --verify --deep --strict "$work/volume/Flow.app"
ln -s /Applications "$work/volume/Applications"
hdiutil create -quiet -volname Flow -srcfolder "$work/volume" -format UDZO "$work/$name"
hdiutil verify "$work/$name"
mv -n "$work/$name" "$out/$name"
test ! -e "$work/$name"
