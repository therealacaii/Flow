#!/bin/bash
set -euo pipefail
app=${1:?Pass the built Flow.app}
out=${2:?Pass an output directory}
version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/volume"
ditto "$app" "$work/volume/Flow.app"
codesign --verify --deep --strict "$work/volume/Flow.app"
ln -s /Applications "$work/volume/Applications"
name="Flow-$version.dmg"
hdiutil create -quiet -volname Flow -srcfolder "$work/volume" -format UDZO "$work/$name"
hdiutil verify "$work/$name"
mv "$work/$name" "$out/$name"
