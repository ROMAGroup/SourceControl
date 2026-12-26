#!/usr/bin/env bash
# Puts the program's files into one .msi (in Git's bash, on Windows).
#   packaging/windows/pack.sh <folder with the files> <version> <commit> <out.msi>
# With WiX 5.0.2, from nuget.org and checked against the sums below. Later
# versions ask for a fee from those who earn with them, and for a yes to terms.
set -euo pipefail
files=$1 version=$2 commit=$3 out=$4
root=$(cd "$(dirname "$0")/../.." && pwd)
# Not in target/: CI's cache of that folder brought it back with files missing.
wix=$HOME/.cache/sourcecontrol-build/wix-5.0.2

get() { # <package> <sha256>
  [ -d "$wix/$1" ] && return
  local tmp
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/$1.zip" "https://api.nuget.org/v3-flatcontainer/$1/5.0.2/$1.5.0.2.nupkg"
  echo "$2  $tmp/$1.zip" | sha256sum -c --quiet -
  mkdir -p "$wix/$1.new"
  # Windows' own tar reads zip.
  /c/Windows/System32/tar.exe -xf "$(cygpath -w "$tmp/$1.zip")" -C "$(cygpath -w "$wix/$1.new")"
  mv "$wix/$1.new" "$wix/$1"
  rm -rf "$tmp"
}
get wix f30ef0c74e2a986126539c5780be93ac24e8136eaf723b1937b26272703ae173
get wixtoolset.ui.wixext 5ef2c707614b9f70b6bbadd2d4abcb4124efee215e9b16bfbc80113079a604c7

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$files" "$tmp/files"
mkdir "$tmp/files/bin"
cp "$tmp/files/sc.exe" "$tmp/files/bin/sctl.exe"
sed 's/\r*$/\r/' "$root/packaging/windows/terminal.cmd" >"$tmp/files/terminal.cmd"
printf '%s\r\n%s\r\n' "$version" "$commit" >"$tmp/files/version.txt"

mkdir -p "$(dirname "$out")"
# WiX was made for .NET 6; any newer one will do.
DOTNET_ROLL_FORWARD=Major MSYS2_ARG_CONV_EXCL='*' "$wix/wix/tools/net6.0/any/wix.exe" build \
  "$(cygpath -w "$root/packaging/windows/sourcecontrol.wxs")" -arch x64 -pdbtype none \
  -ext "$(cygpath -w "$wix/wixtoolset.ui.wixext/wixext5/WixToolset.UI.wixext.dll")" \
  -d "Files=$(cygpath -w "$tmp/files")" -d "Version=$version" -d "Commit=$commit" \
  -d "Icon=$(cygpath -w "$root/app/windows/runner/resources/app_icon.ico")" \
  -o "$(cygpath -w "$out")"
