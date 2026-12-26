#!/usr/bin/env bash
# Puts the program's files into one .run file that installs itself.
#   packaging/linux/pack.sh <folder with the files> <version> <commit> <out.run>
set -euo pipefail
files=$1 version=$2 commit=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fill() { # <default action> <checksum> <first line of the packed files>
  sed -e "s/@VERSION@/$version/" -e "s/@COMMIT@/$commit/" -e "s/@SUM@/$2/" \
    -e "s/@START@/$3/" -e "s/@DEFAULT@/$1/" "$here/install.sh"
}

cp -R "$files" "$tmp/files"
printf '%s\n%s\n' "$version" "$commit" >"$tmp/files/version.txt"
fill --uninstall none 0 >"$tmp/files/uninstall.sh"
# The same files give the same bytes: names in order, one time, no owner.
tar -C "$tmp/files" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  --mode=u+w,go-w,a+rX -cf - . | gzip -n9 >"$tmp/packed"
sum=$(sha256sum <"$tmp/packed")
fill install "${sum%% *}" "$(($(wc -l <"$here/install.sh") + 1))" >"$tmp/run"
cat "$tmp/packed" >>"$tmp/run"
mkdir -p "$(dirname "$out")"
mv "$tmp/run" "$out"
chmod 755 "$out"
