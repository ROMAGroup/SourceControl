#!/usr/bin/env bash
# Prints the licences of what is compiled into `sc`: they ask to go with it.
# The app carries its own, made by Flutter (data/flutter_assets/NOTICES.Z).
set -euo pipefail
cd "$(dirname "$0")/.."

mit='Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.'

cargo fetch --locked --quiet
meta=$(cargo metadata --locked --format-version 1)
# All that is asked of a package, read once: to start jq for each took a minute
# on Windows. A field ends at the character 31 and a package at 30, so a text
# with one of these gets a space there; a line can end in the middle of a field.
facts=$(jq -j '.packages[] | ([.name + " " + .version, .license // "", .repository // "", .manifest_path,
  ([.authors[] | sub(" *<.*"; "")] | join(", ") | sub("\\s+\\z"; ""))]
  | map(gsub("[\u001e\u001f]"; " ")) | join("\u001f")), "\u001e"' <<<"$meta" | tr -d '\r')
declare -A licenses pages manifests authors
while IFS=$'\x1f' read -r -d $'\x1e' id license page manifest people; do
  [ -z "${manifests[$id]:-}" ] || { echo "Two packages are called $id" >&2; exit 1; }
  licenses[$id]=$license pages[$id]=$page manifests[$id]=$manifest authors[$id]=$people
done <<<"$facts"

echo "SourceControl contains this work of others."
# "name v1.2.3", with "(folder)" behind it for packages of our own.
list=$(cargo tree --locked -p sc -e normal --prefix none --format '{p}' | tr -d '\r' |
  sed 's/ (proc-macro)//; s/ (\*)//' | grep -v ' (' | LC_ALL=C sort -u)
while read -r name version; do
  version=${version#v}
  id="$name $version"
  manifest=${manifests[$id]:?is not in the metadata}
  license=${licenses[$id]}
  printf '\n==== %s %s (%s)\n==== %s\n' "$name" "$version" "$license" "${pages[$id]}"
  dir=${manifest//\\//}
  dir=${dir%/*}
  found=
  for f in "$dir"/LICEN[CS]E* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/COPYRIGHT*; do
    [ -f "$f" ] || continue
    printf '\n'
    cat "$f"
    found=1
  done
  if [ -z "$found" ]; then
    # Some packages leave the file out. MIT's text is always the same.
    case $license in
      *MIT*) printf '\nCopyright (c) %s\n\n%s\n' "${authors[$id]}" "$mit" ;;
      *) echo "$name $version ($license) comes without a licence text" >&2; exit 1 ;;
    esac
  fi
done <<<"$list"
