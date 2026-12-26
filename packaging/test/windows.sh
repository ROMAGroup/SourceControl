#!/usr/bin/env bash
# Tests the Windows installer, in Git's bash and as an administrator of a
# computer that is thrown away afterwards (CI's):
#   packaging/test/windows.sh <installer.msi> <folder with the files in it>
# It makes a person without admin rights and hides Microsoft's C++ library,
# which a new computer does not have; windows.ps1 then is that person.
set -euo pipefail
msi=$(realpath "$1") files=$(realpath "$2")
[ "${CI:-}" = true ] || { echo "Only for CI's computers: this adds a user and moves files of Windows."; exit 1; }
root=$(cd "$(dirname "$0")/../.." && pwd)
name=${msi##*/} version=${name#SourceControl-}
version=${version%%-*}
minor=${version%.*} build=${version##*.}
at=/c/sc-test
rm -rf "$at"
mkdir "$at"

# An older one with files that this one no longer has, and a newer one.
cp -R "$files" "$at/older-files"
mkdir "$at/older-files/data/gone"
echo old | tee "$at/older-files/data/gone/x" >"$at/older-files/old.dll"
cp -R "$files" "$at/newer-files"
mkdir "$at/newer-files/added"
echo new >"$at/newer-files/added/file"
pack=$root/packaging/windows/pack.sh
bash "$pack" "$at/older-files" "$minor.$((build - 1))" 0 "$at/older.msi" &
bash "$pack" "$at/newer-files" "$minor.$((build + 1))" 0 "$at/newer.msi" &
bash "$pack" "$files" "$version" 0 "$at/again.msi" &
for job in $(jobs -p); do wait "$job"; done
rm -rf "$at/older-files" "$at/newer-files"
cp "$msi" "$at/this.msi"
cp -R "$files" "$at/files"
size=$(stat -c %s "$msi")
head -c "$((size / 2))" "$msi" >"$at/cut.msi"
cp "$msi" "$at/flipped.msi"
printf '\125\252\125\252' | dd of="$at/flipped.msi" bs=1 seek="$((size * 2 / 3))" conv=notrunc status=none
cp "$root/packaging/test/windows.ps1" "$at/"

MSYS2_ARG_CONV_EXCL='*' powershell -NoProfile -ExecutionPolicy Bypass \
  -File "$(cygpath -w "$root/packaging/test/windows-clean.ps1")" 'C:\sc-test' "$version"
