#!/usr/bin/env bash
# Builds SourceControl's installer for the system it runs on:
#   bash packaging/build.sh
# leaves target/installer/SourceControl-<version>-<system>-x64.run or .msi, its
# SHA-256 beside it, and in target/installer/files what it installs.
# On Windows run it in Git's bash. What it needs: packaging/README.md.
#
# SC_SIGN: a command that signs the file named as its last argument, run on
# our Windows programs and then on the installer. Without it nothing is signed.
set -euo pipefail
cd "$(dirname "$0")/.."

case "$(uname -s)" in
  Linux) system=linux exe='' ;;
  MINGW* | MSYS*) system=windows exe=.exe ;;
  *) echo "There is no installer for $(uname -s)." >&2; exit 1 ;;
esac

# 0.1.<how many commits>: every build of main is newer than the one before it,
# also while the version in Cargo.toml stays the same.
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  echo "This clone lacks older commits, which the version counts. Run git fetch --unshallow." >&2
  exit 1
fi
version=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\)\..*/\1/p' crates/sc/Cargo.toml | head -n1).$(git rev-list --count HEAD)
commit=$(git rev-parse HEAD)
out=$PWD/target/installer
files=$out/files
echo "==> SourceControl $version for $system"
rm -rf target/installer
mkdir -p "$files/licenses"

sign() {
  if [ -n "${SC_SIGN:-}" ]; then
    echo "==> signing ${1##*/}"
    $SC_SIGN "$1"
  fi
}

echo "==> sc and the app, at the same time"
(cd app && flutter pub get --enforce-lockfile &&
  flutter build "$system" --release --build-name "$version" --build-number 0) >target/app-build.txt 2>&1 &
app=$!
# Windows: with Microsoft's C library inside, sc.exe works alone in any folder.
if [ "$system" = windows ]; then export RUSTFLAGS="-C target-feature=+crt-static"; fi
built=yes
CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked -p sc || built=no
unset RUSTFLAGS
echo "==> the app"
wait "$app" || built=no
cat target/app-build.txt
if [ "$built" = no ]; then exit 1; fi
if [ "$system" = windows ]; then
  cp -R app/build/windows/x64/runner/Release/. "$files/"
  # Microsoft's C++ library, which not every computer has. Microsoft lets it
  # go along with a program, beside it.
  crt=$(printf '%s\n' "/c/Program Files/Microsoft Visual Studio"/*/*/VC/Redist/MSVC/*/x64/Microsoft.VC*.CRT | sort -V | tail -n1)
  for dll in msvcp140 vcruntime140 vcruntime140_1; do cp "$crt/$dll.dll" "$files/"; done
else
  cp -R app/build/linux/x64/release/bundle/. "$files/"
fi

cp "target/release/sc$exe" "$files/"
cp LICENSE "$files/"
bash packaging/notices.sh >"$files/licenses/sc.txt"
sha256sum "$files/licenses/sc.txt" # to see whether a change of that script changed it
rust=$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html
if [ -f "$rust" ]; then cp "$rust" "$files/licenses/rust-library.html"; fi

echo "==> the installer"
if [ "$system" = windows ]; then
  sign "$files/sc.exe"
  sign "$files/sourcecontrol.exe"
  made=$out/SourceControl-$version-windows-x64.msi
  bash packaging/windows/pack.sh "$files" "$version" "$commit" "$made"
  sign "$made"
else
  made=$out/SourceControl-$version-linux-x64.run
  bash packaging/linux/pack.sh "$files" "$version" "$commit" "$made"
fi
cd "$out"
sha256sum "${made##*/}" | tee "${made##*/}.sha256"
wc -c "${made##*/}"
