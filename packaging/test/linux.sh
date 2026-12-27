#!/usr/bin/env bash
# Installs, updates, breaks and removes SourceControl as a person without admin
# rights, in home folders of its own, and checks after every step that what is
# theirs is as it was.
#   packaging/test/linux.sh <installer.run> <folder with the files in it>
# packaging/test/linux-clean.sh runs it on systems that never had SourceControl.
set -uo pipefail
run=$(realpath "$1") files=$(realpath "$2")
pack=$(realpath "$(dirname "$0")/../linux/pack.sh")
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
cd "$tmp" || exit 1
[ "$(id -u)" != 0 ] || { echo "Run this as an ordinary user."; exit 1; }
unset XDG_DATA_HOME SC_HOME SC_BIN
export SC_PERSON=sam PATH=/usr/local/bin:/usr/bin:/bin
bad=0

ok() { echo "ok    $1"; }
fail() {
  echo "FAIL  $1"
  [ -f said ] && sed 's/^/      | /' said
  bad=1
}
# check <what> <command...>: the command must work
check() {
  local what=$1
  shift
  if "$@" >said 2>&1; then ok "$what"; else fail "$what"; fi
}
# refused <what> <words it must say> <command...>: it must fail, say why, and
# leave the home folder as it was
refused() {
  local what=$1 words=$2 before
  shift 2
  before=$(state "$HOME")
  if "$@" >said 2>&1; then fail "$what: it went ahead"
  elif ! grep -q -- "$words" said; then fail "$what: it did not say '$words'"
  elif [ "$before" != "$(state "$HOME")" ]; then fail "$what: something changed"
  else ok "$what"; fi
}
# Every file, folder and link below a folder, with its content and its rights.
state() {
  (cd "$1" && find . ! -name '.X*' -printf '%y %m %p %l\n' | LC_ALL=C sort &&
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0r sha256sum)
}
# All that is the person's, also what they keep in the program's folder: there
# it is every file that the installer's own list does not name.
theirs() {
  (
    for d in work .sc keys; do state "$HOME/$d"; done
    [ -d "$app" ] && cd "$app" && find . -type f ! -name .installed | sed 's|^\./||' | LC_ALL=C sort |
      { [ -f .installed ] && grep -vxF -f .installed || cat; } | tr '\n' '\0' | xargs -0r sha256sum
  ) 2>/dev/null
}
# keeps <what> <command...>: it works, and what is the person's is as it was
keeps() {
  local what=$1 before
  before=$(theirs)
  shift
  check "$what" "$@"
  if [ "$before" = "$(theirs)" ]; then ok "   and leaves alone what is theirs"
  else fail "   and leaves alone what is theirs"; diff <(echo "$before") <(theirs) | sed 's/^/      | /'; fi
}
says() { if grep -q -- "$1" said; then ok "   and says: $1"; else fail "   and says: $1"; fi; }

# A person with a repository, private work, a vault and keys. SourceControl
# has its settings in ~/.sc.
person() {
  export HOME=$tmp/$1
  app=$HOME/.local/share/sourcecontrol bin=$HOME/.local/bin
  menu=$HOME/.local/share/applications/roma.sourcecontrol.desktop
  [ ! -d "$HOME" ] || return 0
  mkdir -p "$HOME/work" "$HOME/keys" "$HOME/.sc"
  own "$HOME/work/game" "$HOME/.sc/vault" "$HOME/.sc/vault.key" "$HOME/keys/recovery.key"
}
own() { # <repository> <vault> <key> <recovery key>
  (
    export SC_VAULT_DIR=$2 SC_VAULT_KEY_FILE=$3
    "$files/sc" key new "$3" && "$files/sc" vault init --recovery-out "$4" &&
      "$files/sc" init "$1" && cd "$1" && mkdir design &&
      printf 'public **\nprivate design/**\n' >.sc-visibility &&
      echo hello >a.txt && echo plan >design/plan.md &&
      "$files/sc" commit -m first && echo more >>a.txt
  ) >said 2>&1 || fail "making a repository with a vault and keys"
}
# What the person had can still be read, by the program that is installed.
opens() { # <repository> <vault> <key>
  # Not `sc | grep -q`: grep stops reading at what it looks for, and `sc` fails.
  (cd "$1" && export SC_VAULT_DIR=$2 SC_VAULT_KEY_FILE=$3 &&
    log=$("$app/sc" log) && grep -q first <<<"$log" &&
    status=$("$app/sc" status) && grep -q a.txt <<<"$status")
}
installed() { # <version>
  [ "$(head -n1 "$app/version.txt")" = "$1" ] && "$bin/sc" --version && "$bin/sctl" --version &&
    [ "$(cd "$app" && find . -type f ! -name .installed | sed 's|^\./||' | LC_ALL=C sort)" = "$(cat "$app/.installed")" ] &&
    [ -z "$(find "$HOME/.local" -name '.sourcecontrol-new-*')" ]
}

version=$(sed -n "s/^VERSION='\([0-9.]*\)'.*/\1/p" "$run" | head -n1)
major=${version%.*} build=${version##*.}
next=$major.$((build + 1)) before=$major.$((build - 1))
echo "SourceControl $version on $(. /etc/os-release && echo "$PRETTY_NAME")"

# An older one with files that this one no longer has, and a newer one.
cp -R "$files" older && mkdir older/data/gone && echo old | tee older/data/gone/x >older/old.so
bash "$pack" older "$before" 0 older.run
cp -R "$files" newer && mkdir newer/added && echo new >newer/added/file
bash "$pack" newer "$next" 0 newer.run
bash "$pack" "$files" "$version" "$(sed -n "s/.*COMMIT='\([0-9a-f]*\)'.*/\1/p" "$run" | head -n1)" same.run
same() { [ "$(sha256sum <"$1")" = "$(sha256sum <"$2")" ]; }
check "the same files make the same installer" same "$run" same.run

echo "--- a download that broke"
person first
size=$(stat -c %s "$run") script=$(grep -an '^exit$' "$run" | head -n1 | cut -d: -f1)
head -n "$((script - 2))" "$run" >cut-script.run
head -c "$((size / 2))" "$run" >cut-half.run
head -c "$((size - 1))" "$run" >cut-last.run
cp "$run" flipped.run
printf '\125\252\125' | dd of=flipped.run bs=1 seek="$((size * 2 / 3))" conv=notrunc 2>/dev/null
was=$(state "$HOME")
sh cut-script.run >said 2>&1
if [ "$was" = "$(state "$HOME")" ]; then ok "the script itself cut off: nothing runs"; else fail "the script itself cut off"; fi
for f in cut-half cut-last flipped; do
  # The folders for programs and menus may have been made; no more than that.
  sh $f.run >said 2>&1 && fail "$f: it went ahead"
  if grep -q 'not whole' said && [ ! -e "$app" ] && [ ! -e "$bin/sc" ]; then ok "$f: refused"; else fail "$f"; fi
done

echo "--- install"
keeps "the older version installs" sh older.run
if command -v xvfb-run >/dev/null && grep 'needs GTK 3' said; then fail "it finds what the app needs"; fi
check "it is there, with sc and sctl" installed "$before"
check "the repository and the vault open" opens "$HOME/work/game" "$HOME/.sc/vault" "$HOME/.sc/vault.key"
if command -v desktop-file-validate >/dev/null; then check "the menu entry is right" desktop-file-validate "$menu"; fi
pictured() { [ "$(sed -n 's/^Icon=//p' "$menu")" = "$app/data/icon.png" ] && cmp "$files/data/icon.png" "$app/data/icon.png"; }
check "the menu entry has the app's picture" pictured
if command -v xvfb-run >/dev/null; then
  # As the menu starts it: the command in the entry, from the home folder.
  start=$(sed -n 's/^Exec=//p' "$menu" | tr -d '"')
  shows() {
    (cd "$HOME" && timeout 60 xvfb-run -a "$start" --repo "$HOME/work/game" --screen changes --dump-state) >shown 2>&1
    cat shown
    grep -q '"error":null' shown && grep -q '"path":"a.txt"' shown
  }
  check "the app starts and shows the repository" shows
elif sh older.run >said && grep -q 'needs GTK 3' said; then
  ok "without GTK 3 it says that the app needs it"
else
  fail "without GTK 3 it says that the app needs it"
fi

echo "--- update"
# The worst place for a person's own things: the program's folder.
own "$app/my-game" "$app/data/my-vault" "$app/data/my.key" "$app/recovery.key"
installed_too() { # as `installed`, with the person's things beside it
  [ "$(head -n1 "$app/version.txt")" = "$1" ] && "$bin/sc" --version &&
    (cd "$app" && while read -r f; do [ -f "$f" ] || exit 1; done <.installed)
}
for f in cut-half flipped; do refused "$f over an installed one" 'not whole' sh $f.run; done
mkfifo pipe
(cd "$HOME/work/game" && exec "$bin/sc" vault put waiting <"$tmp/pipe" >/dev/null 2>&1) &
exec 9>pipe
sleep 0.5
refused "while sc is at work" 'still running' sh "$run"
refused "removing it while sc is at work" 'still running' sh "$app/uninstall.sh"
exec 9>&-
wait

keeps "the update" sh "$run"
check "it is there" installed_too "$version"
if [ -e "$app/old.so" ] || [ -e "$app/data/gone" ]; then fail "files that it no longer has are gone"; else ok "files that it no longer has are gone"; fi
check "both repositories open" opens "$app/my-game" "$app/data/my-vault" "$app/data/my.key"
keeps "the same version again" sh "$run"
check "it is there" installed_too "$version"
refused "an older version over a newer one" 'is the older' sh older.run

mkdir "$app/added" && echo mine >"$app/added/file"
refused "a file of theirs where a new one must go" 'not from this installer' sh newer.run
rm -r "$app/added"

echo "--- cut off halfway"
mkdir fake
cat >fake/mv <<'F'
#!/bin/sh
# Works four times, then the disk is full.
n=$(cat "$COUNT" 2>/dev/null || echo 0)
echo $((n + 1)) >"$COUNT"
[ "$n" -lt 4 ] && exec /usr/bin/mv "$@"
exit 1
F
chmod +x fake/mv
broken_off() { ! COUNT=$tmp/count PATH=$tmp/fake:$PATH sh newer.run; }
keeps "it fails" broken_off
says 'stopped halfway'
keeps "run again, it finishes" sh newer.run
check "it is there" installed_too "$next"

# Cut off sooner, the files that were on their way out must not be forgotten.
cat >fake/rm <<'F'
#!/bin/sh
case "$*" in *old.so) exit 1 ;; *) exec /usr/bin/rm "$@" ;; esac
F
chmod +x fake/rm && /usr/bin/rm fake/mv
person third
sh older.run >said 2>&1
broken_off() { ! PATH=$tmp/fake:$PATH sh "$run"; }
keeps "cut off while old files go" broken_off
keeps "it can be removed then" sh "$app/uninstall.sh"
[ ! -e "$app" ] && ok "nothing of it is left" || fail "nothing of it is left"
person first

echo "--- remove"
keeps "it goes" sh "$app/uninstall.sh"
says 'files that are not from the installer'
[ -z "$(find "$app" -name '*.so' -o -name version.txt -o -name .installed -o -name flutter_assets)" ] && ok "only what is theirs is left" || fail "only what is theirs is left"
[ ! -e "$bin/sc" ] && [ ! -L "$bin/sc" ] && [ ! -L "$bin/sctl" ] && [ ! -e "$menu" ] && ok "sc, sctl and the menu entry are gone" || fail "sc, sctl or the menu entry are left"
refused "again" 'not installed' sh "$run" --uninstall
refused "a folder there that is not the installer's" 'not from this installer' sh "$run"

person "second one's \$home %u"
was=$(state "$HOME")
check "in a home folder with an odd name" sh "$run"
check "it is there" installed "$version"
check "it goes, by the installer itself" sh "$run" --uninstall
rmdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share" "$HOME/.local" 2>/dev/null
[ "$was" = "$(state "$HOME" | grep -vE ' \./\.local(/share(/applications(/mimeinfo\.cache)?)?)? |  \./\.local/share/applications/mimeinfo\.cache$')" ] && ok "nothing of it is left" || fail "nothing of it is left"

echo "--- other programs and other places"
mkdir -p "$bin" && echo 'their own' >"$bin/sc"
check "another sc is there" sh "$run"
says 'is another program'
check "sctl works" "$bin/sctl" --version
check "it goes" sh "$app/uninstall.sh"
[ "$(cat "$bin/sc")" = 'their own' ] && ok "the other sc is still theirs" || fail "the other sc"
export XDG_DATA_HOME=$HOME/data
check "with XDG_DATA_HOME" sh "$run"
unset XDG_DATA_HOME
check "removed without it" sh "$HOME/data/sourcecontrol/uninstall.sh"
[ ! -e "$HOME/data/sourcecontrol" ] && [ ! -L "$bin/sctl" ] && ok "nothing of it is left" || fail "something is left"
chmod a-w "$HOME/.local" "$HOME/.local/share"
refused "a home folder that cannot be written to" 'cannot be written to' sh "$run"

[ "$bad" = 0 ] && echo "All of it works." || { echo "Something failed."; exit 1; }
