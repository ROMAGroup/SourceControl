#!/bin/sh
# Installs, updates or removes SourceControl (the app and its `sc` command) for
# the person who runs it. No admin rights, nothing outside their home folder:
#   sh SourceControl-<version>-linux-x64.run              install or update
#   sh SourceControl-<version>-linux-x64.run --uninstall  remove
# Behind this script in the .run file are the program's files, packed.
# packaging/linux/pack.sh puts both together.
#
# What it may delete is only what an earlier run put there: `.installed` lists
# it. Repositories, keys and vaults are never in that list, wherever they are.
#
# Everything is in functions, called on the last line: of a download that broke
# off, sh runs nothing.
# `A && B || die`: die ends the run, so it never follows a B that worked.
# shellcheck disable=SC2015
VERSION='@VERSION@' COMMIT='@COMMIT@' SUM='@SUM@' START='@START@'
LIST=.installed DEFAULT='@DEFAULT@'
umask 022

die() {
  echo "$*" >&2
  exit 1
}

usage() {
  echo "SourceControl $VERSION for Linux, from commit $COMMIT"
  echo "  sh $0               install, or update to this version"
  echo "  sh $0 --uninstall   remove it; repositories, keys and vaults stay"
}

where() {
  # Another person's home would get files that are root's.
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then
    die "Run this without sudo: it installs for you alone and needs no admin rights."
  fi
  case "${HOME:-}" in
    /*) ;;
    *) die "HOME does not say where your home folder is, so there is nowhere to install." ;;
  esac
  case "${XDG_DATA_HOME:-}" in
    /*) data=$XDG_DATA_HOME ;;
    *) data=$HOME/.local/share ;;
  esac
  app=$data/sourcecontrol
  # The copy that lies with the program removes that one, wherever it is.
  if [ "$DEFAULT" = --uninstall ]; then
    app=$(cd "$(dirname "$0")" && pwd) || exit 1
    data=${app%/*}
  fi
  bin=$HOME/.local/bin
  menu=$data/applications/roma.sourcecontrol.desktop
}

# The list an earlier run left, without lines that would lead out of the folder.
listed() {
  [ -f "$app/$LIST" ] || return 0
  grep -vE '^/|(^|/)\.\.?(/|$)|^$' "$app/$LIST"
}

there() { [ -e "$1" ] || [ -L "$1" ]; }

ours() {
  [ -f "$app/$LIST" ] && return 0
  there "$app" || return 0
  # An empty folder is nobody's.
  rmdir "$app" 2>/dev/null && return 0
  die "$app is there already and is not from this installer. Move it away and run this again. Nothing was changed."
}

# Its files must not change under a program that has unsaved work or is busy.
not_running() {
  there "$app" || return 0
  real=$(cd "$app" && pwd -P) || die "$app cannot be opened. Nothing was changed."
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    case $exe in
      "$real"/*)
        name=${exe##*/}
        die "SourceControl is still running (${name%% *}, process ${p#/proc/}). Save your work, close it and run this again. Nothing was changed."
        ;;
    esac
  done
}

# Whether version $1 is newer than $2. Three numbers, as in 0.1.153.
newer() {
  a=$1 b=$2
  for _ in 1 2 3; do
    x=${a%%.*} y=${b%%.*}
    case "$x$y" in '' | *[!0-9]*) return 1 ;; esac
    [ "$x" -gt "$y" ] && return 0
    [ "$x" -lt "$y" ] && return 1
    a=${a#*.} b=${b#*.}
  done
  return 1
}

# Removes the files named on stdin, then the folders that this leaves empty.
remove_listed() {
  while IFS= read -r f; do
    # Not a folder: a person's own may have taken the name since.
    if [ -L "$app/$f" ] || [ -f "$app/$f" ]; then
      rm -f "$app/$f" || return 1
    fi
    d=$f
    while [ "$d" != "${d%/*}" ]; do
      d=${d%/*}
      rmdir "$app/$d" 2>/dev/null || break
    done
  done
}

is_ours() {
  [ -L "$bin/$1" ] && [ "$(readlink -f "$bin/$1")" = "$(readlink -f "$app/sc")" ]
}

link() {
  if is_ours "$1"; then
    return 0
  elif there "$bin/$1"; then
    echo "$bin/$1 is another program and stays as it is. SourceControl is $app/sc."
  else
    ln -s "$app/sc" "$bin/$1"
  fi
}

unlink_ours() {
  if is_ours "$1"; then
    rm -f "$bin/$1"
  fi
}

menus() {
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$data/applications" >/dev/null 2>&1
  fi
  return 0
}

# What the app links to, and two that it only opens once it runs.
lacks_libraries() {
  if command -v ldd >/dev/null 2>&1 && ldd "$app/sourcecontrol" 2>/dev/null | grep -q 'not found'; then
    return 0
  fi
  known=$(PATH=$PATH:/usr/sbin:/sbin ldconfig -p 2>/dev/null) && [ -n "$known" ] || return 1
  for l in libEGL.so.1 libGLESv2.so.2; do
    case $known in *"$l"*) ;; *) return 0 ;; esac
  done
  return 1
}

install_it() {
  [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] ||
    die "This is for Linux on a 64-bit Intel or AMD processor; this computer is $(uname -s) $(uname -m)."
  for t in tar gzip sha256sum tail mktemp grep sort; do
    command -v "$t" >/dev/null 2>&1 || die "This needs the program $t, which is not installed. Nothing was changed."
  done
  ours
  if [ -f "$app/version.txt" ]; then
    read -r had <"$app/version.txt"
    if newer "$had" "$VERSION"; then
      die "Version $had is installed, and this is the older $VERSION, which may not read what the newer one wrote. To go back all the same, remove it first: sh $app/uninstall.sh. Nothing was changed."
    fi
  fi
  not_running

  mkdir -p "$data" "$bin" || die "Your home folder cannot be written to. Nothing was changed."
  new=$(mktemp -d "$data/.sourcecontrol-new-XXXXXX") || die "$data cannot be written to. Nothing was changed."
  trap 'rm -rf "$new"' EXIT
  trap 'exit 130' HUP INT TERM
  tail -n "+$START" "$0" >"$new/packed" 2>/dev/null
  if [ "$(sha256sum <"$new/packed")" != "$SUM  -" ]; then
    die "This file is not whole: the download broke off or was changed. Get it again. Nothing was changed."
  fi
  mkdir "$new/files" &&
    tar -xzf "$new/packed" --no-same-owner -C "$new/files" &&
    rm "$new/packed" ||
    die "The files could not be unpacked in $data (is the disk full?). Nothing was changed."

  listed | LC_ALL=C sort -u >"$new/old"
  (cd "$new/files" && find . -type f) | sed 's|^\./||' | LC_ALL=C sort >"$new/now"
  # Something of the person's own where a file must go: theirs stays.
  while IFS= read -r f; do
    if there "$app/$f" && ! grep -qxF -e "$f" "$new/old"; then
      die "$app/$f is not from this installer. Move it away and run this again. Nothing was changed."
    fi
  done <"$new/now"

  # From here on files change. The list names old and new ones until the end,
  # so that a run cut short can be done again, or removed.
  half="The installation stopped halfway. Run this again to finish it."
  mkdir -p "$app" &&
    LC_ALL=C sort -u "$new/old" "$new/now" >"$app/$LIST.new" &&
    mv -f "$app/$LIST.new" "$app/$LIST" || die "$half"
  grep -vxF -f "$new/now" "$new/old" | remove_listed || die "$half"
  while IFS= read -r f; do
    case $f in */*) mkdir -p "$app/${f%/*}" || die "$half" ;; esac
    # Within one disk this swaps the file in one step.
    mv -fT "$new/files/$f" "$app/$f" || die "$half"
  done <"$new/now"
  cp "$new/now" "$app/$LIST.new" && mv -f "$app/$LIST.new" "$app/$LIST" || die "$half"

  link sc
  link sctl
  mkdir -p "${menu%/*}" && {
    echo '[Desktop Entry]'
    echo 'Type=Application'
    echo 'Name=SourceControl'
    echo 'Comment=Version control for people and AI agents'
    # What the format asks for: quoted, with a backslash before these.
    printf 'Exec="%s"\n' "$(printf %s "$app/sourcecontrol" | sed -e 's/["`$\\]/\\\\&/g' -e 's/%/%%/g')"
    # The one its window has, from the program's own folder: nothing more to remove.
    printf 'Icon=%s\n' "$(printf %s "$app/data/icon.png" | sed 's/\\/\\\\/g')"
    echo 'Categories=Development;RevisionControl;'
    echo 'Terminal=false'
    echo 'StartupWMClass=roma.sourcecontrol'
  } >"$menu" || echo "The entry in the applications menu could not be written. Start the app with $app/sourcecontrol."
  menus

  echo "SourceControl $VERSION is installed. Open it from the applications menu, or type sc in a terminal."
  case ":${PATH:-}:" in
    *":$bin:"*) ;;
    *) echo "Your terminal does not look in $bin yet. Log out and in again; if sc is still not found, add that folder to PATH." ;;
  esac
  if lacks_libraries; then
    echo "The app needs GTK 3 and OpenGL, and some of that is missing here (sc works without). To install it:"
    echo "  Debian, Ubuntu: sudo apt install libgtk-3-0 libegl1 libgles2"
    echo "  Fedora: sudo dnf install gtk3 libglvnd-egl libglvnd-gles mesa-libEGL"
    echo "  Arch: sudo pacman -S gtk3 libglvnd mesa"
  fi
  echo "To remove it: sh $app/uninstall.sh"
}

uninstall() {
  if [ ! -f "$app/$LIST" ]; then
    die "SourceControl is not installed here ($app)."
  fi
  not_running
  unlink_ours sc
  unlink_ours sctl
  rm -f "$menu"
  menus
  # The list goes last: until then this can be run again.
  listed | remove_listed || die "Not everything could be removed. Run this again."
  rm -f "$app/$LIST"
  echo "SourceControl is removed. Your repositories, keys and vaults are where they were."
  # Fails when something of the person's own is in it, and so it should.
  if ! rmdir "$app" 2>/dev/null && there "$app"; then
    echo "$app stays: it holds files that are not from the installer."
  fi
}

main() {
  where
  case "${1:-$DEFAULT}" in
    install) install_it ;;
    --uninstall) uninstall ;;
    *) usage ;;
  esac
}

main "$@"
exit
