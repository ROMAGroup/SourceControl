#!/usr/bin/env bash
# Tests the Linux installer on a system that never had SourceControl:
#   packaging/test/linux-clean.sh <image> <installer.run> <folder with the files>
# With GTK 3 and a screen that nobody sees, except in an image named with
# "bare:" in front, which stays as it comes. Several at the same time need
# SC_TEST_NETWORK=bridge: on one network their screens meet.
set -euo pipefail
image=$1 run=$(realpath "$2") files=$(realpath "$3")
here=$(cd "$(dirname "$0")/.." && pwd)
box=$(docker run -d --init --network "${SC_TEST_NETWORK:-host}" -v "$run:/i.run:ro" -v "$files:/files:ro" \
  -v "$here:/packaging:ro" "${image#bare:}" sleep 1200)
trap 'docker rm -f "$box" >/dev/null' EXIT

if [ "$image" = "${image#bare:}" ]; then
  docker exec "$box" bash -c 'if command -v apt-get; then
      apt-get update -q && apt-get install -y -q libgtk-3-0 libegl1 libgles2 xvfb xauth desktop-file-utils
    else dnf install -y -q gtk3 libglvnd-egl libglvnd-gles mesa-libEGL xorg-x11-server-Xvfb xorg-x11-xauth desktop-file-utils findutils; fi >/tmp/prepare 2>&1 ||
    { tail /tmp/prepare; exit 1; }'
fi
docker exec "$box" bash -c 'useradd -m sam
  if SUDO_USER=sam sh /i.run >/tmp/said 2>&1 || ! grep -q "without sudo" /tmp/said || [ -e /root/.local/share/sourcecontrol ]; then
    echo "FAIL  with sudo"; cat /tmp/said; exit 1
  fi
  echo "ok    with sudo: refused"'
docker exec -u sam "$box" env -i LANG=C.UTF-8 HOME=/home/sam PATH=/usr/bin:/bin \
  bash /packaging/test/linux.sh /i.run /files
