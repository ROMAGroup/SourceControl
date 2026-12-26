#!/usr/bin/env bash
# Builds the Linux installer in the container of the Dockerfile beside this,
# as you, with this computer's Rust and Flutter:  bash packaging/linux/box.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
rust=$(rustup which cargo) # also installs what rust-toolchain.toml names
flutter=$(dirname "$(dirname "$(readlink -f "$(command -v flutter)")")")
docker build -q --network host -t sc-installer packaging/linux
# Folders of its own for what it builds: what this system built does not fit.
mkdir -p target/box target/box/app app/build app/.dart_tool target/box/dart target/box/cargo/home "${CARGO_HOME:-$HOME/.cargo}/registry"
docker run --rm --init --network host -u "$(id -u):$(id -g)" \
  -e HOME=/cargo/home -e CARGO_HOME=/cargo -e SC_SIGN \
  -e PATH="$(dirname "$rust"):$flutter/bin:/usr/local/bin:/usr/bin:/bin" \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  -v "$(dirname "$(dirname "$rust")")":"$(dirname "$(dirname "$rust")")":ro \
  -v "$flutter:$flutter" \
  -v "$PWD/target/box/cargo:/cargo" -v "${CARGO_HOME:-$HOME/.cargo}/registry:/cargo/registry" \
  -v "$PWD:$PWD" -v "$PWD/target/box:$PWD/target" -w "$PWD" \
  -v "$PWD/target/box/app:$PWD/app/build" -v "$PWD/target/box/dart:$PWD/app/.dart_tool" \
  sc-installer bash packaging/build.sh
rm -rf target/installer
cp -R target/box/installer target/installer
