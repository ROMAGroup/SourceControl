# Where the Linux installer is built: an older system than most people have, so
# that the programs ask for nothing newer than its C library (2.36). Built on
# a newer one, `sc` complained on older systems at every command.
# Rust, Flutter and the packages they fetched come from the computer itself:
# packaging/linux/box.sh.
FROM debian:12
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
    ca-certificates clang cmake curl gcc g++ git jq libgtk-3-dev \
    ninja-build pkg-config unzip xz-utils && rm -rf /var/lib/apt/lists/*
