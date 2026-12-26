#!/bin/sh
# Makes the app's icon files from icon.png. To change the icon, put another
# square picture there (1024 x 1024, see-through corners), then run this.
# Needs ImageMagick. The sizes are those Windows asks for at 100% to 250%.
set -eu
cd "$(dirname "$0")"
convert icon.png -filter Lanczos \
  -define icon:auto-resize=256,128,64,48,40,32,24,20,16 \
  ../windows/runner/resources/app_icon.ico
convert icon.png -filter Lanczos -resize 256x256 -strip PNG32:../linux/icon.png
