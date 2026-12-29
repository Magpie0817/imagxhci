#!/bin/bash
# Build imagxhci-setup.exe (driver install/uninstall/status tool) with MSYS2 MINGW64.
#   pacman -S mingw-w64-x86_64-gcc
set -e
cd "$(dirname "$0")"
export PATH="/mingw64/bin:$PATH"
gcc -O2 -o imagxhci-setup.exe imagxhci_setup.c \
  -lsetupapi -lnewdev -lcfgmgr32 -ladvapi32 -luuid
echo "built: imagxhci-setup.exe"
