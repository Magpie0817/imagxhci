#!/bin/bash
# Build xtest.exe with MSYS2 bash + Visual Studio 2022 Build Tools (cl.exe).
# Adjust MSVC / SDK paths below to match your installation.
set -u
cd "$(dirname "$0")" || exit 1

MSVC="/c/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.42.34433"
WINSDK="/c/Program Files (x86)/Windows Kits/10"
SDKVER="10.0.22621.0"

export INCLUDE="$(cygpath -w "$WINSDK/Include/$SDKVER/ucrt");$(cygpath -w "$WINSDK/Include/$SDKVER/shared");$(cygpath -w "$WINSDK/Include/$SDKVER/um");$(cygpath -w "$MSVC/include")"
export LIB="$(cygpath -w "$WINSDK/Lib/$SDKVER/um/x64");$(cygpath -w "$WINSDK/Lib/$SDKVER/ucrt/x64");$(cygpath -w "$MSVC/lib/x64")"

"$MSVC/bin/Hostx64/x64/cl.exe" -nologo -O2 /source-charset:utf-8 -Fe:xtest.new.exe xtest.c \
  user32.lib ole32.lib oleaut32.lib uuid.lib sapi.lib > cl-xtest.log 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "COMPILE FAILED"
  iconv -f GB18030 -t UTF-8 cl-xtest.log 2>/dev/null | grep -E "error|fatal" | head -20
  exit 1
fi
echo "compile OK"
mv -f xtest.new.exe xtest.exe
ls -la xtest.exe
