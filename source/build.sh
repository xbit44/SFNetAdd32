#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/src"
SUP="$ROOT/build_support"
OUT="$ROOT/build"
RES="$ROOT/resources"
CC="${CC:-clang}"
LINK="${LINK:-lld-link}"
mkdir -p "$OUT"
# The release driver checks and uses the committed icon and resource bytes.
if [[ "${SF_FROZEN_RESOURCES:-0}" != 1 ]]; then
    python3 "$RES/make_resources.py"
fi

CFLAGS=(--target=i686-pc-windows-msvc -std=c11 -ffreestanding -fno-builtin -fno-stack-protector -march=i386 -mno-mmx -mno-sse -mno-sse2 -mfpmath=387 -Werror=date-time -Wall -Wextra -Werror -Wno-unused-parameter -I"$SRC")

for dll in kernel32 user32 gdi32 comctl32 comdlg32 shell32 ole32; do
  "$LINK" /lib "/def:$SUP/$dll.def" /machine:x86 "/out:$OUT/$dll.lib"
done

"$CC" "${CFLAGS[@]}" -O2 -c "$SRC/sfnetadd32.c" -o "$OUT/sfnetadd32.obj"
"$CC" "${CFLAGS[@]}" -O2 -c "$SRC/sf_core.c" -o "$OUT/sf_core.obj"
"$CC" "${CFLAGS[@]}" -O2 -c "$SRC/sha256.c" -o "$OUT/sha256.obj"
"$CC" --target=i686-pc-windows-msvc -c "$SRC/chkstk.s" -o "$OUT/chkstk.obj"

COMMON_LINK=(/timestamp:0 /osversion:5.1 /subsystem:windows,5.01 /entry:WinMainCRTStartup /machine:x86 /nodefaultlib /safeseh:no /dynamicbase:no /nxcompat "@$SUP/aliases.rsp" "$OUT/chkstk.obj" "$OUT/kernel32.lib" "$OUT/user32.lib" "$OUT/gdi32.lib" "$OUT/comctl32.lib" "$OUT/comdlg32.lib" "$OUT/shell32.lib" "$OUT/ole32.lib" "$RES/SFNetAdd32.res")

"$LINK" "${COMMON_LINK[@]}" "$OUT/sfnetadd32.obj" "$OUT/sf_core.obj" "$OUT/sha256.obj" "/out:$OUT/SFNetAdd32.exe"

"$CC" "${CFLAGS[@]}" -O0 -g -gcodeview -DSFNETADD_DEBUG -c "$SRC/sfnetadd32.c" -o "$OUT/sfnetadd32-debug.obj"
"$CC" "${CFLAGS[@]}" -O0 -g -gcodeview -DSFNETADD_DEBUG -c "$SRC/sf_core.c" -o "$OUT/sf_core-debug.obj"
"$CC" "${CFLAGS[@]}" -O0 -g -gcodeview -DSFNETADD_DEBUG -c "$SRC/sha256.c" -o "$OUT/sha256-debug.obj"

"$LINK" "${COMMON_LINK[@]}" /debug "/pdb:$OUT/SFNetAdd32-debug.pdb" "$OUT/sfnetadd32-debug.obj" "$OUT/sf_core-debug.obj" "$OUT/sha256-debug.obj" "/out:$OUT/SFNetAdd32-debug.exe"

echo "Built:"
file "$OUT/SFNetAdd32.exe" "$OUT/SFNetAdd32-debug.exe"
