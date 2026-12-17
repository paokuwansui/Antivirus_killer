#!/bin/bash
# v40 构建脚本：exe / dll 分离编译
set -e
cd "$(dirname "$0")"
export PATH=/tmp/nim-2.2.4/bin:$PATH
NIM=nim
CC=x86_64-w64-mingw32-gcc
COMMON=(--cc:gcc "--gcc.exe=$CC" "--gcc.linkerexe=$CC"
        --os:windows --cpu:amd64 -d:danger --panics:on --opt:size
        --mm:arc "--passL:-Wl,--no-insert-timestamp" "--passL:-static-libgcc")

echo "[1/2] 编译 DLL: v40.dll"
$NIM c "${COMMON[@]}" --app:lib -o:v40.dll src/payload_dll.nim

echo "[2/2] 编译 EXE: v40.exe"
$NIM c "${COMMON[@]}" --app:gui -o:v40.exe src/main_exe.nim

echo "完成：v40.exe / v40.dll"
ls -l v40.exe v40.dll
