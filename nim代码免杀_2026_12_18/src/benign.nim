# ══════════════════════════════════════════════════════════════════════════
#  benign.nim —— "正常软件功能"
#
#  触发条件（exe 侧）：
#    · 同名 DLL 不存在 / LoadLibrary 失败 / 取不到 run 导出
#    · DLL 的 run() 返回 false（断网、文件不在、反调试/反沙箱不过、任何一步失败）
#  目的：让 360 云沙箱/行为判定看到的是"一个只会读系统信息的只读小工具"，
#        不落盘、不联网、不改内存、无任何敏感行为。
# ══════════════════════════════════════════════════════════════════════════
import winim/lean
import std/[strutils]

proc hostname(): string =
  var buf: array[256, char]
  var n: DWORD = 256
  discard GetComputerNameA(cast[LPSTR](addr buf[0]), addr n)
  var r = ""
  var i = 0
  while i < 255 and buf[i] != '\0':
    r.add buf[i]
    inc i
  r

proc sysInfo(): string =
  var osv: OSVERSIONINFOW
  osv.dwOSVersionInfoSize = DWORD(sizeof(osv))
  var osName = "Windows"
  if GetVersionExW(addr osv) != 0:
    osName = "Windows " & $osv.dwMajorVersion & "." & $osv.dwMinorVersion &
             " (Build " & $osv.dwBuildNumber & ")"
  var host: array[256, char]
  var n: DWORD = 256
  discard GetComputerNameA(cast[LPSTR](addr host[0]), addr n)
  var ms: MEMORYSTATUSEX
  ms.dwLength = DWORD(sizeof(ms))
  var memGB = 0.0
  if GlobalMemoryStatusEx(addr ms) != 0:
    memGB = float(uint64(ms.ullTotalPhys)) / 1073741824.0
  result = "System Information\n\n" &
           "OS      : " & osName & "\n" &
           "CPU     : " & $GetActiveProcessorCount(0xFFFF'u16) & " logical cores\n" &
           "Memory  : " & formatFloat(memGB, ffDecimal, 1) & " GB\n" &
           "Host    : " & hostname() & "\n"

proc runBenign*() =
  ## 唯一的对外行为：弹一个只读的系统信息窗
  discard MessageBoxA(0, sysInfo().cstring, "System Information Viewer",
                      MB_OK or MB_ICONINFORMATION)
