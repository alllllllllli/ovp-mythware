# JiYuTrainer（imengyu/JiYuTrainer，master）hook 情报 → 与我们的挂接逆向对照

> 只读取证。**未执行** JiYuTrainer 任何二进制、未注入、未加载驱动、未改注册表、未发网络包。
> 本次唯一写操作 = 新建本文件。情报源全部经 `http://127.0.0.1:7897` 用 raw 直读拉取并落盘到
> `%TEMP%\jyt\`（临时目录，不在工作区内），字节数与 sha256 见 §7。
> 本地对照样本：`captures\StudentMain.exe`，3,195,680 B，sha256
> `4A9C1BACD3CCD74BB585550C16853B8F52ED10CE6A51F2A2ADFB49BEDD6A4F2E`。

---

## 0. 结论前置

### 0.0 先纠正任务前提（这一条决定后面所有答案的形状）

**JiYuTrainer 的 hook 模块里一个极域地址都没有。** `JiYuTrainerHooks.cpp`（71,657 B）全文
**不含任何 5 位以上十六进制字面量**（`re.findall(r'0x[0-9A-Fa-f]{5,8}')` 结果为空集），
也不含任何特征码/字节数组/模式串。它**不做** StudentMain.exe 的 inline patch。

它做的是三件完全不同的事：

| # | 手法 | 落点 |
|---|---|---|
| A | 用 **mhook** 对 **Win32 API 入口**做 inline hook（31 条，见 §2） | user32 / kernel32 / gdi32 / dwmapi / FltLib / **LibJPEG20**（极域自带 DLL）的导出函数入口 |
| B | 直接 `GetProcAddress` 调极域 DLL 的**导出符号** | `LibTDMaster.dll!UnLockLocalInput` / `!DoneHook`（§5.1） |
| C | 抢**驱动设备句柄**（先自己 `CreateFileW` 打开，再让原程序的打开失败、IOCTL 全部拒绝） | `\\.\TDKeybd` / `\\.\TDProcHook` / `\\.\TDNetFilter` / `\FTLib` 端口 `\TDFileFilterPort` |

`disasm-lib/` 存在的原因是 **mhook 自带指令长度反汇编器**（用于搬运被覆盖的 prologue 字节），
不是"给极域函数做特征扫描"。任务书里"它可能按版本做模式匹配"这个假设不成立——**它的版本判断是一条
字符串相等比较**（`ProductVersion == L"2.07 CMPC"`，§6.1），与地址无关。

### 0.1 三问答案

**Q1：它 hook 的目标里，哪些对应 `[client+0x23BC]` / `endpoint+0x65C` / 通道表？能否反推写入点？**

**零条对应。** 31 条 hook 全在 Win32 API 边界（`SetWindowPos`…`TerminateProcess`），
没有一条落在 `StudentMain.exe` 的 `.text`、`LibBaseTrans.dll` 的通道表、或 `SetAnnoInfo` 附近。
它**从不读也从不写** `+0x65C`、`+0x23BC`、通道 `std::map<u8, channelRec*>`。
⇒ **反推不出写入点**。我们的两个写点仍然只有自己找到的那两处（已复核，见 §6.3）：
`endpoint+0x65C` ← `SetAnnoInfo` `0x41539F`（RVA `0x1539F`）；
`[client+0x23BC]=1` ← `0x44D6CF`（RVA `0x4D6CF`），紧随 `call 0x415290` 之后。

**Q2：它有没有直接改"教师 IP"或"已挂接"标志？**

**没有。** 全仓库（hooks/h/TrainerWorker/JiYuTrainer 四文件）里：
- 无 `WriteProcessMemory` 改代码字节 —— `TrainerWorker.cpp:820` 的 `WriteProcessMemory` 只把
  **DLL 路径字符串**写进目标进程，供 `CreateRemoteThread(LoadLibraryW)` 用（`TrainerWorker.cpp:804-831`）；
- 无 `VirtualProtect` 改 `.text` 权限；
- 无 `'ANNO'` / `'CANC'` / `'KACA'` / 通道号 / 教师 IP 的任何字面量或结构体定义。

它攻击的是**可见性**（广播窗口尺寸、桌面句柄、JPEG 编码、键鼠钩子、关机/进程/命令），
不是**归属关系**。所以它对我们"挂到哪个教师"的链路**既不是证据也不是反证**。

**Q3：屏幕广播 / 键盘锁 / 鼠标锁入口在 `StudentMain.exe` 的哪些地址？要不要避开？**

| 行为 | JiYuTrainer 的入口 | 我们样本里的真实地址（本节全部实测，§6.2 有字节） |
|---|---|---|
| 键盘锁（本机输入锁定） | 调 `LibTDMaster.dll!UnLockLocalInput`+`!DoneHook`；`VUnHookKeyBoard()` 在 `hk:ckstat` 时执行 | exe 只是**调用方**：加锁包装 `RVA 0x199A0`、解锁包装 `RVA 0x19A00`；底层驱动 `\\.\TDKeybd`（**不在 exe**） |
| 键盘/鼠标钩子链 | `hkSetWindowsHookExA`：`hmod==LibTDMaster` 且 `WH_MOUSE/WH_MOUSE_LL/WH_KEYBOARD_LL` 时替换成自己的 proc 并返回伪造句柄；`WH_CBT` 直接 `ACCESS_DENIED` | `libTDMaster.dll` 里的 `InitHook`/`DoneHook`（exe 侧调用点 `RVA 0x199C5`/`0x19A18`） |
| 鼠标/键盘注入（教师端控制学生） | `hkSendInput` / `hkmouse_event`：`!allowControl` 时**吞掉** | `SendInput` 调用点 `RVA 0x31FA6`、`0x58BB2`；`keybd_event` `RVA 0x2EAE1` |
| 屏幕广播全屏 | **不碰代码**：`hkSetWindowPos`/`hkMoveWindow`/`hkDeferWindowPos`/`hkShowWindow`/`hkSetWindowLongW` 拦截"窗口几何 = (0,0,screenW,screenH)"这一条件，把全屏改成窗口 | 广播渲染窗口类名 `TDDesk Render Window` **不在 exe**（属 `libtddesk2.dll`）；exe 侧只有 `SetWindowPos` `RVA 0x3AB81`、`ShowWindow` `0x332A6`/`0x4BBDC`、`SetWindowLongW` `0x126F`/`0x50A6`/`0x56D7`/`0x4EAE8`/`0x4EC0F` |
| 黑屏安静（`黑屏安静` 窗口） | 按标题识别 `L"BlackScreen Window"`，`VIsWindowHp()`→切锁状态；`hkShowWindow` 里 `SW_HIDE` 时解锁 | exe 内该标题 UTF-16 在 `RVA 0x11CDAC`，**唯一引用点 `0x408968: push 0x51CDAC`**，紧随 `0x408983 call [0x518528](ShowCursor)` |
| 教师监视（缩略图/截屏） | `hkGetDesktopWindow→fakeDesktopWindow`、`hkGetWindowDC→fake`、`hkCreateDCW("DISPLAY")→NULL`、`hkEncodeToJPEGBuffer→FALSE`、`hkDwmEnableComposition` 拒绝关 DWM | exe 侧 `GetDesktopWindow` 10 处（`0x9320/0x9919/0xCED4/0x18CEA/0x19B98/0x2394E/0x40A71/0x51300`）、`CreateDCW` 3 处（`0x23F17/0x2409E/0x3BE82`）、`Encode` `0x244F6`、`Decode` `0x23EA8` |
| 关机/重启 | `hkExitWindowsEx`、`hkCreateProcessW/A`+`hkWinExec` 拦 `shutdown.exe` | exe 侧对应导入见 §7.2 |
| U 盘/网络过滤驱动 | `hkCreateFileW` 拦设备、`hkDeviceIoControl` 对这三个句柄一律 `ERROR_ACCESS_DENIED`、`hkFilterConnectCommunicationPort` 拦 `\TDFileFilterPort` | 设备名**不在 exe**（在 `libTDMaster.dll` / `LibTDFileFilter.dll`） |

**要不要避开**：我们的成品不碰学生端，**不需要避开**。需要记住的是这张表的**用途**：
它给出了"如果将来我们要在学生端上做任何 in-process 动作，对方（现成 trainer）已经踩过的 31 个
API 点会连带影响我们的结果"——例如我们若在宿主机上挂 `DeviceIoControl` 观察，会和它的
`hk5` 抢同一个入口。

---

## 1. 情报源与取回方式

| 文件 | 字节 | sha256（前 16） |
|---|---|---|
| `JiYuTrainerHooks/JiYuTrainerHooks.cpp` | 71,657 | `babe202f0bdcaae7…` |
| `JiYuTrainerHooks/JiYuTrainerHooks.h` | 12,681 | `fa28dbff88ab16e6…` |
| `JiYuTrainer/TrainerWorker.cpp` | 35,967 | `df2fb939f3bc2ca7…` |
| `JiYuTrainer/JiYuTrainer.cpp` | 5,821 | `08024004f290888e…` |
| `README.md`（master，1.7，2021-12 归档） | 7,082 | `46ad731cf9f31760…` |

取回：`urllib` + `ProxyHandler({"http":"http://127.0.0.1:7897"})`，raw 直读，5 个文件全 200。
`disasm-lib/` 未取（它是 mhook 的依赖，README 第三方库表可作旁证：
`mhook (用于 JiYu HOOKER 模块)`、`MemoryModule`）。

---

## 2. 完整 hook 目标表（31 条 mhook + 1 条 WH_CBT + 2 条导出调用 + 3 个设备）

全部来自 `VInstallHooks(VirusModeHook)`（`JiYuTrainerHooks.cpp:1051-1108`）与
`VInstallHooks(VirusModeMaster)`（`:1109-1118`）。**目标模块一律是系统 DLL 或极域自带 DLL 的
导出函数入口**，用 `Mhook_SetHook((PVOID*)&<当前函数地址>, <我们的函数>)` 安装；
原函数地址由 `GetProcAddress` 在运行时取（`:1004-1044`），**因此没有任何偏移/特征码可抄**。

| # | 目标模块!函数 | 我方替换 | 行为（源码语义） |
|---|---|---|---|
| hk1 | user32!`SetWindowPos` | `hkSetWindowPos` | 若 `x==0&&y==0&&cx==screenW&&cy==screenH` ⇒ 置"已锁"状态并**丢弃**该调用（`fakeFull` 时放行）；非法窗口直接 `TRUE` |
| hk2 | user32!`MoveWindow` | `hkMoveWindow` | 同上逻辑 |
| hk3 | user32!`SetForegroundWindow` | `hkSetForegroundWindow` | **恒返回 TRUE**，原函数永不执行（`:1216-1220` 第一条就是 `return TRUE;`） |
| hk4 | user32!`BringWindowToTop` | `hkBringWindowToTop` | 非法窗口返回 TRUE |
| hk5 | kernel32!`DeviceIoControl` | `hkDeviceIoControl` | 句柄 == 自开的 `TDKeybd`/`TDProcHook`/`TDNetFilter` ⇒ `SetLastError(ERROR_ACCESS_DENIED); return FALSE` |
| hk6 | kernel32!`CreateFileA` | `hkCreateFileA` | 路径 == `\\.\TDKeybd` / `\\.\TDProcHook` / `\\.\TDNetFilter` ⇒ `INVALID_HANDLE_VALUE` |
| hk7 | kernel32!`CreateFileW` | `hkCreateFileW` | 同上（W 版） |
| hk8 | user32!`SetWindowsHookExA` | `hkSetWindowsHookExA` | `WH_CBT`⇒拒绝；`WH_MOUSE/WH_MOUSE_LL/WH_KEYBOARD_LL` 且 `hmod==LibTDMaster` ⇒ 换成自己的 proc，返回伪造句柄 `INVALID_HHOOK_MOUSE=1` / `INVALID_HHOOK_KEYBOARD=2` |
| hk9 | user32!`DeferWindowPos` | `hkDeferWindowPos` | 同 hk1，返回 `NULL` 表示丢弃 |
| hk10 | user32!`SendInput` | `hkSendInput` | `!allowControl` ⇒ 返回 `cInputs`，不注入 |
| hk11 | user32!`mouse_event` | `hkmouse_event` | `!allowControl` ⇒ 空实现 |
| hk16 | user32!`SetWindowLongA` | `hkSetWindowLongA` | 自己的消息窗永久锁样式；非法窗口返回旧值 |
| hk17 | user32!`SetWindowLongW` | `hkSetWindowLongW` | 同上 |
| hk18 | user32!`ShowWindow` | `hkShowWindow` | 窗口标题含 `广播/演示/共享/屏幕演播室窗口/共享屏幕` 或 ==`BlackScreen Window` 时维护 `isLocked`；发 `hkb:immck` |
| hk19 | user32!`ExitWindowsEx` | `hkExitWindowsEx` | 弹"极域试图关机/重启/注销，是否允许"确认框 |
| hk22 | kernel32!`CreateProcessW` | `hkCreateProcessW` | 白名单（explorer/sogouinput/ime/baidupinyin/jiyutrainer 自身）；`shutdown.exe` 弹框；`tdchalk.exe` 直接拒 |
| hk23 | dwmapi!`DwmEnableComposition` | `hkDwmEnableComposition` | `!allowMonitor && DWM_EC_DISABLECOMPOSITION` ⇒ 返回 `S_OK`（假装成功，实际没关） |
| hk24 | kernel32!`WinExec` | `hkWinExec` | 同 hk22，拒绝时返回 32 |
| hk25 | user32!`CallNextHookEx` | `hkCallNextHookEx` | 伪造句柄 ⇒ 返回 0（**断掉极域钩子链的后续调用**） |
| hk26 | user32!`GetWindowDC` | `hkGetWindowDC` | `hwnd==desktopWindow && !allowMonitor` ⇒ 返回假桌面的 DC |
| hk27 | user32!`GetDesktopWindow` | `hkGetDesktopWindow` | `!allowMonitor` ⇒ 返回 `fakeDesktopWindow`（自己建的同尺寸对话框） |
| hk28 | **LibJPEG20!`EncodeToJPEGBuffer`** | `hkEncodeToJPEGBuffer` | `!allowMonitor` ⇒ 返回 FALSE（教师端拿不到缩略图 JPEG） |
| hk29 | user32!`UnhookWindowsHookEx` | `hkUnhookWindowsHookEx` | 伪造句柄 ⇒ 转去卸自己装的钩子，极域卸不掉 |
| hk30 | kernel32!`CreateProcessA` | `hkCreateProcessA` | 同 hk22（A 版） |
| hk31 | user32!`GetForegroundWindow` | `hkGetForegroundWindow` | `!allowAllRunOp` ⇒ 返回 `NULL` |
| hk33 | gdi32!`CreateDCW` | `hkCreateDCW` | `!allowMonitor && driver=="DISPLAY"` ⇒ `NULL`（教师端截屏失败） |
| hk34 | user32!`EnableMenuItem` | `hkEnableMenuItem` | `uIDEnableItem==SC_CLOSE` ⇒ 返回 0（关不掉广播窗口） |
| hk35 | user32!`SetClassLongA` | `hkSetClassLongA` | `GCL_STYLE` 带 `CS_NOCLOSE` 时**异或掉**该位（强制可关） |
| hk36 | user32!`SetClassLongW` | `hkSetClassLongW` | 同上（注意源码 bug：内部调的是 `faSetClassLongA`） |
| hk37 | user32!`PostMessageW` | `hkPostMessageW` | 自己的消息窗丢弃；`ProhibitCloseWindow` 时跨进程 `WM_CLOSE/WM_DESTROY` 丢弃 |
| hk38 | user32!`SendMessageW` | `hkSendMessageW` | 同上 |
| hk39 | kernel32!`TerminateProcess` | `hkTerminateProcess` | `ProhibitKillProcess` 且非自身 ⇒ 拒绝 |
| hk40 | **FltLib!`FilterConnectCommunicationPort`** | `hkFilterConnectCommunicationPort` | 端口名 `\TDFileFilterPort` ⇒ 返回 `S_FALSE` |
| G1 | `SetWindowsHookExA(WH_CBT, VCBTProc, hInst, GetCurrentThreadId())` | — | 仅 `VirusModeMaster`（注入 `MasterHelper.exe` / `ProcHelper64.exe`） |
| E1 | **`LibTDMaster.dll!UnLockLocalInput`** | 直接调用 | `VUnHookKeyBoard()`；命令 `ukt:` 也调 |
| E2 | **`LibTDMaster.dll!DoneHook`** | 直接调用（E1 不存在时兜底） | 同上 |
| D1-D3 | `CreateFileW` 自开 `\\.\TDNetFilter` / `\\.\TDKeybd` / `\\.\TDProcHook` | — | `VOpenFuckDrivers()`，句柄供 hk5/hk6/hk7 比对 |

**注入方式**（决定"它能不能被当作偏移情报"）：`TrainerWorker::InjectDll`
（`TrainerWorker.cpp:804-831`）—— `OpenProcess` → `VirtualAllocEx` →
`WriteProcessMemory(DLL 路径)` → `CreateRemoteThread(LoadLibraryW)`，
分两次注入 `JiYuTrainerHooks.dll`：一次到 `StudentMain.exe`（`:798`）、一次到
`MasterHelper.exe`（`:802`）。另有一条**模块替换**路径：把 `LibTDAjust.dll` 换成自己的
stub，真身改名 `LibTDAjust.dll.bak.dll` 再 `LoadLibrary` 转发
（`JiYuTrainerHooks.cpp:238-257`，导出 `TDAjustCreateInstance` 桩在 `:1718`）。
**这是它唯一"改文件"的地方，改的是 DLL，不是 exe 的字节。**

---

## 3. 与我们的结论的映射（Q1 细节）

我们的两个核心结论与本项目的关系：

| 我们的结论 | 出处 | JiYuTrainer 是否触及 | 判定 |
|---|---|---|---|
| `endpoint+0x65C` 由 `SetAnnoInfo` 写（`0x41539F`），全 `.text` 仅两处写 | `re-discovery-spoof-static.md` §4 | 无 | 未被推翻，也未被佐证（它是另一个层面） |
| `[client+0x23BC]=1` 在 `0x44D6CF`（紧随 `call 0x415290`）；`=0` 在 `0x449028`/`0x44BF50` | 同上 §5.3 | 无 | 同上 |
| 通道表 `std::map<u8, channelRec*>`（`+0x48`）、先到先得、`0x2710` 超时 | `re-libbase-trans.md` §三 | 无（连 `LibBaseTrans` 都没有导入 hook） | 同上 |

**为什么它必然碰不到**：它 hook 的 31 个函数全在 Win32 边界。挂接状态由
`LibBaseTrans!CPassiveFindTeacherTransaction` 内部维护，用 `LibNET30!CUDPSocket`
收发 —— 这两个 DLL 的任何一个导出函数都**不在它的 hook 表里**（对照 §2 与
`StudentMain.exe` 的导入表：exe 从 `LibNET30` 导入 41 个符号、从 `LibBaseTrans` 导入 73 个，
无一被 hook）。它甚至连 `WS2_32!recv/send` 都没 hook —— 尽管本样本**确实导入了
`WS2_32.dll`**（`re-libbase-trans.md` 说的"不导入 winsock"指的是 `LibBaseTrans.dll`
自己，别误推到 exe）。

#### 两条源码 bug（照抄会踩）

1. `JiYuTrainerHooks.cpp:1019`：`faGetWindowDC = GetProcAddress(hUser32, "GetDesktopWindow")`
   —— 取错函数（应为 `GetWindowDC`），所以 `hk26` 实际调的是 `GetDesktopWindow`。
2. `:1712`/`:1714`：`hkSetClassLongW` 内部调的是 `faSetClassLongA`（W/A 混用）。

这两处说明它的"反监视"链在实现上并不严谨；因此**不能把它的行为当成极域行为的精确探针**，
只能当"它尝试过哪些层"的清单。

**反过来说，它给了我们两条旁证（弱，仅作交叉核对）**：
1. `StudentMain.exe` 的 `libTDMaster.dll` 导入表里**没有**任何与"教师/通道"相关的符号
   （9 个全是输入锁定/模拟/热键/alpha），说明输入锁与挂接无关 —— 与我们"挂接只看
   `LibBaseTrans`"的分层一致。
2. 它对 `LibJPEG20`、`libtddesk2`、`LibDeskMonitor` 这些**显示/监视**模块的关注，
   反向印证我们 2.7 的"广播/监视"确实走 `libtddesk2.dll` + `LibJPEG20.dll`，
   和 `LibBaseTrans` 的 4705 通道是两套独立栈（与 `re-libbase-trans.md` §一 结论一致）。

---

## 4. Q2 的硬证据（"它没改教师 IP / 挂接标志"）

```
$ python -c "import re;t=open('JiYuTrainerHooks.cpp',encoding='utf-8').read();
             print(sorted({int(x,16) for x in re.findall(r'0x([0-9A-Fa-f]{5,8})',t)}))"
[]
```
- 四个文件里唯一的大立即数是 `TrainerWorker.cpp` 的 `0x454c4350` / `0x50434c45`
  （多字符常量，与极域地址无关）与 `JiYuTrainerHooks.cpp` 的 `0x041904b0`
  —— 后者**不是 IOCTL**，是 `VerQueryValue` 取 `\StringFileInfo\<lang><cp>\` 时的兜底
  语言码（`0x0419`=俄语、`0x04B0`=Unicode，`:739-741`）。这条容易被误读成"它发了
  0x041904b0 这个 IOCTL"，特此标注。
- 无 `WriteProcessMemory` 改字节：唯一调用点 `TrainerWorker.cpp:820`，实参是
  `pszLibFileRemote` ← `sizeof(wchar_t)*(lstrlen(dllPath)+1)`。
- 无 `'ANNO'`/`'CANC'`/`'KACA'`/`'WACA'`/`'OONC'`/`'SRNT'` 字面量，无 4705/5512 端口常量。

---

## 5. Q3 细节：三类"锁"的真实落点

### 5.1 键盘锁 = `libTDMaster.dll` 导出 + exe 引用计数包装

`StudentMain.exe` 从 `libTDMaster.dll` 导入 9 个符号（`pefile` 实测，IAT 槽为 VA）：

| 符号 | IAT 槽 | 引用点数 |
|---|---|---|
| `LockLocalInput` | `0x5186D0` | 1 |
| `UnLockLocalInput` | `0x5186C0` | 2 |
| `InitHook` | `0x5186C8` | 1 |
| `DoneHook` | `0x5186C4` | 2 |
| `RegisterCtrlHotKey` | `0x5186CC` | 1 |
| `BeginSimulate`/`IsSimulating`/`StopSimulate`/`EnableAlpha` | `0x5186B4…0x5186D4` | 3/3/6/6 |

exe 把它们包成两个**引用计数**函数（这是 JiYuTrainer 调导出符号时绕过的对象）：

```
RVA 0x199A0  加锁（调用者 = 12 处：0x3214C 0x325B8 0x326A8 0x33D1B 0x3ADA3 0x3CB8A
                          0x3E7C9 0x3E8AC 0x3E9EA 0x3FD97 0x4AB28 0x4D1DD）
004199A0  56                 push esi
004199A1  8bf1               mov  esi, ecx
004199A3  8b06               mov  eax, [esi]        ; 计数
004199A5  85c0               test eax, eax
004199A7  7e09               jle  0x4199B2         ; 0 → 真加锁
004199A9  83c001             add  eax, 1            ; >0 → 只加计数
004199AC  8906               mov  [esi], eax
004199AE  5e / c21000        pop esi / ret 0x10
              ...（0x4199BE 起 push 0/1 → call [0x5186CC] RegisterCtrlHotKey
                   0x4199DD: ff15d0865100  call [0x5186D0] LockLocalInput
                   0x4199C5: ff15c8865100  call [0x5186C8] InitHook）

RVA 0x19A00  解锁（调用者 = 22 处：0x3200A 0x32194 0x3254D 0x325E9 0x3263D 0x326D9
                          0x32712 0x32FD1 0x33CF2 0x340CC 0x36064 0x36E0C 0x39CEB
                          0x3AE02 0x3CAB6 0x3CB4C 0x3D130 0x3DE6A 0x3DEEE 0x46396
                          0x46CA2 0x4AE10）
00419A00  56                 push esi
00419A01  8bf1               mov  esi, ecx
00419A03  8b06               mov  eax, [esi]
00419A05  85c0               test eax, eax
00419A07  741d               je   0x419A26
00419A09  83c0ff             add  eax, -1
00419A0C  85c0               test eax, eax
00419A0E  8906               mov  [esi], eax
00419A10  7f14               jg   0x419A26          ; 还没归零 → 不解锁
00419A12  ff15c0865100       call [0x5186C0]         ; UnLockLocalInput
00419A18  ff15c4865100       call [0x5186C4]         ; DoneHook
00419A1E  8bce / 5e / e90affffff  mov ecx,esi; pop esi; jmp 0x419930
```
⇒ JiYuTrainer 的 `VUnHookKeyBoard()` 是**直接打 DLL 导出**，跳过这对引用计数；
所以它解锁后，exe 侧的计数仍停在 0，下一次"加锁"会重新 `LockLocalInput` ——
**这就是它必须反复 `ukt` 的原因**（`VHandleMsg` 的 `ukt` 分支，`:412-416`）。

### 5.2 键盘/鼠标钩子的真实链条

`libTDMaster` 内部 `InitHook` 会 `SetWindowsHookEx(WH_KEYBOARD_LL / WH_MOUSE_LL)`，
被 JiYuTrainer 的 `hk8` 截住：它**装自己的 proc 并保留极域 proc 作二级回调**，
再把 `CallNextHookEx`（`hk25`）对伪造句柄返回 0。结果是极域的钩子"装着但链断"，
既不能完全拦键，也不能 `Unhook`（`hk29` 把卸载转成卸自己的）。
exe 侧真正注入输入的入口是我们实测的两处 `SendInput`（`RVA 0x31FA6`、`0x58BB2`）
和一处 `keybd_event`（`RVA 0x2EAE1`）。

### 5.3 屏幕广播

- **全屏失效不靠代码地址**：靠"几何 == `(0,0,screenW,screenH)` ⇒ 丢弃"。
  所以**没有可抄的偏移**；要复现它的效果只能同样在 `SetWindowPos` 层做。
- 广播渲染窗口 `TDDesk Render Window`、工具栏按钮 ID `0x07E5`（置顶）/`0x03EC`（全屏）
  都是**按标题/控件 ID 找窗口**（`:1932-1947`、`:2001-2010`）。
- 黑屏安静：exe 内标题串在 `RVA 0x11CDAC`（UTF-16），唯一引用：
  ```
  RVA 0x8968   68accd5100    push 0x51CDAC        ; L"BlackScreen Window"
  RVA 0x8983   ff1528855100  call [0x518528]      ; ShowCursor
  ```
- 监视/缩略图：`EncodeToJPEGBuffer`（`RVA 0x244F6`，封在 `RVA 0x24210` 的 SEH 函数里）、
  `DecodeFromJPEGBuffer`（`RVA 0x23EA8`，封在 `RVA 0x23D70` 的 SEH 函数里）。

---

## 6. 地址体系与本地抽样验证（Q3 后半）

### 6.1 它的"版本判断"是什么

`VGetStudentainVersion()`（`:674-698`）：取**自身模块**（被注入后即 `StudentMain.exe`）
的 `ProductVersion` 字符串，然后：

```cpp
if (wcscmp(mainModVersion, L"5.01 Baseline") == 0)  jiYuVersion = jiYuVersions40;      // 2010 (5.01.64.942)
else if (wcscmp(mainModVersion, L"2.07 CMPC") == 0) jiYuVersion = jiYuVersions402016HH; // 2016 豪华版
```

- **判据 = 字符串全等**，不比数字大小、不比文件版本四段号、不比字节特征。取不到就停留在
  `jiYuVersionsAuto`（退化，只有基础功能）。
- `jiYuVersion` 只用于**广播工具栏差异**：`jiYuVersions402016HH` 才去找
  `TDDesk Render Window` 的同级工具栏窗口（`:1936-1948`）并用 `0x07E5`/`0x03EC`
  两个按钮 ID（`:2001-2010`、`:2034`）；`jiYuVersions40` 只影响右键菜单坐标
  （`:2075`）。**与任何地址无关。**
- 与我们样本的对齐：`captures\StudentMain.exe` 的版本资源实测
  `ProductVersion = 2.07 CMPC`、`FileVersion = 2.07.0.13488`、`ProductName = CMPC`。
  ⇒ **命中 `jiYuVersions402016HH` 分支**，也就是说它"针对我们这一版"是成立的；
  README 的"已测试版本"也明确写着 `2016豪华版（2.07.0.13488 / 2.07 CMPC）`。

**换算方法（它→我们）**：无需求换算——它不存在地址。若将来有人照抄它的"版本适配"思路，
在我们口径下的等价物是：`ProductVersion 字符串`（不是 `FileVersion` 四段号），
且要意识到 2.7.0.13488 与 2.07.0.13488 的 `ProductVersion` 可能同为 `2.07 CMPC`
（本地样本只验证了后者）。

### 6.2 抽样验证（对本地 exe 实算，capstone / pefile）

**验证 1 —— 版本门（它唯一的"版本适配"）成立**
```
pefile FileInfo/StringFileInfo:
  ProductVersion = "2.07 CMPC"      <- 与源码 L"2.07 CMPC" 全等
  FileVersion    = "2.07.0.13488"
  ProductName    = "CMPC"
```

**验证 2 —— 它 `GetProcAddress` 的两个符号，在本样本里确实存在且被 exe 调用**
```
IAT 0x005186C0  libtdmaster.dll!UnLockLocalInput   call:[mem] ×2 → RVA 0x19A12, 0x19A38
IAT 0x005186C4  libtdmaster.dll!DoneHook           call:[mem] ×2 → RVA 0x19A18, 0x19A3E
```
且两处都落在**有完整 prologue 的函数开头** `RVA 0x19A00`
（`56 8b f1 8b 06 85 c0 74 1d 83 c0 ff 85 c0 89 06 7f 14 ff 15 c0 86 51 00 …`），
即"可 hook 的函数开头"这一判据成立（capstone 线性反汇编，无非法指令）。

**验证 3 —— 黑屏窗口标题 + 它是 exe 自己的**
```
RVA 0x11CDAC  UTF-16 "BlackScreen Window"           (ascii 形式零命中)
唯一引用  0x408968: 68 ac cd 51 00   push 0x51CDAC
```
⇒ JiYuTrainer 按标题识别 `BlackScreen Window` 的前提在 2.7.0.13488 上成立。

**验证 4 —— 反面：它按标题找的 `TDDesk Render Window` 不在 exe**
```
"TDDesk Render Window"  ascii = 未命中   utf16 = 未命中
"TDKeybd" / "TDNetFilter" / "TDFileFilterPort"  均未命中
"TDProcHook" 只有 1 处 ASCII，且是**导入名表**的一部分：
  …LibDeskMonitor.dll\0 \x05\x00 TDProcHookInit \0 \x01\x00 TDProcHookDone \0 \x08\x00 TDProcHookSe…
```
⇒ 渲染窗口属 `libtddesk2.dll`、设备对象属 `libTDMaster.dll`/`LibDeskMonitor.dll`/
`LibTDFileFilter.dll`：**这三个 DLL 都不在 `captures\bin\`**，故设备层无法本地复核（§8 U2）。

### 6.3 顺带校正：我们两份报告的地址口径不一致（会影响后续引用）

- `re-discovery-spoof-static.md` 开头写"文中地址除注明外为 **RVA**（VA = RVA + 0x400000）"，
  但正文的 `0x415290` / `0x44D6CF` 等**实际是 VA**。硬证明：本样本
  `SizeOfImage = 0x30C000`，**合法 RVA 上限 0x30C000**；`0x415290` 超过它，只能是 VA。
- capstone 复核（VA = RVA + 0x400000 成立）：
  ```
  RVA 0x15290 (VA 0x415290) SetAnnoInfo 入口:
    6aff 68a9f85000 64a100000000 50 83ec1c a184125700 33c4 …   ; SEH prologue，函数开头
  RVA 0x17470 (VA 0x417470) ANNO OnPacket 入口:
    83ec1c 56 57 8b7c2428 8bf1 3bbea0000000 0f84c4020000 85ff …
  RVA 0x4D6CF (VA 0x44D6CF) [client+0x23BC]=1 写点:
    0044D6C0  e8cb7bfcff            call 0x415290        ; SetAnnoInfo
    0044D6C5  8b5500                mov  edx,[ebp]
    0044D6C8  52                    push edx
    0044D6C9  8d8e9c000000          lea  ecx,[esi+0x9c]
    0044D6CF  c786bc23000001000000  mov  dword [esi+0x23BC], 1
  ```
- `re-libbase-trans.md` 用的是**真 RVA**（如 ANNO 分派 `0x174b0`，与上面 `0x17470` 同段）。
⇒ **建议**：以后统一写 `RVA 0x…`（VA 另注），否则两份报告交叉引用时会出现
`0x415290` 到底是 VA 还是 RVA 的歧义。本文件已全部用 `RVA`。

---

## 7. 与我们现有事实的交叉核对表

| 事实 | 来源 | 本次是否复核 | 结果 |
|---|---|---|---|
| 样本 3,195,680 B / 2.07.0.13488 / ImageBase 0x400000 / SizeOfImage 0x30C000 | `re-discovery-spoof-static.md` | pefile 实算 | 一致 |
| `StudentMain.exe` 导入 `LibNET30`(41)/`LibBaseTrans`(73)/`LibComLayer`(4) | 同上 §1 | pefile 实算 | 一致（导出计数按导入名表逐条数） |
| 无 `ws2_32` 直接负载 | `re-libbase-trans.md` §一 | 导入表实查 | **口径差异，非错误**：那张表说的是 **DLL 侧**（`LibBaseTrans.dll`/`LibNET30.dll`/`LibComLayer.dll` 不导入 winsock）。exe 侧**导入 `WS2_32.dll`** —— 别把"DLL 不导入"误读成"exe 不导入" |
| `225.2.2.1` 在 exe 内零命中 | 同上 §一 L3 | 本次未重跑（沿用） | 未复核（本轮不重复劳动） |
| `[client+0x23BC]` 写点 `0x449028`/`0x44BF50`（脱挂） | `re-discovery-spoof-static.md` §5.3 | 未重跑 | 未复核 |

---

## 8. 仍缺 / 需要什么实验

| # | 缺口 | 为什么重要 | 补法 |
|---|---|---|---|
| U1 | `libTDMaster.dll` 不在样本集 | 键盘锁/鼠标锁/`\\.\TDKeybd` 的真实实现、`DoneHook`/`UnLockLocalInput` 语义、`InitHook` 装哪几个钩子，全在这一个 DLL 里 | 从同版本安装目录取（`C:\Program Files (x86)\Mythware\…\` 或 .165 机器），`pefile` 导出表 + capstone 即可，无需运行 |
| U2 | `libtddesk2.dll` / `LibDeskMonitor.dll` / `LibTDFileFilter.dll` 不在样本集 | 广播渲染窗口类名、`TDProcHook` 设备、文件过滤端口都在这几个模块 | 同上，一次拉全目录 DLL |
| U3 | `\\.\TDKeybd` / `\\.\TDNetFilter` 的确切设备路径与 IOCTL 码 | 只能从 DLL 里读；exe 内零命中（已实测） | 随 U1 一起解决 |
| U4 | JiYuTrainer 在 2.7.0.13488 上的**实际**效果 | 本轮硬约束禁跑；且它是 2021 归档项目，对 2.7 是否仍全绿未验证 | **不补**（不需要，且我们不做学生端对抗）；如需旁证只能靠第三方报告，属外部推断 |
| U5 | `re-discovery-spoof-static.md` 的 RVA/VA 口径错标 | 交叉引用会算错地址 | 已在本文件 §6.3 给出硬证明；是否回改那份文件由该文件负责人决定（本轮不改现有文件） |
| U6 | `LibBaseTrans` 侧 `OnReceiveComplete` 的"候选池→当前教师"判定 | 我们改挂链路的最后一个黑盒（Lj2/Lj7） | 与本任务无关，但 JiYuTrainer **不提供**任何线索（它根本不碰这条栈）——这条要单独做动态实验 |

---

## 9. 复现

```powershell
set PY=C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe
# 1) 取源（走代理，raw 直读）
%PY% %TEMP%\jyt\fetch.py
# 2) 版本资源 / 导入表 / 字符串命中
%PY% %TEMP%\jyt\probe1.py
# 3) IAT 调用点、函数 prologue
%PY% %TEMP%\jyt\probe2.py
# 4) 锁包装函数反汇编 + 交叉引用
%PY% %TEMP%\jyt\probe3.py
# 5) 23BC 写点 / 设备名归属 / 黑屏窗口引用
%PY% %TEMP%\jyt\probe4.py
```
（脚本在 `%TEMP%\jyt\`，未写入工作区；如需长期保留可另派一次"把脚本挪进 `captures\`"的任务，
本轮为遵守"唯一写域"没有动。）
