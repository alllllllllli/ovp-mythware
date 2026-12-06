# 极域（Mythware）学生端「发送签到请求」功能

> 目标环境：极域课堂管理系统软件 V6.0 2016 豪华版 / **2.07.0.13488**
> （`TeacherMain.exe` 2.7.0.13488、`StudentMain.exe`、`LibBaseTrans.dll`）
>
> 所有结论来自 2026-12-05 的真实教室环境：教师机 `DESKTOP-4H01BMK / 192.168.100.108`，
> 学生机 `DESKTOP-69B5N6N / 192.168.100.165`、`DESKTOP-KO84T6J / 192.168.100.198`。
> 静态反汇编给出候选结构，双向抓包确定实际子命令，报文注入完成端到端验证。
> 静态报告里的部分推断（例如把 `QRNR` 当成签到载体）已被动态证据否定，以抓包为准。

---

## 结论摘要

### 1）能不能做

**能，而且已经端到端做成。** 极域的「签到」没有独立 magic，也没有独立命令字：
它复用 **DMOC 帧 + 命令字 `0x1B`**（Name / 身份事务），靠**子命令**区分业务流程：

| 子命令 | 含义 | 方向 | 整包长度 |
|---|---|---|---|
| `sub=4` | 查学号 | 学生 → 教师 | 202 B |
| `sub=5` | 学号不存在（请改用姓名做访客签到） | 教师 → 学生 | 130 B |
| `sub=6` | **提交学号 + 姓名（真正签到）** | 学生 → 教师 | 450 B |
| `sub=7` | 下发签到会话参数 | 教师 → 学生 | 74 B |

完成签到只需要发出 `sub=6` 这一种报文。**不需要学生端 UI 参与，也不需要学生端弹出签到框。**

### 2）怎么用

前提：教师端已进入「签到进行中」状态（**「管理班级」→「签到」→「开始」**，见 §4.2）。然后任选一套实现：

```powershell
# PowerShell（Windows 目标机自带，无外部依赖）
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER
```

```bash
# Python 3（仅标准库）
python src/mythware_signin.py signin --teacher 192.168.100.108 --sid 2025001 --name TESTUSER
```

两条命令都只做一件事：向教师机 `UDP/4705` 发送 450 字节的 `DMOC cmd=0x1B sub=6` 报文。
PowerShell 版默认连发 4 份同 GUID 副本（与原程序一致），Python 版单发一份。
**收不到任何回执是正常现象**，判定成功请看教师端「签到」列表，原因见 §2.6 与 §7.2。

### 3）验证结果

| 验证项 | 结果 | 证据 |
|---|---|---|
| 教师端是否受理伪造报文 | **受理**。教师端「签到」列表新增一行：`2025001 / TESTUSER / DESKTOP-69B5… / 192.168.100.165 / 2026/12/5 23:58:01 / <迟到>` | `captures/V2_signin_info.png` |
| 是否依赖学生端 UI | **不依赖**。发送时 `.165` 上没有弹出 `CSigninDialog`，列表照样出现该行 | `captures/re-dynamic-signin.md` §8.1 |
| 教师端勾选「验证密码」会不会拦截 | **不拦截**。2026-12-06 01:32 开签到会话时「验证密码」处于**勾选**状态（默认就是勾选），伪造报文里没有任何密码字段，照样被受理入列 | `captures/ui_signin_start_dialog.png` |
| 构造器是否与真实报文一致 | **逐字节一致**。450 B（sub=6）与 202 B（sub=4）两套样本，Python / PowerShell / Go 三套构造结果均与抓包原文全等 | `captures/fixture_signin_450.hex`、`fixture_probe_202.hex`、`ps_signin.hex`、`v_signin.hex`、`go_signin.hex`、`go_probe.hex` |
| **Go exe 端到端实测（决定性）** | **通过**。`src/go/mythware-signin.exe` 在 `192.168.100.165` 上实跑（`-sid 2025002 -name E2EGO`，发出时刻 01:35:01.131），教师端「签到信息」列表现场截图多出一行：`2025002 / E2EGO / DESKTOP-69B5… / 192.168.100.165 / 2026/12/6 1:35:02 / <迟到>`，学号、姓名、IP、时间四项与发送内容逐项对应 | `captures/e2e_go_exe_20261206_013502.png` |
| Go exe 线路层 | **通过**。用固定 GUID 从 `192.168.100.165` 实发 4 份，学生机侧 `pktmon` 抓到的 4 个包全部与 `fixture_signin_450.hex` 逐字节相同，退出码 0 | `captures/wire_165.pcapng` |
| 批量注入是否稳定 | **稳定**。教师机抓包 176 个 sub=6 包（11 个 GUID × 16 份），除 GUID 外与 fixture 逐字节一致 | `captures/live_2358.pcapng` |

---

## 一、背景与交付范围

需求：给极域学生机增加「主动发送签到请求」的能力，不依赖学生端界面、不修改极域任何文件。
参考了两个开源项目（见 §5），但签到协议本身是从二进制和抓包里还原出来的。

本文档是**成果交付文档**：说明协议、给出可用实现、给出可复现的验证步骤和故障排查。
纯协议规格（给别人写其他语言实现用）见 [`captures/PROTOCOL.md`](captures/PROTOCOL.md)。

交付物：

| 文件 | 作用 |
|---|---|
| `src/Send-Signin.ps1` | PowerShell 实现，Windows 目标机零依赖 |
| `src/mythware_signin.py` | Python 3 实现，仅标准库，含 `signin` / `probe` / `watch` / `selftest` |
| `src/go/mythware-signin.exe` | **Go 单文件静态 exe（2.6 MB）**，目标机无需任何运行时 |
| `src/signin_loop.ps1` | 循环发送，用于对齐教师端签到窗口做测试 |
| `captures/PROTOCOL.md` | 纯协议规格书（字段表、字节样例、状态机、错误表） |
| `captures/re-static-signin.md` | 静态逆向报告（DLL 反汇编证据） |
| `captures/re-dynamic-signin.md` | 动态实测报告（教师端 UI、时间线、事故记录） |
| `captures/teacher-recovery.md` | 教师机恢复记录（登录框控件清单、恢复验证） |
| `captures/signin_packets_hex.txt` | 签到报文逐字节 dump |

---

## 二、报文格式

### 2.1 总体结构

DMOC 报文有一个 **0x3C（60）字节的固定前导**：其中前 `0x1C`（28）字节是 DMOC 公共头
（magic / version / len / GUID），`0x1C`–`0x3B` 是命令事务字段（常量、地址、长度、类、保留、cmd、sub）。
**payload 从 `+0x3C` 开始。**

> 下文和代码里常说的「DMOC 头 28 字节」，指的就是 `0x00`–`0x1B` 这一段公共头；
> 实际构造时必须写到 `+0x38` 的 sub，整包前导是 60 字节，不要只写 28 字节。

| 偏移 | 长度 | 类型 | 值 / 含义 | 说明 |
|---|---|---|---|---|
| `+0x00` | 4 | bytes | `44 4D 4F 43`（`"DMOC"`） | magic |
| `+0x04` | 4 | u32 LE | `0x00010000`（字节序 `00 00 01 00`） | 版本 |
| `+0x08` | 4 | u32 LE | **整包长度 − 0x1C** | 202→174、450→422、130→102、74→46，四类报文全部吻合 |
| `+0x0C` | 16 | bytes | 随机 GUID | 每个事务一个；教师回 TRMC 时原样带回 |
| `+0x1C` | 4 | u32 LE | `20000`（`0x00004E20`，字节 `20 4E 00 00`） | 固定常量，不是 ASCII 标记 |
| `+0x20` | 4 | bytes | 本机 IP（如 `C0 A8 64 A5`） | 应用层自填，**不是 UDP 头里的源地址** |
| `+0x24` | 4 | u32 LE | **整包长度 − 0x29** | 202→161、450→409、130→89、74→33 |
| `+0x28` | 4 | u32 LE | 与 `+0x24` 相同 | 两处冗余 |
| `+0x2C` | 4 | u32 LE | `0x00000200` | 消息类：命令事务 |
| `+0x30` | 4 | u32 LE | `0` | 保留 |
| `+0x34` | 4 | u32 LE | `0x0000001B` | 命令字：Name / 身份事务 |
| `+0x38` | 4 | u32 LE | 子命令 | 见 §2.3 |
| `+0x3C` | n | bytes | payload | 业务数据 |

长度换算实测（逐包核对）：

```
202 B：+0x08 = 174 = 202-28；+0x24 = 161 = 202-41
130 B：+0x08 = 102 = 130-28；+0x24 =  89 = 130-41
450 B：+0x08 = 422 = 450-28；+0x24 = 409 = 450-41
 74 B：+0x08 =  46 =  74-28；+0x24 =  33 =  74-41
```

> `−0x29`（41）这个口径的来源没有逆向出符号解释，按实测字节复现即可。

### 2.2 字符串字段

| 字段 | 定长 | 编码 | 规则 | 最大字符数 |
|---|---|---|---|---|
| 学号 | **128 字节** | UTF-16LE | NUL（`00 00`）结尾，余下补 `00` | 63 |
| 姓名 | **256 字节** | UTF-16LE | NUL（`00 00`）结尾，余下补 `00` | 127 |

例：学号 `2025001` → `32 00 30 00 32 00 35 00 30 00 30 00 31 00 00 00`（7 字符共 14 字节 + 2 字节 NUL），
后面再补 112 字节 `00`，凑满 128 字节。
姓名字段同理。定长语义与 `LibBaseTrans.dll` 里 `CPassiveNameTransaction::SendNameChangePacket`
的硬编码长度字段（`0x4A`）以及 `Resource.xml` 的 `IDS_SIGNIN_TIP`（「学生签到必须提供学号和姓名」）一致。

### 2.3 子命令

| sub | 名称 | 方向 | 整包长度 | payload 布局 |
|---|---|---|---|---|
| 4 | 查学号 | 学生 → 教师 | **202** | `u32(0)` + `IP(4)` + `u32(1)` + `学号[128]` + `tail(2)=00 22` |
| 5 | 学号不存在 | 教师 → 学生 | **130** | 70 字节全 `00`（无业务字段） |
| 6 | **提交学号+姓名（真正签到）** | 学生 → 教师 | **450** | `IP(4)` + `学号[128]` + `姓名[256]` + `tail(2)=00 70` |
| 7 | 签到会话参数 | 教师 → 学生 | **74** | `u32(0)` + `u32(0x50)` + `u32(0x3C)` + `tail(2)=00 00` |

payload 长度分别为 142 / 70 / 390 / 14 字节，加上 60 字节固定前导正好等于整包长度。

`sub=7` 的两个数值是 **80 和 60**（0x50 / 0x3C）。语义未确认（疑为迟到阈值与总时长，按秒计），
**不要据此做业务判断**；`sub=4` 最前面的 `u32(0)` 与 `u32(1)` 同样语义未确认，按实测复现。

### 2.4 尾部 2 字节

`tail` 是原程序固定缓冲区的残尾，实测稳定值：`sub=4 → 00 22`，`sub=6 → 00 70`。
**不是校验和**：`captures/checksum.py` 对 sum8 / sum16 / xor8 以及「整包求和为 0」等多种假设做过检验，
尾部值与任何一种都对不上。按原样复现即可，换版本可能需要重新校准。

### 2.5 重发行为

教师机侧抓包显示：原程序对**同一个事务**连发 **4 份完全相同（同 GUID）** 的副本，
包间隔约 3–7 微秒（例如 23:16:39.969 的 sub=4 与 23:19:04.150 的 sub=6 都是 4 份）。
本工具 PowerShell 版默认 `-Repeat 4` 照做，份与份之间隔 40 ms（不是原程序的微秒级，但更抗丢包）；
Python 版当前**只发一份**，需要重发请用 PowerShell 版或在外层循环。

### 2.6 回执与端口（实测重要现象）

教师对每个 Name 事务回 **TRMC**（32 字节）：

```
+0x00  4   "TRMC"（54 52 4D 43）
+0x04  4   version 00 00 01 00
+0x08  4   u32 = 4
+0x0C  16  与请求相同的 GUID
+0x1C  4   教师机 IP（如 C0 A8 64 6C = 192.168.100.108）
```

**从临时端口发送时收不到 TRMC、也收不到 sub=5 / sub=7 的回程——这是正常现象。**
教师把 TRMC 回执以及 sub=5 / sub=7 都发往**学生在极域里注册的那个端口**（`.165` 上实测为 `65030`，
由 StudentMain 持有），不是发往报文的外层源端口。本工具用的是随机临时端口，收不到是必然的，
**不代表签到失败**。

> 抓包侧的一个易混点：本文引用的 pcapng 都是按 `-p 4705` 过滤抓的，所以里面教师下行
> 只看到目的端口 4705、源端口 `60058` 的那一路；发往 65030 的回执不在过滤范围内，没有被记录下来。
> 「抓包里没有 65030」是过滤口径导致的，**不构成对上述结论的反驳**。
> 判定成功请看教师端 UI 或教师机侧抓包，**不要等待回执**。

**成功判据只有两个**：教师端「签到」列表出现新行，或教师机侧抓包看到 `sub=6` 被后续 `sub=7` 响应。
不要用「本机有没有收到回执」判断成败。

---

## 三、怎么用

### 3.1 PowerShell（推荐，Windows 目标机自带）

```powershell
# 真正签到：学号 + 姓名
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER

# 只查学号（教师会回 sub=5 表示"学号不在名单里，请用姓名做访客签到"）
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Mode probe

# 指定重发份数（默认 4，与原程序一致）
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER -Repeat 8

# 指定内层 IP（跨机发送、希望这行落到某个在线学生名下时用）
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER `
    -LocalIpOverride 192.168.100.165
```

常用参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-Teacher` | 必填 | 教师机 IP |
| `-StudentId` | 必填 | 学号 |
| `-Name` | 空 | 姓名；`-Mode signin` 时必填 |
| `-Mode` | `signin` | `probe`（sub=4）或 `signin`（sub=6） |
| `-Repeat` | `4` | 连发份数 |
| `-WaitSeconds` | `3` | 等回执秒数（收不到是常态，只影响耗时） |
| `-LocalIpOverride` | 自动探测 | 覆盖报文里的内层 IP |
| `-DumpPacket` | 无 | 只构造并写出 hex，不发送（自校验用） |
| `-FixedGuid` | 随机 | 固定 GUID，配合 `-DumpPacket` 做逐字节比对 |

### 3.2 Python（跨平台）

```bash
python src/mythware_signin.py signin --teacher 192.168.100.108 --sid 2025001 --name TESTUSER
python src/mythware_signin.py probe  --teacher 192.168.100.108 --sid 2025001
python src/mythware_signin.py watch  --teacher 192.168.100.108 --sid 2025001 --name TESTUSER --duration 600
```

`watch` 的设想是「等教师发起签到后自动签到」：监听教师下发，看到 `sub=7` 就提交 `sub=6`。
但当前实现绑定的是**随机端口**，而教师的下发固定发往学生 IP 的 4705，所以它实际上收不到
教师下发——**该子命令未验证可用**，仅作为占位保留。需要「等会话开始再发」时，
用 `src/signin_loop.ps1` 定时重发，或先确认会话已开再手工执行 `signin`。

### 3.3 离线自校验

```bash
# Python：用抓包原文校验构造器（450 B / 202 B 必须逐字节一致）
python src/mythware_signin.py selftest \
  --fixture-signin  captures/fixture_signin_450.hex \
  --fixture-probe   captures/fixture_probe_202.hex \
  --fixture-session captures/fixture_session_74.hex
```

```powershell
# PowerShell：固定 GUID + 固定内层 IP 导出报文，再与 fixture 比 hex
.\src\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER `
  -Mode signin -Quiet -DumpPacket out.hex `
  -FixedGuid 9836b94da978e3459c693d39a2edc7bc -LocalIpOverride 192.168.100.165
# out.hex 应与 captures/fixture_signin_450.hex 完全相同
```

本次交付已核对：`captures/ps_signin.hex`、`captures/v_signin.hex` 与 `fixture_signin_450.hex` 全等；
`captures/ps_probe.hex`、`captures/v_probe.hex` 与 `fixture_probe_202.hex` 全等。

### 3.4 Go 单文件 exe（目标机无任何运行时的场景）

`src/go/` 是一份 Go 实现，编译产物是**单个静态链接的 exe**，不依赖 .NET、不依赖 Python、
不需要目标机装任何运行库：

```
src/go/mythware-signin.exe     约 2.6 MB，GOOS=windows GOARCH=amd64，CGO_ENABLED=0
```

拷过去直接跑：

```bat
mythware-signin.exe -teacher 192.168.100.108 -sid 2025001 -name TESTUSER
mythware-signin.exe -teacher 192.168.100.108 -sid 2025001 -mode probe
mythware-signin.exe -teacher 192.168.100.108 -sid 2025001 -name TESTUSER -repeat 8 -wait 5
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `-teacher` | 必填 | 教师机 IP |
| `-sid` | 必填 | 学号 |
| `-name` | 空 | 姓名；`-mode signin` 时必填 |
| `-mode` | `signin` | `probe`（sub=4）或 `signin`（sub=6） |
| `-repeat` | `4` | 连发份数 |
| `-wait` | `3` | 等回执时长，可写 `3`（秒）、`3s`、`500ms` |
| `-local-ip` | 自动探测 | 覆盖报文里的内层 IP |
| `-dump` | 无 | 只构造并写出 hex，不发送 |
| `-guid` | 随机 | 固定 GUID，配合 `-dump` 做逐字节比对 |
| `-quiet` | 关 | 只输出结果 |

自己重新编译（需要 Go 1.21+）：

```bat
cd src\go
set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w" -o mythware-signin.exe .
```

**已验证**：用固定 GUID 从 `192.168.100.165` 实发，抓包核对 4 份副本**全部与
`fixture_signin_450.hex` 逐字节相同**（见 `captures/wire_165.pcapng`），退出码 0。

三套实现的选择建议：

| 场景 | 选哪个 | 理由 |
|---|---|---|
| 临时用一次，目标机是 Windows | PowerShell | 零部署，改参数即跑 |
| 目标机没有 PowerShell（或被策略禁用） | Go exe | 单文件，不触发 `-ExecutionPolicy` 限制 |
| 在 Linux/macOS 上发起 | Python | 跨平台 |
| 需要嵌进别的程序 / 批量刷 | Go exe | 可 fork 进程，无运行时依赖 |

---

## 四、关键行为说明

### 4.1 教师端如何识别学生

- **匹配主键是 payload 内层那 4 字节 IP 字段**（`sub=6` 的 payload 首字段，即帧内偏移 `+0x3C`）。
  不是 UDP 源地址、不是源端口、不是计算机名。
- 「计算机名称」列是教师端按这个 IP 去自己的「已连接学生」表反查出来的，学生不用发，也无法伪造。
- 学生源端口无关紧要：实测原程序用 `65030` / `63299`，本工具用 11 个不同的临时端口（56141–63996），
  教师端全部正确受理（`captures/live_2358.pcapng`）。

### 4.2 签到状态与窗口期

教师端必须处于**签到进行中**状态，否则报文无人处理、没有任何响应。
进入方式：**「管理班级」→「签到」→「开始」**——点「签到」先弹出一个**参数对话框**
（「验证密码」、迟到阈值「在这个时间后签到的学生将被认为迟到」），点「开始」才真正开会话
（`captures/ui_signin_start_dialog.png`）。会话进行中时「管理班级」下拉里出现
「匿名模式 / 签到信息」；结束会话要点「管理班级 → 匿名模式」。

> **更正（2026-12-06）**：本节早前写的「学生缩略图右键菜单最下方的『重新签到』」**是错的**，
> 已废弃。本轮复核的菜单截图（`captures/ui_student_thumb_menu.png`）与 `TeacherResEx.dll` 的
> 菜单模板（`captures/resex_menu.txt`）里，学生右键菜单末两项依次是「重命名(N) F2」「查看学生端属性(Y)」，
> **没有「重新签到」这一项**；旧说法是对自绘 MFC 菜单按序推算出来的误读。详见 `captures/docs-round3.md`。

会话状态判定速查：

| 观测点 | 会话已结束 | 会话进行中 |
|---|---|---|
| 「管理班级」下拉里的「匿名模式 / 签到信息」 | 无（只剩班级管理类条目） | **有** |
| 教师端「签到」面板 | 关 | 开（可用 ESC 关掉，但会话仍在） |
| 学生端 `CSigninDialog` | 无 | 有（进入时弹一次） |
| 教师机 4705 抓包 | 无 `sub=0x0B` 单播 | 会话开始时向每个在线学生单播一条 `sub=0x0B`（62 B） |

### 4.3 迟到判定

教师端按签到面板里的「在这个时间后签到的学生将被认为迟到」阈值判定，早于阈值显示 `<准时到达>`，
晚于阈值显示 `<迟到>`。实测同一教师端：23:10:25 手工签到的记录为 `<准时到达>`
（`captures/re-dynamic-signin.md` §4.3），23:58:01 注入的记录为 `<迟到>`
（`captures/V2_signin_info.png`）。**阈值不下发**给学生，学生端无法预判；材料中没有留下阈值的
确切分钟值，不要引用未经复核的具体时间。

### 4.4 一次完整事务的报文

```
23:16:39.969  .165:65030 → .108:4705  DMOC cmd=0x1B sub=4  202 B   查学号 2025001
23:16:39.999  .108:60058 → .165:4705  DMOC cmd=0x1B sub=5  130 B   学号不存在，请用姓名
23:19:04.150  .165:65030 → .108:4705  DMOC cmd=0x1B sub=6  450 B   提交 2025001 / TESTUSER
23:19:04.207  .108:60058 → .165:4705  DMOC cmd=0x1B sub=7   74 B   会话参数 0x50 / 0x3C
```

`sub=7` 是**一次性响应**（提交被受理后立即下发一批同内容包），不是周期性心跳。
`sub=4 → sub=5` 只是「先查学号」的可选路径；直接发 `sub=6` 同样完成签到（23:58 即如此）。

### 4.5 能力边界

- 签到受理**纯靠报文**：`.165` 上 `CSigninDialog` 没有弹出，教师端列表仍然新增该行。
- 但「计算机名称」「IP 地址」等展示字段依赖教师端自己的在线学生表：
  要让整行显示完整，**对应 IP 的 StudentMain 必须在线**（本次 `.165` 的 StudentMain PID 7720 一直在跑）。
- **纯报文、StudentMain 完全不在线的场景未做验证**，不能下结论。
- 教师端不校验学生源端口，但**内层 IP 必须正确**；内层 IP 填错会匹配到别的学生或不被受理。

---

## 五、与两个开源项目的关系

先说结论：**开源项目给的是架构启发和对照实现，不是签到协议的直接来源。**
签到的 `sub=4/5/6/7` 是从 `LibBaseTrans.dll` 反汇编、教师机/学生机双向抓包和注入复现里还原出来的。
两个项目本身的定位不同，放在一起只作参照：一个解决「让极域别工作」，一个解决「用 DMOC 控制它」，
**都没有解决「怎么签到」**。

### 5.1 MythwareKiller / JiYuKiller 系列

定位是**纯本地工具**：面向本机的进程、窗口与驱动，做枚举、结束、隐藏、卸载一类的操作，
**不包含网络协议实现，也没有 DMOC 组包或 UDP 4705 通信代码**。

它能回答「极域在本机装了哪些组件、怎么让它不工作」，不能回答「怎么构造一个签到请求」。
本项目在**现场排查教师端进程与窗口结构**时参考了这类工具的思路（枚举窗口、判断会话状态），
但协议部分没有复用它。

> 说明：这一系列包含多个分支/变体，能力范围不完全一致；上面的判断是按其公开定位的共性归纳，
> 针对的是「有没有签到报文实现」这一点。本机未保留其源码，未逐行核对。

### 5.2 mythgone

Go 实现的极域控制工具，`udp.go` 是这批开源项目里**唯一完整的 DMOC 实现**：
能按 DMOC 帧格式组包、按 4 字 tag 分发，已实现六类命令：

`SendMessage` / `Shutdown` / `Reboot` / `CloseApp` / `SetLoginMode` / `RunCommand`。

**它没有签到命令。** `cmd=0x1B` 下的 `sub=4/5/6/7` 这套语义不在其中，
它也没有处理 `sub=6` 的 450 字节定长学号/姓名字段。可借鉴的是工程结构
（帧布局、UDP 4705、事务 GUID、失败重发），不能直接拿来完成签到。

### 5.3 对照表

| 项目 | 语言 / 形态 | 有 DMOC 组包 | 有签到子命令 | 对本项目的作用 |
|---|---|---|---|---|
| MythwareKiller / JiYuKiller | 本地进程 / 窗口 / 驱动工具 | 否 | 否 | 现场排查思路、教师端窗口结构参考 |
| mythgone | Go，网络控制工具 | **是**（`udp.go`） | **否** | DMOC 帧与事务模型的对照实现 |
| 本项目 | PowerShell / Python | 是 | **是** | 协议从二进制 + 抓包还原，端到端验证 |

> 本节依据两个项目的公开定位整理；本机未保留其源码副本，未做逐行核对。

---

## 六、如何复现验证

以下步骤在一间正常运行的极域教室里可完整复现，全程不需要改极域任何文件。

### 6.1 前置条件

1. 教师机运行 `TeacherMain.exe` 2.7.0.13488，已完成课堂连接（`Get-NetUDPEndpoint -LocalPort 4705`
   能看到监听，或教师端能看到在线学生缩略图）。
2. 至少有一台学生机在线（`StudentMain.exe` 在跑），教师端缩略图区能看到它。
3. 操作机与教师机三层可达，且没有防火墙拦 UDP 4705。
4. 教师端主窗口默认可能是隐藏的：从托盘图标恢复，或对主窗口句柄调用
   `ShowWindow(SW_RESTORE)` + `ShowWindow(SW_SHOW)`（本环境实测句柄 `394236`，重启后会变，需重新枚举）。

### 6.2 步骤

**第 1 步：教师端进入签到**

1. 点教师端右侧面板顶部的「**管理班级**」（主菜单里同名项也是同一个入口），展开下拉。
2. 选「**签到**」，弹出「签到」参数对话框：按需勾/不勾「验证密码」，勾「在这个时间后签到的
   学生将被认为迟到」并填阈值（本环境默认 `1:35:00`）。
3. 点对话框左下的「**开始**」，会话正式开始。
4. 预期：教师端弹出「签到」列表面板（此时列表为空），在线学生机弹出 `CSigninDialog` 签到框，
   「管理班级」下拉里出现「匿名模式 / 签到信息」。

> 如果「管理班级」下拉里没有「匿名模式 / 签到信息」，说明会话没开起来，重做第 1–3 步。

**第 2 步：发送签到报文**

在**任意能路由到教师机的机器**上执行（推荐直接在那台在线学生机上跑，内层 IP 自然正确）：

```powershell
.\src\Send-Signin.ps1 -Teacher <教师机IP> -StudentId 2025001 -Name TESTUSER
```

若在第三台机器上跑，并且希望这一行落到某台在线学生名下，加 `-LocalIpOverride <该学生IP>`；
不加则报文里的内层 IP 是操作机自己的 IP，教师端能否匹配取决于它是否认识这个 IP（**未验证**）。

预期输出：先打印 `[info] 本机出口 IP = …`，再打印 `[signin] 报文 450 字节  GUID=…`，
然后 `[send] 已发送 4 份，等待回执...`，约 3 秒后打印
`[warn] 未收到教师回执（教师未在签到 / 网络不通 / 端口被挡）`。**这条警告是预期行为**，不是失败。

**第 3 步：在教师端确认**

看「签到」列表面板，应新增一行，字段形如：

| 学号 | 姓名 | 计算机名称 | IP 地址 | 签到时间 | 注释 |
|---|---|---|---|---|---|
| 2025001 | TESTUSER | DESKTOP-69B5… | 192.168.100.165 | 2026/12/5 23:58:01 | `<迟到>` 或 `<准时到达>` |

只要出现这一行，签到即成功。计算机名称为空或不对，说明内层 IP 没匹配到在线学生（见 §7.1）。

**第 4 步（可选）：教师机侧抓包复核**

```powershell
pktmon filter add -i <教师机IP> -p 4705
pktmon start --capture --pkt-size 0
# 发送报文
pktmon stop
pktmon format PktMon.etl -o cap.txt
```

在 `cap.txt` 里搜 `DMOC`：应看到 `sub=6`（450 B）被教师受理后紧跟 `sub=7`（74 B）下发。

### 6.3 清理

验证结束后，在教师端点「管理班级 → **匿名模式**」并确认，结束签到会话并清空列表
（**结束前先点「保存」导出，否则数据丢失**）。学生端签到框会随会话结束关闭。

---

## 七、故障排查

### 7.1 发出去没反应（教师端列表不新增）

按顺序排查：

| 可能原因 | 判定方法 | 处理 |
|---|---|---|
| 教师端不在签到状态 | 「管理班级」下拉里没有「匿名模式 / 签到信息」= 会话未开 | 走「管理班级 → 签到 → 开始」进入会话 |
| 教师进程没监听 4705 | 教师机 `Get-NetUDPEndpoint -LocalPort 4705` 为空 | 教师端重新登录/开课；重启后未进课堂时本就不监听 |
| 教师 IP 写错 / 路由不通 | `Test-NetConnection <教师IP> -Port 4705`（UDP 需靠抓包确认） | 换正确 IP；确认同一网段/路由 |
| 内层 IP 不是在线学生 | 行出现了但计算机名空；或完全无行 | 在对应学生机上跑，或 `-LocalIpOverride` 指定该学生 IP |
| 报文被防火墙/安全软件丢弃 | 教师机抓包看不到 sub=6 | 放行 UDP 4705 |
| 用错子命令 | `probe` 只查学号，不产生签到行 | 用 `signin`（sub=6） |

补充：教师端重启后即使进程活着，也要**重新登录/进入课堂**才会重新绑定 4705
（本次事故重启后 `PID 4748` 就处于"未监听 4705"的初始状态，属正常）。

### 7.2 收不到回执（正常现象）

现象：脚本打印 `[warn] 未收到教师回执`，或 Python 返回「发送成功但未收到教师确认」。

原因：教师把 TRMC / `sub=5` / `sub=7` 发往 **StudentMain 注册的那个端口**（`.165` 上为 `65030`），
不是发往报文的临时源端口；工具从随机临时端口发出，收不到任何回程。
（pcapng 按端口 4705 过滤抓取，所以抓包里只留下 4705 那一路，看不到发往 65030 的回执。）
这不是失败，**不要据此重试或改协议**。

确认方式：看教师端「签到」列表，或在教师机抓包确认 `sub=6` 之后有 `sub=7`。

### 7.3 教师端崩在「管理班级 → 签到信息」

**事故实录（2026-12-05 23:58:13）**：`TeacherMain.exe`（PID 11232）崩溃退出。

```
事件 ID 1000，Application Error
错误应用程序: TeacherMain.exe，版本 2.7.0.13488
错误模块: MSVCR80.dll，版本 8.0.50727.9672，偏移 0x00008aa0
异常代码: 0xc000000d (STATUS_INVALID_PARAMETER)
故障进程 ID: 0x2be0 (11232)
随后两条 WER 1001，事件名称 BEX (Buffer Overflow Exception)
```

时间相关性：崩溃前 3 秒刚点过「管理班级」，随后在**签到面板已经打开**的情况下又点了「签到信息」，
中间还有 ESC 和多次 `ShowWindow` / `SetForegroundWindow`。判断为**重复打开同一个 MFC 自绘模态对话框**
触发的参数/缓冲区越界，是操作方式导致的，不是环境损坏。

**规避**：签到面板已经打开时，**不要再点「管理班级 → 签到信息」**，也不要反复
`ShowWindow` / `SetForegroundWindow` 同一个模态对话框。要重新聚焦，直接
`SetForegroundWindow(面板句柄)`，或者干脆别关它。
**恢复**：重启 `TeacherMain.exe`，重新登录/进入课堂，确认 4705 已监听。本次于 00:11:32 重启为
PID 4748，复核无新增 Application Error，`Responding=True`，已恢复正常。

### 7.4 常见协议错误对照

| 现象 | 可能原因 |
|---|---|
| 教师端完全无响应 | 会话未开、IP 错、payload 长度/偏移写错、版本字段错 |
| 回 `sub=5` 但没有签到行 | 只发了 `sub=4`；需再发 `sub=6` 带姓名 |
| 签到行出现但计算机名为空 | 内层 IP 不是教师端的在线学生，或该学生 StudentMain 不在线 |
| 签到行落到别人名下 | 内层 IP 填成了别人的 IP |
| 姓名乱码 / 截断 | 未按 UTF-16LE 编码、未 NUL 结尾、超过 127 字符 |
| 教师端解析后静默丢弃 | 定长字段没补 0、整包长度字段算错、`tail` 不对 |

---

## 八、关键证据索引

只给「哪条结论 → 看哪个文件的哪一节」，不重复搬运原文。

| 结论 | 证据文件 | 具体位置 |
|---|---|---|
| DMOC 帧的组包代码（`CCommandTransaction::SendCommand`） | `captures/re-static-signin.md` | §3.1 反汇编、§7.1 完整指令 |
| 全量 86 个 4 字 tag 及所属函数，**其中没有签到专用 tag** | `captures/re-static-signin.md` | §3.2 表（`LibBaseTrans.dll` 86 条） |
| `QRNR` / `GCMN` / `TRMN` 的布局与硬编码长度 | `captures/re-static-signin.md` | §4.1–§4.3（注意：这是静态阶段的**假设链**，见下条） |
| 静态报告把 `QRNR` 当签到载体的推断**未被动态证实** | `captures/re-static-signin.md` | §5.2、§6 第 1 条（原文明确写"必须动态确认"） |
| 签到实际走 `DMOC cmd=0x1B`，`sub=4/5/6/7` | `captures/signin_packets_hex.txt` + `captures/fixture_*.hex` | 全文 4 组逐字节 dump；`fixture_signin_450.hex` 等 |
| 四种报文的长度关系 `+0x08=total-0x1C`、`+0x24=total-0x29` | `captures/fixture_*.hex` | 本次交付逐包核算（202/130/450/74 全部吻合） |
| 教师端签到入口 = **「管理班级」→「签到」→「开始」** | `captures/ui_signin_start_dialog.png` | 整图：参数对话框含「验证密码」/ 迟到阈值 / 「开始」。旧结论「缩略图右键最下方『重新签到』」已作废，取舍过程见 `captures/docs-round3.md` |
| 签到面板控件与列坐标 | `captures/re-dynamic-signin.md` | §3 完整坐标表 |
| UI 前后变化与会话状态判定 | `captures/re-dynamic-signin.md` | §4.1–§4.5 |
| 报文时间线与 `sub=7` 一次性 | `captures/re-dynamic-signin.md` | §5 表、§8 第 5 条 |
| 教师端崩溃事故（时间/模块/偏移/恢复） | `captures/re-dynamic-signin.md` | §7 全文 |
| 纯报文可签到、不依赖学生端 UI | `captures/re-dynamic-signin.md` | §8.1–§8.3 |
| 教师端列表出现伪造行（决定性截图） | `captures/V2_signin_info.png` | 整图：`2025001 / TESTUSER / DESKTOP-69B5… / 192.168.100.165 / 23:58:01 / <迟到>` |
| 176 个 sub=6 包全部被受理 | `captures/live_2358.pcapng` | 11 个 GUID × 16 份；除 GUID 外与 fixture 全等 |
| 构造器与抓包原文逐字节一致 | `captures/ps_signin.hex`、`v_signin.hex`、`ps_probe.hex`、`v_probe.hex` | 与 `fixture_signin_450.hex`、`fixture_probe_202.hex` 全等 |
| 尾部 2 字节不是校验和 | `captures/checksum.py` | 多种校验假设均不成立 |
| 二进制身份（SHA-256） | `captures/re-static-signin.md` | §8 表 |

**口径差异（重要，避免误用）**：

1. 静态报告 §3.1 描述的是 `CCommandTransaction::SendCommand`
   的通用帧（`cmd` 在 `+0x20`、payload 在 `+0x28`）；签到实际抓到的帧 `cmd` 在 `+0x34`、
   `sub` 在 `+0x38`、payload 在 `+0x3C`。两者不是同一套偏移，静态报告 §3.3 也明确说
   「部分 Transaction 自己拼头」。**实现签到请以本文件和 `captures/PROTOCOL.md` 的偏移为准，
   不要套 §3.1 的通用帧。**
2. 动态报告 §5 的头部速查表有两处笔误：`0x1C` 不是 `'MM'` 变体，而是固定常量 20000
   （`20 4E 00 00`）；`0x24` 不等于 `0x08` 处的值，而是 `总长 − 0x29`。
   以本文件 §2.1 的逐包核算为准（四类报文 202/130/450/74 全部对上）。
3. 静态报告 §5.2 推断的「签到 = QRNR + TRMN」链路**没有被动态证实**；实际抓到的是
   `DMOC cmd=0x1B sub=4/5/6/7`。引用静态报告时请注意区分「实证」与「推断」两节。

---

## 九、已知限制

1. **收不到回执**：教师回执发往 StudentMain 注册端口（如 65030），不回外层源端口；
   本工具只能单向确认，靠教师端 UI 或教师机抓包判定结果（见 §2.6）。
2. **窗口期**：教师端不在签到状态时发送无效，无任何响应；会话结束后立即失效。
3. **`tail` 2 字节语义未知**：实测稳定，已排除校验和，但未逆向出含义；换版本可能需要重新校准。
4. **`sub=4` 的 `u32(0)` / `u32(1)` 语义未知**：静态无对应符号，按实测字节复现。
5. **`sub=7` 的 80/60 语义未确认**：疑为迟到阈值与总时长，未验证；工具只解析不依赖。
6. **只覆盖 2.07.0.13488**：其他版本长度/布局可能不同，需重新抓包核对。
7. **不处理密码**：教师端勾选「验证密码」时，本工具未实现密码字段（抓包里没有该场景样本）。
8. **展示字段依赖 StudentMain 在线**：计算机名等由教师端按内层 IP 反查在线学生表填充；
   纯报文、StudentMain 完全不在线的场景未验证。
9. **Python 版不重发**：仅单发一份；弱网环境建议用 PowerShell 版（默认 4 份）或外层循环。

---

## 十、文件清单

```
src/
  Send-Signin.ps1        主工具（PowerShell，无外部依赖）
  mythware_signin.py     主工具（Python 3，仅标准库）
  signin_loop.ps1        循环发送（用于与教师端签到窗口对齐测试）
  discovery_spoof.ps1    教师发现期冒充工具（ANNO/OONC；学生机上只能用 -NoListen）
  discovery_spoof_selftest.ps1  验收脚本（PASS 53 / FAIL 0 / SKIP 0）
  channel_spoof.ps1      4705 通道握手冒充（CANC→KACA→WACA），**在研**
  go/
    main.go              Go 实现（协议构造 + 收发 + 校验）
    rand.go              随机 GUID
    wait.go              -wait 参数的宽松解析
    go.mod
    mythware-signin.exe  编译好的单文件静态 exe（约 2.6 MB）

captures/
  PROTOCOL.md            纯协议规格书（字段表 / 字节样例 / 状态机 / 错误表）
  re-static-signin.md    静态逆向报告（DLL 反汇编、86 个 4 字 tag）
  re-dynamic-signin.md   动态实测报告（教师端 UI、时间线、崩溃事故）
  signin_packets_hex.txt 签到报文逐字节 dump（4 类报文）
  fixture_signin_450.hex  sub=6 真实报文原文
  fixture_probe_202.hex   sub=4 真实报文原文
  fixture_reply_130.hex   sub=5 真实报文原文
  fixture_session_74.hex  sub=7 真实报文原文
  ps_signin.hex / v_signin.hex    PowerShell / Python 构造的 sub=6（与 fixture 全等）
  ps_probe.hex  / v_probe.hex     PowerShell / Python 构造的 sub=4（与 fixture 全等）
  V2_signin_info.png      决定性证据：教师端「签到」列表出现伪造行
  V1_dropdown.png         教师端「管理班级」下拉（匿名模式 / 签到信息）
  V2_signin_final.png     签到面板最终状态
  F2_signin_started.png   点「开始」后的面板初始状态
  signin_after.png        学生端签到对话框（教师拉起时的正常 UI）
  parse_signin.py         pcapng 解析（UDP/4705 提取）
  dump_dmoc.py            逐字段拆报
  group_dmoc.py           按 (magic, cmd, sub, len) 分组
  replay_check.py         构造器 vs 抓包原文 逐字节回归
  checksum.py             尾部字节校验位假设检验（结论：非校验和）
  re-libbase-trans.md     LibBaseTrans 静态逆向：4705 通道握手与教师选择策略（§十一 的依据）
  docs-round3.md          第 3 轮文档债清理记录（改了什么、怎么验、sha256 前后值）
  spoof_run1/             发现期冒充实验证据（RESULTS / RESTORE / tool-audit / mc/）

tools/
  lab/                    实验承载（lab_state / lab_capture / lab_run / lab_rollback）
                          必须显式传 -OutRoot，否则 $PSScriptRoot 为空、Join-Path 直接报错
```

---

## 十一、教师发现期冒充实验（round 3，2026-12-06）

第一～十章回答「怎么签到」；这一节回答它的前置问题——**学生认的是哪个教师、能不能被顶掉**。
这是另一条协议，签到报文伪造成功与它无关。

### 11.1 结论：挂接落点在 UDP 4705 的通道握手，不在 5512 的 ANNO

学生「挂上教师」的判定点在 `LibBaseTrans.dll` 的**通道（channel）协议**：
教师公告 `CANC`（112 B，`224.50.50.42:4705`）→ 学生回 `KACA`（AskAccessible）→
**必须收到教师回的 `WACA`（AnswerAccessible）** 才算「可用教师」（置 `ch+0xc=1` 并上报
`ReportChannelArriveEvent`）。**单发一条 72 B 的 `ANNO`（`225.2.2.1:5512`）永远不够**：
该标签不在 `LibBaseTrans.dll` 的 `.text` 段出现一次（0 命中），`0x4F4E4E41` 的 8 处命中全在
`.rdata` 的 C++ mangled 类型名里。

- 证据：[`captures/re-libbase-trans.md`](captures/re-libbase-trans.md) —— §〇 三句话、§二 `CANC` 解析点、
  §三-4 `WACA` 判定点、§八 路线 A（可直接执行的抢通道步骤）。

### 11.2 否定结论：冒充教师 ANNO 不能让已挂接学生改挂

向 `225.2.2.1:5512` 冒充教师（72 B `ANNO`，`+0x08` 角色=1、`+0x14` 换成我们的 IP，与真帧
**字节级只差 IP 末字节**）在五组实验里一次都没有让 `.198` 改挂，学生发往冒充 IP 的报文 **0 帧**。

| # | 组 | 注入 | 学生 → 冒充 IP | 学生认定的教师 |
|---|---|---|---|---|
| 1 | 干净重启（对照 A） | 无 | 0 | `.108` |
| 2 | 注入期重启（B） | **674 帧单播**（NDIS 实抓 2620） | **0** | `.108` |
| 3 | 服务级重启（B2） | 762 帧单播（含 `STUDSRV` 全重启） | **0** | `.108` |
| 4 | 回滚（D） | 无 | 0 | `.108` |
| 5 | 组播向量（mc run2–run4） | **393 簇 ANNO + 238–239 帧 OONC**；run4 是「真教师缺席 + 新实例发现态」的最强条件 | **0** | 不变 / 谁都不认 |

- 证据：[`captures/spoof_run1/RESULTS.md`](captures/spoof_run1/RESULTS.md)（§1 一句话结论、§3 A/B 对照表、
  §5 判据口径）、[`captures/spoof_run1/mc/_section.md`](captures/spoof_run1/mc/_section.md)（组播向量）。
- 口径：观测点是**学生机 pktmon**（NDIS 层，防火墙之上），不是本机；「注入是否到达」以学生侧抓包为准。
- 未直接观测：注入帧有没有被 `StudentMain` 读走，只能由「已 bind 5512 + 入站 Allow 规则」推断（RESULTS §5-6）。

### 11.3 工具、实验承载与独立审计

| 文件 | 作用 | 状态 |
|---|---|---|
| [`src/discovery_spoof.ps1`](src/discovery_spoof.ps1) | 冒充教师 `ANNO` / 补发 `OONC` / 旁听回流 + CSV 记账 | 可用；真实学生机上只有 `-NoListen` 这一种跑法 |
| [`src/discovery_spoof_selftest.ps1`](src/discovery_spoof_selftest.ps1) | 验收脚本 | **PASS 53 / FAIL 0 / SKIP 0，`EXIT=0`**（独立审计复跑值；对审计时那一版成立，之后源码又被人改过，新版本未复审） |
| [`src/channel_spoof.ps1`](src/channel_spoof.ps1) | 4705 通道握手冒充（`CANC`→收 `KACA`→回 `WACA`） | **在研**：另一个代理正在写，本轮不引它的结果 |
| `tools/lab/` | 实验承载：`lab_state` / `lab_capture` / `lab_run` / `lab_rollback` | 调用时**必须显式传 `-OutRoot`**，否则 `$PSScriptRoot` 为空、`Join-Path` 直接报错 |
| [`captures/spoof_run1/RESTORE.md`](captures/spoof_run1/RESTORE.md) | 教师端停播的恢复与回滚记录 | 已回滚：两台学生 `lab_rollback` **PASS 6/6** |
| [`captures/spoof_run1/tool-audit.md`](captures/spoof_run1/tool-audit.md) | 独立审计（不接受作者自报） | 2 条 FAIL 属口径不符、3 条缺陷注记，均已在文件内写明 |

> 审计里最值得记住的一条：工具自带的 `-SelfTest` 是「拿模板跟同一份参考比」，
> **自己改自己时永远 PASS**；字节正确性得看验收脚本或第三方重建，不能只看 `-SelfTest` 绿。

### 11.4 阶段环境事实（2026-12-06）

| 角色 | 地址 | 说明 |
|---|---|---|
| 教师机 | `192.168.100.108`（DESKTOP-4H01BMK） | 实验后半程**停发 `225.2.2.1:5512` 的 ANNO**（最后一帧 05:37:51.195），但进程仍在用 `OONC`/`CANC` 以 4/s 宣告自己到 05:53 |
| 学生机 | `192.168.100.165`（DESKTOP-69B5N6N）、`192.168.100.198`（DESKTOP-KO84T6J） | `.198` 一重启就可能变「哑端」，必须先处理 `wwnet0` 的 IPv4 绑定再拉起（RESULTS §7.1） |
| 分析机 | `192.168.100.157`（DESKTOP-QLO0LSC） | 本轮注入方在**实验网段**的地址；CSV 里记的 `172.24.112.14` 是 VPN 端点，不是链路上的源 IP |

**教师端致命坑**：停播期间主窗口之上压着一个模态框
「已经有一名教师在使用通道，请更改您的通道或通知此教师退出。」（`#32770`，`h=0x2007EA`）。
它**不是普通提示框**——点「确定」（或 `PostMessage(WM_COMMAND)`）会让 `TeacherMain.exe` **直接退出**，
只能重启 + 重新登录（06:23:26 重启后 10 秒内两台学生自动回挂，ANNO 恢复到 2.70 帧/s）。
`BM_CLICK` 与 UIA `InvokePattern` 都关不掉它。详见 `RESTORE.md` §二、§五-4。

### 11.5 未定项（不要当结论用）

1. **通道被谁占用**：`.108` 停播与 `.165` 首帧「教师角色」伪造 ANNO 只差 727 ms，机制上成立，
   但两机时钟差约 0.7 s，**没有同一时钟源的证据**（RESTORE §二）。
2. **`225.2.2.1` 的来源**：三个 DLL + 两个 exe 里 dword/ASCII/UTF-16 全 0 命中，未定位。
3. **`WACA` 的目标端口**、`KACA +0x1c` 的语义：代码取「comm layer 默认端口」，未与抓包对拍。
4. **`channel_spoof.ps1` 的实跑结果**：在研，本轮无结论。

---

## 附录 A：实测时间线（教师机抓包，2026-12-05）

```
23:16:39.969  .165 → .108  DMOC cmd=0x1B sub=4  202 B   查学号 2025001        ×4 同 GUID
23:16:39.999  .108 → .165  DMOC cmd=0x1B sub=5  130 B   学号不存在，请用姓名
23:19:04.150  .165 → .108  DMOC cmd=0x1B sub=6  450 B   提交 2025001/TESTUSER  ×4 同 GUID
23:19:04.207  .108 → .165  DMOC cmd=0x1B sub=7   74 B   会话参数 0x50 / 0x3C
23:35:06.417  .108 → .198  DMOC cmd=0x1B sub=0x0B 62 B  签到开始通知（旁证）
23:58:01      .165 → .108  DMOC cmd=0x1B sub=6  450 B   本工具注入，列表出现伪造行
23:58:13      TeacherMain.exe 崩溃（0xc000000D / MSVCR80.dll+0x8AA0），00:11:32 重启恢复
```

## 附录 B：二进制身份

| 文件 | SHA-256 |
|---|---|
| `StudentMain.exe` | `4a9c1bacd3ccd74bb585550c16853b8f52ed10ce6a51f2a2adfb49bedd6a4f2e` |
| `LibBaseTrans.dll` | `18edcd00abe9f2c66ae05222dff3bb050f9b9d438510bd6ee30bef590a98cee5` |
| `TeacherMain.exe` | `a4f101d55fb6a90297a6ebe490eaceca03adb51cfb8ccb53014904fe81828834` |
