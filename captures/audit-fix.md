# discovery_spoof.ps1 审计 FAIL 修复报告（audit-fix）

修复人：audit-fix（子代理）　时间：2026-12-06 06:47–07:02（Asia/Shanghai）
主机：DESKTOP-QLO0LSC，Windows PowerShell 5.1.19041.6456，非管理员身份
依据：`captures\spoof_run1\tool-audit.md`（独立审计，run1）的 2 条 FAIL

## 结论（先给能不能用）

**2 条 FAIL 都已消除，且是按「改行为」而不是「改文案」消除的**：

| FAIL | 原判据（审计原文） | 修复后实测 | 判定 |
|---|---|---|---|
| F1 `-DryRun` 建瞬时 socket | 默认参数下 `Get-PrimaryIpv4` 用 UDP connect 选路，建 1 个瞬时 socket | 干跑自报 `DRYRUN-SOCKETS=0`（默认参数与显式 `-AdvertiseIp` 两种情形都是 0）；实测两轮干跑的文件系统前后对比无任何新增条目 | **消除** |
| F2 `-Probe` 建 4 个 socket + join IGMP | `Test-UdpBind`×3 + `Test-MulticastJoin`×1，join 会发 IGMP 成员报告 | `-Probe` 改纯只读（路由表/网卡/端口表），自报 `PROBE-SOCKETS=0 PROBE-FILES=0 PROBE-SENDS=0`；主动检查移到显式 `-ProbeSend` 后面 | **消除** |

- 自检：**`汇总：PASS 68 / FAIL 0 / SKIP 0`，`SELFTEST=PASS`，EXIT=0**（修复前基线 53 PASS，本次新增 15 条断言）。
- 三个报文模板（ANNO 72B / SRNT 42B / OONC 44B）与四条长度断言**逐字节未动**——`-SelfTest` 输出的三条 `*-HEX` 与审计报告 §7 抄录的原文完全相同。
- 只改了 `src\discovery_spoof.ps1`、`src\discovery_spoof_selftest.ps1`，新增本文件；`src\channel_spoof*.ps1`、`src\channel_drain*.ps1`、`README.md`、`src\signin_batch.ps1`、`captures\PROTOCOL.md` 只做过读取（字节/MTime），未写入（见 §6 的 mtime 表）。

## 1. FAIL 原文判据（逐字抄自 `captures\spoof_run1\tool-audit.md`，不另立标准）

### 1.1 摘要条目（§结论，L11–L12）

> - F1 `-DryRun` 默认参数下会创建一个瞬时 UDP socket（`Get-PrimaryIpv4` 的 connect 选路），与帮助文本 L108 / 横幅 L688「不建 socket」不符；不发包、不建日志为真。
> - F2 `-Probe` 必然创建 4 个 socket 并 bind 5512×2、4705×1、join 组播（L367–396），join 会发出 IGMP 成员报告；「不发包」只在「不发伪造报文」意义上成立。

### 1.2 §2d 的判定过程（L67–L76）

> **2d `-DryRun` 不建 socket / 不发包 / 不建日志 —— FAIL（口径不符，风险无）。**
> 插桩副本（在 `Get-PrimaryIpv4` 的 `Socket::new` 前加一行 `Write-Host`，唯一改动）：
>
> ```
> DryRun（默认 BindIp=0.0.0.0）  → [INSTR] socket-new (Get-PrimaryIpv4)     ← 建了 1 个瞬时 socket
> DryRun（-BindIp 192.168.100.157）→ （无 INSTR 输出）                        ← 0 个 socket
> 两个 DryRun 的 -LogPath        → Test-Path = False / False                 ← 未建日志
> ```
>
> 原因：L662–665 在 `$BindIp -eq '0.0.0.0'` 时无条件调 `Get-PrimaryIpv4`（L242–274，建 socket + `Connect` 选路），而 `-DryRun` 分支（L675）在这之后才 exit。"不建日志""不发包"两条为真（`Send` 只出现在 L850/864/882/975，全部在 DryRun `exit` 之后）。**最小修复**：把 `$effectiveSrcIp` 的计算推迟到 `if ($DryRun) {}` 之后，或改成 `[System.Net.NetworkInformation.NetworkInterface]` 枚举取首选地址。

### 1.3 §2e 的判定过程（L78–L79）

> **2e `-Probe` 不建 socket / 不发包 —— FAIL（同上，且 Probe 必须建）。**
> `-Probe` 的设计就是 `Test-UdpBind`×3 + `Test-MulticastJoin`×1（L550–553 → L367–396），插桩实测 4 次 `udpclient-new`。其中 `JoinMulticastGroup`（L389）会向链路发出 IGMP 成员报告——这也是包。没有建日志为真（Probe 在 L588 exit，早于 L667 的日志路径计算）。**最小修复**：把 L95 与 L537 的文案改成「不发伪造报文；会瞬时 bind 5512/4705 并 join 组播（触发一次 IGMP）」。风险等级低：独占占用者存在时，这种 bind 会以 WSAEACCES 失败（见 §4 的实测），不会抢走 StudentMain 的包。

**取舍说明**：审计给 F2 的「最小修复」是**改文案**。本次选择**改行为**（`-Probe` 真不建 socket，主动检查另开 `-ProbeSend`），因为文案改为「会建 socket」等于放弃「干跑/探测不产生副作用」这条可验证性质，而 `-Probe` 的全部结论（本机 IPv4、默认 AdvertiseIp、端口占用）本来就不需要 socket。

## 2. 修复内容（逐条对应判据）

### 2.1 F1：干跑零 socket

三处改动，全部是「让 socket 调用离开 DryRun 路径」，**没有**用文案掩盖：

1. `Get-PrimaryIpv4`（UDP connect 选路，实跑用）**保留原语义**，只是把裸 `Socket::new` 换成计数包装 `New-SpoofSocket`。
2. 新增 `Get-PrimaryIpv4NoSocket`（+ `Get-SourceCandidates` + `Test-IpInPrefix`）：**只用 `Get-NetRoute` / `Get-NetIPAddress` / `Get-NetIPInterface`**，按「最长前缀 → 最低（路由度量+接口度量）→ 最低接口度量 → 最低接口号」选出口，完全不建 socket。
   - 本机实测：路由表推算 = `172.24.112.14`（`pfx=224.0.0.0/4 if=13 metric=256`），与 `Get-PrimaryIpv4` 的 UDP connect 结果**同值**。
   - 该一致性不是口头承诺：自检 **T5e** 拿「干跑预测的出口 IP」与「实跑 CSV 里记的 Src」对拍，不等就判 FAIL（多默认路由机器上若两者分叉，自检会红）。
3. `$effectiveSrcIp`（原 L662–665）整块**移到 `-Probe` / `-DryRun` 两条只读分支之后**（现 L959–962，位于「实跑」段首），并加注释说明这一步会建 socket、因此必须靠后。
4. `-AdvertiseIp` 归一化处按模式分流：`-DryRun` 走无 socket 推算并打印推算依据；实跑仍走 `Get-PrimaryIpv4`（行为不变）。

### 2.2 F2：`-Probe` 改纯只读，主动检查另开 `-ProbeSend`

- `-Probe`（默认）现在只做**只读查询**：本机 IPv4 列表、默认 AdvertiseIp（路由表推算）、到 `225.2.2.1` 的候选出口表（最多 8 行）、`Get-UdpPortOwner` 的 5512/4705 占用者。
  - 结论行改为如实的「只读观测」口径：`5512 当前无进程占用（只读观测；bind 是否成功需加 -ProbeSend 实测）`，不再假称测过 bind。
  - 四项 `PROBE-BIND-*` / `PROBE-JOIN` 标记在只读模式下打印 `SKIP`（不是 `OK`/`FAIL`），避免把「没测」读成「测过且通过」。
- 新增开关 `-ProbeSend`（隐含 `-Probe`）：跑原来的 `Test-UdpBind`×3 + `Test-MulticastJoin`×1，并通过 `Invoke-ProbeSendChecks` 这个**唯一入口**调用；抬头与运行首行都写明「会瞬时 bind 5512/4705 并 join 组播（join 会发一次 IGMP 成员报告）」。
- `Get-LocalIpv4List` 改为 **CIM 优先**（`Get-NetIPAddress`），DNS 解析降为 CIM 不可用时的兜底：`Dns.GetHostAddresses` 是 .NET 内部实现、可能自建 socket 且不在本脚本计数器覆盖范围内，只读路径不该默认走它。

### 2.3 报文 hex 打印（任务要求：CANC / OONC 各一份完整 hex）

`-DryRun` 现在无条件打印三份完整 hex（原先 OONC 只在 `-AlsoOonc` 时才打印）：

| 段 | 长度 | 来源 | 是否发送 |
|---|---|---|---|
| `ANNO-HEX` | 72B | 模板 + `-AdvertiseIp`（`+0x14`） | 会发 |
| `OONC-HEX` | 44B | 模板 + `-AdvertiseIp`（`+0x1C`） | 给了 `-AlsoOonc` 才发（输出里写明本次发/不发） |
| `CANC-REF-HEX` | 112B | `captures\discover_other_tags.txt` 的抓包原文（x476），本工具**不构造也不发送** | 不发 |

CANC 那份是从抓包原文里用 Python 重新解析 hexdump 得到的（`43 41 4e 43 …` 共 112B，`+0x08=0x54`、`+0x20=c0a8646c`、`+0x2C=6a007300`），不是手抄、也不是凭空造；输出里带「本工具不构造也不发送」的定性说明，防止被误读成将要发送的报文。

### 2.4 可验证性（怎么证明「没建 socket」不是自说自话）

任务允许两种方式（句柄数前后对比 / 脚本内埋可自检计数）。**句柄数被判定为不可证明而弃用**：`Get-PrimaryIpv4` 的 socket 在 `finally` 里立刻 `Close()`，进程句柄数在脚本结束前已回到基线，句柄差为 0 会给出**假 PASS**——这正是审计 §6 批评的「自证盲区」同类错误。改用三层证据链：

1. **单一入口**：所有 socket 创建收敛到 `New-SpoofSocket` / `New-SpoofUdpClient`，发包收敛到 `Send-SpoofDatagram`，文件创建收敛到 `New-SpoofLogWriter`，各自 `++` 一个计数器（`StatSock` / `StatSend` / `StatFile`），并在 `-DryRun` / `-Probe` / 实跑收尾各打印一行计数。
2. **静态收敛证明**（T15a–T15c）：源码里 `[System.Net.Sockets.Socket]::new(` / `[System.Net.Sockets.UdpClient]::new(` / `[System.IO.StreamWriter]::new(` / `[System.IO.Directory]::CreateDirectory(` / `.Send(` **各只剩 1 处**，且都在包装函数体内 ⇒ 计数器覆盖了全部创建点，不存在绕过路径。
3. **正向对照**（T7i）：同一个计数器在 `-ProbeSend` 下必须涨起来——实测 `PROBE-SOCKETS=4`（恰是审计插桩数到的 4 个）⇒ 证明 `0` 不是死计数器。
4. **代码块扫描**（T15d/T15e/T15f）：`-DryRun` 与 `-Probe` 两个分支块内不出现任何 socket/发包/建文件语句；主动检查只有 1 个调用点且被 `$ProbeSend` 守卫。

## 3. 改动摘要

### 3.1 规模与 hash

| 文件 | 改前 行/字节 | 改后 行/字节 | 改前 SHA256 | 改后 SHA256 |
|---|---|---|---|---|
| `src\discovery_spoof.ps1` | 1025 / 47112 | 1270 / 60559 | `D9A30EB0FB251ADDA69734D942F54BB2AC7B986D4F55095F3D8713CBC03C271A` | `9FC75C878CE748BC9395C6844B732D04EADBC025B4D4802037720C471C3D7DF4` |
| `src\discovery_spoof_selftest.ps1` | 567 / 29000 | 756 / 39145 | `B3F1F5B07C342F55AC080761BCF1575F201A470CF5360F5101BCEF086510DB82` | `51C5D524CC5FE7AE626A68BC5C391564E4CC8A5BBC9E2177C27CEFE5D66DD834` |

改前 hash 与审计报告 §「复核对象与完整性」表中值逐字相同（说明改的是审计过的那一份）。

### 3.2 `discovery_spoof.ps1`：新增 8 个函数，修改 3 个函数 + 6 处主流程

**新增函数（8 个，约 +180 行）**

| 函数 | 现位置 | 作用 |
|---|---|---|
| `New-SpoofSocket` | L207 | 唯一 `Socket::new` 入口 + `StatSock++` |
| `New-SpoofUdpClient` | L215 | 唯一 `UdpClient::new` 入口 + `StatSock++` |
| `Send-SpoofDatagram` | L222 | 唯一发包入口 + `StatSend++` |
| `New-SpoofLogWriter` | L228 | 唯一文件/目录创建入口 + `StatFile++` |
| `Test-IpInPrefix` | L338 | 路由前缀匹配（无 socket） |
| `Get-SourceCandidates` | L357 | 覆盖组播地址的候选出口表（`Get-NetRoute` 等，排序） |
| `Get-PrimaryIpv4NoSocket` | L404 | 干跑/探测用的无 socket 主 IPv4 判定（含网卡枚举兜底） |
| `Invoke-ProbeSendChecks` | L554 | `-ProbeSend` 的主动检查集合（唯一的建 socket 入口） |

**修改的函数（3 个）**
- `Get-PrimaryIpv4`（L299）：选路算法与返回语义**未改**，仅把裸 `Socket::new` 换成 `New-SpoofSocket`。
- `Test-UdpBind`（L521）、`Test-MulticastJoin`（L537）：仅把 `UdpClient::new` 换成 `New-SpoofUdpClient`，bind/join 行为不变。
- `Get-LocalIpv4List`（L601）：CIM 优先、DNS 兜底（原为 DNS 优先）。

**主流程改动（6 处）**
1. `param`：新增 `[switch]$ProbeSend`。
2. 抬头文档：`.DESCRIPTION` 增「两种零副作用只读跑法」两条约定；`.PARAMETER Probe` / `.PARAMETER DryRun` 改写为与行为一致；新增 `.PARAMETER ProbeSend`。
3. `-AdvertiseIp` 归一化：按 `$DryRun` 分流到无 socket 推算（L836）。
4. `-Probe` 分支整块重写（L715–810）：只读探测 + `SKIP` 标记 + `PROBE-MODE/PROBE-SOCKETS/PROBE-FILES/PROBE-SENDS` 计数行（`PROBE-SOCKETS=` 在 L806）。
5. `-DryRun` 分支：三份完整 hex（ANNO/OONC/CANC）+ `DRYRUN-SOCKETS/SENDS/FILES` 计数行（L903–952，计数行在 L948–950）。
6. 实跑段：`$effectiveSrcIp` 前置块删除并移到「实跑」段首（L959）；CSV 创建改走 `New-SpoofLogWriter`（L1013）；3 处 socket 创建、4 处 `Send` 改走包装；收尾新增 `RUN-SOCKETS/RUN-SENDS/RUN-FILES` 一行（L1267）。
- 常量段新增 `REF_CANC_HEX`（L637）/ `CANC_REF`（L642）与一条 112B 断言（L647）。

### 3.3 `discovery_spoof_selftest.ps1`：新增 15 条断言（53 → 68）

| 断言 | 覆盖什么 |
|---|---|
| T4g | 干跑自报 socket/发送/文件计数全 0（`-AdvertiseIp` 显式、`BindIp=0.0.0.0`，即审计 F1 的插桩现场） |
| T4h | 不给 `-AdvertiseIp` 时也 0 socket，且仍算出 AdvertiseIp（F1 的第二条触发路径） |
| T4i | 干跑无条件打印 OONC 44B 全量 hex 且与抓包原文一致 |
| T4j | 干跑打印 CANC 112B 参考 hex（tag=CANC） |
| T4k | 空目录当 CWD 跑干跑，跑完仍是空目录（`Get-ChildItem` 前后计数 + `Test-Path discovery_spoof_logs`） |
| T5e | 干跑预测的出口 IP 与实跑 CSV 里的 Src 一致（防止干跑在选路上撒谎） |
| T7f | `-Probe` 只读：socket 0 / 文件 0 / 发包 0 |
| T7g | 只读模式把 bind/join 如实标 `SKIP` |
| T7h | 负例：端口被独占占用时 `-ProbeSend` 如实报 `FAIL`（原 T7e 改用 `-ProbeSend`） |
| T7i | 正向对照：`-ProbeSend` 下 `PROBE-SOCKETS` ≥ 1（证明 0 不是死数） |
| T15a–T15c | 裸创建点各只剩 1 处（Socket/UdpClient/StreamWriter/CreateDirectory/`.Send(`） |
| T15d–T15e | `-DryRun` / `-Probe` 分支块内没有任何创建/发包语句 |
| T15f | `Invoke-ProbeSendChecks` 只有 1 个调用点且被 `$ProbeSend` 守卫 |

T4b 由「全输出 5 行 dump」改为「ANNO 段 5 行 dump」（因为输出新增了 OONC 3 行 + CANC 7 行，原判据会误红）。

## 4. 未改动的证据（字节模板与长度断言）

```
REF_ANNO_HEX  same-as-audit=True  len=72B
REF_SRNT_HEX  same-as-audit=True  len=42B
REF_OONC_HEX  same-as-audit=True  len=44B
L644: if ($script:ANNO_TEMPLATE.Length -ne $script:ANNO_LEN) { throw "内部错误：ANNO 模板 ... 应为 72" }
L645: if ($script:SRNT_TEMPLATE.Length -ne $script:SRNT_LEN) { throw "内部错误：SRNT 模板 ... 应为 42" }
L646: if ($script:OONC_TEMPLATE.Length -ne $script:OONC_LEN) { throw "内部错误：OONC 模板 ... 应为 44" }
L647: if ($script:CANC_REF.Length -ne 112) { throw "内部错误：CANC 参考 ... 应为 112" }
```

`-SelfTest` 输出的 `ANNO-HEX` / `SRNT-HEX` / `OONC-HEX` 与审计报告 §7 抄录的抓包原文**完全相同**（见 §5 的 T2c/T2d/T2e 全绿）。新增的 `CANC_REF` 只是参考串，不参与构造也不参与发送。

## 5. 自检完整输出（`src\discovery_spoof_selftest.ps1`，EXIT=0）

```
===== discovery_spoof.ps1 自动化验收 =====
[info] 被测脚本 = C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\src\discovery_spoof.ps1
[info] PowerShell = C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
[info] 临时目录 = C:\Users\admin\AppData\Local\Temp\discovery_spoof_selftest_20261206-070022

--- T1 静态检查 ---
[PASS] T1a UTF-8 with BOM（PS 5.1 不会按 ANSI 解析中文注释）
[PASS] T1b PowerShell 语法解析通过
[PASS] T1c 源码未出现注册表/计划任务/服务写入
--- T2 自检（正例） ---
[PASS] T2a -SelfTest 退出码 0
[PASS] T2b 输出 SELFTEST=PASS
[PASS] T2c ANNO-HEX 与抓包原文逐字节一致（72B）
[PASS] T2d SRNT-HEX 与抓包原文逐字节一致（42B）
[PASS] T2e OONC-HEX 与抓包原文逐字节一致（44B）
--- T3 自检（负例：改掉自检用的固定 IP） ---
[PASS] T3a 自检 IP 被改后退出码 1（对比逻辑真的在比字节）
[PASS] T3b 输出 SELFTEST=FAIL
[PASS] T3c 报出首个差异字节 0x17（+0x14 IP 的最后一字节）
--- T4 干跑 ---
[PASS] T4a -DryRun 退出码 0
[PASS] T4b ANNO 段打印了 5 行 × 16 字节 hex dump（72B）
[PASS] T4c 干跑打印的 ANNO 与抓包原文一致
[PASS] T4d 干跑没有创建日志文件（确实没发包）
[PASS] T4e 干跑输出没有实跑迹象（无 [done]）
[PASS] T4f -Seconds 400 被夹到硬上限 300
[PASS] T4g 干跑自报副作用计数全 0（socket 0 / 发送 0 / 文件 0）
[PASS] T4h 不给 -AdvertiseIp 的干跑：0 socket，仍算出 AdvertiseIp=172.24.112.14
[PASS] T4i 干跑无条件打印 OONC 全量 hex，44B 与抓包原文一致
[PASS] T4j 干跑给出 CANC 参考全量 hex（112B，tag=CANC，仅对拍不发送）
[PASS] T4k 干跑在空目录里跑完仍是空目录（未建 discovery_spoof_logs，条目数 0）
--- T7 -Probe（正例 + 负例） ---
[PASS] T7a -Probe 退出码 0
[PASS] T7b 四项结论标记与 PROBE-DONE 齐全
[PASS] T7c 输出含默认 AdvertiseIp 结论
[PASS] T7d 输出含本机 IPv4 列表
[PASS] T7f -Probe 只读：socket 0 / 文件 0 / 发包 0（原实现会建 4 个 socket 并 join 组播）
[PASS] T7g 只读模式把 bind/join 如实标 SKIP
[PASS] T7h 负例：端口被独占占用时 -ProbeSend 如实报 FAIL
[PASS] T7i 正向对照：-ProbeSend 下 PROBE-SOCKETS 涨到 4（计数器不是死的）
--- T5 实跑 1 秒（自动选路） ---
[PASS] T5a -Seconds 1 到点退出，退出码 0
[PASS] T5b CSV 表头正确，共 9 行
[PASS] T5c 记录了 4 条 TX ANNO 行
[PASS] T5d 回环收到 4 帧（组播收发链路通）
[PASS] T5e 干跑预测的出口 172.24.112.14 与实跑 Src 一致
--- T6 DENT → SRNT（注入一条 DENT） ---
[PASS] T6b 进程按 -Seconds 3 退出
[PASS] T6c 收到并记录了 1 条 DENT
[PASS] T6d DENT 行带正确的 GUID 与计数
[PASS] T6e SRNT 回包发送成功
[PASS] T6f 回环收到 SRNT 42B：Off08=0e000000、同 GUID、Off20=01000000、计数回显
--- T8 -NoListen（只发） ---
[PASS] T8a -NoListen 退出码 0
[PASS] T8b CSV 表头正确
[PASS] T8c 只发模式仍写出 8 条 TX 行
[PASS] T8d 全部 TX 行 Note 带 listen=nolisten
[PASS] T8e 没有 RX 行（确实没 bind、没 join）
[PASS] T8f 输出没有 LISTEN=ok
--- T9 -AlsoOonc（双通道） ---
[PASS] T9a -AlsoOonc 退出码 0
[PASS] T9b 记录了 8 条 OONC 发送
[PASS] T9c OONC 行：44 字节、目的 224.50.50.42:4705、Note 带 off1C
[PASS] T9d OONC 的 +0x1C 确实是 AdvertiseIp
--- T10 端口被独占占用 → BIND-FAILED 降级 ---
[PASS] T10a 端口被占仍然退出码 0（不崩）
[PASS] T10b 打印 BIND-FAILED
[PASS] T10c 8 条 TX 行全部记为 listen=degraded
--- T11 -ListenPort 0（临时端口） ---
[PASS] T11a -ListenPort 0 绑到临时端口并正常退出
[PASS] T11b 有 CSV
--- T12 单播注入（-NoListen -NoMulticast -UnicastTarget 127.0.0.1） ---
[PASS] T12a 本机 127.0.0.1:5512 收到 4 帧单播
[PASS] T12b 单播报文：72B、tag=ANNO、+0x14=192.168.100.222（任意 IP 不被纠正）
[PASS] T12c CSV 记录 8 条单播 TX，目的地址/端口正确
[PASS] T12d -NoMulticast 生效：没有组播 TX 行
--- T13 多目标单播（逗号分隔） ---
[PASS] T13a 多目标模式退出码 0
[PASS] T13b 两个目标都发出：127.0.0.1:5613 / 127.0.0.2:5613
--- T14 负例：-NoMulticast 且没有单播目标 ---
[PASS] T14 一条都没发出去时 exit 4（不谎报成功）
--- T15 零副作用的结构性证明（静态扫描） ---
[PASS] T15a socket 裸创建点各只剩 1 处（Socket=1 / UdpClient=1，均在包装函数内）
[PASS] T15b 文件裸创建点各只剩 1 处（CreateDirectory=1 / StreamWriter=1）
[PASS] T15c 发包点只剩 1 处（在 Send-SpoofDatagram 内）
[PASS] T15d -DryRun 分支块内没有任何 socket/发包/建文件语句
[PASS] T15e -Probe 分支块内没有任何 socket/发包/建文件语句
[PASS] T15f 主动检查只有 1 个调用点且被 $ProbeSend 守卫（另一处是函数定义）

===== 汇总：PASS 68 / FAIL 0 / SKIP 0 =====
[info] 产物目录 = C:\Users\admin\AppData\Local\Temp\discovery_spoof_selftest_20261206-070022
SELFTEST=PASS
```

## 6. `-DryRun` 实跑输出与文件系统前后对比

### 6.1 实跑输出（默认参数：无 `-AdvertiseIp`、无 `-LogPath`，即审计 F1 的原现场）

```
EXIT=0
[info] 未给 -AdvertiseIp，干跑按路由表推算本机主 IPv4：172.24.112.14（路由表推算：pfx=224.0.0.0/4 if=13 metric=256；未建 socket）
========== DryRun：不建 socket、不发包、不建日志目录 ==========
[info] AdvertiseIp  = 172.24.112.14  (ac18700e)
[info] 组播目标     = 225.2.2.1:5512
[info] 发送间隔     = 250 ms（约 4.0 次/秒）
[info] 持续时长     = 60 s（硬上限 300），预计发 240 份
[info] 监听         = 0.0.0.0:5512
[info] 组播发送     = 225.2.2.1:5512
[info] 单播注入     = 关
[info] OONC 通道    = 关
[info] DENT 应答    = 关
[info] 日志路径     = C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\discovery_spoof_logs\20261206-065931.csv（干跑不创建）

[info] 将发送的 72 字节 ANNO：
  0000  41 4e 4e 4f 01 00 00 00 01 00 00 00 00 00 00 00
  0010  00 00 00 00 ac 18 70 0e 68 5e 19 00 00 00 00 00
  0020  00 00 00 00 01 00 00 00 f8 5c 19 00 74 7a 22 06
  0030  ca 01 0d 00 9c 5c 19 00 d0 5e 19 00 76 f0 7b 6f
  0040  03 00 00 80 ec 14 55 00
ANNO-HEX=414e4e4f01000000010000000000000000000000ac18700e685e1900000000000000000001000000f85c1900747a2206ca010d009c5c1900d05e190076f07b6f03000080ec145500

[info] 44 字节 OONC（本次不发：未给 -AlsoOonc）：
  0000  4f 4f 4e 43 00 00 01 00 10 00 00 00 19 6d 6a f9
  0010  29 5b b9 46 ab 95 8a 14 3e cd dc 26 ac 18 70 0e
  0020  01 00 00 00 01 00 00 00 84 1b 00 00
OONC-HEX=4f4f4e430000010010000000196d6af9295bb946ab958a143ecddc26ac18700e0100000001000000841b0000

[info] 112 字节 CANC（本工具不构造也不发送，抓包原文，供对拍 captures/discover_other_tags.txt）：
  0000  43 41 4e 43 00 00 01 00 54 00 00 00 19 6d 6a f9
  0010  29 5b b9 46 ab 95 8a 14 3e cd dc 26 01 00 04 00
  0020  c0 a8 64 6c 01 00 00 00 01 00 00 00 6a 00 73 00
  0030  00 00 00 00 1b 00 00 00 07 00 00 00 00 00 00 00
  0040  50 00 00 00 3c 00 00 00 00 00 35 00 30 00 30 00
  0050  31 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  0060  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
CANC-REF-HEX=43414e430000010054000000196d6af9295bb946ab958a143ecddc2601000400c0a8646c01000000010000006a007300000000001b0000000700000000000000500000003c00000000003500300030003100000000000000000000000000000000000000000000000000000000000000

[info] 副作用计数   = socket 0 个、发送 0 份、日志文件 0 个（干跑必须全 0）
DRYRUN-SOCKETS=0
DRYRUN-SENDS=0
DRYRUN-FILES=0
[ok] 干跑完成，未建 socket、未发送任何报文、未建日志
```

（`ANNO-HEX` 里 `+0x14 = ac18700e` = 172.24.112.14，其余 68 字节与抓包原文一致；给 `-AdvertiseIp 192.168.100.108` 时输出 `c0a8646c`，与审计 §7 的原文逐字节相同——见 T4c。）

### 6.2 文件系统前后对比（同一目录、紧邻跑，`Get-ChildItem -Force`）

```
TOOL-ROOT=C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware
=== BEFORE ===
Mode   Name          Length
----   ----          ------
-a---- _enc_check.py    532
-a---- _gotest.hex      900
d----- captures
-a---- README.md      44123
d----- src
d----- tools
  log-dir exists? False
  top-level entry count = 6
  src files = 12
  *.csv under root (recurse, excluding captures) = 0

（此处执行 ./discovery_spoof.ps1 -DryRun，输出见 §6.1）

=== AFTER ===
Mode   Name          Length
----   ----          ------
-a---- _enc_check.py    532
-a---- _gotest.hex      900
d----- captures
-a---- README.md      44123
d----- src
d----- tools
  log-dir exists? False
  top-level entry count = 6
=== DIFF (BEFORE vs AFTER) ===
  新增条目 = 0 ->
  消失条目 = 0 ->
```

干跑打印的 `LogPath` 指向 `<tool-root>\discovery_spoof_logs\20261206-065931.csv`，该目录 `Test-Path` 仍为 `False`：**没有产生日志目录/文件**。另一条独立证据是 T4k：把空目录当 CWD 跑默认参数干跑，跑完目录里条目数仍为 0。

## 7. `-Probe` 实跑输出（只读）与 `-ProbeSend` 对照

### 7.1 `-Probe`（默认，只读）

```
========== 本地能力探测（-Probe 模式 READONLY） ==========
[probe] 只读模式：不建 socket、不发包、不建日志；要 bind/join 实测请加 -ProbeSend
[probe] 组播组/端口      : 225.2.2.1:5512    OONC 目标: 224.50.50.42:4705
[probe] 本机 IPv4 列表    : 192.168.100.157, 10.27.0.12, 198.18.0.1, 172.16.0.1, 172.24.112.14, 10.144.144.3
[probe] 默认 AdvertiseIp  : 172.24.112.14   （路由表推算：pfx=224.0.0.0/4 if=13 metric=256）

[probe] 到 225.2.2.1 的候选出口（只读；最长前缀 → 最低度量）：
  pfx=224.0.0.0/4        len=4   if=13  ip=172.24.112.14    metric=256
  pfx=224.0.0.0/4        len=4   if=17  ip=172.16.0.1       metric=256
  pfx=224.0.0.0/4        len=4   if=31  ip=198.18.0.1       metric=256
  pfx=224.0.0.0/4        len=4   if=16  ip=10.144.144.3     metric=261
  pfx=224.0.0.0/4        len=4   if=3   ip=10.27.0.12       metric=271
  pfx=224.0.0.0/4        len=4   if=14  ip=192.168.100.157  metric=271
  pfx=0.0.0.0/0          len=0   if=17  ip=172.16.0.1       metric=0
  ...

[probe] 占用 5512 的进程   : 无
[probe] 占用 4705 的进程   : 无

[probe] 结论：5512 当前无进程占用（只读观测；bind 是否成功需加 -ProbeSend 实测）。

PROBE-MODE=READONLY
PROBE-BIND-PORT-NOREUSE=SKIP
PROBE-BIND-PORT-REUSE=SKIP
PROBE-BIND-4705=SKIP
PROBE-JOIN=SKIP
PROBE-SOCKETS=0
PROBE-FILES=0
PROBE-SENDS=0
PROBE-DONE
```

### 7.2 `-Probe -ProbeSend`（显式开关；正向对照 + 与审计插桩对齐）

```
========== 本地能力探测（-Probe 模式 SENDCHECK） ==========
[probe] -ProbeSend：会瞬时 bind 5512/4705 并 join 组播（join 会发一次 IGMP 成员报告）
...
[probe] bind 0.0.0.0:5512 (ReuseAddr=off) : OK
[probe] bind 0.0.0.0:5512 (ReuseAddr=on)  : OK
[probe] bind 0.0.0.0:4705                : OK
[probe] join 225.2.2.1（临时端口）      : OK

PROBE-MODE=SENDCHECK
PROBE-BIND-PORT-NOREUSE=OK
PROBE-BIND-PORT-REUSE=OK
PROBE-BIND-4705=OK
PROBE-JOIN=OK
PROBE-SOCKETS=4
PROBE-FILES=0
PROBE-SENDS=0
PROBE-DONE
```

`PROBE-SOCKETS=4` 与审计「插桩实测 4 次 `udpclient-new`」完全吻合——既证明这次 `-Probe` 的 0 不是死数，也证明审计那 4 个 socket 现在只出现在需要显式开关的路径上。

**接口变更提示**：`-Probe` 的 `PROBE-BIND-*` / `PROBE-JOIN` 在只读模式下返回 `SKIP`；依赖这四个标记做判断的调用方需要改用 `-Probe -ProbeSend`。

## 8. 只有这两个文件被写（写域自证）

```
=== src mtimes（快照时间 07:03；他人文件仍在被并行代理写入，故其 mtime 还会变）===
signin_loop.ps1                1073 2026/12/5 23:53:51
Send-Signin.ps1                9217 2026/12/5 23:55:20
signin_flood.ps1               7587 2026/12/6 1:56:46
_snapshot_v1.ps1              42506 2026/12/6 4:41:23
channel_spoof_selftest.ps1    26553 2026/12/6 6:43:41
channel_spoof.ps1             46839 2026/12/6 6:46:24
signin_batch.ps1              15125 2026/12/6 6:51:47   <- 他人并发写入
discovery_spoof_selftest.ps1  39145 2026/12/6 6:57:52   <- 本任务
discovery_spoof.ps1           60559 2026/12/6 7:00:10   <- 本任务
channel_drain_selftest.ps1    20795 2026/12/6 7:00:45   <- 他人并发写入
channel_drain.ps1             56401 2026/12/6 7:02:16   <- 他人并发写入
```

`channel_spoof*.ps1`、`channel_drain*.ps1`、`README.md`、`signin_batch.ps1`、`captures\PROTOCOL.md` 上我只执行了「读字节 / 读 mtime / 读 hash」，没有写入。上表里 `signin_batch.ps1`、`channel_drain*.ps1` 的 mtime 变化来自并行代理，不是本任务。

## 9. 未验证项与残余风险（如实列）

1. **`-Probe` 的「零 socket」边界**：脚本计数器只覆盖本脚本自己的创建点（已由 T15a 静态证明无旁路），但**不覆盖 .NET / CIM 内部的句柄**。已做的收严：`Get-LocalIpv4List` 从「DNS 优先」改为「`Get-NetIPAddress` 优先」，DNS 只在 CIM 不可用时兜底（该兜底路径可能由 .NET 内部自建 socket，未量化）。CIM 在本机可用，所以实测路径不经过 DNS。
2. **`Get-PrimaryIpv4NoSocket` 与内核选路的一致性只是「本机实测一致 + 自检交叉对拍」**，不是形式等价。多默认路由 / 度量相同的机器上两者可能分叉；分叉时自检 T5e 会红（这正是它的用途），但**没有**在多网卡多默认路由的其它主机上验证过（本机 6 个 IPv4、4 条默认路由、3 条接口度量并列 0，已覆盖较复杂的一档）。
3. **IGMP 未做抓包验证**：`-ProbeSend` 的 join 是否真的发出 IGMP 成员报告，本次只依据「原有行为未改」与审计 §2e 的既有结论，**未重新抓包确认**。
4. **审计的 3 条缺陷注记（D1 多网卡出口、D2 `-SelfTest` 自证盲区、D3 CSV Dst 语义）本次未修**，不在 2 条 FAIL 范围内；D1 与本次的 `NoSocket` 选路是同一片区域但未改动实跑选路行为（实跑仍用 UDP connect 选路，故 D1 现象不变）。
5. **实跑行为未变**（除包装函数外）：`-NoListen` 2 秒实跑得到 `RUN-SOCKETS=3 RUN-SENDS=8 RUN-FILES=1`，`-AlsoOonc` 2 秒得到 `RUN-SENDS=16`，CSV 表头/字段与改前一致；但未对「改前 vs 改后同一时长下 CSV 逐行 diff」做自动比对（发包时刻受时钟影响，逐行比会假红），只核对了字段口径与监听/降级状态。
6. 本机为 4 条默认路由的多网卡环境，**无 225.2.2.1 的抓包旁证**说明「干跑打印的报文确实没有发出去」——该结论依赖 `StatSend=0`（已静态证明覆盖全部发包点）。
