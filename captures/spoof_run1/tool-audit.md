# discovery_spoof.ps1 / discovery_spoof_selftest.ps1 独立审计（run1）

审计人：独立审计方（tool-audit），不接受作者自报结论；以下每条都在本机重跑或重算过。
审计时间：2026-12-06 04:57–05:10（Asia/Shanghai）　主机：DESKTOP-QLO0LSC，PowerShell 5.1.19041.6456，非管理员身份运行。

## 结论（先给能不能用）

**能用，但真实学生机上只有 `-NoListen` 这一种跑法可用**：默认 bind 模式在 StudentMain 占着 5512 的机器上必然降级（design 如此，不崩、exit 0、CSV 记 listen=degraded）。字节层、安全面（无持久化/无下载器/句柄释放/时长硬顶）全部通过，报文字节与抓包原文逐字节一致，我另外用 python 从 re-discovery.md 的 hex dump 独立重建过一遍，不是复用作者常量。

**FAIL 条目 2 条**，均属「文件里宣称不建 socket，实际建了瞬时 socket」的口径不符，非安全暴露：
- F1 `-DryRun` 默认参数下会创建一个瞬时 UDP socket（`Get-PrimaryIpv4` 的 connect 选路），与帮助文本 L108 / 横幅 L688「不建 socket」不符；不发包、不建日志为真。
- F2 `-Probe` 必然创建 4 个 socket 并 bind 5512×2、4705×1、join 组播（L367–396），join 会发出 IGMP 成员报告；「不发包」只在「不发伪造报文」意义上成立。

另有 3 条**缺陷注记**（不计 FAIL，但会影响真实使用）：D1 多网卡机器 `-NoListen` 无法指定出口网卡；D2 工具自带 `-SelfTest` 对「模板被改」自证盲区；D3 CSV 的 Dst 列在 DENT/单播回流两种情况下语义偏移。

## 复核对象与完整性

| 文件 | 行数 | 字节 | SHA256（复跑前后一致，未改动） |
|---|---|---|---|
| `src\discovery_spoof.ps1` | 1025 | 47112 | `D9A30EB0FB251ADDA69734D942F54BB2AC7B986D4F55095F3D8713CBC03C271A` |
| `src\discovery_spoof_selftest.ps1` | 567 | 29000 | `B3F1F5B07C342F55AC080761BCF1575F201A470CF5360F5101BCEF086510DB82` |

所有变异都在 `%TEMP%\tool_audit\` 的副本上做；`src` 下两文件的 hash 与复审前逐位相同，未修改。仓库内没有新增 `discovery_spoof_logs\`（`Test-Path` = False）。

## 1. 字节层 —— PASS

方法：**不复用工具常量**。python 解析 `captures\re-discovery.md` 里的 hex dump 行（§4.1 教师 ANNO、§6.3 SRNT、§5.2 OONC），按 `+0x14`/`+0x1C` 替换字段后重建，再和工具 `-SelfTest`、`-DryRun` 的输出逐字节比对（`%TEMP%\tool_audit\bytes.py`）。

```
ANNO-built   414e4e4f01000000010000000000000000000000c0a8646c685e1900...ec145500
SRNT-built   ... eq_capture: True      OONC-built  ... eq_capture: True
ANNO  MISMATCH=0  len=72      SRNT MISMATCH=0 len=42      OONC MISMATCH=0 len=44
ANNO non-0x14 byte diffs vs capture: []
RESULT: ALL-MATCH
```

- 72B/42B/44B 与原文全等；`+0x14` 是唯一被替换字段（SRNT 另换 GUID@0x0C 与计数@0x1C），其余 68 字节零差异（代码：L320、L329、L337–338）。
- `-DryRun` 的 5 行 dump 与 `ANNO-HEX=` 同样与我的重建全等（`OONC-HEX` 亦等；DryRun 不打印 SRNT，属正常）。

**关于 `+0x0C..+0x13` 以哪份为准（任务点名要求）**：以 `re-discovery.md §4.1` 的 **8 个 0** 为准，工具的模板是对的。我用原始 pcapng 直接扫 payload 做了旁证（不经任何脚本解析器）：

```
captures/discover_108.pcapng distinct ANNO payloads: 3
   x474  ...01000000 01000000 00000000 00000000 c0a8646c...   +0C..13 = 0000000000000000
captures/discover_165.pcapng  x316（同一份教师 ANNO）        +0C..13 = 0000000000000000
```

全仓 `*.ps1/*.md/*.txt` 里只有一份教师 ANNO 模板（`src\_snapshot_v1.ps1:428` 旧版、`tools\lab\findings.md:180`、工具 L457 三处完全相同），**没有找到任何「+0x0C 非零」的转储**。真正的不一致在文档内部：`re-discovery.md §三` 的统一帧头表把 `+0x0C` 写成「16 字节事务 GUID」，而 ANNO 是这条规律的例外（CANC/OONC/DENT/SRNT/MESS/NIPQ 都带 GUID，唯独 ANNO 的 +0x0C..+0x13 是 0）。建议把 §三 加一句「ANNO 例外」。该字段学生端不读（`re-discovery-spoof-static.md:268、287`），填 0 与填非 0 都不影响判定。

## 2. 安全 / 洁癖

**2a 无注册表、计划任务、服务、持久化、下载器 —— PASS。**
对源码逐模式扫描（`HKLM:`/`HKCU:`/`reg add`/`New-ItemProperty`/`schtasks`/`Register-ScheduledTask`/`New-Service`/`sc.exe`/`Startup`/`DownloadString`/`Invoke-WebRequest`/`WebClient`/`bitsadmin`/`certutil`/`Add-Type`/`netsh`/`New-NetFirewallRule`）：**全部 none**。脚本只做 UDP 收发 + 写一个 CSV。

**2b 句柄在正常与异常路径都释放 —— PASS。**
代码：`finally`（L1004–1012）依次 `LogWriter.Dispose()`、`dentSock.Close()`、`DropMulticastGroup`、`udp.Close()`；`Test-UdpBind`/`Test-MulticastJoin`/`Get-PrimaryIpv4` 各自 try/finally 关闭临时 socket（L261、L378–380、L393–395）。
异常路径实测（副本注入 `throw 'AUDIT-BOOM'` 到主循环，发第一包后炸）：

```
EXIT=1 ; 输出含 AUDIT-BOOM ; CSV rows: 2（表头 + 1 条 TX 已 AutoFlush 落盘）
Get-NetUDPEndpoint 过滤 5512/4705/5603/5604 → 无残留
```

**2c `-Seconds` 硬上限 + 到点必退 —— PASS。**
`-Seconds 400`：`[warn] -Seconds 400 超过硬上限 300，按 300 执行` / `持续时长 = 300 s（硬上限 300），预计发 1200 份`（L606–610）；`-Seconds 0` 被夹到 `1 s`。到点退出实测：1s/2s/3s/5s 全部按时 `exit 0`（见 §7 与 §4）。

**2d `-DryRun` 不建 socket / 不发包 / 不建日志 —— FAIL（口径不符，风险无）。**
插桩副本（在 `Get-PrimaryIpv4` 的 `Socket::new` 前加一行 `Write-Host`，唯一改动）：

```
DryRun（默认 BindIp=0.0.0.0）  → [INSTR] socket-new (Get-PrimaryIpv4)     ← 建了 1 个瞬时 socket
DryRun（-BindIp 192.168.100.157）→ （无 INSTR 输出）                        ← 0 个 socket
两个 DryRun 的 -LogPath        → Test-Path = False / False                 ← 未建日志
```

原因：L662–665 在 `$BindIp -eq '0.0.0.0'` 时无条件调 `Get-PrimaryIpv4`（L242–274，建 socket + `Connect` 选路），而 `-DryRun` 分支（L675）在这之后才 exit。“不建日志”“不发包”两条为真（`Send` 只出现在 L850/864/882/975，全部在 DryRun `exit` 之后）。**最小修复**：把 `$effectiveSrcIp` 的计算推迟到 `if ($DryRun) {}` 之后，或改成 `[System.Net.NetworkInformation.NetworkInterface]` 枚举取首选地址。

**2e `-Probe` 不建 socket / 不发包 —— FAIL（同上，且 Probe 必须建）。**
`-Probe` 的设计就是 `Test-UdpBind`×3 + `Test-MulticastJoin`×1（L550–553 → L367–396），插桩实测 4 次 `udpclient-new`。其中 `JoinMulticastGroup`（L389）会向链路发出 IGMP 成员报告——这也是包。没有建日志为真（Probe 在 L588 exit，早于 L667 的日志路径计算）。**最小修复**：把 L95 与 L537 的文案改成「不发伪造报文；会瞬时 bind 5512/4705 并 join 组播（触发一次 IGMP）」。风险等级低：独占占用者存在时，这种 bind 会以 WSAEACCES 失败（见 §4 的实测），不会抢走 StudentMain 的包。

## 3. `-NoListen` 语义 —— PASS

代码路径是硬分支：`if ($NoListen) { listenState='nolisten'; MulticastLoopback=$true }`（L775–778）**没有** `Bind`/`JoinMulticastGroup`；bind（L785）与 join（L803–804）都在 `else` 分支内。三份运行证据：

```
[done] 组播 ANNO 19（失败 0）；单播 关；收到 0 帧；...；listen=nolisten
CSV: 2026-12-06 05:00:48.296,TX,172.24.112.14:65482,225.2.2.1:5512,72,ANNO,...
     2026-12-06 05:00:53.074,TX,172.24.112.14:65482,...（19 条全 TX，0 条 RX）
```

源端口 65482 是首次 `Send` 时由内核隐式分配的临时端口（不是 5512），输出里也没有 `LISTEN=ok`——即「没有偷偷 bind 5512」。这一点要说清：`Send` 必然触发一次隐式 bind（OS 行为，无法避免），但它落在临时端口上，不会与 StudentMain 争 5512。

**缺陷 D1（不违反语义，但影响实战）**：`-NoListen` 下 `-BindIp` 完全不参与，只能用「到 225.2.2.1 的选路结果」决定出口网卡。本机 6 个 IPv4 里选中的是 `172.24.112.14`（WideWired/VNT），**不是**实验室网段 `192.168.100.157`——即从这台多网卡服务器发包，组播会从错误网卡出去，打不到 192.168.100.x 的学生。**最小修复**：`-NoListen` 且 `-BindIp` 为具体地址时，把发送 socket `Bind` 到 `(BindIp, 0)`（临时端口，仍不占 5512）。

## 4. 降级正确性 —— PASS

独立复现「5512 被 StudentMain 独占」（自写 holder，不用作者的 helper，绑 0.0.0.0:5603 不设 SO_REUSEADDR）：

```
[warn] BIND-FAILED：绑定 0.0.0.0:5603 失败，降级为只发（CSV 里记 listen=degraded）。原因：...Only one usage of each socket address...
[warn] LISTEN=degraded
EXIT=0
Kind Src                 Dst            Len Tag  Off14    Note
TX   172.24.112.14:49484 225.2.2.1:5512 72  ANNO c0a864de announce #1 ... listen=degraded   （后续 7 条同样）
```

不崩、exit 0、继续发、CSV 全部 `listen=degraded`。补充一个**对安全有利**的实测：占用者不设 SO_REUSEADDR 时，即使给 `-ReuseAddr`，bind 仍以 `WSAEACCES` 失败（`access permissions`）→ 降级；只有占用者自己也设了 SO_REUSEADDR，`-ReuseAddr` 才会成功（5605 双 reuse 实测 `已绑定 0.0.0.0:5605（listen=ok）`）。所以真实 StudentMain 若按默认独占绑定，`-ReuseAddr` **不会**把它的单播分走——工具 L50–51 的「抢端口」风险描述偏悲观，可补一句「仅当占用者也设了 SO_REUSEADDR 才会共享」。

小瑕疵：降级时横幅仍先打印 `[info] 监听 = 0.0.0.0:5603`，与后续 `listen=degraded` 并存，读日志时略易混。

## 5. CSV —— PASS

表头固定 11 列（L771）：`Timestamp,Kind,Src,Dst,Len,Tag,Off08,Off0C,Off14,Off20,Note`。实测四类行可区分：`TX`（组播/单播）、`RX`（5512 收包）、`RX4705`（4705 非 DENT）、`DENT`（收到 DENT 并回 SRNT）。

偏移列是**报文字节顺序的十六进制**，不是小端整数：`Off14 = c0a864de` 对应 192.168.100.222（小端整数化会是 `dea864c0`）；`Off08 = 01000000`（整数会写 1）。实现是 `Get-FieldHex` 原样拷 4 字节再 `x2`（L212–219），口径正确。

单播目的地址记录正确（同一拍两个目标交替，端口取 `-UnicastPort`）：

```
TX 172.24.112.14:56653 127.0.0.1:5621 72 ANNO 01000000 c0a864de unicast #1 ... listen=nolisten
TX 172.24.112.14:56653 127.0.0.2:5621 72 ANNO 01000000 c0a864de unicast #2 ... listen=nolisten
```

**缺陷 D3（注记，非 FAIL）**：`DENT` 行的 `Dst` 写的是「本机 IP:4705」——那是**收到的** DENT 的目的地址，而 SRNT 真实去向写在 Note 里（`dst=<学生IP>:4705`），字段与 Note 语义错位；`RX` 行的 `Dst` 恒填组播组地址，若学生把响应单播回我们的 5512，会被误标成「发往 225.2.2.1」。最小修复：RX/DENT 行把 Dst 留空或写 `-`，真实去向只放 Note。

## 6. 自检脚本本身 —— PASS（能失败），但工具内置 `-SelfTest` 有自证盲区

变异共 4 组，全部在副本上：

| 变异 | 预期 | 实测 |
|---|---|---|
| M1 `$testIp` 108→109（= +0x14 写错一个字节） | `-SelfTest` FAIL | `EXIT=1`；`[FAIL] ANNO 首个差异在字节 0x17 (offset 23)：mine=6d ref=6c`；另报 OONC 0x1F |
| M2 写入偏移 `0x14`→`0x15` | FAIL | `EXIT=1`；`[FAIL] ANNO 首个差异在字节 0x15：mine=c0 ref=a8` |
| M3 只改工具内 `REF_ANNO_HEX` 的 +0x0C（`00000000`→`deadbeef`） | 见下 | 工具 `-SelfTest` **PASS**（盲区）；验收脚本 `EXIT=1`：`[FAIL] T2c`、`[FAIL] T4c`、`汇总 PASS 20 / FAIL 2` |
| `-Seconds 400` | 夹到 300 | `持续时长 = 300 s（硬上限 300）`；脚本 T4f `[PASS]` |

M3 是这次审计最有价值的一处：模板是从 `REF_ANNO_HEX` 派生出来的，工具拿「mine vs 同一个 REF」比，**自己改自己时永远 PASS**。验收脚本因为另存了一份参考（`discovery_spoof_selftest.ps1:49`）才抓得住——所以「`-SelfTest` 绿」不能当作字节正确的证据，必须看验收脚本或第三方重建（本审计用了后者）。**缺陷 D2 / 最小修复**：把参考 hex 与模板分两处维护（例如模板写成字面量 72 字节，参考留 hex 串），或在 `-SelfTest` 里额外校验一个硬编码的 4 字节指纹。

验收脚本全量复跑（含实跑项 T5–T14，41 秒）：**`汇总：PASS 53 / FAIL 0 / SKIP 0`，`SELFTEST=PASS`，EXIT=0** —— 与作者自报一致，但我是在未改动源码、独立 holder（不走作者 helper）的前提下复现的。

## 7. 三项指定复跑原文

`-SelfTest`（EXIT=0）：

```
[ok] ANNO 与抓包原文逐字节一致
ANNO-HEX=414e4e4f01000000010000000000000000000000c0a8646c685e1900000000000000000001000000f85c1900747a2206ca010d009c5c1900d05e190076f07b6f03000080ec145500
[ok] SRNT 与抓包原文逐字节一致
SRNT-HEX=53524e54000001000e000000aa3a8dbe2b906645908ea29526218540971000000100000000000000871b
[ok] OONC 与抓包原文逐字节一致
OONC-HEX=4f4f4e430000010010000000196d6af9295bb946ab958a143ecddc26c0a8646c0100000001000000841b0000
SELFTEST=PASS
```

`-Probe`（EXIT=0，节选）：

```
[probe] 本机 IPv4 列表    : 198.18.0.1, 172.16.0.1, 172.24.112.14, 10.144.144.3, 192.168.100.157, 10.27.0.12
[probe] 默认 AdvertiseIp  : 172.24.112.14
[probe] bind 0.0.0.0:5512 (ReuseAddr=off) : OK
[probe] bind 0.0.0.0:5512 (ReuseAddr=on)  : OK
[probe] bind 0.0.0.0:4705                : OK
[probe] join 225.2.2.1（临时端口）      : OK
[probe] 占用 5512 的进程   : 无        [probe] 占用 4705 的进程   : 无
PROBE-BIND-PORT-NOREUSE=OK  PROBE-BIND-PORT-REUSE=OK  PROBE-BIND-4705=OK  PROBE-JOIN=OK  PROBE-DONE
```

`-NoListen -Seconds 5`（EXIT=0，节选）：

```
[info] -NoListen：只发包，不 bind、不 join 组播
[done] 组播 ANNO 19（失败 0）；单播 关；收到 0 帧（改挂命中 0）；DENT 0/SRNT 0；listen=nolisten
[hint] 恢复：停掉本脚本后学生可能仍挂在本方 IP 上，需重启 StudentMain 或等它重新发现真教师
（CSV 19 行全为 TX/ANNO/listen=nolisten，无 RX；Src 端口 65482 为临时端口）
```

## 剩余风险（不影响 PASS/FAIL，但真实使用必须知道）

1. **这是持续挟持，不是测量**：学生一旦改挂，恢复要靠它自己重新发现或重启 StudentMain；组播覆盖整个广播域，不只目标学生。若目标网段里还有真教师在用，双方会互抢（本工具的 250ms 比真教师的约 385ms 快）。
2. **`-DentReply` 在真实学生机必然绑不到 4705**（StudentMain 独占），只会打 `DENT-REPLY=BIND-FAILED` 后继续公告；要验 DENT→SRNT 得在教师机/隔离环境做。
3. **`-ReuseAddr` 的边界**：独占占用者 → 降级（安全）；占用者也设 reuse → 成功共享并可能分走单播（工具 L50–51 已提示）。
4. **审计自身副作用（如实披露）**：本审计在本机向 225.2.2.1:5512 / 224.50.50.42:4705 实发了约 70 份伪造 ANNO/OONC（NoListen、降级、单播、验收脚本各项），出口选路为 172.24.112.14（WideWired），未落在 192.168.100.0/24；DENT 注入走 127.0.0.1 回环。所有 CSV/变异副本只写 `%TEMP%\tool_audit\`，`src` 未改。
5. **未复盖**：`-AlsoOonc` 的 44B OONC 只做了字节比对与 T9 的发送证据，没有在外部抓包确认它是否被学生端消费；学生端对 `+0x18..+0x44` 那串句柄字段是否真的「不校验」，依据是静态逆向（`re-discovery-spoof-static.md:287`），本次没有做行为验证。

## 结论复述

字节层可信、无持久化面、句柄与时长可控、`-NoListen` 语义干净、降级路径安全、CSV 口径正确、验收脚本真的会红。**真实学生机上请只用 `-NoListen`**；两条 FAIL 是「文档说没 socket、实际有瞬时 socket」，改正文案或推迟 `Get-PrimaryIpv4` 即可，不阻塞使用。三条缺陷按优先级：D1（多网卡出口，影响能不能打中目标）> D2（自证盲区，影响能不能相信绿灯）> D3（CSV 语义，影响判读）。
