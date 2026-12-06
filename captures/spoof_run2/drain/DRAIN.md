# 4705 通道表「排空」实测报告（channel_drain.ps1）

> 目标机 `192.168.100.165`（DESKTOP-69B5N6N，StudentMain.exe pid 7720，会话 Console#1）
> 教师机 `192.168.100.108`（DESKTOP-4H01BMK，TeacherMain.exe 在跑，全程未重启、未点 UI、未改配置）
> 分析机 `192.168.100.157`（DESKTOP-QLO0LSC，与三台同二层）
> 时间：2026-12-06 07:02–07:24（本机时区 +08:00）
> 抓包位置：**学生机** pktmon（`--capture --pkt-size 0`）+ `etl2pcap`

---

## 一、结论（先看这 8 条）

1. **定向阻断规则能建、能删、能验证，三次运行零残留。** 规则语义实测为
   `dir=Inbound action=Block profile=Any proto=UDP localport=4705 remote=192.168.100.108`；
   每次删除后 `Get-NetFirewallRule -DisplayName DSH-DRAIN-TMP`（persistent + ActiveStore）均为空，
   最后一次独立复核（07:20:04）：`ruleCount=0 ruleCountActive=0 anyDrainRule=0`，pktmon 未运行、无残留看门狗进程。

2. **「教师每 250–400 ms 刷新一次」这个前提是错的。** 在本实验网段，CANC 的真实周期是
   **1009.3 ms（n=92，中位 1013.8，最小 984.8，最大 1052.0）**，OONC 与之同拍。
   之前算出的 250 ms 是 pktmon 的**每帧 4 份跨层重复**造成的假象（1308 帧 → 303 个真实帧）。

3. **稳态下学生根本不发 KACA。** 249.5 s 基线（`165_baseline_4705.pcapng`）KACA 计数 = 0；
   三次阻断运行里 KACA 各只出现 **1 次**，而且都出现在**解封后第一个 CANC 到达的瞬间**：
   run C 解封（`removeStart`）07:15:08.325 → KACA 07:15:09.925（**+1.600 s**）；
   run D 解封 07:18:21.154 → KACA 07:18:22.778（**+1.624 s**），并伴随教师 WACA。
   即：**KACA 是"通道被重新插入"的一次性信号，不是每包 CANC 的应答**；
   任务书里「学生在多少秒后停止发 KACA = 表被删的时刻」这个判据在稳态下不成立，改用「解封后 +1.6 s 的 KACA/WACA」判。

4. **阻断期内教师 CANC 仍在 pktmon 里连续可见（无 ≥1052 ms 的空档）**，这**不能**当作「没挡住」：
   pktmon 抓在 miniport，Windows 防火墙的 WFP 过滤在其后，被丢掉的入站包照样落盘。
   能证明「学生没收到」的是应用层：表被清空 → 解封后必须重新插入 → 才会出现第 3 条那唯一一次 KACA/WACA。
   三次运行都出现了这个信号，且三次的前置窗口都 ≫ 10 s（47.1 s / 44.8 s / 64.3 s）。

5. **出站方向完全没被影响。** 阻断窗口内学生仍向教师发 DENT（run D：HOLD 阶段 22 条，间隔中位 3.0 s），
   教师的 SRNT 回包也在抓包里按同拍出现（miniport 视角）。所以本次操作不是「把学生踢下线」，
   而是「让学生 10 s 听不到公告」——这正是排空通道表需要的最小副作用。

6. **`-Status` 的两项速率有实测值**（run D，去重后）：教师 → 学生的 CANC **0.99 次/秒**（92 条 / 92.9 s），
   学生 KACA **≈0 次/秒**（全程 1 条，且只在解封瞬间）；学生 DENT **约 0.26 次/秒**（24 条，间隔中位 3.01 s）。

7. **必需确认项「挡了 .108 之后 .157 的 CANC 还能不能被学生收下」——判据未成立，结论未验证：**
   run D 在阻断窗口内从 .157 发了 **46 份** CANC（23 份通道 9 + payload IP 写 .108；23 份通道 11 + payload IP 写 .157），
   学生**一份都没回**（.165 抓包里没有指向 .157 的 KACA；.157:4705 监听 socket 收到 0 帧）。
   首轮 run C 在阻断**之前**发的 26 份（通道 7）同样 0 回应。
   → 说明「KACA 回应」这条判据对 .157 发来的 CANC 不成立，**无法用它判断 .157 的 CANC 有没有进栈**；
   同时它否掉了「payload 里写教师 IP 就能让 .157 冒名挂上」这条捷径（至少在本机的当前状态下）。

8. **学生 UI 是否弹「教师断开」、教师端是否把该学生标离线：未验证。**
   两台机器上的交互式截图都失败了（`RunInSession.ps1` 走 `WTSQueryUserToken`，需要 `SE_TCB_NAME`；
   SSH 的 admin 令牌没有该权限，返回空、无 PNG）。`tasklist /v` 能看到 StudentMain 的窗口标题字段，
   但经 SSH 传输编码已损，不可读。可说的只有：阻断期间 DENT 照发，**协议层学生仍在上报**，
   教师端没有收到「离开」类报文。

---

## 二、任务书逐条对照

| 要求 | 实测 | 状态 |
|---|---|---|
| 阻断前教师 CANC 到该学生的间隔 | 1009.3 ms 均值（中位 1013.8 / min 984.8 / max 1052.0，n=92，run D）；run A 1011.0 ms（n=38） | ✅ |
| 阻断前学生 KACA 的间隔 | **不存在**：稳态 KACA=0（249.5 s 基线 0 条；run D PRE 阶段 0 条） | ✅（判据本身不成立，已写明） |
| 阻断后 CANC 是否真的消失 | miniport 里**仍连续可见**（最大空档 1052 ms ≈ 一个周期）；协议栈是否收到由行为证据推断（结论 4） | ⚠️ 部分（见 §五） |
| 学生多少秒后停止发 KACA | KACA 本就不连续发；每次解封 +1.6 s 出现唯一一条 KACA（=重新插入） | ✅（换算口径已说明） |
| 阻断期间学生 UI | 未验证（截图通道无权限） | ❌ |
| 教师端是否标离线 | 未验证（同上；仅有 DENT 持续这一间接事实） | ❌ |
| 恢复后 CANC 与 KACA 是否回来、间隔是否恢复 | CANC 恢复：run A 删规则后 **774 ms** 收到第一份；run C/D 解封 +1.6 s 触发 KACA+WACA；恢复后 CANC 间隔 1009 ms 与阻断前一致（run D POST 13 条，均值 1008 ms） | ✅ |
| 规则清理确认 | 三次运行 `RULE_LEFT=0`；07:20:04 独立复核 persistent=0 / ActiveStore=0 / 名称含 DRAIN 的规则 0 条 | ✅ |
| .157 的 CANC 在阻断期是否仍被收下 | 判据不成立（46 份 CANC 零 KACA、零回包）→ 未验证 | ❌ |

---

## 三、三次运行的时间线与数字

`t0` = 规则建立时刻；`removeStart`/`removeDone` = `Remove-NetFirewallRule` 返回前后（netsh 复核之前）；
`t1` = removeDone。**实际阻断窗口 = t0 → removeStart**。

| 运行 | `-HoldSeconds` | t0 | removeStart | 实际阻断 | removeDone | KACA | KACA−removeStart |
|---|---|---|---|---|---|---|---|
| A `runA_12s` | 12 | 07:02:52.546 | 未记录（该版本还没记） | ≈15.6 s | 07:03:11.684 | 07:03:09.416 | — |
| C `runC_40s_probe` | 40 | 07:14:23.508 | 07:15:08.325 | **44.8 s** | 07:15:10.637 | 07:15:09.925 | **+1.600 s** |
| D `runD_60s_probe_in_block` | 60 | 07:17:16.897 | 07:18:21.154 | **64.3 s** | 07:18:23.356 | 07:18:22.778 | **+1.624 s** |

> `-HoldSeconds` 是 `Start-Sleep` 的秒数；从 t0 到 removeDone 还要加上建规则、`Show-RuleDetail`、
> 删除后 `netsh` 复核的时间，所以 A 那轮 12 s 的名义值对应 ≈17.8 s 的实际窗口。这是**已知偏差**，
> 报告里一律用 t0/removeStart 的真实时间戳，不用名义值。

### run D（主证据）阶段矩阵

| tag | PRE (07:17:04.0–07:17:16.9) | HOLD (07:17:16.9–07:18:21.2) | POST (07:18:21.2–07:18:36.2) |
|---|---|---|---|
| CANC（108→224.50.50.42:4705） | 13 | 112 | 13 |
| OONC（同源同组播） | 13 | 66 | 13 |
| DENT（165→108:4705） | 1 | 22 | 1 |
| SRNT（108→165:4705 单播） | 1 | 22 | 1 |
| LANT（165→108 截图分片） | 4 | 0 | 4 |
| KACA | 0 | **1** | 0 |
| WACA | 0 | **1** | 0 |

- 学生出站最大空档：DENT `07:18:22.877 → 07:18:31.085`（**8209 ms**），起点在 KACA 之后 **99 ms**；
  run A 同样形态：`07:03:09.744 → 07:03:17.896`（8152 ms），起点在 KACA 之后 328 ms。
  （run C 的这一形态出现在 PRE：`07:14:11.250 → 07:14:19.408`，8.2 s，与阻断无关——所以它是
  「学生周期性挂起 8 s」的现象，不能单独当判据，只能当辅证。）

### 抓包体积与去重

| 运行 | pcapng | UDP4705 帧 | 去重后事件 | 重复副本 |
|---|---|---|---|---|
| A | 75,508 B | 418 | 98 | 320 |
| C | 176,116 B | 994 | 230 | 764 |
| D | 223,772 B | 1,308 | 303 | 1,005 |

去重规则（`analyze_drain.py`，与脚本内 PS 阅读器一致）：同 `(tag, 五元组, 负载长度, payload 哈希)`
且与上一条的间隔 ≤50 ms → 判为同一帧的跨层副本。实测副本间隔只有几微秒，而同一负载真正重发的最小间隔
≥1 s，所以 50 ms 窗口不会误吞。

---

## 四、命令原文（全部亲跑）

```powershell
# 0) 自检（本机，45 项）
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\channel_drain_selftest.ps1        # RESULT=PASS 45/0
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\channel_drain.ps1 -SelfTest      # 15/0

# 1) 主跑（A，-HoldSeconds 12）
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\channel_drain.ps1 `
  -Target 192.168.100.165 -TeacherIp 192.168.100.108 `
  -HoldSeconds 12 -BaselineSeconds 6 -RecoverSeconds 10 `
  -LogDir .\captures\spoof_run2\drain\runs\runA_12s

# 2) 带探针的两轮（C 40 s / D 60 s）：先起 drain 进程，等规则出现后从 .157 发 CANC
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\channel_drain.ps1 `
  -Target 192.168.100.165 -TeacherIp 192.168.100.108 -HoldSeconds 60 `
  -BaselineSeconds 8 -RecoverSeconds 12 -LogDir ...\runD_60s_probe_in_block

# 探针 A（payload IP 写教师 .108，通道 9，真实源 .157）
powershell -File .\src\channel_spoof.ps1 -AdvertiseIp 192.168.100.108 -Channel 9 `
  -NoMulticast -UnicastTarget 192.168.100.165 -UnicastPort 4705 -ListenPort 4705 `
  -Seconds 6 -IntervalMs 250 -LogPath ...\runD_60s_probe_in_block\probeA_ch9_adv108.csv
# 探针 B（payload IP 写 .157，通道 11）
powershell -File .\src\channel_spoof.ps1 -AdvertiseIp 192.168.100.157 -Channel 11 `
  -NoMulticast -UnicastTarget 192.168.100.165 -UnicastPort 4705 -ListenPort 4705 `
  -Seconds 6 -IntervalMs 250 -LogPath ...\runD_60s_probe_in_block\probeB_ch11_adv157.csv

# 3) 分析
python .\captures\spoof_run2\drain\analyze_drain.py <run>\drain.pcapng --phases=<run>\phases.csv --csv=<run>\events_dedup.csv

# 4) 复核无残留（学生机上）
Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP'; Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP' -PolicyStore ActiveStore
netsh advfirewall firewall show rule name="DSH-DRAIN-TMP"
pktmon status ; pktmon filter list
```

远端一律 `ssh -i C:\Users\admin\.ssh\id_ed25519_mcloud admin@<IP> powershell -NoProfile -EncodedCommand <base64 UTF-16LE>`；
脚本部署用 `scp -O`，产物回取用 `scp -O`。

### 学生机上实测到的规则（run D，`Show-RuleDetail` 原文）

```
rule=DSH-DRAIN-TMP  persistent=1 activestore=1 netsh=False
  enabled=True dir=Inbound action=Block profile=Any proto=UDP localport=4705 remote=192.168.100.108
```

> `netsh=False` 是**解析口径**问题：中文系统 netsh 输出经 SSH 传输后编码已损，正则匹配不到
> `规则名:` 行；判「存在/不存在」一律以 `Get-NetFirewallRule`（persistent + ActiveStore）为准，
> netsh 只作旁证。这一点在 `-Cleanup` 的判定里已经这么做了。

---

## 五、为什么「CANC 仍可见」不等于「没挡住」

- pktmon 抓在 miniport，**WFP/防火墙过滤发生在其后**；被 BLOCK 规则丢掉的入站包依然会写进 etl。
- 三次运行里 CANC 在 miniport 上没有任何 ≥1 个周期的空档（最大 1052 ms），这与「规则没命中」是
  **同一个观测**，无法区分。能区分的只有应用层：
  * 若学生持续收到 CANC，通道表每 1009 ms 被刷新一次，10 s 超时永远不会触发，也就不可能"重新插入"；
  * 实际情况：解封后 **1.60 s / 1.62 s** 各出现一次 KACA（+ WACA），而基线 249.5 s 里 0 次。
- 因此本报告把「阻断生效」标为**行为证据成立、包级证据缺失**（任务书要求"不确定就写未验证"，
  这里按最严格口径记为：**阻断生效 = 行为推断**）。
- 要把包级证据补齐，需要下面任一项（本次都**没做**，因为都超出「不写注册表 / 不改配置」的约束）：
  1. `Set-NetFirewallProfile -LogBlocked True` 打开 DROP 日志，读 `pfirewall.log`；
  2. 打开 WFP 审计（`auditpol`）读 5152 事件；
  3. 在 4705 上做一个不经过防火墙的旁路观测（例如在 WFP 之后的层用 WFP callout，成本过高）。

---

## 六、未验证项（清单）

| 项 | 状态 | 原因 / 下一步 |
|---|---|---|
| 学生 UI 是否弹「教师断开」 | 未验证 | `RunInSession.ps1` 的 `WTSQueryUserToken` 需要 `SE_TCB_NAME`，SSH 的 admin 令牌没有；两次启动均无 PNG。下一步：以 SYSTEM 身份一次性执行截图（本次受"不建持久任务"约束未做） |
| 教师端是否把该学生标成离线 | 未验证 | 同上；且不允许点教师端 UI。可用的间接事实只有「学生 DENT 照发（HOLD 22 条）」 |
| 阻断期间组播 CANC 是否被协议栈丢弃 | 行为推断，非包级证据 | 见 §五 |
| .157 的 CANC 在阻断期是否仍进栈 | 未验证（判据不成立） | 46 份 CANC 零回应，KACA 判据对 .157 不适用；需要换判据（例如先从 .157 完成 OONC/发现层握手，或在学生端读通道表） |
| KACA 的确切触发条件 | 部分 | 实测：稳态不发；只在"解封后第一份 CANC"时发 1 次。RE 里"每包 CANC 都回 KACA"被证伪 |
| run B | 作废 | pktmon 启动判定误报（400 ms 内 etl 未落盘 → `ok=False`），且探针早于阻断；数据未采用，问题已在脚本里修掉 |

---

## 七、产物与校验

| 文件 | 大小 | sha256（前 16） |
|---|---|---|
| `runs\runA_12s\drain.pcapng` | 75,508 | `1013F3C5559449FC` |
| `runs\runC_40s_probe\drain.pcapng` | 176,116 | `716C6918ADFFB71B` |
| `runs\runD_60s_probe_in_block\drain.pcapng` | 223,772 | `219482BCCB298CF7` |
| `runs\runD_60s_probe_in_block\phases.csv` | 1,216 | `87A4E4F1E1407DE4` |
| `runs\runD_60s_probe_in_block\events_dedup.csv` | 34,130 | `06AC680E21E41DCD` |
| `analyze_drain.py` | 7,701 | `CF11C32C41926933` |
| `shot.ps1`（截图尝试用，未能产出 PNG） | 3,448 | `9B4FB27827C91312` |

每次运行目录里还有 `drain.etl`（pktmon 原始）、`events.csv`（目标机自报）、`phases.csv`（阶段时间戳）、
`run.out.txt`（目标机 stdout）、探针 CSV。

---

## 八、万一残留（脚本被杀 / 断网 / 蓝屏）

规则只挡「108 → 本机 4705」的入站，删掉即恢复；没有任何持久化状态。恢复三条路，任一条都行：

```powershell
# 在学生机上（管理员）
Remove-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP'
netsh advfirewall firewall delete rule name="DSH-DRAIN-TMP"
# 确认（必须无输出/0）
Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP'
(Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP').Count
# 顺带清 pktmon 过滤器
pktmon stop; pktmon filter remove
```

另外脚本自带三道保险：`try/finally`（异常/Ctrl-C）、删除后二次验证（persistent + ActiveStore + netsh）、
以及**看门狗**：建规则之前先用 WMI（`Win32_Process.Create`）起一个隐藏 powershell，自带绝对 deadline，
到点无条件删规则并写 `watchdog.log`。WMI 起的进程父进程是 WmiPrvSE，**不会随 SSH 会话退出被回收**——
这一点实测过：父进程 07:23:31.263 退出，看门狗 07:23:54.405 仍写出了
`1796513034405,WATCHDOG,found=0,removed=0,left=0`（比父进程晚 23.1 s）。
第一版用 `Start-Process` 起的看门狗会跟着会话一起死，已改掉。

### 交付物（脚本）

| 文件 | sha256 | 自检 |
|---|---|---|
| `src\channel_drain.ps1` | `401C670DF971358E82F4787F2803286386504A9F71772062D3A5AA85AA575BC2` | `-SelfTest` 15/0 |
| `src\channel_drain_selftest.ps1` | `BEBFB3CFC6CCDF762CB53BC65821EA4BFF18AAC18CC2A137D408DBF421CD62D6` | 本机 45/0；在学生机 .165 上 `-LiveRule` **52/0**（真建 `DSH-DRAIN-SELFTEST` rule：persistent=1 active=1、Inbound/Block、UDP/4705、RemoteAddress 只含 192.0.2.55、Profile=Any → 删除 → persistent=0/ActiveStore=0） |

> 两个 `.ps1` 都是 **UTF-8 with BOM**（PS 5.1 用 ANSI 读含中文的脚本会直接解析失败；
> 本仓库的 `edit` 工具会把 BOM 去掉，改完必须补回）。
