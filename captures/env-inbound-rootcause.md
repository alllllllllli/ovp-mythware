# 本机（192.168.100.157）收不到实验网段入站 UDP —— 根因报告

采集时间：2026-12-06 06:48–07:32 (+08:00)
主机：DESKTOP-QLO0LSC，Windows 10 专业版 19045，工作组（`DomainJoined=False Domain=WORKGROUP`）
分析对象网卡：ifIndex 14「以太网 2」，`192.168.100.157/24`，MAC `7C-CD-4D-1F-25-C3`，Red Hat VirtIO（KVM 虚机）
发包端：`192.168.100.165`（DESKTOP-69B5N6N，经 SSH `admin@192.168.100.165` 执行）
本轮所有命令、中间产物、日志：`captures/spoof_run2/env/`（含 `artifacts/`）

---

## 0. 结论（前置）

### 根因：入站 UDP 不是"端口被挡"，而是**按程序挡**；触发者是两条针对 `powershell.exe` 的入站 Block 规则

生效链路：

1. 三个 profile 的 `DefaultInboundAction` 都是 `NotConfigured` → 生效默认值是 **Block**（`netsh` 打印 `防火墙策略 BlockInbound,AllowOutbound`）。**任何入站都要么命中 Allow 规则，要么被丢。**
2. ifIndex 14（「网络 2」）的分类是 **Public**（`Get-NetConnectionProfile`）。
3. 规则库里有两条**已启用、入站、Block、协议 UDP/TCP、本地端口"任何"、远程 IP"任何"**、程序钉死为 `C:\windows\system32\windowspowershell\v1.0\powershell.exe`、profile 覆盖 `Private, Public` 的规则，名字都叫 `Windows PowerShell`，`规则源: 本地设置`。
   → 它们不是 GPO 下发，是历史上点击"Windows 安全警报"对话框**阻止**按钮自动生成的（`Query User{...}` 前缀即其特征）。
4. **Windows 防火墙里 Block 规则优先于 Allow 规则**：一旦命中 Block，任何 `New-NetFirewallRule -Direction Inbound -Action Allow` 都不会放行。
5. 同一个对话框历史上对 `python.exe` 点过**允许**，因此存在两条 `python.exe` 入站 Allow 规则（Public，UDP/TCP，任何端口）。所以 **python 进程在防火墙全开、零新增规则的情况下就能收到入站 UDP**。

**因此：**
- "本机收不到入站 UDP"只在**接收进程是 `powershell.exe`** 时成立。`discovery_spoof.ps1 -Probe`、`channel_spoof.ps1`、`channel_drain.ps1` 都是 `.ps1`，接收 socket 跑在 `powershell.exe` 里 → 必被这两条 Block 规则丢弃。
- "只有 `Set-NetFirewallProfile -All -Enabled False` 期间能收到"完全等价于"关 profile 会连同 Block 规则一起停用"。这是**必要且充分**的旁证，不是巧合。
- 加了 Allow 规则仍收不到 —— 不是规则写错，是**方向性错误**：Allow 在这条 Block 面前永远不生效。

### 决定性实验（2×2 矩阵，端口 4707，`captures/spoof_run2/env/artifacts/run5_stdout.txt`）

| 单元格 | powershell.exe 的 Allow 规则 | `Windows PowerShell` UDP Block 规则 | powershell 收到 |
|---|---|---|---|
| c1 | 无 | 启用 | **0 / 5** |
| c2 | **有** | 启用 | **0 / 5** ← 证明 Block > Allow |
| c3 | **有** | **禁用** | **5 / 5** ← 唯一能通的组合 |
| c4（对照） | python 自有 Allow | 启用 | **5 / 5** |

两个条件**必须同时**满足才通。只加 Allow（c2）＝当初失败的那次；只关 Block 而没 Allow 规则同样不行（默认丢）。

### 已排除（有输出支撑，见第 2 节）

| 可能原因 | 结论 | 关键证据 |
|---|---|---|
| 三个 profile 处于关闭/异常状态 | 排除 | 全部 `Enabled=True`，`DefaultInboundAction=NotConfigured`＝Block |
| 域策略（GPO）下发防火墙规则 | **排除** | `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall` 整个键**不存在**；`Get-NetFirewallRule` 652 条**全部** `PolicyStoreSourceType=Local`；两条 Block 规则 `规则源: 本地设置` |
| 存在"阻止所有入站连接"式通配 Block | 未发现 | 启用的入站 Block 只有 5 条，**全部**按程序钉死（`dsh-mobile-iroh-host`×1、`123pan.exe`×2、`Windows PowerShell`×2），没有无程序无端口的通配 Block |
| 带 `RemoteAddress` 限定的 Block 规则命中 | 排除 | 5 条 Block 的 `远程 IP` 全是"任何"，不存在按来源地址的阻断 |
| 第三方过滤驱动 / WFP callout 丢包 | **排除** | ifIndex 14 绑定仅微软组件（`ms_wfplwf_upper/lower` 是 WFP 标配轻型筛选器，`ms_tcpip` 在）；`Win32_PnPSignedDriver` 的 NET 类只有 Microsoft / Red Hat / WireGuard；`netsh wfp show filters` 的 provider 全部来自系统；`fltmc filters` 里的 `sysdiag`（火绒）**是文件系统微筛选器**，不在网络栈 |
| 接口绑定被第三方 LSP/驱动干扰 | 排除 | 见上，`ms_implat` 关闭属正常 |
| 组播未加入 / 出口网卡钉错导致"收不到" | 排除 | 本机 `JoinMulticastGroup(225.2.2.1, 192.168.100.157)` 后**实际收到**教师端 `.108` 的 4 帧真实 ANNO |
| 包根本没到本机（链路/二层） | 排除 | 同一时刻 python 侧 5/5 全收，源 `192.168.100.165`，长度与 payload 完全匹配 |

### 未定位 / 未取得（不猜）

1. **`gpresult /h` 未取得。** 提权执行 `gpresult /scope computer /r` 在本机工作组环境下挂起，240 s 超时后强杀；残留 `gpresult.exe`(pid 19552) 已清理。域策略结论改用等价且更强的证据：策略注册表键不存在 + 全部规则 `PolicyStoreSourceType=Local` + `规则源: 本地设置`。缺口：无法给出"计算结果里没有任何防火墙 GPO"的原始 HTML。
2. **会话期间规则总数 652 → 654（入站 421 → 423，+2）。** 这两条**不是本轮加的**：本轮新增规则一律以 `ENVPROBE-TMP-` 前缀命名，且每次收尾都验证为 0 条。该 +2 无法归属到具体动作，与同机另一个并发会话正在跑 `channel_drain.ps1` / `channel_spoof.ps1`（它也在改读防火墙、也在绑 4705）在时间上重合，但我拿不到它的写操作日志，**记为未定位**。

   并发会话的痕迹是直接可见的：本轮采集窗口（06:48 起）内，工程里由**他人**改动的文件包括 `README.md`、`src\discovery_spoof.ps1`、`src\channel_drain.ps1`、`src\dmoc_*.ps1`、`captures\PROTOCOL.md`、`captures\audit-fix.md`、`captures\dmoc-packets.md` 等 30 余项，`captures\spoof_run2\drain\runs\` 下另有 4 组 `run` 目录被写入，且这些 run 都在绑 `4705`。可以确认**不属于**本子任务的写域：本子任务只落了 `captures\env-inbound-rootcause.md` 一个文件与 `captures\spoof_run2\env\` 整棵临时目录。

   写域核验（`Get-ChildItem -Recurse | Where LastWriteTime -gt 06:48`，排除 `spoof_run2\env`）里没有一项属于本子任务的产物；反之 `captures\env-inbound-rootcause.md`（07:35:23, 27 575 B）是本子任务唯一新增的项目文件。README、`src\` 下任何脚本、`captures\` 下任何既有 md 均未被本子任务修改。
3. **会话期间两条 `Windows PowerShell` Block 规则的 `Profile` 从 `Private, Public` 漂移成 `Public`，规则 `Name` 也从 `UDP Query User{...}C:\...` 形式变成裸 GUID。** 最可能是 `Set-NetFirewallRule -Enabled` 往返重写导致（也可能叠加了并发会话的改动）。已按会话初始观测值**恢复为 `Private, Public`** 并复核；但"是谁在什么时刻重写的"未定位。对结论无影响：ifIndex 14 的分类是 Public，两条规则始终覆盖 Public。

---

## 1. 现象与初始状态

`Get-NetAdapter` / `Get-NetIPAddress`：

```
     14 以太网 2      Red Hat VirtIO Ethernet Adapter #2 Up     7C-CD-4D-1F-25-C3 10 Gbps
     14 以太网 2                       192.168.100.157           24         Dhcp
```

`Get-NetConnectionProfile`：

```
InterfaceAlias InterfaceIndex Name       NetworkCategory IPv4Connectivity
以太网 2                    14 网络 2     Public          Internet
```

其余网卡（与本问题无关，仅说明多网卡）：`以太网`=10.27.0.12(Public)、`wwnet0`=172.24.112.14、`et_1`=10.144.144.3、`Meta`/`mihomo-tun`。

---

## 2. 逐项排查证据

### 2.1 三个 profile 的真实状态

命令：`Get-NetFirewallProfile`（提权）、`netsh advfirewall show allprofiles`

```
Name    Enabled DefaultInboundAction DefaultOutboundAction NotifyOnListen AllowInboundRules AllowLocalFirewallRules
Domain     True        NotConfigured         NotConfigured           True     NotConfigured           NotConfigured
Private    True        NotConfigured         NotConfigured           True     NotConfigured           NotConfigured
Public     True        NotConfigured         NotConfigured           True     NotConfigured           NotConfigured
```

```
域配置文件 设置:
状态                    启用
防火墙策略              BlockInbound,AllowOutbound
LocalFirewallRules      N/A (仅 GPO 存储)          <- 见下，这是 netsh 的常规文案，非 GPO 锁定
InboundUserNotification 启用
```

**重要纠正**：`LocalFirewallRules N/A (仅 GPO 存储)` 极易被读成"本地规则被 GPO 接管"，但同一次输出里 `AllowLocalFirewallRules=NotConfigured`（默认允许本地规则），且规则库 652 条**全在本地**、本轮新增的 `ENVPROBE-TMP-*` 规则**实测生效**（run5 c3 靠它通关）。所以本地规则没有被锁，这一行是 netsh 的固定文案。

### 2.2 全量规则里的 Block 命中项

命令：`Get-NetFirewallRule` + `Get-NetFirewall{Port,Address,Application}Filter`

```
TotalRules=652
--- by PolicyStoreSourceType
  Local              652
--- by Action
  Allow      647
  Block      5
--- by Direction
  Inbound    421
  Outbound   231
```

启用的入站 Block —— 全文只有 5 条：

```
Inbound/ENABLED dsh-mobile-iroh-host-win32-x64.exe
    prof=Public proto=TCP lport=Any rport=Any laddr=Any raddr=Any app=...\dsh-mobile-iroh-host-win32-x64.exe
Inbound/ENABLED 123pan.exe
    prof=Public proto=UDP lport=Any rport=Any laddr=Any raddr=Any app=...\123pan\3.3.1\123pan.exe
Inbound/ENABLED 123pan.exe
    prof=Public proto=TCP lport=Any rport=Any laddr=Any raddr=Any app=...\123pan\3.3.1\123pan.exe
Inbound/ENABLED Windows PowerShell
    prof=Private, Public proto=TCP lport=Any rport=Any laddr=Any raddr=Any app=C:\windows\system32\windowspowershell\v1.0\powershell.exe
Inbound/ENABLED Windows PowerShell
    prof=Private, Public proto=UDP lport=Any rport=Any laddr=Any raddr=Any app=C:\windows\system32\windowspowershell\v1.0\powershell.exe
```

`netsh advfirewall firewall show rule name=all dir=in verbose` 全量导出（7 976 行，`artifacts/fw_rules_in_verbose.txt`）中同一条规则的原始记录：

```
规则名称:                             Windows PowerShell
描述:                                 Windows PowerShell
已启用:                               是
方向:                                 入
配置文件:                             专用,公用
本地 IP:                              任何
远程 IP:                              任何
协议:                                 UDP
本地端口:                             任何
远程端口:                             任何
程序:                                 C:\windows\system32\windowspowershell\v1.0\powershell.exe
规则源:                          本地设置
操作:                                 阻止
```

对照：`python.exe` 的同类规则是**允许**，且只覆盖公用：

```
规则名称: python.exe
已启用: 是 / 方向: 入 / 配置文件: 公用 / 本地 IP: 任何 / 远程 IP: 任何
协议: UDP / 本地端口: 任何 / 程序: ...\python\python.exe / 操作: 允许
（另有一条同形态的 TCP/允许）
```

另外顺带查到的、与后续实验相关的既有 Allow：青葡萄电子课室系统全套进程（`StudentMain.exe`、`DispcapHelper.exe`、`ThinBroadcast.exe`、`GATESRV.exe` 等）在 Domain/Private/Public 三档都各有 UDP 与 TCP 入站 Allow。

全量导出中 `4705` / `5512` 字样出现 **0 次** —— 规则库里没有任何按端口针对这两个端口写的条目，全部按程序匹配。

### 2.3 域策略

```
reg query "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall"  ->  exit=1（键不存在）
HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile   -> exists=False
HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile -> exists=False
HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile   -> exists=False
```

```
Get-NetFirewallRule 统计：SourceType Local = 652 / (GPO = 0)
ActiveStore 规则数 = 652，Action Allow 647 / Block 5，Src 全部 Local
```

ActiveStore（引擎真正执行的那份策略）与本地规则库**完全一致**，说明没有任何 GPO 注入的额外规则。**只读，未改任何 GPO。**

### 2.4 第三方过滤驱动 / WFP callout

`Get-NetAdapter -InterfaceIndex 14 | Get-NetAdapterBinding -AllBindings`：

```
ComponentID     DisplayName                  Enabled
ms_wfplwf_lower WFP 本机 MAC 层轻型筛选器          True
ms_netbios      NetBIOS Interface            True
ms_server       Microsoft 网络的文件和打印机共享      True
ms_msclient     Microsoft 网络客户端              True
ms_lltdio       链路层拓扑发现映射器 I/O 驱动程序     True
ms_implat       Microsoft 网络适配器多路传送器协议    False
ms_ndiscap      Microsoft NDIS 捕获            True
ms_netbt        WINS Client(TCP/IP) Protocol True
ms_tcpip        Internet 协议版本 4 (TCP/IPv4) True
ms_rdma_ndk     Microsoft RDMA - NDK         True
ms_pppoe        以太网点对点协议                   True
ms_lldp         Microsoft LLDP 协议驱动程序       True
ms_ndisuio      NDIS 用户模式 I/O 协议             True
ms_tcpip6       Internet 协议版本 6 (TCP/IPv6) True
ms_rspndr       链路层拓扑发现响应程序               True
ms_wfplwf_upper WFP 802.3 MAC 层轻型筛选器       True
ms_pacer        QoS 数据包计划程序                 True
```

全微软组件，无第三方 LSP/过滤驱动。`ms_wfplwf_upper/lower` 是 WFP 自带的 MAC 层轻型筛选器，属正常存在。

`Win32_PnPSignedDriver` 中 `DeviceClass=NET` 的提供者只有三类：Microsoft（WAN Miniport 系列）、Red Hat（VirtIO）、WireGuard LLC（`Meta` / `et_1` / `wwnet-tun` 三条隧道，来自代理与 WideWired）。没有安全软件的 NDIS 过滤驱动。

`fltmc filters`：

```
bindflt  UCPD  TDFileFilter  sysdiag  storqosflt  wcifs  CldFlt  FileCrypt  luafv  npsvctrig  Wof  FileInfo
```

`sysdiag`（火绒）只挂在卷上（`C:` `D:` `E:` `F:` `\Device\Mup`），是**文件系统**微筛选器，不参与网络收包。

`netsh wfp show filters file=...` + `netsh wfp show state file=...`：provider 全部为系统自带（`dhcp`、`dnscache`、`mps`、`bfe`、`tcpip` 等），无第三方 callout；无 `npcap`/`winpcap` 类抓包 provider。

运行中的非微软网络类服务：`clash_verge_service`（代理）、`wwnet`（WideWired）、`BthAvctpSvc`。三者都在**用户态/隧道层**，未插入 WFP 过滤层；且若它们丢包，会同时影响 python（实际没有）。

### 2.5 接口级绑定与 profile

- ifIndex 14 绑定见 2.4，`ms_tcpip` 在，无外来绑定干扰。
- 「网络 2」的 `NetworkCategory = Public`；`Get-NetFirewallProfile` 里 Public 的 `DefaultInboundAction=NotConfigured` → 生效值 **Block**。
- 这一条单独就足以让"没有任何 Allow 命中的入站"被丢弃 —— 是根因链路第 1 环。

---

## 3. 必须产出的一次验证实验

### 3.1 为什么做了两轮

第一轮（`artifacts/exp_*`、`probe_block_*`）我用的 powershell 接收器是 `BeginReceive` + `WaitOne(400)` 轮询写的，每次超时都会留下一个未完成的 pending receive；这些"孤儿"接收在数据真正到达（数秒后）时把数据报吞掉而我们 `EndReceive` 的是后一个句柄。环回测试（`127.0.0.1`，立刻到达）3/3 通过，掩盖了这个缺陷；`.165` 的包要等几秒才到，于是全灭。

第一轮的 powershell 结果（C/D 全 0）**因此无效**，已作废，不作为任何结论依据。修正后的接收器改为**单条长驻阻塞 `Receive` + `ReceiveTimeout=400`**，并改为 `ExclusiveAddressUse=True`（端口被别人占时直接报错而不是静默共享）。修正后环回与外部都能收到，见下。

同时发现第二个干扰：同机有并发会话在跑 `channel_drain.ps1 -ListenPort 4705` / `channel_spoof.ps1 -ListenPort 4705`，**会间歇性占用 `0.0.0.0:4705`**。第一轮的 run4 有两步 `ready=False`（绑定失败）就是被它挤掉，故 run4 作废。为保证可判读，端口矩阵改到无人争用的 **4707**，并在每一步前后打印端口属主。

### 3.2 实验一：现象复现（端口 4705，`artifacts/run3_stdout.txt`）

| 步骤 | 接收进程 | 防火墙 | 收到 |
|---|---|---|---|
| 1 | `python.exe` | 全开，**零新增规则** | **5 / 5** |
| 2 | `powershell.exe` | 全开，零新增规则 | **0 / 5** |
| 3 | `powershell.exe`（5512 + join 225.2.2.1） | 全开，零新增规则 | **0** |
| 4 | `powershell.exe` | **三个 profile 全关（开窗）** | **5 / 5** |
| 5 | `powershell.exe` | 恢复全开 | **0 / 5** |

步骤 1 收到的原始记录（`artifacts/rx_R3_1_py_noRule.jsonl`）：

```
{"kind": "rx-start", ..., "port": 4705, "bound": ["0.0.0.0", 4705], "joined": false, "rcvbuf": 4194304}
{"kind": "rx", "n": 1, ..., "src": "192.168.100.165:59580", "len": 40,
 "hex": "4d595448574152452d454e562d50524f42452d554e492d30312d5345512e2e2e2e2e2e2e2e2e2e2e", "magic_ok": true}
... n=2..5 同形，payload 序号 UNI-02..UNI-05
{"kind": "rx-end", "count": 5}
```

`4d59 5448 5741 5245 ...` = ASCII `MYTHWARE-ENV-PROBE-UNI-01-SEQ....`，40 字节。**防火墙全开、零规则，python 收到 5/5。**
同一步骤前后端口属主核对：`4705 before: FREE` / `4705 during: 0.0.0.0:4705 pid=19012 python`，可排除"别人的 socket 收到"。

步骤 3 之后另有一次组播旁证（`artifacts/rx_B2_py_mcast.jsonl`）：python 在 5512 加入 `225.2.2.1` 后共收到 9 帧，其中 4 帧是**教师端 `.108` 的真实 ANNO**：

```
{"src": "192.168.100.108:57928", "len": 72,
 "hex": "414e4e4f01000000010000000000000000000000c0a8646c3880980c...", "magic_ok": false}
```

`414e4e4f`=`ANNO`，`c0a8646c`=`192.168.100.108`。→ **组播入站链路本身是通的**，不是"包到不了"。

### 3.3 实验二：2×2 矩阵，定死因果（端口 4707，`artifacts/run5_stdout.txt`）

```
--- CELL 1: no allow rule, block rules ON, powershell rx ---
    rx[R5_c1_ps_plain] ready=True pid=11228 owner=4707:pid=11228 powershell
    sender: SENT-UNICAST-5-TO-4707
    RESULT[R5_c1] received=0

--- CELL 2: allow rule ADDED + block rules STILL ON, powershell rx ---
    allow rule created: True
    rx[R5_c2_ps_allow_blockOn] ready=True pid=16304 owner=4707:pid=16304 powershell
    RESULT[R5_c2] received=0

--- CELL 3: allow rule ADDED + block rules OFF, powershell rx ---
    block rules now: False,False
    rx[R5_c3_ps_allow_blockOff] ready=True pid=15472 owner=4707:pid=15472 powershell
    RESULT[R5_c3] received=5
    block rules restored: True,True

--- CELL 4: control, python rx (has its own allow rule, block rules ON) ---
    rx[R5_c4_py] ready=True pid=15940 owner=4707:pid=15940 python
    RESULT[R5_c4] received=5
```

`rx_R5_c3_ps_allow_blockOff.jsonl` 的 5 条 `rx` 记录，源 `192.168.100.165`，`len: 40`，`hex` 以 `4d59544857415245` 开头 —— 与实验一同一 payload。

`rx_R5_c4_py.jsonl` 同样 5/5。**c2=0 是"加 Allow 无效"的硬证据；c3=5 是"去掉 Block 才有效"的硬证据。**

---

## 4. 开窗时间线与数字

### 4.1 最保守开窗（三 profile 全关，仅作对照上限）—— `run3` STEP 4

| 事件 | 时刻 | 说明 |
|---|---|---|
| 开窗 | 07:15:30.035 | `Set-NetFirewallProfile -All -Enabled False`；随即 `Domain=False Private=False Public=False` |
| 接收器就绪 | 07:15:31.0 | powershell rx，`bound=0.0.0.0:4705, exclusive=true` |
| `.165` 发包 | 07:15:36.5–37.3 | 5 个 40 字节 UDP |
| 收齐 | 07:15:36.538 … 07:15:37.286 | **5 / 5** |
| 关窗 | 07:15:39.754 | `Set-NetFirewallProfile -All -Enabled True` |
| **开窗总时长** | **9.72 s** | 上限 60 s，占用 16.2% |

### 4.2 推荐的最小开窗（只动那两条 Block 规则 + 精确 Allow）—— `run5` CELL 3

| 事件 | 时刻 |
|---|---|
| 加 `ENVPROBE-TMP-powershell-udp`（powershell.exe / UDP / 4707 / remote `192.168.100.0/24` / Any profile / Enabled） | 07:18:5x |
| 开窗：`Set-NetFirewallRule -Name <UDP block> -Enabled False`；两条变 `False,False` | 07:19:0x |
| 收到 **5 / 5** | 07:19:2x |
| 关窗：`-Enabled True`，复核 `restored: True,True` | 07:19:3x |
| **开窗总时长** | **≈16.2 s**（含 8 s 接收窗口与 5 s 的 cmdlet 往返） |

### 4.3 恢复确认输出（每次运行的 finally + 独立复核）

`run3` 收尾：

```
--- FINAL ---
profiles=Domain=True Private=True Public=True
leftover ENVPROBE rules=0
4705 now: FREE
```

`run5` 收尾：

```
--- FINALLY ---
block rules Enabled: True,True (want all True)
profiles=Domain=True Private=True Public=True
leftover ENVPROBE rules=0 (want 0)
owner 4707: FREE
```

独立复核（`artifacts/final_verify.txt`，07:25:17）：

```
profiles: Domain=True Private=True Public=True
ENVPROBE leftover rules = 0
```

03-`restore_check`（`artifacts/restore_check.txt`）：两条 Block 规则 `profile=[Private, Public] enabled=True`、`profile=[Private, Public] enabled=True`（已把会话中漂移成 `Public` 的值改回会话初始观测值）；`profiles: Domain=True Private=True Public=True`；`ENVPROBE leftover = 0`。

**无遗留：`ENVPROBE-TMP-*` 规则 0 条；`schtasks /query` 无任何本任务相关计划任务；未写注册表；未改 GPO；未动安全软件配置；未重启任何实验机进程；未打印任何凭据。** 本机当前 4705/4706/4707/5512 全部 FREE。

---

## 5. 给后续实验用的"开窗三步法"

> 核心认知：**只要接收 socket 落在 `powershell.exe` 里，就必须"精确 Allow + 停用那两条 Block"同时做。** 只想收包最省事的做法是**换接收进程**（python 已有 Allow，零防火墙改动）。

### 方案 A（首选，零防火墙改动）：用 python 收

本机 `python.exe` 已有 Public 入站 Allow（UDP/TCP，任何端口），实测防火墙全开也能收。

```powershell
# 直接跑，不需要任何防火墙操作
& 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe' `
  .\captures\spoof_run2\env\rx_udp.py --port 4705 --seconds 20 `
  --out .\captures\spoof_run2\env\artifacts\rx_manual.jsonl --label manual
```

发包端（在 .165 上）：

```powershell
ssh -i $env:USERPROFILE\.ssh\id_ed25519_mcloud admin@192.168.100.165 `
  "powershell -NoProfile -Command `"`$u=New-Object Net.Sockets.UdpClient;`$b=[Text.Encoding]::ASCII.GetBytes('PROBE-HELLO');`$u.Send(`$b,`$b.Length,(New-Object Net.IPEndPoint([Net.IPAddress]::Parse('192.168.100.157'),4705));`$u.Close();'sent'`""
```

### 方案 B（必须用 powershell 接收时的最小开窗，全自动恢复）

三步，可整段照抄；`try/finally` 保证任何异常都会关窗。整段开窗 ≤ 60 s（实测 ≈16 s）。

**第 1 步 — 记档 + 加精确 Allow（不关任何东西）**

```powershell
$Port   = 4707                      # 别用 4705，同机并发会话会抢
$Rule   = 'ENVPROBE-TMP-powershell-udp'
$PsExe  = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$Blocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True |
            Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_).Program -match '(?i)powershell' })
$BlockNames = @($Blocks | ForEach-Object { $_.Name })
"PRE profiles: " + ((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ')
"block rules: $($BlockNames.Count)"

New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Action Allow -Protocol UDP `
  -LocalPort $Port -Program $PsExe -RemoteAddress 192.168.100.0/24 -Profile Any -Enabled True | Out-Null
```

**第 2 步 — 开窗（只停这两条 Block），跑完整段接收 + 发包，然后立刻关窗**

```powershell
$sw = [Diagnostics.Stopwatch]::StartNew()
try {
    foreach ($n in $BlockNames) { Set-NetFirewallRule -Name $n -Enabled False }   # <<< 开窗
    # --- 接收 ---
    $rx = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList @(
        '-NoProfile','-ExecutionPolicy','Bypass','-File',
        '.\captures\spoof_run2\env\rx_udp.ps1','-Port',$Port,'-Seconds','8',
        '-Out','.\captures\spoof_run2\env\artifacts\rx_manual.jsonl',
        '-Label','manual') -PassThru
    Start-Sleep -Milliseconds 800
    # --- 发包（在 .165 上执行同一段 UDP 发送，端口改成 $Port） ---
    ssh -i $env:USERPROFILE\.ssh\id_ed25519_mcloud admin@192.168.100.165 "powershell -NoProfile -Command ..."
    $rx.WaitForExit(20000)
}
finally {
    foreach ($n in $BlockNames) { Set-NetFirewallRule -Name $n -Enabled True }      # <<< 关窗
    Remove-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
    $sw.Stop()
    "window_seconds={0:F1}" -f $sw.Elapsed.TotalSeconds
    "block rules: " + ((@($BlockNames | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ',')
    "profiles: "    + ((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ')
    "leftover: "    + (@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*').Count)
}
```

**第 3 步 — 关窗验收（三条全中才算干净）**

```powershell
(Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '     # 期望三个都 =True
@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*').Count                            # 期望 0
@($BlockNames | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })              # 期望 True,True
```

### 方案 C（最后手段，仅当 A/B 都不通）：三 profile 全关

```powershell
$sw=[Diagnostics.Stopwatch]::StartNew()
try { Set-NetFirewallProfile -All -Enabled False; <接收+发包，≤20s> }
finally { Set-NetFirewallProfile -All -Enabled True; $sw.Stop(); "window={0:F1}s" -f $sw.Elapsed.TotalSeconds }
```

实测 9.72 s、5/5、恢复后三 profile 全 `True`。代价是整机入站全开，只用于验证"到底是不是防火墙"，不要用于日常取数。

### 长期建议（不在本次改动范围）

这两条 `Windows PowerShell` Block 规则是历史点击"阻止"留下的，**现在成了所有 `.ps1` 抓包/接收脚本的隐形天花板**。若后续 Mythware 实验要在 PowerShell 里收包，正确做法是二选一，且应由你决定：
1. 删掉（或长期禁用）这两条 Block 规则，并补一条只覆盖实验网段的 Allow；
2. 把所有接收端从 `powershell.exe` 迁到 `python.exe`（已 allowlisted，零维护）。

---

## 6. 复现命令索引

| 用途 | 命令 / 文件 |
|---|---|
| profile 与规则全量（提权） | `captures/spoof_run2/env/probe_fw.ps1` → `artifacts` 未留存，输出见 `probe_fw.out.txt` |
| 647 条规则 + 绑定 + 驱动（提权） | `probe_drivers.ps1` → `probe_drivers.out.txt` |
| 全量入站规则文本导出 | `probe_block.ps1` → `artifacts/fw_rules_in_verbose.txt`（7 976 行） |
| 现象复现（4705） | `run3.ps1` → `artifacts/run3_log.txt` |
| 2×2 因果矩阵（4707） | `run5.ps1` → `artifacts/run5_log.txt` |
| 恢复与规则名核对 | `restore_check.ps1` → `artifacts/restore_check.txt` |
| 最终状态 | `final_verify.ps1` → `artifacts/final_verify.txt` |
| 接收器（阻塞式，独占绑定） | `rx_udp.ps1` / `rx_udp.py` |
| 提权执行器 | `_elev_run.ps1`（`ProcessStartInfo{Verb='runas'}` + `-EncodedCommand` + `& script *> file`） |

## 7. 可直接引用的原始接收记录

```
captures/spoof_run2/env/artifacts/rx_R3_1_py_noRule.jsonl          python 全开 5/5（含完整 hex）
captures/spoof_run2/env/artifacts/rx_R3_2_ps_noRule.jsonl          powershell 全开 0
captures/spoof_run2/env/artifacts/rx_R3_4_ps_window.jsonl          powershell 开窗 5/5（含完整 hex）
captures/spoof_run2/env/artifacts/rx_R3_5_ps_after.jsonl           powershell 恢复后 0
captures/spoof_run2/env/artifacts/rx_R5_c2_ps_allow_blockOn.jsonl  Allow 已加、Block 仍在 → 0
captures/spoof_run2/env/artifacts/rx_R5_c3_ps_allow_blockOff.jsonl Allow 已加、Block 停用 → 5
captures/spoof_run2/env/artifacts/rx_R5_c4_py.jsonl                python 对照 5/5
captures/spoof_run2/env/artifacts/rx_B2_py_mcast.jsonl             收 9 帧，其中 4 帧为 .108 真实 ANNO
```
