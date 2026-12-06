# 极域实验网 · 承载可行性探测与基线取证（lab-harness 交付）

> 角色：**实验承载**（不负责发包）。本文件只记录只读探测与工具验证；真正的「伪造教师组播公告」由 lead 执行。
> 时间：2026-12-06 04:17–04:45（+08:00）　全部结论均为本机实测，未引用任何二手资料。

---

## 0. 结论摘要

| 问题 | 结论 | 依据 |
|---|---|---|
| 5512 能不能绑 | **能**：`0.0.0.0:5512` 绑成功（含/不含 SO_REUSEADDR）；`192.168.100.x:5512` 报 **WSAEADDRINUSE(10048)**；`172.24.112.x:5512`（WWN 网卡）**可绑** | 探针 bind 矩阵，两台一致 |
| 4705 能不能绑 | 同上，行为完全一致 | 探针 bind 矩阵，两台一致 |
| 组播能不能收 | 套接字层面**能**（`JoinMulticastGroup(225.2.2.1, ifIndex)` 在 if=12/24 全部 JOIN_OK，且 `0.0.0.0:5512`+join 成功）；**但数据报投递不到普通进程**——被 Windows 防火墙入站规则丢弃 | 三个判别实验 + 防火墙规则枚举 |
| 学生当前挂的教师 | **两台都是 192.168.100.108**，三路独立证据一致（MESS+0x0C / ANNO 单播目的 / 组播 ANNO 源） | lab_state 实跑，agree=true |
| 抓包手段 | **pktmon 可用**（10.0.19041.2193，管理员 High 完整性），NDIS 层抓包，绕过防火墙 | 514 包/20s 实抓 |
| 时间戳单位 | pktmon 转 pcapng 后 `if_tsresol=6`，即 **微秒（10⁻⁶ s）**，绝对值可正确还原墙钟时间 —— **不是 100ns** | 时间戳反解 1796502054.022183 → 2026-12-06 04:20:54 |

---

## 1. 实验网现状（实测，非配置读取）

| 角色 | IP | 主机名 | 网卡 (ifIndex / MAC) | 进程 | UDP 绑定 |
|---|---|---|---|---|---|
| 教师 | 192.168.100.108 | DESKTOP-4H01BMK | — | TeacherMain 在跑 | 出向用 59221 / 59222 |
| 学生 A | 192.168.100.165 | DESKTOP-69B5N6N | 以太网 12 / 70-DC-C5-61-2C-96；wwnet0 24 / 172.24.112.13 | StudentMain pid **7720**，start 2026-12-05T16:22:02.88，Responding=True，87.9 MB | 192.168.100.165:**4705 / 5512 / 4809** 全归属 7720 |
| 学生 B | 192.168.100.198 | DESKTOP-KO84T6J | 以太网 12 / 3E-2D-39-1C-56-AD；wwnet0 24 / 172.24.112.20 | StudentMain pid **5436**，start 2026-12-05T16:21:00.88，Responding=True，86.5 MB | 192.168.100.198:**4705 / 5512 / 4809** 全归属 5436 |

补充事实：
- 两台学生机都是 **High 完整性管理员**（`whoami /groups` 含 `S-1-5-32-544` + `S-1-16-12288`），pktmon 无需提权即可用。
- **远端默认 shell 是 PowerShell，不是 cmd.exe**。`ssh admin@host 'echo %TEMP%'` 返回字面量 `%TEMP%`；`dir %TEMP%\lab` 由 PowerShell 报 `PathNotFound`。因此所有远端脚本一律用 `powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand <base64 UTF-16LE>` 下发。
- 本机 `Set-ExecutionPolicy` 为 Undefined/Restricted，**dot-source .ps1 会被拦**；调用四个脚本前需要 `-ExecutionPolicy Bypass`（或 `Set-ExecutionPolicy -Scope Process Bypass`）。
- 远端 `%TEMP%` 两台都是 `C:\Users\admin\AppData\Local\Temp`。
- scp 远端路径用**正斜杠** `C:/Users/admin/...` + `-O` 成功（反斜杠/未建目录会失败）。
- 三个脚本文件必须是 **UTF-8 with BOM**：PS 5.1 读无 BOM 文件按 ANSI 解析，文件里的中文字面量会变乱码，进而让 `pktmon` 本地化输出匹配失效。已全部转成带 BOM（首字节 `239,187,191`）。

---

## 2. 可行性探测结果

探针脚本：`tools\lab\_probe_remote.ps1`（只读），原始输出：`tools\lab\out\probe\probe_192.168.100.165.json` / `probe_192.168.100.198.json`。

### 2.1 端口可绑性（两台结果完全一致）

`192.168.100.165` 实测：

```
any:4705            reuse=False ok=True  msg=bound=0.0.0.0:4705
any:4705            reuse=True  ok=True  msg=bound=0.0.0.0:4705
192.168.100.165:4705 reuse=False ok=False errno=10048 (WSAEADDRINUSE)
172.24.112.13:4705   reuse=False ok=True  msg=bound=172.24.112.13:4705
any:5512            reuse=False ok=True  msg=bound=0.0.0.0:5512
any:5512            reuse=True  ok=True  msg=bound=0.0.0.0:5512
192.168.100.165:5512 reuse=False ok=False errno=10048 (WSAEADDRINUSE)
172.24.112.13:5512   reuse=False ok=True  msg=bound=172.24.112.13:5512
```

`192.168.100.198` 同构（`172.24.112.20` 那两条同样 ok=True）。

**读法（对发包实验直接有用）**：
1. StudentMain 的套接字绑在**具体 IP** `192.168.100.x:4705|5512`，且**没有**设 `SO_EXCLUSIVEADDRUSE` —— 否则通配绑不可能成功。
2. 所以 `<本机 LAN IP>:5512` 抢不到（10048），但 **`0.0.0.0:5512` 可以绑**。这意味着：**可以用源端口 5512 发包**（从通配绑定套接字发出，源 IP 由路由决定 = 192.168.100.165/198）。
3. 通配绑定**不会**截获本该给 StudentMain 的单播：Windows 按「最具体匹配」投递，发往 `192.168.100.165:5512` 的包仍归 StudentMain。
4. 本探针的绑定套接字**立即关闭**，未对 StudentMain 造成影响（其后 pid / StartTime / Responding / 流量均无变化，见 §4 基线）。

### 2.2 组播加入

```
if=12 grp=225.2.2.1       JOIN_OK
if=12 grp=239.255.255.250 JOIN_OK
if=24 grp=225.2.2.1       JOIN_OK
if=24 grp=239.255.255.250 JOIN_OK
if=12 MulticastOption+listen5512 BIND5512_JOIN_OK
if=24 MulticastOption+listen5512 BIND5512_JOIN_OK
```

两台、两个接口全部成功。**套接字能力没有问题，问题在投递（见 2.3）。**

### 2.3 为什么「组播能收」是假象 —— 入站投递被防火墙掐掉

第一次实测：在 .165 上 `bind 0.0.0.0:5512` + `Join(225.2.2.1, if=12)`，监听 8 秒 —— **收到 0 个包**。而同一时段 pktmon 明明看到 52 个 ANNO 打到 `225.2.2.1:5512`（20 秒窗口）。

做了一组判别实验（**.198 发包、.165 收**，全部用一次性 scratch 端口/组，绝不碰 225.2.2.1:5512，避免惊动 StudentMain）：

| 实验 | 配置 | 结果 |
|---|---|---|
| B | A 收 `239.255.1.1:5512`（通配绑+join），B 发 6 包 | **收到 0** |
| C | A 收 `239.255.1.1:5959`（通配绑+join），B 发 6 包 | **收到 0** |
| A | A 收 `0.0.0.0:5959`（纯单播），B 发 6 包 | **收到 0** |
| 自环 | A 自己给自己 `192.168.100.165:5959` 发 5 包 | **收到 5** |

再加两条规则证据：

```
fw Domain/Private/Public enabled=True  inboundDefault=NotConfigured
inbound-app-rules-total=191
MYTH-RULE action=Allow prog=...\StudentMain.exe   name=StudentMain.exe   （共 6 条）
PS-RULE                                           —— powershell.exe 一条都没有
block-rules-inbound=2
```

**判定**：连普通单播都收不到、自环能收到、powershell.exe 无入站 Allow 规则而 StudentMain.exe 有 6 条 —— 入站 UDP 在 **Windows Filtering Platform** 阶段被默认 Block 丢弃，与组播、端口、组地址无关。

**推论（对实验设计很关键）**：
- 学生机上**任何非白名单进程都收不到教师的 ANNO/MESS**，除非新增防火墙规则 —— 那属于改配置，本次纪律不允许，也不该做。
- 因此**基线取证、教师 IP 判定、回滚复查全部改用 pktmon**：它挂在 NDIS 层（防火墙之上），既能看到全部报文，又不需要动防火墙。
- 发包不受影响（出向默认放行）。**伪造公告本身不会被防火墙挡住**，只有「听」会被挡。

---

## 3. pktmon 实测要点

- 版本：`10.0.19041.2193 (WinBuild.160101.0800)`；`pktmon --version` **不存在**（报「未知命令」），版本要从 exe 文件信息取。
- 可用子命令：`filter add|list|remove`、`start`、`stop`、`status`、`counters`、`reset`、`etl2txt`、`etl2pcap`、`hex2pkt`、`unload`。
- 抓包：`pktmon start --capture --pkt-size 0 -f <etl>` → `pktmon stop` → `pktmon etl2pcap <etl> --out <pcapng>`。
- `--pkt-size 0` 必须给，否则默认截到 128 字节，JPEG 类报文（LANT 1073 B）会被切。
- 过滤器语法：`pktmon filter add <name> -t UDP -p <port>`；**同一 filter 里给两个 `-p` 表示「同时匹配两个端口」，不是或** —— 多端口必须拆成多个 filter（pktmon 的 filter 之间是或）。
- `pktmon filter remove` 清空**全部**过滤器，所以脚本跑完会再清一次，主机不留残留。

### 时间戳单位（纠正一处假设）

`etl2pcap` 产出的 pcapng，Interface Description Block 的 `if_tsresol = 6`，即 **10⁻⁶ 秒（微秒）**。反解验证：

```
首包 ts = 1796502054022183  → 1796502054.022183 s → 2026-12-05T20:20:54Z → +08:00 = 2026-12-06 04:20:54
同次抓包记录 capture-start = 2026-12-06T04:20:53.957
```

对得上。**所以本环境不是 100ns 单位，而是微秒。** 脚本里一律读 `if_tsresol` 再换算，不写死单位，两种都能吃。

---

## 4. 基线协议事实（20 秒抓包反推）

样本：`tools\lab\out\raw\base20_165.pcapng`（514 包 / 19.9 s）、`base20_198.pcapng`（512 包 / 20.1 s）。

### 4.1 谁在跟谁说话（.165，20 s 窗口）

| 流 | 包数 | 速率 | 标签 |
|---|---|---|---|
| 108:**59221** → 224.50.50.42:4705 | 160 | 8 /s | OONC ×80, CANC ×80 |
| 165:52791 → 108:5512 | 126 | 6.3 /s | ANNO ×78, MESS ×48 |
| 165:52792 → 108:4809 | 120 | 6 /s | NIPQ ×120 |
| 108:**59222** → 225.2.2.1:5512 | 52 | 2.6 /s（≈380 ms 一次） | ANNO ×52 |
| 165:65030 → 108:4705 | 48 | 2.4 /s | LANT ×36, DENT ×12 |
| 108:59221 → 165:4705 | 8 | 0.4 /s | SRNT ×8 |

.198 同构：学生侧源端口为 49726(5512) / 49727(4809) / 63299(4705)，教师侧源端口仍是 **59221 / 59222**（同一个教师进程，端口稳定，可直接做指纹）。

**关键结构**：教师 → 学生走**组播**（225.2.2.1:5512 的 ANNO、224.50.50.42:4705 的 OONC/CANC）；学生 → 教师走**单播**到 108 的具体端口。学生机 5512 上**没有**收到过教师单播。

### 4.2 报文标签与长度

| 标签 | 方向 | 长度 | 20s 计数(.165) |
|---|---|---|---|
| `ANNO` | 教师→225.2.2.1:5512 | 72 | 52 |
| `ANNO` | 学生→教师:5512 | 72 | 78 |
| `MESS` | 学生→教师:5512 | **52 / 42**（两种） | 24 + 24 |
| `NIPQ` | 学生→教师:4809 | 43 | 120 |
| `OONC` | 教师→224.50.50.42:4705 | 44 | 80 |
| `CANC` | 教师→224.50.50.42:4705 | 112 | 80 |
| `LANT` | 学生→教师:4705 | 1073 / 283（JPEG 载荷） | 18 + 18 |
| `DENT` | 学生→教师:4705 | 40 | 12 |
| `SRNT` | 教师→学生:4705 | 42 | 8 |

### 4.3 关键字段偏移（手算自原始 hex，可直接照抄）

**教师组播 ANNO（72 B，225.2.2.1:5512）**

```
+0x00  41 4e 4e 4f        "ANNO"
+0x04  01 00 00 00
+0x08  01 00 00 00
+0x0C  00 00 00 00
+0x10  00 00 00 00
+0x14  c0 a8 64 6c        ← 192.168.100.108（教师 IP）
+0x18  68 5e 19 00
...
+0x28  01 00 00 00
完整：414e4e4f01000000010000000000000000000000c0a8646c685e1900000000000000000001000000f85c1900747a2206ca010d009c5c1900d05e190076f07b6f03000080ec145500
```

**学生单播 ANNO（72 B，→教师:5512）**：同结构，但 `+0x14` 是**自己**的 IP（`c0 a8 64 a5` = .165），`+0x2C` = `ff 00 00 00`。

**MESS（→教师:5512，两种长度）**

```
52 B: 4d455353 01000000 01000000 c0a8646c 24000000 ...
42 B: 4d455353 01000000 01000000 c0a8646c 1a000000 ...
       +0x00   +0x04    +0x08    +0x0C    +0x10
```

- **`MESS +0x0C` = 学生当前认定的教师 IP**（`c0 a8 64 6c`）—— 与任务书给的偏移一致，实测吻合。
- 附带自校验：`+0x10` = 载荷长度 − 16（52−16=0x24，42−16=0x1a），可用来判长度是否合法。

其它报文的 IP 字段（参考，未逐一验证语义）：
- `OONC`(44) `+0x1C` = 教师 IP；`CANC`(112) `+0x20` = 教师 IP
- `NIPQ`(43) `+0x1C` = 本机 IP，`+0x20` 起 6 字节 = 本机 MAC（.165 = `70 dc c5 61 2c 96`，与网卡一致）
- `DENT`(40) `+0x1C` 与 `+0x20` 都是本机 IP；`LANT`(1073) `+0x1C` = 本机 IP，`+0x30` 起是完整 JPEG（`ff d8 ff db`）
- `SRNT`(42) 内无 IP 字段（只有 16 B GUID）

### 4.4 教师 IP 的三路独立证据（互不依赖）

1. `MESS +0x0C`（学生自己回声的教师地址）
2. 学生 `ANNO` 的**单播目的地址**（端口 5512、非组播 dst）
3. 教师组播 `ANNO` 的**源地址**（端口 5512、组播 dst）

三者两台全部 = `192.168.100.108`，`agree=true`。任一路单独都能判，脚本按多数票取并输出分歧告警。

---

## 5. 基线取证：脚本首次真实运行输出

### 5.1 `lab_state.ps1 -Target 192.168.100.165`（2026-12-06T04:40:32 采样，10 s 窗口）

```json
{"target":"192.168.100.165","host":"DESKTOP-69B5N6N","sampled_at":"2026-12-06T04:40:32.4507996+08:00","student":{"pid":7720,"start":"2026-12-05T16:22:02.8866350+08:00","responding":true,"ws_mb":87.9,"path":"c:\\Program Files (x86)\\Mythware\\极域课堂管理系统软件V6.0 2016 豪华版\\StudentMain.exe"},"udp":{"4705":{"local":"192.168.100.165:4705","pid":7720,"proc":"StudentMain"},"5512":{"local":"192.168.100.165:5512","pid":7720,"proc":"StudentMain"},"4809":{"local":"192.168.100.165:4809","pid":7720,"proc":"StudentMain"}},"ipv4":[{"addr":"192.168.100.165/24","ifindex":12,"alias":"以太网"},{"addr":"172.24.112.13/24","ifindex":24,"alias":"wwnet0"},{"addr":"127.0.0.1/8","ifindex":1,"alias":"Loopback Pseudo-Interface 1"}],"capture":{"seconds":10,"packets":272,"tsresol":6,"bytes":52828,"window_start":"2026-12-06T04:40:35.2395528+08:00","window_stop":"2026-12-06T04:40:45.9987736+08:00"},"teacher":{"ip":"192.168.100.108","mess_0x0c":"192.168.100.108","anno_dst":"192.168.100.108","anno_mcast_src":"192.168.100.108","agree":true},"traffic_to_teacher":156,"traffic_from_teacher":116,"teacher_mcast_anno":32,"flows":[{"flow":"192.168.100.108:59221 -\u003e 224.50.50.42:4705","src":"192.168.100.108","dst":"224.50.50.42","sport":59221,"dport":4705,"count":80,"tags":{"OONC":40,"CANC":40}},{"flow":"192.168.100.165:52791 -\u003e 192.168.100.108:5512","src":"192.168.100.165","dst":"192.168.100.108","sport":52791,"dport":5512,"count":66,"tags":{"ANNO":42,"MESS":24}},{"flow":"192.168.100.165:52792 -\u003e 192.168.100.108:4809","src":"192.168.100.165","dst":"192.168.100.108","sport":52792,"dport":4809,"count":60,"tags":{"NIPQ":60}},{"flow":"192.168.100.108:59222 -\u003e 225.2.2.1:5512","src":"192.168.100.108","dst":"225.2.2.1","sport":59222,"dport":5512,"count":32,"tags":{"ANNO":32}},{"flow":"192.168.100.165:65030 -\u003e 192.168.100.108:4705","src":"192.168.100.165","dst":"192.168.100.108","sport":65030,"dport":4705,"count":30,"tags":{"LANT":24,"DENT":6}},{"flow":"192.168.100.108:59221 -\u003e 192.168.100.165:4705","src":"192.168.100.108","dst":"192.168.100.165","sport":59221,"dport":4705,"count":4,"tags":{"SRNT":4}}],"warnings":[],"artifacts":{"dir":"C:\\Users\\admin\\Documents\\deepseek-harness\\default-workspace\\ovp-mythware\\tools\\lab\\out\\192.168.100.165\\state_20261206-044028","state_json":"...\\state_20261206-044028\\state_20261206-044028.json","pcapng":"...\\state_20261206-044028\\state_20261206-044028.pcapng"}}
```

### 5.2 `lab_state.ps1 -Target 192.168.100.198`（04:41:03 采样，10 s 窗口）

```json
{"target":"192.168.100.198","host":"DESKTOP-KO84T6J","sampled_at":"2026-12-06T04:41:03.1842945+08:00","student":{"pid":5436,"start":"2026-12-05T16:21:00.8885811+08:00","responding":true,"ws_mb":86.5,"path":"c:\\Program Files (x86)\\Mythware\\极域课堂管理系统软件V6.0 2016 豪华版\\StudentMain.exe"},"udp":{"4705":{"local":"192.168.100.198:4705","pid":5436,"proc":"StudentMain"},"5512":{"local":"192.168.100.198:5512","pid":5436,"proc":"StudentMain"},"4809":{"local":"192.168.100.198:4809","pid":5436,"proc":"StudentMain"}},"ipv4":[{"addr":"192.168.100.198/24","ifindex":12,"alias":"以太网"},{"addr":"172.24.112.20/24","ifindex":24,"alias":"wwnet0"},{"addr":"127.0.0.1/8","ifindex":1,"alias":"Loopback Pseudo-Interface 1"}],"capture":{"seconds":10,"packets":260,"tsresol":6,"bytes":46076,"window_start":"2026-12-06T04:41:06.2923052+08:00","window_stop":"2026-12-06T04:41:17.2446341+08:00"},"teacher":{"ip":"192.168.100.108","mess_0x0c":"192.168.100.108","anno_dst":"192.168.100.108","anno_mcast_src":"192.168.100.108","agree":true},"traffic_to_teacher":144,"traffic_from_teacher":116,"teacher_mcast_anno":28,"flows":[{"flow":"192.168.100.108:59221 -\u003e 224.50.50.42:4705","src":"192.168.100.108","dst":"224.50.50.42","sport":59221,"dport":4705,"count":80,"tags":{"OONC":40,"CANC":40}},{"flow":"192.168.100.198:49727 -\u003e 192.168.100.108:4809","src":"192.168.100.198","dst":"192.168.100.108","sport":49727,"dport":4809,"count":66,"tags":{"NIPQ":66}},{"flow":"192.168.100.198:49726 -\u003e 192.168.100.108:5512","src":"192.168.100.198","dst":"192.168.100.108","sport":49726,"dport":5512,"count":54,"tags":{"ANNO":42,"MESS":12}},{"flow":"192.168.100.108:59222 -\u003e 225.2.2.1:5512","src":"192.168.100.108","dst":"225.2.2.1","sport":59222,"dport":5512,"count":28,"tags":{"ANNO":28}},{"flow":"192.168.100.198:63299 -\u003e 192.168.100.108:4705","src":"192.168.100.198","dst":"192.168.100.108","sport":63299,"dport":4705,"count":24,"tags":{"LANT":12,"DENT":12}},{"flow":"192.168.100.108:59221 -\u003e 192.168.100.198:4705","src":"192.168.100.108","dst":"192.168.100.198","sport":59221,"dport":4705,"count":8,"tags":{"SRNT":8}}],"warnings":[],"artifacts":{"dir":"...\\out\\192.168.100.198\\state_20261206-044059","state_json":"...","pcapng":"..."}}
```

### 5.3 `lab_capture.ps1 -Target ... -Seconds 10`

.165：

```
pcapng      : ...\out\192.168.100.165\20261206-044136\capture_10s_20261206-044136.pcapng
bytes       : 50756
packets     : 258
tsresol     : 6  (10^-n seconds; 6 = microseconds)
sha256      : 10b5632ab251caaa8b523deeb62d3162f5329c5460e1923ecf347abb011adcc8
remote sha  : 10b5632ab251caaa8b523deeb62d3162f5329c5460e1923ecf347abb011adcc8  match=True
capture     : 2026-12-06T04:41:40.6433645+08:00 -> 2026-12-06T04:41:51.4071193+08:00 (10764 ms)
pktmon      : 10.0.19041.2193 (WinBuild.160101.0800)
prior fltrs : 数据包筛选器: 无
```

.198：

```
pcapng      : ...\out\192.168.100.198\20261206-044204\capture_10s_20261206-044204.pcapng
bytes       : 55788
packets     : 256
tsresol     : 6
sha256      : 5c6deb1384e96c0eb443e265a6110523819699717930f4439244a752e0236d42
remote sha  : 5c6deb1384e96c0eb443e265a6110523819699717930f4439244a752e0236d42  match=True
capture     : 2026-12-06T04:42:09.1049908+08:00 -> 2026-12-06T04:42:20.1232823+08:00 (11018 ms)
prior fltrs : 数据包筛选器: 无
```

远端 sha256 与本地落盘 sha256 一致 → 传输未截断（证据可用）。

### 5.4 `lab_rollback.ps1` 两端结果

.165（04:39:27）：

```
[PASS] leftover-runner-processes: matched=0 left=0
[PASS] staging-dir-removed: temp\lab exists=False
[PASS] studentmain-alive: pid=7720 responding=True 4705<-7720 5512<-7720 4809<-7720
[PASS] attached-to-expected-teacher: seen=192.168.100.108 expected=192.168.100.108
[PASS] no-experiment-scheduled-task: suspicious=0 total_tasks=202
[PASS] no-new-ip-alias: lan_192.168.100_count=1 stray_ipv4=0 :: ADDR=192.168.100.165/24 if=12 | ADDR=172.24.112.13/24 if=24
ROLLBACK_RESULT: PASS (6/6)
```

.198（04:40:27）：同 6/6 PASS，pid=5436，`ADDR=192.168.100.198/24 if=12 | ADDR=172.24.112.20/24 if=24`。

（首轮 .165 曾因规则过宽把 `...Available` 这类系统任务误判为可疑：`lab` 是 `Avai`**`lab`**`le` 的子串。已改成锚定模式并排除 `\Microsoft\*`，202 个系统任务现在全部不误报。）

---

## 6. 交付脚本

全部 PowerShell 5.1、无模块/无外部依赖、UTF-8 with BOM、本地即可解析（parseError=0）。

| 文件 | 行数 | 用途 |
|---|---|---|
| `tools\lab\lab_run.ps1` | 277 | 把本地 ps1 送到远端执行并回取输出 |
| `tools\lab\lab_capture.ps1` | 259 | 远端 pktmon 抓 4705/5512/4809，自动回取 pcapng |
| `tools\lab\lab_state.ps1` | 391 | 只读取证，输出一行 JSON |
| `tools\lab\lab_rollback.ps1` | 304 | 回滚 + 6 项 PASS/FAIL 复查 |
| `tools\lab\_probe_remote.ps1` | — | 本次可行性探针（留档复现用） |
| `tools\lab\_lh.ps1` / `_smoke.ps1` / `_analyze*.py` | — | 我自己的辅助工具与冒烟载荷，非交付物 |

### 6.1 用法

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force      # 本机策略为 Restricted

# 取证
.\tools\lab\lab_state.ps1 -Target 192.168.100.165
.\tools\lab\lab_state.ps1 -Target 192.168.100.198 -Seconds 15

# 抓包（返回落盘路径 / 包数 / sha256 / tsresol）
.\tools\lab\lab_capture.ps1 -Target 192.168.100.165 -Seconds 20
.\tools\lab\lab_capture.ps1 -Target 192.168.100.198 -Seconds 20 -Ports 5512,4705,4809

# 执行任意本地脚本（真发包实验用这个）
.\tools\lab\lab_run.ps1 -Target 192.168.100.165 `
    -Script .\tools\lab\spoof_announce.ps1 `
    -Arguments "-TeacherIp 192.168.100.108 -Rounds 5" -TimeoutSec 45

# 事后回滚与复查
.\tools\lab\lab_rollback.ps1 -Target 192.168.100.165
.\tools\lab\lab_rollback.ps1 -Target 192.168.100.198 -Marker discovery_spoof -ExpectedTeacher 192.168.100.108
```

### 6.2 `lab_run.ps1` 约定

- 远端落地：`%TEMP%\lab\src\<脚本名>`，运行目录 `%TEMP%\lab\run\<yyyyMMdd-HHmmss>\`，本地镜像 `tools\lab\out\<target>\<stamp>\`。
- `-Arguments` **原样**拼在脚本路径之后（`& '<远端 ps1>' <你的字符串>`），可带引号、可带 `-Flag`。
- 被调脚本可读 `$env:LAB_LOGDIR`（远端 `…\run\<stamp>\logs`）与 `$env:LAB_RUN_DIR`；放在这两个目录下的任何文件都会被回取。
- 回取内容：`<tag>.out`（stdout+stderr 合并，UTF-8）、`<tag>.code`（退出码）、`<tag>.meta.json`（起止时间、耗时、退出码、远端 PID、期间新建进程、目录文件清单）、`logs\*`。
- **超时**：本地 `WaitForExit` 到点即杀 ssh 通道，再发一次远端清扫（按脚本名匹配 `powershell.exe` 命令行，排除自身 PID）。实测 25 s 的脚本用 `-TimeoutSec 6`：`exit 124`，远端 `leftover_smoke=0`，无残留。
- 退出码透传：远端脚本 `exit 7` → `lab_run.ps1` 本地退出 7。

### 6.3 `lab_state.ps1` 输出契约

单行 JSON，字段固定：`target, host, sampled_at, student{pid,start,responding,ws_mb,path}, udp{4705,5512,4809}, ipv4[], capture{seconds,packets,tsresol,bytes,window_start,window_stop}, teacher{ip,mess_0x0c,anno_dst,anno_mcast_src,agree}, traffic_to_teacher, traffic_from_teacher, teacher_mcast_anno, flows[], warnings[], artifacts{}`。

判定口径：`teacher.ip` 取 `mess_0x0c` 与 `anno_dst` 的多数票；两路都有但不一致 → `warnings` 加 `teacher-ip-disagreement`；三路全无 → `teacher.ip=null` + `teacher-ip-undetermined`。
**实验验收点**：伪造公告后重跑 `lab_state`，若 `teacher.ip` / `anno_dst` 从 `192.168.100.108` 变成攻击者 IP，即「学生被改指成功」。

---

## 7. 纪律执行情况

**做过（全部可复述、可复现）**：SSH 登录取证、`Get-Process/Get-NetUDPEndpoint/Get-NetIPAddress/Get-NetAdapter` 只读查询、UDP 套接字**瞬时**绑定测试（绑定后立即关闭）、组播 join 测试、pktmon 抓包（抓完清过滤器，不留残留）、scp 双向传文件、`Get-ScheduledTask` 枚举、防火墙规则**枚举**（只读）。

**没做**：没装任何软件；没改注册表；没建/删计划任务；没改 IP 配置；没加防火墙规则；没停止/重启/注入 TeacherMain 或 StudentMain；没向 225.2.2.1:5512 或教师端口发过任何报文（判别实验只用 scratch 端口 5959 与非 Mythware 组 239.255.1.1）。

**对 StudentMain 的无害性证据**：探针与全部抓包前后，两台 StudentMain 的 pid / StartTime 未变（7720 / 5436，均起于 2026-12-05），Responding=True，三个 UDP 端点归属未变，业务流量速率稳定（ANNO 2.6/s、NIPQ 6/s 等）。

---

## 8. 给 lead 的执行建议（伪造公告从哪里下手）

1. **发射位置**：在 .165 / .198 本机发（不是从教师机），因为要在学生网段上让报文源地址落在 192.168.100.0/24。
2. **不需要抢 5512**：`0.0.0.0:5512` 可绑，可以直接用源端口 5512 发；也可用任意临时端口（教师本身就是 59222）。
3. **靶点组播**：`225.2.2.1:5512`。教师自己的 ANNO 就是 72 字节，`+0x14` 放「教师 IP」。要让学生改指，`+0x14` 与**外层源 IP** 都要与目标一致（外层源 IP 决定了学生回连的单播目的，见 §4.1 学生 ANNO 的方向）。
4. **组播 TTL/接口**：WWN 网卡（ifIndex 24）也 UP 且能 join，发包时务必显式指定 `MulticastOption` 的接口索引 = **12**（LAN），否则可能从 wwnet0 出去。
5. **对照信号**：发包前后各跑一次 `lab_state.ps1`，比对 `teacher.ip`、`anno_dst`、`flows`；`traffic_to_teacher` 的走向变化比任何界面现象都硬。
6. **收不了包要有预期**：学生机上的监听脚本拿不到任何入站报文（§2.3），所以伪造脚本**不要设计成「先监听再响应」**；只能用 pktmon 观察，或纯盲发。
7. **结束后务必**：`lab_rollback.ps1` 两端各跑一次，要求 6/6 PASS。

---

## 9. 未定项 / 风险提示

1. **教师 ANNO 的哪些字段参与学生改指判定，尚未验证**。`+0x14` 只证实「携带教师自己 IP」，没证实「学生用它」。`+0x18`(`68 5e 19 00`)、`+0x28`(`01 00 00 00`)、`+0x2C..` 语义未知，可能含序列号/时间戳/校验，盲发改字段可能被静默丢弃。**建议 lead 第一轮先做「原样重放 + 只改 `+0x14`」的对照实验**，再逐步放开。
2. **教师是否也监听 225.2.2.1:5512** 未验证（若监听，伪造公告可能同时影响教师侧状态，实验影响面会扩大）。
3. `0.0.0.0:5512` 通配绑定与 StudentMain 的共享关系只在**绑定瞬间**验证过；长时间持有通配绑定是否影响 StudentMain 后续重绑（例如它重启时）未验证。**建议发包脚本用完即关，不要常驻占着通配端口。**
4. 教师源端口 59221/59222 看起来是**固定**的（多次抓包一致，两台学生看到同一对端口），但未验证重启后是否保持；若要严格模仿教师，需另行确认。
5. 本次未在 .108 上做任何抓包（不在任务范围）；若需要「教师侧视角」的对照证据，需要额外授权与时间窗。
6. `pktmon` 抓包期间过滤表是全局的；若 lead 同一时刻在另一台机器上并发抓包没问题，但**同一台机器**并发会 `start` 失败（脚本会明确报 `START_FAILED` + pktmon 原文）。
