# LibBaseTrans.dll 静态逆向：学生端教师发现/挂接的真实条件

> 样本：`captures/bin/LibBaseTrans.dll` 250,656 B sha256 `18EDCD00ABE9F2C66AE05222DFF3BB050F9B9D438510BD6EE30BEF590A98CEE5`（TS 0x585b72f0）
> 附带：`captures/bin/LibNET30.dll` 193,312 B sha256 `b121ea93…39ebb8`、`captures/bin/LibComLayer.dll` 57,120 B sha256 `9ad10b9f…65fe2`
> 方法：pefile + capstone 线性反汇编（脚本 `captures/re_lbt_recon.py` `re_lbt_dis.py` `re_lbt_ctx.py` `re_lbt_fn.py` `re_dll_recon2.py` `fetch_dll.py`）
> 降级说明：`reverse-engineer-anything` 技能要求的 REA MCP 工具在本会话仍未注册（工具列表里没有 rea 命名空间），全部结论来自本地 pefile+capstone，未使用 IDA/Ghidra 交叉验证，故函数边界按“下一个导出符号”截断，个别尾部可能混入相邻函数的 int3 填充。

---

## 〇、结论前置（三句话）

1. **`LibBaseTrans.dll` 里没有 ANNO 协议。** 该 DLL 不解析 72 字节 `ANNO`，不含 225.2.2.1 / 224.50.50.42，不含端口 5512/4705，甚至**不导入任何 winsock API**（只从 `LibNET30.dll` 导入 `CIpAddress` 构造函数、从 `LibComLayer.dll` 导入 `CTransactionHandler` 等 6 个符号）。今天五组伪造 ANNO 全部落空，**不是被本 DLL 的校验拒了，而是根本没进本 DLL 的任何分支**。
2. **本 DLL 实现的是 224.50.50.42:4705 那条「通道（channel）」链路**：学生端类 `CPassiveFindTeacherTransaction`（0x10006520 起）收 `CANC`/`NANC`，按**通道号（1 字节）**建表，发 `KACA`（AskAccessible）问“你还在吗”，**必须收到教师回的 `WACA`（AnswerAccessible）才算“可用教师”**（置 `ch+0xc=1` 并向上报 `ReportChannelArriveEvent`）。单条单向广播永远不够——这是今天失败的机制层解释，也是唯一可复用的握手结论。
3. **教师选择策略 = 无策略**：不排序、不比较时间戳、不偏好网段。规则只有“**同一通道号先到先得**”（`InsertChannel` 只在键不存在时写入 IP，`UpdateChannelLastAnnounce` 刷新 tick/flag 但**永不改写 IP**）+ “**10 秒无公告即删**”（`CheckChannelLastAnnounceTime`）+ “**auto-connect 需掩码 `[obj+0x3c] & 公告+0x24` 命中**” + “**已登录后只认 `[obj+0x34]` 这个 IP**”。真正拍板挂谁的是上层（StudentMain）收到事件回调后的动作。

---

## 一、Q1 组播 join 与地址归属

**在本 DLL 内：零引用。** 三种编码全查过，命中 0：

| 目标 | dword `0x010202E1` | dword `0x2A3232E0` | ASCII `225.2.2.1` | ASCII `224.50.50.42` | UTF-16 | imm 5512/4705 |
|---|---|---|---|---|---|---|
| LibBaseTrans.dll | 0 | 0 | 0 | 0 | 0 | 0 |
| LibNET30.dll | 0 | 0 | 0 | 0 | 0 | 0 |
| LibComLayer.dll | 0 | 0 | 0 | 0 | 0 | 0 |

`LibBaseTrans.dll` 的导入表（`re_lbt_recon.py` 输出）只有：
```
LibNET30.dll  -> ??0CIpAddress@@QAE@KG@Z      (CIpAddress(unsigned long ip, unsigned short port))
LibComLayer.dll -> ??0CPacketHandler / ??1CTransactionHandler / ?Release@CTransactionHandler
KERNEL32 / USER32(wsprintfW) / MSVCR80 / MSVCP80
```
没有 `ws2_32`、没有 `setsockopt`、没有 `socket`。**join 不可能在这里。**

真正 join 的位置在 `LibNET30.dll`（这是纯 winsock 封装层，导入 38 个 WS2_32 函数）：

- `?JoinMulticastGroup@CUDPSocket@@QAEHABVCIpAddress@@0@Z` @ **0x10019380** → 转发到 `0x10018c20`
- `?JoinMulticastGroup@CUDPSocket@@QAEHABVCIpAddress@@@Z` @ **0x10018c20**（单参版本，第二参用 `this+8` 里的本地地址）
- `?JoinMulticastGroup@CAsyncUDPSocket@@QAEHKK@Z` @ **0x10004cb0**（K,K 版本）
- `LeaveMulticastGroup` @ 0x10018cf0 / 0x10004d30

`0x10018c20` 的关键片段（**拒绝条件 + 接口选择**都在这里）：
```asm
10018c26  cmp dword ptr [esi+4], -1        ; 套接字无效则返回 0
10018c2a  jne 0x10018c35
10018c3a  mov eax, dword ptr [edi+8]       ; edi = &group(CIpAddress)，+8 = s_addr
10018c3e  call WS2_32!ntohl
10018c44  and eax, 0xf0000000
10018c49  cmp eax, 0xe0000000              ; ★ 必须是 224.0.0.0/4，否则
10018c4e  jne 0x10018cb4                   ;   直接 return 0（不 join）
...
10018c96  push 0x10      ; optlen 16
10018c98  lea  edx,[esp+0x10]
10018c9c  push edx       ; &sockaddr_in（本机接口）
10018c9d  push 9         ; ★ IP_MULTICAST_IF
10018ca6  push 0         ; IPPROTO_IP
10018ca9  push eax       ; sock
10018cad  call WS2_32!setsockopt
10018caf  cmp eax,-1 ; jne 0x10018cbe
...
10018cc1  push 8         ; sizeof(ip_mreq)
10018cc3  lea  ecx,[esp+0xc]
10018cc7  push ecx
10018cc8  push 0xc       ; ★ IP_ADD_MEMBERSHIP
10018ccc  push 0         ; IPPROTO_IP
10018ccd  call WS2_32!setsockopt
10018cd4  setne cl       ; 成功=1
```
**结论**：`225.2.2.1` 与 `224.50.50.42` 都不是 LibBaseTrans/LibNET30/LibComLayer 里的常量，是**调用方传进来的 CIpAddress**。两个 exe 里只有 `"224.50.50.42"` 这一个 ASCII 字符串各 1 处（StudentMain 文件偏移 0x126590，紧邻 `RunByService` 字符串表；TeacherMain 0x2852e0），而 `"225.2.2.1"` **既无字符串也无 dword（0 命中）**——ANNO 组地址是运行期算出或来自别的模块/配置，**这一点还没定位**（见 §七 低置信 L3）。

---

## 二、Q2 ANNO 收到后怎么解析？—— 本 DLL 不解析

`'ANNO'`（0x4F4E4E41）在 `LibBaseTrans.dll` 里共 8 处命中，**全部在 `.rdata`，且全部是 C++ mangled 类型名的一部分**，不是线上标签：

```
02f244: ...tagFINDTEACHER_ANNOUNCE_AUTO_CONNECT@@@Z
02f2a3: ...tagFINDTEACHER_ANNOUNCE_CHANNEL@@@Z
031265: ...tagPACKET_CONFCALL_ANNOUNCE@@@Z
0312b3: ...tagANSWER_ANNOUNCE@@@Z
031f8a / 033027: ...tagWHITEBOARD_ANNOUNCE@@0@Z
03598c / 0359f7: 同前两项（Update 系列的签名）
```
`.text` 段里 `0x4F4E4E41` 命中 **0** 次 —— 没有任何 `cmp eax,'ANNO'`。**+0x08 角色位、+0x14 IP、+0x18/+0x28/+0x2C/+0x30 那串句柄值，本 DLL 一个字节都没读过。**

本 DLL 真正解析的 4705 报文是 `CANC`/`NANC`，入口 `?OnReceiveComplete@CPassiveFindTeacherTransaction@@UAEXPAXK@Z` @ **0x10006520**：

```asm
1000656b  mov eax, dword ptr [esi]        ; esi = 报文首地址
1000656d  cmp eax, 0x434e414e             ; "NANC"
10006572  ja  0x1000667a
10006578  je  0x10006645
1000657e  cmp eax, 0x41434157             ; "WACA"
10006583  je  0x100065c9
10006585  cmp eax, 0x434e4143             ; "CANC"
1000658a  jne 0x10006629                  ; 其它标签静默丢弃
10006590  cmp dword ptr [edi+0x38], 0     ; ★ 模式门：0 = 整类丢弃
10006594  je  0x10006629
1000659a  movzx eax, byte ptr [esi+0x1c]  ; ★ 通道号 = 报文的 1 个字节
1000659e  add esi, 0x1c                   ; 结构体从 +0x1c 开始
100065a1  push eax
100065a4  call 0x10006db0                 ; HasChannel(ch)
100065a9  test eax, eax
100065ae  je  0x100065b7
100065b0  call 0x10006f50                 ; 已有 → UpdateChannelLastAnnounce(AUTO_CONNECT)
100065b7  call 0x10007000                 ; 没有 → InsertChannel(AUTO_CONNECT)
100065bc  mov ecx, dword ptr [esi+4]      ; ★ 报文 +0x20 = 教师 IP
100065c2  call 0x10006b00                 ; → SendAskAccessible(教师IP)  [KACA]
```

由此反推出的 `CANC` 结构（`SendAnnounceAutoConnect` @ 0x10005c60 逐字段写出、`InsertChannel` @ 0x10007000 逐字段读入，两边完全对得上）：

```
tagFINDTEACHER_ANNOUNCE_AUTO_CONNECT  (指针 = 报文 + 0x1c)
  +0x00 u32  header : bit0-7 = 通道号   bit8-15 = 成员数   bit16 = locked   bit17+ = 名称字符数
  +0x04 u32  teacherIp        (网络序)
  +0x08 u32  mask             (auto-connect 掩码，学生拿 [obj+0x3c] 与之 AND)
  +0x0c u32  保留(=1)
  +0x10 wchar_t name[]        (UTF-16，来自教师登录名，抓包里是 "js")
  +0x0a+nameLen*2 .. 成员数组，每项 6 字节 {u32 ip; u16 port}
报文总长 112 (0x70)：0x1c 头 + 0x54 负载，头里 [ +0x08 ] = 0x54
```
与今天抓到的真包逐字节吻合：`CANC 43 41 4e 43 | 00010000 | 00000054 | GUID… | 1c:00040001 20:6c64a8c0 24:00000001 28:00000001 2c:"js"` —— `0x00040001` 里 `0x04>>1 = 2` 即名称 2 个字符，`+0x20 = 192.168.100.108`，`+0x24 = 1`（掩码），`+0x2c = "js"`。

**DLL 层的拒绝条件（CANC/NANC 侧，全部有据）：**
| 条件 | 位置 | 效果 |
|---|---|---|
| 标签不在 {NANC,WACA,CANC,TQNC,JRTC} | 0x1000656d–0x1000658a | 丢弃 |
| `[obj+0x38]==0` 且收到 CANC（或 `!=0` 且收到 NANC） | 0x10006590 / 0x10006645 | 整类丢弃（模式不匹配） |
| 通道号已在表里 | 0x100065a9 | 不走 Insert，只 Update（**IP 不更新**） |
| auto-connect 掩码不匹配 | 0x10006fe4 `test [edi+0x3c], ecx` | 不报 Force 事件 |
| 已登录且公告 IP ≠ `[obj+0x34]` | 0x10006c84 `cmp ecx,[esi+0x34]; jne` | 忽略 |
| 公告超过 10 000 ms 未刷新 | 0x10006a14 `cmp eax,0x2710; jbe` | 删通道 + 0x80000008 事件 |

---

## 三、Q3 教师选择策略（本次最重要）

**结论：`LibBaseTrans.dll` 不做“选教师”，只做“按通道号记账 + 事件上报”。**

数据结构（`CPassiveFindTeacherTransaction` 实例，均由反汇编字段偏移得出）：
```
+0x10  CRITICAL_SECTION
+0x28  u32   本机标识（Startup 第 1 参，KACA 里回给教师的就是它）
+0x2c  u32   started 标志
+0x30  u32   已登录标志（SetLogIn 第 1 参写入）
+0x34  u32   当前教师 IP（SetLogIn 第 2 参写入）
+0x38  u32   ★ 模式门（Startup 第 3 参）1=收 CANC / 0=收 NANC
+0x3c  u32   ★ auto-connect 掩码（Startup 第 4 参）
+0x40  u32   本机 IP (tagCLIENTID.ip)   +0x44 u16 本机端口 (tagCLIENTID.port)
+0x48  std::map<u8 channelId, channelRec*>   ← 候选池
channelRec (0x58 字节, malloc):
+0x00 u32 teacherIp  +0x04 u32 locked  +0x08 u32 lastAnnounceTick
+0x0c u32 answered(KACA 已发/WACA 已回)  +0x10 wchar_t* name(malloc)
+0x50 u32 autoConnect   +0x54 u32 mask
```

四条决定性的代码：

1. **先到先得（同一通道号不会被顶掉）** — `InsertChannel` @ 0x10006e00：
```asm
10006e26  call map::find(channelId)
10006e3b  cmp [esp+0x18], ebx      ; 键已存在 → 直接返回，不写
10006e3f  jne 0x10006eab
10006e41  push 0x58 / call malloc
10006e49  mov ecx, [edi+4]         ; ★ 报文里的教师 IP
10006e4e  mov [ebx], ecx           ;   ch+0 = 教师 IP（只在这里写一次）
10006e50  movzx edx, byte [edi+2]  ; ch+4 = locked
10006e5d  call GetTickCount ; mov [ebx+8], eax
```
   而 `UpdateChannelLastAnnounce`（0x10006bb0 / 0x10006f50）只写 `ch+8`(tick)、`ch+4`(locked)，**从不写 `ch+0`**。→ 同一个通道号下，**第一个公告的 IP 永久胜出**，后来的冒充者只能等 10 秒超时把那一条删掉重占。

2. **10 秒无公告即淘汰** — `CheckChannelLastAnnounceTime` @ 0x10006980（1 秒定时器驱动，Startup 里 `push 0x3e8` + `OnTimeout`）：
```asm
10006a0b  call GetTickCount
10006a11  sub eax, dword ptr [ebp+8]   ; now - lastAnnounce
10006a14  cmp eax, 0x2710              ; 10000 ms
10006a19  jbe 0x10006a28               ; 未超时 → 留着
...                                    ; 超时 → free(name)/map.erase
10006ac7  mov dword ptr [eax], 0x80000008   ; 通道超时事件
```

3. **auto-connect 需掩码命中，且当前未登录** — `UpdateChannelLastAnnounce(AUTO_CONNECT)` @ 0x10006f50：
```asm
10006fd5  cmp dword ptr [edi+0x30], 0  ; 已登录 → 直接返回
10006fd9  jne 0x10006ff7
10006fdb  cmp dword ptr [esi+0x50], 0  ; 非 auto 通道 → 返回
10006fe4  test dword ptr [edi+0x3c], ecx  ; ★ 掩码 AND：学生掩码 & 公告掩码
10006fe7  je  0x10006ff7
10006ff2  call 0x10006800              ; → ReportChannelForceEvent(channel)
```
   → 学生端只会“被强制挂到**掩码匹配**的通道”，不比较谁先谁快，也不比较 IP 大小。

4. **“可用教师”的判定点 = 收到 WACA** — `OnReceiveComplete` 的 WACA 分支 @ 0x100065c9：
```asm
100065c9  lea ebx, [esi+0x20]          ; &报文通道字段
100065cc  lea esi, [edi+0x48]          ; &通道 map
100065d3  call map::find
100065f5  cmp [esp+0x20], eax ; je 0x10006625   ; 未命中 → 丢
10006604  mov eax, dword ptr [eax+4]           ; 迭代器 → 记录
10006607  cmp dword ptr [eax+0xc], 0
1000660b  jne 0x10006625
1000660f  mov dword ptr [eax+0xc], 1           ; ★ answered = 1
10006616  mov ecx, dword ptr [ebx]             ; channel
10006619  push edx                             ; teacherIp (ch+0)
1000661d  add eax, 0x10                        ; &name
10006620  call 0x100066c0                      ; ReportChannelArriveEvent(name, ip, ch)
```
   教师侧对应 `?OnReceiveComplete@CFindTeacherTransaction` @ 0x1000585c（KACA 分支）：
```asm
1000585c  cmp dword ptr [esi+0x30], 0  ; 只在一个教师模式下回
10005860  je  0x1000592d
10005866  mov eax, dword ptr [eax+0x1c]   ; KACA 里的客户端 IP
1000586c  call 0x10005ef0              ; → SendAnswerAccessible(clientIp)  [WACA]
```
   `SendAnswerAccessible` 0x10005ef0 组包：`'WACA' | 0x00010000 | len 8 | GUID | +0x1c=[edi+0x28](教师端口) | +0x20=[edi+0x2c](通道号)`。

**判定与置信度**
- 「无排序 / 无 GetTickCount 比较 / 无固定网段偏好」：**高**（map 结构 + 四条路径全读完，候选池里根本没有排序容器）。
- 「同一通道号先到先得」：**高**（Insert 与 Update 的写集互补，硬证据）。
- 「事件回调才是上层拍板的入口」：**高**（`ReportChannelArriveEvent/ForceEvent/ReloginEvent/RejectEvent/TimeoutEvent/LeaveEvent/LockChanged` 七个 Report* 全部存在，DLL 自身不落任何“当前教师”字段，除了 SetLogIn 从外部写入的 `+0x30/+0x34`）。
- 唯一没坐实的是：**上层（StudentMain）收到 Force/Arrive 事件后是否会无条件改挂**——那是 exe 的事，不在本 DLL。

---

## 四、Q4 LOGI：不在本 DLL

- `0x49474F4C`（'LOGI' 的 LE dword）在 `LibBaseTrans.dll` **0 命中**；`LOGI`/`LOGX` ASCII 也是 0。
- 4705 通道协议里的握手不是 LOGI，而是 **KACA / WACA**：
  - `KACA`（AskAccessible，学生→教师）`?SendAskAccessible@CPassiveFindTeacherTransaction` @ **0x10006b00**：`'KACA' | 0x00010000 | len 4 | GUID | +0x1c = 本机标识[obj+0x28]`，目标 = `CIpAddress(教师IP, comm layer 默认端口)`。
  - `WACA`（AnswerAccessible，教师→学生）见 §三-4。
  - 另有 `PANC`(ApplyChannel 0x10005950)、`NCTC`(CancelConnectToTeacher 0x10006380)、`TQNC`(QuitChannel 0x10005d80)、`TFNC`(FightChannel 0x10005e40)、`OONC`(AnnounceOnlyOne 0x10005b80)、`NANC`(AnnounceChannel 0x10005a10)、`CANC`(AnnounceAutoConnect 0x10005c60)。
- **LOGI 的真实位置在 exe**：`StudentMain.exe` 文件偏移（= RVA，`.text` 段 Raw==VA==0x1000）：
  - `0x14e91`：`cmp dword [esi+0x8c],0` 之后 `mov dword ptr [edi],'LOGI'`（**组包/发送点**，紧接 `[esi+0x9c]`、`[esi+0xa8]` 端口字段）；
  - `0x1750a`：`mov eax,[edx]; cmp eax,'ANNO'; ja…; cmp eax,'LOGI'; je…; cmp eax,'LOGO'`（**收包分派**：只认 ANNO / LOGI / LOGO）。
  - `TeacherMain.exe` 同源代码在 0xc9331 / 0xcb5fd。
  - 也就是说：**225.2.2.1:5512 的 ANNO/LOGI/LOGO 是一个独立的、由 exe 自己实现的小协议**，与 4705 的通道协议平行。它期望的回应在本 DLL 里不存在，只能去 exe 里找（`0x1750a` 那条分派之后的分支）。

---

## 五、Q5 SRNT / DENT：属于“在线列表/缩略图”事务，不是挂接握手

- `?OnReceiveComplete@CThumbnailTransaction` @ **0x10003f30**（教师侧）分派 `'LANT'/(0x544e414c)`、`'DENT'/(0x544e4544)`、`'TRNT'/(0x544e5254)`，未知一律丢（0x10003f9d–0x10003fa2）。DENT 分支里 `push 0xc` 组回包 `SRNT`（0x544e5253，见 0x100040b0/0x10004147/0x10004224 三处 `mov dword [eax],0x544e5253`，长度分别 0xe/0xc）。
- `?OnReceiveComplete@CPassiveThumbnailTransaction` @ **0x100049a0**（学生侧）**有实打实的拒绝条件**：
```asm
100049e1  cmp dword ptr [esi+0x54], 0   ; 未启动 → 丢
100049ee  cmp ecx, 0x1c ; jb  → 丢      ; 太短
100049fd  cmp eax, 0x544e504c           ; "LPNT"
10004a08  cmp eax, 0x544e5253           ; "SRNT"
10004a13  add ecx, -0x1c ; cmp ecx,0xe ; jb → 丢
10004a1f  mov eax, dword ptr [edi+0x1c]
10004a22  cmp eax, dword ptr [esi+0x10] ; ★ 会话 id 必须相等
10004a25  jne 0x10004d0f                ;   不等 → 丢
```
- 所以：**SRNT 只是缩略图/在线列表的“受理回执”，学生「挂上教师」不需要它**；通道链路里“挂上”的必要条件是 `KACA→WACA`，最终置位仍由上层 `SetLogIn(flag, teacherIp)` 完成（0x100062c0，写 `+0x30/+0x34`）。

---

## 六、Q6 有没有校验 +0x18/+0x24/+0x28/+0x2C/+0x30/+0x34/+0x38/+0x3C/+0x40/+0x44？

**没有——因为本 DLL 根本没有 ANNO 解析器**（见 §二）。真实教师 ANNO 里那串 `0x0019xxxx` 堆句柄、`0x6f7bf076` 模块地址、`0x80000003` 标志位，在 `LibBaseTrans.dll` 里**没有任何读取点**。

CANC/NANC 侧唯一的“跨字段一致性”校验是这三条，且都跟句柄无关：
1. `[obj+0x38]` 模式门（0x10006590 / 0x10006645）；
2. 已登录时 `公告+0x20 教师IP == [obj+0x34]`（0x10006c84）；
3. 成员数组 6 字节 `{ip,port}` 与本机 `tagCLIENTID` 的 `memcmp`（`CompareClientId` 0x10007130，相等返回 0；调用点 0x10006cdd `test eax,eax; je → ReportChannelRelogin`）。

**因此“伪造 ANNO 被丢是因为 +0x18 等句柄不匹配”这个假设可以排除**（对 LibBaseTrans 而言）。今天的失败原因按证据排序：
1. ANNO/5512 根本不由本 DLL 处理 → 伪造包对这条协议栈而言是“别的协议”，最多在 exe 的 ANNO 分支里被当作候选；
2. 即使改走 4705，**单向公告也不够**：学生发 KACA 后等 WACA，收不到就停在 `ch+0xc=0`，永远不会报 Arrive/Force；
3. 即使补了 WACA，**同通道号被旧教师占着**时（10 秒内有公告）`InsertChannel` 直接返回，冒充无效；且 `[obj+0x30]` 已登录时旧 IP 仍被 `+0x34` 钉住。

---

## 七、低置信清单（不要当结论用）

| 编号 | 事项 | 现状 | 建议验证方式 |
|---|---|---|---|
| L1 | 标签名 `KACA/WACA/PANC/TQNC/TFNC/OONC/NANC` 是我按 LE dword 直接读出的字节串，没有和抓包逐一对拍（只有 CANC/OONC 在抓包里确认过） | 中 | 用 `captures/discover_other_tags.txt` 里 4705 全部 tag 交叉比对 |
| L2 | `KACA` 的 +0x1c 到底是「本机 IP」还是「本机端口」（来自 `Startup` 第 1 参，签名 `K`） | 中 | 动态：抓学生发出的 KACA，看该 dword 是不是 192.168.100.x |
| L3 | 225.2.2.1 的来源未定位（三个 DLL + 两个 exe 全 0 命中 dword/ASCII/UTF-16） | 低 | 断 `inet_addr` / `CIpAddress(PBD/PB_W,G)`，或把 `C:\Program Files (x86)\Mythware` 全目录 DLL 拉下来做一次全量扫 |
| L4 | WACA 的目标端口（代码取 comm layer vtable[+0x1c] 的“默认端口”，很可能是 4705，但学生抓包里 4705 方向是源 65030→教师 4705） | 低 | 抓学生 KACA 的源端口，先按“回源 IP:源端口”再按 4705 各试一次 |
| L5 | `[obj+0x38]` 模式门的实际取值由 StudentMain 传入，未定位调用点 | 中 | 在 `CPassiveFindTeacherTransaction::Startup`(0x10006180) 下断看第 3 参 |
| L6 | 函数边界按“下一个导出符号”截断，个别函数的尾字节可能混入相邻函数 | 低 | 需要时用 Ghidra/IDA 复核 |

---

## 八、下一步怎么改（可直接执行）

**路线 A：改走 4705 的 CANC + KACA/WACA 握手（本报告的推荐路线，全部条件已闭环）**

1. 先确认目标学生处于哪种模式：`[obj+0x38]==1` 才吃 CANC。判据：抓 4705 上学生有没有发过 `KACA`；或看教师端用的是 CANC（auto-connect）还是 NANC（channel）。
2. 用**旧教师完全相同的掩码与通道号**组包，112 字节，只在 +0x20 换成我们的 IP、+0x2c 换成 UTF-16 名称：
```
00 43 41 4e 43 00 00 01 00 54 00 00 00 | GUID(16B 可复用抓包里的) | 1c: 01 00 04 00 | 20: <our_ip> | 24: 01 00 00 00 | 28: 01 00 00 00 | 2c: "js\0" UTF-16 | 其余补 0 到 0x70
```
   注意 `+0x1c` 的 bit17+ 是名称字符数（`nameLen<<17`），`+0x1c` 的 bit16=0（未锁）。
3. **必须能收包**：学生收到新通道会立刻向 `+0x20` 的 IP 发 `KACA`（4 字节负载 = 它自己的标识）。所以伪造端要在本机 UDP 起监听，收到 `KACA` 后**单播回 `WACA`**：
```
43 41 4e 43 换 57 41 43 41 = 'WACA' | 00 00 01 00 | 08 00 00 00 | GUID(16B) | 1c: <教师端口 u32> | 20: <通道号 u32>
```
   （`SendAnswerAccessible` 0x10005ef0 的字段顺序：+0x1c=[edi+0x28] 端口，+0x20=[edi+0x2c] 通道号；目标 = 学生 IP + comm layer 默认端口，见 L4）
4. **时序**：先确保旧教师在 4705 上**静默 ≥10 s**（`cmp eax,0x2710` 淘汰），否则同通道号被 `InsertChannel` 的“键已存在直接返回”挡住。今天的现场（05:37:51 后教师停播）已经满足这一条。
5. 学生若仍显示“无教师”，说明它的 `[obj+0x30]` 已登录标志没被清（旧挂接残留），此时必须走 `SendCancelConnectToTeacher`(NCTC) 或让上层超时，再重放 CANC。

**路线 B：继续打 ANNO/5512，就必须回到 exe**

- `StudentMain.exe` 的 ANNO 分派在 RVA `0x174b0`（`cmp dword [ecx],'ANNO'` 后还有 `cmp [ebp-8],0x40`、`cmp [edx+0xc],1` 之类的长度/角色检查），收发同源，`0x1750a` 那条 `ANNO/LOGI/LOGO` 分派是唯一入口。今天那份 `re-discovery-spoof-static.md` 的结论（ANNO 只入候选池，换人靠 `SetAnnoInfo` 0x415290 + `[client+0x23BC]=1`）与本 DLL 的结论**互相印证**：两条链路的“可用教师”都不是一条广播就能决定的。
- 要在 ANNO 链路上成功，需要补的是 **exe 侧那个“候选池 → 当前教师”的判定**：优先尝试“教师回 LOGO/LOGI 应答”而不是再改 ANNO 字段（本 DLL 里没有任何 LOGO 常量，说明它确实属于 exe 那条链路）。

---

## 九、证据索引（本次新增文件）

| 文件 | 内容 |
|---|---|
| `captures/bin/LibBaseTrans.dll` `LibNET30.dll` `LibComLayer.dll` | 三个样本（含 sha256） |
| `captures/re_lbt_recon.py` / `lbt_recon.txt` | LibBaseTrans 导出/导入/字符串/类型名 |
| `captures/re_lbt_dis.py` / `re_lbt_ctx.py` / `re_lbt_fn.py` | 反汇编、立即数 xref、函数级 dump |
| `captures/lbt_dump1.txt` | 20 个关键函数完整反汇编（channel 表、SendAskAccessible、CANC/NANC/OONC/PANC/TQNC/TFNC/WACA 组包） |
| `captures/lbt_dump2.txt` | CPassiveThumbnail::OnReceiveComplete、CFindTeacher::Startup/Shutdown |
| `captures/re_dll_recon2.py` / `lbt_net30.txt` / `lbt_comlayer.txt` | LibNET30（winsock 封装、JoinMulticastGroup）/ LibComLayer 侦察 |
| `captures/fetch_dll.py` | 从 .165 经 SSH+base64 拉样本的复用脚本 |
