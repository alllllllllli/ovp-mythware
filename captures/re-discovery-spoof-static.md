# 极域学生端 `StudentMain.exe` 2.7.0.13488：收到伪造教师 `ANNO` 会不会改挂（静态逆向）

> 样本 `captures\StudentMain.exe`（3,195,680 B，PE32/i386/MFC8.0，ImageBase `0x400000`，
> `SizeOfImage=0x30C000`（映像区间 `0x400000..0x70C000`），`TimeDateStamp=0x585B74E2`）。
> **纯静态**分析，未运行样本、未发报文、未改其它文件。
>
> **地址记法与修订（2026-12-06）**：早期版本写的是"文中地址除注明外为 RVA"，这句话本身是错的，
> 并且把 `0x415290`（`SetAnnoInfo`）与 `0x44D6CF`（`mov dword [esi+0x23bc],1`）明确标成了 RVA ——
> 二者实为 **VA**。换算恒为 **`RVA = VA − 0x400000`**、`VA = RVA + 0x400000`（本样本 ImageBase = `0x400000`）：
>
> | 早期误标 | 实为 | 对应 RVA | 算式 | 反汇编实测 |
> |---|---|---|---|---|
> | `0x415290` 标成 RVA | **VA** | `0x15290` | `0x415290 − 0x400000 = 0x15290` | `push -1` / `push 0x50F8A9` / `mov eax,fs:[0]` … —— MSVC SEH 函数头，即 `SetAnnoInfo` |
> | `0x44D6CF` 标成 RVA | **VA** | `0x4D6CF` | `0x44D6CF − 0x400000 = 0x4D6CF` | `c7 86 bc230000 01000000` = `mov dword ptr [esi+0x23bc],1`（置挂接位） |
>
> 反证：若把这两个值当 RVA，`RVA + 0x400000` 得 `0x815290` / `0x84D6CF`，双双越过映像上界
> `0x70C000`（`SizeOfImage`），物理上不存在 —— 故只能是 VA。
>
> 本文件采用的记法（本次已逐处标注）：
> - **VA**：落在 `0x400000..0x70C000` 内的六位地址 —— 代码（`0x41xxxx`/`0x43xxxx`/`0x44xxxx`/`0x4Fxxxx`）、
>   IAT 槽（`0x51xxxx`）、`.data` 全局（`0x56xxxx`/`0x57xxxx`）。反汇编器直接输出的就是 VA；
> - **RVA**：少数小值 —— 代码 RVA（`0x37469`、`0x3B793`、`0xF2BCA`、`0x16418`）、
>   字符串 RVA（`0x126590`、`0x152CE8`）、vtable RVA（`0x11E8BC`、`0x11E8FC`）。
> - 需要换算处一律写成 `VA 0x…（RVA 0x…）`，不再混用两种记法指同一个东西。

## 0. 结论（前置）

### 0.1 一句话

**会改挂，但不是"收到一条 ANNO 就立刻换人"**。收包层对"第二个、`+0x14` 不同的教师 ANNO"
**没有任何"已挂接则拒绝"的门**——照收、照记、照上报；真正决定换人的门在**上层**
（UI 线程 + `LibBaseTrans!CPassiveFindTeacherTransaction`），入场券是
`SetAnnoInfo()`（**VA** `0x415290` = **RVA** `0x15290`）被以新教师 IP 调用一次，从而改写 `endpoint+0x65C` 与 `client+0x23BC`。

置信度：**收包层无门 = 高（直接反汇编）**；**上层最终换人 = 中高（调用点+状态字），
`LibBaseTrans.dll` 不在样本集，`OnReceiveComplete` 的判定分支未逐条读出**。

### 0.2 改挂的充要条件

| # | 条件 | 必要性 | 证据 |
|---|---|---|---|
| C1 | 伪造 ANNO 能到达学生的 ANNO 收包 socket（`225.2.2.1:5512` 或同端口单播） | 必要 | Q1；`225.2.2.1` 在 exe 内**无字面量** |
| C2 | `+0x04` 版本字 == `endpoint+0x9C`（实测教师包为 `1`） | 必要 | `0x417496: cmp eax,[esi+0x9c]` |
| C3 | 源 IP ≠ 本机 IP 且 ≠ 0（**不校验**源 IP 是否当前教师） | 必要 | `0x41581A / 0x41747B / 0x417487` |
| C4 | 长度 ≥ 8（`ebp=len-8`，其后按 64B payload 处理；>916 被挡） | 必要 | `0x4174A9`、`0x415199` |
| C5 | `+0x08` 角色字在 ANNO 分支里**未被检查** | 非必要 | `0x417610..0x4176C8` 未读该偏移 |
| C6 | 通知下沉时若 `endpoint+0xC24 != 0` 才要求负载首字相等；**默认 0，门是关的** | 条件性 | `0x414CE7`；ctor `0x42E378` 置 0 |
| C7 | 上层把新教师 IP 喂给 `SetAnnoInfo` 并置 `client+0x23BC=1` | 必要（真改挂） | **VA** `0x44D6C0` + **VA** `0x44D6CF`（RVA `0x4D6C0` / `0x4D6CF`） |
| C8 | 旧教师退场走显式 `SendCancelConnectToTeacher`/`Shutdown`，**非** ANNO 触发 | — | `0x449007`、`0x44BF50`、`0x3B793` |

### 0.3 与"发一条 ANNO 就能挟持"的关系

能，但要**持续发**：同地址 → 刷新 `GetTickCount()` 时间戳（`0x417639`）；异地址 → **插入新节点**
（`0x41764A`）。地址簿是多值的，插进去不被拒；能否抢到"当前教师"由上层选（见 Q3）。

## 1. 降级说明与硬缺口

1. **REA 技能已加载，但 REA 的 MCP 工具在本会话未注册**（工具清单无 `open_binary`/`analyze_function`/
   `xrefs`）。按 REA 恢复指引这属"注册正常但会话未连接"，需重启宿主；子代理无权重启，
   故**退回 pefile + capstone + 自写脚本**。
2. **关键 DLL 不在样本集**：socket 层在 `LibNET30.dll`，事务/状态机层在 `LibBaseTrans.dll`；
   `captures\` 只有 `StudentMain.exe`/`TeacherMain.exe`/`TeacherResEx.dll`。本机
   `C:\Program Files (x86)\青葡萄\青葡萄电子课室系统\`（极域 OEM 同族）只有 `LibNET30.dll`。
3. 因此"exe 里看得见"的按**高置信**；"必须看 `LibBaseTrans` 才能定"的标 **推断·中/低置信**。
4. 自建脚本（留在 `captures\`，可复现）：`re_attach_recon.py`（PE 总览）、`re_attach_const.py`（常量扫描）、
   `re_attach_quads.py`（全镜像 dotted-quad）、`re_attach_dis.py`（反汇编+IAT 标注+xref）、
   `re_attach_iatrefs.py`（导入 API 调用点全映射）、`re_attach_callers.py`（`call rel32` 反向图）、
   `re_attach_vt.py`（vtable 槽归属）、`re_attach_offs.py`（成员偏移写点）、`re_attach_imm.py`。

### 1.1 一个先决坑

`.rdata` 的 `0x164492..0x16A400` 是一大段**按字母排序的 mangled 名**
（`?JoinMulticastGroup@CUDPSocket@@...`、`?OnReceiveComplete@CPassiveFindTeacherTransaction@@...`）。
起初易误判为"exe 内定义了这些类"，实际是 **PE 导入名表**（每项前 2 字节是 hint，如
`\xf0\x00?JoinMulticastGroup@...`），对应 IAT `0x517718`/`0x51777C`/`0x51735C`…
即**实体在 DLL 里**。这条反了会直接得出错误结论，故单列。

## 2. 架构还原（Q2/Q3 的前提）

**通道 A：公告/发现层（`ANNO`/`MESS`/`LOGI`/`LOGO`）**

| 角色 | 位置 | 说明 |
|---|---|---|
| 基类 ctor | `0x417790`，vtable **`0x11E8FC`**（`0x4177BF` 存） | `[+0x9c]` 版本、`[+0xa0]` 本机 IP、`[+0xa8]` 端口、`[+0xac]` 地址簿 |
| 派生 ctor | `0x42E360`，vtable **`0x11E8BC`**（`0x42E372` 存） | 追加 `[+0xc20]` 宿主、`[+0xc24]` 过滤值 |
| 收包线程体 | **`0x4156E0`**（槽 +8） | 线程入口 thunk `0x4156D0`：`mov edx,[eax+8]; call edx` |
| 收包回调 | **`0x417470`**（槽 +0xC） | `OnPacket(fromIp,buf,len)`，`ret 0xc` |
| 通知回派 | 基类 `0x4156C0` = **`ret 0x14` 空桩**；派生 `0x414C90` = 真实现 | 见 Q3 |

vtable 实测（`re_attach_vt.py`）：
```
base 0x11E8BC : [0]=0x4144E0 [1]=0x414C90 [2]=0x4156E0 [3]=0x417470
base 0x11E8FC : [0]=0x417880 [1]=0x4156C0 [2]=0x4156E0 [3]=0x417470
```
派生类只覆盖槽 0/1，**收包与解析（槽 2/3）完全复用**。

**通道 B：事务层（`KOSL`/`CASL`/`NASL`/`TESL`）**：端点封装 **VA** `0x4F2A10`（RVA `0xF2A10`，`Open(localIp,groupIp,port)`）、
收包线程 **VA** `0x4F1E20`（RVA `0xF1E20`）、分发 **VA** `0x4F37F0`（RVA `0xF37F0`，`cmp ecx,0x4C534F4B` 等）。被 `LibBaseTrans` 的事务使用。
**`ANNO` 只在通道 A 出现；`DENT`/`SRNT` 属通道 B**（exe 内 `SRNT` 零命中）。

## 3. Q1：学生端在哪里 join `225.2.2.1` / `224.50.50.42`？

**结论**：`224.50.50.42` 是 exe 硬编码（字符串 **RVA** `0x126590` = **VA** `0x526590`；代码 **VA** `0x5160F0`：
`push 0x526590; call [0x51861C](inet_addr); mov [0x571538],eax` → 全局 `0x571538`）。
**`225.2.2.1` 在 exe 内不存在**——ASCII / UTF-16 / `inet_addr` 两字节序（`E1 02 02 01`、`01 02 02 E1`）
全镜像**零命中**。另有 `224.20.20.20`（`0x127850`）、`224.60.60.43`（`0x128C68`）。
**join 动作不在 exe**：`setsockopt`/`WSAIoctl` 都不在导入表，join 走
`LibNET30!?JoinMulticastGroup@CUDPSocket@@...`（IAT `0x517718` 双参 / `0x51777C` 单参）。

| exe 内 join 调用点 | 上下文 |
|---|---|
| `0x416418` / `0x416511` | `CIpAddress(str,port)`(IAT `0x51775C`) → `Create`(`0x517758`) → `IsMulticastAddress` → `JoinMulticastGroup(addr1,addr2)`；否则 `IsBroadcastAddress → EnableBroadcast` |
| **RVA** `0xF2BCA`（VA `0x4F2BCA`） | 通道 B 的 `Open()`（入口 **VA** `0x4F2A10` / RVA `0xF2A10`，见 §2）：`Create(bind)→Create(recv)→JoinMulticastGroup(group)`，失败打日志串 **`m_socketRecv.JoinMulticastGroup Success`**（字符串 **RVA** `0x152CE8` = VA `0x552CE8`，xref **RVA** `0xF2BDF`）；`0xF2C0E` 起线程 **VA** `0x4F1E20`（RVA `0xF1E20`） |
| **RVA** `0x16418`（VA `0x416418`）一带 | 同一 ctor 里两个 socket（`+0x04` 发 / `+0x48` 收）各 join 一次，随后 `SetSendBufferSize(0x10000)`、`SetLoopback(0)`、`SetTTL(0x40)`、`SetRecvBufferSize(0x10000)` |

组播地址的选择分支在 `0x443529..0x443564`：
```
0044351c  call 0x438e70                  ; bool
0044352b  movzx eax, word [0x56c6d4]     ; 0x1261 = htons(4705)
00443538  mov eax, [0x571470]            ; 分支A：广播地址（= GetBroadcastIPAddr，写于 0x4422C9）
00443556  mov edx, [0x571538]            ; 分支B：224.50.50.42
00443564  call eax                       ; [[vtbl]+0x20](socketHandle, addr, port)
```
**缺口（推断·低置信）**：`225.2.2.1` 的 join 有两种互斥解释——(a) 在 `LibBaseTrans`/`LibNET30` 内部
（"Passive Find Teacher" 自建 socket）；(b) 学生根本不 join 它，教师身份来自
`224.50.50.42:4705` 上的 `CANC(+0x20)`/`OONC(+0x1C)`。两者都不改变 Q2/Q3 的结论。

## 4. Q2：收到教师 `ANNO` 后，`+0x14` 那个 IP 走哪条路、写进哪个字段？

**收包 → 上抛**（完整链路）：
```
0x4156E0  收包线程体
0x4157F9  Receive(socket=this+0x48, buf=&stack+0x5C, 0x5A0, &outLen, &fromAddr)  ; IAT 0x51772C
0x415810  fromIp = fromAddr.GetIpAddress()                                        ; IAT 0x517730
0x41581A  if (fromIp == [this+0xa0]) 丢        ; 自己的 IP
0x415824  if (fromIp == 0) 丢
0x415828  if (*(u32*)buf == 0x41455152) { 特殊查询分支，仅自增计数 }
0x415856  else this->vtable[3](fromIp, buf, outLen)   ; = 0x417470，fromIp 一并传下去
```
**`0x417470`（OnPacket）**：
```
0x41747B  cmp edi,[esi+0xa0]      ; 再挡"自己发给自己"
0x417487  test edi,edi            ; 再挡 0
0x417493  mov eax,[ecx+4]         ; buf+0x04 = 版本字
0x417496  cmp eax,[esi+0x9c]
0x4174AC  je  0x4174DB            ; 版本一致 → 按 tag 分发
0x4174AE  cmp dword [ecx],0x4F4E4E41   ; 版本不一致且 tag=='ANNO'
0x4174CF  call [[esi]+4](6, fromIp, version, buf, len-8)   ; 以事件码 6 上报
```
分发前 `0x4174ED: call 0x416F70(this+0xac,&key,&iter)`（红黑树 find）。tag 表：`ANNO`=`0x4F4E4E41`→`0x417610`、
`LOGI`=`0x49474F4C`→`0x41758D`、`LOGO`=`0x4F474F4C`→`0x41751B`、`MESS`=`0x5353454D`→`0x4176CB`。

**ANNO 分支 `0x417610` —— `+0x14` 的真正落点**：
```
00417610  mov eax,[edi+4]         ; edi = this+0xac（地址簿），eax=[this+0xb0]
0041761c  mov [esp+0x2c],eax
00417620  mov [esp+0x28],edi
00417624  call 0x415960           ; 8 字节地址比较（[0] 早退 + [4] setne）
0041762b  je  0x41764A            ; 不等 → 新增
     ; 相等：只刷新时间戳
00417639  call [0x5170F0]         ; GetTickCount
0041763F  mov [edi],eax ; mov dword [edi+4],0
00417648  jmp 0x41769E
     ; 不等：插入新节点
0041764A  push 8 ; call [0x5182D4]      ; operator new(8)
00417657  call [0x5170F0]               ; GetTickCount
0041766F  mov dword [ebx+4],0
0041767E  call 0x417280                 ; 红黑树插入（[eax+0x15]=颜色位，std::map 语义）
0041769C  call [[esi]+4](4, addr, version, 0, 0)   ; 事件码 4
004176BF  call [[esi]+4](5, addr, version, 0, 0)   ; 事件码 5
```
**答案**：`+0x14` **不是**写进某个"当前教师"标量，而是作为 8 字节键写进 `endpoint+0xAC` 的
**地址簿节点**（键 + `GetTickCount()` + 64B payload），再以事件码 4/5 上报宿主。

**真正决定"包发往谁"的是 `endpoint+0x65C`**，由 `SetAnnoInfo()`（**VA** `0x415290` = **RVA** `0x15290`）写：
```
0041538C  call 0x4f66b8              ; memcpy(this+0xb8, payload, len)
00415399  mov [esi+0x658], edi       ; payload 长度
0041539F  mov [esi+0x65c], edx       ; *** 目的 IP ***
```
发送侧 `0x416E60` 消费它（`cmp [esi+0x8c],2` 才发；`mov [edi],'ANNO'`；`[edi+4]=[esi+0x9c]`；
`memcpy([esi+0x688],[esi+0xb8],n)`；`CIpAddress([esi+0x65c],word[esi+0xa8])`；`call [0x517774]`=`Send`）。
`n=64` + 8B 前缀 = **72 字节**，与抓包吻合。`+0x65C` 全 `.text` **只有两处写**：
`0x41539F`（真 setter）与 `0x417822`（构造清零）。

## 5. Q3（核心）：已挂接时再收到 `+0x14` 不同的 `ANNO`，会不会覆盖？

### 5.1 最强证据：收包层**没有**"已挂接则拒绝"

`0x417470 → 0x417610` 全部出口只有四种：①`fromIp==本机`丢；②`fromIp==0`丢；
③版本不符且 tag≠`ANNO` 丢；④**其余一律"刷新时间戳或插入新节点"然后上报**。
**没有任何一处**比较 `+0x14` 与 `endpoint+0x65C`，也**没有任何一处**读 `client+0x23BC`（挂接状态）。
⇒ 地址簿是"谁公告就记谁"的多值集合，第二个教师不但不被拒，还会插成第二个节点。

### 5.2 唯一的门在通知下沉处，而且默认关着

`0x414C90`（派生槽 +4，事件码 4/5/6 的落点）：
```
00414CE1  mov eax,[ecx+0xc24]        ; ← 唯一"过滤值"
00414CE7  test eax,eax
00414CE9  je  0x414CF5               ; 值为 0 → 门直接放行
00414CEB  cmp dword [esp+0x3c],eax
00414CEF  jne 0x414DCB               ; 非 0 且不等 → 丢弃
00414CF5  test esi,esi
00414CF9  cmp dword [esi],0          ; 负载首字为 0 → 丢弃
00414CFC  je  0x414DCB
00414D9A  call 0x414C40              ; 入队
00414DBA  call [0x5185B0]            ; PostMessageW(hwnd, 0x464 = WM_USER+100, 0, 0)
```
`[+0xC24]` 全 `.text` 只有两个写点：`0x42E378`（ctor 置 **0**）与 `0x42E394`（setter `0x42E390`）。
**默认 0 ⇒ 过滤门关闭 ⇒ 过前三关的 ANNO 一律入队并上报 UI 线程。**

### 5.3 "改挂"实际靠 `SetAnnoInfo` 被重新调用

`SetAnnoInfo`（**VA** `0x415290` = **RVA** `0x15290`）的**全部调用点**只有两个（`.text` 内 `E8 rel32` 全扫，实测）：

| 调用点（VA / RVA） | 关键上下文 | 判定 |
|---|---|---|
| **VA** `0x437469`（RVA `0x37469`） | 目的地取自 **`[client+0x2574]`**：`mov eax,[esi+0x2574]; push eax; lea ecx,[esi+0x1794]; call 0x415290` | 把上层选定的教师 IP 灌进 endpoint |
| **VA** `0x44D6C0`（RVA `0x4D6C0`） | 其后 **VA** `0x44D6CF`（RVA `0x4D6CF`）`: mov dword [esi+0x23bc],1`；**VA** `0x44D6C9` 先把新 IP 压进 `client+0x9c`；再 `call 0x445F00`/`0x438CD0` 刷新 | **"挂上/换人"的落点** |

> **记法混用已修正**：早期版本这张表里一个调用点写作 `0x37469`（RVA）、另一个写作 `0x44D6C0`（VA）——
> 同一个字段两种口径。现已统一为 VA 并括注 RVA。两处 `call 0x415290` 的字节实测：
> `00437469 e822defdff`（`0x437469 + 5 + 0xFFFDDE22 = 0x415290`）与
> `0044d6c0 e8cb7bfcff`（`0x44D6C0 + 5 + 0xFFFC7BCB = 0x415290`）；全 `.text` 无第三处。

脱挂路径是显式的、且与 ANNO 无关：
```
0x449007  if (m_findTeacher) m_findTeacher->SendCancelConnectToTeacher([esi+0x47c4], &this+0x24e0)
0x449028  mov dword [esi+0x23bc],0
0x44BF50  同上（另一分支）
0x3B793   call LibBaseTrans!?Shutdown@CPassiveFindTeacherTransaction   ; IAT 0x5173B4
```
`[client+0x4a3C]` = `CPassiveFindTeacherTransaction*`（构造 `0x43635`；`Startup` `0x43688`；
`SetLogIn` `0x436A2/0x45F4F/0x46F7E`）。另有一处明确的"**只在未挂接时才做**"门：
```
0044BF6D  cmp dword [esi+0x23bc],ebx    ; ebx = 0
0044BF73  jne 0x44C9C4                  ; 已挂接 → 跳过
0044BF7B  call 0x435DE0                 ; 否则走"准备挂接"
```

### 5.4 Q3 的回答

**不会"立刻覆盖"。** 收包层只把伪造者当**额外候选教师**收进地址簿；换人需要第三层动作：
上层选中它 → 调 `SetAnnoInfo(ip)` → 置 `[client+0x23BC]=1`。而 `0x44BF6D` 的
`[0x23BC]!=0 就跳过` 说明：**一旦挂上，常规路径不再走"准备挂接"分支**——这正是
"必须先把旧教师摘掉"的结构性原因；但摘旧教师用的是 `SendCancelConnectToTeacher`/`Shutdown`，
**这两者在 ANNO 路径上没有调用点**。
**改挂最短路径（推断·中高置信）**：让旧教师"消失"以触发脱挂（`0x44BF6D` 分支或 `OnTimeout`），
再以高频 ANNO 占据候选池；单靠多发 ANNO 最多塞进候选池，**不足以**改掉 `+0x65C`。

## 6. Q4：`ANNO` 哪些字段会被校验？

| 偏移 | 语义（抓包） | exe 是否校验 | 证据 |
|---|---|---|---|
| `+0x00` | tag `ANNO` | **是** | `0x4174AE / 0x4174F8: cmp ...,0x4F4E4E41` |
| `+0x04` | 版本 `1` | **是**，须 == `endpoint+0x9C` | `0x417496` |
| `+0x08` | 角色（教师=1） | **否** | `0x417610..0x4176C8` 未读 |
| `+0x14` | 教师 IPv4 | **不校验**，直接当键 | 见 4 |
| `+0x18/+0x24/+0x28/+0x2C/+0x30/+0x34/+0x38/+0x3C/+0x40/+0x44` | 疑似句柄/内部值 | **不校验**，作为 64B payload 原样拷贝 | copy 前无逐字段判断 |
| 源 IP | — | 只挡"自己"和 0 | `0x41581A / 0x41747B / 0x417487` |
| 长度 | 72 | ≥8，≤916 | `0x4174A9`、`0x415199` |

**结论**：在 `StudentMain.exe` 的 ANNO 路径上，**只有 tag、`+0x04` 版本、"源 IP 不是自己"** 参与判定；
`+0x08` 角色字与那串疑似句柄值**完全不校验**，只是被原样拷进地址簿并上抛。
（不排除 `LibBaseTrans` 对同一 payload 另有解释，那份代码不在样本集。）

## 7. Q5：改挂后还给旧教师发包吗？第一类包是什么？要不要 `SRNT`？

- **旧教师流量**：ANNO 目的地是单值 `endpoint+0x65C`（见 4）。`SetAnnoInfo` 再次调用后目的地被**覆盖**，
  后续 `ANNO`/`MESS` 只发往新地址，**不会同时发给旧教师**。但改挂前的**脱挂动作**会先向旧教师发一次
  `SendCancelConnectToTeacher`（`0x449007`/`0x44BF50`，参数 `[client+0x47C4]` + `client+0x24E0` 缓冲）——
  这解释抓包里学生侧残留的"告别包"。
- **第一类包**：`MESS` 与 `ANNO` 共用同一 endpoint 与 payload 缓冲（`+0xb8`/`+0x658`），构造点分别在
  `0x41543C`（`mov dword [esi],0x4D455353`＝`'MESS'`）与 `0x4152F4`/`0x416E97`（`'ANNO'`）。
  抓包（`re-discovery.md` §6.2）显示两者共用源端口 `:52791` 交替发出，`MESS +0x0C` 回显教师 IP。
  故"第一类包"取决于上层是否先重设 payload：走 `SetAnnoInfo` 则先出 `ANNO`（**VA** `0x44D6C0` 紧接 **VA** `0x415290`），
  只改地址簿则先出 `MESS`。**（推断·中）**
- **`SRNT`**：**不在 `StudentMain.exe` 里**（`SRNT` 零命中；`DENT` 仅 1 命中且属
  `tagSTUDENT_INFO_PARA` 字符串）。它属通道 B（`LibBaseTrans`），exe 只提供 `Send/Receive`。
  **"是否必须收到 SRNT 才算挂上"在 exe 层无法判定 —— 推断·中置信**：`SRNT` 是教师端在线表的
  受理应答（`TeacherMain.exe` 侧），学生端只把它当作 `CPassiveFindTeacherTransaction` 的一个
  `OnReceiveComplete` 分支，不影响 `endpoint+0x65C` 的写入时机。

## 8. Q6：有没有签名 / nonce / 挑战应答 / 证书 / 时间戳校验？

**没有。** ①`ANNO` 是 72 字节定长数据报，exe 只比较 tag 与 `+0x04`（第 6 节），其余 64B 原样拷贝，
整条路径**没有"读挑战字→回算→比对"结构**。②密码学相关导入仅 5 个：`WINTRUST!WinVerifyTrustEx`、
`CRYPT32!CryptQueryObject/CryptMsgGetParam/CertFindCertificateInStore/CertFreeCertificateContext`——
这是 **Authenticode 验签（查自身/依赖 DLL 签名）**，与协议认证无关；无 `CryptProtectData`、无 AEAD/MAC。
③路径里唯一的"时间"用途是 `GetTickCount()`（`0x417639`、`0x417657`），用于地址簿老化/刷新，
报文内无任何时间字段被读取。④真实教师包 `+0x0C..+0x13` 是 **8 个 0**（`re-discovery.md` §4.1），
连"事务 GUID 配对"这层保障在 ANNO 上都不存在。

## 9. 最小可用 ANNO 建议（72 字节）

**必须照抄真实教师的**：

| 偏移 | 值 | 理由 |
|---|---|---|
| `+0x00..03` | `41 4E 4E 4F`（`ANNO`） | 唯一入口 tag（`0x4174AE`） |
| `+0x04..07` | `01 00 00 00`（版本 **1**） | 必须 == `endpoint+0x9C`，否则走事件码 6 异常分支（`0x417496`） |
| `+0x14..17` | 伪造者自己的 IPv4（网络序） | 被当"教师地址"记下；**不校验源 IP**，可任意填 |
| 总长 | **72** | 8B 头 + 64B payload；<8 直接 return，>916 被 `0x415199` 挡 |

**可以置零/任意（exe 侧不读）**：

| 偏移 | 建议 | 说明 |
|---|---|---|
| `+0x08..0B`（角色） | 按 1 填最稳 | ANNO 分支不读；`LibBaseTrans` 分支可能读 |
| `+0x0C..0x13`、`+0x18`、`+0x20`、`+0x24`、`+0x28`、`+0x34`、`+0x38` | 全 0 | 真实包 `+0x0C..0x13` 亦为 0；疑似堆句柄不参与判定（学生版 `+0x20` 为 `01 00 FF 00`） |
| `+0x2C`、`+0x30`、`+0x3C`、`+0x40`、`+0x44` | 全 0 | 真实值 `0x80000003`/`0x06227A74` 等均不参与判定 |

**节奏与目标**：真实教师约 **2.6 次/秒**（120 s 内 316 个），地址簿靠 `GetTickCount()` 刷新，
**必须持续发**否则节点老化后候选消失。目标优先 `225.2.2.1:5512`（但见 Q1 缺口）；
绕开缺口的做法是**直接单播**学生 IP `:5512`——收包 socket 绑的就是 `+0xa8` 端口，
收包侧只按源 IP 过滤，不看目的地址。
**单发 72 字节不能直接改挂**：单发只能塞进候选池（事件码 4/5）；要真正改流量需上层调
`SetAnnoInfo`（**VA** `0x415290` = **RVA** `0x15290`）并置 `[client+0x23BC]=1`。可行做法是**先让旧教师消失**以触发脱挂，再高频占池。

## 10. 低置信 / 未验证清单

| 编号 | 内容 | 置信度 | 缺什么 |
|---|---|---|---|
| L1 | 学生 join `225.2.2.1` 的具体位置 | **低** | `LibBaseTrans.dll` 缺；exe 内无字面量 |
| L2 | 上层从候选池选"当前教师"的依据（首个？最新 tick？） | **低** | 判定在 `LibBaseTrans!OnReceiveComplete` + UI 线程，未读到 |
| L3 | `0x416F70`/`0x416170` 的键由哪两个 dword 组成 | 中 | 键填充跨了 SRVO，未逐指令追完 |
| L4 | `0x44BF6D` 的 `[0x23BC]!=0 → 跳过` 属哪个事件分支 | 中 | 该函数极大（`0x44B000..0x44C9C4`），未完整切分 |
| L5 | `0x435F85` 的 `push buf; push 0x12C8(4808); push "224.20.20.20"; call [inet_addr]` 三参调用 | 低 | 与 `inet_addr` 单参签名冲突，疑 capstone 边界误判或另有封装 |
| L6 | `ANNO` 与 `MESS` 谁先发（第 7 节） | 中 | 取决于上层是否先 `SetAnnoInfo`；抓包只见交替 |
| L7 | `SRNT` 是否参与"挂上"判定 | 中 | 处理在 `LibBaseTrans`，exe 内零命中 |
| L8 | `TeacherMain.exe` 是否对 `ANNO` 另有校验 | 未验证 | 本次范围是学生端，未做教师端对称分析 |

## 11. 证据索引（关键地址；记法已逐行标注，`RVA = VA − 0x400000`）

| 地址（记法） | 含义 | 取证 |
|---|---|---|
| **RVA** `0x126590` / `0x127850` / `0x128C68` | `224.50.50.42` / `224.20.20.20` / `224.60.60.43` | `re_attach_quads.py` |
| **VA** `0x5160F0`→**VA** `0x571538`；**VA** `0x571470` | `inet_addr("224.50.50.42")` / 组播全局 / 广播全局 | `xref` |
| **VA** `0x56C6D4` | `word htons(4705)` | `.data` dump |
| **VA** `0x517718/0x51777C/0x51772C/0x517774` | `JoinMulticastGroup`(双参/单参) / `Receive` / `Send` | IAT 表 |
| **VA** `0x4156E0` / `0x415806` / `0x41581A` | 通道 A 收包线程体 / `Receive(...)` / 源 IP==本机→丢 | 反汇编 |
| **VA** `0x417470` / `0x417496` / `0x4174AE` | `OnPacket` / 版本比较 / `ANNO` tag 比较 | 反汇编 + 常量扫描 |
| **VA** `0x417610` / `0x4156C0` / `0x414C90` | ANNO 分支 / 基类空桩 `ret 0x14` / 派生通知（入队+`PostMessage(0x464)`） | 反汇编 |
| **VA** `0x414CE1..EF` / `0x42E378` | `[+0xC24]` 过滤门 / ctor 置 0 | 反汇编 |
| **VA** `0x415290`（RVA `0x15290`） / `0x41539F` / **VA** `0x437469`（RVA `0x37469`） / `0x44D6C0` | `SetAnnoInfo` / 写 `[+0x65C]` / 仅有两个调用点 | `callers` + 偏移扫描 |
| **VA** `0x44D6CF`（RVA `0x4D6CF`） / `0x449028` / `0x44BF6D` | `[client+0x23BC]`=1 挂上 / =0 脱挂 / `!=0 → 跳过` | 反汇编 |
| **VA** `0x449007` / `0x44BF50` / **RVA** `0x3B793` | `SendCancelConnectToTeacher` ×2 / `Shutdown` | `iatrefs` |
| **RVA** `0x43635` / `0x43688` / `0x436A2` | `CPassiveFindTeacherTransaction` 构造 / `Startup` / `SetLogIn` | `iatrefs` |
| **RVA** `0x11E8BC` / `0x11E8FC` / `0x152CE8` | 派生 / 基类 vtable / 日志串 | `re_attach_vt.py` + 字符串扫描 |

## 12. 复现

```
set PY=C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe
%PY% captures\re_attach_quads.py
%PY% captures\re_attach_vt.py 4156e0 417470
%PY% captures\re_attach_callers.py callers 415290 415150 416e60
%PY% captures\re_attach_offs.py 65c 1000 116000
%PY% captures\re_attach_dis.py at 417610 0xC0
```
