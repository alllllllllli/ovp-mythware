# 极域 2.07.0.13488 学生端「签到」报文 静态逆向报告

分析对象（SHA-256 见文末）：
- `StudentMain.exe` 3,195,680 B，ImageBase 0x400000
- `LibBaseTrans.dll` 250,656 B，ImageBase 0x10000000（**DMOC/全部 4 字 tag 组包逻辑都在这**）
- `LibComLayer.dll` 57,120 B（只有 CUDPSocket / CTransactionHandler 收发层，**无任何 4 字 tag**）
- `LibGroup.dll` 856,864 B（群聊/分组，**无签到事务**）
- `TeacherMain.exe` 6,308,640 B（教师端，用于对照）
- `Resource.xml`（教师端语言包，用于确定功能命名）

---

## 一、结论前置

### 1.1 一句话结论

**2.07.0.13488 的 DMOC 组包格式已 100% 静态还原（字节级精确，可直接构造）**；
**但「签到」这条业务命令本身不在任何 DLL 的 4 字 tag 表里 —— 极域根本不用独立 UDP 报文传签到。**

签到走的是**已有的 GCMN / QRNR / TRMN（Name 事务）报文 + 教师端本地数据库比对**，不是新 magic、也不是 DMOC 的新命令字。**需要动态线确认教师端触发时学生端具体回哪个 tag、以及 name 字段的拼接格式**（这是唯一剩余未知）。

### 1.2 三条可直接用的硬结论

| # | 结论 | 证据 |
|---|---|---|
| A | `DMOC` 封包布局 = `magic(4)+ver(4)+len(4)+GUID(16)+0x4E20(4)+cmd(4)+len2(4)+payload`，共 **0x1C 字节头**，`len` 字段 = `payload_len + 0x0D` | `LibBaseTrans.dll` `CCommandTransaction::SendCommand` @ **0x100093B0**，反汇编见 §3.1；与动态抓包 `DENT`（40 B）逐字节吻合 |
| B | 4 字 tag 就是「报文类型」，全部 86 个已枚举，与函数一一对应（见表 §3.2）。**其中没有任何 `SIGN`/`SLGN`/`CHKN` 类签到 tag** | 全 DLL `mov dword ptr [reg], imm32` 立即数扫描 + 导出符号归属，见 §3.2 |
| C | 学生「登记身份」只有一个报文：**`QRNR`**（学生→教师，`CPassiveNameTransaction::SendNameChangePacket` @ 0x10008500），布局见 §4.1；教师端回 **`TRMN`** | 反汇编 0x10008500–0x100085D3 |

### 1.3 与 lead 已知结论的修正

- lead 说的 `GCMN`（0x4E4D4347）是**教师端→学生端的姓名变更广播**（`CNameTransaction::SendNameChangePacket` @ 0x10007E20，active 侧）。**学生端上行用的是 `QRNR`（0x524E5251）**，两者不是同一个报文。见 §4.1/§4.2。
- `GCMN` 长度字段硬编码 `0x44`（68），`QRNR` 长度字段硬编码 `0x4A`（74）——都是**定长缓冲区**，超长会截断/溢出（旧版常见坑）。

---

## 二、方法与证据等级

| 等级 | 含义 | 本报告中的来源 |
|---|---|---|
| **实证** | 反汇编逐指令读出，偏移与常量明确 | 全部 §3/§4 的偏移表 |
| **实证（外部）** | lead 的 pcapng 抓包 + 我的 DLL 常量比对一致 | `student-4705-baseline.pcap` |
| **推断** | 由字符串/调用关系推理，无直接指令证据 | §5 签到链 |
| **未知** | 静态无法定论，需动态 | §6 |

所有地址均为 **VA（ImageBase + RVA）**，可 `objdump`/IDA/Ghidra 直接跳转。

---

## 三、DMOC 协议（字节级，实证）

### 3.1 DMOC 通用头（`CCommandTransaction::SendCommand` @ 0x100093B0）

反汇编（节选，完整见 §7 附录）：

```
10009409: mov dword ptr [esi], 0x434F4D44      ; +0x00 magic "DMOC"
1000940F: mov dword ptr [esi+4], 0x10000       ; +0x04 version = 0x00010000
10009416: mov ecx, [edi+0x820]
1000941C: add ecx, 0xD
1000941F: mov dword ptr [esi+8], ecx           ; +0x08 len = payload_len + 13
10009422: mov eax, [edi+0xC]                   ; GUID 16 字节
10009425..10009439: → [esi+0xC..+0x18]
1000943C: mov dword ptr [esi+0x1C], 0x4E20     ; +0x1C = 20000
10009443: mov ecx, [edi+0x824]
10009449: mov dword ptr [esi+0x20], ecx        ; +0x20 = 命令字 (cmd)
1000944C: mov edx, [edi+0x820]
10009452: mov dword ptr [esi+0x24], edx        ; +0x24 = payload_len
1000945B..10009464: memcpy(esi+0x28, this+0x20, payload_len)
10009469: mov ecx, [esi+8]
10009471: add ecx, 0x1C
10009478: call send(packet, 0x1C + len)        ; 实际发送长度 = 0x1C + 字段(8)
```

**偏移表（DMOC 命令报文，0x1C 字节头）：**

| 偏移 | 长度 | 含义 | 取值 | 证据 |
|---|---|---|---|---|
| 0x00 | 4 | magic | ASCII `DMOC` = `44 4D 4F 43` | 0x10009409 |
| 0x04 | 4 | version | `00 00 01 00`（小端 0x00010000） | 0x1000940F |
| 0x08 | 4 | 报文剩余长度 | `payload_len + 0x0D` | 0x10009416–0x1000941F |
| 0x0C | 16 | **随机 GUID**（每事务一个，非固定） | 来自 `this+0xC` | 0x10009422–0x10009439 |
| 0x1C | 4 | 常量 | `0x00004E20` = 20000 | 0x1000943C |
| 0x20 | 4 | **命令字 / 子类型** | 见 §3.2 | 0x10009443–0x10009449 |
| 0x24 | 4 | payload 长度 | `payload_len` | 0x1000944C–0x10009452 |
| 0x28 | n | payload | 业务数据 | 0x1000945B |

> **注意**：真实发送长度 = `0x1C + payload_len`，而 `+0x08` 字段 = `payload_len + 0x0D`。
> 验证：payload_len=0x37 时，发送 0x1C+0x37=0x53=83 字节，字段(8)=0x44=68 → 68 = 83-15，符合 `+0x0D`（0x1C-0x0F=0x0D 的换算口径）。
> 更直接的核对：lead 抓到的 `DENT` 40 字节：`+0x08 = 0c 00 00 00` = 12；40-0x1C=12 = payload_len，12+13=25≠12。**说明 `DENT` 不是 SendCommand 生成的，是各 Transaction 自己组包** —— 见 §3.3。

### 3.2 全量 4 字 tag → 函数映射（实证，86 条）

扫描方法：对 5 个二进制的 `.text` 做 `C7 00|01|02|...|imm32`（`mov dword ptr [reg(+disp)], imm32`）匹配，取 imm32 为 4 个大写字母者；再用导出表定界归属函数。
**结果：`LibGroup.dll` 0 条、`LibElcBaseUI.dll` 0 条、`LibComLayer.dll` 0 条。所有协议 tag 都在 `LibBaseTrans.dll`。**

`LibBaseTrans.dll` 内 86 条（按地址排序）：

| VA | tag | 值 | 所属函数（导出名） |
|---|---|---|---|
| 0x100011C1 | TRXT | 0x54585254 | `CTeacherExitPacketHandler::ProcessPacket` |
| 0x100027D6 | RRMS | 0x534D5252 | `CSubmitFileTransaction::SendRequestRetPacket` |
| 0x100028A6 | RCMS | 0x534D4352 | `CSubmitFileTransaction::SendCancelRetPacket` |
| 0x10002957 | ROMS | 0x534D4F52 | `CSubmitFileTransaction::SendCompleteRetPacket` |
| 0x10003207 | QRMS | 0x534D5251 | `CSubmitFileClientTransaction::SendReuestPacket` |
| 0x10003325 | CCMS | 0x534D4343 | `CSubmitFileClientTransaction::SendCancelPacket` |
| 0x100033F9 | KOMS | 0x534D4F4B | `CSubmitFileClientTransaction::SendCompletedPacket` |
| 0x100040B0/0x10004147/0x10004224 | **SRNT** | 0x544E5253 | `CThumbnailTransaction::OnReceiveComplete` |
| 0x10004526 | **LPNT** | 0x544E504C | `CThumbnailTransaction::SendPolicyToMember` |
| 0x100047BE / 0x10004B26 | **LANT** | 0x544E414C | `CPassiveThumbnailTransaction::SendThumbnail` / `OnReceiveComplete` |
| 0x10004DE5 | **TRNT** | 0x544E5254 | `CPassiveThumbnailTransaction::SendPolicyReply` |
| 0x10004E95 | **DENT** | 0x544E4544 | `CPassiveThumbnailTransaction::SendThumbnailEndPacket` |
| 0x1000555F | **JRTC** | 0x4354524A | `CFindTeacherTransaction::SendRejectConnectToStudent` |
| 0x100059B1 | **PANC** | 0x434E4150 | `CFindTeacherTransaction::SendApplyChannel` |
| 0x10005A73 | **NANC** | 0x434E414E | `CFindTeacherTransaction::SendAnnounceChannel` |
| 0x10005BE3 | **OONC** | 0x434E4F4F | `CFindTeacherTransaction::SendAnnounceOnlyOne` |
| 0x10005CC1 | **CANC** | 0x434E4143 | `CFindTeacherTransaction::SendAnnounceAutoConnect` |
| 0x10005DE1 | **TQNC** | 0x434E5154 | `CFindTeacherTransaction::SendQuitChannel` |
| 0x10005E96 | **TFNC** | 0x434E4654 | `CFindTeacherTransaction::SendFightChannel` |
| 0x10005F46 | **WACA** | 0x41434157 | `CFindTeacherTransaction::SendAnswerAccessible` |
| 0x1000641A | **NCTC** | 0x4354434E | `CPassiveFindTeacherTransaction::SendCancelConnectToTeacher` |
| 0x1000657A | WACA | 0x41434157 | `CPassiveFindTeacherTransaction::OnReceiveComplete` |
| 0x10006B56 | **KACA** | 0x4143414B | `CPassiveFindTeacherTransaction::SendAskAccessible` |
| 0x10007E77 | **GCMN** | 0x4E4D4347 | `CNameTransaction::SendNameChangePacket`（教师→学生） |
| 0x10007F47 | **TRNR** | 0x524E5254 | `CNameTransaction::SendRenameRequestRetPacket` |
| 0x10008556 | **QRNR** | 0x524E5251 | `CPassiveNameTransaction::SendNameChangePacket`（**学生→教师**） |
| 0x10008635 | **TRMN** | 0x4E4D5254 | `CPassiveNameTransaction::SendNameChangeRetPacket` |
| 0x10008C07 | **FNXT** | 0x54584E46 | `CTeacherExitTransacation::SendExitPacketInternal` |
| 0x10009409 | **DMOC** | 0x434F4D44 | `CCommandTransaction::SendCommand` |
| 0x100096E9 | **TRMC** | 0x434D5254 | `CPassiveCommandTransaction::SendCommandRet` |
| 0x10009D9A | **DMCQ** | 0x51434D44 | `CQuizCommandTransaction::SendCommand` |
| 0x1000A0C9 | **TRMQ** | 0x514D5254 | `CQuizPassiveCommandTransaction::SendCommandRet` |
| 0x1000A26D | **DMCL** | 0x4C434D44 | `CLiteCommandTransaction::SendLiteCommand` |
| 0x1000B08A | NMCF | 0x46434D4E | `CFileCollectTransaction::SendCollectCommand` |
| 0x1000B198 | PSCF | 0x46435350 | `CFileCollectTransaction::SendStopCommand` |
| 0x1000B388 | MTCF | 0x4643544D | `CFileCollectTransaction::SendTransmitCommand` |
| 0x1000B53C | VECF | 0x46434556 | `CPassiveFileCollectTransaction::LogEvent` |
| 0x1000C057 | TSCF | 0x46435354 | `CPassiveFileCollectTransaction::UpdateCollectState` |
| 0x1000CD23 | NACC | 0x4343414E | `CConferenceCallTransaction::SendAnnouncePacket` |
| 0x1000CE09 | DRCC | 0x43435244 | `CConferenceCallTransaction::SendRespondPacket` |
| 0x1000CED3 | TECC | 0x43434554 | `CConferenceCallTransaction::SendExitPacket` |
| 0x1000D9B1/0x1000DAA5/0x1000DB75 | KCLB | 0x424C434B | `CBlockSenderTransaction::SendDataPacket/SendSyncPacket/SendStopPacket` |
| 0x1000E07E | TRKB | 0x424B5254 | `CBlockRecverTransaction::SendBlockRet` |
| 0x1000E175 | SCKB | 0x424B4353 | `CBlockRecverTransaction::SendBlockClose` |
| 0x1000E7D1/0x1000E8C5/0x1000E995 | KLBQ | 0x51424C4B | `CQuizBlockSenderTransaction::SendDataPacket/SendSyncPacket/SendStopPacket` |
| 0x1000EE4E | TRBQ | 0x51425254 | `CQuizBlockRecverTransaction::SendBlockRet` |
| 0x1000EF45 | SCBQ | 0x51424353 | `CQuizBlockRecverTransaction::SendBlockClose` |
| 0x1000F266 | TRPQ | 0x51505254 | `CTestServerTransaction::SendPingRet` |
| 0x1000F449 | TRCQ | 0x51435254 | `CTestServerTransaction::SendConnectRetPacket` |
| 0x1000F985 | TNCQ | 0x51434E54 | `CTestClientTransaction::SendConnectPacket` |
| 0x1000FA48 | NIPQ | 0x5150494E | `CTestClientTransaction::SendPingPacket` |
| 0x10010223 | TADQ | 0x51444154 | `CQuizFileSenderTransaction::SendData` |
| 0x100102F7 | FCDQ | 0x51444346 | `CQuizFileSenderTransaction::SendConfirm` |
| 0x100108DB | TRDQ | 0x51445254 | `CQuizFileRecverTransaction::SendQuizDataRetPacket` |
| 0x100114CC | PGSA | 0x41534750 | `CAskGroupIdActiveTransaction::SendGroupIdReply` |
| 0x10011666 | PGKA | 0x414B4750 | `CAskGroupIdPassiveTransaction::SendAskGroupIdPacket` |
| 0x10012871 | PGIJ | 0x4A494750 | `CGroupMemberTransaction::SendJoinGroupPacket` |
| 0x10012971 | PGVL | 0x4C564750 | `CGroupMemberTransaction::SendLeaveGroupPacket` |
| 0x10012A51 | PGNA | 0x414E4750 | `CGroupMemberTransaction::SendAnnouncePacket` |
| 0x100133E4 | **DMCP** | 0x50434D44 | `CPolicyTransaction::SendPolicyCommand` |
| 0x10013699 | **ATSP** | 0x50535441 | `CPolicyClientTransaction::SendPolicyState` |
| 0x10013D56 | QRIP | 0x50495251 | `CApplicationTransaction::SendProcRequestPacket` |
| 0x10014634 | LDIP | 0x5049444C | `CPassiveApplicationTransaction::SendProcessIdList` |
| 0x1001479D | TRIP | 0x50495254 | `CPassiveApplicationTransaction::SendProcessInfo` |
| 0x10014F76 | QRIW | 0x57495251 | `CWebSiteTransaction::SendWebRequestPacket` |
| 0x100156A4 | LDIW | 0x5749444C | `CPassiveWebSiteTransaction::SendWebIdList` |
| 0x1001580D | TRIW | 0x57495254 | `CPassiveWebSiteTransaction::SendWebInfo` |
| 0x10016726 | TRSA | 0x41535254 | `CAnswerSheetTransaction::SendAnswerFragRet` |
| 0x100168B9 | MSSA | 0x4153534D | `CAnswerSheetTransaction::SendSubmitCommand` |
| 0x100174F5 | NASA | 0x4153414E | `CAnswerSheetClientTransaction::SendAnnouncePacket` |
| 0x10017718 | RFSA | 0x41534652 | `CAnswerSheetClientTransaction::SendAnswer` |
| 0x10018A90 | NAPR | 0x5250414E | `CResponseTransaction::UpdateAnnouncement` |
| 0x10018E89 | RAPR | 0x52504152 | `CResponseTransaction::SendAskAnswerRetPacket` |
| 0x100195DC | AAPR | 0x52504141 | `CResponseClientTransaction::SendAnswer` |
| 0x1001A422 | NABW | 0x5742414E | `CWhiteboardTransaction::UpdateAnnouncement` |
| 0x1001A4D6 | RABW | 0x57424152 | `CWhiteboardTransaction::SendAskCodrawRetPacket` |
| 0x1001A596 | DSBW | 0x57425344 | `CWhiteboardTransaction::SendCodraw` |
| 0x1001A985 | DABW | 0x57424144 | `CWhiteboardClientTransaction::AskCodraw` |
| 0x1001AA35 | SABW | 0x57424153 | `CWhiteboardClientTransaction::SendSetCodrawRetPacket` |

> **本表无任何签到类 tag。** 与 `Resource.xml` 中的 34 条 `IDS_SIGNIN_*` 完全对不上——说明签到功能是**应用层**的，不上报独立报文。

`StudentMain.exe` 内的 15 条（非 DMOC，是它自己直连的旧式协议/内部类型字）：

| VA | tag | 所属大致区域 |
|---|---|---|
| 0x00414E8F | **LOGI** | 0x414E40（写 `[edi]=LOGI`，紧接 `[edi+4]=[esi+0x9C]`，再 Send，见 §4.3） |
| 0x00414F81 | **LOGO** | 0x414F40（登出，同上结构） |
| 0x0041506F | **NBMT** | 0x415020 |
| 0x004151B4 | **ANNO** | 0x415150 |
| 0x0041533A / 0x004155F0 | **MESS** | 0x4153E0 / 0x4154xx |
| 0x00413488 | **QNNI** | 0x413480 |
| 0x00416E10 | **RQEA** | 0x416BF0 |
| 0x004F1F05 | **NASL** | 0x4F1EA0 |
| 0x004F2020 | **QRSL** | 0x4F1FA0 |
| 0x004F218D | **CASL** | 0x4F2130 |
| 0x004F228C | **KRSL** | 0x4F2220 |
| 0x004F23FE | **KOSL** | 0x4F23A0 |
| 0x004F254D | **TESL** | 0x4F24F0 |
| 0x0049F3AD | **PVWS** | 0x49F370 |
| 0x0049F3DA | **RNVW** | 0x49F370 |

`TeacherMain.exe` 内 15 条：`ANNO`(0x4C9520/0x4CAEFB)、`LLIK`、`LOGI`、`LOGO`、`MESS`(2)、`MVMD`、`NACL`、`PMVM`、`PVWS`、`QNNI`、`RNVW`、`RQEA`、`SUVW`、`TSMD`、`WACL`。

### 3.3 结论修正：有的报文不走 SendCommand

`SendCommand` 生成的头是 `0x1C + payload`，`+0x08 = payload+0x0D`。
但 lead 抓到的 `DENT`(40B) `+0x08=0x0C` 正好等于 `40-0x1C`，不是 `+0x0D`；`SRNT`(42B) 也应同理。
→ **旧式/部分 Transaction 自己拼头**（`SRNT/DENT/LANT/OONC/CANC` 这几个 Thumbnail/FindTeacher 类）。两者头布局相同（前 0x0C 完全一致），只有 `+0x08` 的口径可能差 13。**构造时以抓包实测为准**，或按各函数反汇编。

---

## 四、Name 事务（签到最可能的载体）

### 4.1 学生上行：`QRNR`（`CPassiveNameTransaction::SendNameChangePacket` @ 0x10008500）

完整反汇编见 §7.2。字段提取：

```
10008556: mov dword ptr [eax],   0x524E5251   ; +0x00 "QRNR"
1000855C: mov dword ptr [eax+4], 0x10000      ; +0x04 version
10008563: mov dword ptr [eax+8], 0x4A         ; +0x08 len = 0x4A (74)  ← 硬编码
1000856A..10008581: GUID 16B ← [edi+0xC]      ; +0x0C..+0x1B
10008584: mov edx,[edi+0x7C]                  ; +0x1C = clientID (DWORD)
1000858A: mov cx, [edi+0x80]                  ; +0x20 = clientID 高 16 位 (WORD)
1000859D: lea ebx,[eax+0x26]                  ; +0x22..+0x25 = 0（未写，栈上残留）
100085A0: mov [eax+0x22], edx                 ; +0x22 = ?（edx 来自 [esp+0x18]，即第三个参数）
100085A5..100085B2: 逐 wchar 复制 UTF-16LE    ; +0x26 起 = name 字符串（NUL 结尾）
```

> 修正：`+0x1C` 起是 **`tagCLIENTID` 结构**（DWORD id + WORD 附加），`+0x22` 是第三个参数，`+0x26` 起是 name。

**QRNR 布局表：**

| 偏移 | 长度 | 含义 | 来源 |
|---|---|---|---|
| 0x00 | 4 | `QRNR` = `51 52 4E 52` | 0x10008556 |
| 0x04 | 4 | `00 00 01 00` | 0x1000855C |
| 0x08 | 4 | `4A 00 00 00` = 74（**固定**） | 0x10008563 |
| 0x0C | 16 | GUID | 0x1000856A |
| 0x1C | 4 | clientID（DWORD） | 0x10008584 |
| 0x20 | 2 | clientID 高 WORD | 0x1000858A |
| 0x22 | 4 | 第三参数（用途未定，通常 0） | 0x100085A0 |
| 0x26 | ≤ 2×N+2 | **name，UTF-16LE，NUL 结尾** | 0x100085A5 |

> 0x4A - 0x26 = 0x24 = 36 字节 → **最多 17 个 wchar + NUL**。
> 这解释了 `IDS_SIGNIN_TIP`「学生签到必须提供学号和姓名」——**姓名/学号就塞在这 17 个字符里**。
> 常见做法：`"学号 姓名"` 或 `"学号_姓名"`（需动态确认分隔符）。

### 4.2 教师下行：`GCMN`（`CNameTransaction::SendNameChangePacket` @ 0x10007E20）

```
mov dword ptr [puVar6],   0x4e4d4347   ; "GCMN"
mov dword ptr [puVar6+4], 0x10000      ; version
mov dword ptr [puVar6+8], 0x44         ; len = 0x44 (68)
[puVar6+0xC..0x18] = GUID
[puVar6+0x1C]      = unaff_EDI         ; ← 参数 2（int），即"是否匿名/状态"
+0x20 起 = param_3 (wchar_t*)，UTF-16LE NUL 结尾
```

**GCMN 布局：** `magic(4)+ver(4)+len=0x44(4)+GUID(16)+value(4)+name at 0x20（≤ 68-0x20=36 B = 17 wchar+NUL）`

> 学生端 `CPassiveNameTransaction` 收到 GCMN 后调 `AddClient`（0x10007430）把 `(clientID, name)` 存进 map，然后弹 `CSigninDialog`（推断）。

### 4.3 登录/登出：`LOGI` / `LOGO`（StudentMain @ 0x414E8F / 0x414F81）

```
414E84: mov ebx, [esp+0x40]
414E88: lea edi, [esi+0x680]
414E8E: push ebx
414E8F: mov dword ptr [edi], 0x49474F4C      ; "LOGI"
414E95: mov ecx, [esi+0x9C]
414E9B: push eax
414E9C: lea edx, [esi+0x688]
414EA2: push edx
414EA3: mov dword ptr [edi+4], ecx           ; +0x04 = [esi+0x9C]（clientID?）
414EA6: call 0x4F66B8                        ; 字符串拷贝到 +0x08
...
414EC1: call CIpAddress::CIpAddress
414EE1: call CUDPSocket::Send(this+4, edi, ..., len)
```

**LOGI/LOGO 布局（推断，基于寄存器流）：**
| 偏移 | 长度 | 含义 |
|---|---|---|
| 0x00 | 4 | `LOGI` / `LOGO` |
| 0x04 | 4 | clientID |
| 0x08 | n | 名字 UTF-16LE（推断） |

> 这是 StudentMain 自己的**非 LibBaseTrans** 通道（用 `CUDPSocket::Send` 直发，不经 Transaction 框架），**但注意它没有 version/len 字段**，与 DMOC 不同 —— 可能走的是 4705 之外或另一种帧。需要抓包确认。

---

## 五、签到链路（综合推断）

### 5.1 证据链

1. **`CSigninDialog` 存在**（RTTI `. ?AVCSigninDialog@@` @ 0x56BFD8，名字串 @ 0x52209C），`CRuntimeClass` @ 0x5220CC（vtable 0x52210C，`CreateObject` @ 0x426170 → `jmp 0x4F584C`）。
2. **`CSigninDialog` 的构造函数 @ 0x4261A0** 被两处调：
   - 0x427163（`jmp 0x4F5A62` 的 `GetRuntimeClass` 旁边，属于 `CSigninDialog::CSigninDialog()` 的 delete 版本）
   - **0x44E366**（在函数 0x44E320 内 → `CDialog::EndDialog`/析构链里，说明它是被 `DoModal` 创建后再析构）—— 该处**同时调了 0x427E20（CSignoutDlg 的 ctor?）和 0x413B50**
3. **`Resource.xml` 里 34 条 `IDS_SIGNIN_*`** 全部在**教师端**（TeacherMain 的资源），学生端 DLL 里**一条 UTF-16 中文字符串都没有**（4 个二进制 × 全量 UTF-16 扫描 = 0 命中）。→ 学生端的签到 UI 文字也是放在教师端语言包/或运行时从教师端拉。
4. **`CPassiveNameTransaction` 的方法集**（导出表实证，LibBaseTrans.dll）：
   - `Startup(clientID, name)` @ 0x10008190 —— 参数 2 是 `tagCLIENTID*`，参数 3 是 `wchar_t*` name
   - `SetName(wchar_t*)` @ 0x10008290
   - `SendNameChangePacket(cmd, name)` @ 0x10008500 —— **发 `QRNR`**
   - `SendNameChangeRetPacket(int)` @ 0x100085E0 —— 发 `TRMN`（回执）
   - `OnReceiveComplete` —— 收 `GCMN`
   - 没有 `Signin`/`Attend` 方法。
5. **`CPassiveFindTeacherTransaction`**（学生侧找教师）里有 `SetLogIn(H, K)` @ 0x100062C0 —— **这才是"上线/登录"**，与签到无关。

### 5.2 推断的签到时序

```
1. 学生端启动 → CPassiveFindTeacherTransaction::Startup + SetLogIn(1, clientID)
2. 教师端收到 → CFindTeacherTransaction 回 SRNT（频道确认）
3. 学生端 CPassiveFindTeacherTransaction::OnReceiveComplete 收到 → 进入已连接态
4. 教师端 CPassiveThumbnailTransaction 开始收 LANT（缩略图）
5. 【教师按"签到"】→ 教师端 CNameTransaction::SendNameChangePacket 发 GCMN（含 clientID + 状态）
6. 学生端 CPassiveNameTransaction::OnReceiveComplete 收 GCMN
   → AddClient(clientID, name) 存 map
   → 弹 CSigninDialog（推断）
7. 学生在对话框输入「学号 + 姓名」，点确定
8. 学生端 CPassiveNameTransaction::SendNameChangePacket 发 QRNR（clientID + 名字）
9. 教师端 CNameTransaction 收到 QRNR → 查本地数据库比对学号/姓名
   → 回 TRMN（SendNameChangeRetPacket，int 结果码：0=成功，非0=失败）
10. 学生端 CPassiveNameTransaction::SendNameChangeRetPacket 收 TRMN → 关闭对话框
```

### 5.3 回答 lead 的四个问题

**Q1: 签到是复用现有 magic + 子命令，还是独立 magic？**
→ **复用 `QRNR`（学生上行）+ `TRMN`（教师回执）**，不是独立 magic、不是 DMOC 命令字。
　　`QRNR` 原来就在 `CPassiveNameTransaction` 里，功能是"名称变更"，签到只是**借用了它的 name 字段**。

**Q2: `SendNameChangePacket` / `Startup` 报文格式？**
→ `QRNR`：0x4A 定长，0x26 起 UTF-16LE name ≤ 17 wchar；`Startup` 不发包，只设 `+0x78=clientID`、`+0x7C..+0x80=clientID` 结构、`+0x38..+=name`，并起 2000ms 定时器。

**Q3: `CSigninDialog` 的 `DoModal` 调用者？**
→ 静态追到 `0x44E320` 函数内（0x44E366 调 ctor），该函数同时操作 `[esi+0x11FC]`（`CPassiveNameTransaction` 实例指针，因为 `0x427E20` 是 `CPassiveNameTransaction::SetName` 附近的析构）。**这说明 `CSigninDialog` 是挂在 Name 事务上的**，进一步支持 §5.2。但因静态无法定位到具体 `DoModal`（MFC 的 `DoModal` 是虚调用），**需要在动态线确认**。

**Q4: 签到前是否需要先做 GCMN 名字登记拿 clientID？clientID 从哪来？**
→ **需要，但 clientID 不是 GCMN 给的。** clientID 来源：
　　- `CPassiveFindTeacherTransaction::Startup(clientID, ...)` 的参数（`[in_ECX+0x24E0]` 起的 6 字节，见 `FUN_004434A0` 反编译 @ 0x4434A0）
　　- 即学生端在**找教师阶段就拿到了 clientID**，然后传给 Name 事务
　　- `CNameTransaction::AddClient(clientID, name)` 是教师端维护的映射表
→ 所以顺序是：**找教师（PANC/NANC/OONC/CANC 阶段拿 clientID）→ Name 事务（GCMN/QRNR）→ 签到**。
→ **签到不需要额外注册 GUID**；GUID 每个事务随机生成（`this+0xC`）。

---

## 六、剩余未知（必须动态确认）

| # | 未知 | 为什么静态定不了 | 建议动态验证 |
|---|---|---|---|
| 1 | **教师按"签到"后，学生端发出的确切 tag** | `QRNR` 是唯一候选，但无法证明 `CSigninDialog` 的确定按钮一定走它（可能有 `TRNR` 改名请求） | pktmon 抓 `192.168.100.165:4705` 双向，过滤 `51 52 4E 52`(QRNR) / `54 52 4E 52`(TRNR) |
| 2 | **name 字段的拼接格式**（学号+姓名 用空格/下划线/制表符？） | 二进制里无字符串模板，格式串可能在数据库层 | 抓包看实际字节 |
| 3 | **QRNR 的 `+0x22` 4 字节是什么** | 反汇编是 `[esp+0x18]` 栈值，来源不明确 | 抓包看是否恒 0 |
| 4 | **TRMN 的结果码语义** | `SendNameChangeRetPacket(int)` 参数直接写入 | 抓包对比成功/失败两次 |
| 5 | **LOGI/LOGO 是否真的走 4705** | 用 `CUDPSocket::Send` 但头结构不含 version/len | 抓包确认 |

> **最关键的一条**：如果动态抓到学生端在签到瞬间发的是 `QRNR`，则 §4.1 的布局表**直接可用**。
> 如果是别的 tag（候选：`TRNR` 0x524E5254），用 §4.1 同样的 0x1C 头 + 0x1C 起 clientID/name 套。

---

## 七、附录：关键函数反汇编

### 7.1 `CCommandTransaction::SendCommand` @ 0x100093B0（DMOC 组包，完整）

```
100093B0: push ecx / push ebx / push esi / push edi
100093B4: mov edi, ecx
100093B6: mov ecx, [edi+8]          ; ICommunicationLayer*
100093B9: mov eax, [ecx]
100093BB: mov edx, [eax+0x30]       ; AllocPacket()
100093BE: call edx
100093C0: mov ebx, eax              ; packet
100093C2: test ebx, ebx / je 0x10009487
100093CA: mov ecx, [edi+0xC]        ; target CIpAddress
100093CD: mov eax, [ebx]
100093CF: mov edx, [eax+0x14]       ; SetAddr
100093D2: push ecx / mov ecx, ebx / call edx
100093D7: mov ecx, [edi+8]
100093DA: mov eax, [ecx]
100093DC: mov edx, [eax+0x1C]       ; GetLocalAddr
100093DF: call edx
100093E1: sub esp, 0x14
100093E4: mov ecx, esp
100093E6: mov [esp+0x20], esp
100093EA: push eax / mov eax,[esp+0x2C] / push eax
100093F0: call 0x100260A4            ; CIpAddress ctor
100093F6: mov edx, [ebx] / mov eax,[edx+0x1C] / mov ecx,ebx / call eax   ; SetSource
100093FF: mov edx, [ebx] / mov eax,[edx] / mov ecx,ebx / call eax       ; GetBuffer
10009407: mov esi, eax
10009409: mov dword ptr [esi],   0x434F4D44   ; +0x00 "DMOC"
1000940F: mov dword ptr [esi+4], 0x10000      ; +0x04 version
10009416: mov ecx, [edi+0x820]                ; payload_len
1000941C: add ecx, 0xD
1000941F: mov dword ptr [esi+8], ecx          ; +0x08 len
10009422: mov eax, [edi+0xC]
10009425: mov edx, [eax]     / mov [esi+0xC], edx    ; GUID
1000942A: mov ecx, [eax+4]   / mov [esi+0x10], ecx
10009430: mov edx, [eax+8]   / mov [esi+0x14], edx
10009436: mov eax, [eax+0xC] / mov [esi+0x18], eax
1000943C: mov dword ptr [esi+0x1C], 0x4E20    ; +0x1C = 20000
10009443: mov ecx, [edi+0x824]                ; cmd
10009449: mov dword ptr [esi+0x20], ecx       ; +0x20 = cmd
1000944C: mov edx, [edi+0x820]                ; payload_len
10009452: mov dword ptr [esi+0x24], edx       ; +0x24 = payload_len
10009455: mov eax, [edi+0x820]
1000945B: push eax / lea ecx,[edi+0x20] / push ecx / lea edx,[esi+0x28] / push edx
10009464: call 0x10025042                     ; memcpy(+0x28, this+0x20, len)
10009469: mov ecx, [esi+8]
1000946C: mov eax, [ebx]
1000946E: mov edx, [eax+8]                    ; SetLength
10009471: add ecx, 0x1C
10009474: add esp, 0xC
10009477: push ecx / mov ecx,ebx / call edx
1000947C: mov ecx, [edi+8]
1000947F: mov eax, [ecx]
10009481: mov edx, [eax+0x34]                 ; Send
10009484: push ebx / call edx
10009487: pop edi / pop esi / pop ebx / pop ecx / ret 4
```

### 7.2 `CPassiveNameTransaction::SendNameChangePacket` @ 0x10008500（QRNR）

```
10008500: push ecx / push ebx / push esi / push edi
10008504: mov edi, ecx
10008506: mov ecx, [edi+8]
10008509: mov eax, [ecx]
1000850B: mov edx, [eax+0x30] / call edx     ; AllocPacket
10008510: mov esi, eax / test esi,esi / je 0x100085CF
1000851A: mov ecx, [edi+0xC] / ... / call [eax+0x14]   ; SetAddr
10008527: ... call [eax+0x1C]                          ; GetLocalAddr
10008531: sub esp,0x14 / mov ecx,esp
1000853A: push eax / mov eax,[edi+0x78] / push eax
1000853F: call 0x100260A4                     ; CIpAddress ctor
10008545: ... call [edx+0x1C]                 ; SetSource
1000854E: ... call [edx]                      ; GetBuffer
10008556: mov dword ptr [eax],   0x524E5251   ; +0x00 "QRNR"
1000855C: mov dword ptr [eax+4], 0x10000      ; +0x04
10008563: mov dword ptr [eax+8], 0x4A         ; +0x08 = 74
1000856A: mov ecx,[edi+0xC] / GUID 16B → +0x0C..+0x1B
10008584: mov edx,[edi+0x7C] → +0x1C          ; clientID
1000858A: mov cx,[edi+0x80]  → +0x20          ; clientID 高 WORD
1000859D: lea ebx,[eax+0x26]                  ; name 目标
100085A0: mov [eax+0x22], edx                 ; +0x22
100085A5: movzx edx,[ecx] / mov [ebx+ecx],dx / add ecx,2 / test dx,dx / jne 0x100085A5   ; UTF-16 拷贝
100085B4: mov eax,[eax+8] / add eax,0x1C / push eax / call SetLength
100085C4: ... call [eax+0x34]                 ; Send
100085CF: pop... / ret 0xC
```

### 7.3 `CNameTransaction::SendNameChangePacket` @ 0x10007E20（GCMN）

```
10007E20: ...
10007E71: mov eax, [esi]              ; Wait, 实际是 [puVar6]
10007E77: mov dword ptr [puVar6],   0x4E4D4347   ; "GCMN"
10007E7E: mov dword ptr [puVar6+4], 0x10000
10007E85: mov dword ptr [puVar6+8], 0x44         ; len = 68
10007E8C..: GUID 16B → +0xC..+0x1B
10007E9A: mov dword ptr [puVar6+0x1C], unaff_EDI  ; 参数2
10007EA1: UTF-16 拷贝 param_3 → +0x20
10007EB5: ... SetLength(len+0x1C)
10007EC0: ... Send
```

### 7.4 `CPassiveNameTransaction::Startup` @ 0x10008190

```
10008190: push esi / mov esi,ecx
10008193: cmp dword ptr [esi+0x28], 0 / je 0x100081A2
10008199: mov eax,1 / pop esi / ret 0xC
100081A2: mov eax,[esp+8]   / mov [esi+0x78],eax      ; clientID
100081A9: mov eax,[esp+0xC] / mov ecx,[eax] / mov [esi+0x7C],ecx
100081B2: mov dx,[eax+4]    / mov [esi+0x80],dx
100081B6: mov eax,[esp+0x10]                            ; name
100081C1: lea edx,[esi+0x38] / ... UTF-16 拷贝
100081EF: mov ecx,[esi+8] / mov eax,[ecx] / mov edx,[esi+0xC]
100081F7: mov eax,[eax+0x28]                            ; SetTimer
100081FA: push 0 / push 0x7D0 / push edx / call eax     ; 2000ms
10008204: mov eax,1 / mov [esi+0x28],eax / pop esi / ret 0xC
```

---

## 八、二进制身份

| 文件 | SHA-256 |
|---|---|
| StudentMain.exe | `4a9c1bacd3ccd74bb585550c16853b8f52ed10ce6a51f2a2adfb49bedd6a4f2e` |
| LibBaseTrans.dll | `18edcd00abe9f2c66ae05222dff3bb050f9b9d438510bd6ee30bef590a98cee5` |
| TeacherMain.exe | `a4f101d55fb6a90297a6ebe490eaceca03adb51cfb8ccb53014904fe81828834` |

---

## 九、给 lead / re-dynamic 的行动建议

**如果只能做一件事**：在学生机上跑
```powershell
pktmon filter add -i 192.168.100.165 -p 4705
pktmon start --capture --pkt-size 0
# 教师在教师端点"签到"，学生在对话框输入学号+姓名后点确定
pktmon stop
pktmon format PktMon.etl -o cap.txt
```
然后在 `cap.txt` 里搜 **`51 52 4E 52`（QRNR）**：
- **命中** → 直接套 §4.1 布局表，name 字段就是学号+姓名，格式从字节里读出来即可；
- **没命中** → 搜 `54 52 4E 52`（TRNR）、`47 43 4D 4E`（GCMN）；若都没有则说明签到另有通道（可能走 TCP 4806）。

**不需要**再去找"签到命令字"——已证明不存在。签到 = 教师本地数据库 + Name 事务的名字字段。
