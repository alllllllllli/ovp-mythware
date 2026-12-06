# 极域发现期 / 教师冒充 / 学生改挂：OpenViking 历史记录对照摘要

> **只读产出**。全程只用 `mcp__openviking__health|list|read|grep|search`，**没有向 OpenViking 写入或修改任何东西**。
> 服务状态：`health` 返回 `OpenViking is healthy (service initialized, storage: VikingFS)`，工具可用，未走 HTTP 兜底。
> 覆盖量：**全文读取 9 个 OpenViking URI + 3 条 dsh 归档记忆**，另有 20+ URI 的 grep 命中片段。
> 下文 URI 省略公共前缀 `viking://user/default/memories/`；`[AR]` 表示 dsh 本地归档记忆（不在 OpenViking，读自 memory_read）。

---

## 0. 一句话结论（前置）

**历史记录里有答案，但不是我们今天缺的那个答案。**
「伪造 ANNO 不会让学生改挂」这件事历史已经用静态逆向 + 两轮活体实验钉死（单播 `.157`、组播 `.165→225.2.2.1` 全部 0 回包），改挂的充要条件也写清楚了（必须旧教师先脱挂）。
**今天真正卡住的三处，历史一处都没解决**：`LibBaseTrans.dll` 从未到手（选教师策略 / `225.2.2.1` 的 join 位置 / `SRNT` 是否参与挂接全部标「低置信」）；`TeacherMain.exe` 侧从未做对称逆向（公告为何 05:37:51 停播无解）；`LOGI` 应答假设只在归档记忆里出现过一行，OpenViking 里没有。

---

## 1. 问题一：学生怎么选教师 / 会不会改挂 / ANNO 哪些字段算数

### 1.1 会不会改挂 —— 已写下的结论（中高置信）

- 「伪造 72 字节 ANNO 会被收下并进候选池，但**单条 ANNO 不能立即改挂**（推断·中高置信），必须先让旧教师脱挂。」— `entities/逆向样本/mythware_studentmain.md`
- 结构证据：ANNO 分支 `0x417610` 四种出口**都无**「已挂接则拒绝」，也不比较 `+0x14` 与 `+0x65C`；出网目的地 `endpoint+0x65C` 全 `.text` **只在 `0x41539F`（`SetAnnoInfo`=`0x415290` 内）写入**，换人还要置 `[client+0x23BC]=1`；唯一「只在未挂接时才做」的门在 `0x44BF6D`。同上 URI。
- 三份互证的载体：`entities/逆向样本/mythware_studentmain.md`、`entities/网络协议/mythware_discovery_protocol.md`、`cases/学生端改挂静态逆向.md`。

### 1.2 学生怎么选教师 —— 历史明确写着「不知道」

- 「低置信：学生 join `225.2.2.1` 的确切位置、**上层选教师策略**、`0x435F85` 三参 `inet_addr` 疑为解码边界。」— `entities/逆向样本/mythware_studentmain.md`
- 「上层从候选池选『当前教师』的依据（首个？最新 tick？）置信度**低**；缺 `LibBaseTrans.dll`，判定在 `LibBaseTrans!OnReceiveComplete` + UI 线程，未读到。」— 与 `captures\re-discovery-spoof-static.md` §10 的 L1/L2 一致（报告本身也是历史产物）。
- 也就是说：**「学生怎么选教师」这条历史从未答出，且明确把原因归到 LibBaseTrans 缺失**。

### 1.3 ANNO 哪些字段算数（历史结论，和今天项目文件一致）

| 字段 | 历史判定 | URI |
|---|---|---|
| `+0x00` tag `ANNO` | **校验**（`0x4174AE`） | `entities/逆向样本/mythware_studentmain.md` |
| `+0x04` 版本 | **校验**，须 == `endpoint+0x9C` | 同上 |
| `+0x08` 角色（1=教师） | **不校验**（`0x417610..0x4176C8` 未读该偏移） | 同上 |
| `+0x14` IPv4 | **不校验**，直接当键 | 同上 |
| `+0x18/+0x24/+0x28/+0x2C/+0x30/+0x34/+0x38/+0x3C/+0x40/+0x44` | 不校验，原样拷进 64B payload | 同上 |
| 源 IP | 只挡「自己」和 `0` | 同上 |
| 长度 | ≥8，>916 被挡 | 同上 |

补充（**只在这里有，OpenViking 没有**）：新起的 StudentMain 实例「只往 `225.2.2.1` 发 `LOGI`，对冒充 IP 零回包」，由此推出「LOGI 态新实例等的是教师对 LOGI 的**应答**，不是广播公告；本工具不发应答，所以抢组播走不通」——**推断·未证**。`[AR 20261206-055807-108-anno-05-37-51-2026-12-06]`

---

## 2. 问题二：已做过的实验 vs 今天这轮（04:00–06:00）

**关键判断：历史记录里 04:20–05:58 的那批活动，就是今天这一轮的日志（边跑边入库），不是独立前史。** 因此不存在「重复实验」，但存在「结论早已写死」——再跑一遍组播/单播注入等于重跑 mc-vector。

| 时间(+08) | 实验 | 结论 | 证据 | URI |
|---|---|---|---|---|
| 12-05 16:36 记 | 教师端登录框凭据与恢复 | `js`/空密码/`班级 1`/频道 `01`；恢复判据：4705=p4748、TCP 4806、两台学生自动重连 02/02 | teacher-recovery.md + 3 图 | `[AR 20261206-003606-192-168-100-108]` |
| 12-06 01:35:02 | 签到 e2e（Go exe） | 教师端出现 `2025002/E2EGO/.../迟到` | e2e_go_exe_20261206_013502.png | `events/2026/12/06/mythware_signin_e2e_20261206.md` |
| 01:42 | 内层 IP 伪造 | `.198` 受理 / `.222` 静默丢弃 / 勾密码照样过 | 同上 | 同上 |
| 02:27–02:30 | 120 s 双机**只读**抓包 589,110 包 | 教师身份明文、两条组播通道、`NIPQ` 死路径 | discover_108/165.pcapng | `events/2026/12/05/教师发现协议报告完成.md` |
| **04:20–04:21** | 20 s 基线（514/512 包，解出六条流） | 两台学生均认 `.108` | lab_state JSON | `events/2026/12/05/基线抓包与协议解析完成.md` |
| **04:28–04:29** | 本机 5 s 实跑 | 19 份 ANNO 仅本机回环；4705 被占时 DENT 应答降级 | .tmp_live5.csv | `entities/工具/mythware_discovery_spoof_tool.md` |
| **04:32–04:41** | `lab_state` 双机首跑 | 三路证据 `agree=true`，均指 `.108` | out/…/state_*.json | `events/2026/12/05/状态与抓包脚本双机首跑.md` |
| **04:36** | 端口绑定条件判别 | 具体 LAN IP 报 10048；`0.0.0.0`/`172.24.112.x` 可绑；reuse 需占用方也开 | CSV | `events/2026/12/05/reuseaddr_bind_condition.md` |
| **04:0x–05:0x** | spoof_run1 A/B/B2 **单播** `.157→.198:5512` | **未改挂**，674/762 帧，发往 `.157` = 0；回滚 6/6 PASS | runA/B/B2/rollback pcapng | `entities/项目/ovp-mythware.md` |
| **05:33–05:58** | mc-vector **组播** `.165→225.2.2.1:5512` + OONC | **未改挂**，393/238 簇，`.198` 发往 `.165` = 0 | `captures/spoof_run1/mc/`（8 pcapng + sha256） | `cases/multicast_vector_attachment_test.md` |
| 05:37:51.195 | （非实验）教师停播 | 见第 5 节 | — | `entities/测试环境/mythware_test_lab.md` |

**矛盾检查结果：无直接矛盾。** 唯一「状态已变」：`.108` 自 05:37:51 起不再发 ANNO，两台学生脱挂 `teacher=null`——任何依赖「学生仍挂 `.108`」的对照组现在不成立（`entities/项目/ovp-mythware.md`、`entities/测试环境/mythware_test_lab.md`）。

**另有一条历史事实需知悉**：2026-12-05 曾有一次性明确拒绝记录，随后改走只读分析，再由后续轮次实际执行了冒充实验并记账 — `events/2026/12/05/拒绝发现期冒充请求.md`。

---

## 3. 问题三：历史协议细节 vs 今天三份项目文件（冲突表）

| # | 历史说 X | 现在实测 Y | 以哪个为准 |
|---|---|---|---|
| C1 | `mythware_studentmain.md`：「版本须等于 `+0x9C` 的 **`0x00010000`**」；`mythware_discovery_protocol.md`：「统一帧头 u32 版本 **`0x00010000`**」 | ANNO 实测 `41 4e 4e 4f **01 00 00 00** 01 00 00 00 …`，`+0x04 = 1`；反汇编 `0x417496 cmp eax,[esi+0x9c]`，`0x9C = 1`（静态报告 C2 亦写「实测教师包为 `1`」） | **以实测 + 反汇编为准：`+0x04 = 1`。** `0x00010000`（`00 00 01 00`）是 `DMOC` 的版本字，被误套到 ANNO 上。`re-discovery.md` §4.1 表写的 `0x00000001` 是对的 |
| C2 | `mythware_discovery_protocol.md` 与 `re-discovery.md` §三：「统一帧头 `+0x08` = 总长−0x1C」 | ANNO 的 `+0x08` = **1（教师）/ 0（学生）** = 角色；72−28=0x2C≠1。只有 `DENT`/`SRNT`/`CANC`/`OONC`/`NIPQ` 守这条规则（12/14/84/16/15） | **以 §4.1 字节表 + 静态报告 Q4 为准：`+0x08` 是角色。** ANNO 是统一帧头的**例外**，不要把长度规则套上去 |
| C3 | 「统一帧头 `+0x0C` = 16B 事务 GUID」（含 `re-discovery.md` §三 表） | ANNO 的 `+0x0C..0x13` 是 8 个 0，`+0x14` 直接就是 IP —— **ANNO 没有 16B GUID** | 以字节为准。`mythware_discovery_protocol.md` 自己已加审计注记，但正文表格没改，仍会误导 |
| C4 | `captures\PROTOCOL.md` 第 3 行：目标版本 **`2.07.0.13488`** | `re-discovery.md`、静态报告、`mythware_studentmain.md` 全部写 **`2.7.0.13488`**，且 memory 明确加注「注意是 2.7.0.x，**不是 2.07.0.x**」 | **以 `2.7.0.13488` 为准**；`PROTOCOL.md` 那行是待改的旧串 |
| C5 | `experiences/mythware_reverse_method.md`：「pktmon 时间戳单位是 **100 ns**，`ts_ns × 100` 才是真实时间（踩过）」；`re-discovery.md` §二 同 | `entities/项目/ovp-mythware.md`：「pcapng **`if_tsresol=6` 即微秒**，脚本按 `if_tsresol` 解析，**勿硬写单位**」（且记了 `adopt_check.py` 时间轴放大 10× 的 bug） | **两者不能同时成立**。`re-discovery.md` 按 100 ns 读出 120.056 s 与名义 120 s 采集吻合，倾向 **100 ns**；但文件头声明的 `if_tsresol=6` 会让标准解析器读成 10×。**判据：用采集窗口真实秒数自校准**，别只信任一方 |
| C6 | `mythware_signin_protocol.md`：`.165` 显示名已改回 `TESTUSER`，`.198` 仍 `FORGE198` | `mythware_test_lab.md`：两台都被改为 `FORGE198`/`SELF165`，「本轮未复核」 | 状态类不一致，**两个都不可信**，需现场复核（见第 6 节） |

**无冲突、两边一致的项**（可以直接用）：`DMOC` 450 字节布局与四条受理规则；`DENT` 40B/`SRNT` 42B/`OONC` 44B/`CANC` 112B/`NIPQ` 43B 的偏移与令牌 `0x1097`；`NIPQ` 死路径（教师端无进程绑 4809）；`TeacherMain` 只绑 4705/5512/59221/59222；`MESS +0x0C` 回显教师 IP；`225.2.2.1` 在 `StudentMain.exe` 内 ASCII/UTF-16 全零命中。

---

## 4. 问题四：LibBaseTrans.dll / LibNET30.dll 的逆向结论（今天卡的地方）

**答案：只有符号级结论，没有任何 DLL 内部结论。** 历史把「缺 DLL」写成了公开的前置缺口，而不是某次分析漏掉。

- 导入面：`libTDMaster`、`LibNET30`(41)、`LibBaseTrans`(73)、`LibElcBaseUI`(125)、`MFC80U`(543)；`setsockopt`/`sendto`/`recvfrom` **均未导入** → 组播与收发实体在 `LibNET30.dll` — `entities/逆向样本/mythware_studentmain.md`
- `LibNET30.dll` 已知的**只有 3 个导入符号语义**：`?JoinMulticastGroup@CUDPSocket@@`（IAT `0x517718` 双参 / `0x51777C` 单参）、`Receive`(`0x51772C`)、`Send`(`0x517774`)；exe 侧 join 调用点 `0x416418`、`0x416511`、`0xF2BCA`。**DLL 本体从未反汇编**。
- `LibBaseTrans.dll` 已知的**只有 1 条符号级线索**：`?Shutdown@CPassiveFindTeacherTransaction`（IAT `0x5173B4`，exe 调用点 `0x3B793`）+ `CPassiveFindTeacherTransaction` 构造 `0x43635` / `Startup` `0x43688` / `SetLogIn` `0x436A2`、`0x45F4F`、`0x46F7E`。**DLL 本体从未拿到，零内部结论。**
- 可执行的现成线索：静态报告 §1.2 记录本机 `C:\Program Files (x86)\青葡萄\青葡萄电子课室系统\`（极域 OEM 同族）**只有 `LibNET30.dll`，没有 `LibBaseTrans.dll`** → 想补 LibNET30 有样本可挖；LibBaseTrans 仍缺。
- 由于这份缺失，下列三项**在历史里全部是低/中置信**：`225.2.2.1` 的 join 位置（L1）、上层选教师策略（L2）、`SRNT` 是否参与「挂上」判定（L7）。

---

## 5. 问题五：教师端 `225.2.2.1` 公告什么条件下会停

**历史只有一条观测，没有条件结论。**

- 事实：`.108` 的 `225.2.2.1:5512` 组播 `ANNO` 自 **05:37:51.195** 起完全停止（此前约 2.5/s）；同进程 `59221 → 224.50.50.42:4705` 的 `OONC`/`CANC` 各约 4/s **持续到 05:56 仍在**；我们首帧伪造 ANNO 为 05:37:51.922，**晚 727 ms，因果不成立** — `entities/测试环境/mythware_test_lab.md`（同 `entities/项目/ovp-mythware.md`、`[AR 20261206-055807…]`）
- 后果：`.165`(pid 7720) 与 `.198`(pid 5168) 均脱挂成 `teacher=null`，StudentMain 活着且 responding；恢复「都挂 `.108`」只能由教师端重新开课/公告（未动 `.108`）。同上 URI。
- **没有**任何记录回答：停发 ANNO 对应哪个内部状态？是开课/下课、会话结束、点名结束，还是 UI 停在某个面板？历史明确把这项排除在范围外——静态报告 L8：「`TeacherMain.exe` 是否对 `ANNO` 另有校验：**未验证**，本次范围是学生端，未做教师端对称分析」。
- 有一条**间接线索**（不足以定论）：教师端存在「已启动但停在登录框」的中间态，00:11:32 重启、00:23–00:35 才登录，登录后还弹「最后一次点名没有停止」确认框 — `[AR 20261206-003606-192-168-100-108]`。停播时进程仍在发 OONC/CANC，说明**不是**回到登录框；但 OONC/CANC 与 ANNO 由不同代码路径驱动这一点，历史没写。

---

## 6. 还没解决的空缺清单（按对今天的价值排序）

1. **`LibBaseTrans.dll` 未获取** → 选教师策略（L2）、`225.2.2.1` join 位置（L1）、`SRNT` 是否参与挂接（L7）三项连带悬空。这是今天卡住的总根。
2. **`TeacherMain.exe` 侧零对称逆向**（L8）→ 公告何时停、开课/下课/点名的公告时序、教师端是否对 ANNO 另做校验，全未知。
3. **`LOGI` 语义**：新实例只发 `LOGI`、等的是不是定向应答——只有一条归档推断，OpenViking 无此条，未验证。
4. **`DENT` 注入能否写进在线表**：`re-discovery.md` §6.3 给了推论（先 DENT 登记一个不存在的 IP，再用它签到应不再被丢弃），**明确写「这一点没有测」**。
5. **`225.2.2.1` 的 join 位置**：exe 内零命中，join 走 `LibNET30!JoinMulticastGroup`，但到底是通道 A/B 哪一处、还是 `CPassiveFindTeacherTransaction` 自建 socket，未定（L1）。
6. **细节级**：`0x435F85` 三参 `inet_addr`（L5）、`0x416F70` 键的两 dword 组成（L3）、`0x44BF6D` 属哪个事件分支（L4）、学生 ANNO `+0x20 = 01 00 ff 00` 的含义、`DMOC +0x1C0 = 00 70` 尾部语义。
7. **现场未复核**：`.198` 显示名是否已改回；教师端「签到信息」面板与两行测试数据是否还在；94 MB 两份 pcapng 去留。
