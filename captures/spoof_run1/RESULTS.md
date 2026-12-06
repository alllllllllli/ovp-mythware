# 极域「发现期教师冒充」活体实验 — spoof_run1 结果

结论时间：2026-12-06 05:31（Asia/Shanghai）
实验机：学生 192.168.100.198（DESKTOP-KO84T6J）、192.168.100.198 同网教师 192.168.100.108（DESKTOP-4H01BMK）
注入方：192.168.100.157（本机 DESKTOP-QLO0LSC，以太网 2 / ifIndex 14）
观测点：目标机本地 pktmon（NDIS 层，防火墙之上）

---

## 1. 一句话结论

**注入期重启的学生仍然挂 192.168.100.108（真教师），没有改挂 192.168.100.157。**
注入的 674 帧单播 ANNO 全部按时发到 `192.168.100.198:5512` 并出现在学生机的 NDIS 抓包里（抓包计 2620 帧，见 §7 计数口径），学生侧发往 `.157` 的报文为 **0** 帧。

补做的一组「连 Student Service 一起重启」（B2，注入 762 帧）结果相同：新实例第一帧 ANNO 就直接发给 `.108`，仍未挂 `.157`。

---

## 2. 结论要点（逐条对应任务）

| 问题 | 结论 | 证据 |
|---|---|---|
| A 干净重启 → 挂谁 | 挂 `.108` | `runA_198_ctrl.pcapng` |
| B 注入期重启 → 挂谁 | 挂 `.108`，**没挂上 `.157`** | `runB_198_inj.pcapng`、`injB.csv` |
| B2 连服务一起重启（补充） | 仍挂 `.108` | `runB2_198_svcreset.pcapng`、`injB2.csv` |
| 新实例 ANNO/MESS 目的地 | `.108:5512`（全程无一条发往 `.157`） | 三份抓包的 `frames destined to 192.168.100.157: 0` |
| DENT 发往 `.157:4705` | 无（0 帧）；DENT 全部发往 `.108:4705` | B：54 帧、B2：60 帧，均 `.108` |
| 抓到我方注入帧 | 是，`192.168.100.157 -> 192.168.100.198:5512` | B：2620 帧（t=0.0–72.8s）；B2：2980 帧（t=0.1–83.0s） |
| C（改挂后行为） | **不适用**，未发生改挂 | 同上 |

---

## 3. A/B 对照表

| 组 | 抓包 | 时长 | 注入 | 重启方式 | 新实例 | 学生 ANNO 目的 | 学生→`.157` | 学生→`.108` | DENT 目的 | 最终认定教师 |
|---|---|---|---|---|---|---|---|---|---|---|
| A 对照 | `runA_198_ctrl.pcapng` | 44.7s | 无 | StudentMain 单独重启 | pid 9584 | `.108` ×138 | 0 | 516 帧 | `.108:4705` ×18 | **.108** |
| B 实验 | `runB_198_inj.pcapng` | 90.1s | 674 帧单播（实抓 2620） | StudentMain 单独重启 | pid 5476 | `.108` ×330 | 0 | 1164 帧 | `.108:4705` ×54 | **.108** |
| B2 补充 | `runB2_198_svcreset.pcapng` | 100.0s | 762 帧单播（实抓 2980） | StudentMain + STUDSRV 全重启 | pid 1520 | `.108` ×342 | 0 | 1332 帧 | `.108:4705` ×60 | **.108** |
| D 回滚 | `runD_198_rollback.pcapng` | 44.9s | 无 | StudentMain 单独重启 | pid 8552 | `.108` ×126 | 0 | 504 帧 | `.108:4705` ×24 | **.108** |

三组实验里，学生侧 `MESS +0x0C`（客户端自报的教师 IP）始终等于 `192.168.100.108`，从未出现 `192.168.100.157`。

---

## 4. 时间线（实测，取自各抓包与远端日志）

**A（05:14:27 起抓 45s）**
- t=0–5s：老实例（端口 60675/60676/60677）正常挂 `.108`
- t≈5s：kill StudentMain
- t≈8s：SYSTEM 计划任务拉起新实例（launcher 内再 sleep 3s）
- t≈15–20s：新实例（端口 55633/55634）开始出网，ANNO→`.108`、MESS→`.108`、NIPQ→`.108:4809`、DENT→`.108:4705`
- t=20–45s：持续挂 `.108`，无一条发往 `.157`

**B（05:16:45 起抓 90s；注入 674 帧，05:16:43.5–05:17:58.4）**
- t=0–10s：老实例（50455/50456/50457）挂 `.108`，注入帧并行到达 `.198:5512`
- t≈10s：kill；t≈13s 关闭 wwnet0 IPv4、拉起任务；t≈23s 恢复 wwnet0
- t=20–25s：新实例（端口 50455/50456/50457 复用）首帧即 ANNO→`.108`
- t=25–75s：注入仍在持续（至 t≈73s），学生照旧挂 `.108`
- t=75–90s：注入结束，学生仍挂 `.108`

**B2（05:19:08 起抓 100s；注入 762 帧，05:19:07.6–05:20:32.5）**
- t≈5s：kill StudentMain + `Stop-Service STUDSRV`
- t≈9s：`Start-Service STUDSRV`（新 GATESRV，内存态清零）
- t≈13s：拉起新 StudentMain；t≈15–20s 起出网，ANNO→`.108`
- t=20–100s：全程挂 `.108`，注入帧持续到达 `.198:5512`，学生无任何反应指向 `.157`

**D（05:22:09 起抓 45s，无注入）**
- t≈4s：kill；t≈7s 关 wwnet0 IPv4 + 拉起；t≈26s 恢复
- t=15–20s 起新实例（64179/64180/64181）挂 `.108`；t=45s 复检仍在 `.108`

---

## 5. 判据与口径（避免误读）

1. **观测点是学生机 pktmon**，不是本机。本机入站 UDP/TCP 被防火墙丢弃，任何「我方是否收到回包」都不能作判据；本次所有结论只用 `.198` 上的抓包与状态 JSON。
2. **认定教师**取三条独立信号的并集：学生 ANNO 的目的地址、`MESS +0x0C`、DENT 目的地址。三者在四组抓包里一致指向 `.108`。
3. **注入是否到达**：`frames sourced from 192.168.100.157: 2620` 是 `.198` 的 NDIS 抓包计数；工具自身 CSV 记账是 674 帧发送（`injB.csv` 最后一行 `unicast #674`）。抓包/发送 ≈ 3.9，是 pktmon 同一帧在多个 NDIS 层被重复记录所致，不代表重复发送。
4. **CSV 的 `Src` 列显示 `172.24.112.14`**，是工具记录的「本机端点」；抓包里真实源 IP 是 `192.168.100.157`（LAN 出口）。以抓包为准。
5. **`adopt_check.py` 的时间轴放大 10 倍**：它按 100 ns 单位（除以 1e7）换算，而 pktmon pcapng 的 `if_tsresol=6`（微秒）。同一份文件 `adopt_check` 报「跨度 4.5s」，真实是 44.7s。结论（谁挂谁）不受影响，但 `t+` 数值不能直接当秒用。本报告的时间线改用 `captures/spoof_run1/an.py`（按 1e6 换算）产出，`adopt_check.py` 未改动。
6. **应用层是否解析了注入帧**：`.198` 上 StudentMain 有 6 条入站 Allow 规则（TCP/UDP、LocalPort=Any、Domain/Private/Public 三档全开），且已 bind `192.168.100.198:5512`，因此注入帧在协议栈层面被接受、投递到该 socket 属于强推断；「客户端读了但没采纳」无法用抓包直接证明，列为未直接观测项。

---

## 6. 证据清单

目录：`captures\spoof_run1\`

### 抓包（sha256 见 `SHA256SUMS.json`）
| 文件 | 字节 | 说明 |
|---|---|---|
| `runA_198_ctrl.pcapng` | 191196 | A 对照：重启不注入 |
| `runB_198_inj.pcapng` | 780460 | B 实验：注入 + 重启 |
| `runB2_198_svcreset.pcapng` | 931196 | B2 补充：注入 + 服务级重启 |
| `runD_198_rollback.pcapng` | 190020 | D 回滚：重启后回到 `.108` |
| `preA_198_healthy.pcapng` | 88636 | 修复后健康基线（挂 `.108`） |
| `diag_198_after_restart.pcapng` | 7868 | 反例：重启后变「哑端」，只有教师组播 |
| `diag_198_svcreset.pcapng` | 13788 | 反例：只重启服务无效 |
| `diag_198_cwdfix.pcapng` | 6092 | 反例：只改工作目录无效 |
| `diag_198_allproto.pcapng` | 3794956 | 无端口过滤抓包，证明哑端不发任何 4705/5512/4809 |
| `runA_198.pcapng` / `runB_198.pcapng` | 302212 / 316796 | lead 早期预跑（未重启），仅作参考，未计入结论 |

### 注入记账
- `injB.csv`（1348 行，全 TX，unicast #1–#674）
- `injB2.csv`（1524 行，全 TX，unicast #1–#762）

### 状态 JSON（`lab_state.ps1` 原样输出）
- `state\baseline_198.stdout.txt`、`state\baseline_165.stdout.txt`
- `state\final_198.stdout.txt`、`state\final_165.stdout.txt`
- `state\192.168.100.198\...`、`state\192.168.100.165\...`（内含 json + pcapng）

### 日志
- `logs\runA_198_restart.log`、`logs\runB_198_restart.log`、`logs\runB2_198_restart.log`、`logs\runD_198_restart.log`
- `logs\injB.stdout.txt`、`logs\injB2.stdout.txt`（工具自身统计）
- `logs\rollback_198.log`、`logs\rollback_198_rerun.log`、`logs\rollback_165.log`
- `logs\teacher_108_check.log`、`logs\fw_cleanup.log`
- `logs\repair_restart_198.log`、`logs\svcreset_198.log`、`logs\bindfix_198.log`、`logs\cwd_fix_198.log`

### 分析脚本（本次新增，只读判读用）
- `an.py`：按 `if_tsresol=6` 正确换算，输出各 tag 流向、学生 ANNO 目的地序列、5s 分箱
- `_allflow.py`：无端口过滤抓包的通用流向统计
- `lib_rs.ps1`：SSH + `-EncodedCommand` 远端执行封装

---

## 7. 现场异常与处理（这些不是结论，但决定了实验能不能跑）

### 7.1 `.198` 的 StudentMain 一重启就变「哑端」（首要坑）
接手时 `.198` 是 pid 2144（04:55:37 启动）：Responding=True、sess=1，但只有 `172.24.112.20:4705` 一个 socket，5512/4809 未绑定，10s 抓包里学生侧 0 帧。三次尝试均复现：
1. 直接拉起（launcher 默认参数）→ 哑端（`diag_198_after_restart.pcapng`）
2. 重启 STUDSRV 服务再拉起 → 仍哑端（`diag_198_svcreset.pcapng`）
3. 改工作目录为安装目录、命令行加 `Restart` → 仍绑 VPN 地址、仍哑端（`diag_198_cwdfix.pcapng`）

**根因（实测推断，已被正向验证）**：客户端启动时按「本机第一个可用 IPv4」挑绑定地址；`wwnet0` 上有 `172.24.112.20` 时它选 VPN 地址，5512/4809 根本不创建，也就收不到 `225.2.2.1:5512` 的教师组播 → 永远不发起注册。`.165` 之所以正常，是因为它的进程是 12-05 16:22 启动的（当时 wwnet0 还没拿到地址），之后一直没重启。

**处理**：本实验所有重启统一走「临时关闭 wwnet0 的 IPv4 绑定 → 拉起 StudentMain → 立刻恢复绑定」。恢复后客户端保持 LAN 绑定（`preA_198_healthy.pcapng` 证明：三 socket 全在 `192.168.100.198`，ANNO/MESS/DENT/NIPQ 全部指向 `.108`）。这是环境操作，不涉及任何极域配置；关闭窗口约 20s，事后已恢复 `172.24.112.20`。

### 7.2 launcher 两处缺陷（已在 `.198` 上修正并留档）
`C:\Windows\Temp\dsh_stu_launch.ps1` 原版：不带参数启动、工作目录为 `C:\Windows\Temp\cap`。改为 `-Arguments 'Restart'`、`-WorkDir <安装目录>`。`runin.ps1` 未改。

### 7.3 收尾时多出一个 APIPA
第一次 `lab_rollback` 报 `no-new-ip-alias` FAIL：`wwnet0` 上残留 `169.254.110.196/16`（绑定开关的副产物）。`Remove-NetIPAddress` 删除后该地址为空，`Restart-Service wwnet` 重新拿回 `172.24.112.20`，复跑 rollback 6/6 PASS。

---

## 8. 失败与未定项（不粉饰）

1. **实验结论是否定的**：注入期重启没有改挂。A/B 唯一差异是注入，结果相同，说明本轮注入对「重启后的教师认定」没有影响。
2. **C 步不适用**：没有发生改挂，因此没有「改挂后行为」可记录（ANNO/MESS/DENT/LANT 指向 `.157` 的样本一条都没有）。
3. **应用层未直接观测**：注入帧是否被 StudentMain 读取，只能由「已 bind 5512 + 入站 Allow 规则」推断，抓包不能证明它读了。
4. **`.198` 的可用性依赖启动条件**：若不做 wwnet0 处理，重启后的学生端不注册任何人。这会让任何「重启观察」实验得到假阴性。后续在此机做同类实验必须先确认三 socket 都在 `192.168.100.198`。
5. **`.198` 的 StudentMain 重启后端口会复用旧号**（如 B 组 50455–50457），不能用端口区分新老实例；本报告用 `lab_state` 的 pid + 抓包分箱区分。
6. **B/B2 的迁移窗口偏长**：因重启流程新增 wwnet0 开关，单次重启约 20s，比原计划的 8s 长；注入窗口相应拉长到 75s/85s，抓包 90s/100s，均已在 §4 写明。

---

## 9. 回滚核验（原样输出）

### 9.1 `lab_rollback.ps1 -Target 192.168.100.198`
```
=== lab_rollback target=192.168.100.198 marker=discovery_spoof expected_teacher=192.168.100.108 ===
[PASS] leftover-runner-processes: matched=0 left=0
[PASS] staging-dir-removed: temp\lab exists=False
[PASS] studentmain-alive: pid=8552 responding=True 4705<-8552 5512<-8552 4809<-8552
[PASS] attached-to-expected-teacher: seen=192.168.100.108 expected=192.168.100.108
[PASS] no-experiment-scheduled-task: suspicious=0 total_tasks=202
[PASS] no-new-ip-alias: lan_192.168.100_count=1 stray_ipv4=0 :: ADDR=192.168.100.198/24 if=12 | ADDR=172.24.112.20/24 if=24

ROLLBACK_RESULT: PASS (6/6)
```

### 9.2 `lab_rollback.ps1 -Target 192.168.100.165`
```
=== lab_rollback target=192.168.100.165 marker=discovery_spoof expected_teacher=192.168.100.108 ===
[PASS] leftover-runner-processes: matched=0 left=0
[PASS] staging-dir-removed: temp\lab exists=False
[PASS] studentmain-alive: pid=7720 responding=True 4705<-7720 5512<-7720 4809<-7720
[PASS] attached-to-expected-teacher: seen=192.168.100.108 expected=192.168.100.108
[PASS] no-experiment-scheduled-task: suspicious=0 total_tasks=202
[PASS] no-new-ip-alias: lan_192.168.100_count=1 stray_ipv4=0 :: ADDR=192.168.100.165/24 if=12 | ADDR=172.24.112.13/24 if=24

ROLLBACK_RESULT: PASS (6/6)
```

### 9.3 本机防火墙规则
```
found 2
after 0
whoami=desktop-qlo0lsc\admin
Get-NetFirewallRule -DisplayName 'DSH-Lab-Mythware-Discovery*' -> count=0
```

### 9.4 教师机未受影响（`192.168.100.108`）
```
host=DESKTOP-4H01BMK
teacher pid=4748 sess=1 resp=True ws=12MB start=12-06 00:11:32
udp 192.168.100.108:5512 pid=4748
udp 192.168.100.108:4705 pid=4748
```

### 9.5 收尾状态（`lab_state.ps1`）
- `.198`：pid 8552，sess 1，Responding=True，4705/5512/4809 全部绑 `192.168.100.198`；`teacher.ip=192.168.100.108`，`mess_0x0c=192.168.100.108`，`anno_dst=192.168.100.108`，`agree=true`，10s 内发往教师 150 帧
- `.165`：pid 7720 未动，三 socket 全绑 `192.168.100.165`；`teacher.ip=192.168.100.108`，`agree=true`，发往教师 138 帧

---

## 10. 复现命令

```powershell
# 0) 基线（只读）
powershell -NoProfile -File tools\lab\lab_state.ps1 -Target 192.168.100.198 -Seconds 10 -OutRoot captures\spoof_run1\state

# A) 对照：抓 45s，中途 kill + 重启（重启脚本见 logs\runA_198_restart.log）
powershell -NoProfile -File tools\lab\lab_capture.ps1 -Target 192.168.100.198 -Seconds 45 `
  -OutRoot captures\spoof_run1 -OutFile captures\spoof_run1\runA_198_ctrl.pcapng

# B) 实验：抓 90s + 注入 75s
powershell -NoProfile -File src\discovery_spoof.ps1 -NoListen -AdvertiseIp 192.168.100.157 `
  -IntervalMs 100 -Seconds 75 -UnicastTarget 192.168.100.198 `
  -LogPath captures\spoof_run1\injB.csv

# 判读（时间轴正确版）
python captures\spoof_run1\an.py captures\spoof_run1\runB_198_inj.pcapng

# 回滚
powershell -NoProfile -File tools\lab\lab_rollback.ps1 -Target 192.168.100.198
powershell -NoProfile -File tools\lab\lab_rollback.ps1 -Target 192.168.100.165
```

重启（本实验实际使用的流程，SYSTEM 一次性任务）：

```powershell
Stop-Process -Name StudentMain -Force
Set-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -Enabled $false
schtasks /create /tn DshStartStu /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\dsh_stu_launch.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f
schtasks /run /tn DshStartStu
Start-Sleep 10
schtasks /delete /tn DshStartStu /f
Set-NetAdapterBinding -Name 'wwnet0' -ComponentID 'ms_tcpip' -Enabled $true
```

---

## 11. 三个数字（给 lead 的一句话版）

- 注入帧数：**674**（B，工具记账）/ **2620**（B 抓包观测）；B2 为 762 / 2980
- 学生发往 `.157` 的包数：**0**
- 学生发往 `.108` 的包数：**1164**（B）/ **1332**（B2）/ 516（A）/ 504（D）

---

## 组播向量补充实验（mc-vector）

**一句话结论**：从实验室网段内的 `.165` 真发组播——80 秒内 **393 帧教师 ANNO**（72 B，+0x14=.165）打到 `225.2.2.1:5512`、**238 帧 OONC**（44 B，+0x1C=.165）打到 `224.50.50.42:4705`——`.198` **没有把任何一个包发给 .165**，认定教师一次都没变。上一轮单播注入「没改挂」不是「组播走错网卡」造成的假阴性，**组播向量同样不成立**。

### 1. 现场
| 项 | 值 |
|---|---|
| 注入源 | `192.168.100.165`（DESKTOP-69B5N6N，默认路由在实验室网段），StudentMain pid 7720 |
| 观察对象 | `192.168.100.198`（DESKTOP-KO84T6J），StudentMain pid 8552（05:22 起）/ 5168（05:41:44 起，第 3 轮重启） |
| 教师 | `192.168.100.108`，**全程未登录、未操作** |
| 注入参数 | `-NoListen -AlsoOonc -AdvertiseIp 192.168.100.165 -IntervalMs 150`（不给 `-NoMulticast`） |
| 观测 | 两端 `pktmon`（NDIS 层，绕过防火墙），`captures\spoof_run1\mc\*.pcapng` |

**pktmon 计数口径**（重要）：同一帧在发送端被 NDIS 复制 **6** 份、在接收端复制 **4** 份。所以原始帧数要除以拷贝数才是真实发送数。本文用「2 ms 内聚簇」还原：`run4` 在 `.165` 侧 2358 原始 = **393 簇**，在 `.198` 侧 1572 原始 = **393 簇**——两侧簇数完全相同，证明 `.198` NIC 上看到的就是同一批帧（不是背景噪声）。

### 2. 四问逐条
| 问 | 答 | 证据 |
|---|---|---|
| 抓包里有 `.165 -> 225.2.2.1:5512` 的 ANNO，且 +0x14=.165？ | **有**，72 B，+0x14=`c0a864a5`=192.168.100.165；run4 共 393 帧（原始 2358/1572） | `run4_165.pcapng` / `run4_198.pcapng` |
| 有 `.165 -> 224.50.50.42:4705` 的 OONC，且 +0x1C=.165？ | **有**，44 B，+0x1C=`c0a864a5`；run4 共 238–239 帧 | 同上 |
| `.198` 有没有把任何 ANNO/MESS/DENT 发给 `.165`？ | **没有，一个包都没有**。run2 全量 2726 帧、run4 全量 4426 帧里 `dst==192.168.100.165` 的 IPv4 帧 = **0** | `mc_an.py` Q3 |
| `.198` 的认定教师变了吗？ | **没变/没有新的**。run2 全程仍指向 `.108`（ANNO 目的 ×258、MESS +0x0C=.108 ×144、DENT→.108 ×48，60 s 无一次跳变）；run3/run4 新实例干脆**谁都不认**，只往 `225.2.2.1:5512` 发 LOGI | `mc_an.py` Q4、`state\*\state_*.json` |

### 3. 四轮对照（run1 是注入启动失败的空白对照，故无伪造帧；时间都已对齐 pktmon 1e6）
| 轮 | 窗口 | `.198` 状态 | 打到 `.198` NIC 的伪造帧（簇） | `.198 -> .165` | `.198` 教师 |
|---|---|---|---|---|---|
| run1 | 05:35:50–05:36:51 | 已挂 .108 | 0（注入因 `C:\Windows\Temp\lab\out` 不存在启动即异常，作空白对照） | 0 | .108 |
| run2 | 05:37:23–05:38:24 | 已挂 .108，未重启 | ANNO 197 / OONC 119 | **0** | .108 全程未变 |
| run3 | 05:40:38–05:42:08 | 注入中途 05:41:15 重启，新 pid 5168 @05:41:44 | ANNO 392 / OONC 184 | **0** | 谁都不认（LOGI×882） |
| run4 | 05:48:00–05:49:31 | 新实例，教师位空缺，正处 LOGI 发现态 | ANNO 393 / OONC 239 | **0** | 仍然谁都不认（LOGI×1182） |

run4 是最有利于「抢组播」的条件：**没有真教师在场 + 学生处于全新发现态 + 连续 80 s 假公告**。结果仍是 0 回包、0 改挂。

### 4. 时间线里的意外发现：教师 `.108` 的组播 ANNO 在 05:37:51 停了
- `.108` 最后一次 `225.2.2.1:5512` ANNO：**05:37:51.195**
- `.165` 第一条伪造 ANNO：**05:37:51.922**（pcapng；工具 CSV 记 05:37:51.953）
- 即：**真教师先停播 727 ms，注入才起第一帧**——「教师停播」不能归因于本轮注入，两者只是恰好在 1 s 内相邻。
- 但 `.108` 之后一直是活的：`192.168.100.108:59221 -> 224.50.50.42:4705` 以 **OONC 4/s + CANC 4/s** 稳定发到 05:53（`.108` 仍在心跳宣告自己，只是不再往 5512 组发 ANNO）。
- 后果：`.165` 在 05:38:23–05:40:38 之间也脱挂了，两台学生在实验后半程都变成「无教师」，`.198` 新实例因此停在 LOGI。**本轮的「未改挂」结论不受此影响**（run4 正是教师空缺下的最强测条件），但环境最终无法回到「两台都挂 .108」。

### 5. 字节级：伪造帧与真帧只差 IP
`run1_165.pcapng`（真）vs `run2_165.pcapng`（伪）逐字节对比：
- ANNO 72 B：仅 **+0x17** 不同（IP 末字节 `6c`=.108 → `a5`=.165），其余 71 字节全同（含 +0x04 版本=1、+0x08 角色=1、+0x18..+0x44 句柄模板）
- OONC 44 B：仅 **+0x1f**（IP 末字节）与 **+0x28..0x29**（尾部计数器 `2447`→`841b`）不同
即：不存在「包做错了所以不被认」的解释——学生端要么收不到（NDIS 上看得到，但组播组成员资格未验证到 socket 层），要么收到了也不用它改挂。

### 6. 与静态逆向结论的一致性
`captures/re-discovery-spoof-static.md` §5/§6：ANNO 只把候选塞进池子，换人要走上层 `SetAnnoInfo`（改写 endpoint+0x65C、置 `[client+0x23BC]=1`）或旧教师经 `SendCancelConnectToTeacher` / 超时脱挂。本轮实测完全对得上：**持续 80 s、393 帧、字节级正确**的假 ANNO 既不触发 `.198` 的换人，也不让 LOGI 态新实例选边。合理推断（未证）：新实例要等的是教师对它 LOGI 的**应答**，而不是广播公告；本工具只会发 ANNO/OONC，不参与 LOGI 握手。

### 7. 回滚
| 项 | .165 | .198 |
|---|---|---|
| 残留注入进程（命令行含 discovery_spoof） | 0 | 0 |
| `%TEMP%\lab` 删除 | 已删 | 已删 |
| 残留计划任务（DshStartStu） | 无 | 已删（重启脚本自删） |
| 局域网地址唯一 | 192.168.100.165/24 | 192.168.100.198/24 |
| StudentMain | pid 7720 活着、responding | pid 5168 活着、responding |
| 挂 .108 | **否**（.108 自 05:37:51 不再公告） | **否**（同上） |
| `lab_rollback.ps1` | FAIL 4/6 | FAIL 4/6 |
| wwnet0 | 172.24.112.13/24 正常 | 172.24.112.20/24 **已恢复**（切换 ms_tcpip 绑定后掉成 APIPA 169.254.110.196，`ipconfig /renew` 无效，`Restart-Service wwnet` 后回到 .20） |

`lab_rollback` 两条 FAIL 的真实含义：①`studentmain-alive` 判据要求同时占 4705/5512/**4809**，新起的实例只绑了 4705/5512（4809 尚未绑），进程本身活着且 responding；②`attached-to-expected-teacher` 因为 `.108` 不再组播 ANNO，没有可挂的教师。**不是残留，是环境现状。**

### 8. 复现命令
```powershell
# 基线
powershell -NoProfile -File tools\lab\lab_state.ps1 -Target 192.168.100.198 -OutRoot captures\spoof_run1\mc\state
# 并行抓包（两端各 90 s）
powershell -NoProfile -File tools\lab\lab_capture.ps1 -Target 192.168.100.198 -Seconds 90 -OutRoot captures\spoof_run1\mc -OutFile captures\spoof_run1\mc\run4_198.pcapng
powershell -NoProfile -File tools\lab\lab_capture.ps1 -Target 192.168.100.165 -Seconds 90 -OutRoot captures\spoof_run1\mc -OutFile captures\spoof_run1\mc\run4_165.pcapng
# 注入（.165 自己就是组播出口正确的那台）
powershell -NoProfile -File tools\lab\lab_run.ps1 -Target 192.168.100.165 -Script src\discovery_spoof.ps1 `
  -Arguments "-NoListen -AlsoOonc -AdvertiseIp 192.168.100.165 -IntervalMs 150 -Seconds 80 -LogPath C:\Windows\Temp\lab\out\mc4.csv" `
  -TimeoutSec 140 -OutRoot captures\spoof_run1\mc
# 判读
python captures\spoof_run1\mc_an.py --spoof 192.168.100.165 --student 192.168.100.198 captures\spoof_run1\mc\run4_198.pcapng
```
产物：`captures\spoof_run1\mc\`（9 个 pcapng、12 份 state JSON、`mc_analysis.txt` 判读全文、`tool_log_excerpt.txt`、`SHA256SUMS.json`）。

### 9. 三个数字（给 lead）
- 组播 ANNO 帧：**393**（run4 真实发送；pktmon 原始 2358/1572 为多层拷贝）
- OONC 帧：**238**（同上，原始 1428/956）
- `.198` 发往 `.165` 的包数：**0**
- 回滚：`lab_rollback` 两机均 **FAIL 4/6**（原因见 §7，进程与网络干净；挂不上 .108 是教师端自 05:37:51 停播导致）
