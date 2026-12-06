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

### 3. 三轮对照（全部含注入，时间都已对齐 pktmon 1e6）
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

