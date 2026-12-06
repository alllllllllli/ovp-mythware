# 教师端恢复：ANNO 复播 + 两台学生回挂（2026-12-06 06:02–06:32）

操作机 `DESKTOP-QLO0LSC`（本机），目标 `192.168.100.108` / `.165` / `.198`。证据目录 `captures\spoof_run1\restore\`。

## 一、结论（前置）

| 项 | 结果 |
|---|---|
| 教师端 `192.168.100.108 -> 225.2.2.1:5512` 的 72 B ANNO | **已恢复**，160 帧 / 59.2 s = **2.70 帧/s**（正常约 2.6/s）；首帧 payload 实长 72 B，`+0x14..0x17 = 192.168.100.108` |
| `.165` 认定教师 | **192.168.100.108**，`mess_0x0c=.108`、`anno_dst=.108`、`anno_mcast_src=.108`、`agree=true` |
| `.198` 认定教师 | **192.168.100.108**，同上四字段一致，`agree=true` |
| 教师端进程 | pid **4748 → 2552**（06:23:26 重启并登录），sess=1，Responding=True，4705/5512 绑 `.108`，4806 监听 |
| 回滚 | `.165` **PASS 6/6**、`.198` **PASS 6/6** |

## 二、根因判断（教师端为什么停播）

**已证（截图 + 窗口枚举）**：停播期间进程一直活着、`192.168.100.108:4705/5512` 一直绑着、
`224.50.50.42:4705` 的 OONC/CANC 一直 4/s，**只有 5512 组播 ANNO 停了**。06:11:33 的 session-1 截图与
06:14:58 的 user32 窗口枚举显示：主窗口之上压着一个**模态错误框**，正文
「已经有一名教师在使用通道，请更改您的通道或通知此教师退出。」（`#32770`，`h=0x2007EA`，`rect=426,296,428,169`，
按钮「确定」`id=2`）；其下是 01:42 起就挂着的「签到」面板（两行陈旧签到：SELF165 / FORGE198）。
即：**教师端卡在「通道被别人占用」这条错误分支上，公告线程随之停摆**，不是进程死、也不是网络问题。

**未定（因果）**：是谁占用了通道。时间上与上一轮 `.165` 的「教师角色」组播 ANNO 高度吻合——
真教师最后一帧 ANNO 05:37:51.195，`.165` 首帧伪造 ANNO 05:37:51.922（两机时钟差约 0.7 s，无法严格排序）。
伪造帧与真帧字节级只差 `+0x17` 的 IP 末字节、`+0x08` 角色仍是 1，所以「被真教师当成第二个教师」在机制上成立，
但本轮**没有**同一时钟源的证据，写为**未定**。

## 三、操作时间线（全部有日志/抓包支撑）

| 时刻 | 动作 | 结果 |
|---|---|---|
| 06:02:26 | `.165` pktmon 抓 20 s（`pre_165_20s.pcapng`） | 只有 CANC/OONC 各 80 帧，**ANNO 0 帧**，学生侧 0 帧 |
| 06:03:49 | 复现上一轮 schtasks 链（`DshShot`） | 任务创建/运行/上次结果=0 全正常；`shot_launch.log` 记为 `launched pid=7564`、`no png` |
| 06:06:08–06:08:45 | 会话内执行 bisect（`-File` vs `-Command` vs `-EncodedCommand`） | **`.ps1` 文件在 session-1 子进程里一律静默不执行**（执行策略三档均 Undefined/Bypass，已排除）；`-Command`/`-EncodedCommand` 正常 |
| 06:09:42 | 改用 `-EncodedCommand` 抓屏 | 成功，但画面被自己的控制台挡住 |
| 06:11:33 | 加 `-WindowStyle Hidden` 再抓屏 | 干净截图：签到面板 + **通道冲突模态框**（`teacher_s1_0611.png`） |
| 06:14–06:19 | `BM_CLICK`、UIA `InvokePattern` 尝试关框 | 均无效（BM_CLICK 无反应；UIA 报「不支持的模式」） |
| 06:20:26 | `PostMessage(WM_COMMAND, id=2, btn)` 关框 | **框关闭**，但 TeacherMain 随即整体退出（06:21:34 复查进程已无、端口全无） |
| 06:20:30–06:21:00 | `.165` 抓 25 s（`after_ok_165_25s.pcapng`） | **0 包**（教师端已退出） |
| 06:23:26 | session-1 内 `Start-Process TeacherMain.exe`（pid 2552） | 登录框 1 s 内出现 |
| 06:23:27 | `WM_COMMAND id=1`（登录）→ 弹「最后一次点名没有停止」→ `WM_COMMAND id=7`（否） | 登录成功；4705/5512/4806 全部就绪 |
| 06:23:36 | 学生自动回挂 | 事件栏 `DESKTOP-KO84T6J/KO…: 会话中！(6:23:36)`×2，在线 **02/02**（`teacher_s1_0623_relogin.png`） |
| 06:25:23–06:26:23 | `.165` pktmon 抓 60 s（`verify_165_60s.pcapng`） | **ANNO 160 帧，全部 72 B，2.70/s**；学生 ANNO→.108 ×246、MESS+0x0C=.108 ×144、DENT→.108 ×48、NIPQ→.108:4809 ×348 |
| 06:26:46 / 06:27:24 | `lab_state.ps1` 采 `.165` / `.198` | 两机 `teacher.ip=192.168.100.108`、`agree=true` |
| 06:29–06:31 | 清理 | `.108` 删 23 个临时脚本 + 17 个 `cap\` 临时文件、`Dsh*` 任务全清（`Dsh tasks: none`）；两台学生 `lab_rollback` PASS 6/6 |

截图清单：`teacher_s1_0609.png`(控制台遮挡) / `teacher_s1_0611.png`(**病态现场**) /
`teacher_s1_0613_before|after.png`(点击无效，前后一致) / `teacher_s1_0620_afterok.png`(应用退出后桌面) /
`teacher_s1_0623_relogin.png`(**恢复现场，02/02**)。

## 四、回滚核验（原样输出）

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
```
=== lab_rollback target=192.168.100.198 marker=discovery_spoof expected_teacher=192.168.100.108 ===
[PASS] leftover-runner-processes: matched=0 left=0
[PASS] staging-dir-removed: temp\lab exists=False
[PASS] studentmain-alive: pid=5168 responding=True 4705<-5168 5512<-5168 4809<-5168
[PASS] attached-to-expected-teacher: seen=192.168.100.108 expected=192.168.100.108
[PASS] no-experiment-scheduled-task: suspicious=0 total_tasks=202
[PASS] no-new-ip-alias: lan_192.168.100_count=1 stray_ipv4=0 :: ADDR=192.168.100.198/24 if=12 | ADDR=172.24.112.20/24 if=24

ROLLBACK_RESULT: PASS (6/6)
```
说明：`.198` 的 `studentmain-alive` 这次三条端口（4705/5512/**4809**）都在——上一轮它缺 4809 才 FAIL，
本轮回挂后 4809 已建立，因此不是「只差 4809 勉强放过」。

`.108` 侧残留：`Dsh*` 计划任务 `none`；`C:\Windows\Temp\` 下本轮脚本与日志已删；`C:\Windows\Temp\cap\` 只保留
本轮之前就存在的文件；当日 `TEMP` 为 `C:\Users\admin\AppData\Local\Temp`，`lab` 目录不存在。
桌面那两个「管理员: Windows PowerShell」控制台（pid 3900/4332，21:31 / 21:47 启动）是本轮之前就有的，未动。

## 五、已知坑（供下一轮直接复用）

1. **`.108` 上 session-1 子进程执行 `.ps1` 文件会被静默拦掉**（`-File` 与 `& x.ps1` 都不行），
   内联 `-Command` / `-EncodedCommand` 正常。上一轮 `shot_launch`「没生效」就是这个原因，不是 schtasks 的问题
   （schtasks 创建/运行/上次结果 0 全部正常）。→ 会话内一律走 `-EncodedCommand`，并加 `-WindowStyle Hidden`
   否则自己的控制台会挡住截图。详见 `logs\s1chain_diag.md`。
2. **payload 文件必须按 UTF-8 显式读**（`Get-Content -Raw -Encoding UTF8`），否则中文按 GBK 解码，
   按控件文本匹配会全部落空（本轮第一次点「确定」失败即是此因）。
3. **「确定」按钮不吃 `BM_CLICK`，也不支持 UIA `InvokePattern`**；只能 `PostMessage(WM_COMMAND, wParam=控件ID, lParam=hwnd)`。
4. **点掉「通道冲突」这个框 = 应用退出**（06:20:26 → 06:21 进程消失）。所以它不能当普通提示框处理，
   遇到它等同「需要重启 + 重新登录」。
5. 重启后**不要注入任何登录字段**：登录框已自带账号/班级/频道，直接 `WM_COMMAND id=1`；随后「最后一次点名
   没有停止」按 `id=7`（否）。本轮全程未记录、未打印任何凭据。
6. `.108` 上 `Get-CimInstance Win32_Process` 会把这条远程会话搞哑（两次都只回空），查进程用 `Get-Process`。

## 六、证据文件

| 文件 | 说明 |
|---|---|
| `pre_165_20s.pcapng` | 恢复前 20 s：ANNO 0 帧 |
| `post_fix_165_80s.pcapng` | 关框前后 80 s：仍无 ANNO（教师端仍卡在模态框） |
| `after_ok_165_25s.pcapng` | 教师端退出后 25 s：0 包 |
| `verify_165_60s.pcapng` | **恢复后 60 s：ANNO 160×72 B @2.70/s** |
| `final_198_30s.pcapng` | 清理后 `.198` 收尾抓包 |
| `teacher_s1_0611.png` | 病态现场：签到面板 + 通道冲突模态框 |
| `teacher_s1_0623_relogin.png` | 恢复现场：主窗口 + 02/02 + 两学生「会话中」 |
| `state\192.168.100.165\…`、`state\192.168.100.198\…` | `lab_state` 原样 JSON + pcapng |
| `logs\s1chain_diag.md`、`logs\s1_state_window.md` | 会话内执行链排查、窗口枚举与登录日志节选 |
