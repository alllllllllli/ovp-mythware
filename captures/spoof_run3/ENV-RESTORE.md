# 实验环境事故与恢复记录（2026-12-06 08:00–11:40）

> 结论前置：**环境已恢复**。教师端重新上线并在公告，学生 `.165` 已重新挂到 `.108`（抓包证据：`LANT` 36、`DENT` 18、`SRNT` 12 全在 `.165 ↔ .108`）。
> 本机 IP 从 `192.168.100.157` 变成了 **`192.168.100.142`**（重启后 DHCP 重新分配），所有脚本/文档里的 `.157` 需要跟着改。

## 一、事故经过

| 时间 | 事件 |
|---|---|
| 07:5x | run6 实验：本机被临时加上 `192.168.100.108/32`（关 DAD），准备做"冒用教师 IP"的接管实验 |
| 08:04 | 最后一次排空实验结束，环境正常（学生仍挂 `.108`） |
| 08:04 → 10:51 | **无操作**（会话空档 3 小时） |
| 10:51:27 | 本机**重启**（原因未查，非本会话操作）。重启后 `.108/32` 别名与 `dadtransmits=0` 设置一并消失，IP 变为 `.142` |
| 11:22 | 复查发现：`.108` 上 **TeacherMain 已不在运行**；`.165` 的 StudentMain 仍在（pid 7720），处于"无教师"状态 |

**因果判断**：教师端退出与"本机冒用 `.108`"在时间上前后相邻，但中间隔了 3 小时且本机重启过，**不能认定是我们导致的**。已知的另一种可能是极域自身在检测到同 IP 冲突时弹"已经有一名教师在使用通道"模态框、点掉即退出（我们在 06:23 踩过一次）。这条记为**未定**，不下结论。

## 二、恢复步骤（可复用）

### 1. 教师端重新上线（在 `.108` 上）

```powershell
# 会话 1 注入器要就位（重启后会丢）
scp -O -i C:\Users\admin\.ssh\id_ed25519_mcloud `
    captures\RunInSession.ps1 admin@192.168.100.108:C:/Windows/Temp/runin.ps1

# 用现成的恢复脚本：启动 TeacherMain → 点登录框"登录"(id=1) → 处理"最后一次点名未停止"确认框(id=7=否)
cd captures\spoof_run1\restore
powershell -NoProfile -ExecutionPolicy Bypass -File .\run_s1.ps1 `
  -Payload (Resolve-Path .\s1login.ps1) -Target 192.168.100.108 -LogName s1login.log
```

判据（`C:\Windows\Temp\cap\s1login.log`）：
```
started pid=<新pid>
login dlg=0x..... after 3s
posted WM_COMMAND to login dialog
  posted WM_COMMAND 7 (No)
udp 192.168.100.108:5512 pid=<新pid>
udp 192.168.100.108:4705 pid=<新pid>
tcp 192.168.100.108:4806 pid=<新pid>
```

### 2. 学生端重新挂上（坑：绑到了 VPN 地址=哑端）

重启 StudentMain 后它可能只绑 `172.24.112.13:4705`（WideWired 覆盖网地址），此时它是"哑端"，收不到任何公告。**必须先把 wwnet0 停掉再启动它**：

```powershell
# SYSTEM 任务里执行（用户态没有提权，Disable-NetAdapter 会静默失败——这是本次踩的坑）
Disable-NetAdapter -Name 'wwnet0' -Confirm:$false
Start-Sleep 6                                   # 等到 172.24.112.13 从地址表消失
# 在会话 1 里重启 StudentMain（RunInSession 注入）
Enable-NetAdapter -Name 'wwnet0' -Confirm:$false
```

判据：
```
ips_after_disable=192.168.100.165            ← VPN 地址消失
udp4705=192.168.100.165 / udp5512=192.168.100.165   ← 绑到 LAN 才算成功
```
若仍是 `172.24.112.13`，说明停网卡那步没生效（多半是权限不够，不是 SYSTEM）。

### 3. 验证已挂接

在 `.165` 上 `pktmon filter add -p 4705` 抓 10 s，转换后应看到：
```
CANC  .108 -> 224.50.50.42 :4705
LANT  .165 -> .108 :4705
DENT  .165 -> .108 :4705
SRNT  .108 -> .165 :4705
```

## 三、本次新增的两个环境事实

1. **`pktmon etl2txt` 在本机环境里不出内容**（82 字节的横幅而已），但 `pktmon etl2pcap -o x.pcapng` 正常（26,524 帧 / 4.2 MB）。以后一律走 `etl2pcap` + 本地 python 解析。
2. **用户态（`desktop-...\admin`）不是提权态**：`netsh interface set interface ... admin=disabled` 会报"需要提升"，`Disable-NetAdapterBinding` 静默无效。改网卡/绑定必须走 SYSTEM 任务（`schtasks /ru SYSTEM /rl HIGHEST`），而"在会话 1 里启动 GUI 程序"走 `RunInSession.ps1` 注入——两者不能混：注入出来的进程是**用户态**。

## 四、清理状态

| 项 | 状态 |
|---|---|
| `.165` 上 `DSH-*` 防火墙规则 | 0 |
| `.165` 上 `DshBindFix` 计划任务 | 已删除 |
| `.108` 上 `DshSx` 计划任务 | run_s1.ps1 自带删除 |
| 本机 `.108/32` 别名 | 随重启消失（当前仅有 `.142`） |
| 本机 4705 监听 / python 进程 | 0 / 0 |
| 遗留证据文件 | `.165:C:\Users\admin\dcap\`（capture + 日志）、`.108:C:\Windows\Temp\cap\` |
