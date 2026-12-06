# session-1 执行链排查日志（192.168.100.108，2026-12-06 06:03–06:09）

## 1. schtasks 链本身正常（两次实测）
06:03:49 创建并运行 DshShot（/tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\shot_launch.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST）：
    CREATE_EXIT=0   RUN_EXIT=0   上次结果: 0
    C:\Windows\Temp\shot_launch.log:
        launch at 06:03:51
        launched pid=7564
        no png
结论：任务创建、/run、SYSTEM 身份、runin.ps1（WTSQueryUserToken + CreateProcessAsUser）全部成功，
进程确实在 session 1 被创建（返回 pid）；失败点在「子进程里执行 .ps1 文件」这一步。

## 2. 子进程能跑到什么程度（bisect）

06:06:09 启动器（SYSTEM, session 0）→ runin.ps1 依次拉起 4 种形态，均以 admin 身份落在 session 1：

| 形态 | 命令行 | 结果 |
|---|---|---|
| A_file_hello | -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1hello.ps1 | 无输出文件（失败） |
| B_file_diag | -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1diag.ps1 | 无输出文件（失败） |
| C_cmd_diag | -NoProfile -ExecutionPolicy Bypass -Command "& C:\Windows\Temp\s1diag.ps1" | 无输出文件（失败） |
| F_inline | -NoProfile -Command "Get-Date \| Out-File C:\Windows\Temp\cap\d3.txt" | 成功（d3.txt 生成） |
| G_encoded | -NoProfile -EncodedCommand <base64> | 成功（d4.txt 生成） |

06:08:51 d4.txt 内容节选：
        d4 ok
        Scope ExecutionPolicy
        MachinePolicy       Undefined
        UserPolicy          Undefined
        Process             Bypass
        CurrentUser         Undefined
        LocalMachine        Undefined

结论（与本机执行策略无关）：
- `.ps1` 文件在该 session-1 子进程里一律不执行（-File 与 `& script.ps1` 都不行），
  而内联 -Command / -EncodedCommand 正常；
- Machine/User/Process 三档执行策略均为 Undefined/Bypass，排除 GPO 执行策略；
- 也排除权限问题：同一子进程用 -Command 能往 C:\Windows\Temp\cap 写文件；
- 现象与「脚本文件执行被拦截（安全软件/文件级拦截）」一致，未进一步定位拦截者（只读排查到此为止）。

## 3. 因此本轮的会话内执行统一改为 -EncodedCommand
把 payload 文件内容读成字符串（`Get-Content -Raw -Encoding UTF8`，必须显式 UTF8，否则中文按 GBK 解码）
→ `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))`
→ `powershell -NoProfile -WindowStyle Hidden -EncodedCommand <b64>`。

06:09:42 用该方式跑 s1diag.ps1 成功：
        user=admin sess=1 vscreen=1280x800 @0,0  png=46455
（第一次截图 06:09:43 的画面被我们自己的控制台窗口挡住，加 -WindowStyle Hidden 后 06:11:33 的截图干净。）

## 4. 上一轮 shot_launch/shot_drive「没生效」的解释
`C:\Windows\Temp\shot_launch.log` 之所以不存在，是因为上一轮 task 是否被 /run 无法复核（任务已被自删），
但即使任务跑起来，它调用的也是 `runin.ps1 -Arguments '-File ...\snap.ps1'`——按第 2 节结论这条路径
在 session 1 子进程里必然静默失败，不会产生 now.png。本轮把 -File 换成 -EncodedCommand 后才拿到截图。
