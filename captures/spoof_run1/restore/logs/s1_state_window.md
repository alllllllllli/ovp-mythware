# 教师端 session-1 取证日志（2026-12-06 06:11–06:23，192.168.100.108）

## 1. 06:11:33 首次干净截图（-WindowStyle Hidden 之后）
`now.png` → 本地 `teacher_s1_0611.png`（54090 B，sha256 7523112a…f82a8）

画面内容（人读）：
- 顶层窗口：`签到` 面板（按钮 暂停 / 签出 / 对比 / 保存；表格两行：
  学号 2025103 SELF165 DESKTOP-69B5… 192.168.100.165 签到时间 2026/12/6 1:42:31 `<迟到>`；
  学号 2025101 FORGE198 DESKTOP-KO84… 192.168.100.198 签到时间 1:42:25 `<迟到>`）
- 面板之上压着一个模态错误框：标题「极域课堂管理系统软件V6.0 2016 豪华版」，
  正文「**已经有一名教师在使用通道，请更改您的通道或通知此教师退出。**」，按钮「确定」。

## 2. 06:14:58 Win32 窗口枚举（user32 EnumWindows，仅 pid=4748）
    TOP h=0x2007EA pid=4748 vis=1 rect=426,296,428,169 class=#32770   ← 模态错误框
        CHILD h=0xE0582  id=2      vis=1 rect=744,422,88,28  class=Button  [确定]
        CHILD h=0xC0270  id=65535  vis=1 rect=494,358,320,18 class=Static  [已经有一名教师在使用通道…]
    TOP h=0x110824 pid=4748 vis=1 rect=-8,-8,1296,776 class=Afx:00400000:b  [签到]
        Button id=106 [暂停]  id=105 [签出]  id=104 [对比]  id=1398 [保存]
        SysListView32 id=100 rect=0,63,1280,697
    TOP h=0xD01CA  pid=4748 vis=1 rect=0,0,1280,760 class=#32770  [极域课堂管理系统软件V6.0 2016 豪华版]  ← 主窗口
        工具栏 Button: 屏幕广播 / 学生演示 / 网络影院 / 视频直播 / 共享白板 / 监控 / 远程命令 /
                      讨论 / 分组教学 / 考试 / 调查 / 抢答竞赛 / 文件分发 / 文件收集
        右侧 AfxWnd80u 区: [黑屏安静] [取消黑屏安静] [自动连接] [管理班级]
        Button id=32795 [管理班级]
        其它隐藏：0x4079C [等待连接列表]、0x8046E [更换班级]、0x3071C [学生属性]

判读：主窗口在、工具栏在、签到面板在（01:42 的陈旧签到行），但主窗口之上压着「通道被占用」模态框。

## 3. 06:16:20 第一次点击尝试（BM_CLICK）
    CAND dlg=0x2007EA btn=0xE0582 id=2 cp=786E,5B9A,   ← 786E 5B9A = "确定"
    BM_CLICK ret=0
    clicked=True
    AFTER … 0x2007EA vis=1（4 秒后仍在，窗口列表逐项不变）
说明：向按钮发 BM_CLICK 无效，模态框未消失。

## 4. 06:19:12 UIA 试探
    确定 buttons=1
    BTN name=确定 class=Button pid=4748 enabled=True rect=744,422,88,28
    BTN ERR 使用「1」个参数调用「GetCurrentPattern」时发生异常:不支持的模式。   ← 无 InvokePattern
（该 MFC 老控件的 MSAA 桥不提供 Invoke；LegacyIAccessiblePattern 类型在本机 UIAutomationClient 里也不存在）

## 5. 06:20:26 用 WM_COMMAND 关掉模态框（成功）
    dlg=0x2007EA btn=0xE0582 vis=True
    uia ok buttons=1
    legacy ERR 找不到类型 [System.Windows.Automation.LegacyIAccessiblePattern]
    after legacy vis=True
    posted WM_COMMAND          ← PostMessage(dlg, WM_COMMAND(0x111), wParam=2, lParam=btn)
    after wmcommand vis=False  ← 模态框关闭
    png=232585
但 06:20:32 的截图显示：TeacherMain 的**所有窗口一起消失**（桌面只剩 WinRAR/UU远程/极域快捷方式图标和
两个早于本轮的 PowerShell 控制台），06:21:34 复查 `TeacherMain` 进程已不存在、4705/5512/4806 全部消失。
→ 该模态框是「通道冲突」致命错误路径，点确定后应用直接退出。

## 6. 06:23:26 重新拉起并登录（s1login.log 原样节选）
    exe=C:\Program Files (x86)\Mythware\极域课堂管理系统软件V6.0 2016 豪华版\TeacherMain.exe len=6308640
    wd =（同上目录）
    started pid=2552
    login dlg=0x1A0806 after 0s
    child cls=Edit    id=1001 vis=True len=0        ← 教师姓名（空）
    child cls=Edit    id=1009 vis=True len=0        ← 密码（空）
    child cls=ComboBox id=1204 vis=True len=0       ← 班级名称
    child cls=ComboBox id=1040 vis=True len=0       ← 频道 ID
    child cls=Button  id=1    vis=True cp=767B,5F55,0028,0026,004C,0029,   ← 767B 5F55 = "登录(&L)"
    child cls=Button  id=2    vis=True cp=53D6,6D88,0028,0026,0043,0029,   ← "取消(&C)"
    child cls=Button  id=1133 vis=True cp=5E2E,52A9,0028,0026,0048,0029,002E,002E,002E,  ← "帮助(&H)..."
    child cls=Button  id=1302 vis=True cp=521B,8D26,6237,                  ← "创建账户"
    child cls=ComboBox id=1067 / Button id=1305 …
    loginbtn=0x403F8 id=1
    posted WM_COMMAND to login dialog
    confirm? 0x5077C rect=448,296,384,169      ← 「最后一次点名没有停止，是否保留…」
      btn id=6 cp=662F,0028,0026,0059,0029,    ← "是(&Y)"
      btn id=7 cp=5426,0028,0026,004E,0029,    ← "否(&N)"
      posted WM_COMMAND 7 (No)
    --- windows after ---
    WND 0x1B0806 cls=#32770 rect=0,0,1280,760 [极域课堂管理系统软件V6.0 2016 豪华版]
    --- ports ---
    udp 192.168.100.108:5512 pid=2552
    udp 192.168.100.108:4705 pid=2552
    tcp 192.168.100.108:4806 pid=2552
    tcp 172.24.112.21:4806 pid=2552
    tcp 127.0.0.1:4806 pid=2552
    png=143364

说明：登录框各字段**没有注入任何值**，直接按默认按钮「登录」——与 doc 一致（账号/班级/频道来自应用自身
记住的登录信息，密码为空）。日志里只记录控件长度，不记录任何字段内容。

## 7. 06:23:42 截图判据（teacher_s1_0623_relogin.png，143364 B）
- 主窗口 1280x760，标题「极域课堂管理系统软件V6.0 2016 豪华版」
- 缩略图区两张学生卡片：DESKTOP-KO84…、DESKTOP-69…
- 事件栏：「DESKTOP-KO84T6J: 会话中！(6:23:36)」「DESKTOP-69B5N6N: 会话中！(6:23:36)」
- 右下角在线计数 **02/02**
