把下面这段整段粘给 ky614 的 AI 会话即可（无需你再补充说明）。

---

# 任务：把一个已备好的仓库推到 GitHub（私有）

## 背景
server（DESKTOP-QLO0LSC）上已完成 `ovp-mythware` 项目的 git 初始化与提交，但本机没有任何 GitHub 凭据，
且 server 到你（pc-ky614）的网络是单向的（你能 SSH 进 server，server 到你除 7680 外全部端口超时），
所以推送必须由你在本地执行。

## 你要拿的东西
仓库打包成单文件 bundle，**29.63 MB**，有两个来源，任选其一：

1. **123云盘**：`Z:\ovp-mythware.bundle`（server 已挂载 123云盘并上传）
2. **直接从 server 拉**（你能连它）：
   ```powershell
   scp admin@172.24.112.14:"C:/Users/admin/Documents/deepseek-harness/default-workspace/ovp-mythware.bundle" .
   ```

bundle 内引用：`refs/heads/main = 5797e54f15ba410929a3cf59390db0bf3f661123`

## 执行（照抄即可）

```powershell
# 1) 取 token（DPAPI 解密，只放内存，绝不回显、不落盘、不进日志）
$tok = & "$env:USERPROFILE\.dsh\secrets.ps1" -Name github
if (-not $tok) { throw "没拿到 token，先确认 secrets.json 的 github 字段" }

# 2) 从 bundle 还原仓库
git clone ovp-mythware.bundle ovp-mythware
cd ovp-mythware
git log --oneline -2          # 应看到 5797e54 / ed85c42

# 3) 建私有仓并推送（有 gh 就用第一行，没有就用 else 分支）
if (Get-Command gh -ErrorAction SilentlyContinue) {
    gh repo create ovp-mythware --private --source . --remote origin --push `
        --description "Mythware discovery-phase teacher impersonation: RE + lab evidence"
} else {
    $h = @{ Authorization = "token $tok"; "User-Agent" = "pc-ky614"; Accept = "application/vnd.github+json" }
    $body = @{ name = "ovp-mythware"; private = $true
               description = "Mythware discovery-phase teacher impersonation: RE + lab evidence" } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri https://api.github.com/user/repos -Headers $h -Body $body
    $acct = (Invoke-RestMethod -Uri https://api.github.com/user -Headers $h).login
    git remote add origin "https://github.com/$acct/ovp-mythware.git"
    $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("x-access-token:$tok"))
    git -c http.extraheader="Authorization: Basic $b64" push -u origin main
}

# 4) 核对
git ls-remote origin          # 应含 5797e54... refs/heads/main
git rev-parse HEAD            # 应等于 5797e54f15ba410929a3cf59390db0bf3f661123
```

## 硬要求
- **必须 private**。内容含内网 IP、主机名、对第三方商业软件的协议逆向与冒充实验记录。
- **不要改提交历史、不要 squash、不要 amend**。就这一份原样推上去。
- 推完回报三件事：仓库 URL、`git ls-remote origin` 的输出、远端文件数。
- 这个仓库不是你的工作区，推完就删掉本地临时目录即可。

## 已知的坑（省你时间）
1. server 上 `netsh interface ipv4 add neighbors` 必须提权，`schtasks /ru SYSTEM` 行不通
   （创建 SYSTEM 任务本身也要管理员，会 `Access is denied`），得用 `runas` 自提权。这条与推送无关，是仓库里的记录。
2. 两个大文件 `captures/discover_108.pcapng`（51.3 MB）和 `captures/discover_165.pcapng`（43.1 MB）
   会触发 GitHub 的 50 MB 告警但不会拒绝（低于 100 MB 硬限）。如果主人要求避开告警，
   推送前先 `git lfs install; git lfs track "*.pcapng"; git add .gitattributes; git commit -m "track pcapng via lfs"`。
3. 厂商二进制（`TeacherMain.exe` / `StudentMain.exe` / `TeacherResEx.dll` / `captures/bin/`）
   已被 `.gitignore` 排除，不要手动加回去。
