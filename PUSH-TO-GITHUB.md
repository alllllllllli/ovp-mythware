# 转交说明：把 ovp-mythware 推到 GitHub

> 本机（server / DESKTOP-QLO0LSC）**没有任何可用的 GitHub 凭据**：
> 无 `gh`、`GH_TOKEN`/`GITHUB_TOKEN` 未设、`~/.dsh/secrets.json` 不存在、
> `~/.git-credentials` 不存在、SSH key 未注册到 GitHub（`ssh -T git@github.com` → `Permission denied (publickey)`）。
> token 在 **pc-ky614** 上，且 DPAPI 绑定那台机器，**不能拷到这边用**。
> 所以推送这一步必须在那台机器上执行。

---

## 已经做好的部分（本机）

| 项 | 状态 |
|---|---|
| 仓库初始化 | `git init -b main`，分支 `main` |
| 提交 | `ed85c42`，827 个文件，162 MB 工作区 |
| 工作区 | 干净（`git status --porcelain` 为空） |
| 厂商二进制 | 已通过 `.gitignore` 排除（`TeacherMain.exe` / `StudentMain.exe` / `TeacherResEx.dll` / `captures/bin/`） |
| 敏感内容扫描 | 615 个文本文件扫 `PRIVATE KEY` / `ghp_*` / `AKIA*` / `password=` / `Bearer` → **全部 0 命中** |
| 单文件 bundle | `ovp-mythware.bundle`，**29.63 MB**（pcapng 压缩率很高） |
| bundle 位置 | 本机 `default-workspace\ovp-mythware.bundle`；**已复制到 123云盘 `Z:\ovp-mythware.bundle`** |

bundle 引用：`refs/heads/main = ed85c42c6c7e531c2bc22ad210d272ca2e3fe679`

---

## 在 ky614 上执行（三步）

### 1. 取 bundle

从 123云盘下载 `ovp-mythware.bundle`（29.63 MB），或直接从本机拷：

```powershell
scp admin@172.24.112.14:"C:/Users/admin/Documents/deepseek-harness/default-workspace/ovp-mythware.bundle" .
```

### 2. 从 bundle 还原仓库并推送

```powershell
# 取 token（DPAPI 解密，只在内存里用，不要回显）
$tok = & "$env:USERPROFILE\.dsh\secrets.ps1" -Name github

# 还原仓库
git clone ovp-mythware.bundle ovp-mythware
cd ovp-mythware

# 建私有仓 + 推送（gh 已登录时）
gh repo create ovp-mythware --private --source . --remote origin --push

# 没有 gh 时改用 REST 建仓，再推
# $h = @{ Authorization = "token $tok"; "User-Agent" = "ky614" }
# Invoke-RestMethod -Method Post -Uri https://api.github.com/user/repos -Headers $h `
#   -Body (@{ name = "ovp-mythware"; private = $true;
#             description = "Mythware discovery-phase teacher impersonation: RE + lab evidence" } | ConvertTo-Json)
# git remote add origin https://github.com/<你的账号>/ovp-mythware.git
# git -c http.extraheader="Authorization: Basic $([Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("x-access-token:$tok")))" push -u origin main
```

### 3. 之后核对

```powershell
git ls-remote origin            # 应看到 ed85c42... refs/heads/main
git rev-parse HEAD              # 应等于 ed85c42c6c7e531c2bc22ad210d272ca2e3fe679
```

---

## 注意事项

1. **必须是私有仓**。内容是对第三方商业软件（极域电子教室）的协议逆向与冒充实验记录，含内网 IP、主机名、抓包。
2. **厂商二进制没有进库**（.gitignore 已排除），这是有意为之——不再分发商业软件本体。仓库里的 `src/go/mythware-signin.exe` 是我们自己的工具，保留。
3. **两个大 pcapng**：`captures/discover_108.pcapng`（51.3 MB）和 `captures/discover_165.pcapng`（43.1 MB）都超过 GitHub 的 50 MB 告警线、但低于 100 MB 硬限，会被接受并提示。若不想触发告警，可在推送前把这两个移出仓库或改用 LFS：
   ```powershell
   git lfs install
   git lfs track "*.pcapng"
   git add .gitattributes; git commit -m "track pcapng via lfs"
   ```
4. 本机本次操作没有修改任何全局 git 配置，只在本仓库内设了 `user.name`/`user.email`（`server-ql00lsc`）。
5. 123云盘的 `Z:` 盘是为转交临时挂载的，用完可以 `net use Z: /delete` 卸载。

---

## 如果不想动 ky614：本机直接推

在任意一台**已有 GitHub 凭据**的机器上，只要拿到本机这一份 bundle 就能推，命令同上第 2 步。
或者把 token 提供到本机后，本机自己执行：

```powershell
cd C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware
git remote add origin https://github.com/<账号>/ovp-mythware.git
git push -u origin main
```
