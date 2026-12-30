# 移动云电脑 Web 远程保活管理端（CMCC CloudPC Keepalive Web Manager）

对齐官方 Windows 客户端 **2.34.1**（CMCC-JTYDN）协议的网页版多账号云电脑保活管理系统。单文件 Python 后端（内嵌 HTML/JS 单页前端）+ 协议核心库，支持 **川云（SC / HTTP 心跳）** 与 **中兴（ZTE / SDK 心跳 + 本地保活）** 双线路自动识别、多账号扫码/短信/密码登录、保活目标调度、异常闪烁提醒与一键定位、多渠道定时推送、日志自动清理与公网隧道。

- 当前代码版本：`WEB_BUILD = 2.34.1-web38`（前端左上角与 `/api/ping` 均返回该版本号）
- 核心协议库：`cmcc_keepalive.py`（与官方 2.34.1 客户端签名/心跳/SC 线路参数对齐）
- 详细历史更新说明：见 `使用说明-Web管理-*.txt`

> **免责声明**：本项目为个人学习与技术研究用途的第三方非官方客户端管理工具，与中国移动官方无关。使用非官方协议接口可能触发平台风控、账号限制或服务条款约束，使用者需自行承担风险。请勿将包含个人 Token 或账号信息的运行文件公开传播。

---

## 0. AI Agent 快速决策清单（部署前必读）

如果是由 AI Agent 负责部署或修改本项目，请先阅读并严格遵守以下要点：

1. **操作系统硬性限制：仅支持 Windows 10 / 11（x64）**。原因：
   - 云电脑账号密码使用 **Windows DPAPI**（`ctypes.windll.crypt32.CryptProtectData`）加密后存入 `web_accounts.json`；密文绑定当前 Windows 用户/机器，**不可跨机器或跨 Windows 用户直接拷贝复用**。
   - 协议核心使用 `winreg` 读取系统信息；ZTE（中兴）线路「开机保活&心跳」依赖本地官方客户端组件弹窗并自动最小化窗口。
   - 启动器为 Windows `.bat`（CRLF + ASCII 编码），一键公网隧道默认下载 `cloudflared-windows-amd64.exe`。**不要尝试直接部署到 Linux/Docker 容器**。
2. **Python 版本与依赖**：推荐 64 位 **Python 3.10 ~ 3.12**。必装第三方库仅 `requests` 与 `cryptography`（二维码矩阵与 PNG 为代码内置纯 Python 实现，无需 Pillow/qrcode 库）；`psutil` 为可选增强依赖（缺失时代码 `try/except` 自动降级）。一键安装：`python -m pip install -r requirements.txt`。
3. **启动与自检命令**（假设当前目录为仓库根目录）：
   ```powershell
   # 1. 离线协议自检（纯本地计算，不联网、不读账号缓存，验证签名与加解密逻辑完好）
   python cmcc_keepalive.py --selftest

   # 2. 启动 Web 服务（推荐后台绑定本机；如需局域网/远程访问把 --host 改为 0.0.0.0）
   python cmcc_webapp.py --host 0.0.0.0 --port 18080 --web-user admin --web-pass "请换成强密码" --no-browser
   ```
   或直接双击 `启动Web管理.bat`（会自动寻找 Python、自动 `pip install requests cryptography` 并以 18080 端口启动；也可在同目录 `web_args.txt` 第一行写入额外启动参数，如 `--host 127.0.0.1`）。
4. **健康检查（无需登录）**：`GET http://127.0.0.1:18080/api/ping` → 返回 `{"ok": true, "app": "...", "build": "2.34.1-web38"}`。
5. **Web 管理后台默认凭据**：初始默认账号 `admin`、默认密码 `admin123`（可用 `--web-user` / `--web-pass` 在**首次初始化** `web_config.json` 时覆盖）。**首次登录后系统会提示修改密码，开放公网或局域网访问前必须修改**。连续登录失败有 IP 限流保护。
6. **调用 REST API 的两种方式**：
   - 无状态脚本调用（推荐 Agent 使用）：请求头 `Authorization: Bearer <api_token>` 或 `X-Auth-Token: <api_token>`。`api_token` 存于本地 `web_config.json` 的 `api_token` 字段，或登录后通过 `GET /api/settings/api_token` 获取。用 Token 头调用**不需要 Cookie**。
   - 会话 Cookie 调用：先 `POST /api/login`（JSON：`{"username": "admin", "password": "..."}`）拿到 `Set-Cookie: cmcc_session=...`（7 天有效期，HttpOnly），后续请求带 Cookie；退出调用 `POST /api/logout`。
7. **严禁提交到 Git 或发给第三方的运行时文件**（仓库 `.gitignore` 已排除）：
   - `.cmcc_session_cache.json`（云电脑平台**登录态 Token 缓存**，泄露即等于账号被盗用！）
   - `web_accounts.json`（云电脑账号配置与 DPAPI 密码数据）、`web_config.json`（后台密码哈希、`token_secret`、`api_token`、推送 Token）
   - `cmcc_webapp.log*`、`cmcc_keepalive.log*`（日志含平台账号名、平台 userId、设备 usid）、`web_cache/`、`tools/`、`_cmcc_zte_bridge.js`、`web_args.txt`
   - 打包分享时**只分发仓库跟踪的公开源码与文档文件**，切勿把整个工作目录打包外发。

---

## 1. 仓库文件清单

| 文件 | 作用 | 是否可公开分发 |
| --- | --- | --- |
| `cmcc_webapp.py` | 主程序：HTTP 服务、多账号运行时与保活调度器、推送器、日志清理器、内嵌前端单页 | 是（纯 LF UTF-8） |
| `cmcc_keepalive.py` | 底层协议核心：签名、登录、SC HTTP 心跳、ZTE 协议会话、二维码/短信接口、CLI 入口 | 是 |
| `启动Web管理.bat` | Web 管理端一键启动器（自动定位 Python、补装依赖、读取 `web_args.txt`） | 是（必须保持 CRLF + ASCII） |
| `开机并保活.bat` | 独立命令行辅助启动脚本 | 是（CRLF） |
| `启动云电脑保活.bat` | 独立命令行保活启动脚本（调用 `cmcc_keepalive.py`） | 是（CRLF） |
| `requirements.txt` | Python 依赖清单 | 是 |
| `.gitignore` | 排除全部敏感运行时文件 | 是 |
| `README.md` | 本说明文档（含 Agent 部署/二开指南） | 是 |
| `使用说明-Web管理-2.34.1-web38.txt` | 面向人类用户的图文/功能更新说明书（UTF-8 BOM + CRLF） | 是（已脱敏） |

### 运行时自动生成的文件（不随仓库分发）

启动并使用后，`BASE_DIR`（即 `cmcc_webapp.py` 所在目录）会自动产生：`web_config.json`、`web_accounts.json`、`.cmcc_session_cache.json`、`cmcc_webapp.log`（5MB×3 滚动日志，受「日志自动清理」管理）、`cmcc_keepalive.log`、`web_cache/`（网页缓存与截图等）、`tools/`（自动下载的 `cloudflared.exe` 等外部工具）、`_cmcc_zte_bridge.js`（ZTE 桥接脚本）。

---

## 2. 部署与运行（Agent 操作步骤）

### 2.1 干净部署步骤（PowerShell）

```powershell
# 假设工作目录为 D:\cmcc-keepalive（必须是 Windows 本地路径）
git clone <REPO_URL> D:\cmcc-keepalive
Set-Location D:\cmcc-keepalive

# 建议使用独立虚拟环境，避免污染系统 Python
py -3 -m venv .venv
$PY = ".\.venv\Scripts\python.exe"
& $PY -m pip install --upgrade pip
& $PY -m pip install -r requirements.txt

# 离线协议自检（无需账号）
& $PY cmcc_keepalive.py --selftest

# 启动服务（后台隐藏窗口运行并保存 PID 便于后续停止/重启）
$p = Start-Process -FilePath $PY -ArgumentList @("cmcc_webapp.py", "--host", "127.0.0.1", "--port", "18080", "--no-browser") -WorkingDirectory (Get-Location) -WindowStyle Hidden -PassThru
$p.Id  # 记录 PID；停止用 Stop-Process -Id <PID>，平滑停机也可调用 POST /api/server/shutdown

# 等待就绪并健康检查
$ok = $false
1..20 | ForEach-Object {
    Start-Sleep -Milliseconds 500
    try {
        $r = Invoke-RestMethod -Uri "http://127.0.0.1:18080/api/ping" -TimeoutSec 2
        if ($r.ok) { $ok = $true }
    } catch {}
}
if (-not $ok) { throw "服务启动超时，请检查 cmcc_webapp.log" }
```

### 2.2 命令行启动参数（`cmcc_webapp.py`）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--host` | `0.0.0.0` | 监听地址；仅本机使用建议传 `127.0.0.1` |
| `--port` | `18080` | 监听端口（注意：若用 `启动Web管理.bat`，bat 默认固定传 `--port 18080`，自定义端口需作为 bat 命令行参数传入，如 `启动Web管理.bat --port 18081`） |
| `--web-user` | `admin` | 首次创建 `web_config.json` 时的管理员用户名 |
| `--web-pass` | `admin123` | 首次创建 `web_config.json` 时的管理员密码（已存在配置文件时不会覆盖原密码） |
| `--no-browser` | 关闭 | 加上后启动不自动弹出本机浏览器 |
| `--no-auto-resume` | 关闭 | 加上后启动时不自动恢复上次保存的账号登录与保活目标 |
| `--tunnel` | 关闭 | 启动后自动尝试开启 Cloudflare Quick Tunnel 公网 HTTPS 隧道 |

### 2.3 添加与管理云电脑账号（支持 3 种登录方式）

添加账号入口统一为 `POST /api/accounts/add`，也可直接在网页「添加账号」弹窗操作：

1. **密码登录**：`{"login_type": "password", "username": "手机号或账号", "password": "密码", "remark": "可选备注", "sub_account": false, "hb_interval": 30}`。
   - 登录成功后若勾选了 `auto_keepalive_on_login`（默认开启，可在账号编辑中改）会自动为机器开启保活。
   - 若平台触发图形验证码，按返回提示走验证码刷新接口 `/api/accounts/<aid>/refresh_captcha`。
2. **短信验证码登录**：先 `POST /api/sms/send`（`{"phone": "手机号"}`）发送验证码，再 `POST /api/accounts/add` 传 `{"login_type": "sms", "phone": "手机号", "sms_code": "6位验证码", "remark": "可选"}`。
3. **官方 App 扫码登录**（适合不便保存密码的主账号）：
   - `POST /api/qr/create` 创建二维码会话 → `POST /api/qr/poll`（`{"qr_id": "..."}`）轮询状态 → 手机确认后 `POST /api/qr/complete` 完成入库。
   - 也可在已存在的账号卡片上使用扫码/短信重新登录，或 `POST /api/import_client_token` 导入官方 Windows 客户端已登录的 Token（注意：部分账号仅靠 Token 缓存维持登录，**不要对这类账号调用 logout 或删除重加**，否则 Token 失效需重新登录客户端/扫码）。

---

## 3. 核心业务规则与协议语义（二开必读）

修改代码前理解以下业务口径，避免破坏现有保活稳定性：

### 3.1 双线路与心跳返回码

- **线路识别**：登录后自动识别账号下机器属于 **川云 SC**（HTTP 心跳，蓝标）还是 **中兴 ZTE**（SDK/客户端桥接心跳，橙标）。
- **正常锁屏态返回码**：`LOCK_SCREEN_CODES = {4039, 4040, 4041, 4042}`（表示心跳已送达、云电脑处于锁屏/免密提示态，**属于保活成功**，界面绿色显示）。
- **`code=2000`**：标准心跳成功。其余非锁屏异常码视为保活异常（界面黄色闪烁提示、纳入右下角异常弹窗与推送异常清单）。
- **关机保护**：已关机 / 未运行（如 `vmStatus=16` 已关机）机器点击「测一次心跳」或轮询时，后端会先判断运行状态并拦截，返回 `code="off"`，**不会向平台发送无意义的空心跳**（避免误报 4041/4043 误导用户）。
- **`other_login`（`code=4043` 防顶号暂歇）**：ZTE 机器返回「该云电脑已在其他设备上登录」（如官方客户端开着窗口或官方后台占用）时，自动暂停 HTTP 心跳防顶号，但**保持保活目标存在**，按 `other_login_retry_min`（默认 2 分钟，可在设置改）自动探测恢复；手动测心跳测通也会自动解除该暂歇。
  - 因此右下角异常提醒**不会**把单纯 `other_login` 暂歇或未开保活的关机红卡算作紧急故障，避免误报骚扰。

### 3.2 ZTE（中兴）两种模式与弹窗策略

- **仅心跳（`mode="hb"`）**：ZTE 账号登录后默认模式（受设置页「ZTE 自动保活策略」开关控制），不主动拉起本地开机保活窗口，占用内存小；但如果机器本身已关机，`hb` 模式只负责已运行机器的心跳，不负责开机拉起。
- **开机保活&心跳（`mode="auto"`）**：点击按钮开启时会弹出确认框，文案大意为「ZTE协议云电脑开启开机保活&心跳会弹窗（自动最小化）占用内存 是否开启」，用户确认后才开启；开启后本地官方组件窗口会被自动最小化。
- **卡片配色**：未在保活状态（离线/开不了机/未开启保活）的卡片用红色/琥珀色区分提示；卡片加粗边框便于辨识；`code` 徽标正常绿色、异常黄色闪烁。

### 3.3 关键并发与编码约束（修改 `cmcc_webapp.py` 时务必遵守）

1. **`op_lock` 内严禁调用 `.save()`（死锁红线）**：账号运行时对象 `rt.op_lock` 与 `store.save()` 存在锁顺序约束，所有持久化保存必须在释放 `op_lock` 后执行。项目发布前门禁包含 AST 静态检查（检查 `op_lock` with 块内无 `.save()` 调用）。
2. **日志索引锁规则**：`MemoryLogHandler.emit` 中，归属推断 `infer_log_tags(msg)` 和规格标签查询 `lookup_usid_log_spec(usid)` 必须在拿 `self.mlock` 之前完成，绝不与 `store.lock` 嵌套；`SpecTagFormatter` 只读内存索引 `_TAG_IDX`（`_TAG_IDX_LOCK` 为纯叶子锁），绝不在日志格式化函数里请求平台接口或拿 `store.lock`。
3. **`LogCleaner` 时间戳解析**：日志清理器按每行前 19 个字符解析 `%Y-%m-%d %H:%M:%S`（无时间戳的堆栈续行继承上一行去留）。自定义 Formatter 或修改日志格式时**不得改动行首时间戳格式**。
4. **编码规范**：
   - `cmcc_webapp.py`：UTF-8 **无 BOM**、**纯 LF** 换行；内嵌 JS 修改后需抽出 `<script>` 用 `node --check` 做语法检查（如无 Node 可用浏览器实测验证）。
   - `.bat`：必须保持 **纯 ASCII + CRLF**（不要写入中文或改成 LF，否则 `cmd.exe` 解析标签可能出错）。
   - `使用说明-*.txt`：**UTF-8 BOM + CRLF**。
5. **版本号规范**：每次修改 `cmcc_webapp.py` 功能并交付时递增 `WEB_BUILD`（如 `2.34.1-web39`）并同步 `启动Web管理.bat` 标题版本号与说明书文件名。
6. **平滑重启现场保护**：重启正式服务前快照各账号目标 `{usid: mode}`、`auto_keepalive_on_login`、`push_config`、`log_clean_cfg`；重启期间临时把 `auto_keepalive_on_login` 置 False 防止重登时误加目标，待 `/api/state` 的 `build` 更新且全部账号 `state=="online"`、机器数符合预期后，在 `finally` 中恢复 `auto_keepalive_on_login` 与原有目标，并断言 `push_config` 未变。也可调用 `POST /api/server/shutdown`（需登录态）优雅停服。

### 3.4 推送与日志功能概要

- **推送渠道**（`push_config` 中 `channels` 支持 6 类）：`pushplus`（PushPlus，推送到微信）、`serverchan`（Server酱）、`dingtalk`（钉钉机器人）、`feishu`（飞书机器人）、`bark`（Bark iOS）、`custom`（自定义 Webhook）。支持 Token 直接填入、测试推送与立即发送报告。
- **推送频度**：每次保活后推送、每 10 分钟、每 30 分钟、每 60 分钟等；支持自定义**免打扰推送时间段**（非时间段内不推送日常报告，异常内容在摘要标题加 `【异常】` 标注：账号登录失效、保活失败、异常返回码与错误消息、设备规格别名与成功次数）。
- **日志自动清理**：默认开启，默认保留最近 **168 小时（一周）**；支持预设 1h/6h/10h/24h/48h/72h/7天/30天、自定义小时（范围 `0.1`~`720`）或关闭。后台守护线程自动清理内存 `MEM_LOG`、磁盘滚动日志（保留新写入句柄完整、原子替换）及超期 `.log.N` 备份，**绝不触碰 `.json` 配置或 `.bak` 文件**。

---

## 4. REST API 参考（供 Agent 自动化集成）

Base URL 默认 `http://127.0.0.1:18080`。除 `/api/ping` 与 `/api/login` 外均需鉴权（Cookie 或 `Authorization: Bearer <api_token>`）。失败响应通常带 HTTP 状态码（`400` 参数错误、`401` 未登录/密码错误）与 `{"ok": false, "msg": "原因"}`；含中文/路径参数接口注意 URL 编码。

### 4.1 状态与日志（GET）

| 接口 | 说明 |
| --- | --- |
| `GET /api/ping` | 免登健康检查，返回 `{"ok": true, "build": "2.34.1-web38", ...}` |
| `GET /api/me` | 当前后台登录状态、`must_change_pw`、`build` |
| `GET /api/state` | 全量状态快照（账号数组 `accounts`、各机器 `vms`、隧道状态 `tunnel`、`zte_policy`、`server_time` 等） |
| `GET /api/logs?since=<seq>&limit=1000` | 增量拉取内存实时日志，返回 `{"ok": true, "logs": [...], "last_seq": N, "cutoff_ts": T}`。每条日志含 `seq, ts, level, msg, aid, usid, spec, spec_tip`（`usid` 恒为纯数字字符串，`spec` 为如 `4核8G` 的规格标签） |
| `GET /api/logs/download` | 下载磁盘完整日志文件 `cmcc_webapp.log` |
| `GET /api/settings/api_token` | 获取当前 API Token（需 Cookie 登录态） |
| `GET /api/settings/push` / `GET /api/settings/log_clean` | 获取推送配置 / 日志自动清理配置与上次清理统计 |

**`/api/state` 中关键字段速查**（解析代码可直接参考）：

- `accounts[]`：`id`（账号内部 ID，用于 URL 的 `<aid>`）、`username`（登录账号）、`remark`（账号备注）、`user_name`（平台子账号/名称）、`state`（如 `online`）、`auth_expired`（bool，登录失效标记）、`has_password_saved`（bool，是否存了密码；false 通常靠 Token 缓存）、`auto_keepalive_on_login`、`hb_interval`、`active_target_count`、`vm_count`、`vms`（机器数组）。
- `accounts[].vms[]`：`usid`（设备 `userServiceId` 字符串）、`alias`（单机备注名）、`name`（套餐/机器名）、`spec_short`（如 `4核8G`）、`spec_compact`（如 `4+8`）、`spec_detail`（CPU/内存/盘/带宽明细）、`line_type`（川云 SC / ZTE 线路标识）、`status_text`（如 `运行中` / `已关机`）、`is_off`（bool）、`vmStatus`、`remain_info`（平台剩余时长只读信息）、`manual`（手动测心跳结果 `{ts, code, msg}`）。
- `vms[].target`：为 `null` 表示**未开启保活目标**；非空字典结构示例：
  `{"mode": "hb"|"auto", "paused": bool, "pause_reason": "...", "pause_kind": "other_login"|... , "next_resume_in": 秒数, "hb_ok": 成功次数, "hb_lock": 锁屏成功次数, "hb_err": 异常次数, "last_hb_code": 4041, "last_hb_msg": "...", "last_hb_ago": 秒数}`。
  - **重要**：`mode="hb"` 表示「仅心跳」，在卡片上属于保活目标但**不负责拉起关机机器**；判断「异常未拉起」时需结合 `is_off`、`mode` 与 `pause_kind`（参考前端 `collectKeepaliveAlerts` 的口径）。

### 4.2 账号与保活操作（POST，JSON Body）

| 接口 | Body 示例 | 说明 |
| --- | --- | --- |
| `/api/login` | `{"username":"admin","password":"..."}` | 登录获取 Cookie（`cmcc_session`） |
| `/api/change_password` | `{"old_password":"...","new_password":"..."}` | 修改 Web 后台密码 |
| `/api/accounts/add` | `{"login_type":"password","username":"...","password":"...","remark":"..."}` | 添加云电脑账号（亦支持 `sms`、扫码流程见 2.3） |
| `/api/accounts/<aid>/action` | `{"action":"start","usids":["12345678"],"mode":"auto"}` | 开启保活：`mode` 为 `auto`（开机保活&心跳）或 `hb`（仅心跳）；`usids` 传字符串 `"all"`（非数组）表示该账号全部机器 |
| 同上 | `{"action":"stop","usids":["12345678"]}` | **停止保活目标（只停保活，不关机云电脑本身）** |
| 同上 | `{"action":"hb_now","usids":["12345678"]}` | 后台异步「测一次心跳」，关机机会被拦截返回 `off`；结果稍后从 `GET /api/state` 的 `vms[].manual` 或 `/api/logs` 读取 |
| 同上 | `{"action":"resume","usids":["12345678"]}` | 手动恢复已暂停（如 `other_login` 暂歇）的保活目标 |
| `/api/accounts/<aid>/edit` | `{"remark":"新备注","hb_interval":30,"auto_keepalive_on_login":true}` | 原子修改账号备注、心跳间隔（10~300 秒）、登录自动开保活等；非法字段抛 400 且不污染原配置 |
| `/api/accounts/<aid>/vm_alias` | `{"usid":"12345678","alias":"办公机"}` | 设置/清除（空字符串）某台机器的单机备注别名（≤30 字符，会同步显示到日志规格标签） |
| `/api/accounts/<aid>/refresh` | `{}` | 立即向平台刷新该账号机器列表 |
| `/api/accounts/<aid>/login` / `logout` / `sms_send` / `sms_login` | 视登录方式字段而定 | 账号登录态管理（**无保存密码账号慎用 `logout`**） |
| `/api/accounts/<aid>/delete` | `{}` | 从管理端移除该账号（删除本地保存的配置） |

### 4.3 设置、推送与公网隧道（POST，JSON Body）

| 接口 | 用途与关键字段 |
| --- | --- |
| `GET/POST /api/settings/push` | 读取/保存推送配置（`push` 对象内 `enabled`、`channels`、`interval`、`window` 等字段，建议先 GET 快照再改对应字段后整体提交） |
| `POST /api/push/test` / `POST /api/push/send_now` | 发送测试推送 / 立即按当前规则生成并发送保活报告 |
| `GET/POST /api/settings/log_clean` | 读取/保存日志自动清理：`{"clean":{"enabled":true,"hours":168},"run_now":false}`；`hours` 允许 `0.1`~`720`；`run_now=true` 立即执行一次清理 |
| `POST /api/zte_policy` | 设置 ZTE 自动保活弹窗是否自动最小化：Body `{"auto_minimize": true}`（布尔值必填） |
| `GET/POST /api/tunnel/quick` / `POST /api/tunnel/stop` / `/api/tunnel/frp` | Cloudflare 临时公网 HTTPS 隧道开启/状态查询/停止，或配置 frp 内网穿透。隧道开启后会自动下载 `cloudflared.exe` 到 `tools/` |

---

## 5. 公网远程访问与安全建议

1. **优先本机或可信内网**：仅自己用时 `--host 127.0.0.1` 最安全。
2. **必须公网暴露时**：使用管理页「公网隧道」开启 Cloudflare Quick Tunnel（自动 HTTPS）或自行配置 HTTPS 反向代理，不要直接裸露 HTTP 到公网 IP（HTTP 明文会泄露 Cookie 和登录密码）。
3. **立即修改默认管理员密码** `admin123`，并妥善保管 `api_token`（泄露后可在设置中重置，重置后旧 Token 立即失效；修改后台密码也会使旧签名 Cookie 因 `token_version` 递增而失效）。
4. **给 Agent 的最小权限建议**：只把 `api_token` 传给受信任的自动化脚本，不要写进公开仓库、前端公开页面或群聊推送内容里。

---

## 6. 常见故障排查（Agent 排障速查）

| 现象 | 原因与处理方式 |
| --- | --- |
| 访问 18080 无响应 / 端口占用 | 用 `Get-NetTCPConnection -LocalPort 18080 -State Listen` 找占用 PID；确认是否已有旧实例在跑，先 `POST /api/server/shutdown` 或停旧进程再启动 |
| `启动Web管理.bat` 双击闪退或报找不到 Python | bat 内编码被改成 UTF-8 BOM/含中文导致标签解析失败，恢复纯 ASCII + CRLF；或系统无 Python 3，安装 64 位 Python 3.10~3.12 并勾选 Add to PATH |
| `pip install cryptography` 失败 | 确保 64 位 Python（自带 wheels），执行 `python -m pip install --upgrade pip` 后重试；离线环境需预下载 wheel 包 |
| 扫码/密码登录提示触发验证码或登录失效 | 平台风控要求图形验证码或滑块，调用 `/api/accounts/<aid>/refresh_captcha` 获取新图让用户输入；登录失效时页面顶部出现红色横幅，在对应账号卡片重新登录 |
| 中兴卡片长期显示 `4043 占用暂歇` | 平台侧认为该云电脑仍被其他客户端会话占用（官方 PC 客户端未完全断开、云电脑内客户端未退、或其他设备登录）。可确认关闭官方客户端后点「仅心跳」或在「测一次心跳」测通后自动恢复；系统也会每 `other_login_retry_min`（默认 2 分钟）自动探测 |
| 日志蓝标规格显示「配置待刷新」或缺少规格 | 刚添加账号尚未拉取到机器列表配置，点一次「刷新」或等下一轮列表巡检（默认 60 秒）后自动填充 |
| 修改代码后线上还是旧版本 | 浏览器 `Ctrl+F5` 强刷，并核对左上角版本号与 `GET /api/ping` 的 `build` 字段；确认后端进程确实已重启（旧进程未退出会仍占用 18080 端口） |
