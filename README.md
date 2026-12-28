# UPSMonitor

零第三方依赖的 Windows UPS 监控面板与 NUT 只读服务端：本机读取 CyberPower PowerPanel 数据，向局域网内的威联通（QNAP QTS）等 NAS 以 Network UPS slave 模式提供 UPS 状态，并附带极简网页、详细用电分析与系统托盘常驻。

## 功能特性

- **极简默认界面**：市电状态、电量/负载/续航/功率四项数值、Network UPS slave 开关与 NAS 接入行，仅 3 个按钮（主题、详细、退出），3 秒自动刷新。
- **详细用电分析**：`/full` 提供环形电量图、用电柱状图、月度表、设备信息、维护状态与事件时间线。
- **NUT 只读服务端**：内嵌 NUT（Network UPS Tools）upsd 兼容协议 1.3，监听 `3493`，UPS 名 `qnapups`，仅放行 RFC1918 私有网段，全部写命令（`SET` / `INSTCMD` / `FSD` 等）拒绝。
- **三态状态规则**：以市电来源（`InSta` / `PowSour`）判定是否中断，以电量 `< 99%` 判定充电中，输出标准 `OL` / `OL CHRG` / `OB` / `OB LB`。
- **托盘常驻**：基于 `ctypes` 调用 Win32 `Shell_NotifyIconW`，左键唤起面板，右键「打开监控面板 / 详细用电分析 / 退出并停止服务」，异常时切换红色图标；命名互斥体防止多开。
- **鉴权与安全**：Token 口令 + HMAC 签名 Cookie + 登录失败锁定 + Host 白名单；访问口令首次运行自动生成。

## 快速开始

1. 安装 Python 3.10+（Windows），并确认 `python` 在 `PATH` 中。
2. 将本目录复制到本机任意位置（例如 `C:\UPSMonitor`）。
3. 双击 `启动监控.bat`：无控制台黑框，托盘常驻并自动打开极简面板。
4. 首次启动会在程序目录生成 `access_token.txt`，内容为随机访问口令；在登录页输入该口令即可。

> 端口：`43989`（Web 面板）、`3493`（NUT 只读服务端）。如需修改，编辑 `ups_monitor.py` 顶部配置区的 `HTTP_PORT` 与 `NUT_SERVER_PORT`，并同步修改 `prestart.py`、`tray_app.py` 中的 `PORT`。

## 数据源配置

默认 `DATA_SOURCE = "powerpanel"`，读取本机 CyberPower PowerPanel Personal 的 SQLite 数据库：

```python
POWERPANEL_DB = r"C:\Program Files (x86)\CyberPower PowerPanel Personal\assets\PPPE_Db.db"
```

若 UPS 直接接入 NAS 而非本机 USB，可将 `DATA_SOURCE` 改为 `"nut"`，并设置环境变量 `UPS_NAS_HOST` 指向该 NAS 的 IP。

## 可选环境变量

| 变量 | 用途 | 默认值 |
| --- | --- | --- |
| `UPS_NAS_HOST` | `nut` 数据源模式下的 NAS 地址 | 空 |
| `UPS_ALLOWED_DOMAINS` | 公网访问允许的域名，逗号分隔；本机与局域网始终放行 | 空（仅局域网） |
| `UPS_EXPECTED_NAS` | 期望接入的 NAS IP，逗号分隔，用于页面掉线提示 | 空（不提示） |

示例（在 `启动监控.bat` 中 `python launch_tray.py` 之前添加）：

```bat
set UPS_ALLOWED_DOMAINS=ups.example.com
set UPS_EXPECTED_NAS=192.168.1.10,192.168.1.11
```

## NAS 接入（QTS Network UPS slave，免 SSH）

1. 在监控面板确认服务器 IP（`192.168.1.10` 等本机局域网地址）、端口 `3493`、UPS 名 `qnapups`，且 Network UPS slave 开关为开启。
2. 在 QTS 进入 **控制台 → 系统 → 外接装置 → UPS**，选择 **网络 UPS slave**。
3. 将本机 IP 填入 **UPS 服务器的 IP 地址** 字段，点击 **应用**。⚠️ 不要把该 IP 填到「允许客户端 IP / Client1_IP」字段，那是 NAS 作为 UPS 服务器时允许连接的客户端列表。
4. 页面「已接入 NAS」与「最近探测」会显示连接结果与 `GET VAR qnapups ups.status` 心跳；若点击应用后未接入，可据此区分「NAS 未发包」与「服务端拒绝」。

## 运行状态三态规则

| 状态文案 | 判定条件 | `ups.status` | 级别 |
| --- | --- | --- | --- |
| 市电正常 | 市电接通，电量 ≥ 99% | `OL` | `ok` |
| 市电正常-充电中 | 市电接通，电量 < 99% | `OL CHRG` | `ok` |
| 电池供电（市电中断） | `InSta=0` 或 `PowSour=1` | `OB` | `warning` |

放电且电量 ≤ 20% 时输出 `OB LB` /「电池低电量」/ `critical`。

> 依据 QNAP 官方 UPS 事件表：`OL` 对应 NAS「正常」，`OB` 对应「异常」并触发自动保护或关机。因此必须准确区分 `BatSta=1`（市电接通、充电中）与真正的市电中断（`InSta=0` / `PowSour=1`）。

## Windows 防火墙

Windows 入站放行规则通常绑定到具体 Python 解释器路径。若升级 Python 或更换解释器后 NAS 无法连接 `3493`，请在「Windows Defender 防火墙 → 入站规则」中放行当前 `python.exe` 的 TCP 3493 与 43989 端口。

## 目录结构

```
UPSMonitor/
├── 启动监控.bat          # 无控制台启动入口（纯 ASCII + CRLF）
├── launch_tray.py        # 分离进程拉起 pythonw 托盘
├── tray_app.py           # Win32 托盘常驻程序
├── prestart.py           # 清理占用 43989 的旧服务进程
├── ups_monitor.py        # Web 服务 + 采样 + NUT 只读服务端
├── index.html            # 极简监控页
├── full.html             # 详细用电分析页
├── login.html            # 登录页
├── ups_tray.ico          # 托盘正常图标
├── ups_tray_alert.ico    # 托盘告警图标
├── requirements.txt      # 零第三方依赖声明
├── .gitignore            # 排除凭据、日志与运行数据
└── docs/                 # 状态规则与 NAS 接入说明
```

## 安全提示

- `access_token.txt`、`history.jsonl`、`energy_hourly.jsonl`、`nut_service.json` 与 `*.log` 均为运行时生成，已加入 `.gitignore`，**不要提交到仓库**。
- 默认仅允许本机与局域网访问；如需公网访问，请配置 `UPS_ALLOWED_DOMAINS` 并自行做好反向代理与 HTTPS。
- NUT 服务端为只读，禁止任何写命令，避免远程误触发 UPS 关机。

## 验证

```bash
python -m py_compile ups_monitor.py tray_app.py launch_tray.py prestart.py
```
