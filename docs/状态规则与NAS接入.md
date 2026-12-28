# 状态规则与 NAS 接入技术说明

## 一、PowerPanel 字段语义（实测）

数据源为 CyberPower PowerPanel Personal 的 `DeviceLog` 表。市电来源与电池状态的对应关系如下：

| `InSta` | `PowSour` | `BatSta` | 含义 | 电量走势 |
| --- | --- | --- | --- | --- |
| 4 | 0 | 0 | 市电接通、电池已充满 | 100% |
| 4 | 0 | 1 | 市电接通、电池充电中 | 回升（如 27% → 33%） |
| 0 | 1 | 2 | 市电中断、电池放电 | 下降（如 99% → 13%） |

判定原则：

1. 市电来源以 `InSta` / `PowSour` 为准，`pow_sour == 1` 或 `in_sta == 0` 一律判为电池供电（安全优先）；两者缺失时才退回 `bat_sta == 2`。
2. `BatSta = 1` 表示充电中，不能当作市电中断，否则会向 NAS 输出 `OB`，触发 QTS 的「异常」与自动保护/关机流程。
3. 市电接通时仅按电量 `< 99%` 判定「市电正常-充电中」（`OL CHRG`），否则「市电正常」（`OL`）。
4. 放电且电量 ≤ 20% 时输出 `OB LB` /「电池低电量」/ `critical`。

## 二、NUT 协议与 QNAP QTS 行为

- 内嵌服务端兼容 NUT 网络协议 1.3，UPS 名 `qnapups`，支持 `VER` / `NETVER` / `PROTVER` / `USERNAME` / `PASSWORD` / `LOGIN` / `LOGOUT` / `LIST UPS` / `LIST VAR` / `LIST RW` / `LIST CMD` / `LIST ENUM` / `LIST CLIENT` / `GET UPSDESC` / `GET NUMLOGINS` / `GET VAR` / `GET DESC` / `GET CMDDESC`。
- 全部写命令（`SET` / `INSTCMD` / `FSD` / `PRIMARY` / `MASTER`）返回 `ERR ACCESS-DENIED`。
- 客户端白名单：`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`。
- QNAP 官方 UPS 事件表：`OnLine (OL)` → NAS「正常」；`OnBattery (OB)` → 「异常」并进入自动保护或关机；`Off (OFF)` → 关机。NAS 恢复正常状态的条件是 UPS 状态回到 `OL`。

## 三、新增 NAS 的标准接入流程（免 SSH）

1. 在 QTS 进入 **控制台 → 系统 → 外接装置 → UPS**，选择 **网络 UPS slave**。
2. 在 **UPS 服务器的 IP 地址** 填入运行本程序的 Windows 主机局域网 IP，点击 **应用**。
3. 注意不要将该 IP 填到 **允许客户端 IP / Client1_IP**（那是 NAS 作为 UPS 服务器时的客户端白名单字段）。
4. 若应用时报错，请先查看本程序页面的「最近探测」：
   - 无任何来自该 NAS 的连接记录 → NAS 侧未向服务器 IP 发起探测（检查填写字段、网络连通性或 QTS 后台进程配置）。
   - 有连接记录但被拒绝 → 检查客户端 IP 是否落在私有网段白名单与 Windows 入站防火墙规则。

## 四、掉线提示与探测分层

- `UPS_EXPECTED_NAS` 指定的 NAS 若在 5 分钟统计窗口内无连接，页面显示「未接入：<IP>」。
- 探测日志按 `heartbeat` 分层，过滤 15 秒周期心跳，保留点击「应用」时的配置探测事件，便于排障。

## 参考

- Network UPS Tools. "10. Network protocol information." *NUT Developer Guide*. https://networkupstools.org/docs/developer-guide.chunked/net-protocol.html
- QNAP Systems. "QTS 或 QuTS hero 能够处理哪些不间断电源 (UPS) 事件?" https://www.qnap.com.cn/zh-cn/how-to/faq/article/qts-%e6%88%96-quts-hero-%e8%83%bd%e5%a4%9f%e5%a4%84%e7%90%86%e5%93%aa%e4%ba%9b%e4%b8%8d%e9%97%b4%e6%96%ad%e7%94%b5%e6%ba%90-ups-%e4%ba%8b%e4%bb%b6
