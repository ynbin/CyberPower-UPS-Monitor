#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本机 UPS 监控服务（鉴权 + 访问来源限制 + 用电分析 + NUT 只读从属服务）
------------------------------------------------------------
主数据源：本机 CyberPower PowerPanel(USB) 的 SQLite；NUT(NAS 3493) 作为回退。
网络 UPS：内嵌 NUT upsd 兼容只读服务端，供局域网 NAS 以 Network UPS slave 模式读取。
安全：Token 口令 + HMAC 签名 Cookie + 登录失败锁定 + 安全响应头 + Host 白名单；
      NUT 服务端仅放行白名单客户端且禁写（LIST/GET 只读）。
用电：每 SAMPLE_INTERVAL 秒采样，按小时/日持久化聚合，保留 92 天，
      提供近三个月的按日 / 按月电量（kWh）统计。
零第三方依赖，仅用 Python 标准库。
"""

import socket
import json
import time
import threading
import os
import sys
import re
import webbrowser
import hmac
import hashlib
import base64
import secrets
import ipaddress
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# ==================== 配置区 ====================
# 数据源：powerpanel=本地 Windows CyberPower PowerPanel(SQLite) / nut=NAS 的 NUT 3493
DATA_SOURCE = "powerpanel"
NAS_HOST = os.environ.get("UPS_NAS_HOST", "")
NAS_PORT = 3493
UPS_NAME = "qnapups"

# PowerPanel 本地数据库（UPS 已从 NAS 移到本机 USB）
POWERPANEL_DB = r"C:\Program Files (x86)\CyberPower PowerPanel Personal\assets\PPPE_Db.db"
# 负载率无直接字段，用续航时间反推功率的曲线参数（经验值，与 NAS 实测校准）
RATED_W = 360.0            # 额定功率
FULL_LOAD_RUNTIME_MIN = 3.5  # 满载续航分钟
RUNTIME_EXPONENT = 1.8     # 放电曲线指数

HTTP_HOST = "0.0.0.0"
HTTP_PORT = 43989
SAMPLE_INTERVAL = 10
MAX_HISTORY = 4320          # 高频明细保留条数（约 12 小时）

# ---------- 安全配置 ----------
SESSION_DAYS = 7          # 登录有效期（天）
MAX_FAILS = 5             # 连续失败几次后锁定
LOCK_MINUTES = 10         # 锁定时长（分钟）
COOKIE_NAME = "ups_auth"

# ---------- 访问来源白名单 ----------
# 公网仅允许通过此域名访问；本机 / 局域网地址始终放行（便于本地查看）
ALLOWED_DOMAINS = set(filter(None, os.environ.get("UPS_ALLOWED_DOMAINS", "").replace(",", " ").split()))
STRICT_HOST = True        # True=启用 Host 校验；False=关闭（本地调试用）

# ---------- 用电分析配置 ----------
ENERGY_KEEP_DAYS = 92     # 用电记录保留天数（近三个月）
ENERGY_FILE_NAME = "energy_hourly.jsonl"

# ---------- Network UPS slave（NUT 只读服务端）配置 ----------
# 术语说明：本机对外提供 upsd 兼容数据服务（NUT server），NAS 端以 Network UPS slave 模式读取。
NUT_SERVER_HOST = "0.0.0.0"
NUT_SERVER_PORT = 3493
NUT_SERVER_UPS = "qnapups"           # 沿用原 NAS 本地 UPS 名，便于 QTS 端识别
# 允许局域网全部私有地址段（RFC1918）+ 本机回环 + 链路本地；公网地址一律拒绝
NUT_ALLOWED_NETWORKS = tuple(ipaddress.ip_network(c) for c in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16",
))
NUT_STATE_FILE_NAME = "nut_service.json"
NUT_STATE_DEFAULT = True       # 首次运行默认启用，避免新部署后 NAS 探测不到服务
NUT_DATA_GRACE_S = 180         # 采样缓存宽限（秒），短时读取抖动不打断 NAS 探测
NUT_PROBE_LOG_MAX = 100        # 3493 接入记录保留条数
NUT_EXPECTED_NAS = [s.strip() for s in os.environ.get("UPS_EXPECTED_NAS", "").split(",") if s.strip()]  # 期望接入的 NAS
NUT_HEARTBEAT_CMDS = ("GET VAR qnapups ups.status", "GET VAR qnapups ups.test.result")
# =================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
FULL_FILE = os.path.join(BASE_DIR, "full.html")
LOGIN_FILE = os.path.join(BASE_DIR, "login.html")
HISTORY_FILE = os.path.join(BASE_DIR, "history.jsonl")
ENERGY_FILE = os.path.join(BASE_DIR, ENERGY_FILE_NAME)
TOKEN_FILE = os.path.join(BASE_DIR, "access_token.txt")
NUT_STATE_FILE = os.path.join(BASE_DIR, NUT_STATE_FILE_NAME)

_latest = {"ok": False, "error": "尚未采样", "ts": None}
# 附加信息缓存（能耗/电价/碳排/固件/自检/设备标识），变化慢，60s 刷新一次
_extras = {"ok": False, "error": "尚未读取附加信息"}
_extras_ts = 0.0
EXTRAS_REFRESH_S = 60
_history_lock = threading.Lock()
ACCESS_TOKEN = ""

# 登录失败计数（按 IP）
_fail_map = {}   # ip -> [fail_count, lock_until_ts]
_fail_lock = threading.Lock()

# 用电小时桶缓存：hour_key -> {"sum_w":x,"cnt":n,"ob":n,"max":x}
_hour_bucket = {}
_hour_lock = threading.Lock()


# ==================== Host 白名单 ====================
def _host_of(handler):
    """从 Host 头提取 hostname（去掉端口、方括号、末尾点）。"""
    raw = self_getheader(handler, "Host") or ""
    raw = raw.strip()
    if not raw:
        return ""
    if raw.startswith("["):          # IPv6 literal: [::1]:43989
        end = raw.find("]")
        host = raw[1:end] if end > 0 else raw[1:]
    else:
        host = raw.rsplit(":", 1)[0] if ":" in raw else raw
    return host.strip().lower().rstrip(".")


def is_private_host(host):
    """本机 / 局域网 / 回环地址视为可信来源。"""
    if not host:
        return False
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def host_allowed(handler):
    """公网仅允许白名单域名；本机与局域网地址放行。"""
    if not STRICT_HOST:
        return True
    host = _host_of(handler)
    if not host:
        return False
    if host in ALLOWED_DOMAINS:
        return True
    return is_private_host(host)


# ==================== 鉴权工具 ====================
def load_or_create_token():
    """读取访问密码；首次运行自动生成强密码写入文件。"""
    global ACCESS_TOKEN
    created = False
    if os.path.exists(TOKEN_FILE):
        try:
            t = open(TOKEN_FILE, "r", encoding="utf-8").read().strip()
            if t:
                ACCESS_TOKEN = t
                return False
        except Exception:
            pass
    if not ACCESS_TOKEN:
        ACCESS_TOKEN = secrets.token_urlsafe(12)
        with open(TOKEN_FILE, "w", encoding="utf-8") as f:
            f.write(ACCESS_TOKEN + "\n")
        created = True
    return created


def _b64e(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_session():
    """生成带过期时间的签名 Cookie 值。"""
    expire = int(time.time()) + SESSION_DAYS * 86400
    msg = str(expire).encode("ascii")
    sig = hmac.new(ACCESS_TOKEN.encode(), msg, hashlib.sha256).hexdigest()
    return _b64e(msg) + "." + sig


def check_session(val):
    """校验 Cookie 签名与有效期。"""
    if not val or not ACCESS_TOKEN:
        return False
    try:
        b64, sig = val.split(".", 1)
        msg = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        expire = int(msg.decode())
        expect = hmac.new(ACCESS_TOKEN.encode(), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expect):
            return False
        return time.time() < expire
    except Exception:
        return False


def get_cookie(handler, name):
    raw = self_getheader(handler, "Cookie")
    for part in (raw or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


def self_getheader(handler, name):
    try:
        return handler.headers.get(name)
    except Exception:
        return None


def client_ip(handler):
    return handler.client_address[0] if handler.client_address else "unknown"


def is_locked(ip):
    with _fail_lock:
        cnt, until = _fail_map.get(ip, (0, 0))
        if until and until > time.time():
            return True, int(until - time.time())
        if until and until <= time.time():
            _fail_map[ip] = (0, 0)
        return False, 0


def note_fail(ip):
    with _fail_lock:
        cnt, until = _fail_map.get(ip, (0, 0))
        cnt += 1
        new_until = time.time() + LOCK_MINUTES * 60 if cnt >= MAX_FAILS else until
        _fail_map[ip] = (cnt, new_until)
        return cnt, new_until


def note_success(ip):
    with _fail_lock:
        _fail_map.pop(ip, None)


# -------------------- NUT 协议 --------------------
def nut_request(commands, host=NAS_HOST, port=NAS_PORT, timeout=4):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(("\n".join(commands) + "\n").encode("utf-8"))
        buf = b""
        while True:
            try:
                chunk = s.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if b"END LIST" in buf or b"ERR" in buf:
                break
        return buf.decode("utf-8", "replace")
    finally:
        s.close()


def discover_ups_name():
    try:
        out = nut_request(["LIST UPS"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "UPS":
                return parts[1]
    except Exception:
        pass
    return UPS_NAME


# -------------------- Network UPS slave：NUT upsd 兼容只读服务端 --------------------
# 本机对外提供 upsd 兼容数据，供 NAS 以 Network UPS slave 模式读取本机 USB UPS。
# 仅实现 LIST / GET 只读命令，SET VAR / INSTCMD 一律拒绝；客户端限定白名单。
_nut_lock = threading.Lock()
_nut_server_sock = None
_nut_thread = None
_nut_clients = set()
_nut_logins = set()          # 已完成 LOGIN 的只读监控客户端
_nut_seen = {}               # ip -> 最近一次接入时间（用于统计短连接 NAS 客户端）
_nut_probe_log = []          # 最近 3493 接入记录（时间/IP/首条命令/登录结果）
_nut_missing_vars = {}       # NAS 查询但服务端未提供的变量 -> 累计次数
NUT_CLIENT_TTL = 300         # 最近接入统计窗口（秒）
_nut_error = None
_latest_local_ts = 0.0


def _runtime_seconds(text):
    """把 fmt_runtime 生成的 '7分00秒' / '1小时02分' 还原为秒。"""
    if not text:
        return None
    m = re.search(r"(?:(\d+)小时)?(\d+)分(?:(\d+)秒)?", str(text))
    if not m:
        return None
    return int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)


def nut_ip_allowed(ip):
    """仅允许本机回环与局域网私有地址访问 NUT 只读服务。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in NUT_ALLOWED_NETWORKS)


def _nut_quote(s):
    """按 NUT 协议转义引号与反斜杠。"""
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def nut_config_load():
    """读取开关状态；配置文件不存在时按默认值启用（免首次手工开开关）。"""
    if not os.path.exists(NUT_STATE_FILE):
        return NUT_STATE_DEFAULT
    try:
        with open(NUT_STATE_FILE, "r", encoding="utf-8") as f:
            return bool(json.load(f).get("enabled", NUT_STATE_DEFAULT))
    except Exception:
        return NUT_STATE_DEFAULT


def nut_config_save(enabled):
    with open(NUT_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump({"enabled": bool(enabled)}, f, ensure_ascii=False)


def local_lan_ip():
    """获取本机在局域网中的 IPv4 地址（仅做路由源地址判定，不发包）。"""
    for target in ("192.168.1.1", "10.0.0.1", "8.8.8.8"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((target, 9))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
            finally:
                s.close()
        except OSError:
            continue
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def nut_vars():
    """从最新采样缓存构造 NUT 标准变量；数据超过宽限期未更新时返回 None。"""
    if time.time() - _latest_local_ts > NUT_DATA_GRACE_S:
        return None
    d = _latest
    if not d.get("ok"):
        return None
    x = get_extras() or {}
    idt = x.get("identity") or {}
    cfg = x.get("config") or {}
    raw = {
        "ups.status": d.get("status_raw") or "UNKNOWN",
        "battery.charge": d.get("charge"),
        "battery.runtime": _runtime_seconds(d.get("runtime_text")),
        "ups.load": d.get("load"),
        "ups.realpower": d.get("power_w"),
        "ups.realpower.nominal": d.get("nominal_w"),
        "output.voltage": d.get("output_v"),
        "output.frequency": d.get("output_hz"),
        "output.current": d.get("output_a"),
        "input.voltage": d.get("input_v"),
        "input.frequency": d.get("input_hz"),
        "battery.voltage": d.get("battery_v"),
        "ups.temperature": d.get("sys_temp"),
        "ups.model": d.get("model"),
        "ups.mfr": d.get("mfr"),
        "device.mfr": d.get("mfr"),
        "ups.driver": d.get("driver"),
        "device.serial": idt.get("sn"),
        "ups.firmware": idt.get("fw"),
        "ups.timer.shutdown": cfg.get("shutdown_countdown_s"),
        "ups.test.date": (cfg.get("self_test_time") or "")[:10] or None,
        "ups.test.result": {"通过": "Passed", "失败": "Failed"}.get(cfg.get("self_test")),
    }
    return {k: v for k, v in raw.items() if v is not None and v != "--"}


def _nut_reply(line, ip=""):
    """按 NUT 网络协议 1.3 应答只读查询；写命令一律拒绝。"""
    parts = line.split()
    if not parts:
        return ""
    cmd = parts[0].upper()
    ups = NUT_SERVER_UPS
    v = nut_vars()
    desc = (v or {}).get("ups.model") or "CyberPower UPS"
    if cmd == "VER":
        return "VER UPSMon-NUT 1.3\n"
    if cmd in ("NETVER", "PROTVER"):
        return "NETVER 1.3\n"
    if cmd in ("QUIT", "LOGOUT"):
        return "OK Goodbye\n"
    if cmd in ("USERNAME", "PASSWORD") and len(parts) >= 2:
        return "OK\n"
    if cmd == "LOGIN" and len(parts) >= 2 and parts[1] == ups:
        key = ip or "127.0.0.1"
        with _nut_lock:
            if key in _nut_logins:
                return "ERR ALREADY-LOGGED-IN\n"
            _nut_logins.add(key)
        return "OK\n"
    if cmd == "LIST" and len(parts) >= 2:
        what = parts[1].upper()
        target = parts[2] if len(parts) >= 3 else ups
        if target != ups:
            return "ERR UNKNOWN-UPS\n"
        if what == "UPS":
            return 'BEGIN LIST UPS\nUPS %s "%s"\nEND LIST UPS\n' % (ups, _nut_quote(desc))
        if what == "VAR":
            if v is None:
                return "ERR DATA-STALE\n"
            body = "".join('VAR %s %s "%s"\n' % (ups, k, _nut_quote(val)) for k, val in v.items())
            return "BEGIN LIST VAR %s\n%sEND LIST VAR %s\n" % (ups, body, ups)
        if what == "RW":
            return "BEGIN LIST RW %s\nEND LIST RW %s\n" % (ups, ups)
        if what == "CMD":
            return "BEGIN LIST CMD %s\nEND LIST CMD %s\n" % (ups, ups)
        if what == "CLIENT":
            with _nut_lock:
                clients = sorted(_nut_clients)
            body = "".join("CLIENT %s %s\n" % (ups, c) for c in clients)
            return "BEGIN LIST CLIENT %s\n%sEND LIST CLIENT %s\n" % (ups, body, ups)
        if what == "ENUM" and len(parts) >= 4:
            return "BEGIN LIST ENUM %s %s\nEND LIST ENUM %s %s\n" % (
                ups, parts[3], ups, parts[3])
        return "ERR UNKNOWN-COMMAND\n"
    if cmd == "GET" and len(parts) >= 3:
        sub = parts[1].upper()
        if sub in ("VAR", "DESC", "UPSDESC", "NUMLOGINS", "CMDDESC"):
            if parts[2] != ups:
                return "ERR UNKNOWN-UPS\n"
            if sub == "UPSDESC":
                return 'UPSDESC %s "%s"\n' % (ups, _nut_quote(desc))
            if sub == "NUMLOGINS":
                with _nut_lock:
                    n = len(_nut_logins)
                return "NUMLOGINS %s %d\n" % (ups, n)
            if len(parts) < 4:
                return "ERR UNKNOWN-COMMAND\n"
            if sub == "VAR":
                if v is None:
                    return "ERR DATA-STALE\n"
                key = parts[3]
                if key not in v:
                    with _nut_lock:
                        _nut_missing_vars[key] = _nut_missing_vars.get(key, 0) + 1
                    return "ERR VAR-NOT-SUPPORTED\n"
                return 'VAR %s %s "%s"\n' % (ups, key, _nut_quote(v[key]))
            if sub == "DESC":
                return 'DESC %s %s "Unavailable"\n' % (ups, parts[3])
            return 'CMDDESC %s %s "Unavailable"\n' % (ups, parts[3])
        return "ERR UNKNOWN-COMMAND\n"
    if cmd in ("SET", "INSTCMD", "FSD", "PRIMARY", "MASTER"):
        return "ERR ACCESS-DENIED\n"
    return "ERR UNKNOWN-COMMAND\n"


def _nut_probe_note(ip, first_cmd, logged_in):
    """记录一次 3493 探测连接；不记录 USERNAME/PASSWORD 的凭据内容。"""
    rec = {
        "ts": time.strftime("%H:%M:%S", time.localtime()),
        "ip": ip,
        "cmd": (first_cmd or "(无命令)")[:48],
        "login": bool(logged_in),
        "heartbeat": first_cmd in NUT_HEARTBEAT_CMDS,
    }
    with _nut_lock:
        _nut_probe_log.insert(0, rec)
        del _nut_probe_log[NUT_PROBE_LOG_MAX:]


def _nut_handle(conn, addr):
    ip = addr[0]
    if not nut_ip_allowed(ip):
        conn.close()
        return
    f = None
    first_cmd = ""
    logged_in = False
    with _nut_lock:
        _nut_clients.add(ip)
        _nut_seen[ip] = time.time()
    try:
        conn.settimeout(15)
        f = conn.makefile("rwb")
        while True:
            raw = f.readline()
            if not raw:
                break
            cmd = raw.decode("utf-8", "replace").strip()
            if not first_cmd:
                head = cmd.split()[0].upper() if cmd.split() else ""
                first_cmd = head if head in ("USERNAME", "PASSWORD") else cmd
            reply = _nut_reply(cmd, ip)
            if reply:
                f.write(reply.encode("utf-8"))
                f.flush()
            if cmd.upper().startswith("LOGIN") and reply.startswith("OK"):
                logged_in = True
            if cmd.upper().startswith("QUIT"):
                break
    except (OSError, socket.timeout):
        pass
    finally:
        with _nut_lock:
            _nut_clients.discard(ip)
            _nut_logins.discard(ip)
        _nut_probe_note(ip, first_cmd, logged_in)
        if f is not None:
            try:
                f.close()
            except Exception:
                pass
        conn.close()


def _nut_accept_loop(s):
    while True:
        try:
            conn, addr = s.accept()
        except socket.timeout:
            if _nut_server_sock is not s:
                return
            continue
        except OSError:
            return
        threading.Thread(target=_nut_handle, args=(conn, addr), daemon=True).start()


def nut_start():
    global _nut_server_sock, _nut_thread, _nut_error
    with _nut_lock:
        if _nut_server_sock is not None:
            return True, "运行中"
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((NUT_SERVER_HOST, NUT_SERVER_PORT))
            s.listen(8)
            s.settimeout(1.0)
            _nut_server_sock = s
            _nut_error = None
        except OSError as e:
            _nut_error = "无法监听 %d 端口: %s" % (NUT_SERVER_PORT, e)
            return False, _nut_error
        _nut_thread = threading.Thread(target=_nut_accept_loop, args=(s,), daemon=True)
        _nut_thread.start()
    return True, "运行中"


def nut_stop():
    global _nut_server_sock, _nut_thread
    with _nut_lock:
        s = _nut_server_sock
        _nut_server_sock = None
        _nut_thread = None
        if s:
            try:
                s.close()
            except OSError:
                pass
    return True, "已停止"


def nut_set_enabled(enabled):
    nut_config_save(enabled)
    return nut_start() if enabled else nut_stop()


def nut_status():
    with _nut_lock:
        now = time.time()
        for ip in list(_nut_seen):
            if now - _nut_seen[ip] > NUT_CLIENT_TTL:
                _nut_seen.pop(ip, None)
        running = _nut_server_sock is not None
        self_ips = {"127.0.0.1", local_lan_ip()}
        nas_ips = (sorted((ip for ip in _nut_seen if ip not in self_ips),
                          key=lambda x: ipaddress.ip_address(x)) if running else [])
        nas_last_seen = ({ip: time.strftime("%H:%M:%S", time.localtime(_nut_seen[ip]))
                          for ip in nas_ips} if running else {})
        non_hb = [r for r in _nut_probe_log if not r.get("heartbeat")]
        probe_view = list(non_hb[:10]) if non_hb else list(_nut_probe_log[:3])
        return {
            "enabled": nut_config_load(),
            "running": running,
            "port": NUT_SERVER_PORT,
            "ups_name": NUT_SERVER_UPS,
            "allowed_networks": [str(n) for n in NUT_ALLOWED_NETWORKS],
            "allowed_clients": [str(n) for n in NUT_ALLOWED_NETWORKS],
            "clients": sorted(_nut_clients),
            "nas_count": len(nas_ips),
            "nas_ips": nas_ips,
            "nas_last_seen": nas_last_seen,
            "window_s": NUT_CLIENT_TTL,
            "server_ip": local_lan_ip(),
            "expected_nas": list(NUT_EXPECTED_NAS),
            "missing_nas": ([ip for ip in NUT_EXPECTED_NAS if ip not in nas_ips] if running else []),
            "probe_log": probe_view,
            "probe_events": len(non_hb),
            "missing_vars": dict(sorted(_nut_missing_vars.items(),
                                        key=lambda kv: kv[1], reverse=True)[:10]),
            "error": _nut_error,
        }


# -------------------- PowerPanel 本地数据源（CyberPower USB） --------------------
def read_pp_row():
    """从 PowerPanel 的 SQLite 读取最新一条 DeviceLog（复制快照避免占用锁）。"""
    import sqlite3, shutil, tempfile
    if not os.path.exists(POWERPANEL_DB):
        raise FileNotFoundError("PowerPanel 数据库不存在: %s" % POWERPANEL_DB)
    tmp = os.path.join(tempfile.gettempdir(), "ups_pp_snapshot.db")
    shutil.copy2(POWERPANEL_DB, tmp)
    con = sqlite3.connect("file:%s?mode=ro" % tmp.replace("\\", "/"), uri=True)
    try:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM DeviceLog ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None
    finally:
        con.close()


def read_pp_extras():
    """读取 PowerPanel 的附加数据：官方能耗、电价、碳排、固件、自检、设备标识、事件明细。
    注意：这些表变化很慢，由调用方按 EXTRAS_REFRESH_S 节流缓存。"""
    import sqlite3, shutil, tempfile
    out = {"ok": False, "source": "powerpanel"}
    if not os.path.exists(POWERPANEL_DB):
        out["error"] = "PowerPanel 数据库不存在"
        return out
    try:
        tmp = os.path.join(tempfile.gettempdir(), "ups_pp_extras_snapshot.db")
        shutil.copy2(POWERPANEL_DB, tmp)
        con = sqlite3.connect("file:%s?mode=ro" % tmp.replace("\\", "/"), uri=True)
        con.row_factory = sqlite3.Row
        try:
            # ---- 官方能耗（单位存疑，原样上报，前端标注）----
            energy = None
            try:
                r = con.execute(
                    "SELECT consumption, createTime FROM EnergyConsumption "
                    "ORDER BY createTime DESC LIMIT 1").fetchone()
                if r:
                    energy = {"consumption": to_float(r["consumption"]),
                              "time": (r["createTime"] or "")[:19]}
            except Exception:
                pass
            out["official_energy"] = energy

            # ---- 电价：取当前有效档（endTime 为 0001 表示至今）----
            price = None
            try:
                r = con.execute(
                    "SELECT cost, startTime, endTime FROM EnergyCost "
                    "ORDER BY startTime DESC LIMIT 1").fetchone()
                if r:
                    price = {"cost": to_float(r["cost"]),
                             "start": (r["startTime"] or "")[:10],
                             "end": None if str(r["endTime"] or "").startswith("0001")
                                    else (r["endTime"] or "")[:10]}
            except Exception:
                pass
            out["price"] = price

            # ---- 碳排系数 ----
            carbon = None
            try:
                r = con.execute(
                    "SELECT country, co2EmittedKg FROM EnergySetting LIMIT 1").fetchone()
                if r:
                    carbon = {"country": r["country"],
                              "co2_kg_per_kwh": to_float(r["co2EmittedKg"])}
            except Exception:
                pass
            out["carbon"] = carbon

            # ---- 设备标识：固件、序列号 ----
            ident = None
            try:
                r = con.execute(
                    "SELECT FV, SN FROM DeviceLog "
                    "ORDER BY id DESC LIMIT 1").fetchone()
                if r:
                    ident = {"fw": r["FV"], "sn": (r["SN"] or "").strip()}
            except Exception:
                pass
            out["identity"] = ident

            # ---- 配置：自检结果、电池更换提示、UPS 名称、关机倒计时 ----
            cfg = None
            try:
                r = con.execute(
                    "SELECT selfTestResult, selfTestTime, isBattNeedReplaced, "
                    "customUpsName, runtimeCountdownTime "
                    "FROM Configuration LIMIT 1").fetchone()
                if r:
                    st = r["selfTestResult"]
                    st_text = {0: "未测试/未知", 1: "通过", 2: "失败"}.get(to_int(st), str(st))
                    cfg = {
                        "self_test": st_text,
                        "self_test_time": (r["selfTestTime"] or "")[:19],
                        "battery_replace": to_int(r["isBattNeedReplaced"]),
                        "ups_name": r["customUpsName"],
                        "shutdown_countdown_s": to_int(r["runtimeCountdownTime"]),
                    }
            except Exception:
                pass
            out["config"] = cfg

            # ---- 事件明细：含时长、硬件故障标志、分类 ----
            ev = []
            try:
                rows = con.execute(
                    "SELECT e.CreateTime, e.Duration, e.isHwFault, "
                    "v.reasoning, v.description, v.category "
                    "FROM EventLog e LEFT JOIN EventEnum v ON e.EventId=v.id "
                    "ORDER BY e.id DESC LIMIT 12").fetchall()
                cn = {
                    "ID_BATTERY_DISCHARGING_START": "电池开始放电（市电中断）",
                    "ID_BATTERY_CHARGING_START": "市电恢复，开始充电",
                    "ID_BATTERY_CHARGING_STOP": "停止充电",
                    "ID_BATTERY_TEST_START": "电池自检开始",
                    "ID_BATTERY_REPLACED": "电池已更换",
                    "ID_AVAILABLE_RUNTIME_IS_INSUFFICIENT": "可用续航不足",
                    "ID_AVAILABLE_RUNTIME_BECOME_SUFFICIENT": "可用续航已恢复",
                }
                for er in rows:
                    reasoning = (er["reasoning"] or "")
                    ev.append({
                        "ts": (er["CreateTime"] or "")[:19],
                        "text": cn.get(reasoning, (er["description"] or reasoning or "电源事件")),
                        "code": reasoning,
                        "duration_s": to_int(er["Duration"]),
                        "hw_fault": to_int(er["isHwFault"]),
                        "category": er["category"],
                    })
            except Exception:
                pass
            out["events_detail"] = ev
            out["ok"] = True
        finally:
            con.close()
    except Exception as e:
        out["error"] = "读取附加数据失败: %s" % e
    return out


def get_extras(force=False):
    """按 EXTRAS_REFRESH_S 节流的附加数据缓存。"""
    global _extras, _extras_ts
    now = time.time()
    if force or not _extras.get("ok") or (now - _extras_ts) >= EXTRAS_REFRESH_S:
        _extras = read_pp_extras()
        _extras_ts = now
    return _extras


def pp_estimate_power(row):
    """PowerPanel 无负载率字段，用续航时间按放电曲线反推功率（近似值）。"""
    runtime_min = to_float(row.get("BatRun"))
    rated = to_float(row.get("LP")) or RATED_W
    if runtime_min and runtime_min > 0:
        p = rated * ((FULL_LOAD_RUNTIME_MIN / runtime_min) ** (1.0 / RUNTIME_EXPONENT))
        return round(min(rated, max(0, p)), 1)
    return None


def classify_status(bat_sta, bat_cap, in_sta=None, pow_sour=None):
    """按市电来源与电池电量返回 (status_raw, status_cn, level)。

    PowerPanel DeviceLog 实测语义：
      InSta=4 & PowSour=0 -> 市电接通（BatSta=0 已充满，BatSta=1 充电中）
      InSta=0 & PowSour=1 -> 市电中断、电池放电（BatSta=2）
    bat_sta: 电池状态；bat_cap: 电量百分比；in_sta/pow_sour: 市电输入状态与电源来源。
    in_sta/pow_sour 缺失时退回用 bat_sta==2 判定市电中断。
    规则：市电中断 -> 电池供电（<=20% 为 critical）；
          市电接通且电量<99% -> 市电正常-充电中；市电接通且电量>=99% -> 市电正常。
    """
    if in_sta is not None or pow_sour is not None:
        on_battery = (pow_sour == 1) or (in_sta == 0)
    else:
        on_battery = (bat_sta == 2)
    if on_battery:
        if bat_cap is not None and bat_cap <= 20:
            return "OB LB", "电池低电量", "critical"
        return "OB", "电池供电（市电中断）", "warning"
    if bat_cap is not None and bat_cap < 99:
        return "OL CHRG", "市电正常-充电中", "ok"
    return "OL", "市电正常", "ok"


def read_ups_powerpanel():
    try:
        row = read_pp_row()
    except Exception as e:
        return {"ok": False, "error": "读取 PowerPanel 失败: %s" % e,
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    if not row:
        return {"ok": False, "error": "PowerPanel 暂无 UPS 记录",
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

    bat_sta = to_int(row.get("BatSta"))
    bat_cap = to_int(row.get("BatCap"))
    runtime_min = to_float(row.get("BatRun"))
    runtime_s = int(runtime_min * 60) if runtime_min is not None else None
    out_v = to_float(row.get("OutVolt"))
    rated = to_float(row.get("LP")) or RATED_W
    power_w = pp_estimate_power(row)
    load = round(power_w / rated * 100, 1) if (power_w is not None and rated) else None

    # 市电来源以 InSta/PowSour 为准：InSta=4&PowSour=0 市电接通；InSta=0&PowSour=1 电池放电
    # BatSta=1 表示市电接通且电池充电中，不可判为市电中断
    raw, status_cn, level = classify_status(
        bat_sta, bat_cap,
        in_sta=to_int(row.get("InSta")),
        pow_sour=to_int(row.get("PowSour")),
    )

    ts = (row.get("LocalTime") or "")[:19] or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return {
        "ok": True,
        "ts": ts,
        "status_raw": raw, "status_cn": status_cn, "level": level,
        "charge": bat_cap,
        "load": load,
        "runtime_text": fmt_runtime(runtime_s),
        "output_v": out_v,
        "output_hz": to_float(row.get("OutFreq")),
        "output_a": to_float(row.get("OutCur")),
        "input_v": to_float(row.get("InVolt")),
        "input_hz": to_float(row.get("InFreq")),
        "battery_v": to_float(row.get("BatVolt")),
        "sys_temp": to_float(row.get("SysTemp")),
        "nominal_w": rated, "power_w": power_w,
        "model": row.get("Model") or "CyberPower UPS",
        "mfr": "CyberPower",
        "driver": "PowerPanel Personal (local USB)",
        "source": "powerpanel",
    }


def read_ups():
    """统一入口：按配置选择数据源；主数据源失败时自动回退。"""
    if DATA_SOURCE == "powerpanel":
        data = read_ups_powerpanel()
        if data.get("ok"):
            return data
        # 回退到 NUT（若 NAS 仍在线）
        fb = read_ups_nut()
        if fb.get("ok"):
            fb["source"] = "nut-fallback"
            fb["fallback_reason"] = data.get("error")
        return fb
    return read_ups_nut()


def read_ups_nut():
    global UPS_NAME
    try:
        out = nut_request(["LIST VAR %s" % UPS_NAME])
    except Exception as e:
        return {"ok": False, "error": "连接 NAS 失败: %s" % e,
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    if "ERR" in out and "BEGIN LIST VAR" not in out:
        UPS_NAME = discover_ups_name()
        try:
            out = nut_request(["LIST VAR %s" % UPS_NAME])
        except Exception as e:
            return {"ok": False, "error": "重连失败: %s" % e,
                    "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    v = {}
    for line in out.splitlines():
        if not line.startswith("VAR "):
            continue
        parts = line.split(None, 3)
        if len(parts) >= 4:
            v[parts[2]] = parts[3].strip().strip('"')
    if not v:
        return {"ok": False, "error": "未读到 UPS 变量",
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    raw = v.get("ups.status", "UNKNOWN")
    status_cn, level = map_status(raw, to_int(v.get("battery.charge")))
    runtime_s = to_int(v.get("battery.runtime"))
    nominal = to_float(v.get("ups.realpower.nominal"))
    load = to_float(v.get("ups.load"))
    power_w = round(nominal * load / 100, 1) if nominal and load is not None else None
    return {
        "ok": True,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status_raw": raw, "status_cn": status_cn, "level": level,
        "charge": to_int(v.get("battery.charge")),
        "load": load,
        "runtime_text": fmt_runtime(runtime_s),
        "output_v": to_float(v.get("output.voltage")),
        "nominal_w": nominal, "power_w": power_w,
        "model": v.get("ups.model", ""), "mfr": v.get("ups.mfr", ""),
        "driver": v.get("driver.name", ""),
    }


def map_status(raw, charge=None):
    r = raw.upper()
    if "LB" in r:
        return "电池低电量", "critical"
    if "OB" in r:
        return "电池供电（市电中断）", "warning"
    if "OL" in r:
        if "CHRG" in r or (charge is not None and charge < 99):
            return "市电正常-充电中", "ok"
        return "市电正常", "ok"
    if "OFF" in r:
        return "UPS 已关闭", "critical"
    return "状态未知: " + raw, "unknown"


def to_int(x):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return None


def to_float(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def fmt_runtime(sec):
    if sec is None or sec < 0:
        return "--"
    h, rem = divmod(int(sec), 3600)
    m, s = divmod(rem, 60)
    return ("%d小时%02d分" % (h, m)) if h else ("%d分%02d秒" % (m, s))


# -------------------- 历史与事件 --------------------
def append_history(data):
    if not data.get("ok"):
        return
    rec = {k: data.get(k) for k in
           ("ts", "status_raw", "status_cn", "level", "charge", "load",
            "output_v", "power_w", "nominal_w")}
    with _history_lock:
        try:
            with open(HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) > MAX_HISTORY:
                with open(HISTORY_FILE, "w", encoding="utf-8") as f:
                    f.writelines(lines[-MAX_HISTORY:])
        except Exception as e:
            print("[history] 写入失败:", e)


def read_events(limit=8):
    """兜底事件源：从 history 的状态跳变推断。主事件源为 extras.events_detail。"""
    events = []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            rows = [json.loads(x) for x in f if x.strip()]
    except Exception:
        rows = []
    prev = None
    for r in rows:
        lvl = r.get("level")
        if prev is not None and lvl != prev and lvl in ("warning", "critical", "ok"):
            events.append({"ts": r["ts"], "level": lvl, "text": r["status_cn"]})
        prev = lvl
    events.sort(key=lambda x: x.get("ts") or "", reverse=True)
    return events[:limit]


def sampler_loop():
    global _latest, _latest_local_ts
    while True:
        data = read_ups()
        _latest = data
        _latest_local_ts = time.time()
        append_history(data)
        add_energy_sample(data)
        flush_current_hour()   # 完成的小时桶自动落盘，无需依赖页面访问
        get_extras()           # 附加信息按 60s 自动刷新，不依赖页面访问
        time.sleep(SAMPLE_INTERVAL)


# -------------------- 用电记录与统计 --------------------
def hour_key_of(ts):
    """ts: 'YYYY-MM-DD HH:MM:SS' -> 'YYYY-MM-DD HH:00'"""
    return ts[:13] + ":00" if ts and len(ts) >= 13 else ""


def add_energy_sample(data, ts_override=None):
    """把一次采样累加进当前小时桶（线程安全）。"""
    if not data.get("ok"):
        return
    hk = hour_key_of(ts_override or data.get("ts"))
    if not hk:
        return
    power = to_float(data.get("power_w"))
    if power is None:
        return
    is_ob = "OB" in str(data.get("status_raw", "")).upper()
    with _hour_lock:
        b = _hour_bucket.setdefault(hk, {"sum_w": 0.0, "cnt": 0, "ob": 0, "max": 0.0})
        b["sum_w"] += power
        b["cnt"] += 1
        b["max"] = max(b["max"], power)
        if is_ob:
            b["ob"] += 1


def flush_current_hour(force=False):
    """把已完成的小时桶持久化；当天首次写入时顺带清理过期数据。"""
    now_hour = datetime.now().strftime("%Y-%m-%d %H:00")
    with _hour_lock:
        keys = sorted(k for k in _hour_bucket if force or k < now_hour)
        if not keys:
            return
        lines = []
        for k in keys:
            b = _hour_bucket.pop(k)
            if b["cnt"] <= 0:
                continue
            lines.append(json.dumps({
                "hour": k,
                "avg_w": round(b["sum_w"] / b["cnt"], 2),
                "peak_w": round(b["max"], 2),
                "samples": b["cnt"],
                "ob_samples": b["ob"],
            }, ensure_ascii=False))
        if lines:
            try:
                with open(ENERGY_FILE, "a", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
            except Exception as e:
                print("[energy] 写入失败:", e)
    prune_energy()


def prune_energy():
    """仅保留最近 ENERGY_KEEP_DAYS 天的小时记录。"""
    cutoff = (datetime.now() - timedelta(days=ENERGY_KEEP_DAYS)).strftime("%Y-%m-%d")
    try:
        with open(ENERGY_FILE, "r", encoding="utf-8") as f:
            keep = []
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    hour = json.loads(line).get("hour", "")[:10]
                except Exception:
                    continue
                if hour >= cutoff:
                    keep.append(line)
        with open(ENERGY_FILE, "w", encoding="utf-8") as f:
            if keep:
                f.write("\n".join(keep) + "\n")
    except FileNotFoundError:
        pass
    except Exception as e:
        print("[energy] 清理失败:", e)


def backfill_energy_from_history():
    """首次运行时，用现有 history.jsonl 的采样回填小时桶。"""
    if os.path.exists(ENERGY_FILE) and os.path.getsize(ENERGY_FILE) > 0:
        return
    buckets = {}
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                hk = hour_key_of(r.get("ts"))
                power = to_float(r.get("power_w"))
                if not hk or power is None:
                    continue
                b = buckets.setdefault(hk, {"sum_w": 0.0, "cnt": 0, "ob": 0, "max": 0.0})
                b["sum_w"] += power
                b["cnt"] += 1
                b["max"] = max(b["max"], power)
                if "OB" in str(r.get("status_raw", "")).upper():
                    b["ob"] += 1
    except FileNotFoundError:
        return
    if not buckets:
        return
    try:
        with open(ENERGY_FILE, "w", encoding="utf-8") as f:
            for hk in sorted(buckets):
                b = buckets[hk]
                f.write(json.dumps({
                    "hour": hk,
                    "avg_w": round(b["sum_w"] / b["cnt"], 2),
                    "peak_w": round(b["max"], 2),
                    "samples": b["cnt"],
                    "ob_samples": b["ob"],
                }, ensure_ascii=False) + "\n")
        print("[energy] 已从 history 回填 %d 个小时记录" % len(buckets))
    except Exception as e:
        print("[energy] 回填失败:", e)


def load_energy_rows():
    flush_current_hour()
    rows = []
    try:
        with open(ENERGY_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line.strip())
                    if r.get("hour"):
                        rows.append(r)
                except Exception:
                    continue
    except FileNotFoundError:
        pass
    return rows


def energy_report(months=3):
    """按日 / 按月汇总近 N 个月用电量。电量 = 平均功率 × 采样时长。"""
    rows = load_energy_rows()
    daily = {}
    for r in rows:
        hk = r["hour"]                       # YYYY-MM-DD HH:00
        day = hk[:10]
        avg_w = float(r.get("avg_w") or 0)
        samples = int(r.get("samples") or 0)
        if samples <= 0:
            continue
        # 每小时理论采样数 = 3600/SAMPLE_INTERVAL，按实际样本比例折算时长
        hours = min(1.0, samples * SAMPLE_INTERVAL / 3600.0)
        kwh = avg_w * hours / 1000.0
        ob = int(r.get("ob_samples") or 0)
        d = daily.setdefault(day, {"date": day, "kwh": 0.0, "w_sum": 0.0,
                                   "hours": 0.0, "peak": 0.0, "ob": 0,
                                   "samples": 0})
        d["kwh"] += kwh
        d["w_sum"] += avg_w * hours
        d["hours"] += hours
        d["peak"] = max(d["peak"], float(r.get("peak_w") or 0))
        d["ob"] += ob
        d["samples"] += samples
    day_list = []
    for day in sorted(daily):
        d = daily[day]
        day_list.append({
            "date": day,
            "kwh": round(d["kwh"], 4),
            "avg_w": round(d["w_sum"] / d["hours"], 1) if d["hours"] else 0,
            "peak_w": round(d["peak"], 1),
            "ob_min": round(d["ob"] * SAMPLE_INTERVAL / 60.0, 1),
            "samples": d["samples"],
        })

    # 截止到今天的近 N 个月
    today = datetime.now().date()
    if months >= 12:
        start_y, start_m = today.year - (months // 12), today.month
    else:
        start_y, start_m = today.year, today.month - (months - 1)
        while start_m <= 0:
            start_m += 12
            start_y -= 1
    start_key = "%04d-%02d" % (start_y, start_m)

    recent_days = [d for d in day_list if d["date"][:7] >= start_key]

    monthly = {}
    for d in recent_days:
        mk = d["date"][:7]
        m = monthly.setdefault(mk, {"month": mk, "kwh": 0.0, "days": 0,
                                    "peak": 0.0, "ob_min": 0.0})
        m["kwh"] += d["kwh"]
        m["days"] += 1
        m["peak"] = max(m["peak"], d["peak_w"])
        m["ob_min"] += d["ob_min"]
    month_list = []
    for mk in sorted(monthly):
        m = monthly[mk]
        month_list.append({
            "month": mk,
            "kwh": round(m["kwh"], 3),
            "days": m["days"],
            "avg_daily_kwh": round(m["kwh"] / m["days"], 3) if m["days"] else 0,
            "peak_w": round(m["peak"], 1),
            "ob_min": round(m["ob_min"], 1),
        })

    total = sum(d["kwh"] for d in recent_days)
    active_days = len(recent_days)
    ob_minutes = sum(d["ob_min"] for d in recent_days)
    # 估算市电中断次数：按日 ob_min>0 计一次（近似）
    outages = sum(1 for d in recent_days if d["ob_min"] > 0)
    return {
        "ok": True,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "config": {"keep_days": ENERGY_KEEP_DAYS, "sample_interval_s": SAMPLE_INTERVAL,
                   "months": months},
        "summary": {
            "total_kwh": round(total, 3),
            "avg_daily_kwh": round(total / active_days, 3) if active_days else 0,
            "max_day_kwh": round(max((d["kwh"] for d in recent_days), default=0), 3),
            "active_days": active_days,
            "ob_minutes": round(ob_minutes, 1),
            "outages": outages,
            "first": recent_days[0]["date"] if recent_days else None,
            "last": recent_days[-1]["date"] if recent_days else None,
        },
        "daily": recent_days,
        "monthly": month_list,
    }


# -------------------- HTTP 服务 --------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "UPSMon/9.0"

    def log_message(self, fmt, *args):
        if "/api/" in self.path:
            return
        print("[http] %s %s from %s host=%s" %
              (self.command, self.path, client_ip(self), _host_of(self)))

    def _headers(self, extra=None):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for k, v in (extra or {}).items():
            self.send_header(k, v)

    def _send(self, code, body, ctype, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._headers(extra)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   "application/json; charset=utf-8", extra)

    def _authed(self):
        return check_session(get_cookie(self, COOKIE_NAME))

    def _file(self, path, ctype):
        try:
            with open(path, "r", encoding="utf-8") as f:
                self._send(200, f.read(), ctype)
        except Exception as e:
            self._send(500, "读取失败: %s" % e, "text/plain; charset=utf-8")

    def _host_guard(self):
        if host_allowed(self):
            return True
        print("[deny] host=%s from %s path=%s" % (_host_of(self), client_ip(self), self.path))
        self._send(403,
                   "403 Forbidden\r\nAccess denied: this service is only reachable via "
                   "%s:%d or from the local network." % (", ".join(sorted(ALLOWED_DOMAINS)) or "configured domain", HTTP_PORT),
                   "text/plain; charset=utf-8")
        return False

    def do_GET(self):
        global _latest, _latest_local_ts
        if not self._host_guard():
            return
        path = self.path.split("?")[0]

        if path == "/login":
            self._file(LOGIN_FILE, "text/html; charset=utf-8")
            return

        if path in ("/", "/index.html", "/full", "/full.html"):
            if not self._authed():
                self._file(LOGIN_FILE, "text/html; charset=utf-8")
            elif path in ("/full", "/full.html"):
                self._file(FULL_FILE, "text/html; charset=utf-8")
            else:
                self._file(INDEX_FILE, "text/html; charset=utf-8")
            return

        # 以下接口需鉴权
        if not self._authed():
            self._json(401, {"ok": False, "auth": False, "error": "未授权，请先登录"})
            return

        if path == "/api/status":
            payload = dict(_latest)
            payload["events"] = read_events()
            payload["extras"] = get_extras()
            payload["nut_server"] = nut_status()
            self._json(200, payload)
        elif path == "/api/refresh":
            _latest = read_ups()
            _latest_local_ts = time.time()
            append_history(_latest)
            add_energy_sample(_latest)
            payload = dict(_latest)
            payload["events"] = read_events()
            payload["extras"] = get_extras(force=True)
            payload["nut_server"] = nut_status()
            self._json(200, payload)
        elif path == "/api/energy":
            self._json(200, energy_report())
        elif path == "/api/logout":
            self._json(200, {"ok": True},
                       {COOKIE_NAME: "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" % COOKIE_NAME})
        else:
            self._send(404, "Not Found", "text/plain; charset=utf-8")

    def do_POST(self):
        if not self._host_guard():
            return
        path = self.path.split("?")[0]
        ip = client_ip(self)

        if path == "/api/login":
            locked, left = is_locked(ip)
            if locked:
                self._json(429, {"ok": False, "error": "尝试次数过多，请 %d 秒后再试" % left})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", "replace")
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {}
            token = str(data.get("token", ""))
            if hmac.compare_digest(token, ACCESS_TOKEN):
                note_success(ip)
                cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax" % (
                    COOKIE_NAME, make_session(), SESSION_DAYS * 86400)
                self._json(200, {"ok": True}, {"Set-Cookie": cookie})
            else:
                cnt, until = note_fail(ip)
                left = max(1, int(until - time.time())) if until > time.time() else 0
                self._json(401, {"ok": False,
                                 "error": ("密码错误，剩余 %d 次机会" % (MAX_FAILS - cnt)) if not left
                                          else ("密码错误，已锁定 %d 秒" % left)})
            return

        # 开关 Network UPS slave（NUT 只读服务端），必须登录且有合法 Host
        if path == "/api/nut":
            if not self._authed():
                self._json(401, {"ok": False, "auth": False, "error": "未授权，请先登录"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", "replace")
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {}
            if not isinstance(data.get("enabled"), bool):
                self._json(400, {"ok": False, "error": "参数 enabled 必须为布尔值"})
                return
            ok, msg = nut_set_enabled(data["enabled"])
            self._json(200 if ok else 500,
                       {"ok": ok, "message": msg, "nut_server": nut_status()})
            return

        self._send(404, "Not Found", "text/plain; charset=utf-8")


def main():
    global UPS_NAME, HTTP_PORT, _latest, _latest_local_ts
    no_browser = "--no-browser" in sys.argv
    # 支持 --port xxxx 覆盖端口（便于测试/切换，不改动配置文件）
    if "--port" in sys.argv:
        try:
            HTTP_PORT = int(sys.argv[sys.argv.index("--port") + 1])
        except (ValueError, IndexError):
            pass
    created = load_or_create_token()
    if not os.path.exists(NUT_STATE_FILE):
        nut_config_save(NUT_STATE_DEFAULT)
    UPS_NAME = discover_ups_name()
    backfill_energy_from_history()
    print("=" * 62)
    print(" UPS 监控服务 v18（极简界面 + 托盘常驻 + 鉴权 + 来源限制 + NUT 只读从属服务）")
    if DATA_SOURCE == "powerpanel":
        print(" 数据源 : 本机 CyberPower PowerPanel (USB)  [SQLite]")
        print(" UPS库  : %s" % POWERPANEL_DB)
    else:
        print(" 数据源 : NUT %s:%d  UPS=%s" % (NAS_HOST, NAS_PORT, UPS_NAME))
    print(" 本机   : http://127.0.0.1:%d" % HTTP_PORT)
    print(" 局域网 : http://<本机IP>:%d" % HTTP_PORT)
    if ALLOWED_DOMAINS:
        print(" 公网   : http://%s:%d  (仅白名单域名放行)" % (", ".join(sorted(ALLOWED_DOMAINS)), HTTP_PORT))
    else:
        print(" 公网   : 未配置域名白名单（仅本机与局域网可访问）")
    print(" 用电保留: 最近 %d 天，按日/按月统计" % ENERGY_KEEP_DAYS)
    if nut_config_load():
        ok, msg = nut_start()
        print(" NUT 从属 : 已启用（端口 %d，允许局域网 %s）%s" %
              (NUT_SERVER_PORT, ",".join(str(n) for n in NUT_ALLOWED_NETWORKS), "" if ok else " -> " + msg))
    else:
        print(" NUT 从属 : 未启用（在页面开关中开启，供局域网 NAS 访问）")
    if created:
        print(" * 首次运行，已生成访问密码 -> %s" % TOKEN_FILE)
    print(" * 访问密码文件: %s（可自行修改后重启）" % TOKEN_FILE)
    print("=" * 62)

    _latest = read_ups()
    _latest_local_ts = time.time()
    append_history(_latest)
    add_energy_sample(_latest)
    get_extras(force=True)     # 启动时预热附加信息
    threading.Thread(target=sampler_loop, daemon=True).start()

    if not no_browser:
        threading.Timer(1.0, lambda: webbrowser.open("http://127.0.0.1:%d" % HTTP_PORT)).start()

    srv = ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
        flush_current_hour(force=True)
        srv.shutdown()


if __name__ == "__main__":
    main()
