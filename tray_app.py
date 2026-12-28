# -*- coding: utf-8 -*-
"""UPS 监控托盘常驻程序（零第三方依赖，Win32 Shell_NotifyIcon）。

职责：
  1. 无控制台启动本机监控服务，并在任务栏托盘显示状态图标；
  2. 左键单击唤起极简监控面板，右键菜单提供「打开面板 / 详细分析 / 退出」；
  3. 退出时停止本机监控服务并移除托盘图标。
"""
import ctypes
from ctypes import wintypes
import http.cookiejar
import json
import os
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "tray_app.log")
PORT = 43989
BASE_URL = "http://127.0.0.1:%d" % PORT
TOKEN_FILE = os.path.join(BASE_DIR, "access_token.txt")
ICON_OK = os.path.join(BASE_DIR, "ups_tray.ico")
ICON_ALERT = os.path.join(BASE_DIR, "ups_tray_alert.ico")

WM_USER = 0x0400
WM_TRAY = WM_USER + 20
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002
WM_NULL = 0x0000
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
NIM_ADD = 0x0000
NIM_MODIFY = 0x0001
NIM_DELETE = 0x0002
NIF_MESSAGE = 0x0001
NIF_ICON = 0x0002
NIF_TIP = 0x0004
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
CREATE_NO_WINDOW = 0x08000000
ERROR_ALREADY_EXISTS = 183
MII_OPEN = 1001
MII_FULL = 1002
MII_EXIT = 1003

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)


def log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT), ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON), ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH), ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR), ("hIconSm", wintypes.HICON),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_ubyte * 16), ("hBalloonIcon", wintypes.HICON),
    ]


user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
user32.RegisterClassExW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [
    wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
]
user32.CreateWindowExW.restype = wintypes.HWND
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                  wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR,
                              wintypes.UINT, ctypes.c_int, ctypes.c_int,
                              wintypes.UINT]
user32.LoadImageW.restype = wintypes.HANDLE
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.DestroyIcon.restype = wintypes.BOOL
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                               wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = wintypes.BOOL
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                wintypes.WPARAM, wintypes.LPARAM]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.CreatePopupMenu.argtypes = []
user32.CreatePopupMenu.restype = wintypes.HMENU
user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT,
                               ctypes.c_size_t, wintypes.LPCWSTR]
user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  wintypes.HWND, wintypes.LPVOID]
user32.TrackPopupMenu.restype = wintypes.BOOL
user32.DestroyMenu.argtypes = [wintypes.HMENU]
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wintypes.BOOL
kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def make_icon(path, rgb):
    """生成 32x32 32bpp ICO 图标：电池外框 + 内部填充色 + 白色闪电。"""
    w = h = 32
    pixels = [[(0, 0, 0, 0) for _ in range(w)] for _ in range(h)]
    border = (235, 235, 235, 255)
    fill = (rgb[0], rgb[1], rgb[2], 255)

    def in_round(x, y, x0, y0, x1, y1, r):
        if not (x0 <= x <= x1 and y0 <= y <= y1):
            return False
        cx = min(max(x, x0 + r), x1 - r)
        cy = min(max(y, y0 + r), y1 - r)
        return (x - cx) ** 2 + (y - cy) ** 2 <= r * r

    for y in range(h):
        for x in range(w):
            if in_round(x, y, 3, 8, 28, 27, 3):
                pixels[y][x] = border if (x < 5 or x > 26 or y < 10 or y > 25) else fill
            if 12 <= x <= 19 and 5 <= y <= 8:
                pixels[y][x] = border
            # 白色闪电：两段斜带近似
            if 17 <= y <= 24:
                mid = 15 - (y - 17)
                if mid - 1 <= x <= mid + 2:
                    pixels[y][x] = (255, 255, 255, 255)
            if 11 <= y <= 17:
                mid = 19 - (y - 11)
                if mid - 1 <= x <= mid + 2:
                    pixels[y][x] = (255, 255, 255, 255)

    # ICO 的 XOR 位图自下而上存储，通道顺序 BGRA
    xor = bytearray()
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r, g, b, a = pixels[y][x]
            xor += bytes((b, g, r, a))
    and_mask = bytes(4 * h)
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0,
                         len(xor) + len(and_mask), 0, 0, 0, 0)
    entry = struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32,
                        len(header) + len(xor) + len(and_mask), 22)
    ico = struct.pack("<HHH", 0, 1, 1) + entry + header + bytes(xor) + and_mask
    with open(path, "wb") as f:
        f.write(ico)


def pick_python():
    """使用当前解释器对应的 python.exe，确保与 Windows 防火墙放行规则一致。"""
    exe = sys.executable.lower()
    if exe.endswith("pythonw.exe"):
        return exe[:-len("pythonw.exe")] + "python.exe"
    return sys.executable


def port_listening(port):
    try:
        out = subprocess.check_output(["netstat", "-ano"], shell=True,
                                      stderr=subprocess.STDOUT).decode("utf-8", "replace")
        for line in out.splitlines():
            if ":%d " % port in line and "LISTENING" in line.upper():
                return True
    except Exception:
        pass
    return False


def stop_service():
    """停止本机 43989 监听进程（仅本服务），失败时重试一次。"""
    py = pick_python()
    for attempt in (1, 2):
        try:
            r = subprocess.run([py, os.path.join(BASE_DIR, "prestart.py")],
                               cwd=BASE_DIR, creationflags=CREATE_NO_WINDOW,
                               stdin=subprocess.DEVNULL, timeout=15,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out = r.stdout.decode("utf-8", "replace").strip()
            if "\ufffd" in out:
                out = r.stdout.decode("gbk", "replace").strip()
            log("stop_service attempt=%d rc=%s out=%s err=%s" % (
                attempt, r.returncode, out,
                r.stderr.decode("utf-8", "replace").strip()))
            if r.returncode == 0 and not port_listening(PORT):
                return
        except Exception as e:
            log("stop_service attempt=%d error: %s" % (attempt, e))
        time.sleep(0.5)


def start_service():
    if port_listening(PORT):
        log("service already listening on %d" % PORT)
        return
    py = pick_python()
    try:
        subprocess.run([py, os.path.join(BASE_DIR, "prestart.py")],
                       cwd=BASE_DIR, creationflags=CREATE_NO_WINDOW,
                       stdin=subprocess.DEVNULL, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        log("prestart error: %s" % e)
    subprocess.Popen([py, os.path.join(BASE_DIR, "ups_monitor.py"), "--no-browser"],
                     cwd=BASE_DIR, creationflags=CREATE_NO_WINDOW,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log("service started via %s" % py)


def open_panel(full=False):
    url = BASE_URL + ("/full" if full else "/")
    try:
        webbrowser.open(url)
    except Exception as e:
        log("open browser error: %s" % e)


class TrayApp:
    def __init__(self):
        self.hwnd = None
        self.hicon_ok = None
        self.hicon_alert = None
        self.nid = NOTIFYICONDATAW()
        self.token = ""
        self.cookiejar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookiejar))
        self.logged_in = False
        self.stop_flag = False
        self.first_status = True
        if not os.path.exists(ICON_OK):
            make_icon(ICON_OK, (16, 185, 129))
        if not os.path.exists(ICON_ALERT):
            make_icon(ICON_ALERT, (239, 68, 68))
        try:
            with open(TOKEN_FILE, "r", encoding="utf-8") as f:
                self.token = f.read().strip()
        except Exception:
            pass

    def _tip(self, text):
        self.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        self.nid.szTip = text[:127]
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def _set_icon(self, alert):
        self.nid.hIcon = self.hicon_alert if alert else self.hicon_ok
        self.nid.uFlags = NIF_ICON
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def poll_status(self):
        """定时读取本机状态，更新托盘提示与图标；失败不影响常驻。"""
        while not self.stop_flag:
            try:
                if not self.logged_in:
                    req = urllib.request.Request(
                        BASE_URL + "/api/login",
                        data=json.dumps({"token": self.token}).encode("utf-8"),
                        headers={"Content-Type": "application/json"})
                    self.opener.open(req, timeout=3).read()
                    self.logged_in = True
                d = json.loads(self.opener.open(
                    BASE_URL + "/api/status", timeout=3).read().decode("utf-8"))
                nas = (d.get("nut_server") or {}).get("nas_count", 0)
                level = d.get("level", "unknown")
                txt = "%s · 电量 %s%% · NAS %d 台" % (
                    d.get("status_cn", "--"), d.get("charge", "--"), nas)
                self._set_icon(level in ("warning", "critical"))
                self._tip(txt)
                if self.first_status:
                    log("tray status: " + txt)
                    self.first_status = False
            except Exception:
                self.logged_in = False
                try:
                    self._set_icon(True)
                    self._tip("UPS 监控服务未运行 · 点击打开")
                except Exception:
                    pass
            for _ in range(10):
                if self.stop_flag:
                    return
                time.sleep(1)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY:
            ev = lparam & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                open_panel(False)
            elif ev == WM_RBUTTONUP:
                pt = wintypes.POINT()
                user32.GetCursorPos(ctypes.byref(pt))
                menu = user32.CreatePopupMenu()
                user32.AppendMenuW(menu, 0x0000, MII_OPEN, "打开监控面板")
                user32.AppendMenuW(menu, 0x0000, MII_FULL, "详细用电分析")
                user32.AppendMenuW(menu, 0x0800, 0, None)
                user32.AppendMenuW(menu, 0x0000, MII_EXIT, "退出并停止服务")
                user32.SetForegroundWindow(hwnd)
                cmd = user32.TrackPopupMenu(
                    menu, 0x0100, pt.x, pt.y, 0, hwnd, None)
                user32.DestroyMenu(menu)
                user32.PostMessageW(hwnd, WM_NULL, 0, 0)
                if cmd:
                    self._menu_action(cmd)
            return 0
        if msg == WM_COMMAND:
            self._menu_action(wparam & 0xFFFF)
            return 0
        if msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _menu_action(self, cmd):
        if cmd == MII_OPEN:
            open_panel(False)
        elif cmd == MII_FULL:
            open_panel(True)
        elif cmd == MII_EXIT:
            self.stop_flag = True
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
            stop_service()
            user32.PostMessageW(self.hwnd, WM_DESTROY, 0, 0)

    def run(self):
        hmutex = kernel32.CreateMutexW(None, False, "Local\\UPSMonitorTray_v16")
        if not hmutex or ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            log("another tray instance is running")
            return

        start_service()
        hinst = kernel32.GetModuleHandleW(None)
        wndproc = WNDPROC(self._wndproc)
        cls = WNDCLASSEXW()
        cls.cbSize = ctypes.sizeof(WNDCLASSEXW)
        cls.lpfnWndProc = wndproc
        cls.hInstance = hinst
        cls.lpszClassName = "UPSMonitorTrayClass_v16"
        user32.RegisterClassExW(ctypes.byref(cls))
        self.hwnd = user32.CreateWindowExW(
            0, cls.lpszClassName, "UPS Monitor Tray", 0, 0, 0, 0, 0,
            wintypes.HWND(-3), None, hinst, None)
        if not self.hwnd:
            log("create message window failed: %d" % ctypes.get_last_error())
            return

        self.hicon_ok = user32.LoadImageW(None, ICON_OK, IMAGE_ICON, 32, 32,
                                          LR_LOADFROMFILE)
        self.hicon_alert = user32.LoadImageW(None, ICON_ALERT, IMAGE_ICON, 32, 32,
                                             LR_LOADFROMFILE)
        self.nid = NOTIFYICONDATAW()
        self.nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        self.nid.hWnd = self.hwnd
        self.nid.uID = 1
        self.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        self.nid.uCallbackMessage = WM_TRAY
        self.nid.hIcon = self.hicon_ok
        self.nid.szTip = "UPS 监控启动中…"
        ok = shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self.nid))
        log("tray icon added=%s hwnd=%s" % (bool(ok), self.hwnd))

        threading.Thread(target=self.poll_status, daemon=True).start()
        open_panel(False)

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
        if self.hicon_ok:
            user32.DestroyIcon(self.hicon_ok)
        if self.hicon_alert:
            user32.DestroyIcon(self.hicon_alert)
        kernel32.CloseHandle(hmutex)
        log("tray exited")


if __name__ == "__main__":
    try:
        TrayApp().run()
    except Exception:
        log("FATAL\n" + traceback.format_exc())
