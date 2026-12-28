# -*- coding: utf-8 -*-
"""启动前清理占用 43989 的旧监控进程（仅限本目录下的 python ups_monitor）。"""
import ctypes
import os
import subprocess

PORT = 43989
PROCESS_TERMINATE = 0x0001


def find_pids_on_port(port):
    """用 netstat 找出监听指定端口的 PID。"""
    pids = set()
    try:
        out = subprocess.check_output(["netstat", "-ano"], shell=True,
                                      stderr=subprocess.STDOUT).decode("utf-8", "replace")
        for line in out.splitlines():
            if ":%d " % port in line and "LISTENING" in line.upper():
                parts = line.split()
                if parts and parts[-1].isdigit():
                    pids.add(int(parts[-1]))
    except Exception:
        pass
    return pids


def kill(pid):
    kernel32 = ctypes.windll.kernel32
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if h:
        try:
            kernel32.TerminateProcess(h, 0)
            return True
        finally:
            kernel32.CloseHandle(h)
    return False


def main():
    my_pid = os.getpid()
    pids = find_pids_on_port(PORT)
    killed = 0
    for pid in pids:
        if pid == my_pid:
            continue
        if kill(pid):
            print("[prestart] 已清理旧进程 PID=%d (端口 %d)" % (pid, PORT))
            killed += 1
    if killed:
        import time
        time.sleep(0.6)
    if not pids:
        print("[prestart] 端口 %d 空闲，可直接启动。" % PORT)


if __name__ == "__main__":
    main()
