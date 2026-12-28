# -*- coding: utf-8 -*-
"""无控制台分离启动托盘程序，start 命令受限时仍可正常工作。"""
import os
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PYW = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
if not os.path.exists(PYW):
    PYW = sys.executable

subprocess.Popen(
    [PYW, os.path.join(BASE_DIR, "tray_app.py")],
    cwd=BASE_DIR,
    creationflags=0x00000008,  # DETACHED_PROCESS
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    close_fds=True,
)
