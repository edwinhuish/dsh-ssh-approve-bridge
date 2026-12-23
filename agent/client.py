#!/usr/bin/env python3
"""ssh 的 ProxyCommand 客户端（沙箱内使用）。

把目标主机、远端命令与**发起这次调用的 DSH 会话 id**告诉授权守护进程，
然后把 stdin/stdout 原样转发：代理两端说的就是 SSH 协议本身，中间不做任何解释。

会话 id 是必需的：授权请求要变成一条 DSH 审批，手机端 DSH-GO 才认得出是哪个会话在等授权。
它来自 DSH 每次 shell 调用注入的受管环境变量 DSH_SESSION_ID（dsh-shell-env），
ssh 包装继承得到。

用裸文件描述符收发（os.read/os.write）：Python 的缓冲对象在解释器收尾时会因为
守护线程还在读它而抛 "could not acquire lock for <_io.BufferedReader>"，
那种栈噪声会盖掉真正的授权结果。
"""
import os
import socket
import sys
import threading
from pathlib import Path

host = sys.argv[1] if len(sys.argv) > 1 else ""
port = sys.argv[2] if len(sys.argv) > 2 else "22"
# SSH_ORIGINAL_COMMAND 只有服务端才有；客户端这边由 ssh 包装从 argv 里取到
cmdline = (os.environ.get("DSH_SSH_REMOTE_COMMAND")
           or os.environ.get("SSH_ORIGINAL_COMMAND", ""))
# 发起这次调用的 DSH 会话：授权请求要挂在它下面，手机端才知道是谁在等。
session_id = os.environ.get("DSH_SESSION_ID", "")
sock_path = os.environ.get("DSH_SSH_AUTH_SOCK",
                            str(Path.home() / ".dsh/ssh-authorize/authorize.sock"))

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sock_path)
except OSError as e:
    os.write(2, (f"ssh-authorize: 连不上授权守护进程 {sock_path}（{e}）；"
                 f"请在沙箱外启动 ~/.dsh/ssh-authorize/start.sh\n").encode())
    os._exit(255)
s.sendall(f"{host}\t{port}\t{cmdline}\t{session_id}\n".encode())


def pump():
    """stdin -> 守护进程。被拒绝时对端会先断开，这里安静退出即可。"""
    try:
        while True:
            data = os.read(0, 65536)
            if not data:
                break
            s.sendall(data)
    except OSError:
        pass
    finally:
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass


threading.Thread(target=pump, daemon=True).start()
try:
    while True:
        data = s.recv(65536)
        if not data:
            break
        os.write(1, data)
except OSError:
    pass
os._exit(0)
