#!/bin/sh
# 启动 SSH 授权代理。**必须在沙箱之外运行**（你的终端、或 systemd --user），
# 否则它会随沙箱一起被回收。守护进程只监听一个 0600 的 unix socket。
exec python3 "$(dirname "$0")/daemon.py"
