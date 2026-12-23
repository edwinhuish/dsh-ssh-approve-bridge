#!/bin/sh
# 启动 SSH 授权栈。**必须在沙箱之外运行**（systemd --user 或你的终端），
# 否则它会随沙箱一起被回收。
#
# 两个进程，由同一个 cgroup 托管（systemd 停服务时一并回收）：
#   agent_proxy.py  签名闸门——沙箱里的 agent socket 是它；每次私钥签名
#                   过 DSH 审批，allowed 才转给真 gpg-agent
#   daemon.py       传输中继——ProxyCommand 的 TCP 通道 + 向闸门登记
#
# 先起闸门再起中继：中继只在登记成功后才放行连接，而登记需要闸门的
# registry socket 已经就绪。等不到 socket 也照样起中继——没有闸门，
# 签名一律失败（fail-closed），只是错误信息更难懂一点。
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

mkdir -p "$BASE/gnupg-sock" "$BASE/reg" "$BASE/mask"
# reg/ 是登记 socket 的目录：runnerCommand 对它挂 tmpfs，沙箱里看到的是
# 一个空目录——登记表从沙箱里碰不到（ns_last_pid 全局可读，pid 可预测，
# socket 暴露给沙箱的话，攻击者能抢在 daemon 之前登记假信息污染审批卡）。
[ -f "$BASE/mask/empty" ] || : > "$BASE/mask/empty"
chmod 700 "$BASE/gnupg-sock"

python3 "$BASE/agent_proxy.py" &

i=0
while [ "$i" -lt 50 ]; do
  if [ -S "$BASE/gnupg-sock/S.gpg-agent.ssh" ] && [ -S "$BASE/reg/agent-registry.sock" ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
if [ ! -S "$BASE/gnupg-sock/S.gpg-agent.ssh" ]; then
  echo "ssh-authorize: agent_proxy 的 socket 未就绪（签名将全部被拒）" >&2
fi

exec python3 "$BASE/daemon.py"
