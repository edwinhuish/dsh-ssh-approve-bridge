#!/bin/sh
# 把 SSH 授权代理装到 ~/.dsh/ssh-authorize，并注册 systemd --user 单元。
#
# 必须在**沙箱之外**执行（宿主终端或普通 shell）：
#   sh scripts/install.sh
#
# 装完还要让 DSH 加载插件（见 README 的「安装插件」一节）。
set -eu

HOME_DIR="${HOME:?需要 HOME}"
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="${HOME_DIR}/.dsh/ssh-authorize"

mkdir -p "${DEST}/bin" "${DEST}/ssh" "${DEST}/gnupg-sock" "${DEST}/reg" "${DEST}/mask"
install -m 700 "${SRC}/agent/agent_proxy.py" "${DEST}/agent_proxy.py"
install -m 700 "${SRC}/agent/daemon.py" "${DEST}/daemon.py"
install -m 700 "${SRC}/agent/client.py" "${DEST}/client.py"
install -m 700 "${SRC}/agent/start.sh" "${DEST}/start.sh"
install -m 700 "${SRC}/agent/bin/ssh" "${DEST}/bin/ssh"
install -m 600 "${SRC}/agent/ssh/agent-only.config" "${DEST}/ssh/agent-only.config"
# 遮蔽 bind 的源：空文件与目录必须先存在，runnerCommand 才能引用它们
: > "${DEST}/mask/empty"
chmod 700 "${DEST}/gnupg-sock"

mkdir -p "${HOME_DIR}/.config/systemd/user"
install -m 644 "${SRC}/systemd/ssh-authorize.service" \
  "${HOME_DIR}/.config/systemd/user/ssh-authorize.service"

systemctl --user daemon-reload
systemctl --user enable --now ssh-authorize.service
systemctl --user status ssh-authorize.service --no-pager | head -5
