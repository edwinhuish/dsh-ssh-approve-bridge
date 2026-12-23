#!/usr/bin/env python3
"""DSH 的 SSH 授权代理（**在沙箱之外**运行）。

AI 在 DSH 沙箱里执行 ssh / git 时，会经由 ssh 的 `-o ProxyCommand` 连到这个守护进程：

    沙箱 ssh/git ──ProxyCommand──► unix socket ──► 本守护进程
                                                        ├─ 把请求转给 DSH 的授权桥
                                                        │  （~/.dsh/profiles/desktop/plugins/
                                                        │    ssh-approve-bridge），由它发起一条
                                                        │    DSH approval 请求
                                                        ├─ 桌面 Web UI 与手机端 DSH-GO 都能回答
                                                        ├─ 允许 → 用**裸 TCP 中继**到目标
                                                        └─ 拒绝 → 立刻回一个假的 SSH 横幅，连接失败

为什么走 DSH 的审批通道：手机端 DSH-GO 通过 DS Harness Remote 连接，只能看见 DSH 自己的
`approval/request` waterfall。守护进程自己弹的窗在电脑上，手机点不到——所以这里**不弹窗**，
一律转成 DSH 审批；没人应答就拒绝（fail-closed）。

环境变量：
  DSH_SSH_AUTH_SOCK       socket 路径（默认 ~/.dsh/ssh-authorize/authorize.sock）
  DSH_SSH_APPROVE_SOCK    DSH 授权桥的 socket（默认 ~/.dsh/ssh-authorize/approve.sock）
  DSH_SSH_AUTH_ALLOWED    允许的原始命令片段，逗号分隔（默认只放行 git 的两个传输子命令）
  DSH_SSH_AUTH_LOG        授权流水日志路径
"""
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

HOME = Path.home()
SOCK = os.environ.get("DSH_SSH_AUTH_SOCK", str(HOME / ".dsh/ssh-authorize/authorize.sock"))
APPROVE_SOCK = os.environ.get("DSH_SSH_APPROVE_SOCK",
                              str(HOME / ".dsh/ssh-authorize/approve.sock"))
ALLOWED = [s.strip() for s in os.environ.get(
    "DSH_SSH_AUTH_ALLOWED", "git-upload-pack,git-receive-pack").split(",") if s.strip()]
LOG = os.environ.get("DSH_SSH_AUTH_LOG", str(HOME / ".dsh/ssh-authorize/authorize.log"))


def log(message):
    """每个请求都留痕：谁、什么时候、连哪里、批没批。"""
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
    except OSError:
        pass


def ask(host, port, cmdline, session_id):
    """把请求交给 DSH 的授权桥，等它把审批结果转回来。

    返回 True 表示允许这一次。授权桥不可用、没人应答、结果不是「允许」——一律拒绝。

    这里**不弹窗**：弹窗只会在电脑上出现，手机端看不到，等于把手机用户锁在门外。
    """
    request = json.dumps({
        "host": host,
        "port": port,
        "command": cmdline,
        "sessionId": session_id,
    }, ensure_ascii=False)

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(300)
            s.connect(APPROVE_SOCK)
            s.sendall((request + "\n").encode())
            buffer = b""
            while b"\n" not in buffer:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buffer += chunk
    except OSError as e:
        log(f"APPROVE-FAIL {host}:{port} {e}")
        return False

    line = buffer.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    if not line:
        log(f"APPROVE-EMPTY {host}:{port}")
        return False
    try:
        reply = json.loads(line)
    except ValueError:
        log(f"APPROVE-BADJSON {host}:{port} {line[:120]}")
        return False

    allowed = reply.get("outcome") == "allowed"
    log(f"APPROVE {host}:{port} session={session_id or '(无)'} "
        f"-> {reply.get('approval', reply.get('outcome'))}")
    return allowed


def handle(conn):
    with conn:
        # 第一行：host \t port \t 原始命令 \t DSH 会话 id
        header = b""
        try:
            conn.settimeout(30)
            while b"\n" not in header:
                chunk = conn.recv(1)
                if not chunk:
                    return
                header += chunk
        except OSError:
            return
        parts = header.decode("utf-8", "replace").rstrip("\n").split("\t", 3)
        if len(parts) < 3:
            return
        host, port, cmdline = parts[0], parts[1], parts[2]
        session_id = parts[3] if len(parts) > 3 else ""

        by_list = (not ALLOWED) or any(a in cmdline for a in ALLOWED)
        log(f"REQ  {host}:{port} cmd={cmdline or '(交互式登录)'} "
            f"session={session_id or '(无)'} 白名单={by_list}")
        allowed = ask(host, port, cmdline, session_id) if by_list else False
        log(f"{'ALLOW' if allowed else 'DENY '} {host}:{port} cmd={cmdline or '(交互式登录)'}")
        if not allowed:
            try:
                conn.sendall(b"SSH-2.0-DSH-authorization-denied\r\n")
            except OSError:
                pass
            return

        # 建立到目标的裸 TCP 连接，再把字节原样中继。
        # 不在这里再套一层 ssh：那次认证是多余的，而且会以 edwin@host 的身份
        # 去连目标（GitHub 只认 git@），报 "Permission denied (publickey)"。
        # 真正的认证由沙箱里那个 ssh 用 gpg-agent 的密钥完成。
        try:
            upstream = socket.create_connection((host, int(port)), timeout=30)
        except (OSError, ValueError) as e:
            log(f"TRANSPORT-FAIL {host}:{port} {e}")
            try:
                conn.sendall(b"SSH-2.0-DSH-transport-failed\r\n")
            except OSError:
                pass
            return
        log(f"TRANSPORT {host}:{port} 已建立")

        def client_to_target():
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    upstream.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    upstream.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def target_to_client():
            try:
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass

        t = threading.Thread(target=client_to_target, daemon=True)
        t.start()
        target_to_client()
        t.join(timeout=5)
        try:
            upstream.close()
        except OSError:
            pass


def main():
    Path(SOCK).parent.mkdir(parents=True, exist_ok=True)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK)
    os.chmod(SOCK, 0o600)
    srv.listen(16)
    print(f"ssh-authorize 守护进程已启动：{SOCK}", flush=True)
    print(f"放行的原始命令：{ALLOWED or '（全部）'}", flush=True)
    print(f"DSH 授权桥：{APPROVE_SOCK}", flush=True)
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
