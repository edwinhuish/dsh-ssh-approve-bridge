#!/usr/bin/env python3
"""DSH 的 SSH 传输守护进程（**在沙箱之外**运行）。

职责只有两件：登记 + 裸 TCP 中继。**判权不在这里**——真正的闸门是
agent_proxy.py 里的签名请求过滤（见它的文档），这个进程只是把
「这次连接是谁发起的、要连哪里」登记给闸门，然后搬字节：

    沙箱 ssh ──ProxyCommand──► 本守护进程（数据通道 + 登记来源）
    沙箱 ssh ──agent socket──► agent_proxy.py（签名在这里过 DSH 审批）

流程：
  1. client.py 连进来，第一行 header：host \t port \t cmdline \t session_id
  2. SO_PEERCRED 拿到 client.py 的宿主 pid，/proc/<pid>/stat 的 PPid
     找到 ssh 的 pid——签名的是 ssh 自己，agent 侧看到的是它，所以
     登记键必须是 ssh 的 pid 而不是 client.py 的
  3. 把 {ssh_pid, host, port, command, sessionId} 登记给 agent_proxy；
     CREATE-only——登记不上（重复、registry 不在）就断连。与其让 ssh
     走到签名那一步才被拒，不如现在就死：没有登记的签名一定被拒
  4. 登记成功 → 无条件中继到目标。中继不判权：签名过不了闸，这条
     连接拿不到任何认证，只是一条没人能用的 TCP

日志行：REQ（连接进来）、REG（登记成功）、REG-FAIL（登记失败，断连）、
TRANSPORT（中继建立）。agent 侧的行带 AGENT-/SIGN- 前缀，见 agent_proxy.py。

环境变量：
  DSH_SSH_AUTH_SOCK     socket 路径（默认 ~/.dsh/ssh-authorize/authorize.sock）
  DSH_SSH_REGISTRY_SOCK agent_proxy 的登记 socket（默认 agent-registry.sock）
  DSH_SSH_AUTH_LOG      授权流水日志路径
"""
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path

HOME = Path.home()
SOCK = os.environ.get("DSH_SSH_AUTH_SOCK", str(HOME / ".dsh/ssh-authorize/authorize.sock"))
REGISTRY_SOCK = os.environ.get(
    "DSH_SSH_REGISTRY_SOCK",
                                str(HOME / ".dsh/ssh-authorize/reg/agent-registry.sock"))
LOG = os.environ.get("DSH_SSH_AUTH_LOG", str(HOME / ".dsh/ssh-authorize/authorize.log"))


def log(message):
    """每个请求都留痕：谁、什么时候、连哪里、登记给没给。"""
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
    except OSError:
        pass


def peer_pid(conn):
    """unix socket 对端的宿主 pid。拿不到就当不可信连接处理。"""
    try:
        cred = conn.getsockopt(socket.SOL_SOCKET, 17, 12)  # SO_PEERCRED
        pid, _, _ = struct.unpack("3i", cred)
        return pid if pid > 0 else None
    except (OSError, struct.error):
        return None


def parent_pid(pid):
    """/proc/<pid>/stat 的第 4 字段。comm 可能带空格，从最后一个 ')' 之后数。"""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            data = f.read()
        return int(data[data.rindex(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def register(ssh_pid, host, port, cmdline, session_id):
    """把这次连接登记给 agent_proxy 的签名闸门。成功才放行中继。"""
    request = json.dumps({
        "op": "register",
        "ssh_pid": ssh_pid,
        "host": host,
        "port": port,
        "command": cmdline,
        "sessionId": session_id,
    }, ensure_ascii=False)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(REGISTRY_SOCK)
            s.sendall((request + "\n").encode())
            reply = s.recv(4096)
    except OSError as e:
        log(f"REG-FAIL {host}:{port} registry 不可达 {e}")
        return False
    if not reply.startswith(b"ok"):
        log(f"REG-FAIL {host}:{port} registry 拒绝：{reply[:120]!r}")
        return False
    log(f"REG {host}:{port} ssh_pid={ssh_pid} session={session_id or '(无)'}")
    return True


def handle(conn):
    with conn:
        peer = peer_pid(conn)
        if peer is None:
            return
        ssh_pid = parent_pid(peer)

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
        log(f"REQ  {host}:{port} cmd={cmdline or '(交互式登录)'} "
            f"session={session_id or '(无)'} client_pid={peer}")

        if ssh_pid is None or not register(ssh_pid, host, port, cmdline, session_id):
            # 没登记成，就不给它一条能走到签名的连接。直接断，
            # ssh 会看到 "Connection closed"，比假横幅少一层误导。
            log(f"DENY {host}:{port} 登记失败（ssh_pid={ssh_pid}），断连")
            return

        # 建立到目标的裸 TCP 连接，再把字节原样中继。
        # 不在这里再套一层 ssh：那次认证是多余的，而且会以 edwin@host 的身份
        # 去连目标（GitHub 只认 git@），报 "Permission denied (publickey)"。
        # 真正的认证由沙箱里那个 ssh 完成，签名走 agent_proxy 的闸门。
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
    print(f"ssh-authorize 传输守护进程已启动：{SOCK}", flush=True)
    print(f"登记到签名闸门：{REGISTRY_SOCK}", flush=True)
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
