#!/usr/bin/env python3
"""SSH agent 签名闸门（**在沙箱之外**运行）。

沙箱里的 ssh 要用宿主 gpg-agent 里的密钥签名。我们把它的 agent socket 路径
（/run/user/1000/gnupg/S.gpg-agent.ssh）在 bubblewrap 里遮蔽成本代理的 socket
（见 profile 的 runnerCommand：gnupg-sock 目录 bind 进沙箱盖住同名路径），
于是**每一次私钥签名都必须先过这里**：

    沙箱 ssh ──SSH_AUTH_SOCK──► 本代理 ──签名过闸──► 真 gpg-agent

闸门逻辑（fail-closed）：
  1. SO_PEERCRED 找到签名发起进程（沙箱里的 ssh，宿主视角的 pid）
  2. 查登记表：daemon.py 在 ProxyCommand 连接建立时登记了
     {ssh_pid → host, port, command, sessionId}
  3. 有登记 → 连 approve.sock 发 DSH 审批卡（桌面 Web UI 与手机端 DSH-GO
     看到的是同一张卡），outcome == allowed 才把签名请求转给真 agent
  4. 没有登记 / 审批失败 / 没人应答 / 回答不是 allowed → 回 FAILURE

登记表没法从沙箱里污染：登记 socket（agent-registry.sock）被 runnerCommand
用空文件遮蔽，沙箱里的进程连不上它，只有沙箱外的 daemon.py 能写。直连
approve.sock 伪造审批卡是可能的（见 README 已知边界），但那张卡的 outcome
只回到伪造者手里，换不来任何签名——每张卡只对自己那次请求负责。

消息白名单：REQUEST_IDENTITIES(11) 透传，SIGN_REQUEST(13) 过闸，其余
（加钥、删钥、锁定、扩展）一律 FAILURE——agent 不是给人管理钥匙用的。
"""
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path

HOME = Path.home()
BASE = HOME / ".dsh/ssh-authorize"
PROXY_SOCK = BASE / "gnupg-sock/S.gpg-agent.ssh"
REGISTRY_SOCK = BASE / "reg/agent-registry.sock"
UPSTREAM_SOCK = "/run/user/1000/gnupg/S.gpg-agent.ssh"
APPROVE_SOCK = os.environ.get(
    "DSH_SSH_APPROVE_SOCK", str(BASE / "approve.sock"))
LOG = os.environ.get("DSH_SSH_AUTH_LOG", str(BASE / "authorize.log"))

# 登记条目多久过期、表最多留多少条。签名通常发生在登记后的几秒内，
# 10 分钟是给慢网络下的 kex 留的余量；512 条防进程长跑时无限膨胀。
REG_TTL = 600
REG_MAX = 512

SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH_AGENTC_SIGN_REQUEST = 13
SSH_AGENT_FAILURE = 5

reg_lock = threading.Lock()
log_lock = threading.Lock()
registrations = {}  # ssh_pid -> {"host", "port", "command", "sessionId", "ts"}


def log(message):
    """授权流水。agent 侧的行都带 AGENT- 前缀，与 daemon 的 REQ/REG 区分。"""
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
    except OSError:
        pass


# ---------- SSH agent 线格式：4 字节大端长度 + 载荷 ----------

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_msg(sock):
    head = recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n == 0 or n > 4 * 1024 * 1024:
        return None
    return recv_exact(sock, n)


def send_msg(sock, payload):
    sock.sendall(struct.pack(">I", len(payload)) + payload)


# ---------- 登记 ----------

def remember(ssh_pid, info):
    """CREATE-only：pid 已有登记就拒绝。

    为什么不覆盖：daemon 的登记永远先于第一次签名（ProxyCommand 在 ssh
    触碰 agent 之前就连进来了）。改成覆盖的话，注册表一旦被沙箱够到
    （将来 runnerCommand 改动、遮蔽失效），伪造登记就能挤掉真登记、
    把审批卡上的命令换成假话。拒绝覆盖让这类污染变成「登记不进去」，
    也就是只会把 ssh 拒掉，不会骗过人。
    """
    now = time.time()
    with reg_lock:
        for pid in [p for p, v in registrations.items() if now - v["ts"] > REG_TTL]:
            del registrations[pid]
        while len(registrations) >= REG_MAX:
            oldest = min(registrations, key=lambda p: registrations[p]["ts"])
            del registrations[oldest]
        if ssh_pid in registrations:
            return False
        registrations[ssh_pid] = {**info, "ts": now}
    return True


def lookup(pid):
    with reg_lock:
        info = registrations.get(pid)
        if info and time.time() - info["ts"] <= REG_TTL:
            return info
    return None


def handle_registry(conn):
    """daemon.py 的登记连接。一连接一请求，回 ok 或 err。"""
    try:
        # 只收同 uid 的连接（本机都是 edwin，这里挡的是别的系统账号）
        cred = conn.getsockopt(socket.SOL_SOCKET, 17, 12)  # SO_PEERCRED
        _, uid, _ = struct.unpack("3i", cred)
        if uid != os.getuid():
            return
        conn.settimeout(10)
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8", "replace"))
        if req.get("op") != "register":
            conn.sendall(b"err unknown-op\n")
            return
        ssh_pid = int(req["ssh_pid"])
        ok = remember(ssh_pid, {
            "host": str(req.get("host", "")),
            "port": str(req.get("port", "")),
            "command": str(req.get("command", "")),
            "sessionId": str(req.get("sessionId", "")),
        })
        if ok:
            log(f"REG pid={ssh_pid} host={req.get('host')} "
                f"session={req.get('sessionId') or '(无)'}")
            conn.sendall(b"ok\n")
        else:
            log(f"REG-DUP pid={ssh_pid} 已有登记，拒绝覆盖")
            conn.sendall(b"err exists\n")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        log(f"REG-BAD {type(e).__name__}: {e}")
        try:
            conn.sendall(b"err bad-request\n")
        except OSError:
            pass
    finally:
        conn.close()


# ---------- 审批（与 daemon 原来的 ask() 同协议） ----------

def ask(info):
    """把这次签名对应的请求交给 DSH 的授权桥，等 outcome。

    这里不弹窗：弹窗只出现在电脑上，手机端 DSH-GO 点不到。
    桥不可用、没人应答、回答不是 allowed——一律 False（fail-closed）。
    """
    request = json.dumps({
        "host": info["host"],
        "port": info["port"],
        "command": info["command"],
        "sessionId": info["sessionId"],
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
        log(f"APPROVE-FAIL {info['host']}:{info['port']} {e}")
        return False
    line = buffer.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    if not line:
        log(f"APPROVE-EMPTY {info['host']}:{info['port']}")
        return False
    try:
        reply = json.loads(line)
    except ValueError:
        log(f"APPROVE-BADJSON {info['host']}:{info['port']} {line[:120]}")
        return False
    allowed = reply.get("outcome") == "allowed"
    log(f"APPROVE {info['host']}:{info['port']} "
        f"session={info['sessionId'] or '(无)'} "
        f"-> {reply.get('approval', reply.get('outcome'))}")
    return allowed


# ---------- agent 客户端连接 ----------

def gate(conn, msg):
    """签名请求过闸。返回 True 表示放行（msg 要转给真 agent）。"""
    cred = conn.getsockopt(socket.SOL_SOCKET, 17, 12)  # SO_PEERCRED
    pid, _, _ = struct.unpack("3i", cred)
    info = lookup(pid)
    if info is None:
        # 没登记就敢来签名：要么绕过了 client.py（沙箱直连 agent socket），
        # 要么 daemon 侧登记失败。两者都不该拿到签名，直接拒，不出卡。
        log(f"SIGN-DENY pid={pid} 无登记")
        return False
    log(f"SIGN-ASK pid={pid} host={info['host']}:{info['port']} "
        f"command={info['command'] or '(交互式登录)'}")
    if not ask(info):
        log(f"SIGN-DENY pid={pid} 审批未通过")
        return False
    log(f"SIGN-ALLOW pid={pid}")
    return True


def handle_agent_client(conn):
    """一条 ssh → agent 连接：锁步转发（agent 协议一问一答）。"""
    try:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.connect(UPSTREAM_SOCK)
    except OSError as e:
        log(f"AGENT-UPSTREAM-FAIL {e}")
        conn.close()
        return
    try:
        while True:
            msg = read_msg(conn)
            if msg is None:
                break
            mtype = msg[0] if msg else -1
            if mtype == SSH_AGENTC_SIGN_REQUEST:
                if not gate(conn, msg):
                    send_msg(conn, bytes([SSH_AGENT_FAILURE]))
                    continue  # 保持连接：ssh 可能改试其他认证方式
                send_msg(upstream, msg)
                reply = read_msg(upstream)
                if reply is None:
                    break
                send_msg(conn, reply)
            elif mtype == SSH_AGENTC_REQUEST_IDENTITIES:
                send_msg(upstream, msg)
                reply = read_msg(upstream)
                if reply is None:
                    break
                send_msg(conn, reply)
            else:
                log(f"AGENT-OP-DENY type={mtype}")
                send_msg(conn, bytes([SSH_AGENT_FAILURE]))
    except OSError as e:
        log(f"AGENT-CONN-ERR {type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except OSError:
            pass
        try:
            upstream.close()
        except OSError:
            pass


def listen_at(path):
    if os.path.lexists(path):
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    os.chmod(str(path), 0o600)
    sock.listen(64)
    return sock


def main():
    PROXY_SOCK.parent.mkdir(parents=True, exist_ok=True)
    REGISTRY_SOCK.parent.mkdir(parents=True, exist_ok=True)
    agent_sock = listen_at(PROXY_SOCK)
    registry_sock = listen_at(REGISTRY_SOCK)
    log(f"AGENT-START proxy={PROXY_SOCK} registry={REGISTRY_SOCK} "
        f"upstream={UPSTREAM_SOCK}")
    print(f"agent-proxy 已启动：{PROXY_SOCK}（签名闸门）", flush=True)
    threads = [
        threading.Thread(target=_accept_loop, args=(agent_sock,
                                                   handle_agent_client), daemon=True),
        threading.Thread(target=_accept_loop, args=(registry_sock,
                                                   handle_registry), daemon=True),
    ]
    for t in threads:
        t.start()
    threads[0].join()


def _accept_loop(sock, handler):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            continue
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
