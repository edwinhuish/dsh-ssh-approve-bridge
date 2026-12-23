# dsh-ssh-approve-bridge

把「AI 在沙箱里执行 ssh / git」这件事的授权请求，变成一条**DSH 自己的审批**——
桌面 Web UI 与手机端 DSH-GO 看到的是同一张卡，谁在都能回答。

## 为什么不是弹窗

DSH 的 bash 工具跑在 bubblewrap 沙箱里。沙箱里的 `ssh` / `git push` 会经由 ssh 的
`ProxyCommand` 连到一个**沙箱之外**的授权代理（`agent/daemon.py`）。

这个代理最初自己弹窗（zenity）。问题是：手机端 DSH-GO 是通过 **DS Harness Remote**
连上来的，它只能看见 DSH 自己的 `approval/request` waterfall，代理弹的窗在电脑上，
手机点不到——等于把手机用户锁在门外。

所以改成：代理把请求送到本插件，插件用 `ctx.approval.request` 发一条 DSH 审批。
桌面端与手机端认同一条通道，两端行为一致，也不需要维护两套审批界面。

## 组成

| 位置 | 角色 | 说明 |
|---|---|---|
| `lib/index.js` | DSH Host 插件 | 监听 unix socket，把一行 JSON 请求翻译成一条 DSH 审批 |
| `agent/daemon.py` | 沙箱外授权代理 | 收代理请求 → 向插件问 → 按应答决定放行或拒绝 → 放行时裸 TCP 中继 |
| `agent/client.py` | 沙箱内 ProxyCommand | 把目标、远端命令、DSH 会话 id 报给代理，转发字节 |
| `agent/bin/ssh` | 沙箱内 PATH 首位 | ssh 包装：从 argv 认 `git-upload-pack` / `git-receive-pack`，改走代理 |
| `agent/ssh/agent-only.config` | 沙箱内 ssh 配置 | 身份只从 gpg-agent 取，不读磁盘私钥 |
| `systemd/ssh-authorize.service` | systemd --user 单元 | 托管授权代理 |

## 安装

### 1. 授权代理（沙箱外执行）

```bash
sh install.sh
```

装到 `~/.dsh/ssh-authorize/`，并注册 `ssh-authorize.service`（`systemctl --user enable --now`）。

### 2. DSH 插件

把本仓库加进 profile 的依赖，再让 profile 插入这一行插件：

```bash
# profile 目录的 package.json
"dsh-ssh-approve-bridge": "github:edwinhuish/dsh-ssh-approve-bridge"
```

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- insert:
    - id: ssh-approve-bridge
      name: dsh-ssh-approve-bridge
```

装完重启 DSH 宿主（或等 profile 热重载生效）。插件起来后
`~/.dsh/ssh-authorize/approve.sock` 会出现——它是「桥已就位」的信号。

## 协议

代理 → 插件（unix socket，一行 JSON）：

```json
{"host": "github.com", "port": "22", "command": "git-receive-pack 'owner/repo.git'", "sessionId": "session-..."}
```

插件 → 代理（一行 JSON）：

```json
{"outcome": "allowed", "approval": "allowed-once"}
{"outcome": "denied", "reason": "审批结果：rejected"}
```

**fail-closed**：桥不可用、找不到会话、没人应答、超时——一律拒绝。

## 关键约束

- `toolName` 必须是 `'bash'`：手机端「Allow for chat」只对既有工具名生效
  （harness-remote 的白名单是固定的 `bash` / `read` / `write` / `edit` /
  `apply_patch` / `glob` / `grep` / `web_fetch` / `web_search`）。
- `callId` 必须是非空字符串：审批详情插槽按 callId 渲染工具调用。
- 审批必须发生在该会话的 turn 内（`ApprovalService` 会检查 `turnOpen`）——
  ssh 调用正发生在 turn 内，条件天然满足。
- 白名单默认只放行 `git-upload-pack` / `git-receive-pack`，其余远端命令一律拒绝。
  用 `DSH_SSH_AUTH_ALLOWED` 覆盖（逗号分隔），置空则全部放行。

## 日志

- 授权流水：`~/.dsh/ssh-authorize/authorize.log`（`REQ` / `ALLOW|DENY` / `TRANSPORT`）
- 代理运行日志：`journalctl --user -u ssh-authorize.service`
- 插件侧：DSH 宿主日志（`~/.local/share/dsh-tauri/logs/desktop.log`）里的 `[ssh-approve]`

## 排障

| 现象 | 原因 |
|---|---|
| `APPROVE-FAIL ... No such file or directory` | 插件没起来：`approve.sock` 不存在。检查 profile patch 与宿主是否重启过 |
| `APPROVE-BADJSON` | 桥协议两端版本不一致：代理与插件来自不同副本 |
| 审批卡不出现 | 会话 id 为空（`DSH_SESSION_ID` 没注入），或会话已结束（`unknown session`） |

## 已知边界：提权调用绕过代理

授权代理只在**沙箱内**生效。DSH 的 bash 工具在沙箱里跑，PATH 首位是
`~/.dsh/ssh-authorize/bin`（`bin/ssh` 包装），所以沙箱内的 `ssh` / `git` 都会走代理。

提权（`danger-full-access`）的 bash 调用跑在**沙箱之外**，PATH 里没有那个目录，
`ssh` 解析到系统的 `/usr/bin/ssh`，**直连目标，不经过任何审批**。

判定方法：提权调用成功后，授权日志 `~/.dsh/ssh-authorize/authorize.log` 里
**没有**对应的 `REQ` 记录。

这是当前有意保留的状态：包装放进用户级 PATH 会让你手动用 `ssh` 也要逐次审批。
若将来要收口，把 `bin/ssh` 软链到 `~/.local/bin/ssh` 即可。
