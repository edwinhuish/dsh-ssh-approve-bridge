# dsh-ssh-approve-bridge

把「AI 在沙箱里执行 ssh / git」的授权请求，变成一条**DSH 自己的审批**——
桌面 Web UI 与手机端 DSH-GO 看到的是同一张卡，谁在都能回答。

## 安全模型：闸门在签名上，不在连接上

第一版把闸门放在 TCP 连接层（ProxyCommand 一进来先问人）。实测两件事：

1. **TCP 层判权挡不住沙箱**。沙箱里的代码可以伪造 ProxyCommand 头、可以直连
   `authorize.sock` 拿一条中继——连接层看到的「发起者」是自报的。
2. **真正不可伪造的是私钥签名**。私钥只在宿主 gpg-agent 里，而它的 socket
   路径可以被 bubblewrap 遮蔽。谁控制了签名路径，谁就控制了认证。

所以现在的闸门是：把沙箱里的 agent socket 路径
（`/run/user/1000/gnupg/S.gpg-agent.ssh`）遮蔽成我们自己的
**agent 签名代理**，每次私钥签名都先过它。配套地：

- 磁盘私钥（`~/.ssh/id_rsa`、`id_rsa.ppk`）在沙箱里被空文件遮蔽——
  绕过代理的代码连可用的身份文件都拿不到；
- 登记 socket（`reg/agent-registry.sock`）在沙箱里被 tmpfs 遮蔽——
  登记表只有沙箱外的 daemon 能写（`ns_last_pid` 全局可读、pid 可预测，
  登记 socket 若暴露给沙箱，攻击者能抢在 daemon 之前登记假信息、
  把审批卡上的命令换成假话）。

授权桥插件（`lib/index.js`）本身不变：把一行 JSON 请求翻译成一条 DSH 审批。

## 组成

```
沙箱内                                          沙箱外
────────                                        ────────
ssh ─┬─ ProxyCommand ──► client.py ──TCP──► daemon.py ──登记──► agent_proxy.py
     │                                    │                     │
     └─ SSH_AUTH_SOCK（默认路径被遮蔽）──────────────────────────┘
                                          │
                                   签名请求过闸：查登记 → 发 DSH 审批卡
                                          │ allowed
                                          ▼
                                     真 gpg-agent（签名）
```

| 位置 | 角色 | 说明 |
|---|---|---|
| `lib/index.js` | DSH Host 插件 | 监听 `approve.sock`，把一行 JSON 请求翻译成一条 DSH 审批 |
| `agent/agent_proxy.py` | **签名闸门**（沙箱外） | 冒充沙箱里的 agent socket；`REQUEST_IDENTITIES` 透传，`SIGN_REQUEST` 过闸（查登记 → 发审批卡 → allowed 才转真 agent），其余消息一律 FAILURE |
| `agent/daemon.py` | 传输中继（沙箱外） | ProxyCommand 的 TCP 通道；连接建立时把 `{ssh_pid, host, port, command, sessionId}` 登记给闸门（SO_PEERCRED 拿 client.py 的 pid，/proc PPid 拿 ssh 的 pid），然后裸中继。**中继不判权**——签名过不了闸的连接拿不到任何认证 |
| `agent/client.py` | 沙箱内 ProxyCommand | 把目标、远端命令、DSH 会话 id 报给中继，转发字节 |
| `agent/bin/ssh` | 沙箱内 PATH 首位 | ssh 包装：`-F agent-only.config` + ProxyCommand；远端命令提取只用于审批卡展示 |
| `agent/ssh/agent-only.config` | 沙箱内 ssh 配置 | 身份只从 gpg-agent 取（路径即被遮蔽的代理），不读磁盘私钥 |
| `systemd/ssh-authorize.service` | systemd --user 单元 | 托管两个进程（同 cgroup，停服务一并回收） |

遮蔽 bind（profile 的 `runnerCommand`，见下文安装一节）：

| 源 | 沙箱内目标 | 作用 |
|---|---|---|
| `~/.dsh/ssh-authorize/gnupg-sock` | `/run/user/1000/gnupg` | agent socket 换成签名闸门（顺带把默认 `SSH_AUTH_SOCK` 也指到闸门，裸 `/usr/bin/ssh` 同样被管住；副作用：沙箱内 gpg/dirmngr 不可用，接受） |
| tmpfs | `~/.dsh/ssh-authorize/reg` | 登记表对沙箱不可见 |
| `mask/empty` | `~/.ssh/id_rsa`、`id_rsa.ppk` | 磁盘私钥置空 |

## 安装

### 1. 授权栈（沙箱外执行）

```bash
sh install.sh
```

装到 `~/.dsh/ssh-authorize/`，注册并启动 `ssh-authorize.service`。
`start.sh` 会先起签名闸门（`agent_proxy.py`）、等两个 socket 就绪
（`gnupg-sock/S.gpg-agent.ssh` 与 `reg/agent-registry.sock`），再起中继
（`daemon.py`），并创建遮蔽用的 `gnupg-sock/`、`reg/`、`mask/empty`。

### 2. DSH 插件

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

### 3. 沙箱遮蔽（profile 的 runnerCommand）

DSH 每次开沙箱都按 `runnerCommand` 拼装 bwrap 命令行。bwrap 的解析规则是
「第一个非选项参数之后全是命令行」，DSH 又把 profile 参数**追加**在
runnerCommand 之后——所以遮蔽 bind 不能直接写在 runnerCommand 前缀里
（会被后面的 `--ro-bind / /` 盖掉，深层 bind 必须排在它之后才存活）。
做法：runnerCommand 本身就是一段 bash，等 DSH 的参数全部进来后重建
bwrap 命令行，在 `--die-with-parent`（DSH profile 参数的固定成员）之后
插入遮蔽 bind，再原样接上其余参数与命令：

```yaml
- id: sandbox
  name: "@deepseek-ai/dsh-sandbox-local"
  config:
    runnerCommand:
      - /bin/bash
      - -c
      - |
        export PATH="/home/edwin/.dsh/ssh-authorize/bin:$PATH"
        sentinel=0
        out=(/usr/bin/bwrap)
        while [ $# -gt 0 ]; do
          a="$1"; out+=("$a"); shift
          if [ "$a" = "--die-with-parent" ]; then
            sentinel=1
            out+=(--ro-bind ~/.dsh/ssh-authorize/gnupg-sock /run/user/1000/gnupg
                  --tmpfs ~/.dsh/ssh-authorize/reg
                  --ro-bind ~/.dsh/ssh-authorize/mask/empty ~/.ssh/id_rsa
                  --ro-bind ~/.dsh/ssh-authorize/mask/empty ~/.ssh/id_rsa.ppk)
          elif [ "$a" = "--" ]; then
            break
          fi
        done
        [ "$sentinel" = 1 ] || exit 97   # DSH 改了参数结构就拒绝启动，不裸奔
        exec "${out[@]}" "$@"
      - dsh-runner
```

`exit 97` 是刻意的：DSH 升级改了 profile 参数结构时，宁可沙箱全停，
也不能静默丢掉遮蔽。完整脚本见仓库 `profile/runner-command.md`。

## 协议

**签名闸门 ↔ 插件**（`approve.sock`，unix socket，一行 JSON；签名请求触发）：

```json
{"host": "github.com", "port": "22", "command": "git-receive-pack 'owner/repo.git'", "sessionId": "session-..."}
```

插件应答：

```json
{"outcome": "allowed", "approval": "allowed-once"}
{"outcome": "denied", "reason": "审批结果：rejected"}
```

**传输中继 ↔ 签名闸门**（`reg/agent-registry.sock`，一行 JSON；TCP 连接建立时触发）：

```json
{"op": "register", "ssh_pid": 12345, "host": "github.com", "port": "22",
 "command": "git-receive-pack 'owner/repo.git'", "sessionId": "session-..."}
```

登记是 **CREATE-only**：pid 已有登记就拒绝。daemon 的登记永远先于第一次
签名（ProxyCommand 在 ssh 触碰 agent 之前就连进来了），拒绝覆盖让「伪造
登记」退化成「登记不进去」——只会把 ssh 拒掉，不会骗过人。登记 10 分钟
过期，上限 512 条。

**fail-closed 的三层**：没有登记 → 签名直接 FAILURE（不出卡）；审批没人
应答 / 桥不可用 / 回答不是 allowed → FAILURE；中继侧登记失败 → 直接断连，
不给一条能走到签名的连接。

## 关键约束

- `toolName` 必须是 `'bash'`：手机端「Allow for chat」只对既有工具名生效
  （harness-remote 的白名单是固定的 `bash` / `read` / `write` / `edit` /
  `apply_patch` / `glob` / `grep` / `web_fetch` / `web_search`）。
- `callId` 必须是非空字符串：审批详情插槽按 callId 渲染工具调用。
- 审批必须发生在该会话的 turn 内（`ApprovalService` 会检查 `turnOpen`）——
  签名正发生在 turn 内，条件天然满足。
- 审批卡上的 `command` 与 `sessionId` 是发起方自报的（client.py 从 argv 与
  `DSH_SESSION_ID` 取）——它们用于展示与会话归属，不是判权依据；判权依据
  是「这个 ssh pid 有没有一条已登记的连接」。

## 日志

授权流水 `~/.dsh/ssh-authorize/authorize.log`，行前缀：

| 前缀 | 来源 | 含义 |
|---|---|---|
| `REQ` / `REG` / `TRANSPORT` / `REG-FAIL` / `DENY` | daemon | 连接进来 / 登记成功 / 中继建立 / 登记失败断连 |
| `AGENT-START` / `REG` / `REG-DUP` / `REG-BAD` | agent_proxy | 闸门启动 / 登记写入 / 重复登记被拒 / 坏请求 |
| `SIGN-ASK` / `SIGN-ALLOW` / `SIGN-DENY` / `AGENT-OP-DENY` | agent_proxy | 签名过闸的四个出口：发卡、放行、拒绝（无登记或审批未过）、非白名单消息 |
| `APPROVE` / `APPROVE-FAIL` / `APPROVE-EMPTY` / `APPROVE-BADJSON` | 两侧 | 审批结果与故障 |

运行日志：`journalctl --user -u ssh-authorize.service`；
插件侧：DSH 宿主日志（`~/.local/share/dsh-tauri/logs/desktop.log`）里的 `[ssh-approve]`。

## 排障

| 现象 | 原因 |
|---|---|
| `APPROVE-FAIL ... No such file or directory` | 插件没起来：`approve.sock` 不存在。检查 profile patch 与宿主是否重启过 |
| `APPROVE-BADJSON` | 桥协议两端版本不一致：代理与插件来自不同副本 |
| 审批卡不出现 | 会话 id 为空（`DSH_SESSION_ID` 没注入），或会话已结束（`unknown session`） |
| 卡上显示「(交互式登录)」 | ssh 调用没带远端命令（如 `ssh -T git@github.com`），正常 |
| 沙箱内 ssh 报 `agent refused operation`，日志 `SIGN-DENY pid=... 无登记` | 签名发起进程没有登记：绕过了 client.py（直连 agent socket）或中继侧登记失败。属预期的拒绝 |
| 沙箱内 ssh 报 `agent refused operation`，但日志有 `SIGN-ALLOW` | 签名已放行、转发给真 gpg-agent 后被它拒绝——查 gpg-agent 日志。常见：`GNOME screensaver is locked` + `对设备不适当的 ioctl 操作 <Pinentry>`，即**锁屏时 pinentry-gnome3 拒绝弹 GUI、回退 curses 而这条链路没有 TTY**。解锁屏幕或保持口令缓存即可 |
| 所有沙箱 bash 直接失败，`dsh-runner: 未找到 --die-with-parent` | DSH 改了 profile 参数结构，遮蔽 bind 无法插入，引导脚本按设计拒绝启动。更新 runnerCommand 的插入锚点 |
| 沙箱内 gpg / dirmngr 不可用 | 有意为之：整个 gnupg 目录被换成只有 ssh socket 的遮蔽目录。沙箱里不需要加解密和密钥服务器 |

## 已知边界

### 提权调用绕过代理

授权栈只在**沙箱内**生效。DSH 的 bash 工具在沙箱里跑，PATH 首位是
`~/.dsh/ssh-authorize/bin`（`bin/ssh` 包装），所以沙箱内的 `ssh` / `git` 都会走代理。

提权（`danger-full-access`）的 bash 调用跑在**沙箱之外**，PATH 里没有那个目录，
`ssh` 解析到系统的 `/usr/bin/ssh`，**直连目标，不经过任何审批**。

判定方法：提权调用成功后，授权日志里**没有**对应的 `REQ` 记录。

这是当前有意保留的状态：包装放进用户级 PATH 会让你手动用 `ssh` 也要逐次审批。
若将来要收口，把 `bin/ssh` 软链到 `~/.local/bin/ssh` 即可。

### approve.sock 沙箱内可达，可伪造审批卡

`approve.sock` 无法安全遮蔽（DSH 重启、插件未加载时它不存在，而 bwrap 的
bind 目标必须已存在）。沙箱里的代码可以直连它发假请求，弹出内容任意的审批卡。

但那张卡的 outcome 只回到伪造者手里——签名闸门只认**登记表**里那次请求
的卡，审批与签名一一对应，伪造的卡换不来任何签名。残余风险是骚扰与
社工（诱导你点一张假卡）；若要收口，等 bwrap 支持对不存在的目标挂载后再遮蔽。

### 锁屏期间的签名会失败

gpg-agent 的口令缓存过期后，签名需要 pinentry。锁屏时 `pinentry-gnome3`
拒绝显示 GUI（安全设计），回退 curses，而签名闸门这条链路没有 TTY，
于是签名失败——沙箱场景下表现为「卡批准了但认证失败」。解锁屏幕即可。
你在自己的终端里手动用 ssh 不受影响（curses 能画在你的 TTY 上）。
