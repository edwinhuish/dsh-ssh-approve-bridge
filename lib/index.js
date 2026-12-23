/**
 * DSH 侧的 SSH 授权桥（Host 插件）。
 *
 * 沙箱外的授权守护进程（~/.dsh/ssh-authorize/daemon.py）遇到 AI 的 ssh/git 请求时，
 * 不再自己弹窗，而是把请求送到这个插件；插件把它翻译成一条 DSH 的 approval 请求，
 * 由桌面 Web UI 与手机端 DSH-GO 一起回答。
 *
 * 为什么走 DSH 的审批通道：
 *   - 手机端 DSH-GO 通过 DS Harness Remote 连接，只能看见 DSH 自己的
 *     `approval/request` waterfall（dsh-api-remotes 的转发名单里它是 waterfall）。
 *     守护进程自己弹的窗在电脑上，手机点不到。
 *   - 桌面 Web UI 认同一条通道，两端行为一致；不需要两套审批界面。
 *
 * 关键约束（都来自 harness-remote 与 dsh-api-gateway 的实现）：
 *   - toolName 必须是 'bash' 之类的既有工具名：harness-remote 的自动放行
 *     （手机端「Allow for chat」）只认一份固定白名单，用自定义名字会让自动放行失败。
 *   - callId 必须是非空字符串：审批详情插槽按 callId 渲染工具调用。
 *   - 请求必须发生在该会话的 turn 内（ApprovalService 会检查 turnOpen）。
 *     ssh 调用正发生在 turn 内，条件天然满足。
 *
 * 失败一律 fail-closed：找不到会话、没人应答、超时 → 拒绝。
 */

import { createServer } from 'node:net'
import { existsSync, mkdirSync, unlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

export const name = 'ssh-approve-bridge'

/** 依赖两个服务：ctx.agents（会话 → agent）与 ctx.approval（发起审批）。 */
export const inject = ['agents', 'approval']

const SOCK_PATH =
  process.env.DSH_SSH_APPROVE_SOCK ?? join(homedir(), '.dsh/ssh-authorize/approve.sock')

/** 单次授权的最长等待时间；超时按拒绝处理。 */
const TIMEOUT_MS = Number(process.env.DSH_SSH_APPROVE_TIMEOUT_MS ?? 180_000)

/** 调用标识：审批详情插槽按 callId 渲染工具调用，这里给一个可识别的合成值。 */
let callCounter = 0

/**
 * 把守护进程送来的一行 JSON 变成一条 DSH 审批请求，并把结果写回。
 * @param {import('@deepseek-ai/cordis').Context} ctx - 插件上下文。
 * @param {string} line - 守护进程发来的 JSON 行。
 * @returns {Promise<string>} 回给守护进程的 JSON 行。
 */
async function decide(ctx, line) {
  let request
  try {
    request = JSON.parse(line)
  } catch {
    return JSON.stringify({ outcome: 'denied', reason: 'malformed request' })
  }

  const sessionId = typeof request.sessionId === 'string' ? request.sessionId : ''
  const host = typeof request.host === 'string' ? request.host : ''
  const port = typeof request.port === 'string' ? request.port : '22'
  const command = typeof request.command === 'string' ? request.command : ''

  if (sessionId === '') {
    return JSON.stringify({ outcome: 'denied', reason: 'no session id' })
  }

  const agent = ctx.agents.get(sessionId)
  if (agent === undefined) {
    // 会话已经结束或不是本机会话：没有人能应答，按拒绝处理。
    return JSON.stringify({ outcome: 'denied', reason: 'unknown session' })
  }

  const reason =
    `AI 要通过 SSH 连接 ${host}:${port}` +
    (command === '' ? '（交互式登录）' : `，执行：${command}`)

  callCounter += 1
  const callId = `ssh-approve-${sessionId}-${callCounter}`

  let outcome
  try {
    outcome = await ctx.approval.request({
      agent,
      toolName: 'bash',
      callId,
      reason,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
  } catch (error) {
    // turn 已关闭、审计写入失败等：都不放行。
    const detail = error instanceof Error ? error.message : String(error)
    ctx.logger?.warn('[ssh-approve] 审批请求失败', error)
    return JSON.stringify({ outcome: 'denied', reason: detail })
  }

  const allowed = outcome === 'allowed-once'
  ctx.logger?.info(`[ssh-approve] ${host}:${port} ${command || '(交互式登录)'} -> ${outcome}`)
  return JSON.stringify({
    outcome: allowed ? 'allowed' : 'denied',
    approval: outcome,
    reason: allowed ? '' : `审批结果：${outcome}`,
  })
}

/**
 * 插件入口：起一个 unix socket 服务，等守护进程来问。
 * @param {import('@deepseek-ai/cordis').Context} ctx - 插件上下文。
 */
export function apply(ctx) {
  ctx.effect(() => {
    mkdirSync(dirname(SOCK_PATH), { recursive: true })
    if (existsSync(SOCK_PATH)) unlinkSync(SOCK_PATH)

    const server = createServer((socket) => {
      let buffer = ''
      socket.setEncoding('utf8')
      socket.on('error', () => {
        /* 对端提前断开：不影响宿主 */
      })
      socket.on('data', (chunk) => {
        buffer += chunk
        const newline = buffer.indexOf('\n')
        if (newline === -1) return
        const line = buffer.slice(0, newline)
        buffer = buffer.slice(newline + 1)
        void decide(ctx, line)
          .then((reply) => {
            socket.end(`${reply}\n`)
          })
          .catch(() => {
            socket.end(`${JSON.stringify({ outcome: 'denied', reason: 'internal error' })}\n`)
          })
      })
    })

    server.listen(SOCK_PATH)
    ctx.logger?.info(`[ssh-approve] 授权桥已监听 ${SOCK_PATH}`)

    return () => {
      server.close()
      if (existsSync(SOCK_PATH)) unlinkSync(SOCK_PATH)
    }
  }, 'ssh-approve-bridge: unix socket server')
}
