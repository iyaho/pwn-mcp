import { atom, read, update } from 'claude-code'
import type { Register } from 'claude-code'

import type { Card, Stage, StageStatus } from '../types'

// pwn-panel: progress cards for the pwn-run flow.
// pwn-mcp tags each tool result with `_pwn {run_id, stage, ...}`, and its run_* tools return the whole
// run. Both reach this mod through the tool.call hook, inside Claude Code, so the panel needs no
// network path of its own to the VM that runs pwn-mcp.

const PANE = 'pwn-panel'
const TITLE = 'pwn 풀이'
const KEEP = 30 // cards kept, newest last
const STORE_KEY = 'cards-2'

const cards = atom({ plugin: 'pwn-panel', key: 'cards' } as const, [], { shape: 'cards-2' })
const opened = atom({ plugin: 'pwn-panel', key: 'opened' } as const, [], { shape: 'opened-1' })

const STAGE_NAMES: Record<string, string> = {
  '1': '접수', '2': '리버싱', '3': '취약점 가설', '4': '프리미티브 검증',
  '5': '익스플로잇 작성', '6': '로컬 실행', '7': '원격 실행', '8': '정리',
}
const ICON: Record<StageStatus, string> = { pending: '·', active: '▶', done: '✔', failed: '✘', skipped: '–', stopped: '■' }
const BADGE: Record<Card['status'], { label: string; color: string }> = {
  running: { label: '진행 중', color: 'yellow' },
  success: { label: '성공', color: 'green' },
  failed: { label: '실패', color: 'red' },
  aborted: { label: '중단', color: 'gray' },
}
const MAX_TEXT = 20000

type Obj = Record<string, unknown>
type Meta = { run_id: string | null; stage: number | null; tool: string; ok: boolean; run_elapsed_s?: number; over_budget?: boolean }

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)
const cut = (v: unknown): string | null => {
  const s = str(v)
  return s && s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}\n… (잘림)` : s
}

/** The tool result as JSON, when it is JSON. */
export function parseBody(text: string | undefined): Obj | null {
  if (!text) return null
  try {
    const v: unknown = JSON.parse(text)
    return isObj(v) ? v : null
  } catch {
    return null
  }
}

/** The `_pwn` block of a result: a JSON field on success, a `_pwn={...}` line on an error. */
export function parseMeta(text: string | undefined, body: Obj | null): Meta | null {
  let m: unknown = body?._pwn
  if (!isObj(m) && text) {
    const hit = /_pwn=(\{[^\n]*\})/.exec(text) ?? /"_pwn"\s*:\s*(\{[^{}]*\})/.exec(text)
    try {
      m = hit?.[1] ? JSON.parse(hit[1]) : null
    } catch {
      m = null
    }
  }
  if (!isObj(m) || typeof m.tool !== 'string') return null
  return m as Meta
}

const emptyStages = (): Record<string, Stage> =>
  Object.fromEntries(Object.entries(STAGE_NAMES).map(([n, name]) => [n, { name, status: 'pending', briefing: null }]))

function blank(runId: string): Card {
  return {
    runId, name: runId, goal: '?', mode: '?', target: null, status: 'running', flag: null, flagSource: null,
    startedAt: 0, elapsedS: 0, overBudget: false, stage: 1, stages: emptyStages(), hypotheses: [], attempts: 0,
    local: false, remote: false, blockedStage: null, lastTool: null,
    artifacts: { dir: '', exploit: null, writeup: null, keyCode: null }, exploitText: null, keyCodeText: null, writeupText: null,
  }
}

/** A card from pwn-mcp's whole run (what run_start, run_stage, run_hypothesis and run_finish return). */
export function fromRun(r: Obj, prev: Card | undefined): Card {
  const base = prev ?? blank(String(r.run_id))
  const stages: Record<string, Stage> = { ...base.stages }
  if (isObj(r.stages)) {
    for (const [n, s] of Object.entries(r.stages)) {
      if (isObj(s)) stages[n] = { name: str(s.name) ?? STAGE_NAMES[n] ?? n, status: (s.status as StageStatus) ?? 'pending', briefing: str(s.briefing) }
    }
  }
  const result = isObj(r.result) ? r.result : {}
  const art = isObj(r.artifacts) ? r.artifacts : {}
  // The flag shown: the one run_finish settled on, else the latest exploit_run saw, a remote one first.
  const seen = Array.isArray(r.flags) ? r.flags.filter(isObj) : []
  const remoteSeen = seen.filter(f => f.target !== 'local')
  const final = str(r.flag)
  const pick = final ? seen.filter(f => f.flag === final).sort(f => (f.target === 'local' ? 1 : -1))[0] : (remoteSeen.length ? remoteSeen : seen).at(-1)
  const source = (str(r.flag_source) as Card['flagSource']) ?? (pick ? (pick.target === 'local' ? 'local' : 'remote') : null)
  return {
    ...base,
    runId: String(r.run_id),
    name: str(r.name) ?? base.name,
    goal: str(r.goal) ?? base.goal,
    mode: str(r.mode) ?? base.mode,
    target: str(r.target),
    status: (str(r.status) as Card['status']) ?? base.status,
    // run_finish refuses a flag exploit_run did not detect, so r.flag is always a detected one.
    flag: final ?? (pick ? String(pick.flag) : base.flag),
    flagSource: final || pick ? source : base.flagSource,
    startedAt: typeof r.started_at === 'number' ? r.started_at : base.startedAt,
    elapsedS: typeof r.elapsed_s === 'number' ? r.elapsed_s : base.elapsedS,
    stage: typeof r.stage === 'number' ? r.stage : base.stage,
    stages,
    hypotheses: Array.isArray(r.hypotheses)
      ? r.hypotheses.filter(isObj).map(hy => ({ n: Number(hy.n), text: String(hy.text), status: hy.status as Card['hypotheses'][number]['status'], reason: str(hy.reason) }))
      : base.hypotheses,
    attempts: Array.isArray(r.exploit_runs) ? r.exploit_runs.length : base.attempts,
    local: result.local === true || base.local,
    remote: result.remote === true || base.remote,
    blockedStage: typeof r.blocked_stage === 'number' ? r.blocked_stage : base.blockedStage,
    artifacts: {
      dir: str(art.dir) ?? base.artifacts.dir,
      exploit: str(art.exploit) ?? base.artifacts.exploit,
      writeup: str(art.writeup) ?? base.artifacts.writeup,
      keyCode: str(art.key_code) ?? base.artifacts.keyCode,
    },
  }
}

/** Fold one tool call of a run into its card. */
export function applyCall(list: Card[], tool: string, input: Obj, body: Obj | null, meta: Meta | null): Card[] {
  const run = isObj(body?.run) ? (body.run as Obj) : null
  const runId = (run && str(run.run_id)) ?? meta?.run_id ?? null
  if (!runId) return list
  const at = list.findIndex(c => c.runId === runId)
  let card = run ? fromRun(run, list[at]) : { ...(list[at] ?? blank(runId)) }
  const short = tool.replace(/^mcp__.+?__/, '')
  if (meta) {
    card.lastTool = short
    if (typeof meta.run_elapsed_s === 'number' && card.status === 'running') card.elapsedS = meta.run_elapsed_s
    card.overBudget = meta.over_budget === true
    const n = meta.stage ? String(meta.stage) : null
    if (n && meta.ok && !run) {
      const st = card.stages[n] ?? { name: STAGE_NAMES[n] ?? n, status: 'pending', briefing: null }
      // A stage that failed or was skipped earlier is open again; a finished one stays finished.
      card.stages = { ...card.stages, [n]: st.status === 'done' ? st : { ...st, status: 'active' } }
      card.stage = Number(n)
    }
  }
  if (meta?.ok && body) {
    if (short === 'exploit_template') {
      card.exploitText = cut(body.content) ?? card.exploitText
      card.artifacts = { ...card.artifacts, exploit: str(body.path) ?? card.artifacts.exploit }
    }
    if (short === 'exploit_run') {
      const flags = Array.isArray(body.flags) ? body.flags.map(String) : []
      card.attempts += run ? 0 : 1
      const remote = typeof input.target === 'string' && input.target !== 'local'
      const last = flags[flags.length - 1]
      if (last && remote) card = { ...card, remote: true, flag: last, flagSource: 'remote' }
      else if (last) card = card.flagSource === 'remote' ? { ...card, local: true } : { ...card, local: true, flag: last, flagSource: 'local' }
      card.artifacts = { ...card.artifacts, exploit: str(input.script) ?? card.artifacts.exploit }
    }
  }
  if (short === 'run_finish' && meta?.ok) {
    card.keyCodeText = cut(input.key_code) ?? card.keyCodeText
    card.writeupText = cut(input.writeup_md) ?? card.writeupText
  }
  const next = at >= 0 ? list.map((c, i) => (i === at ? card : c)) : [...list, card]
  return next.slice(-KEEP)
}

const fmtTime = (s: number) => (s >= 3600 ? `${Math.floor(s / 3600)}h ` : '') + `${Math.floor((s % 3600) / 60)}m ${String(s % 60).padStart(2, '0')}s`

const USAGE = [
  '사용법: /pwn solve <바이너리> [target=host:port] [goal=flag|shell|leak|analyze] [mode=auto|step]',
  '        [libc=<파일>] [budget=<분>] [remote=allow|deny] [name=<문제명>]',
  '        /pwn panel  패널 열기 · /pwn clear  지난 카드 지우기',
].join('\n')

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    await $.command.register({
      name: 'pwn',
      description: 'CTF pwn 풀이 시작(solve)과 진행 패널(panel)',
      argumentHint: 'solve <바이너리> target=<host:port> goal=<flag|shell|leak|analyze> mode=<auto|step>',
    })
    // Cards outlive the session in the store; the session's state starts from them.
    const saved = await $.store.get(STORE_KEY)
    if (Array.isArray(saved) && (await read($, cards)).length === 0) {
      await update($, cards, () => saved as Card[])
    }
    return next(e)
  })

  on('command.run', { command: 'pwn' }, async ($, e) => {
    const args = e.args.trim()
    const [sub = 'panel', binary] = args.split(/\s+/)
    if (sub === 'solve') {
      if (!binary || binary.includes('=')) return { text: USAGE, isTextDisplayOnly: true }
      void $.ui.open({ id: PANE, title: TITLE })
      // Start the model's turn as the person's own request. Where the host will not take a submission
      // from this hook, leave the request in the prompt box for them to send with Enter.
      void $.prompt
        .submit({
          text: `pwn-run 스킬로 이 요청을 처리해줘: /pwn ${args}`,
          asUser: true,
          consent: `Typed /pwn ${args}`.slice(0, 4096),
        })
        .catch(async () => {
          await $.prompt.fill({ text: `/pwn-run ${args}` }).catch(() => undefined)
          $.ui.toast('입력창에 /pwn-run 요청을 넣어 뒀어. Enter를 누르면 풀이를 시작해.')
        })
      return { text: `pwn 풀이 시작: ${binary} — 진행은 '${TITLE}' 패널에 표시돼.`, isTextDisplayOnly: true }
    }
    if (sub === 'clear') {
      await update($, cards, list => list.filter(c => c.status === 'running'))
      await $.store.set(STORE_KEY, (await read($, cards)) as unknown as never)
      return { text: '끝난 카드를 지웠어.', isTextDisplayOnly: true }
    }
    if (sub === 'panel') {
      await $.ui.open({ id: PANE, title: TITLE })
      return { text: `'${TITLE}' 패널을 열었어.`, isTextDisplayOnly: true }
    }
    return { text: USAGE, isTextDisplayOnly: true }
  })

  // Every pwn-mcp result passes here on its way back to the model; read run_id and stage from it.
  on('tool.call', async ($, e, next) => {
    const ran = await next(e)
    if (!e.tool.startsWith('mcp__') || ran.deny !== undefined) return ran
    const text = ran.text ?? (ran.isError && typeof ran.result === 'string' ? ran.result : undefined)
    if (!text || !text.includes('_pwn')) return ran
    const body = ran.isError ? null : parseBody(text)
    const meta = parseMeta(text, body)
    if (!meta && !isObj(body?.run)) return ran
    const input: Obj = { ...(e as Obj) }
    await update($, cards, list => applyCall(list, e.tool, input, body, meta))
    await $.store.set(STORE_KEY, (await read($, cards)) as unknown as never)
    if (!isObj(body?.run) || str((body.run as Obj).run_id) === null) return ran
    if (e.tool.endsWith('__run_start')) void $.ui.open({ id: PANE, title: TITLE })
    return ran
  }).catch(($, e, next) => next(e))

  // Remote execution is confirmed by a person every time, whatever mode the run or the session is in.
  on('tool.check', async ($, e, next) => {
    if (!/^mcp__.+__exploit_run$/.test(e.tool)) return next(e)
    const input = isObj(e.input) ? e.input : {}
    const target = typeof input.target === 'string' ? input.target : 'local'
    if (target === 'local') return next(e)
    const base = await next(e)
    if (base.decision === 'deny') return base
    return {
      decision: 'ask',
      reason: `원격 대상 ${target}에 익스플로잇 ${String(input.script ?? '')}을(를) 실행합니다. 확인 후 진행하세요.`,
    }
  }).catch(($, e, next) =>
    next.called ? next(e) : { decision: 'ask', reason: 'pwn-panel: 원격 실행 확인 훅이 실패했어요. 직접 확인하세요.' },
  )

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text, Button, Markdown, Code } = $.ui.resolve(e)
    const list = await read($, cards)
    const open = new Set(await read($, opened))
    const toggle = (k: string) => () => update($, opened, o => (o.includes(k) ? o.filter(x => x !== k) : [...o, k]))

    if (list.length === 0) {
      return (
        <Box flexDirection="column">
          <Text dimColor>아직 풀이 기록이 없어.</Text>
          <Text dimColor>/pwn solve &lt;바이너리&gt; target=host:port goal=flag mode=auto</Text>
        </Box>
      )
    }

    return (
      <Box flexDirection="column" gap={1}>
        {[...list].reverse().map(c => {
          const badge = BADGE[c.status] ?? BADGE.running
          const flag = c.flag
          const arts: { kind: string; label: string; path: string | null; body: string | null; lang: string }[] = [
            { kind: 'exploit', label: '익스플로잇 스크립트', path: c.artifacts.exploit, body: c.exploitText, lang: 'python' },
            { kind: 'writeup', label: 'writeup', path: c.artifacts.writeup, body: c.writeupText, lang: 'markdown' },
            { kind: 'key', label: '핵심 디컴파일', path: c.artifacts.keyCode, body: c.keyCodeText, lang: 'c' },
          ]
          return (
            <Box flexDirection="column" borderStyle="round" paddingX={1}>
              <Box flexDirection="row" gap={1}>
                <Text bold color={badge.color}>[{badge.label}]</Text>
                <Text bold>{c.name}</Text>
                <Text dimColor>
                  {c.goal}·{c.mode}
                  {c.target ? ` · ${c.target}` : ''} · {fmtTime(c.elapsedS)}
                </Text>
                {c.overBudget && <Text color="red">예산 초과</Text>}
              </Box>
              {flag ? (
                <Box flexDirection="row" gap={1}>
                  <Text>플래그({c.flagSource === 'remote' ? '원격' : '로컬'}):</Text>
                  <Text bold color={c.flagSource === 'remote' ? 'green' : 'yellow'}>{flag}</Text>
                  <Button key={`${c.runId}:copy`} dimColor onPress={p => $.ui.copy({ text: flag, surface: p.surface })}>
                    복사
                  </Button>
                </Box>
              ) : (
                <Text dimColor>플래그: {c.status === 'running' ? '아직 없음' : '감지 안 됨'}</Text>
              )}
              {flag && c.flagSource !== 'remote' && <Text dimColor>로컬 실행에서 나온 값이라 실제 플래그가 아닐 수 있어.</Text>}
              <Text dimColor>
                로컬 {c.local ? '✔' : '·'} / 원격 {c.remote ? '✔' : c.stages['7']?.status === 'skipped' ? '–' : '·'} · 실행 {c.attempts}회 ·
                가설 {c.hypotheses.length}개{c.lastTool && c.status === 'running' ? ` · 최근 ${c.lastTool}` : ''}
              </Text>
              <Box flexDirection="column">
                {Object.entries(c.stages).map(([n, s]) => {
                  const k = `${c.runId}:${n}`
                  return (
                    <Box flexDirection="column">
                      <Button key={k} plain dimColor={s.status === 'pending' || s.status === 'skipped'} onPress={toggle(k)}>
                        {`${ICON[s.status] ?? '·'} ${n} ${s.name}${s.status === 'skipped' ? ' (건너뜀)' : s.status === 'stopped' ? ' (중단)' : ''}${s.briefing ? (open.has(k) ? ' ▾' : ' ▸') : ''}`}
                      </Button>
                      {open.has(k) && (s.briefing ? <Markdown text={s.briefing} /> : <Text dimColor>  브리핑 없음</Text>)}
                    </Box>
                  )
                })}
              </Box>
              {c.hypotheses.length > 0 && (
                <Box flexDirection="column">
                  {c.hypotheses.map(hy => (
                    <Text dimColor={hy.status === 'failed'}>
                      가설 {hy.n} {hy.status === 'confirmed' ? '✔' : hy.status === 'failed' ? '✘' : '…'} {hy.text}
                      {hy.reason ? ` — ${hy.reason}` : ''}
                    </Text>
                  ))}
                </Box>
              )}
              <Box flexDirection="row" gap={1}>
                <Text dimColor>산출물:</Text>
                {arts.map(a => (
                  <Button key={`${c.runId}:art:${a.kind}`} dimColor={!a.path} onPress={toggle(`${c.runId}:art:${a.kind}`)}>
                    {a.label}
                  </Button>
                ))}
              </Box>
              {arts
                .filter(a => open.has(`${c.runId}:art:${a.kind}`))
                .map(a => (
                  <Box flexDirection="column">
                    <Box flexDirection="row" gap={1}>
                      <Text dimColor>{a.path ? `VM work/${a.path}` : `${a.label}: 아직 없음`}</Text>
                      {a.path && (
                        <Button key={`${c.runId}:path:${a.kind}`} dimColor onPress={p => $.ui.copy({ text: `work/${a.path}`, surface: p.surface })}>
                          경로 복사
                        </Button>
                      )}
                    </Box>
                    {a.body && (a.kind === 'writeup' ? <Markdown text={a.body} /> : <Code source={a.body} language={a.lang} />)}
                  </Box>
                ))}
            </Box>
          )
        })}
      </Box>
    )
  })
}
