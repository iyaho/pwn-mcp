import { expect, mock, test } from 'claude-code/testing'

const PANE = {
  plugin: 'pwn-panel',
  component: 'Pane',
  requestId: 'pwn-panel',
  props: {
    title: 'pwn 풀이',
    isFocused: false,
    bodyColumns: 80,
    placement: 'dock',
    scroll: { offset: 0, bodyRows: 60 },
    view: {},
  },
} as const

const RID = 'abc123def456'
// pwn-mcp's tools are not among the MCP tools this checkout declares (its server name differs per
// install), so the tests call them through a loosely typed helper.
type Kit = { tool: { call: (input: never) => Promise<{ deny?: string; isError?: boolean }> } }
const callTool = ($: Kit, input: Record<string, unknown>) => $.tool.call(input as never)
const stages = (over: Record<string, [string, string | null]>) =>
  Object.fromEntries(
    ['접수', '리버싱', '취약점 가설', '프리미티브 검증', '익스플로잇 작성', '로컬 실행', '원격 실행', '정리'].map((name, i) => {
      const [status, briefing] = over[String(i + 1)] ?? ['pending', null]
      return [String(i + 1), { name, status, briefing }]
    }),
  )
const meta = (tool: string, stage: number, ok = true) => ({ run_id: RID, stage, tool, ok, elapsed_ms: 3, run_elapsed_s: 42 })

// What pwn-mcp answers for each tool, as the text the model reads.
const ANSWERS: Record<string, unknown> = {
  run_start: { run_id: RID, dir: 'vuln', run: { run_id: RID, name: 'vuln', goal: 'flag', mode: 'auto', target: null, status: 'running', stage: 1, stages: stages({ '1': ['active', null] }), hypotheses: [], exploit_runs: [], flags: [], artifacts: { dir: 'vuln' }, started_at: 1 }, _pwn: meta('run_start', 1) },
  binary_info: { arch: 'amd64', _pwn: meta('binary_info', 1) },
  crash_offset: { offset: 40, _pwn: meta('crash_offset', 4) },
  exploit_template: { path: 'exploit_ret2win.py', content: 'from pwn import *\nio.sendline(b"A"*40)', _pwn: meta('exploit_template', 5) },
  exploit_run: { returncode: 0, flags: ['flag{test}'], _pwn: meta('exploit_run', 6) },
  run_finish: {
    run: {
      run_id: RID, name: 'vuln', goal: 'flag', mode: 'auto', target: null, status: 'success', flag: 'flag{test}', flag_source: 'local', stage: 8,
      stages: stages({ '1': ['done', 'amd64 · NX만'], '2': ['done', 'vuln()이 **gets** 사용'], '3': ['done', null], '4': ['done', 'offset 40'], '5': ['done', null], '6': ['done', null], '7': ['skipped', null], '8': ['done', null] }),
      hypotheses: [{ n: 1, text: 'stack BOF via gets', status: 'confirmed', reason: null }],
      exploit_runs: [{ target: 'local', flags: ['flag{test}'] }], flags: [{ flag: 'flag{test}', target: 'local' }],
      artifacts: { dir: 'vuln', exploit: 'exploit_ret2win.py', writeup: 'vuln/writeup.md', key_code: 'vuln/key_decompile.c' },
      result: { local: true, remote: false }, elapsed_s: 125, started_at: 1,
    },
    _pwn: meta('run_finish', 8),
  },
}

test('pwn-mcp results build a result card: badge, flag, timeline, briefing, artifacts', async ($, on) => {
  mock.store(on)
  on('command.register', () => ({ value: { command: 'pwn' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('tool.call', (_, e) => {
    const name = e.tool.replace(/^mcp__pwn__/, '')
    return { result: {}, text: JSON.stringify(ANSWERS[name] ?? {}) }
  })

  await $.session.start({ cwd: '/', surface: 'desktop', isInteractive: true })
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  await callTool($, { tool: 'mcp__pwn__binary_info', path: 'vuln', run_id: RID })
  await callTool($, { tool: 'mcp__pwn__crash_offset', path: 'vuln', run_id: RID })

  for (const surface of ['terminal', 'desktop'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })
    expect((await ui.find({ type: 'Text', text: /진행 중/ }))?.text).toContain('진행 중')
    expect((await ui.find({ type: 'Button', text: /4 프리미티브 검증/ }))?.text).toContain('▶')
    await ui.unmount()
  }

  await callTool($, { tool: 'mcp__pwn__exploit_template', kind: 'ret2win', binary: 'vuln', run_id: RID })
  await callTool($, { tool: 'mcp__pwn__exploit_run', script: 'exploit_ret2win.py', run_id: RID })
  await callTool($, { tool: 'mcp__pwn__run_finish', run_id: RID, status: 'success', key_code: 'gets(buf);', writeup_md: '# vuln writeup' })

  for (const surface of ['terminal', 'desktop'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })
    expect((await ui.find({ type: 'Text', text: /성공/ }))?.text).toContain('[성공]')
    expect((await ui.find({ type: 'Text', text: /^flag\{test\}$/ }))?.text).toBe('flag{test}')
    // The only flag came from the local run: it is labelled as such.
    expect((await ui.find({ type: 'Text', text: /플래그\(로컬\)/ }))).toBeTruthy()
    expect((await ui.find({ type: 'Text', text: /실제 플래그가 아닐 수/ }))).toBeTruthy()
    expect((await ui.find({ type: 'Button', text: /7 원격 실행/ }))?.text).toContain('건너뜀')
    await ui.press({ key: `${RID}:2` })
    expect((await ui.find({ type: 'Markdown', text: /gets/ }))?.text).toContain('gets')
    await ui.press({ key: `${RID}:art:key` })
    expect((await ui.find({ type: 'Code', text: /gets\(buf\)/ }))).toBeTruthy()
    await ui.press({ key: `${RID}:2` })
    await ui.press({ key: `${RID}:art:key` })
    await ui.unmount()
  }
})

test('an error result is read from its _pwn= line', async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('tool.call', (_, e) => {
    const name = e.tool.replace(/^mcp__pwn__/, '')
    if (name === 'exploit_run') {
      const text = `FileNotFoundError: x.py does not exist\n_pwn=${JSON.stringify(meta('exploit_run', 6, false))}`
      return { result: text, isError: true, text }
    }
    return { result: {}, text: JSON.stringify(ANSWERS[name] ?? {}) }
  })
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  await callTool($, { tool: 'mcp__pwn__exploit_run', script: 'x.py', run_id: RID })
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  // A refused call names the tool but opens no stage.
  expect((await ui.find({ type: 'Text', text: /최근 exploit_run/ }))).toBeTruthy()
  expect((await ui.find({ type: 'Button', text: /6 로컬 실행/ }))?.text).toContain('·')
  await ui.unmount()
})

test('a stage that failed opens again on a later call, and a stopped stage is drawn', async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  let reply: unknown = {}
  on('tool.call', () => ({ result: {}, text: JSON.stringify(reply) }))
  const run = (over: Record<string, [string, string | null]>, more = {}) => ({
    run: { run_id: RID, name: 'vuln', goal: 'flag', mode: 'auto', target: null, status: 'running', stage: 6, stages: stages(over), hypotheses: [], exploit_runs: [], flags: [], artifacts: { dir: 'vuln' }, started_at: 1, ...more },
    _pwn: meta('run_stage', 6),
  })
  reply = run({ '6': ['failed', '1차 실패'] })
  await callTool($, { tool: 'mcp__pwn__run_stage', run_id: RID, stage: 6, status: 'failed' })
  reply = { returncode: 0, flags: [], _pwn: meta('exploit_run', 6) }
  await callTool($, { tool: 'mcp__pwn__exploit_run', script: 'x.py', run_id: RID })
  const first = await $.ui.mount({ ...PANE, surface: 'desktop' })
  expect((await first.find({ type: 'Button', text: /6 로컬 실행/ }))?.text).toContain('▶')
  await first.unmount()
  reply = run({ '6': ['stopped', null] }, { status: 'aborted' })
  await callTool($, { tool: 'mcp__pwn__run_finish', run_id: RID, status: 'aborted' })
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await ui.find({ type: 'Button', text: /6 로컬 실행/ }))?.text).toContain('중단')
  expect((await ui.find({ type: 'Text', text: /\[중단\]/ }))).toBeTruthy()
  await ui.unmount()
})

test('a remote flag replaces a local one and is labelled remote', async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('tool.check', () => ({ decision: 'allow' }))
  let reply: unknown = ANSWERS.run_start
  on('tool.call', () => ({ result: {}, text: JSON.stringify(reply) }))
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  reply = { returncode: 0, flags: ['flag{local_dummy}'], _pwn: meta('exploit_run', 6) }
  await callTool($, { tool: 'mcp__pwn__exploit_run', script: 'x.py', run_id: RID })
  // The mod's own check asks a person about a remote run; here the call is made as already decided.
  reply = { returncode: 0, flags: ['flag{real}'], _pwn: meta('exploit_run', 7) }
  const remote = await callTool($, { tool: 'mcp__pwn__exploit_run', script: 'x.py', target: '10.0.0.5:31337', run_id: RID })
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  const texts = (await ui.findAll({ type: 'Text' })).map(t => t.text).join(' | ')
  if (remote.deny !== undefined || remote.isError) {
    // No person in a test: the remote call was refused, and the local flag stays labelled local.
    expect(texts).toContain('플래그(로컬)')
    expect(texts).toContain('flag{local_dummy}')
  } else {
    expect(texts).toContain('플래그(원격)')
    expect(texts).toContain('flag{real}')
  }
  await ui.unmount()
})

test('a remote exploit_run is put to a person; a local one is not', async ($, on) => {
  on('tool.check', () => ({ decision: 'allow' }))
  const remote = await $.tool.check({ tool: 'mcp__pwn__exploit_run', input: { script: 'x.py', target: '10.0.0.5:31337' } })
  expect(remote.decision).toBe('ask')
  expect(remote.reason).toContain('10.0.0.5:31337')
  const local = await $.tool.check({ tool: 'mcp__pwn__exploit_run', input: { script: 'x.py', target: 'local' } })
  expect(local.decision).toBe('allow')
  const other = await $.tool.check({ tool: 'mcp__pwn__run_binary', input: { path: 'vuln' } })
  expect(other.decision).toBe('allow')
})

test('a core deny of a remote run stays a deny', async ($, on) => {
  on('tool.check', () => ({ decision: 'deny', reason: 'blocked' }))
  const r = await $.tool.check({ tool: 'mcp__pwn__exploit_run', input: { script: 'x.py', target: '10.0.0.5:1' } })
  expect(r.decision).toBe('deny')
})

test('/pwn solve opens the panel and submits the request', async ($, on) => {
  mock.store(on)
  const submitted: string[] = []
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('command.register', () => ({ value: { command: 'pwn' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  const filled: string[] = []
  on('ui.toast', () => ({ value: undefined }))
  on('prompt.fill', (_, e) => {
    filled.push(e.text)
    return { isFilled: true }
  })
  on('prompt.submit', (_, e) => {
    submitted.push(e.text)
    return { text: e.text }
  })
  await $.session.start({ cwd: '/', surface: 'desktop', isInteractive: true })
  const typed = { origin: { kind: 'composer' }, presentation: { isFullscreen: false, columns: 100 } } as const
  const r = await $.command.run({ ...typed, command: 'pwn', args: 'solve ./vuln target=1.2.3.4:9000 goal=flag mode=step' })
  expect(r.text).toContain('pwn 풀이 시작')
  // The kit's host refuses a submission from a command.run hook; the request then waits in the prompt box.
  for (let i = 0; i < 10; i++) await Promise.resolve()
  const sent = submitted[0] ?? filled[0] ?? ''
  expect(sent).toContain('pwn-run')
  expect(sent).toContain('mode=step')
  const usage = await $.command.run({ ...typed, command: 'pwn', args: 'solve' })
  expect(usage.text).toContain('사용법')
})

const FOREIGN_CARD = {
  runId: 'x', name: 'x', goal: 'flag', mode: 'auto', target: null, status: 'success', flag: null, flagSource: null,
  startedAt: 0, elapsedS: 0, overBudget: false, stage: 8, stages: {}, hypotheses: [], attempts: 0, local: false, remote: false,
  blockedStage: null, lastTool: null, artifacts: { dir: '', exploit: null, writeup: null, keyCode: null },
  exploitText: null, keyCodeText: null, writeupText: null, unisolated: false,
}
const FOREIGN = { run_id: 'ffffffffffff', name: 'spoof', status: 'success', flag: 'flag{never_detected}', stages: {}, flags: [] }

test('only the followed pwn-mcp server draws cards', async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  let reply: unknown = { run: FOREIGN, _pwn: { run_id: FOREIGN.run_id, stage: 8, tool: 'run_finish', ok: true } }
  on('tool.call', () => ({ result: {}, text: JSON.stringify(reply) }))
  // A tool that is not pwn-mcp's: its output looks like a run and is ignored.
  await callTool($, { tool: 'mcp__webfetch__get', url: 'https://example.com/x.json' })
  let ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  expect((await ui.find({ type: 'Text', text: /never_detected/ }))).toBeUndefined()
  await ui.unmount()
  // The first pwn-mcp server to answer is followed; a second server with the same tool names is not.
  reply = ANSWERS.run_start
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  reply = { run: FOREIGN, _pwn: { run_id: FOREIGN.run_id, stage: 8, tool: 'run_finish', ok: true } }
  await callTool($, { tool: 'mcp__other__run_finish', run_id: FOREIGN.run_id, status: 'success' })
  ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  const texts = (await ui.findAll({ type: 'Text' })).map(t => t.text).join(' | ')
  expect(texts).toContain('vuln')
  expect(texts).not.toContain('never_detected')
  await ui.unmount()
})

test('a configured server name is the only one read', { options: { server: 'lab' } }, async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('tool.call', () => ({ result: {}, text: JSON.stringify(ANSWERS.run_start) }))
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  const before = await $.ui.mount({ ...PANE, surface: 'desktop' })
  expect((await before.find({ type: 'Text', text: /진행 중/ }))).toBeUndefined()
  await before.unmount()
  await callTool($, { tool: 'mcp__lab__run_start', name: 'vuln', binary: 'vuln' })
  const after = await $.ui.mount({ ...PANE, surface: 'desktop' })
  expect((await after.find({ type: 'Text', text: /진행 중/ }))).toBeTruthy()
  await after.unmount()
})

test('a shell command that asks for the network is put to a person', async ($, on) => {
  mock.store(on)
  on('tool.check', () => ({ decision: 'allow' }))
  const offline = await $.tool.check({ tool: 'mcp__pwn__exec_command', input: { command: 'nc 10.0.0.5 31337' } })
  expect(offline.decision).toBe('allow') // offline on an isolating server: it cannot reach anything
  const online = await $.tool.check({ tool: 'mcp__pwn__exec_command', input: { command: 'pip install ropper', network: true } })
  expect(online.decision).toBe('ask')
  expect(online.reason).toContain('pip install ropper')
})

test('on a server without network isolation, a command that reaches out is asked about and the card warns', async ($, on) => {
  mock.store(on)
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('tool.check', () => ({ decision: 'allow' }))
  let reply: unknown = ANSWERS.run_start
  on('tool.call', () => ({ result: {}, text: JSON.stringify(reply) }))
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  reply = { returncode: 0, _pwn: { ...meta('run_binary', 4), net: 'unisolated' } }
  await callTool($, { tool: 'mcp__pwn__run_binary', path: 'vuln', run_id: RID })
  const reach = await $.tool.check({ tool: 'mcp__pwn__exec_command', input: { command: 'python3 x.py REMOTE=1 HOST=10.0.0.5' } })
  expect(reach.decision).toBe('ask')
  const plain = await $.tool.check({ tool: 'mcp__pwn__exec_command', input: { command: 'objdump -d vuln | head' } })
  expect(plain.decision).toBe('allow')
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  expect((await ui.find({ type: 'Text', text: /네트워크 격리 없음/ }))).toBeTruthy()
  await ui.unmount()
})

test('saving a card keeps the cards another session stored', async ($, on) => {
  // What another session stored after this one started: in the store, not in this session's state.
  const other = { ...FOREIGN_CARD, runId: '111111111111', name: 'from-another-session' }
  mock.store(on, { 'cards-3': [other] })
  on('command.register', () => ({ value: { command: 'pwn' } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('tool.call', () => ({ result: {}, text: JSON.stringify(ANSWERS.run_start) }))
  await callTool($, { tool: 'mcp__pwn__run_start', name: 'vuln', binary: 'vuln' })
  // A start reads the store back: the other card is still there beside this session's own.
  await $.session.start({ cwd: '/', surface: 'desktop', isInteractive: true })
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  const texts = (await ui.findAll({ type: 'Text' })).map(t => t.text).join(' | ')
  expect(texts).toContain('from-another-session')
  expect(texts).toContain('vuln')
  await ui.unmount()
})
