export type StageStatus = 'pending' | 'active' | 'done' | 'failed' | 'skipped' | 'stopped'

export type Stage = { name: string; status: StageStatus; briefing: string | null }

export type Hypothesis = { n: number; text: string; status: 'testing' | 'failed' | 'confirmed'; reason: string | null }

export type Card = {
  runId: string
  name: string
  goal: string
  mode: string
  target: string | null
  status: 'running' | 'success' | 'failed' | 'aborted'
  /** Only a flag pwn-mcp's exploit_run detected in this run. */
  flag: string | null
  /** Where it was seen: a local one is whatever the local flag file held, often a placeholder. */
  flagSource: 'local' | 'remote' | null
  startedAt: number
  elapsedS: number
  overBudget: boolean
  stage: number
  stages: Record<string, Stage>
  hypotheses: Hypothesis[]
  attempts: number
  local: boolean
  remote: boolean
  blockedStage: number | null
  lastTool: string | null
  artifacts: { dir: string; exploit: string | null; writeup: string | null; keyCode: string | null }
  exploitText: string | null
  keyCodeText: string | null
  writeupText: string | null
  /** The server could not cut local runs off the network, so a remote host can be reached unasked. */
  unisolated: boolean
}

declare module 'claude-code' {
  interface PluginState {
    'pwn-panel': {
      cards: Shaped<Card[]>
      /** Which card part is open: `${runId}:${stage}` or `${runId}:art:<kind>`. */
      opened: Shaped<string[]>
      /** The pwn-mcp server this session's panel follows, and whether it runs without network isolation. */
      link: Shaped<{ server: string; unisolated: boolean }>
    }
  }
}
