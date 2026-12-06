/**
 * Anchor Vault P2C-FE-BASE · IDE 控制台 MCP 双向流状态（Svelte 5 Runes）
 *
 * 面向 Phase 3 MCP 双向流：按 run_id 隔离执行流状态。
 * 纯前端内存态，锁屏与 doResetStore 强制清零，绝不落盘明文。
 */

export type ConsoleStreamStatus = "running" | "completed" | "failed" | "cancelled";

export type ConsoleStreamChunkKind = "stdout" | "stderr" | "diff" | "status";

export interface ConsoleStreamChunk {
  seq: number;
  kind: ConsoleStreamChunkKind;
  text: string;
  ts: number;
}

export interface ConsoleStreamRun {
  runId: string;
  command: string;
  status: ConsoleStreamStatus;
  startedAt: number;
  finishedAt?: number;
  chunks: ConsoleStreamChunk[];
  summary?: string;
}

/** IDE 控制台执行流：按 run_id 隔离，runOrder 保留到达顺序。 */
export const consoleStreamStore = $state({
  runs: {} as Record<string, ConsoleStreamRun>,
  runOrder: [] as string[],
  activeRunId: null as string | null,
});

/** 新建执行流：幂等复用同 runId，置为 running 并激活。 */
export function startConsoleRun(runId: string, command: string): ConsoleStreamRun {
  const now = Date.now();
  const existing = consoleStreamStore.runs[runId];
  if (existing) {
    existing.command = command;
    existing.status = "running";
    existing.startedAt = now;
    existing.finishedAt = undefined;
    existing.summary = undefined;
    existing.chunks = [];
  } else {
    consoleStreamStore.runs[runId] = {
      runId,
      command,
      status: "running",
      startedAt: now,
      chunks: [],
    };
    consoleStreamStore.runOrder.push(runId);
  }
  consoleStreamStore.activeRunId = runId;
  return consoleStreamStore.runs[runId];
}

/** 追加流式分片：seq 自增，ts 默认当前时间。未知 runId 直接丢弃。 */
export function appendConsoleChunk(
  runId: string,
  chunk: { kind: ConsoleStreamChunkKind; text: string; seq?: number; ts?: number },
): void {
  const run = consoleStreamStore.runs[runId];
  if (!run) return;
  const seq = typeof chunk.seq === "number" && Number.isFinite(chunk.seq) ? chunk.seq : run.chunks.length;
  const ts = typeof chunk.ts === "number" && Number.isFinite(chunk.ts) ? chunk.ts : Date.now();
  run.chunks.push({ seq, kind: chunk.kind, text: chunk.text, ts });
}

/** 结束执行流：置终态、落 finishedAt 与可选摘要。 */
export function finishConsoleRun(
  runId: string,
  status: Exclude<ConsoleStreamStatus, "running">,
  summary?: string,
): void {
  const run = consoleStreamStore.runs[runId];
  if (!run) return;
  run.status = status;
  run.finishedAt = Date.now();
  if (summary !== undefined) run.summary = summary;
}

/** 切换当前激活执行流（允许置空）。 */
export function setActiveConsoleRun(runId: string | null): void {
  if (runId === null) {
    consoleStreamStore.activeRunId = null;
    return;
  }
  if (consoleStreamStore.runs[runId]) {
    consoleStreamStore.activeRunId = runId;
  }
}

/** 锁屏强制清零：清空全部执行流、顺序与激活态。 */
export function clearConsoleStreamStore(): void {
  consoleStreamStore.runs = {};
  consoleStreamStore.runOrder = [];
  consoleStreamStore.activeRunId = null;
}
