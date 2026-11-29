import type { BrowserContext } from 'playwright';
import type { DispatchState, ToolLifecycleState } from '../core/types.js';

export interface TrackedOperation {
  id: string;
  kind: 'read' | 'model' | 'screenshot' | 'mutation';
  label: string;
  lifecycle: ToolLifecycleState;
  dispatchState?: DispatchState;
  abortController?: AbortController;
}

/**
 * Single synchronous dispatch gate (Part 4.12).
 * Check-and-register is synchronous with no `await` in between, eliminating TOCTOU races on STOP.
 */
export class DispatchGate {
  private closed = false;
  private seq = 0;
  private readonly operations = new Map<string, TrackedOperation>();
  private readonly contexts = new Set<BrowserContext>();

  isClosed(): boolean {
    return this.closed;
  }

  /**
   * Registers a BrowserContext if the gate is open.
   * If already closed, closes the context immediately and returns false.
   */
  registerContext(context: BrowserContext): boolean {
    if (this.closed) {
      void context.close().catch(() => {});
      return false;
    }
    this.contexts.add(context);
    return true;
  }

  unregisterContext(context: BrowserContext): void {
    this.contexts.delete(context);
  }

  /**
   * Synchronously checks whether the gate is open and registers the operation.
   * Returns null if STOP has already been triggered.
   */
  tryBegin(
    kind: TrackedOperation['kind'],
    label: string,
    abortController?: AbortController
  ): TrackedOperation | null {
    if (this.closed) {
      return null;
    }
    const id = `op-${++this.seq}`;
    const op: TrackedOperation = {
      id,
      kind,
      label,
      lifecycle: 'RUNNING',
      dispatchState: kind === 'mutation' ? 'NOT_DISPATCHED' : undefined,
      abortController,
    };
    this.operations.set(id, op);
    return op;
  }

  getOperation(opId: string): TrackedOperation | undefined {
    return this.operations.get(opId);
  }

  markDispatched(opId: string): void {
    const op = this.operations.get(opId);
    if (op && op.kind === 'mutation') {
      op.dispatchState = 'DISPATCHED';
    }
  }

  markVerified(opId: string): void {
    const op = this.operations.get(opId);
    if (op && op.kind === 'mutation') {
      op.dispatchState = 'VERIFIED';
      op.lifecycle = 'COMPLETE';
    }
  }

  complete(opId: string): void {
    const op = this.operations.get(opId);
    if (op && op.lifecycle === 'RUNNING') {
      op.lifecycle = 'COMPLETE';
    }
  }

  fail(opId: string): void {
    const op = this.operations.get(opId);
    if (!op) return;
    if (op.kind === 'mutation' && op.dispatchState === 'DISPATCHED') {
      op.dispatchState = 'OUTCOME_UNKNOWN';
    }
    if (op.lifecycle === 'RUNNING' || op.lifecycle === 'PENDING') {
      op.lifecycle = 'FAILED';
    }
  }

  /**
   * Closes the gate synchronously, aborts in-flight HTTP/Ollama calls, tears down Playwright contexts,
   * cancels NOT_DISPATCHED mutations and in-flight reads, and marks DISPATCHED mutations OUTCOME_UNKNOWN.
   */
  async triggerKillSwitch(): Promise<TrackedOperation[]> {
    this.closed = true;

    for (const op of this.operations.values()) {
      if (op.kind === 'mutation' && op.dispatchState === 'DISPATCHED') {
        op.dispatchState = 'OUTCOME_UNKNOWN';
        op.lifecycle = 'FAILED';
        continue;
      }
      if (op.lifecycle === 'RUNNING' || op.lifecycle === 'PENDING') {
        op.abortController?.abort(new Error('Kill switch activated'));
        if (op.kind === 'mutation') {
          op.dispatchState = 'NOT_DISPATCHED';
          op.lifecycle = 'CANCELLED';
        } else {
          op.lifecycle = 'CANCELLED';
        }
      }
    }

    const ctxList = Array.from(this.contexts);
    this.contexts.clear();
    await Promise.allSettled(ctxList.map((ctx) => ctx.close()));

    return this.snapshot();
  }

  snapshot(): TrackedOperation[] {
    return Array.from(this.operations.values()).map((op) => ({
      id: op.id,
      kind: op.kind,
      label: op.label,
      lifecycle: op.lifecycle,
      dispatchState: op.dispatchState,
    }));
  }
}
