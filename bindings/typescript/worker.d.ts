import type { Machine } from "./index";

export interface WorkerMachineEntry<S = any, E = any, Fx = any, P = any, C = any> {
  machine: Machine<S, E, Fx, P, C>;
  onCrash?: (state: S) => S;
}

export type WorkerRegistry = Record<
  string,
  Machine<any, any, any, any, any> | WorkerMachineEntry<any, any, any, any, any>
>;

export interface ServeOptions {
  /** Override input stream (defaults to `process.stdin`). */
  input?: NodeJS.ReadableStream;
  /** Override output stream (defaults to `process.stdout`). */
  output?: NodeJS.WritableStream;
  /** Override stderr stream used for redirected console output (defaults to `process.stderr`). */
  stderr?: NodeJS.WritableStream;
  /** Redirect `console` output to `stderr` while serving (default `true`). */
  redirectConsole?: boolean;
}

/**
 * Serve one or more Spectre `Machine` instances over NDJSON stdio (`spectre-worker/v1`).
 * Redirects `console` to `stderr` so stray logs never corrupt protocol stdout.
 */
export function serve(machines: WorkerRegistry, options?: ServeOptions): Promise<void>;

/** @internal */
export function createWorkerHandler(
  machines: WorkerRegistry
): (req: Record<string, unknown>) => Record<string, unknown>;
