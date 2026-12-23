/**
 * End-to-end runtime ergonomics test: realistic Ghost `agentd`-style async/effectful
 * turn & tool-execution state machine built with zero explicit generic annotations.
 */

import { describe, expect, test } from "bun:test";
import { Actor, Model, type Driver } from "../index";

type TurnState =
  | { phase: "Idle" }
  | { phase: "Thinking"; turnId: number; prompt: string }
  | { phase: "ToolRunning"; turnId: number; tool: string; attempt: number }
  | { phase: "Done"; turnId: number; output: string }
  | { phase: "Failed"; turnId: number; reason: string };

type TurnEvent =
  | { type: "Start"; prompt: string }
  | { type: "CallTool"; tool: string }
  | { type: "ToolOk"; result: string }
  | { type: "ToolErr" }
  | { type: "Finish"; output: string };

type TurnEffect =
  | { type: "InvokeModel"; prompt: string }
  | { type: "RunTool"; tool: string; attempt: number }
  | { type: "EmitReply"; output: string };

const ALL_EVENTS: readonly TurnEvent[] = [
  { type: "Start", prompt: "hi" },
  { type: "CallTool", tool: "read" },
  { type: "ToolOk", result: "ok" },
  { type: "ToolErr" },
  { type: "Finish", output: "done" },
];

const ALL_PHASES = ["Idle", "Thinking", "ToolRunning", "Done", "Failed"] as const;

function makeTurnModel(maxAttempts = 2) {
  return new Model({
    init: { phase: "Idle" } as TurnState,
    ctx: { maxAttempts },
    events: () => ALL_EVENTS,
    phase: "phase",
    phases: ALL_PHASES,
    terminal: (s) => s.phase === "Done" || s.phase === "Failed",
    transitions: {
      Idle(_s, ev) {
        if (ev.type === "Start") {
          return [
            { phase: "Thinking", turnId: 1, prompt: ev.prompt },
            [{ type: "InvokeModel", prompt: ev.prompt }],
          ] as [TurnState, TurnEffect[]];
        }
        return null;
      },
      Thinking(s, ev) {
        if (ev.type === "CallTool") {
          return [
            { phase: "ToolRunning", turnId: s.turnId, tool: ev.tool, attempt: 1 },
            [{ type: "RunTool", tool: ev.tool, attempt: 1 }],
          ];
        }
        if (ev.type === "Finish") {
          return [
            { phase: "Done", turnId: s.turnId, output: ev.output },
            [{ type: "EmitReply", output: ev.output }],
          ];
        }
        return null;
      },
      ToolRunning(s, ev, ctx) {
        if (ev.type === "ToolOk") {
          return [
            { phase: "Thinking", turnId: s.turnId, prompt: ev.result },
            [{ type: "InvokeModel", prompt: ev.result }],
          ];
        }
        if (ev.type === "ToolErr") {
          if (s.attempt < ctx.maxAttempts) {
            const nextAttempt = s.attempt + 1;
            return [
              { ...s, attempt: nextAttempt },
              [{ type: "RunTool", tool: s.tool, attempt: nextAttempt }],
            ];
          }
          return [{ phase: "Failed", turnId: s.turnId, reason: "tool_retries_exhausted" }, []];
        }
        return null;
      },
    },
  })
    .inPhase("ToolRunning", "attempt within retry budget", (s) => s.attempt >= 1 && s.attempt <= maxAttempts)
    .onEnter("Done", "reply emitted on completion", (_prev, _ev, next, fx) =>
      next.output.length > 0 && fx.some((e) => e.type === "EmitReply")
    )
    .onTransition("Thinking", "ToolRunning", "tool starts at attempt 1", (prev, _ev, next) =>
      prev.turnId === next.turnId && next.attempt === 1
    )
    .forbidTransition("Done", "Thinking")
    .forbidTransition("Failed", "Thinking")
    .terminalImmutable()
    .canAlwaysReachTerminal()
    .requirePhases(ALL_PHASES);
}

describe("TypeScript ergonomics: Ghost-style async/effectful turn machine", () => {
  test("verifies exhaustively with narrowed discriminated-union rules", () => {
    const report = makeTurnModel(2).verify(500).assertOk();
    expect(report.ok).toBe(true);
    expect(report.exhaustive).toBe(true);
    expect(report.phasesReached).toBe(5);
  });

  test("VerifyReport handles failure with violation and verify(0) empty exploration", () => {
    const buggy = makeTurnModel(2).inPhase("ToolRunning", "impossible", (s) => s.attempt > 99);
    const report = buggy.verify(500);
    expect(report.ok).toBe(false);
    if (!report.ok) {
      expect(report.violation?.rule).toBe("impossible");
      expect(report.violation?.trace.length).toBeGreaterThan(0);
    }

    const empty = makeTurnModel(2).verify(0);
    expect(empty.ok).toBe(false);
    expect(empty.violation).toBeUndefined();
  });

  test("runs async Actor driver with follow-up effects to terminal state", async () => {
    const model = makeTurnModel(2);
    const observedEffects: TurnEffect[] = [];
    let toolCalls = 0;
    let started = false;

    const driver: Driver<TurnState, TurnEvent, TurnEffect> = {
      async nextEvent() {
        if (!started) {
          started = true;
          return { type: "Start", prompt: "summarize repo" };
        }
        return null;
      },
      async handle(effect) {
        observedEffects.push(effect);
        if (effect.type === "InvokeModel") {
          if (effect.prompt === "summarize repo") {
            return { type: "CallTool", tool: "read" };
          }
          return { type: "Finish", output: `summary(${effect.prompt})` };
        }
        if (effect.type === "RunTool") {
          toolCalls += 1;
          // First attempt fails, retry succeeds
          return toolCalls === 1
            ? { type: "ToolErr" }
            : { type: "ToolOk", result: "file-contents" };
        }
      },
    };

    const finalState = await model.actor(driver);
    expect(finalState).toEqual({
      phase: "Done",
      turnId: 1,
      output: "summary(file-contents)",
    });
    expect(observedEffects.map((e) => e.type)).toEqual([
      "InvokeModel",
      "RunTool",
      "RunTool",
      "InvokeModel",
      "EmitReply",
    ]);
  });

  test("standalone Actor constructor works with typed options", async () => {
    const events = [1, 2, 3];
    const actor = new Actor(
      0,
      {
        nextEvent: () => events.shift() ?? null,
        handle: () => undefined,
      },
      {
        transition: (s, ev: number) => [s + ev, []],
        terminal: (s) => s >= 6,
      }
    );
    const finalState = await actor.run();
    expect(finalState).toBe(6);
  });
});
