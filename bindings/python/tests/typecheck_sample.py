# pyright: strict
"""Static typecheck sample exercising Spectre's Python public API and stubs.

Checked in CI with `pyright` (strict mode) alongside
`bindings/python/python/spectre/__init__.pyi`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any

import spectre
from spectre import (
    Actor,
    BuiltIn,
    Cvc5,
    Driver,
    FuzzOptions,
    Machine,
    RuleResult,
    SmtConfig,
    SmtProof,
    SmtReport,
    SmtStatus,
    StepOutcome,
    SymBool,
    SymInt,
    TransitionFn,
    VerifyReport,
    Violation,
    ViolationKind,
    Z3,
    smt,
)


class SampleDriver:
    """Driver implementing `next_event`, `on_commit`, and `handle`."""

    def __init__(self) -> None:
        self._sent = False
        self.committed: list[tuple[Any, list[Any]]] = []

    def next_event(self, state: dict[str, Any]) -> str | None:
        if self._sent or state["done"]:
            return None
        self._sent = True
        return "finish"

    async def on_commit(self, next_state: dict[str, Any], effects: list[Any]) -> None:
        self.committed.append((next_state, list(effects)))

    async def handle(self, effect: Any) -> Iterable[Any] | None:
        _ = effect
        return None


def _transition(state: dict[str, Any], event: str) -> tuple[dict[str, Any], list[str]] | None:
    if state["done"]:
        return None
    if event == "inc":
        return {"count": int(state["count"]) + 1, "done": False}, ["tick"]
    if event == "finish":
        return {"count": int(state["count"]), "done": True}, ["done"]
    return None


def _events(state: dict[str, Any]) -> list[str]:
    return [] if state["done"] else ["inc", "finish"]


def _phase(state: dict[str, Any]) -> str:
    return "done" if state["done"] else "active"


def _terminal(state: dict[str, Any]) -> bool:
    return bool(state["done"])


def build_model() -> Machine:
    return (
        Machine(
            {"count": 0, "done": False},
            transition=_transition,
            events=_events,
            phase=_phase,
            terminal=_terminal,
        )
        .invariant("non_negative", lambda s: int(s["count"]) >= 0)
        .post_accepted("monotonic_count", lambda prev, _ev, nxt, _fx: int(nxt["count"]) >= int(prev["count"]))
        .allow_phase_transitions([("active", "active"), ("active", "done")])
        .terminal_immutable()
        .can_always_reach_terminal()
    )


def check_verify_and_report(model: Machine) -> VerifyReport:
    fuzz_opts = FuzzOptions(iterations=10, max_steps=8, rng_seed=42)
    report: VerifyReport = model.verify(100, max_depth=10, fuzz=fuzz_opts)
    violation: Violation | None = report.violation
    if violation is not None:
        _kind: spectre.ViolationKind = violation.kind
        _rule: str = violation.rule
        _trace: list[Any] = violation.trace
        _pretty: str = violation.format_pretty()
        _, _, _, _ = _kind, _rule, _trace, _pretty
    return report.assert_ok(exhaustive=False, allow_lints=True)


def check_sync_actor(model: Machine) -> Actor:
    actor: Actor = model.actor()
    out: StepOutcome = actor.step("inc")
    _accepted: bool = out.accepted
    preview = actor.preview("finish")
    actor.commit(preview)
    _state: Any = actor.state
    _phase_val: Any = actor.phase
    _trace: list[Any] = actor.trace
    _, _, _, _ = _accepted, _state, _phase_val, _trace
    return actor


async def check_actor(model: Machine) -> Any:
    driver: Driver = SampleDriver()
    actor: Actor = model.actor(driver, max_effect_steps=64)
    _pending_fx: list[Any] = actor.pending_effects
    _pending_ev: list[Any] = actor.pending_events
    _is_term: bool = actor.is_terminal
    _, _, _ = _pending_fx, _pending_ev, _is_term
    return await actor.run()


def check_smt() -> SmtReport:
    count: SymInt = SymInt.var("count")
    active: SymBool = SymBool.var("active")
    cfg = SmtConfig(timeout_ms=2_000)
    proof = (
        SmtProof()
        .var("count", 0, 1_000)
        .bool_var("active")
        .init((count == 0) & (~active))
        .assume("count_bounded", count <= 1_000)
        .invariant("non_negative", count >= 0)
        .transition("activate", ~active, {"active": True})
        .transition("inc", active & (count < 1_000), {"count": count + 1})
    )
    report: SmtReport = proof.verify(BuiltIn(), config=cfg).assert_ok()
    _status: SmtStatus = report.status
    _assumptions: list[str] = report.assumptions
    _cex: dict[str, int] | None = report.counterexample
    _pretty: str = report.format_pretty()
    _z3_bin: str = Z3().binary
    _cvc5_bin: str = Cvc5().binary
    _ns_proof: type[SmtProof] = smt.SmtProof
    _, _, _, _, _, _, _ = _status, _assumptions, _cex, _pretty, _z3_bin, _cvc5_bin, _ns_proof
    return report


def _verify_runtime_exports() -> None:
    _tr: TransitionFn = _transition
    _rr: RuleResult = True
    _vk: ViolationKind = "invariant"
    assert hasattr(spectre, "Driver")
    assert hasattr(spectre, "Machine")
    assert hasattr(spectre, "Actor")
    assert hasattr(spectre, "StepOutcome")
    assert not hasattr(spectre, "Model")
    assert not hasattr(spectre, "Runner")
    assert hasattr(spectre, "ViolationKind")
    assert hasattr(spectre, "RuleResult")
    assert hasattr(spectre, "TransitionFn")
    assert hasattr(spectre, "SmtProof")
    assert hasattr(spectre, "SmtStatus")
    assert hasattr(spectre, "smt")
    _, _, _ = _tr, _rr, _vk


if __name__ == "__main__":
    _verify_runtime_exports()
    _model = build_model().assume("non_empty_event", lambda _s, ev: ev is not None)
    _report = check_verify_and_report(_model)
    _bfs_assumptions: list[str] = _report.assumptions
    assert _report.ok and _bfs_assumptions == ["non_empty_event"]
    _actor = check_sync_actor(_model)
    assert _actor.phase == "done"
    _final = asyncio.run(check_actor(_model))
    assert _final["done"] is True
    _smt_report = check_smt()
    assert _smt_report.is_proved
