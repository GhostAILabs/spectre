# pyright: strict
"""Static typecheck sample exercising Spectre's Python public API and stubs.

Checked in CI with `pyright` (strict mode) alongside
`bindings/python/python/spectre/__init__.pyi`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import TYPE_CHECKING, Literal, TypedDict

import spectre
from spectre import (
    Actor,
    AsyncioDriver,
    BuiltIn,
    ConformanceMismatch,
    ConformanceReport,
    Cvc5,
    Driver,
    FuzzOptions,
    Machine,
    Network,
    RuleResult,
    SmtConfig,
    SmtProof,
    SmtReport,
    SmtStatus,
    StepOutcome,
    SymBool,
    SymInt,
    System,
    TransitionFn,
    VerifyReport,
    Violation,
    ViolationKind,
    Z3,
    smt,
)


class CounterState(TypedDict):
    count: int
    done: bool


CounterEvent = Literal["inc", "finish"]
CounterEffect = Literal["tick", "done"]
CounterPhase = Literal["active", "done"]
if TYPE_CHECKING:
    CounterMachine = Machine[CounterState, CounterEvent, CounterEffect, None, CounterPhase]


class SampleDriver:
    """Driver implementing `next_event`, `on_commit`, and `handle`."""

    def __init__(self) -> None:
        self._sent = False
        self.committed: list[tuple[CounterState, list[CounterEffect]]] = []

    def next_event(self, state: CounterState) -> CounterEvent | None:
        if self._sent or state["done"]:
            return None
        self._sent = True
        return "finish"

    async def on_commit(self, next_state: CounterState, effects: list[CounterEffect]) -> None:
        self.committed.append((next_state, list(effects)))

    async def handle(self, effect: CounterEffect) -> Iterable[CounterEvent] | None:
        _ = effect
        return None


def _transition(
    state: CounterState, event: CounterEvent
) -> tuple[CounterState, list[CounterEffect]] | None:
    if state["done"]:
        return None
    if event == "inc":
        return {"count": state["count"] + 1, "done": False}, ["tick"]
    return {"count": state["count"], "done": True}, ["done"]


def _events(state: CounterState) -> list[CounterEvent]:
    return [] if state["done"] else ["inc", "finish"]


def _phase(state: CounterState) -> CounterPhase:
    return "done" if state["done"] else "active"


def _terminal(state: CounterState) -> bool:
    return state["done"]


def build_model() -> CounterMachine:
    return (
        Machine(
            CounterState(count=0, done=False),
            transition=_transition,
            events=_events,
            phase=_phase,
            terminal=_terminal,
        )
        .invariant("non_negative", lambda s: s["count"] >= 0)
        .post_accepted("monotonic_count", lambda prev, _ev, nxt, _fx: nxt["count"] >= prev["count"])
        .allow_phase_transitions([("active", "active"), ("active", "done")])
        .terminal_immutable()
        .can_always_reach_terminal()
    )


def check_verify_and_report(
    model: CounterMachine,
) -> VerifyReport[CounterState, CounterEvent, CounterEffect]:
    fuzz_opts = FuzzOptions(iterations=10, max_steps=8, rng_seed=42)
    report: VerifyReport[CounterState, CounterEvent, CounterEffect] = model.verify(
        100, max_depth=10, fuzz=fuzz_opts
    )
    violation: Violation[CounterState, CounterEvent, CounterEffect] | None = report.violation
    if violation is not None:
        _kind: spectre.ViolationKind = violation.kind
        _rule: str = violation.rule
        _trace: list[CounterEvent] = violation.trace
        _pretty: str = violation.format_pretty()
        _, _, _, _ = _kind, _rule, _trace, _pretty
    return report.assert_ok(exhaustive=False, allow_lints=True)


def check_sync_actor(model: CounterMachine) -> Actor[CounterState, CounterEvent, CounterEffect]:
    actor: Actor[CounterState, CounterEvent, CounterEffect] = model.actor()
    out: StepOutcome[CounterState, CounterEffect] = actor.step("inc")
    _accepted: bool = out.accepted
    _effects: list[CounterEffect] = out.effects
    preview = actor.preview("finish")
    actor.commit(preview)
    _state: CounterState = actor.state
    _trace: list[CounterEvent] = actor.trace
    _, _, _, _ = _accepted, _effects, _state, _trace
    return actor


def check_asyncio_driver() -> StepOutcome[CounterState, CounterEffect]:
    drv: AsyncioDriver[CounterState, CounterEvent, CounterEffect] = AsyncioDriver(
        CounterState(count=0, done=False),
        transition=_transition,
        terminal=_terminal,
    )
    return drv.step("inc")


async def check_actor(model: CounterMachine) -> CounterState:
    driver: Driver[CounterState, CounterEvent, CounterEffect] = SampleDriver()
    actor: Actor[CounterState, CounterEvent, CounterEffect] = model.actor(
        driver, max_effect_steps=64
    )
    _pending_fx: list[CounterEffect] = actor.pending_effects
    _pending_ev: list[CounterEvent] = actor.pending_events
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
    _ns_conf: type[ConformanceReport] = smt.ConformanceReport
    _conf_machine = build_model()
    _conf_rep: ConformanceReport = proof.check_conformance(
        _conf_machine,
        extract=lambda s: {"count": s["count"], "active": 0 if s["done"] else 1},
        map_event=lambda ev: ("inc", {}) if ev == "inc" else None,
        max_states=100,
    )
    _conf_ok: bool = _conf_rep.ok
    _conf_bounded: ConformanceReport = (
        _conf_rep.assert_ok_bounded() if _conf_rep.ok else _conf_rep
    )
    _conf_states: int = _conf_rep.states_checked
    _conf_txs: int = _conf_rep.transitions_checked
    _conf_exh: bool = _conf_rep.exhaustive
    _conf_mm: ConformanceMismatch | None = _conf_rep.mismatch
    _conf_pretty: str = _conf_rep.format_pretty()
    _, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = (
        _status,
        _assumptions,
        _cex,
        _pretty,
        _z3_bin,
        _cvc5_bin,
        _ns_proof,
        _ns_conf,
        _conf_ok,
        _conf_bounded,
        _conf_states,
        _conf_txs,
        _conf_exh,
        _conf_mm,
        _conf_pretty,
    )
    return report


def check_system() -> VerifyReport[dict[str, object], tuple[object, ...], tuple[str, object]]:
    net: Network = Network.fifo(4).with_crash(True).with_partition(True)
    _unrel: Network = Network.unreliable(4).with_drop(True).with_duplicate(True).with_reorder(True)
    m = build_model()
    sys_machine = System(
        machines={"a": m, "b": m},
        route=lambda _sender, _eff: [],
        network=net,
        external_events=[("a", "inc")],
        on_crash={"a": lambda s: s},
    ).invariant("alive_map", lambda s: "nodes" in s)
    _ = _unrel
    return sys_machine.verify(max_states=64)


def _verify_runtime_exports() -> None:
    _tr: TransitionFn[CounterState, CounterEffect] = _transition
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
    _model = build_model().assume("valid_event", lambda _s, ev: ev in ("inc", "finish"))
    _report = check_verify_and_report(_model)
    _bfs_assumptions: list[str] = _report.assumptions
    assert _report.ok and _bfs_assumptions == ["valid_event"]
    _actor = check_sync_actor(_model)
    assert _actor.phase == "done"
    _final = asyncio.run(check_actor(_model))
    assert _final["done"] is True
    _smt_report = check_smt()
    assert _smt_report.is_proved
