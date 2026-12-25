from __future__ import annotations

import abc
from collections.abc import Callable, Iterable, Mapping, Sequence
import dataclasses
import enum
import json
import math
import types
from typing import Any, Generic, Protocol

from .._native import Machine

def _canonical_pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def _is_partitioned(partitioned: Sequence[tuple[str, str]], a: str, b: str) -> bool:
    if a == b or not partitioned:
        return False
    return _canonical_pair(a, b) in partitioned


DEFAULT_MAX_IN_FLIGHT: int = 8


def _validate_rate(name: str, rate: float) -> float:
    if isinstance(rate, bool) or not isinstance(rate, (int, float)):
        raise ValueError(
            f"Network.{name} rate must be finite and in 0.0..=1.0, got {rate!r}"
        )
    val = float(rate)
    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        raise ValueError(
            f"Network.{name} rate must be finite and in 0.0..=1.0, got {rate!r}"
        )
    return val


def _validate_non_negative_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"Network.{name} must be a non-negative integer, got {value!r}")
    return value


def _type_tag(val: Any, exact: bool = False) -> str:
    ty = type(val)
    tag = json.dumps(ty.__module__) + ":" + json.dumps(ty.__qualname__)
    # Two classes can share `module:qualname` (e.g. created by the same factory
    # function). With `exact`, the tag also pins the class object itself.
    return f"{tag}@{id(ty)}" if exact else tag


def _has_undeclared_state(val: Any, declared: frozenset[str] | set[str]) -> bool:
    """True when `val` carries instance state outside the `declared` attribute names.

    Covers both `__dict__` entries (set in `__post_init__`, or `obj.extra = 1`) and
    filled `__slots__` inherited from any class in the MRO.
    """
    inst_dict = getattr(val, "__dict__", None)
    if inst_dict and any(name not in declared for name in inst_dict):
        return True
    for klass in type(val).__mro__:
        # Slots are found through the descriptors the class actually got, not through
        # `__slots__`: that attribute may be a one-shot iterator that class creation
        # already consumed, or may have been reassigned since. Descriptors are stored
        # under the (already name-mangled) attribute name.
        for name, descr in vars(klass).items():
            if not isinstance(descr, types.MemberDescriptorType) or name in declared:
                continue
            try:
                descr.__get__(val, klass)
            except AttributeError:
                continue
            return True
    return False


# Non-dataclass bases known to hold no instance state.
_STATELESS_BASES: frozenset[type] = frozenset({object, abc.ABC, Generic, Protocol})


def _canonical_value_key(
    val: Any, opaque: list[bool] | None = None, exact_types: bool = False
) -> str:
    """Deterministic, type-tagged key for an envelope payload.

    Uses the tagging scheme of `bindings/python/src/convert.rs`, but more strictly: only
    exact builtin containers, enums, plain named tuples, and dataclasses with no state
    beyond their fields are keyed structurally, so equal keys imply interchangeable
    values. Anything else falls back to `repr`, which is only good
    enough for a stable sort order; in that case `opaque[0]` is set so callers never treat
    two equal keys as proof that the values are identical.

    `exact_types` adds class identity (`id(type)`) to every type tag. Such keys are only
    comparable while the keyed values are alive and are not stable across runs, so they
    are for deduplication, never for ordering.
    """

    def key(x: Any) -> str:
        return _canonical_value_key(x, opaque, exact_types)

    ty = type(val)
    if val is None:
        return "N"
    if ty is bool:
        return "B:1" if val else "B:0"
    if ty is int:
        return f"I:{val}"
    if ty is str:
        return "S:" + json.dumps(val)
    if isinstance(val, enum.Enum):
        tag = _type_tag(val, exact_types)
        if val.name is not None:
            return f"E:{tag}:{json.dumps(val.name)}"
        # Unnamed `enum.Flag` combinations have no name; their value tells them apart.
        return f"E:{tag}:#{key(val.value)}"
    # Builtins are matched by exact type. A subclass can carry extra state or override
    # `__str__`/`__eq__`/`__missing__` (`OrderedDict`, `defaultdict`, `Counter`, user
    # subclasses), so it falls through to the opaque `repr` key below and is never
    # deduplicated against another payload.
    if ty is float:
        if math.isnan(val):
            return "F:NaN"
        if val == 0.0:
            return "F:-0.0" if math.copysign(1.0, val) < 0 else "F:0.0"
        return f"F:{float(val)!r}"
    if ty is bytes:
        return "Y:" + val.hex()
    if ty is bytearray:
        return "A:" + val.hex()
    if ty is tuple:
        return "T(" + ",".join(key(x) for x in val) + ")"
    if ty is list:
        return "L[" + ",".join(key(x) for x in val) + "]"
    if ty is dict:
        return "D{" + ",".join(f"{key(k)}:{key(v)}" for k, v in val.items()) + "}"
    if ty is set or ty is frozenset:
        tag = "FS" if ty is frozenset else "ST"
        return f"{tag}{{" + ",".join(sorted(key(x) for x in val)) + "}"
    is_dataclass = dataclasses.is_dataclass(val)
    if isinstance(val, tuple) and not is_dataclass:
        # Tuple subclasses (`NamedTuple` / `collections.namedtuple`) are distinct types.
        # One that also carries attributes is not described by its items alone.
        if not _has_undeclared_state(val, frozenset()):
            body = ",".join(key(x) for x in val)
            return f"NT:{_type_tag(val, exact_types)}({body})"
    elif is_dataclass and all(
        dataclasses.is_dataclass(base) or base in _STATELESS_BASES
        for base in ty.__mro__
    ):
        # Structural over every declared field: `repr` may omit `field(repr=False)`
        # members or be overridden, so it cannot stand in for identity. State outside
        # the declared fields is not covered by them, so such instances stay opaque.
        # That includes any non-dataclass base: a native one (`list`,
        # `collections.deque`, `datetime.datetime`, extension types) keeps state at the
        # C level where `_has_undeclared_state` cannot see it, and nothing reliably
        # tells such a base from a pure-Python one.
        names = sorted(f.name for f in dataclasses.fields(val))
        if not _has_undeclared_state(val, set(names)):
            body = ",".join(
                f"{json.dumps(name)}:{key(getattr(val, name))}" for name in names
            )
            return f"DC:{_type_tag(val, exact_types)}{{{body}}}"
    if opaque is not None:
        opaque[0] = True
    return f"O:{ty.__qualname__}:{val!r}"


def _canonical_envelope_key(env: dict[str, Any]) -> tuple[str, str, str]:
    return (env["from"], env["to"], _canonical_value_key(env["event"]))


def _envelope_dedup_keys(
    in_flight: list[dict[str, Any]],
) -> list[tuple[str, str, str] | None]:
    """Per-envelope identity keys used to collapse interchangeable in-flight messages.

    An envelope whose payload contains an opaque value gets `None`: its key is not a
    proof of identity, so it must never be merged with a neighbour. Keys pin the exact
    class of every typed value, so same-named classes are never merged either.
    """
    keys: list[tuple[str, str, str] | None] = []
    for env in in_flight:
        opaque = [False]
        key = _canonical_value_key(env["event"], opaque, exact_types=True)
        keys.append(None if opaque[0] else (env["from"], env["to"], key))
    return keys


def _is_duplicate_of_previous(
    keys: list[tuple[str, str, str] | None], idx: int
) -> bool:
    return idx > 0 and keys[idx] is not None and keys[idx] == keys[idx - 1]


def _canonicalize_network(in_flight: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(in_flight) <= 1:
        return in_flight
    return sorted(in_flight, key=_canonical_envelope_key)


class Network:
    """Fault model and capacity bounds for a multi-machine `System`.

    Fault rates are values in `0.0..=1.0`:
    - In exhaustive BFS mode, any rate `> 0.0` enables the corresponding fault transition.
    - In Fuzz/DST mode, fault rates control category-weighted event sampling.
    """

    __slots__ = (
        "drop_rate",
        "duplicate_rate",
        "_reorder",
        "crash_rate",
        "partition_rate",
        "_max_in_flight",
        "_max_faults",
    )

    def __init__(
        self,
        *,
        drop_rate: float = 0.0,
        duplicate_rate: float = 0.0,
        reorder: bool = False,
        crash_rate: float = 0.0,
        partition_rate: float = 0.0,
        max_in_flight: int = DEFAULT_MAX_IN_FLIGHT,
        max_faults: int | None = None,
    ) -> None:
        self.drop_rate = _validate_rate("drop", drop_rate)
        self.duplicate_rate = _validate_rate("duplicate", duplicate_rate)
        self._reorder = bool(reorder)
        self.crash_rate = _validate_rate("crash", crash_rate)
        self.partition_rate = _validate_rate("partition", partition_rate)
        self._max_in_flight = _validate_non_negative_int("max_in_flight", max_in_flight)
        self._max_faults = (
            None
            if max_faults is None
            else _validate_non_negative_int("max_faults", max_faults)
        )

    @property
    def reorder_enabled(self) -> bool:
        return self._reorder

    @property
    def in_flight_limit(self) -> int:
        return self._max_in_flight

    @property
    def fault_limit(self) -> int | None:
        return self._max_faults

    def drop(self, rate: float) -> Network:
        """Set the message drop rate (`0.0..=1.0`)."""
        return Network(
            drop_rate=_validate_rate("drop", rate),
            duplicate_rate=self.duplicate_rate,
            reorder=self._reorder,
            crash_rate=self.crash_rate,
            partition_rate=self.partition_rate,
            max_in_flight=self._max_in_flight,
            max_faults=self._max_faults,
        )

    def duplicate(self, rate: float) -> Network:
        """Set the message duplication rate (`0.0..=1.0`)."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=_validate_rate("duplicate", rate),
            reorder=self._reorder,
            crash_rate=self.crash_rate,
            partition_rate=self.partition_rate,
            max_in_flight=self._max_in_flight,
            max_faults=self._max_faults,
        )

    def reorder(self, enabled: bool) -> Network:
        """Toggle whether in-flight messages may be delivered out of per-link FIFO order."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=self.duplicate_rate,
            reorder=bool(enabled),
            crash_rate=self.crash_rate,
            partition_rate=self.partition_rate,
            max_in_flight=self._max_in_flight,
            max_faults=self._max_faults,
        )

    def crash(self, rate: float) -> Network:
        """Set the node crash rate (`0.0..=1.0`)."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=self.duplicate_rate,
            reorder=self._reorder,
            crash_rate=_validate_rate("crash", rate),
            partition_rate=self.partition_rate,
            max_in_flight=self._max_in_flight,
            max_faults=self._max_faults,
        )

    def partition(self, rate: float) -> Network:
        """Set the symmetric link partition rate (`0.0..=1.0`)."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=self.duplicate_rate,
            reorder=self._reorder,
            crash_rate=self.crash_rate,
            partition_rate=_validate_rate("partition", rate),
            max_in_flight=self._max_in_flight,
            max_faults=self._max_faults,
        )

    def max_faults(self, limit: int) -> Network:
        """Cap the total number of fault steps (`drop`, `duplicate`, `crash`, `partition`)."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=self.duplicate_rate,
            reorder=self._reorder,
            crash_rate=self.crash_rate,
            partition_rate=self.partition_rate,
            max_in_flight=self._max_in_flight,
            max_faults=_validate_non_negative_int("max_faults", limit),
        )

    def max_in_flight(self, cap: int) -> Network:
        """Set the maximum number of envelopes allowed in flight simultaneously."""
        return Network(
            drop_rate=self.drop_rate,
            duplicate_rate=self.duplicate_rate,
            reorder=self._reorder,
            crash_rate=self.crash_rate,
            partition_rate=self.partition_rate,
            max_in_flight=_validate_non_negative_int("max_in_flight", cap),
            max_faults=self._max_faults,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Network):
            return NotImplemented
        return (
            self.drop_rate == other.drop_rate
            and self.duplicate_rate == other.duplicate_rate
            and self._reorder == other._reorder
            and self.crash_rate == other.crash_rate
            and self.partition_rate == other.partition_rate
            and self._max_in_flight == other._max_in_flight
            and self._max_faults == other._max_faults
        )

    def __repr__(self) -> str:
        return (
            f"Network(drop_rate={self.drop_rate}, duplicate_rate={self.duplicate_rate}, "
            f"reorder={self._reorder}, crash_rate={self.crash_rate}, "
            f"partition_rate={self.partition_rate}, max_in_flight={self._max_in_flight}, "
            f"max_faults={self._max_faults})"
        )


class System:
    """Compose heterogeneous `Machine` instances over a deterministic `Network`.

    Build a heterogeneous system fluently with `.node(...)` and `.route(...)`, then attach
    rules (`.invariant(...)`, `.post(...)`, `.can_always_reach(...)`) and call `.verify()`,
    `.graph()`, `.actor()`, or `.replay()` directly:

        checkout = (
            System(network=Network().drop(0.05).reorder(True))
            .node("client", client_machine)
            .node("order", order_machine)
            .node("ledger", ledger_machine, on_crash=lambda s: ...)
            .route("client", lambda fx: [("order", ...)])
            .route("order", lambda fx: [("ledger", ...)])
        )
    """

    def __init__(
        self,
        network: Network | None = None,
        *,
        external_events: Sequence[tuple[str, Any]] | None = None,
    ) -> None:
        net = Network() if network is None else network
        if not isinstance(net, Network):
            raise TypeError("System `network` must be a Network instance")
        self._network: Network = net
        self._nodes: dict[str, Machine] = {}
        self._crash_handlers: dict[str, Callable[[Any], Any]] = {}
        self._routes: dict[str, list[Callable[[Any], Sequence[tuple[str, Any]]]]] = {}
        self._node_external: dict[str, Sequence[Any] | Callable[[Any], Iterable[Any]]] = {}
        self._system_external: list[tuple[str, Any]] | None = None
        if external_events is not None:
            self._system_external = [(str(to), ev) for to, ev in external_events]
        self._machine: Machine | None = None

    def _ensure_mutable(self) -> None:
        if self._machine is not None:
            raise RuntimeError(
                "Cannot modify System topology (node/route/external) after attaching rules or building"
            )

    def node(
        self,
        node_id: str,
        machine: Machine,
        *,
        on_crash: Callable[[Any], Any] | None = None,
        external_events: Sequence[Any] | Callable[[Any], Iterable[Any]] | None = None,
    ) -> System:
        """Register a named node running `machine` with optional crash recovery and external events."""
        self._ensure_mutable()
        if not isinstance(node_id, str) or not node_id:
            raise TypeError(f"System node_id must be a non-empty str, got {node_id!r}")
        if machine is self:
            raise ValueError("System cannot register itself as a nested node")
        if not isinstance(machine, (Machine, System)):
            raise TypeError(
                f"System node {node_id!r} must be a Machine, got {type(machine).__name__}"
            )
        if node_id in self._nodes:
            raise ValueError(f"Duplicate System node {node_id!r}")
        if on_crash is not None and not callable(on_crash):
            raise TypeError(f"on_crash for node {node_id!r} must be callable")
        normalized_ext: list[Any] | Callable[[Any], Iterable[Any]] | None = None
        if external_events is not None:
            if callable(external_events):
                normalized_ext = external_events
            else:
                if isinstance(external_events, (str, bytes, bytearray)):
                    raise TypeError(
                        "external_events must be a sequence of events or callable, not str/bytes"
                    )
                normalized_ext = list(external_events)
        resolved_machine = machine.to_machine() if isinstance(machine, System) else machine
        self._nodes[node_id] = resolved_machine
        if on_crash is not None:
            self._crash_handlers[node_id] = on_crash
        if normalized_ext is not None:
            self._node_external[node_id] = normalized_ext
        return self

    def route(
        self,
        sender: str,
        fn: Callable[[Any], Sequence[tuple[str, Any]]],
    ) -> System:
        """Register a routing callback `(effect) -> [(dest_node_id, event), ...]` for `sender`."""
        self._ensure_mutable()
        if not isinstance(sender, str) or not sender:
            raise TypeError(f"System route sender must be a non-empty str, got {sender!r}")
        if not callable(fn):
            raise TypeError(f"System route handler for {sender!r} must be callable")
        self._routes.setdefault(sender, []).append(fn)
        return self

    def external(
        self,
        node_id: str,
        events: Sequence[Any] | Callable[[Any], Iterable[Any]],
    ) -> System:
        """Register external events to inject into `node_id`."""
        self._ensure_mutable()
        if not isinstance(node_id, str) or not node_id:
            raise TypeError(f"System external node_id must be a non-empty str, got {node_id!r}")
        if not callable(events):
            if isinstance(events, (str, bytes, bytearray)):
                raise TypeError(
                    "external events must be a sequence of events or callable, not str/bytes"
                )
            events = list(events)
        self._node_external[node_id] = events
        return self

    def to_machine(self) -> Machine:
        """Build (or return the cached) underlying native `Machine` for this `System`."""
        if self._machine is not None:
            return self._machine
        if not self._nodes:
            raise ValueError("System requires at least one node registered via .node(id, machine)")

        sorted_ids = sorted(self._nodes.keys())
        node_transitions: dict[str, Callable[[Any, Any], Any]] = {}
        node_events: dict[str, Callable[[Any], Iterable[Any]]] = {}
        node_terminals: dict[str, Callable[[Any], bool] | None] = {}
        init_nodes: dict[str, dict[str, Any]] = {}
        for nid in sorted_ids:
            m = self._nodes[nid]
            node_transitions[nid] = m.transition
            node_events[nid] = m.events
            node_terminals[nid] = m.terminal
            init_nodes[nid] = {"state": m.init, "alive": True}

        for sender in self._routes:
            if sender not in node_transitions:
                raise KeyError(f"route references unknown sender node {sender!r}")

        for nid in self._node_external:
            if nid not in node_transitions:
                raise KeyError(f"external_events references unknown node {nid!r}")

        sys_ext_list: list[tuple[str, Any]] = []
        if self._system_external is not None:
            for to_str, ev in self._system_external:
                if to_str not in node_transitions:
                    raise KeyError(f"external_events references unknown node {to_str!r}")
                sys_ext_list.append((to_str, ev))

        has_explicit_external = (self._system_external is not None) or bool(self._node_external)
        node_ext_map = dict(self._node_external)
        routes_map = {k: list(v) for k, v in self._routes.items()}
        crash_handlers = dict(self._crash_handlers)

        net = self._network
        max_in_flight = net.in_flight_limit
        max_faults = net.fault_limit
        allow_drop = net.drop_rate > 0.0
        allow_dup = net.duplicate_rate > 0.0
        allow_reorder = net.reorder_enabled
        allow_crash = net.crash_rate > 0.0
        allow_partition = net.partition_rate > 0.0

        def _can_fault(faults_used: int) -> bool:
            return max_faults is None or faults_used < max_faults

        def _next_faults(faults_used: int) -> int:
            return faults_used + 1 if max_faults is not None else 0

        def _finalize_net(in_flight: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return _canonicalize_network(in_flight) if allow_reorder else in_flight

        def _collect_routed(sender: str, effects: Sequence[Any]) -> list[dict[str, Any]]:
            handlers = routes_map.get(sender)
            if not handlers:
                return []
            out: list[dict[str, Any]] = []
            for eff in effects:
                for handler in handlers:
                    routed = handler(eff)
                    if not routed:
                        continue
                    for dest, msg_ev in routed:
                        if dest not in node_transitions:
                            raise KeyError(
                                f"route returned unknown destination node {dest!r}"
                            )
                        out.append({"from": sender, "to": dest, "event": msg_ev})
            return out

        def _transition(
            state: dict[str, Any], event: Any
        ) -> tuple[dict[str, Any], list[Any]] | None:
            if not isinstance(event, tuple) or len(event) < 2:
                return None
            kind = event[0]
            nodes = state["nodes"]
            in_flight = state["network"]
            partitioned = state["partitioned"]
            faults_used = state["faults_used"]

            if kind == "inject" and len(event) == 3:
                _, to, ev = event
                node = nodes.get(to)
                if node is None or not node["alive"]:
                    return None
                res = node_transitions[to](node["state"], ev)
                if res is None:
                    return None
                next_node_state, effects = res
                effects_list = list(effects)
                routed = _collect_routed(to, effects_list)
                if len(in_flight) + len(routed) > max_in_flight:
                    return None
                next_nodes = dict(nodes)
                next_nodes[to] = {"state": next_node_state, "alive": True}
                next_net = _finalize_net([*in_flight, *routed])
                return (
                    {
                        "nodes": next_nodes,
                        "network": next_net,
                        "partitioned": list(partitioned),
                        "faults_used": faults_used,
                    },
                    [(to, eff) for eff in effects_list],
                )

            if kind == "deliver" and len(event) == 2:
                _, idx = event
                if (
                    isinstance(idx, bool)
                    or not isinstance(idx, int)
                    or idx < 0
                    or idx >= len(in_flight)
                ):
                    return None
                env = in_flight[idx]
                src = env["from"]
                dst = env["to"]
                if not allow_reorder:
                    for prev in in_flight[:idx]:
                        if prev["from"] == src and prev["to"] == dst:
                            return None
                if _is_partitioned(partitioned, src, dst):
                    return None
                node = nodes.get(dst)
                if node is None or not node["alive"]:
                    return None
                res = node_transitions[dst](node["state"], env["event"])
                if res is None:
                    next_net = list(in_flight)
                    next_net.pop(idx)
                    return (
                        {
                            "nodes": dict(nodes),
                            "network": _finalize_net(next_net),
                            "partitioned": list(partitioned),
                            "faults_used": faults_used,
                        },
                        [],
                    )
                next_node_state, effects = res
                effects_list = list(effects)
                routed = _collect_routed(dst, effects_list)
                if (len(in_flight) - 1) + len(routed) > max_in_flight:
                    return None
                next_net = list(in_flight)
                next_net.pop(idx)
                next_net.extend(routed)
                next_nodes = dict(nodes)
                next_nodes[dst] = {"state": next_node_state, "alive": True}
                return (
                    {
                        "nodes": next_nodes,
                        "network": _finalize_net(next_net),
                        "partitioned": list(partitioned),
                        "faults_used": faults_used,
                    },
                    [(dst, eff) for eff in effects_list],
                )

            if kind == "drop" and len(event) == 2:
                _, idx = event
                if (
                    not allow_drop
                    or not _can_fault(faults_used)
                    or isinstance(idx, bool)
                    or not isinstance(idx, int)
                    or idx < 0
                    or idx >= len(in_flight)
                ):
                    return None
                next_net = list(in_flight)
                next_net.pop(idx)
                return (
                    {
                        "nodes": dict(nodes),
                        "network": _finalize_net(next_net),
                        "partitioned": list(partitioned),
                        "faults_used": _next_faults(faults_used),
                    },
                    [],
                )

            if kind == "duplicate" and len(event) == 2:
                _, idx = event
                if (
                    not allow_dup
                    or not _can_fault(faults_used)
                    or isinstance(idx, bool)
                    or not isinstance(idx, int)
                    or idx < 0
                    or idx >= len(in_flight)
                    or len(in_flight) >= max_in_flight
                ):
                    return None
                next_net = list(in_flight)
                next_net.insert(idx + 1, dict(in_flight[idx]))
                return (
                    {
                        "nodes": dict(nodes),
                        "network": _finalize_net(next_net),
                        "partitioned": list(partitioned),
                        "faults_used": _next_faults(faults_used),
                    },
                    [],
                )

            if kind == "crash" and len(event) == 2:
                _, nid = event
                if not allow_crash or not _can_fault(faults_used):
                    return None
                node = nodes.get(nid)
                if node is None or not node["alive"]:
                    return None
                next_nodes = dict(nodes)
                handler = crash_handlers.get(nid)
                crashed_state = handler(node["state"]) if handler is not None else node["state"]
                next_nodes[nid] = {"state": crashed_state, "alive": False}
                return (
                    {
                        "nodes": next_nodes,
                        "network": list(in_flight),
                        "partitioned": list(partitioned),
                        "faults_used": _next_faults(faults_used),
                    },
                    [],
                )

            if kind == "restart" and len(event) == 2:
                _, nid = event
                if not allow_crash:
                    return None
                node = nodes.get(nid)
                if node is None or node["alive"]:
                    return None
                next_nodes = dict(nodes)
                next_nodes[nid] = {"state": node["state"], "alive": True}
                return (
                    {
                        "nodes": next_nodes,
                        "network": list(in_flight),
                        "partitioned": list(partitioned),
                        "faults_used": faults_used,
                    },
                    [],
                )

            if kind == "partition" and len(event) == 3:
                _, a, b = event
                if (
                    not allow_partition
                    or not _can_fault(faults_used)
                    or a == b
                    or a not in nodes
                    or b not in nodes
                ):
                    return None
                pair = _canonical_pair(a, b)
                if pair in partitioned:
                    return None
                next_part = sorted([*partitioned, pair])
                return (
                    {
                        "nodes": dict(nodes),
                        "network": list(in_flight),
                        "partitioned": next_part,
                        "faults_used": _next_faults(faults_used),
                    },
                    [],
                )

            if kind == "heal" and len(event) == 3:
                _, a, b = event
                if not allow_partition or a == b:
                    return None
                pair = _canonical_pair(a, b)
                if pair not in partitioned:
                    return None
                next_part = [p for p in partitioned if p != pair]
                return (
                    {
                        "nodes": dict(nodes),
                        "network": list(in_flight),
                        "partitioned": next_part,
                        "faults_used": faults_used,
                    },
                    [],
                )

            return None

        def _events(state: dict[str, Any]) -> list[Any]:
            evts: list[Any] = []
            nodes = state["nodes"]
            in_flight = state["network"]
            partitioned = state["partitioned"]
            can_fault = _can_fault(state["faults_used"])

            # 1. External injections into alive nodes (explicitly registered only)
            if has_explicit_external:
                for to, ev in sys_ext_list:
                    node = nodes.get(to)
                    if node is not None and node["alive"]:
                        evts.append(("inject", to, ev))
                for nid in sorted_ids:
                    src = node_ext_map.get(nid)
                    if src is None:
                        continue
                    node = nodes[nid]
                    if not node["alive"]:
                        continue
                    items = src(node["state"]) if callable(src) else src
                    for ev in items:
                        evts.append(("inject", nid, ev))

            env_keys = _envelope_dedup_keys(in_flight) if allow_reorder else None

            # 2. Network deliveries (canonical sorted bag when reorder=True, per-link FIFO otherwise)
            if allow_reorder:
                assert env_keys is not None
                for idx, env in enumerate(in_flight):
                    if _is_duplicate_of_previous(env_keys, idx):
                        continue
                    dst = env["to"]
                    node = nodes.get(dst)
                    if (
                        node is not None
                        and node["alive"]
                        and not _is_partitioned(partitioned, env["from"], dst)
                    ):
                        evts.append(("deliver", idx))
            else:
                seen_links: set[tuple[str, str]] = set()
                for idx, env in enumerate(in_flight):
                    link = (env["from"], env["to"])
                    if link in seen_links:
                        continue
                    seen_links.add(link)
                    dst = env["to"]
                    node = nodes.get(dst)
                    if (
                        node is not None
                        and node["alive"]
                        and not _is_partitioned(partitioned, env["from"], dst)
                    ):
                        evts.append(("deliver", idx))

            # 3. Message drops (gated by drop_rate > 0 and max_faults)
            if can_fault and allow_drop:
                for idx in range(len(in_flight)):
                    if env_keys is not None and _is_duplicate_of_previous(env_keys, idx):
                        continue
                    evts.append(("drop", idx))

            # 4. Message duplications (gated by duplicate_rate > 0, max_in_flight, and max_faults)
            if can_fault and allow_dup and len(in_flight) < max_in_flight:
                for idx in range(len(in_flight)):
                    if env_keys is not None and _is_duplicate_of_previous(env_keys, idx):
                        continue
                    evts.append(("duplicate", idx))

            # 5. Node crashes (gated by max_faults) and restarts (always allowed when crash_rate > 0)
            if allow_crash:
                for nid in sorted_ids:
                    if nodes[nid]["alive"]:
                        if can_fault:
                            evts.append(("crash", nid))
                    else:
                        evts.append(("restart", nid))

            # 6. Link partitions (gated by max_faults) and heals (always allowed when partition_rate > 0)
            if allow_partition:
                for i in range(len(sorted_ids)):
                    for j in range(i + 1, len(sorted_ids)):
                        pair = (sorted_ids[i], sorted_ids[j])
                        if pair in partitioned:
                            evts.append(("heal", pair[0], pair[1]))
                        elif can_fault:
                            evts.append(("partition", pair[0], pair[1]))

            return evts

        def _is_terminal(state: dict[str, Any]) -> bool:
            if state["network"]:
                return False
            for nid, node in state["nodes"].items():
                if not node["alive"]:
                    return False
                term_fn = node_terminals[nid]
                if term_fn is None or not bool(term_fn(node["state"])):
                    return False
            return True

        def _phase(state: dict[str, Any]) -> str:
            if _is_terminal(state):
                return "terminal"
            any_crashed = any(not n["alive"] for n in state["nodes"].values())
            any_part = bool(state["partitioned"])
            if any_crashed and any_part:
                return "degraded"
            if any_crashed:
                return "crashed"
            if any_part:
                return "partitioned"
            return "running"

        init_state = {
            "nodes": init_nodes,
            "network": [],
            "partitioned": [],
            "faults_used": 0,
        }
        m = Machine(
            init_state,
            _transition,
            _events,
            phase=_phase,
            terminal=_is_terminal,
        )
        m._set_fuzz_network(
            net.drop_rate,
            net.duplicate_rate,
            net.reorder_enabled,
            net.crash_rate,
            net.partition_rate,
            net.in_flight_limit,
            net.fault_limit,
        )
        self._machine = m
        return m

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or not hasattr(Machine, name):
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")
        if self._machine is not None:
            return getattr(self._machine, name)
        cls_attr = getattr(Machine, name)
        if callable(cls_attr):
            def _deferred(*args: Any, **kwargs: Any) -> Any:
                return getattr(self.to_machine(), name)(*args, **kwargs)
            return _deferred
        return getattr(self.to_machine(), name)
