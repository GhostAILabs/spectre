"""Cross-language NDJSON stdio worker for `spectre-worker/v1`."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import redirect_stdout
import io
import json
import math
import sys
from typing import Any, TextIO

_PROTOCOL_VERSION = 1
_MAX_SAFE_INT = (1 << 53) - 1


def _validate_json(value: Any, seen: set[int]) -> None:
    t = type(value)
    if t in (type(None), bool, str):
        return
    if t is int:
        if not (-_MAX_SAFE_INT <= value <= _MAX_SAFE_INT):
            raise TypeError(f"integer {value} exceeds JSON safe-integer bounds (±{_MAX_SAFE_INT})")
        return
    if t is float:
        if math.isnan(value) or math.isinf(value):
            raise TypeError(f"cannot serialize non-finite float ({value!r})")
        if value.is_integer() and abs(value) > _MAX_SAFE_INT:
            raise TypeError(f"integer {value} exceeds JSON safe-integer bounds (±{_MAX_SAFE_INT})")
        if value == 0.0 and math.copysign(1.0, value) < 0:
            raise TypeError("cannot serialize -0.0; normalize to 0.0")
        return
    if t in (list, dict):
        obj_id = id(value)
        if obj_id in seen:
            raise TypeError("cannot serialize cyclic values")
        seen.add(obj_id)
        try:
            if t is list:
                for item in value:
                    _validate_json(item, seen)
            else:
                for k, v in value.items():
                    if type(k) is not str:
                        raise TypeError(f"requires plain str dict keys, got {type(k).__name__}")
                    _validate_json(v, seen)
        finally:
            seen.remove(obj_id)
        return
    raise TypeError(f"cannot serialize value of type `{t.__name__}`; use plain JSON types")


def _canonical_json(value: Any) -> str:
    _validate_json(value, set())
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _is_machine_like(obj: Any) -> bool:
    return hasattr(obj, "init") and callable(getattr(obj, "transition", None)) and callable(getattr(obj, "phase", None))


def _encode_wire_state(machine: Any, state: Any, effects_json: str | None = None) -> str:
    state_json = _canonical_json(state)
    normalized = json.loads(state_json)
    phase = json.dumps(str(machine.phase(normalized)))
    term_fn = getattr(machine, "terminal", None)
    term_s = "true" if (callable(term_fn) and bool(term_fn(normalized))) else "false"
    fx = f',"effects":{effects_json}' if effects_json is not None else ""
    return f'{{"state":{state_json},"phase":{phase},"terminal":{term_s}{fx}}}'


def _create_line_handler(machines: Mapping[str, Any]) -> Callable[[Any], str]:
    if not isinstance(machines, Mapping) or not machines:
        raise TypeError("serve(machines) requires a non-empty mapping of names to Machine instances")
    registry: dict[str, tuple[Any, Callable[[Any], Any] | None]] = {}
    names = sorted(machines.keys())
    for name in names:
        entry = machines[name]
        if _is_machine_like(entry):
            registry[name] = (entry, None)
        elif isinstance(entry, Mapping) and _is_machine_like(entry.get("machine")):
            on_crash = entry.get("on_crash")
            if on_crash is not None and not callable(on_crash):
                raise TypeError(f"serve(): on_crash for {name!r} must be callable")
            registry[name] = (entry["machine"], on_crash)
        else:
            raise TypeError(f"serve(): entry {name!r} must be a Machine or {{'machine': m, 'on_crash'?: fn}}")
    names_json = json.dumps(names, separators=(",", ":"))

    def handle(req: Any) -> str:
        try:
            if not isinstance(req, dict) or type(req.get("op")) is not str:
                return '{"ok":false,"error":"invalid request: missing string `op` field"}'
            op = req["op"]
            if op == "hello":
                if req.get("v") != _PROTOCOL_VERSION:
                    err = f"unsupported protocol version {req.get('v')!r}"
                    return f'{{"ok":false,"error":{json.dumps(err)}}}'
                return f'{{"ok":true,"result":{{"v":{_PROTOCOL_VERSION},"machines":{names_json}}}}}'
            name = req.get("machine")
            if type(name) is not str or name not in registry:
                raise KeyError(f"unknown machine {name!r} (available: {', '.join(names)})")
            machine, on_crash = registry[name]
            if op == "init":
                return f'{{"ok":true,"result":{_encode_wire_state(machine, machine.init)}}}'
            if op == "step":
                if "state" not in req or "event" not in req:
                    return '{"ok":false,"error":"step request requires `state` and `event` fields"}'
                out = machine.transition(req["state"], req["event"])
                if out is None:
                    return '{"ok":true,"result":null}'
                if not isinstance(out, (tuple, list)) or len(out) != 2 or not isinstance(out[1], (list, tuple)):
                    raise TypeError("transition() must return None or (next_state, effects_list)")
                return f'{{"ok":true,"result":{_encode_wire_state(machine, out[0], _canonical_json(list(out[1])))}}}'
            if op == "crash":
                if "state" not in req:
                    return '{"ok":false,"error":"crash request requires `state` field"}'
                nxt = on_crash(req["state"]) if on_crash is not None else req["state"]
                return f'{{"ok":true,"result":{_encode_wire_state(machine, nxt)}}}'
            return f'{{"ok":false,"error":{json.dumps(f"unknown op {op!r}")}}}'
        except Exception as exc:
            return f'{{"ok":false,"error":{json.dumps(str(exc))}}}'

    return handle


def serve(
    machines: Mapping[str, Any],
    *,
    input: TextIO | None = None,
    output: TextIO | None = None,
    stderr: TextIO | None = None,
) -> None:
    """Serve Spectre `Machine` instances over NDJSON stdio (`spectre-worker/v1`)."""
    handle = _create_line_handler(machines)
    in_s = input
    detach_input = False
    if in_s is None:
        if hasattr(sys.stdin, "buffer"):
            in_s = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="strict")
            detach_input = True
        else:
            in_s = sys.stdin
    out_s = output
    detach_output = False
    if out_s is None:
        if hasattr(sys.stdout, "buffer"):
            out_s = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n")
            detach_output = True
        else:
            out_s = sys.stdout
    err_s = sys.stderr if stderr is None else stderr
    try:
        for raw_line in in_s:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception as exc:
                resp = f'{{"ok":false,"error":{json.dumps(f"invalid JSON request: {exc}")}}}'
            else:
                with redirect_stdout(err_s):
                    resp = handle(req)
            out_s.write(resp + "\n")
            out_s.flush()
    finally:
        if detach_input:
            in_s.detach()
        if detach_output:
            out_s.flush()
            out_s.detach()


__all__ = ["serve"]
