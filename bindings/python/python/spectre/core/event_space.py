from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import dataclasses
from enum import Enum, Flag
import itertools
import math
import sys
import types
from typing import Any, Literal, Optional, Union, get_args, get_origin, get_type_hints

_UNION_TYPE = getattr(types, "UnionType", None)
_FIELD_INITVAR = getattr(dataclasses, "_FIELD_INITVAR", None)
_FIELD_CLASSVAR = getattr(dataclasses, "_FIELD_CLASSVAR", None)
_MISSING = object()
_MAX_FLAG_BITS = 16


class _UnboundedTypeError(ValueError):
    """Internal marker for a directly unbounded leaf type."""


def _iter_slots(cls: type[Any]) -> tuple[str, ...]:
    names: list[str] = []
    seen: set[str] = set()
    for base in cls.__mro__:
        slots = base.__dict__.get("__slots__")
        if not slots:
            continue
        if isinstance(slots, str):
            slots = (slots,)
        for name in slots:
            if name not in ("__dict__", "__weakref__") and name not in seen:
                seen.add(name)
                names.append(name)
    return tuple(names)


def _structural_key(item: Any, _seen_ids: frozenset[int] = frozenset()) -> Any:
    """Return a hashable, type-aware structural key for deduplication.

    Unlike ``(type(item), item)``, this never collapses distinct values that
    compare equal in Python (e.g. ``1`` vs ``True`` vs ``1.0``, ``0.0`` vs
    ``-0.0``, ``(IntEnum.A,)`` vs ``(1,)``, dataclass ``field(compare=False)``,
    or classes with custom ``__eq__``).
    """
    if item is None:
        return ("none",)

    item_type = type(item)
    if item_type is bool:
        return ("bool", item)
    if item_type is int:
        return ("int", item)
    if item_type is float:
        if math.isnan(item):
            return ("float_nan",)
        return ("float", item, math.copysign(1.0, item))
    if item_type is complex:
        return (
            "complex",
            _structural_key(item.real, _seen_ids),
            _structural_key(item.imag, _seen_ids),
        )
    if item_type in (str, bytes):
        return ("scalar", item_type, item)
    if item_type is bytearray:
        return ("bytearray", bytes(item))

    if isinstance(item, Enum):
        if isinstance(item, Flag):
            return ("flag", item_type, item.value)
        return ("enum", item_type, item.name)

    if item_type is tuple:
        return ("tuple", tuple(_structural_key(x, _seen_ids) for x in item))

    obj_id = id(item)
    if obj_id in _seen_ids:
        return ("cycle", item_type, obj_id)
    next_seen = _seen_ids | {obj_id}

    if item_type is list:
        return ("list", tuple(_structural_key(x, next_seen) for x in item))
    if item_type is dict:
        return (
            "dict",
            tuple(
                (_structural_key(k, next_seen), _structural_key(v, next_seen))
                for k, v in item.items()
            ),
        )
    if isinstance(item, (set, frozenset)):
        return ("set", item_type, frozenset(_structural_key(x, next_seen) for x in item))

    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        dc_fields = dataclasses.fields(item)
        field_names = {f.name for f in dc_fields}
        field_keys = tuple(
            (f.name, _structural_key(getattr(item, f.name, _MISSING), next_seen))
            for f in dc_fields
        )
        extra_keys: tuple[tuple[str, Any], ...] = ()
        item_dict = getattr(item, "__dict__", None)
        if isinstance(item_dict, dict):
            extras = [
                (k, _structural_key(v, next_seen))
                for k, v in item_dict.items()
                if k not in field_names
            ]
            if extras:
                extra_keys = tuple(extras)
        return ("dataclass", item_type, field_keys, extra_keys)

    # Custom user objects (including ones with custom __eq__): inspect state
    # structurally instead of delegating to __eq__.
    item_dict = getattr(item, "__dict__", None)
    slot_names = _iter_slots(item_type) if item_type.__module__ != "builtins" else ()
    if (isinstance(item_dict, dict) and item_dict) or slot_names:
        dict_keys = (
            tuple((k, _structural_key(v, next_seen)) for k, v in item_dict.items())
            if isinstance(item_dict, dict)
            else ()
        )
        slot_keys = tuple(
            (name, _structural_key(getattr(item, name, _MISSING), next_seen))
            for name in slot_names
        )
        return ("object", item_type, dict_keys, slot_keys)

    try:
        hash(item)
        return ("hashable", item_type, item)
    except TypeError:
        return ("unhashable", item_type, obj_id)


def _dedup_preserve_order(items: Iterable[Any]) -> list[Any]:
    out: list[Any] = []
    seen: set[Any] = set()
    for item in items:
        key = _structural_key(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _materialize_domain(name: str, values: Any) -> list[Any]:
    if isinstance(values, (set, frozenset)):
        raise ValueError(
            f"domain for field {name!r} must be an ordered iterable, not unordered "
            f"{type(values).__name__}; pass a list or tuple instead"
        )
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Iterable):
        raise ValueError(
            f"domain for field {name!r} must be a non-empty iterable of values (not {type(values).__name__})"
        )
    materialized = _dedup_preserve_order(values)
    if not materialized:
        raise ValueError(f"domain for field {name!r} must not be empty")
    return materialized


def _enumerate_flag(spec: type[Flag], context: str) -> list[Any]:
    if not spec.__members__:
        raise ValueError(f"cannot enumerate empty Flag {spec.__name__!r} ({context})")

    single_bits: list[Flag] = []
    seen_bit_values: set[int] = set()
    for member in spec.__members__.values():
        val = member.value
        if isinstance(val, int) and val > 0 and (val & (val - 1)) == 0:
            if val not in seen_bit_values:
                seen_bit_values.add(val)
                single_bits.append(member)

    covered_mask = 0
    for bit in single_bits:
        covered_mask |= bit.value

    for member in spec.__members__.values():
        val = member.value
        if not isinstance(val, int) or val < 0 or (val & ~covered_mask) != 0:
            raise ValueError(
                f"Flag {spec.__name__!r} has member {member.name!r} with value {val!r} "
                f"not composed of declared single-bit flags ({context}); pass an explicit domain override"
            )

    if len(single_bits) > _MAX_FLAG_BITS:
        raise ValueError(
            f"Flag {spec.__name__!r} has {len(single_bits)} single-bit flags "
            f"(2^{len(single_bits)} combinations exceeds cap of 2^{_MAX_FLAG_BITS}) ({context}); "
            f"pass an explicit domain override"
        )

    out: list[Any] = []
    for mask in range(1 << len(single_bits)):
        combined = spec(0)
        for idx, bit in enumerate(single_bits):
            if mask & (1 << idx):
                combined |= bit
        out.append(combined)
    return out


def _unwrap_initvar(annotation: Any) -> Any:
    if isinstance(annotation, dataclasses.InitVar):
        return annotation.type
    if get_origin(annotation) is dataclasses.InitVar:
        args = get_args(annotation)
        return args[0] if args else Any
    return annotation


def _resolve_dataclass_hints(cls: type[Any]) -> dict[str, Any]:
    try:
        return get_type_hints(cls)
    except Exception:
        # Fallback for local dataclasses defined inside functions with
        # `from __future__ import annotations`.
        hints: dict[str, Any] = {}
        builtins_ns: dict[str, Any] = {
            "bool": bool,
            "int": int,
            "str": str,
            "float": float,
            "bytes": bytes,
            "None": None,
            "Any": Any,
            "InitVar": dataclasses.InitVar,
            "Literal": Literal,
            "Optional": Optional,
            "Union": Union,
        }
        # Resolve each class in MRO using its own defining module's globals so
        # inherited annotations resolve in their declaring module.
        for base in reversed(cls.__mro__):
            base_fields = getattr(base, "__dataclass_fields__", None)
            if not base_fields:
                continue
            base_globals = vars(sys.modules.get(base.__module__, types.ModuleType("__empty__")))
            merged_ns = {**builtins_ns, **base_globals}
            for fname, field in base_fields.items():
                ann = field.type
                if isinstance(ann, str):
                    try:
                        hints[fname] = eval(ann, merged_ns)  # noqa: S307
                    except Exception:
                        hints[fname] = ann
                else:
                    hints[fname] = ann
        return hints


def _dataclass_init_fields(cls: type[Any]) -> list[dataclasses.Field[Any]]:
    all_fields = getattr(cls, "__dataclass_fields__", {})
    result: list[dataclasses.Field[Any]] = []
    for field in all_fields.values():
        field_type = getattr(field, "_field_type", None)
        if _FIELD_CLASSVAR is not None and field_type is _FIELD_CLASSVAR:
            continue
        is_initvar = _FIELD_INITVAR is not None and field_type is _FIELD_INITVAR
        if field.init or is_initvar:
            result.append(field)
    return result


def _resolve_field_domain_key(
    cls: type[Any],
    field_name: str,
    domains: dict[str, Any],
    domain_matches: dict[str, set[tuple[type[Any], str]]],
) -> str | None:
    qual_key = f"{cls.__qualname__}.{field_name}"
    short_key = f"{cls.__name__}.{field_name}"

    matched_key: str | None = None
    is_bare = False
    if qual_key in domains:
        matched_key = qual_key
    elif short_key in domains:
        matched_key = short_key
    elif field_name in domains:
        matched_key = field_name
        is_bare = True

    if matched_key is None:
        return None

    targets = domain_matches.setdefault(matched_key, set())
    targets.add((cls, field_name))
    if len(targets) > 1:
        names = sorted(f"{c.__name__}.{fname}" for c, fname in targets)
        if is_bare:
            suggestions = ", ".join(f"{n!r}" for n in names)
            raise ValueError(
                f"ambiguous unqualified domain override {matched_key!r} matches multiple fields "
                f"({', '.join(names)}); qualify with e.g. {suggestions}"
            )
        qual_names = sorted(f"{c.__qualname__}.{fname}" for c, fname in targets)
        raise ValueError(
            f"ambiguous domain override {matched_key!r} matches multiple fields "
            f"({', '.join(qual_names)}); use fully qualified names"
        )
    return matched_key


def _enumerate_type(
    spec: Any,
    domains: dict[str, Any],
    cached_domains: dict[str, list[Any]],
    used_domains: set[str],
    domain_matches: dict[str, set[tuple[type[Any], str]]],
    active_dataclasses: frozenset[type[Any]],
    context: str,
) -> list[Any]:
    if spec is None or spec is type(None):
        return [None]

    if spec is bool:
        return [False, True]

    origin = get_origin(spec)

    if origin is Literal:
        args = get_args(spec)
        if not args:
            raise ValueError(f"cannot enumerate empty Literal ({context})")
        return _dedup_preserve_order(args)

    if origin is Union or (_UNION_TYPE is not None and origin is _UNION_TYPE):
        members = get_args(spec)
        if not members:
            raise ValueError(f"cannot enumerate empty Union ({context})")
        out: list[Any] = []
        for member in members:
            branch = _enumerate_type(
                member,
                domains,
                cached_domains,
                used_domains,
                domain_matches,
                active_dataclasses,
                context,
            )
            if not branch:
                raise ValueError(f"event variant {member!r} produced 0 events ({context})")
            out.extend(branch)
        return _dedup_preserve_order(out)

    if isinstance(spec, type) and issubclass(spec, Enum):
        if issubclass(spec, Flag):
            return _enumerate_flag(spec, context)
        members = list(spec)
        if not members:
            raise ValueError(f"cannot enumerate empty Enum {spec.__name__!r} ({context})")
        return members

    if isinstance(spec, type) and dataclasses.is_dataclass(spec):
        if spec in active_dataclasses:
            raise _UnboundedTypeError(
                f"recursive dataclass {spec.__name__!r} is not finite ({context})"
            )
        next_active = active_dataclasses | {spec}
        hints = _resolve_dataclass_hints(spec)
        init_fields = _dataclass_init_fields(spec)
        if not init_fields:
            return [spec()]

        field_names: list[str] = []
        field_domains: list[list[Any]] = []
        for field in init_fields:
            field_names.append(field.name)
            field_ctx = f"{spec.__name__}.{field.name}"
            dom_key = _resolve_field_domain_key(spec, field.name, domains, domain_matches)
            if dom_key is not None:
                if dom_key not in cached_domains:
                    cached_domains[dom_key] = _materialize_domain(dom_key, domains[dom_key])
                used_domains.add(dom_key)
                field_domains.append(cached_domains[dom_key])
            else:
                field_type = _unwrap_initvar(hints.get(field.name, field.type))
                try:
                    values = _enumerate_type(
                        field_type,
                        domains,
                        cached_domains,
                        used_domains,
                        domain_matches,
                        next_active,
                        field_ctx,
                    )
                except _UnboundedTypeError as err:
                    raise ValueError(
                        f"cannot auto-enumerate unbounded field {field_ctx!r} "
                        f"(type {field_type!r}); pass `{field.name}=...` or "
                        f"`{{{field_ctx!r}: ...}}` to event_space()"
                    ) from err
                if not values:
                    raise ValueError(f"field {field_ctx!r} produced 0 values")
                field_domains.append(values)

        return [
            spec(**dict(zip(field_names, combo)))
            for combo in itertools.product(*field_domains)
        ]

    if isinstance(spec, Sequence) and not isinstance(spec, (str, bytes, bytearray)):
        if len(spec) == 0:
            raise ValueError(f"cannot enumerate empty event sequence ({context})")
        out = []
        for member in spec:
            branch = _enumerate_type(
                member,
                domains,
                cached_domains,
                used_domains,
                domain_matches,
                active_dataclasses,
                context,
            )
            if not branch:
                raise ValueError(f"event variant {member!r} produced 0 events ({context})")
            out.extend(branch)
        return _dedup_preserve_order(out)

    raise _UnboundedTypeError(
        f"cannot auto-enumerate unbounded or unsupported event type {spec!r} ({context})"
    )


def event_space(
    spec: Any,
    domains: Mapping[str, Any] | None = None,
    /,
    **kw_domains: Any,
) -> list[Any]:
    """Enumerate all concrete events for a finite type specification.

    Supports:
    - ``Enum`` subclasses (non-empty)
    - ``Flag`` / ``IntFlag`` subclasses (all ``2^n`` combinations of declared
      single-bit members, capped at 16 bits)
    - ``bool`` (``[False, True]``)
    - ``Literal[...]`` (non-empty)
    - ``Optional[T]`` / ``Union[...]`` / ``A | B``
    - ``dataclass`` types (including ``InitVar`` parameters and nested dataclasses)
      taking the Cartesian product with any domain overrides
    - non-empty sequences (``list`` / ``tuple``) of the above

    Domain overrides may be passed as keyword arguments (``qty=range(1, 4)``) or
    via an optional positional mapping supporting qualified ``"ClassName.field"``
    keys (``event_space(A, {"A.level": [7]})``).

    Raises ``ValueError`` loudly if any field has an unbounded type or recursive
    dataclass cycle without an explicit bounded domain override, if a domain
    override is empty/non-iterable/unordered (``set``/``frozenset``), if an
    unqualified domain override matches multiple distinct fields, if an unknown
    domain key is passed, or if the spec or any variant produces 0 events.
    """
    merged_domains: dict[str, Any] = {}
    if domains is not None:
        if not isinstance(domains, Mapping):
            raise ValueError(
                f"domains mapping for event_space() must be a mapping (not {type(domains).__name__})"
            )
        for key, value in domains.items():
            if not isinstance(key, str) or not key:
                raise ValueError(f"domain override key must be a non-empty string (got {key!r})")
            merged_domains[key] = value
    for key, value in kw_domains.items():
        if key in merged_domains:
            raise ValueError(f"duplicate domain override key {key!r} for event_space()")
        merged_domains[key] = value

    cached_domains: dict[str, list[Any]] = {}
    used_domains: set[str] = set()
    domain_matches: dict[str, set[tuple[type[Any], str]]] = {}
    result = _enumerate_type(
        spec,
        merged_domains,
        cached_domains,
        used_domains,
        domain_matches,
        frozenset(),
        "root",
    )
    if not result:
        raise ValueError("event_space() produced 0 events")
    unused = sorted(set(merged_domains.keys()) - used_domains)
    if unused:
        raise ValueError(f"unknown domain override(s) for event_space(): {', '.join(unused)}")
    return result
