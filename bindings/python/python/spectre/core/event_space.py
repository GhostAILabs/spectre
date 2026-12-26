from __future__ import annotations

from collections.abc import Iterable, Sequence
import dataclasses
from enum import Enum, Flag
import itertools
import sys
import types
from typing import Any, Literal, Optional, Union, get_args, get_origin, get_type_hints

_UNION_TYPE = getattr(types, "UnionType", None)
_FIELD_INITVAR = getattr(dataclasses, "_FIELD_INITVAR", None)
_FIELD_CLASSVAR = getattr(dataclasses, "_FIELD_CLASSVAR", None)


class _UnboundedTypeError(ValueError):
    """Internal marker for a directly unbounded leaf type."""


def _dedup_preserve_order(items: Iterable[Any]) -> list[Any]:
    out: list[Any] = []
    seen_hashable: set[Any] = set()
    seen_unhashable: list[Any] = []
    for item in items:
        try:
            key = (type(item), item)
            if key in seen_hashable:
                continue
            seen_hashable.add(key)
        except TypeError:
            if any(type(prev) is type(item) and prev == item for prev in seen_unhashable):
                continue
            seen_unhashable.append(item)
        out.append(item)
    return out


def _materialize_domain(name: str, values: Any) -> list[Any]:
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Iterable):
        raise ValueError(
            f"domain for field {name!r} must be a non-empty iterable of values (not {type(values).__name__})"
        )
    materialized = _dedup_preserve_order(values)
    if not materialized:
        raise ValueError(f"domain for field {name!r} must not be empty")
    return materialized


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


def _enumerate_type(
    spec: Any,
    domains: dict[str, Any],
    cached_domains: dict[str, list[Any]],
    used_domains: set[str],
    active_dataclasses: frozenset[type[Any]],
    context: str,
) -> list[Any]:
    if spec is None or spec is type(None):
        return [None]

    if spec is bool:
        return [False, True]

    origin = get_origin(spec)

    if origin is Literal:
        return _dedup_preserve_order(get_args(spec))

    if origin is Union or (_UNION_TYPE is not None and origin is _UNION_TYPE):
        out: list[Any] = []
        for member in get_args(spec):
            out.extend(
                _enumerate_type(
                    member,
                    domains,
                    cached_domains,
                    used_domains,
                    active_dataclasses,
                    context,
                )
            )
        return _dedup_preserve_order(out)

    if isinstance(spec, type) and issubclass(spec, Enum):
        if issubclass(spec, Flag):
            return _dedup_preserve_order(spec.__members__.values())
        return list(spec)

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
            if field.name in domains:
                if field.name not in cached_domains:
                    cached_domains[field.name] = _materialize_domain(
                        field.name, domains[field.name]
                    )
                used_domains.add(field.name)
                field_domains.append(cached_domains[field.name])
            else:
                field_type = _unwrap_initvar(hints.get(field.name, field.type))
                field_ctx = f"{spec.__name__}.{field.name}"
                try:
                    values = _enumerate_type(
                        field_type,
                        domains,
                        cached_domains,
                        used_domains,
                        next_active,
                        field_ctx,
                    )
                except _UnboundedTypeError as err:
                    raise ValueError(
                        f"cannot auto-enumerate unbounded field {field_ctx!r} "
                        f"(type {field_type!r}); pass `{field.name}=...` to event_space()"
                    ) from err
                field_domains.append(values)

        return [
            spec(**dict(zip(field_names, combo)))
            for combo in itertools.product(*field_domains)
        ]

    if isinstance(spec, Sequence) and not isinstance(spec, (str, bytes, bytearray)):
        out = []
        for member in spec:
            out.extend(
                _enumerate_type(
                    member,
                    domains,
                    cached_domains,
                    used_domains,
                    active_dataclasses,
                    context,
                )
            )
        return _dedup_preserve_order(out)

    raise _UnboundedTypeError(
        f"cannot auto-enumerate unbounded or unsupported event type {spec!r} ({context})"
    )


def event_space(spec: Any, /, **domains: Any) -> list[Any]:
    """Enumerate all concrete events for a finite type specification.

    Supports:
    - ``Enum`` / ``Flag`` / ``IntFlag`` subclasses
    - ``bool`` (``[False, True]``)
    - ``Literal[...]``
    - ``Optional[T]`` / ``Union[...]`` / ``A | B``
    - ``dataclass`` types (including ``InitVar`` parameters and nested dataclasses)
      taking the Cartesian product with any keyword domain overrides
    - sequences (``list`` / ``tuple``) of the above

    Raises ``ValueError`` loudly if any field has an unbounded type (such as
    ``int`` or ``str``) or recursive dataclass cycle without an explicit bounded
    domain override, if a domain override is empty/non-iterable, or if an unknown
    domain keyword is passed.
    """
    cached_domains: dict[str, list[Any]] = {}
    used_domains: set[str] = set()
    result = _enumerate_type(spec, domains, cached_domains, used_domains, frozenset(), "root")
    unused = sorted(set(domains.keys()) - used_domains)
    if unused:
        raise ValueError(f"unknown domain override(s) for event_space(): {', '.join(unused)}")
    return result
