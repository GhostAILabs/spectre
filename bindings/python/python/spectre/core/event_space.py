from __future__ import annotations

from collections.abc import Iterable, Sequence
import dataclasses
from enum import Enum
import itertools
import sys
import types
from typing import Any, Literal, Optional, Union, get_args, get_origin, get_type_hints

_UNION_TYPE = getattr(types, "UnionType", None)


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


def _resolve_dataclass_hints(cls: type[Any]) -> dict[str, Any]:
    globalns = vars(sys.modules.get(cls.__module__, types.ModuleType("__empty__")))
    try:
        return get_type_hints(cls, globalns=globalns)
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
            "Literal": Literal,
            "Optional": Optional,
            "Union": Union,
        }
        merged_ns = {**builtins_ns, **globalns}
        for field in dataclasses.fields(cls):
            ann = field.type
            if isinstance(ann, str):
                try:
                    hints[field.name] = eval(ann, merged_ns)  # noqa: S307
                except Exception:
                    hints[field.name] = ann
            else:
                hints[field.name] = ann
        return hints


def _enumerate_type(
    spec: Any,
    domains: dict[str, Any],
    used_domains: set[str],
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
            out.extend(_enumerate_type(member, domains, used_domains, context))
        return _dedup_preserve_order(out)

    if isinstance(spec, type) and issubclass(spec, Enum):
        return list(spec)

    if isinstance(spec, type) and dataclasses.is_dataclass(spec):
        hints = _resolve_dataclass_hints(spec)
        init_fields = [f for f in dataclasses.fields(spec) if f.init]
        if not init_fields:
            return [spec()]

        field_names: list[str] = []
        field_domains: list[list[Any]] = []
        for field in init_fields:
            field_names.append(field.name)
            if field.name in domains:
                used_domains.add(field.name)
                field_domains.append(_materialize_domain(field.name, domains[field.name]))
            else:
                field_type = hints.get(field.name, field.type)
                field_ctx = f"{spec.__name__}.{field.name}"
                try:
                    values = _enumerate_type(field_type, domains, used_domains, field_ctx)
                except ValueError as err:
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
            out.extend(_enumerate_type(member, domains, used_domains, context))
        return _dedup_preserve_order(out)

    raise ValueError(
        f"cannot auto-enumerate unbounded or unsupported event type {spec!r} ({context})"
    )


def event_space(spec: Any, **domains: Any) -> list[Any]:
    """Enumerate all concrete events for a finite type specification.

    Supports:
    - ``Enum`` subclasses (all members in declaration order)
    - ``bool`` (``[False, True]``)
    - ``Literal[...]``
    - ``Optional[T]`` / ``Union[...]`` / ``A | B``
    - ``dataclass`` types (recursively enumerating finite fields and taking the
      Cartesian product with any keyword domain overrides)
    - sequences (``list`` / ``tuple``) of the above

    Raises ``ValueError`` loudly if any field has an unbounded type (such as
    ``int`` or ``str``) without an explicit bounded domain override, if a domain
    override is empty/non-iterable, or if an unknown domain keyword is passed.
    """
    used_domains: set[str] = set()
    result = _enumerate_type(spec, domains, used_domains, "root")
    unused = sorted(set(domains.keys()) - used_domains)
    if unused:
        raise ValueError(f"unknown domain override(s) for event_space(): {', '.join(unused)}")
    return result
