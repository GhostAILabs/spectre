from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import contextvars
import dataclasses
import enum as _enum
import operator
import sys
from typing import Any, Generic, TypeVar

from ._native import (
    BuiltIn,
    Cvc5,
    SmtConfig,
    SmtProof as _NativeSmtProof,
    SmtReport,
    SymBool,
    SymInt,
    Z3,
)

_T = TypeVar("_T")
_S = TypeVar("_S")
_Fx = TypeVar("_Fx")

_SYMBOLIC_MODE: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_spectre_smt_symbolic_mode", default=False
)

_I32_MIN, _I32_MAX, _U32_MAX = -(1 << 31), (1 << 31) - 1, (1 << 32) - 1
_I64_MIN, _I64_MAX, _U64_MAX = -(1 << 63), (1 << 63) - 1, (1 << 64) - 1


def _opaque_error(name: Any) -> TypeError:
    return TypeError(
        f"Non-SMT field {name!r} cannot be accessed during symbolic SMT extraction; "
        "use an smt.* type (smt.I64, smt.U64, smt.I32, smt.U32, smt.Int, smt.Bool, smt.Enum)"
    )


class _SmtValue:
    """Base marker for dual-mode SMT field values."""

    _SMT_BOUNDS: tuple[int, int] | None = None

    @classmethod
    def _sym_placeholder(cls, name: str) -> _SmtValue:
        raise NotImplementedError

    def _smt_bounds(self) -> tuple[int, int] | None:
        return self._SMT_BOUNDS

    def _smt_concrete(self) -> int:
        raise NotImplementedError

    def _smt_expr(self) -> SymInt:
        raise NotImplementedError

    def _smt_make_sym(self, name: str) -> _SmtValue:
        raise NotImplementedError


def _as_bool(val: Any) -> Bool:
    if isinstance(val, Bool):
        return val
    if isinstance(val, bool):
        return Bool(val)
    if isinstance(val, SymBool):
        return Bool._from_sym(val)
    raise TypeError(f"expected smt.Bool or bool, got {type(val).__name__}")


class Bool(_SmtValue):
    """Dual-mode boolean (`bool` concretely; `{0, 1}` formula symbolically)."""

    _SMT_BOUNDS = (0, 1)

    def __init__(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise TypeError(f"smt.Bool expects bool, got {type(value).__name__}")
        self._value: bool | None = value
        self._sym: SymBool | None = None
        self._sym_var: str | None = None

    @classmethod
    def _make(cls, value: bool | None, sym: SymBool | None, sym_var: str | None = None) -> Bool:
        obj = cls.__new__(cls)
        obj._value, obj._sym, obj._sym_var = value, sym, sym_var
        return obj

    @classmethod
    def _from_sym(cls, expr: SymBool) -> Bool:
        return cls._make(None, expr)

    @classmethod
    def _from_sym_var(cls, name: str) -> Bool:
        return cls._make(None, SymBool.var(name), name)

    @classmethod
    def _sym_placeholder(cls, name: str) -> Bool:
        return cls._from_sym_var(name)

    def _smt_make_sym(self, name: str) -> Bool:
        return Bool._from_sym_var(name)

    @property
    def is_symbolic(self) -> bool:
        return self._sym is not None

    def get(self) -> bool:
        if self._value is None:
            raise TypeError("cannot call .get() on a symbolic smt.Bool")
        return self._value

    def as_sym(self) -> SymBool:
        if self._sym is not None:
            return self._sym
        assert self._value is not None
        return SymBool.const(self._value)

    def _smt_concrete(self) -> int:
        return 1 if self.get() else 0

    def _smt_expr(self) -> SymInt:
        if self._value is not None:
            return SymInt.const(1 if self._value else 0)
        if self._sym_var is not None:
            return SymInt.var(self._sym_var)
        assert self._sym is not None
        return SymInt.ite(self._sym, 1, 0)

    def __bool__(self) -> bool:
        if self._value is None:
            raise TypeError(
                "cannot use symbolic smt.Bool in Python truth-value context (if/and/or); "
                "use smt.when(...) and &, |, ~ instead"
            )
        return self._value

    def _binop(
        self,
        other: Any,
        c_op: Callable[[bool, bool], bool],
        s_op: Callable[[SymBool, SymBool], SymBool],
    ) -> Bool:
        rhs = _as_bool(other)
        if self._value is not None and rhs._value is not None:
            return Bool(c_op(self._value, rhs._value))
        return Bool._from_sym(s_op(self.as_sym(), rhs.as_sym()))

    def __and__(self, other: Any) -> Bool: return self._binop(other, lambda a, b: a and b, operator.and_)
    def __rand__(self, other: Any) -> Bool: return _as_bool(other).__and__(self)
    def __or__(self, other: Any) -> Bool: return self._binop(other, lambda a, b: a or b, operator.or_)
    def __ror__(self, other: Any) -> Bool: return _as_bool(other).__or__(self)
    def __invert__(self) -> Bool:
        return Bool(not self._value) if self._value is not None else Bool._from_sym(~self.as_sym())
    def implies(self, other: Any) -> Bool:
        return self._binop(other, lambda a, b: (not a) or b, lambda a, b: a.implies(b))
    def eq(self, other: Any) -> Bool:
        return self._binop(other, operator.eq, lambda a, b: a.implies(b) & b.implies(a))
    def ne(self, other: Any) -> Bool: return ~self.eq(other)

    def __eq__(self, other: object) -> bool:
        if self._value is None or (isinstance(other, Bool) and other._value is None):
            raise TypeError("cannot use Python ==/!= on symbolic smt.Bool; use .eq() / .ne() instead")
        if isinstance(other, Bool):
            return self._value == other._value
        if isinstance(other, bool):
            return self._value == other
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        eq = self.__eq__(other)
        return NotImplemented if eq is NotImplemented else not eq

    def __hash__(self) -> int:
        return hash(self._value) if self._value is not None else hash(("smt.Bool.sym", repr(self._sym)))

    def __repr__(self) -> str:
        return f"smt.Bool({self._value!r})" if self._value is not None else f"smt.Bool(<sym:{self._sym!r}>)"


def _euclid_divmod(a: int, b: int) -> tuple[int, int]:
    """Euclidean division and remainder matching SMT-LIB2 `div` / `mod` (`0 <= r < |b|`)."""
    q, r = divmod(a, b)
    if r < 0:
        q, r = (q - 1, r + b) if b > 0 else (q + 1, r - b)
    return q, r


class _IntField(_SmtValue):
    """Base class for dual-mode integer types (I64, U64, I32, U32, Int)."""

    _TYPE_NAME = "Int"
    _SMT_BOUNDS: tuple[int, int] | None = None

    def __init__(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"smt.{self._TYPE_NAME} expects int, got {type(value).__name__}")
        if self._SMT_BOUNDS is not None:
            lo, hi = self._SMT_BOUNDS
            if not (lo <= value <= hi):
                raise ValueError(f"smt.{self._TYPE_NAME} value {value} outside bounds [{lo}, {hi}]")
        self._value: int | None = value
        self._sym: SymInt | None = None
        self._deferred_err: Exception | None = None

    @classmethod
    def _make(
        cls, value: int | None, sym: SymInt | None = None, err: Exception | None = None
    ) -> Any:
        obj = cls.__new__(cls)
        obj._value, obj._sym, obj._deferred_err = value, sym, err
        return obj

    @classmethod
    def _from_raw_int(cls, value: int) -> Any: return cls._make(value)
    @classmethod
    def _from_deferred_err(cls, err: Exception) -> Any: return cls._make(0, None, err)
    @classmethod
    def _from_sym(cls, expr: SymInt) -> Any: return cls._make(None, expr)
    @classmethod
    def _sym_placeholder(cls, name: str) -> Any: return cls._from_sym(SymInt.var(name))
    def _smt_make_sym(self, name: str) -> Any: return type(self)._from_sym(SymInt.var(name))

    @property
    def is_symbolic(self) -> bool:
        return self._sym is not None

    def get(self) -> int:
        if self._value is None:
            raise TypeError(f"cannot call .get() on a symbolic smt.{self._TYPE_NAME}")
        if self._deferred_err is not None:
            raise self._deferred_err
        if self._SMT_BOUNDS is not None:
            lo, hi = self._SMT_BOUNDS
            if not (lo <= self._value <= hi):
                raise OverflowError(
                    f"arithmetic overflow/underflow in smt.{self._TYPE_NAME}: "
                    f"value {self._value} outside [{lo}, {hi}]"
                )
        return self._value

    def as_sym(self) -> SymInt:
        if self._deferred_err is not None:
            raise self._deferred_err
        if self._sym is not None:
            return self._sym
        assert self._value is not None
        return SymInt.const(self._value)

    def _first_deferred_err(self, other: Any) -> Exception | None:
        if self._deferred_err is not None:
            return self._deferred_err
        if isinstance(other, _IntField) and other._deferred_err is not None:
            return other._deferred_err
        return None

    def _smt_concrete(self) -> int: return self.get()
    def _smt_expr(self) -> SymInt: return self.as_sym()

    def _coerce(self, other: Any) -> tuple[int | None, SymInt | None]:
        if isinstance(other, _IntField):
            return other._value, other._sym
        if isinstance(other, int) and not isinstance(other, bool):
            return other, None
        if isinstance(other, SymInt):
            return None, other
        raise TypeError(f"unsupported operand type for smt.{self._TYPE_NAME}: {type(other).__name__}")

    def _binop(
        self,
        other: Any,
        c_op: Callable[[int, int], int],
        s_op: Callable[[SymInt, SymInt], SymInt],
        *,
        reverse: bool = False,
        div_err: str | None = None,
    ) -> Any:
        err = self._first_deferred_err(other)
        if err is not None:
            return type(self)._from_deferred_err(err)
        oval, osym = self._coerce(other)
        if self._value is not None and oval is not None:
            a, b = (oval, self._value) if reverse else (self._value, oval)
            if div_err is not None and b == 0:
                return type(self)._from_deferred_err(ZeroDivisionError(div_err))
            return type(self)._from_raw_int(c_op(a, b))
        other_sym = osym if osym is not None else SymInt.const(oval)  # type: ignore[arg-type]
        a_s, b_s = (other_sym, self.as_sym()) if reverse else (self.as_sym(), other_sym)
        return type(self)._from_sym(s_op(a_s, b_s))

    def _cmp(
        self,
        other: Any,
        c_op: Callable[[int, int], bool],
        s_op: Callable[[SymInt, SymInt], SymBool],
    ) -> Bool:
        err = self._first_deferred_err(other)
        if err is not None:
            raise err
        oval, osym = self._coerce(other)
        if self._value is not None and oval is not None:
            return Bool(c_op(self._value, oval))
        rhs = osym if osym is not None else SymInt.const(oval)  # type: ignore[arg-type]
        return Bool._from_sym(s_op(self.as_sym(), rhs))

    def __add__(self, other: Any) -> Any: return self._binop(other, operator.add, operator.add)
    def __radd__(self, other: Any) -> Any: return self.__add__(other)
    def __sub__(self, other: Any) -> Any: return self._binop(other, operator.sub, operator.sub)
    def __rsub__(self, other: Any) -> Any: return self._binop(other, operator.sub, operator.sub, reverse=True)
    def __mul__(self, other: Any) -> Any: return self._binop(other, operator.mul, operator.mul)
    def __rmul__(self, other: Any) -> Any: return self.__mul__(other)
    def __floordiv__(self, other: Any) -> Any:
        return self._binop(other, lambda a, b: _euclid_divmod(a, b)[0], operator.floordiv, div_err="integer division by zero")
    def __rfloordiv__(self, other: Any) -> Any:
        return self._binop(other, lambda a, b: _euclid_divmod(a, b)[0], operator.floordiv, reverse=True, div_err="integer division by zero")
    def __mod__(self, other: Any) -> Any:
        return self._binop(other, lambda a, b: _euclid_divmod(a, b)[1], operator.mod, div_err="integer modulo by zero")
    def __rmod__(self, other: Any) -> Any:
        return self._binop(other, lambda a, b: _euclid_divmod(a, b)[1], operator.mod, reverse=True, div_err="integer modulo by zero")
    div, mod = __floordiv__, __mod__

    @classmethod
    def ite(cls, cond: Bool | bool, then_val: Any, else_val: Any) -> Any:
        c = _as_bool(cond)
        if not c.is_symbolic:
            chosen = then_val if c.get() else else_val
            return chosen if isinstance(chosen, cls) else cls(chosen)
        t = then_val.as_sym() if isinstance(then_val, _IntField) else SymInt.const(then_val)
        e = else_val.as_sym() if isinstance(else_val, _IntField) else SymInt.const(else_val)
        return cls._from_sym(SymInt.ite(c.as_sym(), t, e))

    def __neg__(self) -> Any:
        if self._deferred_err is not None:
            return type(self)._from_deferred_err(self._deferred_err)
        return type(self)._from_raw_int(-self._value) if self._value is not None else type(self)._from_sym(-self.as_sym())

    def eq(self, other: Any) -> Bool: return self._cmp(other, operator.eq, lambda a, b: a.eq(b))
    def ne(self, other: Any) -> Bool: return self._cmp(other, operator.ne, lambda a, b: a.ne(b))
    def lt(self, other: Any) -> Bool: return self._cmp(other, operator.lt, lambda a, b: a.lt(b))
    def le(self, other: Any) -> Bool: return self._cmp(other, operator.le, lambda a, b: a.le(b))
    def gt(self, other: Any) -> Bool: return self._cmp(other, operator.gt, lambda a, b: a.gt(b))
    def ge(self, other: Any) -> Bool: return self._cmp(other, operator.ge, lambda a, b: a.ge(b))
    __lt__, __le__, __gt__, __ge__ = lt, le, gt, ge

    def __eq__(self, other: object) -> bool:
        err = self._first_deferred_err(other)
        if err is not None:
            raise err
        if self._value is None or (isinstance(other, _IntField) and other._value is None):
            raise TypeError(
                f"cannot use Python ==/!= on symbolic smt.{self._TYPE_NAME}; use .eq() / .ne() instead"
            )
        if isinstance(other, _IntField):
            return type(self) is type(other) and self._value == other._value
        if isinstance(other, int) and not isinstance(other, bool):
            return self._value == other
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        eq = self.__eq__(other)
        return NotImplemented if eq is NotImplemented else not eq

    def __hash__(self) -> int:
        if self._deferred_err is not None:
            raise self._deferred_err
        return hash(self._value) if self._value is not None else hash((self._TYPE_NAME, "sym", repr(self._sym)))

    def __repr__(self) -> str:
        return f"smt.{self._TYPE_NAME}({self._value})" if self._value is not None else f"smt.{self._TYPE_NAME}(<sym:{self._sym!r}>)"


class I64(_IntField): _TYPE_NAME, _SMT_BOUNDS = "I64", (_I64_MIN, _I64_MAX)
class U64(_IntField): _TYPE_NAME, _SMT_BOUNDS = "U64", (0, _U64_MAX)
class I32(_IntField): _TYPE_NAME, _SMT_BOUNDS = "I32", (_I32_MIN, _I32_MAX)
class U32(_IntField): _TYPE_NAME, _SMT_BOUNDS = "U32", (0, _U32_MAX)
class Int(_IntField): _TYPE_NAME, _SMT_BOUNDS = "Int", None


class Enum(_SmtValue, Generic[_T]):
    """Dual-mode unit enum mapped to dense discriminants `0..len(variants) - 1`."""

    def __init__(self, value: _T, variants: Sequence[_T] | None = None) -> None:
        if variants is None:
            if not isinstance(value, _enum.Enum):
                raise TypeError("smt.Enum requires a Python enum.Enum member or an explicit `variants` sequence")
            resolved: tuple[Any, ...] = tuple(type(value))
        else:
            resolved = tuple(variants)
        if not resolved:
            raise ValueError("smt.Enum requires at least one variant")
        if value not in resolved:
            raise ValueError(f"smt.Enum value {value!r} not in variants {resolved!r}")
        self._variants, self._value, self._sym = resolved, value, None

    @classmethod
    def _from_sym(cls, expr: SymInt, variants: tuple[Any, ...]) -> Enum[Any]:
        obj = cls.__new__(cls)
        obj._variants, obj._value, obj._sym = variants, None, expr
        return obj

    def _smt_bounds(self) -> tuple[int, int]: return (0, len(self._variants) - 1)
    def _smt_make_sym(self, name: str) -> Enum[Any]: return Enum._from_sym(SymInt.var(name), self._variants)
    @property
    def is_symbolic(self) -> bool: return self._sym is not None
    @property
    def variants(self) -> tuple[_T, ...]: return self._variants

    def get(self) -> _T:
        if self._sym is not None:
            raise TypeError("cannot call .get() on a symbolic smt.Enum")
        return self._value

    def as_sym(self) -> SymInt:
        return self._sym if self._sym is not None else SymInt.const(self._variants.index(self._value))

    def _smt_concrete(self) -> int: return self._variants.index(self.get())
    def _smt_expr(self) -> SymInt: return self.as_sym()

    def _coerce_other(self, other: Any) -> tuple[Any, SymInt | None]:
        if isinstance(other, Enum):
            if other._variants != self._variants:
                raise TypeError("cannot compare smt.Enum values with different variant sets")
            return other._value, other._sym
        if other in self._variants:
            return other, None
        raise ValueError(f"{other!r} is not a valid variant of {self._variants!r}")

    def _cmp(
        self, other: Any, c_op: Callable[[Any, Any], bool], s_op: Callable[[SymInt, SymInt], SymBool]
    ) -> Bool:
        oval, osym = self._coerce_other(other)
        if self._sym is None and osym is None:
            return Bool(c_op(self._value, oval))
        rhs = osym if osym is not None else SymInt.const(self._variants.index(oval))
        return Bool._from_sym(s_op(self.as_sym(), rhs))

    def eq(self, other: Any) -> Bool: return self._cmp(other, operator.eq, lambda a, b: a.eq(b))
    def ne(self, other: Any) -> Bool: return self._cmp(other, operator.ne, lambda a, b: a.ne(b))
    def is_variant(self, variant: _T) -> Bool: return self.eq(variant)

    def __eq__(self, other: object) -> bool:
        if self._sym is not None or (isinstance(other, Enum) and other._sym is not None):
            raise TypeError(
                "cannot use Python ==/!= on symbolic smt.Enum; use .eq() / .ne() / .is_variant() instead"
            )
        if isinstance(other, Enum):
            return self._variants == other._variants and self._value == other._value
        if other in self._variants:
            return self._value == other
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        eq = self.__eq__(other)
        return NotImplemented if eq is NotImplemented else not eq

    def __hash__(self) -> int:
        return hash(self._value) if self._sym is None else hash(("smt.Enum.sym", self._variants, repr(self._sym)))

    def __repr__(self) -> str:
        return f"smt.Enum({self._value!r})" if self._sym is None else f"smt.Enum(<sym:{self._sym!r}>)"


# ============================================================================
# Step Combinators, Opaque Sentinels & Machine-Derived Proof Builder
# ============================================================================


class Step(Generic[_S, _Fx]):
    """Guarded transition result produced by `smt.when` / `smt.when_with`."""

    def __init__(self, branches: list[tuple[Bool, _S, list[_Fx]]] | None = None) -> None:
        self._branches: list[tuple[Bool, _S, list[_Fx]]] = list(branches or [])

    @classmethod
    def reject(cls) -> Step[Any, Any]:
        return cls([])

    def or_else(self, other: Step[_S, _Fx]) -> Step[_S, _Fx]:
        if not isinstance(other, Step):
            raise TypeError(f"Step.or_else expects Step, got {type(other).__name__}")
        return Step(self._branches + other._branches)


def when(cond: Bool | bool, next_state: _S) -> Step[_S, Any]:
    return Step([(_as_bool(cond), next_state, [])])


def when_with(cond: Bool | bool, next_state: _S, effects: Iterable[_Fx]) -> Step[_S, _Fx]:
    return Step([(_as_bool(cond), next_state, list(effects))])


def run(step: Step[_S, _Fx]) -> tuple[_S, list[_Fx]] | None:
    """Execute a `Step` concretely, or pass it through during `SmtProof.for_machine`."""
    if not isinstance(step, Step):
        raise TypeError(f"smt.run expects smt.Step, got {type(step).__name__}")
    if _SYMBOLIC_MODE.get():
        return step  # type: ignore[return-value]
    for guard, next_state, effects in step._branches:
        if guard.is_symbolic:
            raise TypeError("smt.run called with a symbolic guard outside SmtProof.for_machine")
        if guard.get():
            return (next_state, effects)
    return None


class _OpaqueField:
    """Sentinel placed in non-SMT dataclass fields during symbolic extraction."""

    def __init__(self, field_name: str) -> None:
        object.__setattr__(self, "_field_name", field_name)

    def _fail(self, *_args: Any, **_kwargs: Any) -> Any:
        raise _opaque_error(object.__getattribute__(self, "_field_name"))

    __getattr__ = __getitem__ = __bool__ = __len__ = __iter__ = __call__ = _fail
    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = _fail  # type: ignore[assignment]
    __add__ = __radd__ = __sub__ = __rsub__ = __mul__ = __rmul__ = _fail

    def __repr__(self) -> str:
        return f"<OpaqueField:{object.__getattribute__(self, '_field_name')}>"


class _SymStateDict(dict):  # type: ignore[type-arg]
    def __init__(self, smt_fields: dict[str, _SmtValue], opaque_keys: set[str]) -> None:
        super().__init__(smt_fields)
        self._opaque_keys = frozenset(opaque_keys)

    def __contains__(self, key: Any) -> bool:
        if key in self._opaque_keys:
            raise _opaque_error(key)
        return super().__contains__(key)

    def __getitem__(self, key: Any) -> Any:
        if key in self._opaque_keys:
            raise _opaque_error(key)
        return super().__getitem__(key)

    def get(self, key: Any, default: Any = None) -> Any:
        if key in self._opaque_keys:
            raise _opaque_error(key)
        return super().get(key, default)

    def _readonly(self, *_args: Any, **_kwargs: Any) -> Any:
        raise TypeError(
            "SmtProof.for_machine: symbolic state is read-only; return a new state instead of mutating it in place"
        )

    __setitem__ = __delitem__ = pop = popitem = clear = update = setdefault = _readonly  # type: ignore[assignment]


class _SymStateProxy:
    def __init__(self, template: Any, smt_fields: dict[str, _SmtValue], opaque_keys: set[str]) -> None:
        object.__setattr__(self, "_template", template)
        object.__setattr__(self, "_smt_fields", smt_fields)
        object.__setattr__(self, "_opaque_keys", frozenset(opaque_keys))

    def __getattr__(self, name: str) -> Any:
        if name in object.__getattribute__(self, "_opaque_keys"):
            raise _opaque_error(name)
        fields = object.__getattribute__(self, "_smt_fields")
        if name in fields:
            return fields[name]
        raise AttributeError(name)


def _extract_state_fields(state: Any) -> dict[str, Any]:
    if isinstance(state, _SymStateProxy):
        return dict(object.__getattribute__(state, "_smt_fields"))
    if isinstance(state, Mapping):
        return dict(state)
    if dataclasses.is_dataclass(state) and not isinstance(state, type):
        return {f.name: object.__getattribute__(state, f.name) for f in dataclasses.fields(state)}
    if hasattr(state, "__dict__"):
        return dict(vars(state))
    raise TypeError(
        f"SmtProof.for_machine requires a dict, dataclass, or object state; got {type(state).__name__}"
    )


def _iter_slots(cls: type) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for base in cls.__mro__:
        raw = base.__dict__.get("__slots__", ())
        for s in (raw,) if isinstance(raw, str) else raw:
            if s in ("__dict__", "__weakref__"):
                continue
            attr = f"_{base.__name__.lstrip('_')}{s}" if s.startswith("__") and not s.endswith("__") else s
            if attr not in seen:
                seen.add(attr)
                result.append(attr)
    return result


def _contains_smt(val: Any, _seen: set[int] | None = None) -> bool:
    if isinstance(val, _SmtValue) or (isinstance(val, type) and issubclass(val, _SmtValue)):
        return True
    if isinstance(val, (str, bytes, int, float, bool, type(None), type)):
        return False
    seen = _seen if _seen is not None else set()
    if id(val) in seen:
        return False
    seen.add(id(val))
    if isinstance(val, Mapping):
        return any(_contains_smt(v, seen) for v in val.values())
    if isinstance(val, (tuple, list, set, frozenset)):
        return any(_contains_smt(v, seen) for v in val)
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(_contains_smt(object.__getattribute__(val, f.name), seen) for f in dataclasses.fields(val))
    if hasattr(val, "__dict__") and any(_contains_smt(v, seen) for v in vars(val).values()):
        return True
    return any(hasattr(val, s) and _contains_smt(getattr(val, s), seen) for s in _iter_slots(type(val)))


def _build_symbolic_event(
    tr_name: str, template: Any, reserved: set[str] | None = None
) -> tuple[Any, list[tuple[str, tuple[int, int] | None]]]:
    params: list[tuple[str, tuple[int, int] | None]] = []
    used: set[str] = set(reserved) if reserved else set()
    active: set[int] = set()

    def _fresh(path: str) -> str:
        base = f"{tr_name}__{path}" if path else f"{tr_name}__arg"
        name, suffix = base, 1
        while name in used:
            name, suffix = f"{base}_{suffix}", suffix + 1
        used.add(name)
        return name

    def _convert(val: Any, path: str) -> Any:
        if isinstance(val, type) and issubclass(val, _SmtValue):
            if val is Enum:
                raise TypeError("pass an smt.Enum(sample_variant) instance as an event parameter template")
            pname = _fresh(path)
            params.append((pname, val._SMT_BOUNDS))
            return val._sym_placeholder(pname)
        if isinstance(val, _SmtValue):
            pname = _fresh(path)
            params.append((pname, val._smt_bounds()))
            return val._smt_make_sym(pname)
        if isinstance(val, (str, bytes, int, float, bool, type(None), type)):
            return val
        obj_id = id(val)
        if obj_id in active:
            raise ValueError(
                f"SmtProof.for_machine: cyclic event template for {tr_name!r} is not supported"
            )
        active.add(obj_id)
        try:
            if isinstance(val, tuple):
                items = tuple(_convert(v, f"{path}_{i}" if path else str(i)) for i, v in enumerate(val))
                if hasattr(type(val), "_fields"):
                    return type(val)(*items)
                return items
            if isinstance(val, list):
                return [_convert(v, f"{path}_{i}" if path else str(i)) for i, v in enumerate(val)]
            if isinstance(val, Mapping):
                return {k: _convert(v, f"{path}_{k}" if path else str(k)) for k, v in val.items()}
            if dataclasses.is_dataclass(val) and not isinstance(val, type):
                return type(val)(
                    **{
                        f.name: _convert(getattr(val, f.name), f"{path}_{f.name}" if path else f.name)
                        for f in dataclasses.fields(val)
                        if f.init
                    }
                )
            if _contains_smt(val):
                has_dict, slots = hasattr(val, "__dict__"), _iter_slots(type(val))
                if has_dict or slots:
                    cloned = object.__new__(type(val))
                    if has_dict:
                        for k, v in vars(val).items():
                            object.__setattr__(cloned, k, _convert(v, f"{path}_{k}" if path else str(k)))
                    for s in slots:
                        if hasattr(val, s):
                            object.__setattr__(cloned, s, _convert(getattr(val, s), f"{path}_{s}" if path else str(s)))
                    return cloned
                raise TypeError(
                    f"SmtProof.for_machine: event object of type {type(val).__name__} contains "
                    "smt.* values but cannot be reconstructed symbolically; use a dict, tuple, or dataclass"
                )
            return val
        finally:
            active.discard(obj_id)

    return _convert(template, ""), params


class SmtProofBuilder:
    """Typed inductive proof builder derived from a Python `Machine` using `smt.*` types."""

    def __init__(self, proof: _NativeSmtProof, sym_state: Any) -> None:
        self._proof = proof
        self._sym_state = sym_state

    def invariant(self, name: str, pred: Callable[[Any], Bool | bool]) -> SmtProofBuilder:
        self._proof.invariant(name, _as_bool(pred(self._sym_state)).as_sym())
        return self

    def assume(self, name: str, pred: Callable[[Any], Bool | bool]) -> SmtProofBuilder:
        self._proof.assume(name, _as_bool(pred(self._sym_state)).as_sym())
        return self

    def to_smtlib2_base(self) -> str: return self._proof.to_smtlib2_base()
    def to_smtlib2_step(self, transition_idx: int) -> str: return self._proof.to_smtlib2_step(transition_idx)

    def verify(
        self,
        backend: BuiltIn | Z3 | Cvc5 | str | None = None,
        *,
        config: SmtConfig | None = None,
        timeout_ms: int | None = None,
        heuristic_probes: int | None = None,
        rng_seed: int | None = None,
    ) -> SmtReport:
        return self._proof.verify(
            backend, config=config, timeout_ms=timeout_ms,
            heuristic_probes=heuristic_probes, rng_seed=rng_seed,
        )

    def as_proof(self) -> SmtProof: return self._proof  # type: ignore[return-value]
    def into_proof(self) -> SmtProof: return self._proof  # type: ignore[return-value]


class SmtProof(_NativeSmtProof):
    """Inductive safety verifier over symbolic variables or dual-mode `smt.*` Machines."""

    @classmethod
    def for_machine(
        cls,
        machine: Any,
        *,
        events: Sequence[tuple[str, Any]] | Mapping[str, Any],
        step: Callable[[Any, Any], Step[Any, Any]] | None = None,
    ) -> SmtProofBuilder:
        init = machine.init
        raw_fields = _extract_state_fields(init)
        smt_fields: dict[str, _SmtValue] = {}
        opaque_keys: set[str] = set()
        proof = cls()

        for name, val in raw_fields.items():
            if isinstance(val, _SmtValue):
                bounds = val._smt_bounds()
                if bounds is None:
                    proof.unbounded_var(name)
                else:
                    proof.var(name, bounds[0], bounds[1])
                proof.init(SymInt.var(name).eq(val._smt_concrete()))
                smt_fields[name] = val._smt_make_sym(name)
            else:
                opaque_keys.add(name)

        if not smt_fields:
            raise ValueError("SmtProof.for_machine requires at least one smt.* field on machine.init")

        if isinstance(init, Mapping):
            sym_state: Any = _SymStateDict(smt_fields, opaque_keys)
        else:
            opaque_frozen, base_cls = frozenset(opaque_keys), type(init)
            is_dc = dataclasses.is_dataclass(init) and not isinstance(init, type)

            class _SymObject(base_cls):  # type: ignore[valid-type, misc]
                def __getattribute__(self, name: str) -> Any:
                    if name in opaque_frozen:
                        if is_dc:
                            try:
                                caller = sys._getframe(1).f_code
                            except ValueError:
                                caller = None
                            if (
                                caller is not None
                                and caller.co_filename == dataclasses.__file__
                                and caller.co_name in ("replace", "_replace")
                            ):
                                return _OpaqueField(name)
                        raise _opaque_error(name)
                    return object.__getattribute__(self, name)

                def _eq_fail(self, _other: object) -> bool:
                    raise TypeError(
                        "cannot use Python ==/!= on symbolic state object; "
                        "compare smt.* fields with .eq() / .ne() instead"
                    )

                def _readonly(self, *_args: Any, **_kwargs: Any) -> Any:
                    if getattr(self, "_spectre_frozen", False):
                        raise TypeError(
                            "SmtProof.for_machine: symbolic state is read-only; return a new state instead of mutating it in place"
                        )
                    object.__setattr__(self, _args[0], _args[1])

                def _del_readonly(self, _name: str) -> Any:
                    raise TypeError(
                        "SmtProof.for_machine: symbolic state is read-only; return a new state instead of mutating it in place"
                    )

                __eq__ = __ne__ = _eq_fail  # type: ignore[assignment]
                __setattr__ = _readonly  # type: ignore[assignment]
                __delattr__ = _del_readonly  # type: ignore[assignment]

            obj_sym = object.__new__(_SymObject)
            for k, v in smt_fields.items():
                object.__setattr__(obj_sym, k, v)
            for k in opaque_keys:
                object.__setattr__(obj_sym, k, _OpaqueField(k))
            object.__setattr__(obj_sym, "_spectre_frozen", True)
            sym_state = obj_sym

        step_fn = step if step is not None else machine.transition
        event_items = list(events.items()) if isinstance(events, Mapping) else list(events)

        token = _SYMBOLIC_MODE.set(True)
        try:
            reserved_names = set(smt_fields)
            for tr_name, ev_template in event_items:
                sym_ev, params = _build_symbolic_event(tr_name, ev_template, reserved=reserved_names)
                res = step_fn(sym_state, sym_ev)
                if not isinstance(res, Step):
                    raise TypeError(
                        f"SmtProof.for_machine: transition/step for {tr_name!r} must return smt.Step "
                        "(use smt.when / smt.when_with / smt.run)"
                    )
                live: list[tuple[Bool, Any]] = []
                for g, nxt, _fx in res._branches:
                    if not g.is_symbolic:
                        if g.get():
                            live.append((g, nxt))
                            break
                        continue
                    live.append((g, nxt))
                multi = len(live) > 1
                prior_neg: SymBool | None = None

                for idx, (guard, next_state) in enumerate(live):
                    raw_guard = guard.as_sym()
                    eff_guard = raw_guard if prior_neg is None else (prior_neg & raw_guard)
                    branch_name = f"{tr_name}#{idx}" if multi else tr_name

                    next_fields = _extract_state_fields(next_state)
                    updates: dict[str, SymInt] = {}
                    for fname in smt_fields:
                        if fname not in next_fields:
                            raise KeyError(f"SmtProof.for_machine: next_state missing SMT field {fname!r}")
                        nval = next_fields[fname]
                        init_val = raw_fields[fname]
                        if type(nval) is not type(init_val):
                            raise TypeError(
                                f"SmtProof.for_machine: next_state[{fname!r}] must have type "
                                f"smt.{type(init_val).__name__}, got {type(nval).__name__}"
                            )
                        if isinstance(init_val, Enum) and (
                            not isinstance(nval, Enum) or nval._variants != init_val._variants
                        ):
                            raise TypeError(
                                f"SmtProof.for_machine: next_state[{fname!r}] enum variants must match init"
                            )
                        updates[fname] = nval._smt_expr()

                    if params:
                        proof.transition(branch_name, eff_guard, updates, params=dict(params))
                    else:
                        proof.transition(branch_name, eff_guard, updates)

                    neg = ~raw_guard
                    prior_neg = neg if prior_neg is None else (prior_neg & neg)
        finally:
            _SYMBOLIC_MODE.reset(token)

        return SmtProofBuilder(proof, sym_state)
