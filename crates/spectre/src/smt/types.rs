//! Machine-derived dual-mode SMT types (`I64`, `U64`, `I32`, `U32`, `Int`, `Bool`, `Enum<T>`).
//!
//! Execute concretely in production (`Actor`, BFS/Fuzz `Proof`, `System`) and symbolically
//! in [`SmtProof::for_machine`] without duplicating transition logic.

use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::ops::{Add, BitAnd, BitOr, Div, Mul, Neg, Not, Rem, Sub};

use crate::Machine;

use super::backend::SmtBackend;
use super::expr::{BoolExpr, SymBool, SymInt};
use super::proof::{SmtConfig, SmtProof, SmtReport};

/// Metadata for a single symbolic state field or event parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtFieldSpec {
    /// Variable name in the generated [`SmtProof`].
    pub name: String,
    /// Inclusive integer domain bounds `(lo, hi)`, or `None` for unbounded `Int`.
    pub bounds: Option<(i128, i128)>,
}

/// Trait implemented by fieldless unit enums usable inside [`Enum<T>`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::smt::SmtEnum`",
    label = "expected a unit enum deriving `SmtEnum`",
    note = "add `#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, SmtEnum)]` to your enum"
)]
pub trait SmtEnum: Copy + Eq + Hash + fmt::Debug + 'static {
    /// Total number of enum variants (at least 1).
    const COUNT: usize;
    /// Map a variant to its dense discriminant in `0..Self::COUNT`.
    fn to_discriminant(self) -> usize;
    /// Map a discriminant in `0..Self::COUNT` back to a variant.
    fn from_discriminant(discriminant: usize) -> Option<Self>;
}

/// Trait implemented strictly by Spectre's dual-mode SMT field types.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a supported SMT field type (`spectre::smt::SmtField`)",
    label = "all fields of an `#[derive(SmtState)]` struct or `#[derive(SmtEvent)]` enum must be `smt::*` types",
    note = "use `smt::I64`, `smt::U64`, `smt::I32`, `smt::U32`, `smt::Int`, `smt::Bool`, or `smt::Enum<T>`"
)]
pub trait SmtField: Sized {
    /// Inclusive integer bounds `(lo, hi)`, or `None` for unbounded `Int`.
    fn smt_bounds() -> Option<(i128, i128)>;
    /// Construct a symbolic placeholder bound to variable `name`.
    fn smt_sym(name: &str) -> Self;
    /// Extract the concrete integer value (panics if symbolic or out of range).
    fn smt_concrete(&self) -> i128;
    /// Extract the symbolic integer expression representing this value.
    fn smt_expr(&self) -> SymInt;
}

/// Trait implemented by machine state structs usable with [`SmtProof::for_machine`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::smt::SmtState`",
    label = "state type must derive `SmtState` for machine-derived SMT proofs",
    note = "add `#[derive(SmtState)]` to your state struct (all fields must be `smt::*` types)"
)]
pub trait SmtState: Sized {
    /// Schema of all state fields (names and domain bounds).
    fn field_schema() -> Vec<SmtFieldSpec>;
    /// Extract concrete initial integer values for all fields.
    fn extract_concrete(&self) -> Vec<(&'static str, i128)>;
    /// Construct a purely symbolic state referencing each field's variable name.
    fn symbolic() -> Self;
    /// Extract symbolic next-state update expressions for all fields.
    fn extract_symbolic(&self) -> Vec<(&'static str, SymInt)>;
}

/// Symbolic template for one event variant, produced by [`SmtEvent::symbolic_events`].
#[derive(Clone, Debug)]
pub struct SymbolicEvent<E> {
    /// Transition name (typically the enum variant name).
    pub name: String,
    /// Per-transition symbolic parameter declarations for event payload fields.
    pub params: Vec<SmtFieldSpec>,
    /// Event instance populated with symbolic payload placeholders.
    pub event: E,
}

/// Trait implemented by machine event enums usable with [`SmtProof::for_machine`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::smt::SmtEvent`",
    label = "event type must derive `SmtEvent` for machine-derived SMT proofs",
    note = "add `#[derive(SmtEvent)]` to your event enum (any payload fields must be `smt::*` types)"
)]
pub trait SmtEvent: Sized {
    /// Return one [`SymbolicEvent`] template per event variant.
    fn symbolic_events() -> Vec<SymbolicEvent<Self>>;
}

/// Dual-mode symbolic transition interface for a [`Machine`].
pub trait Symbolic: Machine
where
    Self::State: SmtState,
    Self::Event: SmtEvent,
{
    /// Compute the guarded next state and effects in both concrete and symbolic modes.
    fn step(state: &Self::State, event: &Self::Event) -> Step<Self::State, Self::Effect>;
}

// ============================================================================
// Dual-Mode Bool
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BoolRepr {
    Concrete(bool),
    SymVar(String),
    Sym(SymBool),
}

/// Dual-mode boolean (`bool` concretely; `{0, 1}` boolean formula symbolically).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Bool(BoolRepr);

impl Bool {
    /// Construct a concrete `Bool`.
    pub fn new(value: bool) -> Self {
        Self(BoolRepr::Concrete(value))
    }

    /// Construct a symbolic `Bool` from a [`SymBool`] expression.
    pub fn from_sym(expr: SymBool) -> Self {
        Self(BoolRepr::Sym(expr))
    }

    /// Construct a symbolic `Bool` referencing a declared boolean variable `name`.
    pub fn sym_var(name: impl Into<String>) -> Self {
        Self(BoolRepr::SymVar(name.into()))
    }

    /// Return the concrete `bool` value if concrete, or `None` if symbolic.
    pub fn as_concrete(&self) -> Option<bool> {
        match &self.0 {
            BoolRepr::Concrete(b) => Some(*b),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => None,
        }
    }

    /// Unwrap the concrete `bool` value (panics if symbolic).
    pub fn get(&self) -> bool {
        self.as_concrete()
            .expect("called `smt::Bool::get()` on a symbolic value")
    }

    /// Convert to a [`SymBool`] expression.
    pub fn as_sym(&self) -> SymBool {
        match &self.0 {
            BoolRepr::Concrete(b) => SymBool::constant(*b),
            BoolRepr::SymVar(name) => SymBool::var(name.as_str()),
            BoolRepr::Sym(expr) => expr.clone(),
        }
    }

    fn binop(
        &self,
        other: impl Into<Self>,
        c_op: fn(bool, bool) -> bool,
        s_op: impl FnOnce(SymBool, SymBool) -> SymBool,
    ) -> Self {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(a), BoolRepr::Concrete(b)) => Self::new(c_op(*a, *b)),
            _ => Self::from_sym(s_op(self.as_sym(), rhs.as_sym())),
        }
    }

    /// Logical negation (`!self`).
    pub fn not_expr(&self) -> Self {
        match &self.0 {
            BoolRepr::Concrete(b) => Self::new(!b),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => Self::from_sym(self.as_sym().not()),
        }
    }

    /// Logical conjunction (`self && other`).
    pub fn and(&self, other: impl Into<Self>) -> Self {
        self.binop(other, |a, b| a && b, |a, b| a.and(b))
    }

    /// Logical disjunction (`self || other`).
    pub fn or(&self, other: impl Into<Self>) -> Self {
        self.binop(other, |a, b| a || b, |a, b| a.or(b))
    }

    /// Logical implication (`self => other`).
    pub fn implies(&self, other: impl Into<Self>) -> Self {
        self.binop(other, |a, b| !a || b, |a, b| a.implies(b))
    }

    /// Boolean equality (`self == other`).
    pub fn eq(&self, other: impl Into<Self>) -> Self {
        self.binop(
            other,
            |a, b| a == b,
            |a, b| a.clone().implies(b.clone()).and(b.implies(a)),
        )
    }

    /// Boolean inequality (`self != other`).
    pub fn ne(&self, other: impl Into<Self>) -> Self {
        self.eq(other).not_expr()
    }

    /// Conditional selection (`if cond { then_v } else { else_v }`).
    pub fn ite(cond: impl Into<Self>, then_v: impl Into<Self>, else_v: impl Into<Self>) -> Self {
        let (c, t, e) = (cond.into(), then_v.into(), else_v.into());
        match &c.0 {
            BoolRepr::Concrete(true) => t,
            BoolRepr::Concrete(false) => e,
            _ => {
                let cs = c.as_sym();
                Self::from_sym(cs.clone().and(t.as_sym()).or(cs.not().and(e.as_sym())))
            }
        }
    }
}

impl From<bool> for Bool {
    fn from(value: bool) -> Self {
        Self::new(value)
    }
}

impl From<&Bool> for Bool {
    fn from(value: &Bool) -> Self {
        value.clone()
    }
}

macro_rules! impl_bool_op {
    ($Trait:ident, $method:ident, $delegate:ident) => {
        impl<R: Into<Bool>> $Trait<R> for Bool {
            type Output = Bool;
            fn $method(self, rhs: R) -> Bool {
                self.$delegate(rhs)
            }
        }
        impl<R: Into<Bool>> $Trait<R> for &Bool {
            type Output = Bool;
            fn $method(self, rhs: R) -> Bool {
                self.$delegate(rhs)
            }
        }
    };
}

impl_bool_op!(BitAnd, bitand, and);
impl_bool_op!(BitOr, bitor, or);

impl Not for Bool {
    type Output = Bool;
    fn not(self) -> Bool {
        self.not_expr()
    }
}

impl Not for &Bool {
    type Output = Bool;
    fn not(self) -> Bool {
        self.not_expr()
    }
}

impl SmtField for Bool {
    fn smt_bounds() -> Option<(i128, i128)> {
        Some((0, 1))
    }
    fn smt_sym(name: &str) -> Self {
        Self::sym_var(name)
    }
    fn smt_concrete(&self) -> i128 {
        i128::from(self.get())
    }
    fn smt_expr(&self) -> SymInt {
        match &self.0 {
            BoolRepr::Concrete(b) => SymInt::constant(i128::from(*b)),
            BoolRepr::SymVar(name) => SymInt::var(name.as_str()),
            BoolRepr::Sym(expr) => SymInt::ite(expr.clone(), 1, 0),
        }
    }
}

// ============================================================================
// Dual-Mode Integer Types (I64, U64, I32, U32, Int)
// ============================================================================

/// Shared representation for dual-mode integers.
/// `OutOfRange` defers concrete overflow/div-by-zero until `.get()` / `as_sym()` / comparison
/// so eager evaluation of rejected `smt::when(false, ...)` branches never spuriously panics.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum IntVal<T> {
    Concrete(T),
    OutOfRange(Option<i128>),
    Sym(SymInt),
}

impl<T: Copy + TryFrom<i128> + Into<i128> + fmt::Display> IntVal<T> {
    fn as_concrete(&self) -> Option<T> {
        match self {
            Self::Concrete(v) => Some(*v),
            Self::OutOfRange(_) | Self::Sym(_) => None,
        }
    }

    fn get(&self, name: &str, min: T, max: T) -> T {
        match self {
            Self::Concrete(v) => *v,
            Self::OutOfRange(Some(v)) => panic!(
                "arithmetic overflow/underflow in smt::{name}: value {v} outside {min}..={max}"
            ),
            Self::OutOfRange(None) => {
                panic!("arithmetic overflow/underflow in smt::{name}: intermediate i128 overflow")
            }
            Self::Sym(_) => panic!("called `smt::{name}::get()` on a symbolic value"),
        }
    }

    fn as_sym(&self) -> SymInt {
        match self {
            Self::Concrete(v) => SymInt::constant((*v).into()),
            Self::OutOfRange(Some(v)) => SymInt::constant(*v),
            Self::OutOfRange(None) => {
                panic!("cannot convert overflowed i128 concrete value to SymInt")
            }
            Self::Sym(expr) => expr.clone(),
        }
    }

    fn from_i128_opt(val: Option<i128>) -> Self {
        match val {
            Some(v) => T::try_from(v).map_or(Self::OutOfRange(Some(v)), Self::Concrete),
            None => Self::OutOfRange(None),
        }
    }

    fn concrete_i128(&self) -> Option<Option<i128>> {
        match self {
            Self::Concrete(v) => Some(Some((*v).into())),
            Self::OutOfRange(v) => Some(*v),
            Self::Sym(_) => None,
        }
    }

    fn binop(
        &self,
        rhs: &Self,
        c_op: fn(i128, i128) -> Option<i128>,
        s_op: impl FnOnce(SymInt, SymInt) -> SymInt,
    ) -> Self {
        match (self.concrete_i128(), rhs.concrete_i128()) {
            (Some(Some(a)), Some(Some(b))) => Self::from_i128_opt(c_op(a, b)),
            (Some(_), Some(_)) => Self::OutOfRange(None),
            _ => Self::Sym(s_op(self.as_sym(), rhs.as_sym())),
        }
    }

    fn cmp(
        &self,
        rhs: &Self,
        c_op: fn(i128, i128) -> bool,
        s_op: impl FnOnce(SymInt, SymInt) -> SymBool,
    ) -> Bool {
        match (self.concrete_i128(), rhs.concrete_i128()) {
            (Some(Some(a)), Some(Some(b))) => Bool::new(c_op(a, b)),
            (Some(_), Some(_)) => panic!("comparison on overflowed i128 concrete SMT integer"),
            _ => Bool::from_sym(s_op(self.as_sym(), rhs.as_sym())),
        }
    }

    fn neg(&self) -> Self {
        match self.concrete_i128() {
            Some(a) => Self::from_i128_opt(a.and_then(i128::checked_neg)),
            None => Self::Sym(-self.as_sym()),
        }
    }

    fn ite(cond: Bool, then_v: Self, else_v: Self) -> Self {
        match cond.as_concrete() {
            Some(true) => then_v,
            Some(false) => else_v,
            None => Self::Sym(SymInt::ite(cond.as_sym(), then_v.as_sym(), else_v.as_sym())),
        }
    }
}

macro_rules! impl_int_binop {
    ($Name:ident, $Trait:ident, $method:ident, $c_op:expr, $s_op:expr) => {
        impl<R: Into<$Name>> $Trait<R> for $Name {
            type Output = $Name;
            fn $method(self, rhs: R) -> $Name {
                $Name(self.0.binop(&rhs.into().0, $c_op, $s_op))
            }
        }
        impl<R: Into<$Name>> $Trait<R> for &$Name {
            type Output = $Name;
            fn $method(self, rhs: R) -> $Name {
                $Name(self.0.binop(&rhs.into().0, $c_op, $s_op))
            }
        }
    };
}

macro_rules! impl_int_cmps {
    ($(($method:ident, $op:tt, $doc:literal)),* $(,)?) => {
        $(
            #[doc = $doc]
            pub fn $method(&self, other: impl Into<Self>) -> Bool {
                self.0.cmp(&other.into().0, |a, b| a $op b, |a, b| a.$method(b))
            }
        )*
    };
}

macro_rules! define_smt_int {
    ($(#[$meta:meta])* pub struct $Name:ident($Prim:ty, bounds = $bounds:expr, signed = $signed:tt);) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $Name(IntVal<$Prim>);

        impl $Name {
            /// Construct a concrete value.
            pub fn new(value: $Prim) -> Self { Self(IntVal::Concrete(value)) }
            /// Construct a symbolic value from a [`SymInt`] expression.
            pub fn from_sym(expr: SymInt) -> Self { Self(IntVal::Sym(expr)) }
            /// Return the concrete value if concrete and in range, or `None` otherwise.
            pub fn as_concrete(&self) -> Option<$Prim> { self.0.as_concrete() }
            /// Unwrap the concrete value (panics if symbolic or out of range).
            pub fn get(&self) -> $Prim { self.0.get(stringify!($Name), <$Prim>::MIN, <$Prim>::MAX) }
            /// Convert to a [`SymInt`] expression.
            pub fn as_sym(&self) -> SymInt { self.0.as_sym() }

            impl_int_cmps!(
                (eq, ==, "Equality comparison (`self == other`)."),
                (ne, !=, "Inequality comparison (`self != other`)."),
                (lt, <, "Strict less-than comparison (`self < other`)."),
                (le, <=, "Less-than-or-equal comparison (`self <= other`)."),
                (gt, >, "Strict greater-than comparison (`self > other`)."),
                (ge, >=, "Greater-than-or-equal comparison (`self >= other`)."),
            );

            /// Minimum of two values.
            pub fn min(a: impl Into<Self>, b: impl Into<Self>) -> Self {
                Self(a.into().0.binop(&b.into().0, |x, y| Some(x.min(y)), SymInt::min))
            }
            /// Maximum of two values.
            pub fn max(a: impl Into<Self>, b: impl Into<Self>) -> Self {
                Self(a.into().0.binop(&b.into().0, |x, y| Some(x.max(y)), SymInt::max))
            }
            /// Conditional expression (`if cond { then_v } else { else_v }`).
            pub fn ite(cond: impl Into<Bool>, then_v: impl Into<Self>, else_v: impl Into<Self>) -> Self {
                Self(IntVal::ite(cond.into(), then_v.into().0, else_v.into().0))
            }

            /// Euclidean integer division (matching SMT-LIB2 `Ints` `div`).
            #[allow(clippy::should_implement_trait)]
            pub fn div(&self, rhs: impl Into<Self>) -> Self {
                Self(self.0.binop(&rhs.into().0, |x, y| (y != 0).then(|| x.checked_div_euclid(y)).flatten(), |a, b| a.div(b)))
            }

            /// Euclidean integer modulo (matching SMT-LIB2 `Ints` `mod`).
            #[allow(clippy::should_implement_trait)]
            pub fn rem(&self, rhs: impl Into<Self>) -> Self {
                Self(self.0.binop(&rhs.into().0, |x, y| (y != 0).then(|| x.checked_rem_euclid(y)).flatten(), |a, b| a.rem(b)))
            }
        }

        impl From<$Prim> for $Name { fn from(value: $Prim) -> Self { Self::new(value) } }
        impl From<&$Name> for $Name { fn from(value: &$Name) -> Self { value.clone() } }

        impl_int_binop!($Name, Add, add, i128::checked_add, Add::add);
        impl_int_binop!($Name, Sub, sub, i128::checked_sub, Sub::sub);
        impl_int_binop!($Name, Mul, mul, i128::checked_mul, Mul::mul);
        impl_int_binop!($Name, Div, div, |x, y| (y != 0).then(|| x.checked_div_euclid(y)).flatten(), |a, b| a.div(b));
        impl_int_binop!($Name, Rem, rem, |x, y| (y != 0).then(|| x.checked_rem_euclid(y)).flatten(), |a, b| a.rem(b));

        impl SmtField for $Name {
            fn smt_bounds() -> Option<(i128, i128)> { $bounds }
            fn smt_sym(name: &str) -> Self { Self::from_sym(SymInt::var(name)) }
            fn smt_concrete(&self) -> i128 { i128::from(self.get()) }
            fn smt_expr(&self) -> SymInt { self.as_sym() }
        }

        define_smt_int!(@neg $Name, $signed);
    };
    (@neg $Name:ident, true) => {
        impl Neg for $Name {
            type Output = $Name;
            fn neg(self) -> $Name { $Name(self.0.neg()) }
        }
        impl Neg for &$Name {
            type Output = $Name;
            fn neg(self) -> $Name { $Name(self.0.neg()) }
        }
    };
    (@neg $Name:ident, false) => {};
}

define_smt_int!(
    /// Dual-mode signed 64-bit integer (`i64` concretely; bounds `i64::MIN..=i64::MAX` symbolically).
    pub struct I64(i64, bounds = Some((i64::MIN as i128, i64::MAX as i128)), signed = true);
);
define_smt_int!(
    /// Dual-mode unsigned 64-bit integer (`u64` concretely; bounds `0..=u64::MAX` symbolically).
    pub struct U64(u64, bounds = Some((0, u64::MAX as i128)), signed = false);
);
define_smt_int!(
    /// Dual-mode signed 32-bit integer (`i32` concretely; bounds `i32::MIN..=i32::MAX` symbolically).
    pub struct I32(i32, bounds = Some((i32::MIN as i128, i32::MAX as i128)), signed = true);
);
define_smt_int!(
    /// Dual-mode unsigned 32-bit integer (`u32` concretely; bounds `0..=u32::MAX` symbolically).
    pub struct U32(u32, bounds = Some((0, u32::MAX as i128)), signed = false);
);
define_smt_int!(
    /// Dual-mode unbounded mathematical integer (`i128` concretely; unbounded `Int` symbolically).
    pub struct Int(i128, bounds = None, signed = true);
);

impl From<i32> for Int {
    fn from(value: i32) -> Self {
        Self::new(i128::from(value))
    }
}

impl From<i64> for Int {
    fn from(value: i64) -> Self {
        Self::new(i128::from(value))
    }
}

// ============================================================================
// Dual-Mode Enum<T>
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum EnumRepr<T> {
    Concrete(T),
    Sym(SymInt),
}

/// Dual-mode unit enum (`T` concretely; integer discriminant `0..T::COUNT` symbolically).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Enum<T: SmtEnum>(EnumRepr<T>);

impl<T: SmtEnum> Enum<T> {
    /// Construct a concrete `Enum<T>` value.
    pub fn new(value: T) -> Self {
        Self(EnumRepr::Concrete(value))
    }

    /// Construct a symbolic `Enum<T>` from a [`SymInt`] discriminant expression.
    pub fn from_sym(expr: SymInt) -> Self {
        Self(EnumRepr::Sym(expr))
    }

    /// Return the concrete variant if concrete, or `None` if symbolic.
    pub fn as_concrete(&self) -> Option<T> {
        match &self.0 {
            EnumRepr::Concrete(v) => Some(*v),
            EnumRepr::Sym(_) => None,
        }
    }

    /// Unwrap the concrete enum variant (panics if symbolic).
    pub fn get(&self) -> T {
        self.as_concrete()
            .expect("called `smt::Enum::get()` on a symbolic value")
    }

    /// Convert to a [`SymInt`] discriminant expression.
    pub fn as_sym(&self) -> SymInt {
        match &self.0 {
            EnumRepr::Concrete(v) => SymInt::constant(v.to_discriminant() as i128),
            EnumRepr::Sym(expr) => expr.clone(),
        }
    }

    /// Equality comparison (`self == other`).
    pub fn eq(&self, other: impl Into<Self>) -> Bool {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (EnumRepr::Concrete(a), EnumRepr::Concrete(b)) => Bool::new(*a == *b),
            _ => Bool::from_sym(self.as_sym().eq(rhs.as_sym())),
        }
    }

    /// Inequality comparison (`self != other`).
    pub fn ne(&self, other: impl Into<Self>) -> Bool {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (EnumRepr::Concrete(a), EnumRepr::Concrete(b)) => Bool::new(*a != *b),
            _ => Bool::from_sym(self.as_sym().ne(rhs.as_sym())),
        }
    }

    /// Convenience alias for `self.eq(variant)`.
    pub fn is(&self, variant: T) -> Bool {
        self.eq(variant)
    }

    /// Conditional selection (`if cond { then_v } else { else_v }`).
    pub fn ite(cond: impl Into<Bool>, then_v: impl Into<Self>, else_v: impl Into<Self>) -> Self {
        let (c, t, e) = (cond.into(), then_v.into(), else_v.into());
        match c.as_concrete() {
            Some(true) => t,
            Some(false) => e,
            None => Self::from_sym(SymInt::ite(c.as_sym(), t.as_sym(), e.as_sym())),
        }
    }
}

impl<T: SmtEnum> From<T> for Enum<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: SmtEnum> From<&Enum<T>> for Enum<T> {
    fn from(value: &Enum<T>) -> Self {
        value.clone()
    }
}

impl<T: SmtEnum> SmtField for Enum<T> {
    fn smt_bounds() -> Option<(i128, i128)> {
        assert!(T::COUNT > 0, "SmtEnum must have at least one variant");
        Some((0, (T::COUNT - 1) as i128))
    }
    fn smt_sym(name: &str) -> Self {
        Self::from_sym(SymInt::var(name))
    }
    fn smt_concrete(&self) -> i128 {
        self.get().to_discriminant() as i128
    }
    fn smt_expr(&self) -> SymInt {
        self.as_sym()
    }
}

// ============================================================================
// Dual-Mode Step Combinators & Machine-Derived Proof Builder
// ============================================================================

#[derive(Clone, Debug)]
struct StepBranch<S, Fx> {
    guard: Bool,
    next: S,
    effects: Vec<Fx>,
}

/// Guarded transition result returned by [`Symbolic::step`].
#[derive(Clone, Debug)]
pub struct Step<S, Fx = ()> {
    branches: Vec<StepBranch<S, Fx>>,
}

impl<S, Fx> Step<S, Fx> {
    /// Reject the event unconditionally.
    pub fn reject() -> Self {
        Self {
            branches: Vec::new(),
        }
    }

    /// Chain a fallback branch evaluated only if all preceding branches' guards are false.
    pub fn or(mut self, mut other: Self) -> Self {
        self.branches.append(&mut other.branches);
        self
    }
}

/// Accept a transition with no effects when `cond` holds.
pub fn when<S, Fx>(cond: impl Into<Bool>, next: S) -> Step<S, Fx> {
    when_with(cond, next, Vec::new())
}

/// Accept a transition with `effects` when `cond` holds.
pub fn when_with<S, Fx>(cond: impl Into<Bool>, next: S, effects: Vec<Fx>) -> Step<S, Fx> {
    Step {
        branches: vec![StepBranch {
            guard: cond.into(),
            next,
            effects,
        }],
    }
}

/// Execute a [`Step`] concretely, returning the first branch whose guard is `true`.
pub fn run<S, Fx>(step: Step<S, Fx>) -> Option<(S, Vec<Fx>)> {
    for branch in step.branches {
        let taken = branch.guard.as_concrete().expect(
            "smt::run called with a symbolic guard; use SmtProof::for_machine for symbolic verification",
        );
        if taken {
            return Some((branch.next, branch.effects));
        }
    }
    None
}

/// Typed inductive proof builder derived directly from a [`Symbolic`] [`Machine`].
#[derive(Clone, Debug)]
pub struct SmtProofBuilder<M>
where
    M: Symbolic,
    M::State: SmtState,
    M::Event: SmtEvent,
{
    proof: SmtProof,
    sym_state: M::State,
    _marker: PhantomData<fn() -> M>,
}

impl<M> SmtProofBuilder<M>
where
    M: Symbolic,
    M::State: SmtState,
    M::Event: SmtEvent,
{
    pub(super) fn new(init: &M::State) -> Self {
        let mut proof = SmtProof::new();

        for spec in M::State::field_schema() {
            proof = match spec.bounds {
                Some((lo, hi)) => proof.var(spec.name, lo, hi),
                None => proof.unbounded_var(spec.name),
            };
        }
        for (name, val) in init.extract_concrete() {
            proof = proof.init(SymInt::var(name).eq(val));
        }

        let sym_state = M::State::symbolic();
        for sym_ev in M::Event::symbolic_events() {
            let live: Vec<_> = M::step(&sym_state, &sym_ev.event)
                .branches
                .into_iter()
                .filter(|b| !matches!(b.guard.as_sym().0, BoolExpr::Const(false)))
                .collect();
            let multi = live.len() > 1;
            let params: Vec<_> = sym_ev
                .params
                .iter()
                .map(|p| (p.name.clone(), p.bounds))
                .collect();
            let mut prior_neg: Option<SymBool> = None;

            for (idx, branch) in live.into_iter().enumerate() {
                let raw_guard = branch.guard.as_sym();
                let eff_guard = prior_neg
                    .as_ref()
                    .map_or_else(|| raw_guard.clone(), |p| p.clone().and(raw_guard.clone()));
                let tr_name = if multi {
                    format!("{}#{idx}", sym_ev.name)
                } else {
                    sym_ev.name.clone()
                };
                proof = proof.transition_with_params(
                    tr_name,
                    params.clone(),
                    eff_guard,
                    branch.next.extract_symbolic(),
                );
                let neg = raw_guard.not();
                prior_neg = Some(prior_neg.map_or(neg.clone(), |p| p.and(neg)));
            }
        }

        Self {
            proof,
            sym_state,
            _marker: PhantomData,
        }
    }

    /// Add a named safety invariant over the machine's state.
    pub fn invariant<F: FnOnce(&M::State) -> Bool>(
        mut self,
        name: impl Into<String>,
        pred: F,
    ) -> Self {
        self.proof = self.proof.invariant(name, pred(&self.sym_state).as_sym());
        self
    }

    /// Add a named assumption conjoined into initial states and every transition pre-state.
    pub fn assume<F: FnOnce(&M::State) -> Bool>(
        mut self,
        name: impl Into<String>,
        pred: F,
    ) -> Self {
        self.proof = self.proof.assume(name, pred(&self.sym_state).as_sym());
        self
    }

    /// Emit the standalone SMT-LIB2 base-case script.
    pub fn to_smtlib2_base(&self) -> String {
        self.proof.to_smtlib2_base()
    }

    /// Emit the standalone SMT-LIB2 inductive-step script for `transitions[transition_idx]`.
    pub fn to_smtlib2_step(&self, transition_idx: usize) -> String {
        self.proof.to_smtlib2_step(transition_idx)
    }

    /// Execute verification using the default instance of backend `B`.
    pub fn verify<B: SmtBackend + Default>(&self) -> SmtReport {
        self.proof.verify::<B>()
    }

    /// Execute verification using an explicit backend instance and [`SmtConfig`].
    pub fn verify_with<B: SmtBackend>(&self, backend: &B, config: SmtConfig) -> SmtReport {
        self.proof.verify_with(backend, config)
    }

    /// Borrow the underlying [`SmtProof`].
    pub fn as_proof(&self) -> &SmtProof {
        &self.proof
    }

    /// Consume this builder and return the underlying [`SmtProof`].
    pub fn into_proof(self) -> SmtProof {
        self.proof
    }
}

impl SmtProof {
    /// Derive an inductive [`SmtProofBuilder`] from a [`Symbolic`] [`Machine`] and concrete `init`.
    pub fn for_machine<M>(init: &M::State) -> SmtProofBuilder<M>
    where
        M: Symbolic,
        M::State: SmtState,
        M::Event: SmtEvent,
    {
        SmtProofBuilder::new(init)
    }
}
