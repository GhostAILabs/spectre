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
use super::expr::{SymBool, SymInt};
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

#[derive(Clone, Debug, Eq)]
enum BoolRepr {
    Concrete(bool),
    Err(&'static str),
    SymVar(String),
    Sym(SymBool),
}

impl std::hash::Hash for BoolRepr {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(b) => {
                0u8.hash(state);
                b.hash(state);
            }
            Self::Err(msg) => panic!("{msg}"),
            Self::SymVar(_) | Self::Sym(_) => {
                panic!("cannot hash symbolic smt::Bool")
            }
        }
    }
}

impl PartialEq for BoolRepr {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Concrete(a), Self::Concrete(b)) => a == b,
            (Self::Err(msg), _) | (_, Self::Err(msg)) => panic!("{msg}"),
            _ => panic!("cannot use Rust ==/!= on symbolic smt::Bool; use .eq() / .ne() instead"),
        }
    }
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
            BoolRepr::Err(msg) => panic!("{msg}"),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => None,
        }
    }

    /// Unwrap the concrete `bool` value (panics if symbolic or deferred error).
    pub fn get(&self) -> bool {
        match &self.0 {
            BoolRepr::Concrete(b) => *b,
            BoolRepr::Err(msg) => panic!("{msg}"),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => {
                panic!("called `smt::Bool::get()` on a symbolic value")
            }
        }
    }

    /// Convert to a [`SymBool`] expression.
    pub fn as_sym(&self) -> SymBool {
        match &self.0 {
            BoolRepr::Concrete(b) => SymBool::constant(*b),
            BoolRepr::Err(msg) => panic!("{msg}"),
            BoolRepr::SymVar(name) => SymBool::var(name.as_str()),
            BoolRepr::Sym(expr) => expr.clone(),
        }
    }

    /// Logical negation (`!self`).
    pub fn not_expr(&self) -> Self {
        match &self.0 {
            BoolRepr::Concrete(b) => Self::new(!b),
            BoolRepr::Err(msg) => Self(BoolRepr::Err(msg)),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => Self::from_sym(self.as_sym().not()),
        }
    }

    /// Logical conjunction (`self && other`).
    pub fn and(&self, other: impl Into<Self>) -> Self {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(false), _) | (_, BoolRepr::Concrete(false)) => Self::new(false),
            (BoolRepr::Concrete(true), BoolRepr::Concrete(b)) => Self::new(*b),
            (BoolRepr::Err(msg), _) | (_, BoolRepr::Err(msg)) => Self(BoolRepr::Err(msg)),
            _ => Self::from_sym(self.as_sym().and(rhs.as_sym())),
        }
    }

    /// Logical disjunction (`self || other`).
    pub fn or(&self, other: impl Into<Self>) -> Self {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(true), _) | (_, BoolRepr::Concrete(true)) => Self::new(true),
            (BoolRepr::Concrete(false), BoolRepr::Concrete(b)) => Self::new(*b),
            (BoolRepr::Err(msg), _) | (_, BoolRepr::Err(msg)) => Self(BoolRepr::Err(msg)),
            _ => Self::from_sym(self.as_sym().or(rhs.as_sym())),
        }
    }

    /// Logical implication (`self => other`).
    pub fn implies(&self, other: impl Into<Self>) -> Self {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(false), _) | (_, BoolRepr::Concrete(true)) => Self::new(true),
            (BoolRepr::Concrete(true), BoolRepr::Concrete(b)) => Self::new(*b),
            (BoolRepr::Err(msg), _) | (_, BoolRepr::Err(msg)) => Self(BoolRepr::Err(msg)),
            _ => Self::from_sym(self.as_sym().implies(rhs.as_sym())),
        }
    }

    /// Boolean equality (`self == other`).
    pub fn eq(&self, other: impl Into<Self>) -> Self {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(a), BoolRepr::Concrete(b)) => Self::new(*a == *b),
            (BoolRepr::Err(msg), _) | (_, BoolRepr::Err(msg)) => Self(BoolRepr::Err(msg)),
            _ => {
                let a = self.as_sym();
                let b = rhs.as_sym();
                Self::from_sym(a.clone().implies(b.clone()).and(b.implies(a)))
            }
        }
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
            BoolRepr::Err(msg) => Self(BoolRepr::Err(msg)),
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
            BoolRepr::Err(msg) => panic!("{msg}"),
            BoolRepr::SymVar(name) => SymInt::var(name.as_str()),
            BoolRepr::Sym(expr) => SymInt::ite(expr.clone(), 1, 0),
        }
    }
}

// ============================================================================
// Dual-Mode Integer Types (I64, U64, I32, U32, Int)
// ============================================================================

/// 129-bit signed concrete integer (`-(2^128 - 1)..=(2^128 - 1)`) so intermediate
/// products like `u64::MAX * u64::MAX` remain exact before a subsequent division.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SignedU128 {
    neg: bool,
    mag: u128,
}

impl SignedU128 {
    fn new(neg: bool, mag: u128) -> Self {
        Self {
            neg: neg && mag != 0,
            mag,
        }
    }

    fn from_i128(v: i128) -> Self {
        Self::new(v < 0, v.unsigned_abs())
    }

    fn to_i128(self) -> Option<i128> {
        if !self.neg {
            i128::try_from(self.mag).ok()
        } else if self.mag == i128::MIN.unsigned_abs() {
            Some(i128::MIN)
        } else {
            i128::try_from(self.mag).ok().map(|v| -v)
        }
    }

    fn checked_neg(self) -> Option<Self> {
        Some(Self::new(!self.neg, self.mag))
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        if self.neg == rhs.neg {
            Some(Self::new(self.neg, self.mag.checked_add(rhs.mag)?))
        } else if self.mag >= rhs.mag {
            Some(Self::new(self.neg, self.mag - rhs.mag))
        } else {
            Some(Self::new(rhs.neg, rhs.mag - self.mag))
        }
    }

    fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.checked_add(Self::new(!rhs.neg, rhs.mag))
    }

    fn checked_mul(self, rhs: Self) -> Option<Self> {
        Some(Self::new(
            self.neg != rhs.neg,
            self.mag.checked_mul(rhs.mag)?,
        ))
    }

    fn checked_div_euclid(self, rhs: Self) -> Option<Self> {
        if rhs.mag == 0 {
            return None;
        }
        let q_mag = self.mag / rhs.mag;
        let r_mag = self.mag % rhs.mag;
        if !self.neg || r_mag == 0 {
            Some(Self::new(self.neg != rhs.neg, q_mag))
        } else {
            Some(Self::new(!rhs.neg, q_mag.checked_add(1)?))
        }
    }

    fn checked_rem_euclid(self, rhs: Self) -> Option<Self> {
        if rhs.mag == 0 {
            return None;
        }
        let r_mag = self.mag % rhs.mag;
        if !self.neg || r_mag == 0 {
            Some(Self::new(false, r_mag))
        } else {
            Some(Self::new(false, rhs.mag - r_mag))
        }
    }
}

impl Ord for SignedU128 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self.neg, other.neg) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => self.mag.cmp(&other.mag),
            (true, true) => other.mag.cmp(&self.mag),
        }
    }
}

impl PartialOrd for SignedU128 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SignedU128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.neg {
            write!(f, "-{}", self.mag)
        } else {
            write!(f, "{}", self.mag)
        }
    }
}

/// Shared representation for dual-mode integers.
/// `OutOfRange` defers concrete overflow/div-by-zero until `.get()` / `as_sym()` / comparison
/// so eager evaluation of rejected `smt::when(false, ...)` branches never spuriously panics.
#[derive(Clone, Debug, Eq)]
enum IntVal<T> {
    Concrete(T),
    OutOfRange(Option<SignedU128>),
    Sym(SymInt),
}

impl<T: std::hash::Hash> std::hash::Hash for IntVal<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(v) => {
                0u8.hash(state);
                v.hash(state);
            }
            Self::OutOfRange(v) => {
                1u8.hash(state);
                v.hash(state);
            }
            Self::Sym(_) => panic!("cannot hash symbolic smt.* integer"),
        }
    }
}

impl<T: PartialEq> PartialEq for IntVal<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Concrete(a), Self::Concrete(b)) => a == b,
            (Self::OutOfRange(a), Self::OutOfRange(b)) => a == b,
            (Self::Concrete(_), Self::OutOfRange(_)) | (Self::OutOfRange(_), Self::Concrete(_)) => {
                false
            }
            _ => {
                panic!("cannot use Rust ==/!= on symbolic smt.* integer; use .eq() / .ne() instead")
            }
        }
    }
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
                panic!("arithmetic overflow/underflow or division by zero in smt::{name}")
            }
            Self::Sym(_) => panic!("called `smt::{name}::get()` on a symbolic value"),
        }
    }

    fn as_sym(&self) -> SymInt {
        match self {
            Self::Concrete(v) => SymInt::constant((*v).into()),
            Self::OutOfRange(Some(v)) => {
                if let Some(i) = v.to_i128() {
                    SymInt::constant(i)
                } else {
                    let half = (v.mag / 2) as i128;
                    let rem = (v.mag % 2) as i128;
                    let pos = SymInt::constant(half) * 2 + rem;
                    if v.neg { -pos } else { pos }
                }
            }
            Self::OutOfRange(None) => {
                panic!(
                    "cannot convert invalid concrete SMT integer (overflow or div-by-zero) to SymInt"
                )
            }
            Self::Sym(expr) => expr.clone(),
        }
    }

    fn from_wide_opt(val: Option<SignedU128>) -> Self {
        match val {
            Some(v) => v
                .to_i128()
                .and_then(|i| T::try_from(i).ok())
                .map_or(Self::OutOfRange(Some(v)), Self::Concrete),
            None => Self::OutOfRange(None),
        }
    }

    fn concrete_wide(&self) -> Option<Option<SignedU128>> {
        match self {
            Self::Concrete(v) => Some(Some(SignedU128::from_i128((*v).into()))),
            Self::OutOfRange(v) => Some(*v),
            Self::Sym(_) => None,
        }
    }

    fn binop(
        &self,
        rhs: &Self,
        c_op: fn(SignedU128, SignedU128) -> Option<SignedU128>,
        s_op: impl FnOnce(SymInt, SymInt) -> SymInt,
    ) -> Self {
        match (self.concrete_wide(), rhs.concrete_wide()) {
            (Some(Some(a)), Some(Some(b))) => Self::from_wide_opt(c_op(a, b)),
            (Some(_), Some(_)) => Self::OutOfRange(None),
            _ => Self::Sym(s_op(self.as_sym(), rhs.as_sym())),
        }
    }

    fn cmp(
        &self,
        rhs: &Self,
        c_op: fn(SignedU128, SignedU128) -> bool,
        s_op: impl FnOnce(SymInt, SymInt) -> SymBool,
    ) -> Bool {
        match (self.concrete_wide(), rhs.concrete_wide()) {
            (Some(Some(a)), Some(Some(b))) => Bool::new(c_op(a, b)),
            (Some(_), Some(_)) => Bool(BoolRepr::Err(
                "comparison on invalid concrete SMT integer (overflow or division by zero)",
            )),
            _ => Bool::from_sym(s_op(self.as_sym(), rhs.as_sym())),
        }
    }

    fn neg(&self) -> Self {
        match self.concrete_wide() {
            Some(a) => Self::from_wide_opt(a.and_then(SignedU128::checked_neg)),
            None => Self::Sym(-self.as_sym()),
        }
    }

    fn ite(cond: Bool, then_v: Self, else_v: Self) -> Self {
        match &cond.0 {
            BoolRepr::Concrete(true) => then_v,
            BoolRepr::Concrete(false) => else_v,
            BoolRepr::Err(_) => Self::OutOfRange(None),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => {
                Self::Sym(SymInt::ite(cond.as_sym(), then_v.as_sym(), else_v.as_sym()))
            }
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
                Self(self.0.binop(&rhs.into().0, SignedU128::checked_div_euclid, |a, b| a.div(b)))
            }

            /// Euclidean integer modulo (matching SMT-LIB2 `Ints` `mod`).
            #[allow(clippy::should_implement_trait)]
            pub fn rem(&self, rhs: impl Into<Self>) -> Self {
                Self(self.0.binop(&rhs.into().0, SignedU128::checked_rem_euclid, |a, b| a.rem(b)))
            }
        }

        impl From<$Prim> for $Name { fn from(value: $Prim) -> Self { Self::new(value) } }
        impl From<&$Name> for $Name { fn from(value: &$Name) -> Self { value.clone() } }

        impl_int_binop!($Name, Add, add, SignedU128::checked_add, Add::add);
        impl_int_binop!($Name, Sub, sub, SignedU128::checked_sub, Sub::sub);
        impl_int_binop!($Name, Mul, mul, SignedU128::checked_mul, Mul::mul);
        impl_int_binop!($Name, Div, div, SignedU128::checked_div_euclid, |a, b| a.div(b));
        impl_int_binop!($Name, Rem, rem, SignedU128::checked_rem_euclid, |a, b| a.rem(b));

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

#[derive(Clone, Debug, Eq)]
enum EnumRepr<T> {
    Concrete(T),
    Err(&'static str),
    Sym(SymInt),
}

impl<T: std::hash::Hash> std::hash::Hash for EnumRepr<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(v) => {
                0u8.hash(state);
                v.hash(state);
            }
            Self::Err(msg) => panic!("{msg}"),
            Self::Sym(_) => panic!("cannot hash symbolic smt::Enum"),
        }
    }
}

impl<T: PartialEq> PartialEq for EnumRepr<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Concrete(a), Self::Concrete(b)) => a == b,
            (Self::Err(msg), _) | (_, Self::Err(msg)) => panic!("{msg}"),
            _ => panic!(
                "cannot use Rust ==/!= on symbolic smt::Enum; use .eq() / .ne() / .is() instead"
            ),
        }
    }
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
            EnumRepr::Err(msg) => panic!("{msg}"),
            EnumRepr::Sym(_) => None,
        }
    }

    /// Unwrap the concrete enum variant (panics if symbolic or deferred error).
    pub fn get(&self) -> T {
        match &self.0 {
            EnumRepr::Concrete(v) => *v,
            EnumRepr::Err(msg) => panic!("{msg}"),
            EnumRepr::Sym(_) => panic!("called `smt::Enum::get()` on a symbolic value"),
        }
    }

    /// Convert to a [`SymInt`] discriminant expression.
    pub fn as_sym(&self) -> SymInt {
        match &self.0 {
            EnumRepr::Concrete(v) => SymInt::constant(v.to_discriminant() as i128),
            EnumRepr::Err(msg) => panic!("{msg}"),
            EnumRepr::Sym(expr) => expr.clone(),
        }
    }

    /// Equality comparison (`self == other`).
    pub fn eq(&self, other: impl Into<Self>) -> Bool {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (EnumRepr::Concrete(a), EnumRepr::Concrete(b)) => Bool::new(*a == *b),
            (EnumRepr::Err(msg), _) | (_, EnumRepr::Err(msg)) => Bool(BoolRepr::Err(msg)),
            _ => Bool::from_sym(self.as_sym().eq(rhs.as_sym())),
        }
    }

    /// Inequality comparison (`self != other`).
    pub fn ne(&self, other: impl Into<Self>) -> Bool {
        let rhs = other.into();
        match (&self.0, &rhs.0) {
            (EnumRepr::Concrete(a), EnumRepr::Concrete(b)) => Bool::new(*a != *b),
            (EnumRepr::Err(msg), _) | (_, EnumRepr::Err(msg)) => Bool(BoolRepr::Err(msg)),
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
        match &c.0 {
            BoolRepr::Concrete(true) => t,
            BoolRepr::Concrete(false) => e,
            BoolRepr::Err(msg) => Self(EnumRepr::Err(msg)),
            BoolRepr::SymVar(_) | BoolRepr::Sym(_) => {
                Self::from_sym(SymInt::ite(c.as_sym(), t.as_sym(), e.as_sym()))
            }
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
            let mut live = Vec::new();
            for b in M::step(&sym_state, &sym_ev.event).branches {
                match b.guard.as_concrete() {
                    Some(false) => continue,
                    Some(true) => {
                        live.push(b);
                        break;
                    }
                    None => live.push(b),
                }
            }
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
