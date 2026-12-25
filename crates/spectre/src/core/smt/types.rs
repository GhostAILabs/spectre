//! Machine-derived dual-mode SMT types (`I64`, `U64`, `I32`, `U32`, `Int`, `Bool`, `Enum<T>`).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Add, BitAnd, BitOr, Div, Mul, Neg, Not, Rem, Sub};

use crate::Machine;

use super::backend::SmtBackend;
use super::expr::{SymBool, SymInt};
use super::proof::{SmtConfig, SmtProof, SmtReport};

/// Metadata for a single symbolic state field or event parameter.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtFieldSpec {
    /// Variable name in the generated [`SmtProof`].
    pub name: String,
    /// Inclusive integer domain bounds `(lo, hi)`, or `None` for unbounded `Int`.
    pub bounds: Option<(i128, i128)>,
}

impl SmtFieldSpec {
    /// Declare the variable `name` over `bounds` (`None` for unbounded `Int`).
    #[must_use]
    pub fn new(name: impl Into<String>, bounds: Option<(i128, i128)>) -> Self {
        Self {
            name: name.into(),
            bounds,
        }
    }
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
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct SymbolicEvent<E> {
    /// Transition name (typically the enum variant name).
    pub name: String,
    /// Per-transition symbolic parameter declarations for event payload fields.
    pub params: Vec<SmtFieldSpec>,
    /// Event instance populated with symbolic payload placeholders.
    pub event: E,
}

impl<E> SymbolicEvent<E> {
    /// Template for the transition `name` taking `params`, with `event` holding their placeholders.
    #[must_use]
    pub fn new(name: impl Into<String>, params: Vec<SmtFieldSpec>, event: E) -> Self {
        Self {
            name: name.into(),
            params,
            event,
        }
    }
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

macro_rules! impl_ref_binop {
    ($Type:ident, $Trait:ident, $method:ident, $body:expr) => {
        impl<R: Into<$Type>> $Trait<R> for $Type {
            type Output = $Type;
            fn $method(self, rhs: R) -> $Type {
                ($body)(&self, rhs.into())
            }
        }
        impl<R: Into<$Type>> $Trait<R> for &$Type {
            type Output = $Type;
            fn $method(self, rhs: R) -> $Type {
                ($body)(self, rhs.into())
            }
        }
    };
}

macro_rules! impl_ref_unop {
    ($Type:ident, $Trait:ident, $method:ident, $body:expr) => {
        impl $Trait for $Type {
            type Output = $Type;
            fn $method(self) -> $Type {
                ($body)(&self)
            }
        }
        impl $Trait for &$Type {
            type Output = $Type;
            fn $method(self) -> $Type {
                ($body)(self)
            }
        }
    };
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

impl Hash for BoolRepr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(b) => (0u8, b).hash(state),
            Self::Err(msg) => panic!("{msg}"),
            _ => panic!("cannot hash symbolic smt::Bool"),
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
///
/// # Panics
///
/// The derived `PartialEq` and `Hash` impls compare / hash concrete values only and
/// panic on symbolic ones. In code that may run symbolically, use `.eq()` / `.ne()`
/// or check [`as_concrete`](Self::as_concrete) first.
pub struct Bool(BoolRepr);

impl Bool {
    /// Construct a concrete `Bool`.
    pub fn new(value: bool) -> Self {
        Self(BoolRepr::Concrete(value))
    }
    /// Construct a symbolic `Bool` from a [`SymBool`] expression.
    pub(crate) fn from_sym(expr: SymBool) -> Self {
        Self(BoolRepr::Sym(expr))
    }
    /// Construct a symbolic `Bool` referencing variable `name`.
    pub(crate) fn sym_var(name: impl Into<String>) -> Self {
        Self(BoolRepr::SymVar(name.into()))
    }
    /// Return the concrete `bool` if concrete, or `None` if symbolic.
    pub fn as_concrete(&self) -> Option<bool> {
        match &self.0 {
            BoolRepr::Concrete(b) => Some(*b),
            BoolRepr::Err(msg) => panic!("{msg}"),
            _ => None,
        }
    }
    /// Unwrap the concrete `bool` (panics if symbolic or deferred error).
    pub fn get(&self) -> bool {
        match self.as_concrete() {
            Some(b) => b,
            None => panic!("called `smt::Bool::get()` on a symbolic value"),
        }
    }
    /// Convert to a [`SymBool`] expression.
    pub(crate) fn as_sym(&self) -> SymBool {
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
            _ => Self::from_sym(self.as_sym().not()),
        }
    }
    fn binop(
        &self,
        rhs: Self,
        absorb: Option<(bool, bool, bool)>,
        c_op: fn(bool, bool) -> bool,
        s_op: impl FnOnce(&SymBool, SymBool) -> SymBool,
    ) -> Self {
        if let Some((la, ra, out)) = absorb {
            if matches!(self.0, BoolRepr::Concrete(v) if v == la)
                || matches!(rhs.0, BoolRepr::Concrete(v) if v == ra)
            {
                return Self::new(out);
            }
        }
        match (&self.0, &rhs.0) {
            (BoolRepr::Concrete(a), BoolRepr::Concrete(b)) => Self::new(c_op(*a, *b)),
            (BoolRepr::Err(msg), _) | (_, BoolRepr::Err(msg)) => Self(BoolRepr::Err(msg)),
            _ => Self::from_sym(s_op(&self.as_sym(), rhs.as_sym())),
        }
    }
    /// Logical conjunction (`self && other`).
    pub fn and(&self, o: impl Into<Self>) -> Self {
        self.binop(
            o.into(),
            Some((false, false, false)),
            |a, b| a && b,
            SymBool::and,
        )
    }
    /// Logical disjunction (`self || other`).
    pub fn or(&self, o: impl Into<Self>) -> Self {
        self.binop(
            o.into(),
            Some((true, true, true)),
            |a, b| a || b,
            SymBool::or,
        )
    }
    /// Logical implication (`self => other`).
    pub fn implies(&self, o: impl Into<Self>) -> Self {
        self.binop(
            o.into(),
            Some((false, true, true)),
            |a, b| !a || b,
            SymBool::implies,
        )
    }
    /// Boolean equality (`self == other`).
    pub fn eq(&self, o: impl Into<Self>) -> Self {
        self.binop(
            o.into(),
            None,
            |a, b| a == b,
            |a, b| a.implies(b.clone()).and(b.implies(a.clone())),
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
            BoolRepr::Err(msg) => Self(BoolRepr::Err(msg)),
            _ => {
                let cs = c.as_sym();
                Self::from_sym(cs.clone().and(t.as_sym()).or(cs.not().and(e.as_sym())))
            }
        }
    }
}

impl From<bool> for Bool {
    fn from(v: bool) -> Self {
        Self::new(v)
    }
}
impl From<&Bool> for Bool {
    fn from(v: &Bool) -> Self {
        v.clone()
    }
}

impl_ref_binop!(Bool, BitAnd, bitand, |a: &Bool, b| a.and(b));
impl_ref_binop!(Bool, BitOr, bitor, |a: &Bool, b| a.or(b));
impl_ref_unop!(Bool, Not, not, Bool::not_expr);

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

/// 129-bit signed concrete integer (`-(2^128 - 1)..=(2^128 - 1)`).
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
        let (q, r) = (self.mag.checked_div(rhs.mag)?, self.mag % rhs.mag);
        if !self.neg || r == 0 {
            Some(Self::new(self.neg != rhs.neg, q))
        } else {
            Some(Self::new(!rhs.neg, q.checked_add(1)?))
        }
    }
    fn checked_rem_euclid(self, rhs: Self) -> Option<Self> {
        let r = self.mag.checked_rem(rhs.mag)?;
        Some(Self::new(
            false,
            if !self.neg || r == 0 { r } else { rhs.mag - r },
        ))
    }
}

impl Ord for SignedU128 {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.neg, other.neg) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.mag.cmp(&other.mag),
            (true, true) => other.mag.cmp(&self.mag),
        }
    }
}
impl PartialOrd for SignedU128 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl fmt::Display for SignedU128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", if self.neg { "-" } else { "" }, self.mag)
    }
}

#[derive(Clone, Debug, Eq)]
enum IntVal<T> {
    Concrete(T),
    OutOfRange(Option<SignedU128>),
    Sym(SymInt),
}

impl<T: Hash> Hash for IntVal<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(v) => (0u8, v).hash(state),
            Self::OutOfRange(v) => (1u8, v).hash(state),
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
            _ => None,
        }
    }
    fn get(&self, name: &str, min: T, max: T) -> T {
        match self {
            Self::Concrete(v) => *v,
            Self::OutOfRange(Some(v)) => {
                panic!(
                    "arithmetic overflow/underflow in smt::{name}: value {v} outside {min}..={max}"
                )
            }
            Self::OutOfRange(None) => {
                panic!("arithmetic overflow/underflow or division by zero in smt::{name}")
            }
            Self::Sym(_) => panic!("called `smt::{name}::get()` on a symbolic value"),
        }
    }
    fn as_sym(&self) -> SymInt {
        match self {
            Self::Concrete(v) => SymInt::constant((*v).into()),
            Self::OutOfRange(Some(v)) => v.to_i128().map_or_else(
                || {
                    let pos = SymInt::constant((v.mag / 2) as i128) * 2 + (v.mag % 2) as i128;
                    if v.neg { -pos } else { pos }
                },
                SymInt::constant,
            ),
            Self::OutOfRange(None) => {
                panic!(
                    "cannot convert invalid concrete SMT integer (overflow or div-by-zero) to SymInt"
                )
            }
            Self::Sym(expr) => expr.clone(),
        }
    }
    fn from_wide_opt(val: Option<SignedU128>) -> Self {
        val.map_or(Self::OutOfRange(None), |v| {
            v.to_i128()
                .and_then(|i| T::try_from(i).ok())
                .map_or(Self::OutOfRange(Some(v)), Self::Concrete)
        })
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
        s_op: impl FnOnce(&SymInt, SymInt) -> SymBool,
    ) -> Bool {
        match (self.concrete_wide(), rhs.concrete_wide()) {
            (Some(Some(a)), Some(Some(b))) => Bool::new(c_op(a, b)),
            (Some(_), Some(_)) => Bool(BoolRepr::Err(
                "comparison on invalid concrete SMT integer (overflow or division by zero)",
            )),
            _ => Bool::from_sym(s_op(&self.as_sym(), rhs.as_sym())),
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
            _ => Self::Sym(SymInt::ite(cond.as_sym(), then_v.as_sym(), else_v.as_sym())),
        }
    }
}

macro_rules! define_smt_int {
    ($(#[$meta:meta])* pub struct $Name:ident($Prim:ty, bounds = $bounds:expr, signed = $signed:tt);) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        ///
        /// # Panics
        ///
        /// The derived `PartialEq` and `Hash` impls compare / hash concrete values only and
        /// panic on symbolic ones. In code that may run symbolically, use `.eq()` / `.ne()`
        /// or check [`as_concrete`](Self::as_concrete) first.
        pub struct $Name(IntVal<$Prim>);

        impl $Name {
            /// Construct a concrete value.
            pub fn new(value: $Prim) -> Self { Self(IntVal::Concrete(value)) }
            /// Construct a symbolic value from a [`SymInt`] expression.
            pub(crate) fn from_sym(expr: SymInt) -> Self { Self(IntVal::Sym(expr)) }
            /// Return the concrete value if concrete and in range, or `None` otherwise.
            pub fn as_concrete(&self) -> Option<$Prim> { self.0.as_concrete() }
            /// Unwrap the concrete value (panics if symbolic or out of range).
            pub fn get(&self) -> $Prim { self.0.get(stringify!($Name), <$Prim>::MIN, <$Prim>::MAX) }
            /// Convert to a [`SymInt`] expression.
            pub(crate) fn as_sym(&self) -> SymInt { self.0.as_sym() }
            /// Equality comparison (`self == other`).
            pub fn eq(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a == b, SymInt::eq) }
            /// Inequality comparison (`self != other`).
            pub fn ne(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a != b, SymInt::ne) }
            /// Strict less-than comparison (`self < other`).
            pub fn lt(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a < b, SymInt::lt) }
            /// Less-than-or-equal comparison (`self <= other`).
            pub fn le(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a <= b, SymInt::le) }
            /// Strict greater-than comparison (`self > other`).
            pub fn gt(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a > b, SymInt::gt) }
            /// Greater-than-or-equal comparison (`self >= other`).
            pub fn ge(&self, o: impl Into<Self>) -> Bool { self.0.cmp(&o.into().0, |a, b| a >= b, SymInt::ge) }
            /// Minimum of two values.
            pub fn min(a: impl Into<Self>, b: impl Into<Self>) -> Self {
                Self(a.into().0.binop(&b.into().0, |x, y| Some(x.min(y)), SymInt::min))
            }
            /// Maximum of two values.
            pub fn max(a: impl Into<Self>, b: impl Into<Self>) -> Self {
                Self(a.into().0.binop(&b.into().0, |x, y| Some(x.max(y)), SymInt::max))
            }
            /// Conditional expression (`if cond { t } else { e }`).
            pub fn ite(cond: impl Into<Bool>, t: impl Into<Self>, e: impl Into<Self>) -> Self {
                Self(IntVal::ite(cond.into(), t.into().0, e.into().0))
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

        impl From<$Prim> for $Name { fn from(v: $Prim) -> Self { Self::new(v) } }
        impl From<&$Name> for $Name { fn from(v: &$Name) -> Self { v.clone() } }

        impl_ref_binop!($Name, Add, add, |a: &$Name, b: $Name| $Name(a.0.binop(&b.0, SignedU128::checked_add, Add::add)));
        impl_ref_binop!($Name, Sub, sub, |a: &$Name, b: $Name| $Name(a.0.binop(&b.0, SignedU128::checked_sub, Sub::sub)));
        impl_ref_binop!($Name, Mul, mul, |a: &$Name, b: $Name| $Name(a.0.binop(&b.0, SignedU128::checked_mul, Mul::mul)));
        impl_ref_binop!($Name, Div, div, |a: &$Name, b: $Name| a.div(b));
        impl_ref_binop!($Name, Rem, rem, |a: &$Name, b: $Name| a.rem(b));

        impl SmtField for $Name {
            fn smt_bounds() -> Option<(i128, i128)> { $bounds }
            fn smt_sym(name: &str) -> Self { Self::from_sym(SymInt::var(name)) }
            fn smt_concrete(&self) -> i128 { i128::from(self.get()) }
            fn smt_expr(&self) -> SymInt { self.as_sym() }
        }

        define_smt_int!(@neg $Name, $signed);
    };
    (@neg $Name:ident, true) => { impl_ref_unop!($Name, Neg, neg, |a: &$Name| $Name(a.0.neg())); };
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
    fn from(v: i32) -> Self {
        Self::new(i128::from(v))
    }
}
impl From<i64> for Int {
    fn from(v: i64) -> Self {
        Self::new(i128::from(v))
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

impl<T: Hash> Hash for EnumRepr<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Concrete(v) => (0u8, v).hash(state),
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
///
/// # Panics
///
/// The derived `PartialEq` and `Hash` impls compare / hash concrete values only and
/// panic on symbolic ones. In code that may run symbolically, use `.eq()` / `.ne()`
/// or check [`as_concrete`](Self::as_concrete) first.
pub struct Enum<T: SmtEnum>(EnumRepr<T>);

impl<T: SmtEnum> Enum<T> {
    /// Construct a concrete `Enum<T>` value.
    pub fn new(value: T) -> Self {
        Self(EnumRepr::Concrete(value))
    }
    /// Construct a symbolic `Enum<T>` from a [`SymInt`] discriminant expression.
    pub(crate) fn from_sym(expr: SymInt) -> Self {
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
        match self.as_concrete() {
            Some(v) => v,
            None => panic!("called `smt::Enum::get()` on a symbolic value"),
        }
    }
    /// Convert to a [`SymInt`] discriminant expression.
    pub(crate) fn as_sym(&self) -> SymInt {
        match &self.0 {
            EnumRepr::Concrete(v) => SymInt::constant(v.to_discriminant() as i128),
            EnumRepr::Err(msg) => panic!("{msg}"),
            EnumRepr::Sym(expr) => expr.clone(),
        }
    }
    fn cmp_eq(&self, other: Self, eq: bool) -> Bool {
        match (&self.0, &other.0) {
            (EnumRepr::Concrete(a), EnumRepr::Concrete(b)) => Bool::new((a == b) == eq),
            (EnumRepr::Err(msg), _) | (_, EnumRepr::Err(msg)) => Bool(BoolRepr::Err(msg)),
            _ => Bool::from_sym(if eq {
                self.as_sym().eq(other.as_sym())
            } else {
                self.as_sym().ne(other.as_sym())
            }),
        }
    }
    /// Equality comparison (`self == other`).
    pub fn eq(&self, other: impl Into<Self>) -> Bool {
        self.cmp_eq(other.into(), true)
    }
    /// Inequality comparison (`self != other`).
    pub fn ne(&self, other: impl Into<Self>) -> Bool {
        self.cmp_eq(other.into(), false)
    }
    /// Convenience alias for `self.eq(variant)`.
    pub fn is(&self, variant: T) -> Bool {
        self.eq(variant)
    }
    /// Conditional selection (`if cond { t } else { e }`).
    pub fn ite(cond: impl Into<Bool>, t: impl Into<Self>, e: impl Into<Self>) -> Self {
        let (c, t, e) = (cond.into(), t.into(), e.into());
        match &c.0 {
            BoolRepr::Concrete(true) => t,
            BoolRepr::Concrete(false) => e,
            BoolRepr::Err(msg) => Self(EnumRepr::Err(msg)),
            _ => Self::from_sym(SymInt::ite(c.as_sym(), t.as_sym(), e.as_sym())),
        }
    }
}

impl<T: SmtEnum> From<T> for Enum<T> {
    fn from(v: T) -> Self {
        Self::new(v)
    }
}
impl<T: SmtEnum> From<&Enum<T>> for Enum<T> {
    fn from(v: &Enum<T>) -> Self {
        v.clone()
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
    for b in step.branches {
        match b.guard.as_concrete() {
            Some(true) => return Some((b.next, b.effects)),
            Some(false) => {}
            None => panic!(
                "smt::run called with a symbolic guard; use SmtProof::for_machine for symbolic verification"
            ),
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
