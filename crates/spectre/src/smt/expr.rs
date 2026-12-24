use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};

/// Maximum permitted expression AST depth to prevent stack overflow on pathological inputs.
pub(super) const MAX_EXPR_DEPTH: usize = 256;

// ============================================================================
// Expression AST
// ============================================================================

/// Symbolic integer expression over unbounded mathematical integers (`Int`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SymInt(pub(super) IntExpr);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum IntExpr {
    Var(String),
    Const(i128),
    Neg(Box<IntExpr>),
    Add(Box<IntExpr>, Box<IntExpr>),
    Sub(Box<IntExpr>, Box<IntExpr>),
    Mul(Box<IntExpr>, Box<IntExpr>),
    Div(Box<IntExpr>, Box<IntExpr>),
    Mod(Box<IntExpr>, Box<IntExpr>),
    Min(Box<IntExpr>, Box<IntExpr>),
    Max(Box<IntExpr>, Box<IntExpr>),
    Ite(Box<BoolExpr>, Box<IntExpr>, Box<IntExpr>),
}

/// Symbolic boolean formula over [`SymInt`] expressions.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SymBool(pub(super) BoolExpr);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BoolExpr {
    Const(bool),
    Not(Box<BoolExpr>),
    And(Box<BoolExpr>, Box<BoolExpr>),
    Or(Box<BoolExpr>, Box<BoolExpr>),
    Implies(Box<BoolExpr>, Box<BoolExpr>),
    Cmp(CmpOp, Box<IntExpr>, Box<IntExpr>),
}

enum HashWork<'a> {
    Int(&'a IntExpr),
    Bool(&'a BoolExpr),
}

fn hash_expr_iterative<H: Hasher>(root: HashWork<'_>, state: &mut H) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            HashWork::Int(e) => match e {
                IntExpr::Var(name) => {
                    0u8.hash(state);
                    name.hash(state);
                }
                IntExpr::Const(v) => {
                    1u8.hash(state);
                    v.hash(state);
                }
                IntExpr::Neg(a) => {
                    2u8.hash(state);
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Add(a, b) => {
                    3u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Sub(a, b) => {
                    4u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Mul(a, b) => {
                    5u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Div(a, b) => {
                    6u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Mod(a, b) => {
                    7u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Min(a, b) => {
                    8u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Max(a, b) => {
                    9u8.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
                IntExpr::Ite(c, t, f) => {
                    10u8.hash(state);
                    stack.push(HashWork::Int(f));
                    stack.push(HashWork::Int(t));
                    stack.push(HashWork::Bool(c));
                }
            },
            HashWork::Bool(e) => match e {
                BoolExpr::Const(v) => {
                    20u8.hash(state);
                    v.hash(state);
                }
                BoolExpr::Not(a) => {
                    21u8.hash(state);
                    stack.push(HashWork::Bool(a));
                }
                BoolExpr::And(a, b) => {
                    22u8.hash(state);
                    stack.push(HashWork::Bool(b));
                    stack.push(HashWork::Bool(a));
                }
                BoolExpr::Or(a, b) => {
                    23u8.hash(state);
                    stack.push(HashWork::Bool(b));
                    stack.push(HashWork::Bool(a));
                }
                BoolExpr::Implies(a, b) => {
                    24u8.hash(state);
                    stack.push(HashWork::Bool(b));
                    stack.push(HashWork::Bool(a));
                }
                BoolExpr::Cmp(op, a, b) => {
                    25u8.hash(state);
                    op.hash(state);
                    stack.push(HashWork::Int(b));
                    stack.push(HashWork::Int(a));
                }
            },
        }
    }
}

impl Hash for IntExpr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_expr_iterative(HashWork::Int(self), state);
    }
}

impl Hash for BoolExpr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_expr_iterative(HashWork::Bool(self), state);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub(super) fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Le => Self::Gt,
            Self::Gt => Self::Le,
            Self::Ge => Self::Lt,
        }
    }

    pub(super) fn flip(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }
}

impl SymInt {
    /// Reference a symbolic integer state variable by name.
    pub fn var(name: impl Into<String>) -> Self {
        Self(IntExpr::Var(name.into()))
    }

    /// Construct a symbolic integer constant.
    pub fn constant(val: i128) -> Self {
        Self(IntExpr::Const(val))
    }

    /// Conditional expression: `if cond { then_e } else { else_e }`.
    pub fn ite(
        cond: impl Into<SymBool>,
        then_e: impl Into<SymInt>,
        else_e: impl Into<SymInt>,
    ) -> Self {
        Self(IntExpr::Ite(
            Box::new(cond.into().0),
            Box::new(then_e.into().0),
            Box::new(else_e.into().0),
        ))
    }

    /// Minimum of two symbolic integers.
    pub fn min(a: impl Into<SymInt>, b: impl Into<SymInt>) -> Self {
        Self(IntExpr::Min(Box::new(a.into().0), Box::new(b.into().0)))
    }

    /// Maximum of two symbolic integers.
    pub fn max(a: impl Into<SymInt>, b: impl Into<SymInt>) -> Self {
        Self(IntExpr::Max(Box::new(a.into().0), Box::new(b.into().0)))
    }

    /// Euclidean integer division (`(div self rhs)` in SMT-LIB2 `Ints` theory).
    ///
    /// For `rhs != 0`, satisfies `self = rhs * div(self, rhs) + rem(self, rhs)`
    /// with `0 <= rem(self, rhs) < |rhs|`.
    #[allow(clippy::should_implement_trait)]
    pub fn div(&self, rhs: impl Into<SymInt>) -> Self {
        Self(IntExpr::Div(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }

    /// Euclidean integer modulo (`(mod self rhs)` in SMT-LIB2 `Ints` theory).
    ///
    /// For `rhs != 0`, always satisfies `0 <= rem(self, rhs) < |rhs|`.
    #[allow(clippy::should_implement_trait)]
    pub fn rem(&self, rhs: impl Into<SymInt>) -> Self {
        Self(IntExpr::Mod(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }

    /// Symbolic equality (`self == other`).
    pub fn eq(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Eq,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic inequality (`self != other`).
    pub fn ne(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Ne,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic strict less-than (`self < other`).
    pub fn lt(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Lt,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic less-than-or-equal (`self <= other`).
    pub fn le(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Le,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic strict greater-than (`self > other`).
    pub fn gt(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Gt,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Symbolic greater-than-or-equal (`self >= other`).
    pub fn ge(&self, other: impl Into<SymInt>) -> SymBool {
        SymBool(BoolExpr::Cmp(
            CmpOp::Ge,
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }
}

impl From<i32> for SymInt {
    fn from(val: i32) -> Self {
        Self::constant(i128::from(val))
    }
}

impl From<i64> for SymInt {
    fn from(val: i64) -> Self {
        Self::constant(i128::from(val))
    }
}

impl From<i128> for SymInt {
    fn from(val: i128) -> Self {
        Self::constant(val)
    }
}

impl From<&SymInt> for SymInt {
    fn from(val: &SymInt) -> Self {
        val.clone()
    }
}

impl<R: Into<SymInt>> Add<R> for SymInt {
    type Output = SymInt;

    fn add(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Add(Box::new(self.0), Box::new(rhs.into().0)))
    }
}

impl<R: Into<SymInt>> Add<R> for &SymInt {
    type Output = SymInt;

    fn add(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Add(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }
}

impl<R: Into<SymInt>> Sub<R> for SymInt {
    type Output = SymInt;

    fn sub(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Sub(Box::new(self.0), Box::new(rhs.into().0)))
    }
}

impl<R: Into<SymInt>> Sub<R> for &SymInt {
    type Output = SymInt;

    fn sub(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Sub(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }
}

impl<R: Into<SymInt>> Mul<R> for SymInt {
    type Output = SymInt;

    fn mul(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Mul(Box::new(self.0), Box::new(rhs.into().0)))
    }
}

impl<R: Into<SymInt>> Mul<R> for &SymInt {
    type Output = SymInt;

    fn mul(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Mul(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }
}

impl<R: Into<SymInt>> Div<R> for SymInt {
    type Output = SymInt;

    fn div(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Div(Box::new(self.0), Box::new(rhs.into().0)))
    }
}

impl<R: Into<SymInt>> Div<R> for &SymInt {
    type Output = SymInt;

    fn div(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Div(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }
}

impl<R: Into<SymInt>> Rem<R> for SymInt {
    type Output = SymInt;

    fn rem(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Mod(Box::new(self.0), Box::new(rhs.into().0)))
    }
}

impl<R: Into<SymInt>> Rem<R> for &SymInt {
    type Output = SymInt;

    fn rem(self, rhs: R) -> SymInt {
        SymInt(IntExpr::Mod(
            Box::new(self.0.clone()),
            Box::new(rhs.into().0),
        ))
    }
}

impl Neg for SymInt {
    type Output = SymInt;

    fn neg(self) -> SymInt {
        SymInt(IntExpr::Neg(Box::new(self.0)))
    }
}

impl Neg for &SymInt {
    type Output = SymInt;

    fn neg(self) -> SymInt {
        SymInt(IntExpr::Neg(Box::new(self.0.clone())))
    }
}

fn drain_int_children(
    expr: &mut IntExpr,
    int_stack: &mut Vec<IntExpr>,
    bool_stack: &mut Vec<BoolExpr>,
) {
    match expr {
        IntExpr::Var(_) | IntExpr::Const(_) => {}
        IntExpr::Neg(a) => {
            int_stack.push(std::mem::replace(a.as_mut(), IntExpr::Const(0)));
        }
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Div(a, b)
        | IntExpr::Mod(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => {
            int_stack.push(std::mem::replace(a.as_mut(), IntExpr::Const(0)));
            int_stack.push(std::mem::replace(b.as_mut(), IntExpr::Const(0)));
        }
        IntExpr::Ite(c, t, e) => {
            bool_stack.push(std::mem::replace(c.as_mut(), BoolExpr::Const(false)));
            int_stack.push(std::mem::replace(t.as_mut(), IntExpr::Const(0)));
            int_stack.push(std::mem::replace(e.as_mut(), IntExpr::Const(0)));
        }
    }
}

fn drain_bool_children(
    expr: &mut BoolExpr,
    int_stack: &mut Vec<IntExpr>,
    bool_stack: &mut Vec<BoolExpr>,
) {
    match expr {
        BoolExpr::Const(_) => {}
        BoolExpr::Not(a) => {
            bool_stack.push(std::mem::replace(a.as_mut(), BoolExpr::Const(false)));
        }
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            bool_stack.push(std::mem::replace(a.as_mut(), BoolExpr::Const(false)));
            bool_stack.push(std::mem::replace(b.as_mut(), BoolExpr::Const(false)));
        }
        BoolExpr::Cmp(_, a, b) => {
            int_stack.push(std::mem::replace(a.as_mut(), IntExpr::Const(0)));
            int_stack.push(std::mem::replace(b.as_mut(), IntExpr::Const(0)));
        }
    }
}

fn drain_ast_stacks(int_stack: &mut Vec<IntExpr>, bool_stack: &mut Vec<BoolExpr>) {
    while !int_stack.is_empty() || !bool_stack.is_empty() {
        while let Some(mut node) = int_stack.pop() {
            drain_int_children(&mut node, int_stack, bool_stack);
        }
        while let Some(mut node) = bool_stack.pop() {
            drain_bool_children(&mut node, int_stack, bool_stack);
        }
    }
}

impl Drop for IntExpr {
    fn drop(&mut self) {
        let mut int_stack = Vec::new();
        let mut bool_stack = Vec::new();
        drain_int_children(self, &mut int_stack, &mut bool_stack);
        drain_ast_stacks(&mut int_stack, &mut bool_stack);
    }
}

impl Drop for BoolExpr {
    fn drop(&mut self) {
        let mut int_stack = Vec::new();
        let mut bool_stack = Vec::new();
        drain_bool_children(self, &mut int_stack, &mut bool_stack);
        drain_ast_stacks(&mut int_stack, &mut bool_stack);
    }
}

enum CloneTask<'a> {
    EvalInt(&'a IntExpr),
    EvalBool(&'a BoolExpr),
    BuildNeg,
    BuildAdd,
    BuildSub,
    BuildMul,
    BuildDiv,
    BuildMod,
    BuildMin,
    BuildMax,
    BuildIte,
    BuildNot,
    BuildAnd,
    BuildOr,
    BuildImplies,
    BuildCmp(CmpOp),
}

fn run_clone_tasks(
    mut tasks: Vec<CloneTask<'_>>,
    int_vals: &mut Vec<IntExpr>,
    bool_vals: &mut Vec<BoolExpr>,
) {
    while let Some(task) = tasks.pop() {
        match task {
            CloneTask::EvalInt(e) => match e {
                IntExpr::Var(s) => int_vals.push(IntExpr::Var(s.clone())),
                IntExpr::Const(c) => int_vals.push(IntExpr::Const(*c)),
                IntExpr::Neg(a) => {
                    tasks.push(CloneTask::BuildNeg);
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Add(a, b) => {
                    tasks.push(CloneTask::BuildAdd);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Sub(a, b) => {
                    tasks.push(CloneTask::BuildSub);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Mul(a, b) => {
                    tasks.push(CloneTask::BuildMul);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Div(a, b) => {
                    tasks.push(CloneTask::BuildDiv);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Mod(a, b) => {
                    tasks.push(CloneTask::BuildMod);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Min(a, b) => {
                    tasks.push(CloneTask::BuildMin);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Max(a, b) => {
                    tasks.push(CloneTask::BuildMax);
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
                IntExpr::Ite(c, t, e) => {
                    tasks.push(CloneTask::BuildIte);
                    tasks.push(CloneTask::EvalInt(e));
                    tasks.push(CloneTask::EvalInt(t));
                    tasks.push(CloneTask::EvalBool(c));
                }
            },
            CloneTask::EvalBool(e) => match e {
                BoolExpr::Const(b) => bool_vals.push(BoolExpr::Const(*b)),
                BoolExpr::Not(a) => {
                    tasks.push(CloneTask::BuildNot);
                    tasks.push(CloneTask::EvalBool(a));
                }
                BoolExpr::And(a, b) => {
                    tasks.push(CloneTask::BuildAnd);
                    tasks.push(CloneTask::EvalBool(b));
                    tasks.push(CloneTask::EvalBool(a));
                }
                BoolExpr::Or(a, b) => {
                    tasks.push(CloneTask::BuildOr);
                    tasks.push(CloneTask::EvalBool(b));
                    tasks.push(CloneTask::EvalBool(a));
                }
                BoolExpr::Implies(a, b) => {
                    tasks.push(CloneTask::BuildImplies);
                    tasks.push(CloneTask::EvalBool(b));
                    tasks.push(CloneTask::EvalBool(a));
                }
                BoolExpr::Cmp(op, a, b) => {
                    tasks.push(CloneTask::BuildCmp(*op));
                    tasks.push(CloneTask::EvalInt(b));
                    tasks.push(CloneTask::EvalInt(a));
                }
            },
            CloneTask::BuildNeg => {
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Neg(Box::new(a)));
            }
            CloneTask::BuildAdd => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Add(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildSub => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Sub(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildMul => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Mul(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildDiv => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Div(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildMod => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Mod(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildMin => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Min(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildMax => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Max(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildIte => {
                let c = bool_vals.pop().expect("clone stack underflow");
                let e = int_vals.pop().expect("clone stack underflow");
                let t = int_vals.pop().expect("clone stack underflow");
                int_vals.push(IntExpr::Ite(Box::new(c), Box::new(t), Box::new(e)));
            }
            CloneTask::BuildNot => {
                let a = bool_vals.pop().expect("clone stack underflow");
                bool_vals.push(BoolExpr::Not(Box::new(a)));
            }
            CloneTask::BuildAnd => {
                let b = bool_vals.pop().expect("clone stack underflow");
                let a = bool_vals.pop().expect("clone stack underflow");
                bool_vals.push(BoolExpr::And(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildOr => {
                let b = bool_vals.pop().expect("clone stack underflow");
                let a = bool_vals.pop().expect("clone stack underflow");
                bool_vals.push(BoolExpr::Or(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildImplies => {
                let b = bool_vals.pop().expect("clone stack underflow");
                let a = bool_vals.pop().expect("clone stack underflow");
                bool_vals.push(BoolExpr::Implies(Box::new(a), Box::new(b)));
            }
            CloneTask::BuildCmp(op) => {
                let b = int_vals.pop().expect("clone stack underflow");
                let a = int_vals.pop().expect("clone stack underflow");
                bool_vals.push(BoolExpr::Cmp(op, Box::new(a), Box::new(b)));
            }
        }
    }
}

impl Clone for IntExpr {
    fn clone(&self) -> Self {
        let mut int_vals = Vec::new();
        let mut bool_vals = Vec::new();
        run_clone_tasks(
            vec![CloneTask::EvalInt(self)],
            &mut int_vals,
            &mut bool_vals,
        );
        int_vals.pop().expect("clone produced no value")
    }
}

impl Clone for BoolExpr {
    fn clone(&self) -> Self {
        let mut int_vals = Vec::new();
        let mut bool_vals = Vec::new();
        run_clone_tasks(
            vec![CloneTask::EvalBool(self)],
            &mut int_vals,
            &mut bool_vals,
        );
        bool_vals.pop().expect("clone produced no value")
    }
}

impl SymBool {
    /// Construct a boolean constant (`true` or `false`).
    pub fn constant(val: bool) -> Self {
        Self(BoolExpr::Const(val))
    }

    /// Reference a symbolic boolean state variable declared with [`super::SmtProof::bool_var`].
    ///
    /// Boolean variables are encoded over `{0, 1}` where `1` represents `true` and `0` represents `false`.
    pub fn var(name: impl Into<String>) -> Self {
        SymInt::var(name).eq(1)
    }

    /// Logical conjunction (`self && other`).
    pub fn and(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::And(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Logical disjunction (`self || other`).
    pub fn or(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::Or(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }

    /// Logical negation (`!self`).
    #[allow(clippy::should_implement_trait)]
    pub fn not(&self) -> Self {
        Self(BoolExpr::Not(Box::new(self.0.clone())))
    }

    /// Logical implication (`self => other`).
    pub fn implies(&self, other: impl Into<SymBool>) -> Self {
        Self(BoolExpr::Implies(
            Box::new(self.0.clone()),
            Box::new(other.into().0),
        ))
    }
}

impl From<&SymBool> for SymBool {
    fn from(val: &SymBool) -> Self {
        val.clone()
    }
}

pub(super) fn validate_var_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("variable name must not be empty".to_string());
    }
    if name.contains('|') || name.contains('\\') || name.chars().any(char::is_control) {
        return Err(format!(
            "invalid variable name '{name}': must not contain '|', '\\', or control characters"
        ));
    }
    Ok(())
}

enum ExprRef<'a> {
    Int(&'a IntExpr),
    Bool(&'a BoolExpr),
}

fn check_expr_depth(root: ExprRef<'_>, max_depth: usize) -> Result<(), String> {
    let mut stack = vec![(root, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(format!("expression depth exceeded maximum ({max_depth})"));
        }
        let next_depth = depth + 1;
        match node {
            ExprRef::Int(e) => match e {
                IntExpr::Var(_) | IntExpr::Const(_) => {}
                IntExpr::Neg(a) => stack.push((ExprRef::Int(a), next_depth)),
                IntExpr::Add(a, b)
                | IntExpr::Sub(a, b)
                | IntExpr::Mul(a, b)
                | IntExpr::Div(a, b)
                | IntExpr::Mod(a, b)
                | IntExpr::Min(a, b)
                | IntExpr::Max(a, b) => {
                    stack.push((ExprRef::Int(a), next_depth));
                    stack.push((ExprRef::Int(b), next_depth));
                }
                IntExpr::Ite(c, t, e) => {
                    stack.push((ExprRef::Bool(c), next_depth));
                    stack.push((ExprRef::Int(t), next_depth));
                    stack.push((ExprRef::Int(e), next_depth));
                }
            },
            ExprRef::Bool(e) => match e {
                BoolExpr::Const(_) => {}
                BoolExpr::Not(a) => stack.push((ExprRef::Bool(a), next_depth)),
                BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
                    stack.push((ExprRef::Bool(a), next_depth));
                    stack.push((ExprRef::Bool(b), next_depth));
                }
                BoolExpr::Cmp(_, a, b) => {
                    stack.push((ExprRef::Int(a), next_depth));
                    stack.push((ExprRef::Int(b), next_depth));
                }
            },
        }
    }
    Ok(())
}

pub(super) fn check_int_depth(expr: &IntExpr, max_depth: usize) -> Result<(), String> {
    check_expr_depth(ExprRef::Int(expr), max_depth)
}

pub(super) fn check_bool_depth(expr: &BoolExpr, max_depth: usize) -> Result<(), String> {
    check_expr_depth(ExprRef::Bool(expr), max_depth)
}

pub(super) fn collect_vars_int(expr: &IntExpr, out: &mut BTreeSet<String>) {
    match expr {
        IntExpr::Var(name) => {
            out.insert(name.clone());
        }
        IntExpr::Const(_) => {}
        IntExpr::Neg(a) => collect_vars_int(a, out),
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Div(a, b)
        | IntExpr::Mod(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => {
            collect_vars_int(a, out);
            collect_vars_int(b, out);
        }
        IntExpr::Ite(c, t, e) => {
            collect_vars_bool(c, out);
            collect_vars_int(t, out);
            collect_vars_int(e, out);
        }
    }
}

pub(super) fn collect_vars_bool(expr: &BoolExpr, out: &mut BTreeSet<String>) {
    match expr {
        BoolExpr::Const(_) => {}
        BoolExpr::Not(a) => collect_vars_bool(a, out),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            collect_vars_bool(a, out);
            collect_vars_bool(b, out);
        }
        BoolExpr::Cmp(_, a, b) => {
            collect_vars_int(a, out);
            collect_vars_int(b, out);
        }
    }
}

pub(super) fn collect_consts_int(expr: &IntExpr, out: &mut BTreeSet<i128>) {
    match expr {
        IntExpr::Var(_) => {}
        IntExpr::Const(c) => {
            out.insert(*c);
        }
        IntExpr::Neg(a) => collect_consts_int(a, out),
        IntExpr::Add(a, b)
        | IntExpr::Sub(a, b)
        | IntExpr::Mul(a, b)
        | IntExpr::Div(a, b)
        | IntExpr::Mod(a, b)
        | IntExpr::Min(a, b)
        | IntExpr::Max(a, b) => {
            collect_consts_int(a, out);
            collect_consts_int(b, out);
        }
        IntExpr::Ite(c, t, e) => {
            collect_consts_bool(c, out);
            collect_consts_int(t, out);
            collect_consts_int(e, out);
        }
    }
}

pub(super) fn collect_consts_bool(expr: &BoolExpr, out: &mut BTreeSet<i128>) {
    match expr {
        BoolExpr::Const(_) => {}
        BoolExpr::Not(a) => collect_consts_bool(a, out),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            collect_consts_bool(a, out);
            collect_consts_bool(b, out);
        }
        BoolExpr::Cmp(_, a, b) => {
            collect_consts_int(a, out);
            collect_consts_int(b, out);
        }
    }
}

pub(super) fn eval_const_int(expr: &IntExpr) -> Option<i128> {
    match expr {
        IntExpr::Const(c) => Some(*c),
        IntExpr::Neg(a) => eval_const_int(a)?.checked_neg(),
        IntExpr::Add(a, b) => eval_const_int(a)?.checked_add(eval_const_int(b)?),
        IntExpr::Sub(a, b) => eval_const_int(a)?.checked_sub(eval_const_int(b)?),
        IntExpr::Mul(a, b) => eval_const_int(a)?.checked_mul(eval_const_int(b)?),
        IntExpr::Div(a, b) => eval_const_int(a)?.checked_div_euclid(eval_const_int(b)?),
        IntExpr::Mod(a, b) => eval_const_int(a)?.checked_rem_euclid(eval_const_int(b)?),
        IntExpr::Min(a, b) => Some(eval_const_int(a)?.min(eval_const_int(b)?)),
        IntExpr::Max(a, b) => Some(eval_const_int(a)?.max(eval_const_int(b)?)),
        IntExpr::Var(_) | IntExpr::Ite(_, _, _) => None,
    }
}

pub(super) fn is_const_int(expr: &IntExpr) -> bool {
    eval_const_int(expr).is_some()
}

pub(super) fn has_nonlinear_int(expr: &IntExpr) -> bool {
    match expr {
        IntExpr::Var(_) | IntExpr::Const(_) => false,
        IntExpr::Neg(a) => has_nonlinear_int(a),
        IntExpr::Mul(a, b) => {
            (!is_const_int(a) && !is_const_int(b)) || has_nonlinear_int(a) || has_nonlinear_int(b)
        }
        IntExpr::Div(a, b) | IntExpr::Mod(a, b) => match eval_const_int(b) {
            Some(c) if c > 0 => has_nonlinear_int(a),
            _ => true,
        },
        IntExpr::Add(a, b) | IntExpr::Sub(a, b) | IntExpr::Min(a, b) | IntExpr::Max(a, b) => {
            has_nonlinear_int(a) || has_nonlinear_int(b)
        }
        IntExpr::Ite(c, t, e) => {
            has_nonlinear_bool(c) || has_nonlinear_int(t) || has_nonlinear_int(e)
        }
    }
}

pub(super) fn has_nonlinear_bool(expr: &BoolExpr) -> bool {
    match expr {
        BoolExpr::Const(_) => false,
        BoolExpr::Not(a) => has_nonlinear_bool(a),
        BoolExpr::And(a, b) | BoolExpr::Or(a, b) | BoolExpr::Implies(a, b) => {
            has_nonlinear_bool(a) || has_nonlinear_bool(b)
        }
        BoolExpr::Cmp(_, a, b) => has_nonlinear_int(a) || has_nonlinear_int(b),
    }
}
