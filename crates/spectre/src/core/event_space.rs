//! Finite, deterministic event-space enumeration for verification and testing.
//!
//! [`EventSpace`] enumerates all concrete values of an event type without
//! hand-writing repetitive Cartesian-product loops. Derive it with
//! `#[derive(spectre::EventSpace)]` (requires the default `derive` feature),
//! using `#[domain(...)]` to bound any field whose type is not itself finite
//! (such as `u32` or `String`).

/// Finite, deterministic set of concrete events for a type.
///
/// Built-in implementations cover finite core types (`bool`, `()`, and
/// `Option<T>` for any `T: EventSpace`). Unbounded types such as `u32` or
/// `String` deliberately do **not** implement `EventSpace`, so deriving
/// `#[derive(EventSpace)]` fails at compile time unless those fields carry an
/// explicit `#[domain(...)]` attribute.
///
/// # Example
///
/// ```
/// use spectre::EventSpace;
///
/// assert_eq!(bool::all_events(), vec![false, true]);
/// assert_eq!(<Option<bool>>::all_events(), vec![None, Some(false), Some(true)]);
/// ```
/// Unbounded fields fail to compile with `E0277` unless annotated with `#[domain(...)]`:
///
#[cfg_attr(feature = "derive", doc = "```compile_fail,E0277")]
#[cfg_attr(not(feature = "derive"), doc = "```ignore")]
/// use spectre::EventSpace;
///
/// #[derive(EventSpace)]
/// enum UnboundedEvent {
///     Submit { qty: u32 },
/// }
/// ```
///
#[cfg_attr(feature = "derive", doc = "```compile_fail,E0277")]
#[cfg_attr(not(feature = "derive"), doc = "```ignore")]
/// use spectre::EventSpace;
///
/// #[derive(EventSpace)]
/// struct UnboundedLabel {
///     label: String,
/// }
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not implement `spectre::EventSpace`",
    label = "unbounded event field type; add `#[domain(...)]` or implement `spectre::EventSpace`",
    note = "add `#[domain(1..=3)]` / `#[domain(a, b)]` on this field, or derive `#[derive(spectre::EventSpace)]` on `{Self}`"
)]
pub trait EventSpace: Sized {
    /// Returns all concrete values in this finite event space in deterministic order.
    fn all_events() -> Vec<Self>;
}

impl EventSpace for () {
    fn all_events() -> Vec<Self> {
        vec![()]
    }
}

impl EventSpace for bool {
    fn all_events() -> Vec<Self> {
        vec![false, true]
    }
}

impl<T: EventSpace> EventSpace for Option<T> {
    fn all_events() -> Vec<Self> {
        let inner = T::all_events();
        assert!(
            !inner.is_empty(),
            "Option<T> EventSpace inner type produced an empty domain"
        );
        let mut out = Vec::with_capacity(inner.len() + 1);
        out.push(None);
        out.extend(inner.into_iter().map(Some));
        out
    }
}

/// Internal helper for `#[derive(EventSpace)]` that deduplicates `#[domain(...)]`
/// values in first-occurrence order whenever `T: PartialEq`, and falls back to
/// plain insertion when `T` does not implement `PartialEq`.
#[doc(hidden)]
pub struct DomainVec<'a, T>(pub &'a mut Vec<T>);

/// Autoref-specialization primary trait for `DomainVec` when `T: PartialEq`.
#[doc(hidden)]
pub trait DomainPushUnique<T> {
    /// Pushes `value` if not already present.
    fn push_domain(&mut self, value: T);
}

impl<T: PartialEq> DomainPushUnique<T> for DomainVec<'_, T> {
    #[inline]
    fn push_domain(&mut self, value: T) {
        if !self.0.contains(&value) {
            self.0.push(value);
        }
    }
}

/// Autoref-specialization fallback trait for `DomainVec` when `T` is not `PartialEq`.
#[doc(hidden)]
pub trait DomainPushFallback<T> {
    /// Pushes `value` directly without requiring `PartialEq`.
    fn push_domain(&mut self, value: T);
}

impl<T> DomainPushFallback<T> for &mut DomainVec<'_, T> {
    #[inline]
    fn push_domain(&mut self, value: T) {
        self.0.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::EventSpace;

    #[test]
    fn unit_event_space() {
        assert_eq!(<() as EventSpace>::all_events(), vec![()]);
    }

    #[test]
    fn bool_event_space() {
        assert_eq!(bool::all_events(), vec![false, true]);
    }

    #[test]
    fn option_event_space() {
        assert_eq!(
            <Option<bool> as EventSpace>::all_events(),
            vec![None, Some(false), Some(true)]
        );
        assert_eq!(
            <Option<()> as EventSpace>::all_events(),
            vec![None, Some(())]
        );
    }
}
