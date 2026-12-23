use core::future::Future;

use crate::Machine;

use super::Driver;

/// Closure-based [`Driver`] constructed with [`fn_driver`].
pub struct FnDriver<NextEv, HandleFx> {
    next_event: NextEv,
    handle_effect: HandleFx,
}

/// Constructs a [`FnDriver`] from an async event source closure and an async effect handler closure.
pub fn fn_driver<NextEv, HandleFx>(
    next_event: NextEv,
    handle_effect: HandleFx,
) -> FnDriver<NextEv, HandleFx> {
    FnDriver {
        next_event,
        handle_effect,
    }
}

impl<M, NextEv, EvFut, HandleFx, FxFut, E> Driver<M> for FnDriver<NextEv, HandleFx>
where
    M: Machine,
    NextEv: FnMut(&M::State) -> EvFut + Send,
    EvFut: Future<Output = Option<M::Event>> + Send,
    HandleFx: FnMut(M::Effect) -> FxFut + Send,
    FxFut: Future<Output = Result<Vec<M::Event>, E>> + Send,
{
    type Error = E;

    fn next_event(&mut self, state: &M::State) -> impl Future<Output = Option<M::Event>> + Send {
        (self.next_event)(state)
    }

    fn handle(
        &mut self,
        effect: M::Effect,
    ) -> impl Future<Output = Result<Vec<M::Event>, Self::Error>> + Send {
        (self.handle_effect)(effect)
    }
}
