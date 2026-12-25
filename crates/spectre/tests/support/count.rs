// Shared fixture for rustdoc examples: `# mod count { include!(..); }`.
use spectre::{HasPhase, Machine};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct N(pub u8);

impl HasPhase for N {
    type Phase = bool;
    fn phase(&self) -> bool {
        self.0 == 3
    }
    fn is_terminal(&self) -> bool {
        self.0 == 3
    }
}

pub struct Count;

impl Machine for Count {
    type State = N;
    type Event = u8;
    type Effect = u8;
    type Ctx = ();

    fn transition(s: &N, by: &u8, _: &()) -> Option<(N, Vec<u8>)> {
        (s.0 + by <= 3).then(|| (N(s.0 + by), vec![s.0 + by]))
    }
}
