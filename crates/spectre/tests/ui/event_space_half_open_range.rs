use spectre::EventSpace;

#[derive(EventSpace)]
struct HalfOpenRange {
    #[domain(1..)]
    qty: u32,
}

fn main() {}
