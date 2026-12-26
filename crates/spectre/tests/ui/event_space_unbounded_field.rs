use spectre::EventSpace;

#[derive(EventSpace)]
enum UnboundedEvent {
    Submit { qty: u32 },
}

fn main() {}
