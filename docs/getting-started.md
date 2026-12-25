# Verify a one-shot notification

A queue can deliver `send` twice. The first delivery should request a notification. The second must not request another, even if the state still says `sent`. Check the **effects**, then feed both events to a driver that prints them. Each version should print `notify` once.

## Install

Choose one language. These commands install the `0.0.1-alpha.4` release:

| Language | Command | Import |
| --- | --- | --- |
| Rust 1.85+ | `cargo add spectre-fsm@0.0.1-alpha.4 --features verify` (add `interop` for cross-language workers: `--features verify,interop`) | `spectre` |
| Python 3.9+ | `python -m pip install spectre-fsm==0.0.1a4` | `spectre` |
| TypeScript | `npm install spectre-fsm@0.0.1-alpha.4` | `spectre-fsm` |

Cargo only selects a prerelease when the version is spelled out, so keep the `@0.0.1-alpha.4` pin.

To track `main` instead, use a checkout. Don't mix registry and checkout installs. Clone the [repository](https://github.com/GhostAILabs/spectre) and set `SPECTRE` to its absolute path. From a separate application directory, use the matching command instead:

- Rust: in a new Cargo binary project, run `cargo add --path "$SPECTRE/crates/spectre" --features verify`.
- Python: in a virtual environment, run `python -m pip install "$SPECTRE/bindings/python"`.
- TypeScript: run `(cd "$SPECTRE/bindings/typescript" && npm run build)` and then `npm install "$SPECTRE/bindings/typescript"` in your app.

**Prebuilt native targets.** Released Python wheels and the npm package ship the native verifier for six targets:

| OS | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc) | Prebuilt | Prebuilt |
| Linux (musl, Alpine) | Prebuilt | Prebuilt |
| macOS | Not prebuilt yet | Prebuilt |
| Windows | Prebuilt | Not prebuilt yet |

On macOS x64, Windows arm64 and any other target, verification requires building from source with a Rust toolchain. `pip` does this automatically from the source distribution. In TypeScript the pure-JS runtime API (`Machine`, `Actor`, `replay`) still works without the addon, but `verify()`, `graph()` and `checkLockOrder()` throw until you build the addon from a checkout (`npm run build:release` in `bindings/typescript`).

Building the bindings requires Rust. See [local checks](../CONTRIBUTING.md#local-checks) for platform and toolchain details.

## Rust

Put this in `src/main.rs`. For this example, add an executor with `cargo add tokio --features macros,rt`, then run `cargo run`. The executor belongs to your application.

```rust
use spectre::{Actor, Driver, Machine, Phase};
use spectre::verify::{Proof, RuleSet, VerifyResultExt};

#[derive(Clone, Debug, Eq, PartialEq, Hash, Phase)]
#[phase(name = Status)]
enum State { Ready, Sent }

struct Notice;
impl Machine for Notice {
    type State = State;
    type Event = ();
    type Effect = &'static str;
    type Ctx = ();

    fn transition(s: &State, _: &(), _: &()) -> Option<(State, Vec<&'static str>)> {
        match s {
            State::Ready => Some((State::Sent, vec!["notify"])),
            State::Sent => None,
        }
    }
}

struct Console(u8);
impl Driver<Notice> for Console {
    type Error = std::convert::Infallible;
    async fn next_event(&mut self, _: &State) -> Option<()> {
        self.0 = self.0.checked_sub(1)?;
        Some(())
    }
    async fn handle(&mut self, effect: &'static str) -> Result<Vec<()>, Self::Error> {
        println!("{effect}");
        Ok(vec![])
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let rules = RuleSet::<Notice>::new().post("send once", |prev, _, next, fx| {
        *next == State::Sent && match prev {
            State::Ready => fx == ["notify"],
            State::Sent => fx.is_empty(),
        }
    });
    Proof::new(State::Ready, |_| vec![()], rules).verify(10).assert_ok();
    Actor::<Notice, _>::new(State::Ready, (), Console(2)).await.unwrap();
}
```

`()` represents the only possible input, `send`. `Proof` supplies it in **both** states, independently of how many events `Console` supplies.

## Python

Save as `notice.py` and run `python notice.py`. In the bindings, register rules and call `verify` directly on the machine.

```python
import asyncio
import spectre

machine = spectre.Machine(
    "ready",
    events=["send"],
    phase=lambda s: s,
    transition=lambda s, e: ("sent", ["notify"]) if s == "ready" else None,
).post("send once", lambda prev, e, new, fx:
       new == "sent" and list(fx) == (["notify"] if prev == "ready" else []))

class Console:
    def __init__(self):
        self.inputs = iter(["send", "send"])

    async def next_event(self, state):
        return next(self.inputs, None)

    async def handle(self, effect):
        print(effect)
        return []

async def main():
    machine.verify(10).assert_ok()
    await machine.actor(Console())

asyncio.run(main())
```

## TypeScript

Save as `notice.ts` and run `bun run notice.ts`.

```ts
import { Machine, type Driver } from "spectre-fsm";

const machine = new Machine<string, string, string>({
  init: "ready",
  events: ["send"],
  phase: s => s,
  transition: s => s === "ready" ? ["sent", ["notify"]] : null,
}).post("send once", (prev, event, next, fx) =>
  next === "sent" && (prev === "ready"
    ? fx.length === 1 && fx[0] === "notify"
    : fx.length === 0));

const inputs = ["send", "send"];
const driver: Driver<string, string, string> = {
  nextEvent() { return inputs.shift(); },
  handle(effect) { console.log(effect); },
};

machine.verify(10).assertOk();
await machine.actor(driver);
```

## Make the proof fail

Return the first transition's result in `Sent` too. The second `send` now emits `notify` while staying in `Sent`. The `send once` postcondition fails **before the driver runs**. Restore the rejection and rerun. A state-only check that the machine ends in `Sent` would have passed both versions.

Previous: [Documentation](README.md) | Next: [Concepts](concepts.md)
