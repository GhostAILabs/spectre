# distributed-lock

A distributed lock / lease state machine with monotonic fencing tokens ("No Split-Brain") modeled with `spectre-core` and verified with `spectre-verify`.

## What It Models

Tracks a lease across `Unlocked` and `Held { owner, token, expires_at }` with a logical clock (`now`), `Acquire`, `Renew`, `Release`, `Tick`, and guarded `Write { owner, token }` operations emitting `Effect::ApplyWrite`.

## Safety Properties Proven

**Invariants:**
- `held_token_valid` — any held lease carries a positive token matching `last_token`

**Post-conditions:**
- `single_owner_mutual_exclusion` — while `now < expires_at`, at most one active owner holds the lease and another worker cannot steal it
- `fencing_token_strictly_monotonic` — `last_token` never decreases and every new lease grant strictly increments it
- `no_stale_write_effect` — `Effect::ApplyWrite` is only emitted when `Held` by that exact `owner` with the current `token` and `now < expires_at`
- `clock_monotonic` — logical clock `now` never moves backwards

## Run

```bash
cargo run -p distributed-lock
cargo test -p distributed-lock
```
