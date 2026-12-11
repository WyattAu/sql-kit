# sql-kit

The estate SQL protocol core: a dependency-free PostgreSQL v3 wire
codec. Frontend message builders (startup, simple query, terminate,
password/MD5/SASL auth) and an incremental backend message parser
(authentication, row descriptions, data rows, command complete, errors,
notices, parameter status, backend key data, notifications).

Position: this is **not** a sqlx replacement. sqlx's gravity is its
compile-time `query!` macros and its four-database matrix. sql-kit is the
runtime-agnostic protocol foundation the estate was missing: pure bytes
in, typed messages out, no IO, no runtime, no dependencies. The
transport is somebody else's job (`executor-kit`'s driver seam, or any
other).

## Quick start

```rust
use sql_kit::backend::next_message;
use sql_kit::{simple_query, startup};

let hello = startup(&[("user", "wyatt"), ("database", "estate")]);
// write hello to the socket, read replies into a buffer, then:
let query = simple_query("SELECT 1");
// and parse each complete reply:
if let Some((msg, consumed)) = next_message(&reply_buf).expect("codec ok") {
    // handle msg, drain consumed bytes, repeat
}
```

## wasm

Compiles on `wasm32-unknown-unknown` (verified 2026-12-11): the codec and
SCRAM are fully usable; `Pool` needs threads, so it is not usable in the
browser. See executor-kit/docs/wasm.md for the estate-wide matrix.

## Status

v0.1.0: codec core with golden-vector tests (independent reference
implementation for every expected byte). Roadmap: extended query
protocol (Parse/Bind/Execute), SCRAM-SHA-256 verifier, connection state
machine over a transport, pool. See PLAN.md.
