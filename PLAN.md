# PLAN — sql-kit ledger

| ID | Milestone | Status | Evidence |
|---|---|---|---|
| Q0 | v3 codec core: startup, simple query, auth builders, backend parser | done | v0.1.0: golden vectors from an independent reference (python) |
| Q1 | Extended query protocol: Parse/Bind/Execute/Describe/Sync builders + backend counterparts | todo | needed by any real driver |
| Q2 | SCRAM-SHA-256 verifier (client side) | done | scram.rs: SHA-256/HMAC/PBKDF2/base64 (dependency-free) + ScramClient; RFC 7677 exchange verified against an independent reference; 8 tests |
| Q3 | Connection state machine over a transport trait | done | conn.rs: Authenticating→Ready→Busy→Closed; cleartext/MD5/SCRAM auth; error-drain keeps the connection usable; Transport impl for TcpStream |
| Q4 | Pool | done | blocking pool: cap, LIFO reuse, condvar waiters, shutdown; prepared-statement cache still todo |
| Q4a | Async pool (Worker-compatible) | done | async_conn.rs: AsyncPool over AsyncConnection - cap, LIFO reuse, non-blocking checkout (PoolAtCapacity; no parked waiters on workerd's single-threaded isolate), ready-gated checkin, shutdown; 7 scripted-transport tests incl. reuse/cap/factory-failure/stale-checkin |
| Q4b | Async transactions | done (2026-12-14) | begin/commit/rollback via simple_query + the transaction helper (boxed-closure HRTB); in_transaction guard rejects nested begin; PR #3 |
| Q1-async | Prepared statements on the async lane | done (2026-12-14) | prepare/execute_prepared/prepare_cached with FIFO eviction (PR #2); the KP Worker's reads + first write (review submission) consume it in production |
| Q5 | Consumer + publish gates | todo | e.g. ledger-pg |

## Resume block

Next action: extended query protocol (Q1) + prepared-statement cache,
then TLS layer in executor-kit (rustls over Connected, in-memory
handshake test) as its own sprint.
