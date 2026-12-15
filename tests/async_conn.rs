//! Async connection and pool tests over a scripted transport - the async
//! twins of the `conn.rs` scenarios. Futures here never genuinely park
//! (the scripted transport answers inline), so a no-op-waker poll loop
//! is the whole executor; no runtime dependency.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use sql_kit::async_conn::{AsyncConnection, AsyncPool, AsyncTransport};
use sql_kit::conn::{Auth, ConnError, QueryResult};

/// Transport whose inbound bytes are scripted and whose outbound bytes
/// are captured for assertions.
struct ScriptedAsyncTransport {
    inbound: Arc<Mutex<VecDeque<u8>>>,
    outbound: Arc<Mutex<Vec<u8>>>,
}

impl AsyncTransport for ScriptedAsyncTransport {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut q = self.inbound.lock().expect("inbound poisoned");
        let mut n = 0;
        for dst in buf.iter_mut() {
            match q.pop_front() {
                Some(b) => {
                    *dst = b;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }
    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.outbound
            .lock()
            .expect("outbound poisoned")
            .extend_from_slice(buf);
        Ok(())
    }
}

/// Drives a future that completes without ever parking.
fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((payload.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn z() -> Vec<u8> {
    msg(b'Z', b"I")
}

fn r_ok() -> Vec<u8> {
    msg(b'R', &0i32.to_be_bytes())
}

fn row_description() -> Vec<u8> {
    let mut p = 1i16.to_be_bytes().to_vec(); // one field
    p.extend_from_slice(b"id\0");
    p.extend_from_slice(&0i32.to_be_bytes()); // table oid
    p.extend_from_slice(&1i16.to_be_bytes()); // column
    p.extend_from_slice(&23i32.to_be_bytes()); // int4
    p.extend_from_slice(&4i16.to_be_bytes()); // size
    p.extend_from_slice(&(-1i32).to_be_bytes()); // modifier
    p.extend_from_slice(&0i16.to_be_bytes()); // text format
    msg(b'T', &p)
}

fn data_row(value: &[u8]) -> Vec<u8> {
    let mut p = 1i16.to_be_bytes().to_vec();
    p.extend_from_slice(&(value.len() as i32).to_be_bytes());
    p.extend_from_slice(value);
    msg(b'D', &p)
}

fn command_complete(tag: &str) -> Vec<u8> {
    let mut p = tag.as_bytes().to_vec();
    p.push(0);
    msg(b'C', &p)
}

fn error_response(message: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(b"SERROR\0");
    p.extend_from_slice(b"C42P01\0");
    p.extend_from_slice(format!("M{message}\0").as_bytes());
    p.push(0);
    msg(b'E', &p)
}

fn transport(script: &[u8]) -> (ScriptedAsyncTransport, Arc<Mutex<Vec<u8>>>) {
    let outbound = Arc::new(Mutex::new(Vec::new()));
    (
        ScriptedAsyncTransport {
            inbound: Arc::new(Mutex::new(script.iter().copied().collect())),
            outbound: Arc::clone(&outbound),
        },
        outbound,
    )
}

fn handshake() -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(r_ok());
    s.extend(msg(b'S', b"server_version\x0016.1\x00"));
    s.extend(z());
    s
}

fn query_reply(value: &[u8]) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend(row_description());
    q.extend(data_row(value));
    q.extend(command_complete("SELECT 1"));
    q.extend(z());
    q
}

fn connect(script: &[u8]) -> (AsyncConnection<ScriptedAsyncTransport>, Arc<Mutex<Vec<u8>>>) {
    let (t, outbound) = transport(script);
    let conn = block_on(AsyncConnection::connect(
        t,
        "spike",
        "spikedb",
        Auth::Password("hunter2"),
        "kpnonce",
    ))
    .expect("connect");
    (conn, outbound)
}

#[test]
fn async_connect_and_query() {
    let mut script = handshake();
    script.extend(query_reply(b"42"));
    let (mut conn, outbound) = connect(&script);

    assert!(conn.is_ready());
    assert_eq!(conn.parameter("server_version"), Some("16.1"));

    let out = block_on(conn.simple_query("SELECT 42")).expect("query");
    assert_eq!(out.rows.len(), 1);
    assert_eq!(
        out.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref()),
        Some(b"42".as_slice())
    );
    assert_eq!(out.tag.as_str(), "SELECT 1");

    let sent = outbound.lock().expect("outbound poisoned").clone();
    // startup packet: length + protocol 196608 + user/database params
    assert!(sent.len() > 8);
    assert_eq!(sent.get(4..8), Some(196_608i32.to_be_bytes().as_slice()));
    let sent_str = String::from_utf8_lossy(&sent);
    assert!(sent_str.contains("user\0spike\0"));
    assert!(sent_str.contains("database\0spikedb\0"));
    assert!(sent_str.contains("SELECT 42"));
}

#[test]
fn async_server_error_then_reuse() {
    let mut script = handshake();
    script.extend(error_response("relation missing"));
    script.extend(z()); // error drain still ends ReadyForQuery
    script.extend(query_reply(b"7"));
    let (mut conn, _outbound) = connect(&script);

    let ConnError::Server(fields) =
        block_on(conn.simple_query("SELECT nope")).expect_err("server error")
    else {
        unreachable!("simple_query on a scripted error must return Server");
    };
    assert_eq!(
        fields
            .iter()
            .find(|(k, _)| k == "M")
            .map(|(_, v)| v.as_str()),
        Some("relation missing")
    );
    // the error-drain keeps the connection usable
    assert!(conn.is_ready());
    let out = block_on(conn.simple_query("SELECT 7")).expect("query after error");
    assert_eq!(out.rows.len(), 1);
}

#[test]
fn pool_reuses_checked_in_connection() {
    let mut script = handshake();
    script.extend(query_reply(b"1"));
    script.extend(query_reply(b"2"));
    let pool = AsyncPool::new(2);
    let script_arc = Arc::new(Mutex::new(script));
    let created = Arc::new(AtomicUsize::new(0));

    let first = {
        let script = Arc::clone(&script_arc);
        let created = Arc::clone(&created);
        block_on(pool.checkout(async move || {
            created.fetch_add(1, Ordering::SeqCst);
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("first checkout")
    };
    assert_eq!(created.load(Ordering::SeqCst), 1);
    assert_eq!(pool.total(), 1);
    assert_eq!(pool.idle(), 0);

    let mut first = first;
    let row = block_on(first.simple_query("SELECT 1")).expect("query 1");
    assert_eq!(
        row.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref()),
        Some(b"1".as_slice())
    );
    drop(first);
    assert_eq!(pool.idle(), 1, "checkin re-pools a Ready connection");
    assert_eq!(pool.total(), 1);

    let mut second = {
        let script = Arc::clone(&script_arc);
        let created = Arc::clone(&created);
        block_on(pool.checkout(async move || {
            created.fetch_add(1, Ordering::SeqCst);
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("second checkout")
    };
    assert_eq!(
        created.load(Ordering::SeqCst),
        1,
        "idle connection reused, no new factory call"
    );
    let row = block_on(second.simple_query("SELECT 2")).expect("query 2");
    assert_eq!(
        row.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref()),
        Some(b"2".as_slice())
    );
    drop(second);
    assert_eq!(pool.idle(), 1);
}

#[test]
fn pool_enforces_cap_without_parking() {
    let script = handshake();
    let pool = AsyncPool::new(1);
    let script_arc = Arc::new(Mutex::new(script));

    let held = {
        let script = Arc::clone(&script_arc);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("checkout the only slot")
    };

    let err = {
        let script = Arc::clone(&script_arc);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .err()
        .expect("pool must report at-capacity")
    };
    assert!(matches!(err, ConnError::PoolAtCapacity));
    drop(held);
    assert_eq!(pool.idle(), 1);
}

#[test]
fn pool_factory_failure_releases_the_slot() {
    let pool = AsyncPool::new(1);
    let script = Arc::new(Mutex::new(handshake()));

    let err = {
        let script = Arc::clone(&script);
        block_on(pool.checkout(async move || {
            let _ = &script;
            Err::<AsyncConnection<ScriptedAsyncTransport>, ConnError>(ConnError::Eof)
        }))
        .err()
        .expect("factory failure must surface")
    };
    assert!(matches!(err, ConnError::Eof));
    assert_eq!(pool.total(), 0, "failed factory releases its slot");

    let ok = {
        let script = Arc::clone(&script);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("retry succeeds")
    };
    assert_eq!(pool.total(), 1);
    drop(ok);
}

#[test]
fn pool_discards_closed_connection_on_checkin() {
    let mut script = handshake();
    script.extend(query_reply(b"1"));
    let pool = AsyncPool::new(2);
    let script_arc = Arc::new(Mutex::new(script));

    let mut conn = {
        let script = Arc::clone(&script_arc);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("checkout")
    };
    block_on(conn.simple_query("SELECT 1")).expect("query");
    block_on(conn.close()).expect("close");
    assert!(!conn.is_ready());
    drop(conn);
    assert_eq!(pool.idle(), 0, "closed connection is not re-pooled");
    assert_eq!(pool.total(), 0, "closed connection releases its slot");
}

#[test]
fn pool_shutdown_fails_checkouts_and_discards_idle() {
    let pool = AsyncPool::new(2);
    let script = Arc::new(Mutex::new(handshake()));

    let conn = {
        let script = Arc::clone(&script);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .expect("checkout")
    };
    drop(conn);
    assert_eq!(pool.idle(), 1);

    pool.shutdown();
    assert_eq!(pool.idle(), 0, "shutdown discards idle connections");

    let err = {
        let script = Arc::clone(&script);
        block_on(pool.checkout(async move || {
            let (t, _) = transport(&script.lock().expect("script").clone());
            AsyncConnection::connect(t, "spike", "spikedb", Auth::Password("hunter2"), "n").await
        }))
        .err()
        .expect("shutdown pool must refuse checkout")
    };
    assert!(matches!(err, ConnError::NotReady));
}

// ── prepared statements (Q1-async) ──────────────────────────────────

fn parse_complete() -> Vec<u8> {
    msg(b'1', b"")
}

fn close_complete() -> Vec<u8> {
    msg(b'3', b"")
}

#[test]
fn async_prepare_and_execute_prepared() {
    let mut script = handshake();
    script.extend(parse_complete());
    script.extend(z());
    script.extend(query_reply(b"7"));
    let (mut conn, outbound) = connect(&script);

    block_on(conn.prepare("exec_1", "SELECT $1")).expect("prepare");
    assert!(conn.is_ready(), "prepare returns Ready");

    let out = block_on(conn.execute_prepared("exec_1", &[Some(b"42")])).expect("query");
    assert_eq!(out.rows.len(), 1);
    assert_eq!(
        out.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref()),
        Some(b"7".as_slice())
    );

    let sent = {
        let binding = outbound.lock().expect("outbound poisoned");
        String::from_utf8_lossy(&binding).to_string()
    };
    assert!(sent.contains("SELECT $1"), "Parse carries the SQL");
    assert!(
        sent.contains("exec_1"),
        "Bind references the statement name"
    );
}

#[test]
fn async_prepare_cached_reuses_without_reparsing() {
    let mut script = handshake();
    script.extend(parse_complete());
    script.extend(z()); // prepare_cached's Parse + Sync
    script.extend(query_reply(b"1")); // the execute reply

    let (mut conn, outbound) = connect(&script);
    let n1 = block_on(conn.prepare_cached("SELECT 1")).expect("first prepare_cached");
    assert_eq!(n1, "exec_1");
    let out = block_on(conn.execute_prepared("exec_1", &[])).expect("query");
    assert_eq!(out.rows.len(), 1);

    let sent = {
        let binding = outbound.lock().expect("outbound poisoned");
        String::from_utf8_lossy(&binding).to_string()
    };
    let parse_count = sent.matches("SELECT 1").count();
    assert_eq!(parse_count, 1, "the SQL appears once (Parse only)");
}

#[test]
fn async_prepare_cached_fifo_eviction_closes_old_statement() {
    // capacity 1: preparing a second SQL closes the first server-side.
    let mut script = handshake();
    script.extend(parse_complete());
    script.extend(z()); // prepare a
    script.extend(close_complete());
    script.extend(z()); // close a on eviction
    script.extend(parse_complete());
    script.extend(z()); // prepare b
    let (mut conn, _outbound) = connect(&script);
    conn.set_prepared_cache_capacity(1);

    let a = block_on(conn.prepare_cached("SELECT a")).expect("prepare a");
    let b = block_on(conn.prepare_cached("SELECT b")).expect("prepare b");
    assert_ne!(a, b);
    assert_eq!(a, "exec_1");
    assert_eq!(b, "exec_2");
    // after the eviction the connection is Ready and only b is cached
    assert!(conn.is_ready());
    let b2 = block_on(conn.prepare_cached("SELECT b")).expect("cached b");
    assert_eq!(b2, "exec_2", "b stays cached");
}

#[test]
fn async_server_error_during_prepare_keeps_connection_usable() {
    let mut script = handshake();
    script.extend(error_response("syntax error in prepare"));
    script.extend(z());
    script.extend(query_reply(b"9"));
    let (mut conn, _outbound) = connect(&script);

    let ConnError::Server(_) =
        block_on(conn.prepare("exec_x", "SELECT broken(")).expect_err("server error")
    else {
        unreachable!("simple_query on a scripted error must return Server");
    };
    assert!(
        conn.is_ready(),
        "the error drain keeps the connection usable"
    );
    let out = block_on(conn.simple_query("SELECT 9")).expect("query after failed prepare");
    assert_eq!(out.rows.len(), 1);
}

// ── transactions ─────────────────────────────────────────────────────

fn cc_tag(tag: &str) -> Vec<u8> {
    msg(b'C', format!("{tag}\0").as_bytes())
}

#[test]
fn async_transaction_commits_on_success() {
    let mut script = handshake();
    script.extend(cc_tag("BEGIN"));
    script.extend(z());
    script.extend(query_reply(b"1")); // the closure's query
    script.extend(cc_tag("COMMIT"));
    script.extend(z());
    let (mut conn, outbound) = connect(&script);

    let out = block_on(conn.transaction(|conn| {
        Box::pin(async move { conn.simple_query("SELECT 1").await })
            as Pin<
                Box<dyn std::future::Future<Output = std::result::Result<QueryResult, ConnError>>>,
            >
    }))
    .expect("transaction commits");
    assert_eq!(out.rows.len(), 1);

    let sent = {
        let binding = outbound.lock().expect("outbound poisoned");
        String::from_utf8_lossy(&binding).to_string()
    };
    assert!(sent.contains("BEGIN"), "BEGIN sent");
    assert!(
        sent.contains("SELECT 1"),
        "the closure's query rides the transaction"
    );
    assert!(sent.contains("COMMIT"), "COMMIT sent");
}

#[test]
fn async_transaction_rolls_back_on_closure_error() {
    let mut script = handshake();
    script.extend(cc_tag("BEGIN"));
    script.extend(z());
    script.extend(error_response("boom inside txn"));
    script.extend(z()); // the failed statement's drain
    script.extend(cc_tag("ROLLBACK"));
    script.extend(z());
    let (mut conn, outbound) = connect(&script);

    let err = block_on(conn.transaction(|conn| {
        Box::pin(async move {
            conn.simple_query("INSERT anything").await?;
            Err(ConnError::NotReady)
        }) as Pin<Box<dyn std::future::Future<Output = std::result::Result<(), ConnError>>>>
    }))
    .expect_err("closure error propagates after rollback");
    assert!(matches!(err, ConnError::Server(_)));

    let sent = {
        let binding = outbound.lock().expect("outbound poisoned");
        String::from_utf8_lossy(&binding).to_string()
    };
    assert!(sent.contains("BEGIN"), "BEGIN sent");
    assert!(sent.contains("ROLLBACK"), "ROLLBACK sent on error");
    assert!(!sent.contains("COMMIT"), "no COMMIT on the error path");
    assert!(conn.is_ready());
}

#[test]
fn async_nested_begin_rejected() {
    let mut script = handshake();
    script.extend(cc_tag("BEGIN"));
    script.extend(z());
    script.extend(cc_tag("COMMIT"));
    script.extend(z());
    script.extend(cc_tag("BEGIN"));
    script.extend(z());
    let (mut conn, _outbound) = connect(&script);

    block_on(conn.begin()).expect("first begin");
    let err = block_on(conn.begin()).expect_err("nested begin rejected");
    assert!(matches!(err, ConnError::NotReady));
    block_on(conn.commit()).expect("commit closes the state");
    block_on(conn.begin()).expect("a fresh transaction opens after commit");
}
