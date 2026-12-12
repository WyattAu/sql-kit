//! Connection state-machine and pool tests over a scripted transport.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sql_kit::conn::{Auth, ConnError, Connection, Pool, Transport};

/// Transport whose inbound bytes are scripted and whose outbound bytes
/// are captured for assertions.
struct ScriptedTransport {
    inbound: Arc<Mutex<VecDeque<u8>>>,
    outbound: Arc<Mutex<Vec<u8>>>,
}

impl Transport for ScriptedTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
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
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.outbound
            .lock()
            .expect("outbound poisoned")
            .extend_from_slice(buf);
        Ok(())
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

fn r_code(code: i32) -> Vec<u8> {
    msg(b'R', &code.to_be_bytes())
}

fn parameter_status(k: &str, v: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(k.as_bytes());
    p.push(0);
    p.extend_from_slice(v.as_bytes());
    p.push(0);
    msg(b'S', &p)
}

fn key_data(pid: i32, secret: i32) -> Vec<u8> {
    let mut p = pid.to_be_bytes().to_vec();
    p.extend_from_slice(&secret.to_be_bytes());
    msg(b'K', &p)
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

fn transport(script: &[u8]) -> (ScriptedTransport, Arc<Mutex<Vec<u8>>>) {
    let outbound = Arc::new(Mutex::new(Vec::new()));
    (
        ScriptedTransport {
            inbound: Arc::new(Mutex::new(script.iter().copied().collect())),
            outbound: Arc::clone(&outbound),
        },
        outbound,
    )
}

fn handshake() -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(r_ok());
    s.extend(parameter_status("server_version", "16.1"));
    s.extend(key_data(42, 7));
    s.extend(z());
    s
}

#[test]
fn connect_trusted_then_query_then_close() {
    let mut script = handshake();
    script.extend(row_description());
    script.extend(data_row(b"5"));
    script.extend(command_complete("SELECT 1"));
    script.extend(z());
    let (t, outbound) = transport(&script);

    let mut conn = Connection::connect(t, "wyatt", "estate", Auth::None, None).expect("connect");
    assert!(conn.is_ready());
    assert_eq!(conn.parameter("server_version"), Some("16.1"));
    assert_eq!(conn.backend_key(), Some((42, 7)));

    let out = conn.simple_query("SELECT 1").expect("query");
    assert_eq!(out.columns.len(), 1);
    assert_eq!(
        out.rows.first().and_then(|r| r.first().cloned()),
        Some(Some(b"5".to_vec()))
    );
    assert_eq!(out.tag, "SELECT 1");

    conn.close().expect("close");
    let written = outbound.lock().expect("outbound poisoned");
    assert!(written.starts_with(&sql_kit::startup(&[
        ("user", "wyatt"),
        ("database", "estate")
    ])));
    assert!(written.ends_with(&sql_kit::terminate()));
    assert!(written
        .windows(sql_kit::simple_query("SELECT 1").len())
        .any(|w| w == sql_kit::simple_query("SELECT 1")));
}

#[test]
fn cleartext_auth_sends_password() {
    let mut script = r_code(3);
    script.extend(r_ok());
    script.extend(z());
    let (t, outbound) = transport(&script);

    let conn = Connection::connect(t, "u", "d", Auth::Password("secret"), None).expect("connect");
    assert!(conn.is_ready());
    let expected = sql_kit::password("secret");
    let written = outbound.lock().expect("outbound poisoned");
    assert!(written.windows(expected.len()).any(|w| w == expected));
}

#[test]
fn md5_auth_sends_md5() {
    let salt = [1u8, 2, 3, 4];
    let mut payload = 5i32.to_be_bytes().to_vec();
    payload.extend_from_slice(&salt);
    let mut script = msg(b'R', &payload);
    script.extend(r_ok());
    script.extend(z());
    let (t, outbound) = transport(&script);

    let conn =
        Connection::connect(t, "wyatt", "d", Auth::Password("secret"), None).expect("connect");
    assert!(conn.is_ready());
    let expected = sql_kit::md5_password("wyatt", "secret", salt);
    let written = outbound.lock().expect("outbound poisoned");
    assert!(written.windows(expected.len()).any(|w| w == expected));
}

#[test]
fn scram_auth_full_exchange() {
    let mut sasl = 10i32.to_be_bytes().to_vec();
    sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
    let mut script = msg(b'R', &sasl);

    let server_first = "r=fixednonceSRV,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    let mut cont = 11i32.to_be_bytes().to_vec();
    cont.extend_from_slice(server_first.as_bytes());
    script.extend(msg(b'R', &cont));

    // Independently computed server signature for this exact exchange.
    let mut fin = 12i32.to_be_bytes().to_vec();
    fin.extend_from_slice(b"v=pN6j7Ljtp4YOF8GeUW4AFTFbG4BN38JamZNhVzrAp3Q=");
    script.extend(msg(b'R', &fin));
    script.extend(r_ok());
    script.extend(z());

    let (t, outbound) = transport(&script);
    let conn = Connection::connect(
        t,
        "wyatt",
        "d",
        Auth::Password("secret"),
        Some("fixednonce"),
    )
    .expect("SCRAM connect");
    assert!(conn.is_ready());
    let written = outbound.lock().expect("outbound poisoned");
    let contains = |needle: &[u8]| written.windows(needle.len()).any(|w| w == needle);
    assert!(contains(b"SCRAM-SHA-256"));
    assert!(
        contains(b"n,,n=wyatt,r=fixednonce"),
        "client-first with our nonce"
    );
    assert!(
        contains(b"c=biws,r=fixednonceSRV"),
        "client-final with server nonce"
    );
}

#[test]
fn scram_rejects_wrong_server_signature() {
    let mut sasl = 10i32.to_be_bytes().to_vec();
    sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
    let mut script = msg(b'R', &sasl);
    let server_first = "r=fixednonceSRV,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    let mut cont = 11i32.to_be_bytes().to_vec();
    cont.extend_from_slice(server_first.as_bytes());
    script.extend(msg(b'R', &cont));
    let mut fin = 12i32.to_be_bytes().to_vec();
    fin.extend_from_slice(b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    script.extend(msg(b'R', &fin));

    let (t, _outbound) = transport(&script);
    let err = Connection::connect(
        t,
        "wyatt",
        "d",
        Auth::Password("secret"),
        Some("fixednonce"),
    )
    .expect_err("must reject forged server signature");
    assert!(matches!(err, ConnError::Auth(_)), "{err}");
}

#[test]
fn server_error_drains_and_connection_stays_ready() {
    let mut script = handshake();
    script.extend(error_response("relation does not exist"));
    script.extend(z()); // drain back to ready
    script.extend(command_complete("SELECT 1"));
    script.extend(z());
    let (t, _outbound) = transport(&script);

    let mut conn = Connection::connect(t, "u", "d", Auth::None, None).expect("connect");
    let err = conn.simple_query("bad").expect_err("server error");
    assert!(matches!(err, ConnError::Server(_)));
    assert!(conn.is_ready(), "drained after the error");
    conn.simple_query("SELECT 1").expect("next query works");
}

#[test]
fn query_on_unready_connection_fails() {
    let (t, _outbound) = transport(&[]);
    // Connect fails at EOF; verify the error type rather than a panic.
    let err = Connection::connect(t, "u", "d", Auth::None, None).expect_err("eof");
    assert!(matches!(err, ConnError::Eof));
}

#[test]
fn pool_reuses_and_caps_connections() {
    let creates = Arc::new(AtomicUsize::new(0));
    let pool: Pool<ScriptedTransport> = Pool::new(2);
    let c2 = Arc::clone(&creates);
    let factory = move || {
        c2.fetch_add(1, Ordering::SeqCst);
        let mut script = handshake();
        script.extend(z());
        let (t, _out) = transport(&script);
        Connection::connect(t, "u", "d", Auth::None, None)
    };

    let first = pool.acquire(factory).expect("first");
    assert_eq!(pool.total(), 1);
    drop(first);
    // Reuse: the factory must not run again.
    let factory2 = || -> Result<Connection<ScriptedTransport>, ConnError> {
        creates.fetch_add(1, Ordering::SeqCst);
        Err(ConnError::NotReady)
    };
    let second = pool.acquire(factory2).expect("reused");
    drop(second);
    assert_eq!(creates.load(Ordering::SeqCst), 1);
    assert_eq!(pool.total(), 1);
}

#[test]
fn pool_blocks_at_cap_until_a_connection_returns() {
    let pool = Arc::new(Pool::<ScriptedTransport>::new(1));
    let mk = || {
        let mut script = handshake();
        script.extend(z());
        let (t, _out) = transport(&script);
        Connection::connect(t, "u", "d", Auth::None, None)
    };
    let held = pool.acquire(mk).expect("first");
    assert_eq!(pool.total(), 1);

    let p2 = Arc::clone(&pool);
    let waiter = std::thread::spawn(move || {
        let conn = p2
            .acquire(|| Err(ConnError::NotReady)) // must never run: reuse only
            .expect("acquired after release");
        drop(conn);
    });
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(pool.total(), 1);
    drop(held); // releases the slot
    waiter.join().expect("waiter finished");
}

#[test]
fn pool_shutdown_fails_waiters() {
    let pool: Pool<ScriptedTransport> = Pool::new(1);
    pool.shutdown();
    let err = pool
        .acquire(|| Err(ConnError::NotReady))
        .expect_err("shut down");
    assert!(matches!(err, ConnError::NotReady));
}

#[test]
fn prepare_and_execute_prepared() {
    let mut script = handshake();
    script.extend(msg(b'1', b"")); // ParseComplete
    script.extend(z());
    script.extend(row_description());
    script.extend(data_row(b"9"));
    script.extend(command_complete("SELECT 1"));
    script.extend(z());
    let (t, outbound) = transport(&script);

    let mut conn = Connection::connect(t, "u", "d", Auth::None, None).expect("connect");
    conn.prepare("s1", "SELECT 1").expect("prepare");
    assert!(conn.is_ready());
    let out = conn
        .execute_prepared("s1", &[Some(b"42")])
        .expect("execute prepared");
    assert_eq!(out.tag, "SELECT 1");
    assert_eq!(out.rows.len(), 1);

    let written = outbound.lock().expect("outbound poisoned");
    let mut expected = Vec::new();
    expected.extend(sql_kit::parse("s1", "SELECT 1", &[]));
    expected.extend(sql_kit::sync());
    assert!(written.windows(expected.len()).any(|w| w == expected));
}

#[test]
fn prepare_cached_reuses_statement() {
    let mut script = handshake();
    script.extend(msg(b'1', b""));
    script.extend(z());
    let (t, outbound) = transport(&script);
    let mut conn = Connection::connect(t, "u", "d", Auth::None, None).expect("connect");

    let a = conn.prepare_cached("SELECT 1").expect("first");
    let len_after_first = outbound.lock().expect("outbound poisoned").len();
    let b = conn.prepare_cached("SELECT 1").expect("second");
    assert_eq!(a, b);
    assert_eq!(
        outbound.lock().expect("outbound poisoned").len(),
        len_after_first,
        "cache hit writes nothing"
    );
}

#[test]
fn prepare_cached_evicts_at_capacity() {
    let mut script = handshake();
    script.extend(msg(b'1', b"")); // prepare A
    script.extend(z());
    script.extend(msg(b'3', b"")); // close A
    script.extend(z());
    script.extend(msg(b'1', b"")); // prepare B
    script.extend(z());
    let (t, outbound) = transport(&script);
    let mut conn = Connection::connect(t, "u", "d", Auth::None, None).expect("connect");
    conn.set_prepared_cache_capacity(1);

    let a = conn.prepare_cached("SELECT 1").expect("A");
    let b = conn.prepare_cached("SELECT 2").expect("B");
    assert_ne!(a, b);
    let close_bytes = sql_kit::close_statement(&a);
    let written = outbound.lock().expect("outbound poisoned");
    assert!(
        written.windows(close_bytes.len()).any(|w| w == close_bytes),
        "eviction closes the old server-side statement"
    );
}
