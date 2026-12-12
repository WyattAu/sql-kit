//! Connection state machine over a byte transport, plus a blocking pool.
//!
//! States: `Authenticating` (handshake in progress) -> `Ready` (idle,
//! `ReadyForQuery` seen) -> `Busy` (query in flight) -> back to `Ready`,
//! or `Closed`. Only `Ready` connections accept queries.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Condvar, Mutex};

use crate::backend::{next_message, BackendMessage, Field};
use crate::frontend;
use crate::scram::ScramClient;

/// Byte transport the state machine runs over (blocking style). The
/// estate's completion-based transports adapt with a small shim once
/// their listener/accept surface stabilizes.
pub trait Transport {
    /// Reads up to `buf.len()` bytes; `0` means EOF.
    ///
    /// # Errors
    /// Transport failure.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Writes all bytes.
    ///
    /// # Errors
    /// Transport failure.
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()>;
}

impl Transport for std::net::TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::io::Read::read(self, buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        std::io::Write::write_all(self, buf)
    }
}

/// Why a connection operation failed.
#[derive(Debug)]
pub enum ConnError {
    /// Transport failure.
    Io(io::Error),
    /// The server closed the connection mid-operation.
    Eof,
    /// The server rejected us (ErrorResponse fields).
    Server(Vec<(String, String)>),
    /// A backend message was malformed.
    Protocol(crate::backend::BackendError),
    /// Authentication failed locally (SCRAM).
    Auth(crate::scram::ScramError),
    /// The connection (or pool) is not in a usable state.
    NotReady,
    /// The pool is at its cap with no idle connection to reuse (the async
    /// pool does not park waiters; callers retry or shed load).
    PoolAtCapacity,
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport: {e}"),
            Self::Eof => f.write_str("server closed the connection"),
            Self::Server(fields) => {
                let msg = fields
                    .iter()
                    .find(|(k, _)| k == "M")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("server error");
                write!(f, "server: {msg}")
            }
            Self::Protocol(e) => write!(f, "protocol: {e}"),
            Self::Auth(e) => write!(f, "auth: {e}"),
            Self::NotReady => f.write_str("connection not ready"),
            Self::PoolAtCapacity => f.write_str("pool at capacity"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<io::Error> for ConnError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<crate::backend::BackendError> for ConnError {
    fn from(e: crate::backend::BackendError) -> Self {
        Self::Protocol(e)
    }
}
impl From<crate::scram::ScramError> for ConnError {
    fn from(e: crate::scram::ScramError) -> Self {
        Self::Auth(e)
    }
}

/// Result of one simple query.
#[derive(Debug, Default, Clone)]
pub struct QueryResult {
    /// Column metadata (from RowDescription), empty for non-row queries.
    pub columns: Vec<Field>,
    /// Rows: one entry per column, `None` for SQL NULL.
    pub rows: Vec<Vec<Option<Vec<u8>>>>,
    /// Command tag (`SELECT 3`, `INSERT 0 1`, ...).
    pub tag: String,
}

/// How to authenticate.
#[derive(Debug, Clone, Copy)]
pub enum Auth<'a> {
    /// No password (trust/peer).
    None,
    /// Password for cleartext, MD5, or SCRAM (the server decides).
    Password(&'a str),
}

impl Auth<'_> {
    fn password(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Password(p) => Some(p),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Authenticating,
    Ready,
    Busy,
    Closed,
}

/// Default prepared-statement cache capacity per connection.
pub const DEFAULT_PREPARED_CACHE: usize = 32;

/// One PostgreSQL connection.
pub struct Connection<T: Transport> {
    transport: T,
    buf: Vec<u8>,
    state: State,
    params: BTreeMap<String, String>,
    backend_key: Option<(i32, i32)>,
    user: String,
    password: Option<String>,
    scram: Option<ScramClient>,
    scram_nonce: String,
    /// SQL text -> server-side prepared statement name.
    prepared: BTreeMap<String, String>,
    /// Insertion order of cached SQL (FIFO eviction).
    prepared_order: VecDeque<String>,
    prepared_capacity: usize,
    next_statement_id: u64,
}

impl<T: Transport> std::fmt::Debug for Connection<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("state", &self.state)
            .field("params", &self.params)
            .field("backend_key", &self.backend_key)
            .finish()
    }
}

impl<T: Transport> Connection<T> {
    /// Sends StartupMessage and completes the handshake up to the first
    /// ReadyForQuery.
    ///
    /// `scram_nonce` should be unpredictable; when `None`, a time+pid
    /// fallback is used (documented weakness affecting only the SCRAM
    /// nonce, not the proof).
    ///
    /// # Errors
    /// Transport, protocol, authentication, or server rejection.
    pub fn connect(
        transport: T,
        user: &str,
        database: &str,
        auth: Auth<'_>,
        scram_nonce: Option<&str>,
    ) -> Result<Self, ConnError> {
        let nonce = scram_nonce.map(str::to_string).unwrap_or_else(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("exec{}-{nanos}", std::process::id())
        });
        let mut conn = Self {
            transport,
            buf: Vec::new(),
            state: State::Authenticating,
            params: BTreeMap::new(),
            backend_key: None,
            user: user.to_string(),
            password: auth.password().map(str::to_string),
            scram: None,
            scram_nonce: nonce,
            prepared: BTreeMap::new(),
            prepared_order: VecDeque::new(),
            prepared_capacity: DEFAULT_PREPARED_CACHE,
            next_statement_id: 0,
        };
        let hello = frontend::startup(&[("user", user), ("database", database)]);
        conn.transport.write_all(&hello)?;
        let mut scratch = QueryResult::default();
        conn.pump(&mut scratch)?;
        Ok(conn)
    }

    /// Runtime parameters the server reported (server_version, ...).
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    /// Backend key (pid, secret) for cancel requests, once received.
    #[must_use]
    pub fn backend_key(&self) -> Option<(i32, i32)> {
        self.backend_key
    }

    /// True when the connection is idle and usable.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == State::Ready
    }

    /// Runs one simple query to completion (`ReadyForQuery`).
    ///
    /// A server error is returned after the connection has drained back
    /// to `ReadyForQuery`, so the connection stays usable (wire
    /// semantics); transport/protocol errors close it.
    ///
    /// # Errors
    /// Transport, protocol, or server errors; [`ConnError::NotReady`]
    /// when the connection is not idle.
    pub fn simple_query(&mut self, sql: &str) -> Result<QueryResult, ConnError> {
        self.require_ready()?;
        self.state = State::Busy;
        self.transport.write_all(&frontend::simple_query(sql))?;
        let mut out = QueryResult::default();
        self.pump_query(&mut out)?;
        Ok(out)
    }

    /// Prepares `sql` as `name` (Parse + Sync) and waits for the server
    /// to acknowledge.
    ///
    /// # Errors
    /// Transport, protocol, or server errors; [`ConnError::NotReady`]
    /// when busy.
    pub fn prepare(&mut self, name: &str, sql: &str) -> Result<(), ConnError> {
        self.require_ready()?;
        self.state = State::Busy;
        self.transport.write_all(&frontend::parse(name, sql, &[]))?;
        self.transport.write_all(&frontend::sync())?;
        let mut scratch = QueryResult::default();
        self.pump_query(&mut scratch)
    }

    /// Executes prepared statement `name` with text-format parameters
    /// (`None` = SQL NULL): Bind + Execute + Sync.
    ///
    /// # Errors
    /// Transport, protocol, or server errors; [`ConnError::NotReady`]
    /// when busy.
    pub fn execute_prepared(
        &mut self,
        name: &str,
        params: &[Option<&[u8]>],
    ) -> Result<QueryResult, ConnError> {
        self.require_ready()?;
        self.state = State::Busy;
        self.transport
            .write_all(&frontend::bind("", name, &[], params, &[]))?;
        self.transport.write_all(&frontend::execute("", 0))?;
        self.transport.write_all(&frontend::sync())?;
        let mut out = QueryResult::default();
        self.pump_query(&mut out)?;
        Ok(out)
    }

    /// Prepares `sql` once per connection and returns its statement
    /// name. FIFO-evicts at capacity (closing the server-side statement
    /// before reusing the slot).
    ///
    /// # Errors
    /// As [`Connection::prepare`].
    pub fn prepare_cached(&mut self, sql: &str) -> Result<String, ConnError> {
        if let Some(name) = self.prepared.get(sql) {
            return Ok(name.clone());
        }
        if self.prepared.len() >= self.prepared_capacity {
            if let Some(old_sql) = self.prepared_order.pop_front() {
                if let Some(old_name) = self.prepared.remove(&old_sql) {
                    self.require_ready()?;
                    self.state = State::Busy;
                    self.transport
                        .write_all(&frontend::close_statement(&old_name))?;
                    self.transport.write_all(&frontend::sync())?;
                    let mut scratch = QueryResult::default();
                    self.pump_query(&mut scratch)?;
                }
            }
        }
        self.next_statement_id += 1;
        let name = format!("exec_{}", self.next_statement_id);
        self.prepare(&name, sql)?;
        self.prepared.insert(sql.to_string(), name.clone());
        self.prepared_order.push_back(sql.to_string());
        Ok(name)
    }

    /// Adjusts the prepared-statement cache capacity (eviction happens on
    /// the next insert).
    pub fn set_prepared_cache_capacity(&mut self, capacity: usize) {
        self.prepared_capacity = capacity.max(1);
    }

    fn require_ready(&self) -> Result<(), ConnError> {
        if self.state == State::Ready {
            Ok(())
        } else {
            Err(ConnError::NotReady)
        }
    }

    /// Pumps to ReadyForQuery, closing the connection only on errors
    /// that left the protocol stream unusable.
    fn pump_query(&mut self, out: &mut QueryResult) -> Result<(), ConnError> {
        match self.pump(out) {
            Ok(()) => Ok(()),
            Err(e) => {
                if self.state == State::Ready {
                    Err(e) // drained: connection still usable
                } else {
                    self.state = State::Closed;
                    Err(e)
                }
            }
        }
    }

    /// Sends Terminate; the connection is closed afterwards.
    ///
    /// # Errors
    /// Transport failure.
    pub fn close(&mut self) -> Result<(), ConnError> {
        if self.state != State::Closed {
            self.transport.write_all(&frontend::terminate())?;
            self.state = State::Closed;
        }
        Ok(())
    }

    fn read_message(&mut self) -> Result<BackendMessage, ConnError> {
        loop {
            if let Some((msg, consumed)) = next_message(&self.buf)? {
                self.buf.drain(..consumed);
                return Ok(msg);
            }
            let mut chunk = [0u8; 8192];
            let n = self.transport.read(&mut chunk)?;
            if n == 0 {
                return Err(ConnError::Eof);
            }
            let got = chunk.get(..n).unwrap_or_default();
            self.buf.extend_from_slice(got);
        }
    }

    /// Drives the state machine until ReadyForQuery: auth requests are
    /// handled inline, query output is collected into `out`, and a
    /// server error is remembered (and returned after the drain).
    fn pump(&mut self, out: &mut QueryResult) -> Result<(), ConnError> {
        let mut server_err: Option<ConnError> = None;
        loop {
            match self.read_message()? {
                BackendMessage::Authentication(kind) => self.authenticate(kind)?,
                BackendMessage::ParameterStatus(k, v) => {
                    self.params.insert(k, v);
                }
                BackendMessage::BackendKeyData { pid, secret } => {
                    self.backend_key = Some((pid, secret));
                }
                BackendMessage::ReadyForQuery(_) => {
                    self.state = State::Ready;
                    return match server_err {
                        Some(e) => Err(e),
                        None => Ok(()),
                    };
                }
                BackendMessage::RowDescription(fields) => out.columns = fields,
                BackendMessage::DataRow(cols) => out.rows.push(cols),
                BackendMessage::CommandComplete(tag) => out.tag = tag,
                BackendMessage::ErrorResponse(fields) => {
                    server_err.get_or_insert(ConnError::Server(fields));
                }
                BackendMessage::NoticeResponse(_)
                | BackendMessage::EmptyQuery
                | BackendMessage::ParseComplete
                | BackendMessage::BindComplete
                | BackendMessage::CloseComplete
                | BackendMessage::NoData
                | BackendMessage::PortalSuspended
                | BackendMessage::ParameterDescription(_)
                | BackendMessage::Notification { .. }
                | BackendMessage::Other(_, _) => {}
            }
        }
    }

    fn authenticate(&mut self, kind: crate::backend::AuthKind) -> Result<(), ConnError> {
        use crate::backend::AuthKind;
        match kind {
            AuthKind::Ok => Ok(()),
            AuthKind::CleartextPassword => {
                let pw = self.require_password()?;
                self.transport.write_all(&frontend::password(&pw))?;
                Ok(())
            }
            AuthKind::Md5(salt) => {
                let pw = self.require_password()?;
                self.transport
                    .write_all(&frontend::md5_password(&self.user, &pw, salt))?;
                Ok(())
            }
            AuthKind::Sasl(mechanisms) => {
                let pw = self.require_password()?;
                if !mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                    return Err(ConnError::Auth(crate::scram::ScramError::ServerError(
                        "no supported SASL mechanism".into(),
                    )));
                }
                let mut client = ScramClient::new(&self.user, &pw, &self.scram_nonce);
                let first = client.client_first();
                self.transport.write_all(&frontend::sasl_initial_response(
                    "SCRAM-SHA-256",
                    first.as_bytes(),
                ))?;
                self.scram = Some(client);
                Ok(())
            }
            AuthKind::SaslContinue(data) => {
                let client = self.scram.as_mut().ok_or(ConnError::Auth(
                    crate::scram::ScramError::MissingAttribute("SASL continue without start"),
                ))?;
                let server_first = String::from_utf8(data).map_err(|_| {
                    ConnError::Auth(crate::scram::ScramError::MissingAttribute("utf8"))
                })?;
                let final_msg = client.receive_server_first(&server_first)?;
                self.transport
                    .write_all(&frontend::sasl_response(final_msg.as_bytes()))?;
                Ok(())
            }
            AuthKind::SaslFinal(data) => {
                let client = self.scram.as_ref().ok_or(ConnError::Auth(
                    crate::scram::ScramError::MissingAttribute("SASL final without start"),
                ))?;
                let server_final = String::from_utf8(data).map_err(|_| {
                    ConnError::Auth(crate::scram::ScramError::MissingAttribute("utf8"))
                })?;
                client.verify_server_final(&server_final)?;
                Ok(())
            }
            AuthKind::KerberosV5 | AuthKind::Gss | AuthKind::GssContinue(_) => {
                Err(ConnError::Auth(crate::scram::ScramError::ServerError(
                    "unsupported authentication mechanism".into(),
                )))
            }
        }
    }

    fn require_password(&self) -> Result<String, ConnError> {
        self.password
            .clone()
            .ok_or(ConnError::Auth(crate::scram::ScramError::MissingAttribute(
                "password required by server",
            )))
    }
}

struct PoolInner<T: Transport> {
    idle: VecDeque<Connection<T>>,
    total: usize,
    max: usize,
    closed: bool,
}

/// Blocking connection pool: at most `max` live connections, reused
/// LIFO, created through the caller-supplied factory on demand and
/// parked on a condvar when the pool is full.
pub struct Pool<T: Transport> {
    inner: Arc<Mutex<PoolInner<T>>>,
    cvar: Arc<Condvar>,
}

impl<T: Transport + Send + 'static> Pool<T> {
    /// Creates a pool holding at most `max` connections.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner {
                idle: VecDeque::new(),
                total: 0,
                max: max.max(1),
                closed: false,
            })),
            cvar: Arc::new(Condvar::new()),
        }
    }

    /// Gets an idle connection or creates one with `factory` (blocking
    /// while the pool is at its cap and every connection is checked
    /// out). The factory runs without the pool lock held.
    ///
    /// # Errors
    /// Factory failure, or the pool has been shut down.
    pub fn acquire(
        &self,
        mut factory: impl FnMut() -> Result<Connection<T>, ConnError>,
    ) -> Result<PooledConnection<T>, ConnError> {
        let mut inner = self.inner.lock().expect("pool mutex poisoned");
        loop {
            if inner.closed {
                return Err(ConnError::NotReady);
            }
            if let Some(conn) = inner.idle.pop_back() {
                return Ok(PooledConnection {
                    conn: Some(conn),
                    inner: Arc::clone(&self.inner),
                    cvar: Arc::clone(&self.cvar),
                });
            }
            if inner.total < inner.max {
                inner.total += 1;
                drop(inner);
                return match factory() {
                    Ok(conn) => Ok(PooledConnection {
                        conn: Some(conn),
                        inner: Arc::clone(&self.inner),
                        cvar: Arc::clone(&self.cvar),
                    }),
                    Err(e) => {
                        let mut inner = self.inner.lock().expect("pool mutex poisoned");
                        inner.total -= 1;
                        self.cvar.notify_one();
                        Err(e)
                    }
                };
            }
            inner = self
                .cvar
                .wait(inner)
                .expect("pool mutex poisoned while waiting");
        }
    }

    /// Live connection count (idle + checked out).
    #[must_use]
    pub fn total(&self) -> usize {
        self.inner.lock().expect("pool mutex poisoned").total
    }

    /// Shuts the pool down: waiters fail, returned connections drop.
    pub fn shutdown(&self) {
        let mut inner = self.inner.lock().expect("pool mutex poisoned");
        inner.closed = true;
        inner.idle.clear();
        drop(inner);
        self.cvar.notify_all();
    }
}

/// A checked-out connection; returns to its pool on drop.
pub struct PooledConnection<T: Transport> {
    conn: Option<Connection<T>>,
    inner: Arc<Mutex<PoolInner<T>>>,
    cvar: Arc<Condvar>,
}

impl<T: Transport> std::fmt::Debug for PooledConnection<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PooledConnection").field(&self.conn).finish()
    }
}

impl<T: Transport> std::ops::Deref for PooledConnection<T> {
    type Target = Connection<T>;
    fn deref(&self) -> &Connection<T> {
        self.conn.as_ref().expect("connection present outside Drop")
    }
}

impl<T: Transport> std::ops::DerefMut for PooledConnection<T> {
    fn deref_mut(&mut self) -> &mut Connection<T> {
        self.conn.as_mut().expect("connection present outside Drop")
    }
}

impl<T: Transport> Drop for PooledConnection<T> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else { return };
        let mut inner = self.inner.lock().expect("pool mutex poisoned");
        if inner.closed {
            inner.total -= 1;
        } else {
            inner.idle.push_back(conn);
        }
        drop(inner);
        self.cvar.notify_one();
    }
}
