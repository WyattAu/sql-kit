//! Async connection over an async transport - the Worker-compatible form of
//! `conn::Connection`. Cloudflare Workers (and any async runtime) cannot block
//! on socket reads, so `Transport`'s sync trait cannot be implemented there.
//! This module mirrors the blocking state machine (connect/auth/query) over
//! `AsyncTransport`, reusing the same codecs, SCRAM client, and error types.
use crate::backend::{next_message, AuthKind, BackendMessage};
use crate::conn::{Auth, ConnError, QueryResult};
use crate::frontend;
use crate::scram::{ScramClient, ScramError};

/// Async twin of [`crate::Transport`]: the Worker/async-runtime socket shape.
#[allow(async_fn_in_trait)]
pub trait AsyncTransport {
    /// Reads up to `buf.len()` bytes; `0` means EOF.
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Writes all bytes.
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Authenticating,
    Ready,
    Busy,
    Closed,
}

/// A Postgres connection driven over an [`AsyncTransport`].
pub struct AsyncConnection<T: AsyncTransport> {
    transport: T,
    buf: Vec<u8>,
    state: State,
    user: String,
    password: Option<String>,
    scram_nonce: String,
    scram: Option<ScramClient>,
    params: std::collections::BTreeMap<String, String>,
    /// SQL text -> server-side prepared statement name.
    prepared: std::collections::BTreeMap<String, String>,
    prepared_order: std::collections::VecDeque<String>,
    prepared_capacity: usize,
    next_statement_id: u64,
    in_transaction: bool,
}

impl<T: AsyncTransport> AsyncConnection<T> {
    /// Performs startup + full authentication, leaving the connection Ready.
    pub async fn connect(
        transport: T,
        user: &str,
        database: &str,
        auth: Auth<'_>,
        nonce: &str,
    ) -> Result<Self, ConnError> {
        let mut conn = Self {
            transport,
            buf: Vec::new(),
            state: State::Authenticating,
            user: user.to_string(),
            password: match auth {
                Auth::None => None,
                Auth::Password(p) => Some(p.to_string()),
            },
            scram_nonce: nonce.to_string(),
            scram: None,
            params: Default::default(),
            prepared: Default::default(),
            prepared_order: Default::default(),
            prepared_capacity: crate::conn::DEFAULT_PREPARED_CACHE,
            next_statement_id: 0,
            in_transaction: false,
        };
        let startup = frontend::startup(&[("user", user), ("database", database)]);
        conn.transport.write_all(&startup).await?;
        let mut out = QueryResult::default();
        conn.pump(&mut out).await?;
        Ok(conn)
    }

    /// Whether the connection is idle and usable.
    pub fn is_ready(&self) -> bool {
        self.state == State::Ready
    }

    /// A runtime parameter reported by the server.
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    /// Runs a simple query and collects its result.
    pub async fn simple_query(&mut self, sql: &str) -> Result<QueryResult, ConnError> {
        if self.state == State::Closed {
            return Err(ConnError::NotReady);
        }
        self.state = State::Busy;
        self.transport
            .write_all(&frontend::simple_query(sql))
            .await?;
        let mut out = QueryResult::default();
        self.pump(&mut out).await?;
        Ok(out)
    }

    /// Sends Terminate and closes the connection.
    pub async fn close(&mut self) -> Result<(), ConnError> {
        if self.state != State::Closed {
            self.transport.write_all(&frontend::terminate()).await?;
            self.state = State::Closed;
        }
        Ok(())
    }

    /// Opens a transaction (`BEGIN`). The connection tracks the state so
    /// a nested [`AsyncConnection::begin`] is rejected — mirror of PG's
    /// warning for double BEGIN, but strict here so callers cannot lose
    /// track of an open transaction across await points.
    ///
    /// # Errors
    /// Transport errors; [`ConnError::NotReady`] when a transaction is
    /// already open.
    pub async fn begin(&mut self) -> Result<(), ConnError> {
        eprintln!("DBG begin: in_txn={}", self.in_transaction);
        if self.in_transaction {
            return Err(ConnError::NotReady);
        }
        self.simple_query("BEGIN").await.map(|_| ())?;
        self.in_transaction = true;
        Ok(())
    }

    /// Commits the open transaction (`COMMIT`) and closes its state.
    ///
    /// # Errors
    /// Transport errors; [`ConnError::NotReady`] when no transaction is
    /// open.
    pub async fn commit(&mut self) -> Result<(), ConnError> {
        if !self.in_transaction {
            return Err(ConnError::NotReady);
        }
        self.simple_query("COMMIT").await.map(|_| ())?;
        self.in_transaction = false;
        Ok(())
    }

    /// Rolls back the open transaction (`ROLLBACK`) and closes its state.
    ///
    /// # Errors
    /// Transport errors; [`ConnError::NotReady`] when no transaction is
    /// open.
    pub async fn rollback(&mut self) -> Result<(), ConnError> {
        if !self.in_transaction {
            return Err(ConnError::NotReady);
        }
        self.simple_query("ROLLBACK").await.map(|_| ())?;
        self.in_transaction = false;
        Ok(())
    }

    /// Runs `f` inside a transaction: `BEGIN`, `f`, then `COMMIT` on
    /// success or `ROLLBACK` on error. The closure receives the
    /// connection so its statements ride the same transaction.
    ///
    /// # Errors
    /// `f`'s errors (after an automatic [`AsyncConnection::rollback`]),
    /// or transport errors.
    pub async fn transaction<R, F>(&mut self, f: F) -> Result<R, ConnError>
    where
        F: for<'a> FnOnce(
            &'a mut AsyncConnection<T>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R, ConnError>> + 'a>,
        >,
    {
        self.begin().await?;
        eprintln!("DBG txn: begin ok, running closure");
        match f(self).await {
            Ok(r) => {
                self.commit().await?;
                Ok(r)
            }
            Err(e) => {
                self.rollback().await?;
                Err(e)
            }
        }
    }

    /// Prepares statement `name` from `sql` (Parse + Sync). Any server
    /// error surfaces after the drain; the connection stays usable.
    ///
    /// # Errors
    /// Transport, protocol, or server errors; [`ConnError::NotReady`]
    /// when busy or closed.
    pub async fn prepare(&mut self, name: &str, sql: &str) -> Result<(), ConnError> {
        if self.state != State::Ready {
            return Err(ConnError::NotReady);
        }
        self.state = State::Busy;
        self.transport
            .write_all(&frontend::parse(name, sql, &[]))
            .await?;
        self.transport.write_all(&frontend::sync()).await?;
        let mut scratch = QueryResult::default();
        self.pump(&mut scratch).await
    }

    /// Executes prepared statement `name` with text-format parameters
    /// (`None` = SQL NULL): Bind + Execute + Sync.
    ///
    /// # Errors
    /// As [`AsyncConnection::prepare`].
    pub async fn execute_prepared(
        &mut self,
        name: &str,
        params: &[Option<&[u8]>],
    ) -> Result<QueryResult, ConnError> {
        if self.state == State::Closed {
            return Err(ConnError::NotReady);
        }
        self.state = State::Busy;
        self.transport
            .write_all(&frontend::bind("", name, &[], params, &[]))
            .await?;
        self.transport.write_all(&frontend::execute("", 0)).await?;
        self.transport.write_all(&frontend::sync()).await?;
        let mut out = QueryResult::default();
        self.pump(&mut out).await?;
        Ok(out)
    }

    /// Prepares `sql` once per connection and returns its statement
    /// name. FIFO-evicts at capacity (closing the server-side statement
    /// before reusing the slot).
    ///
    /// # Errors
    /// As [`AsyncConnection::prepare`].
    pub async fn prepare_cached(&mut self, sql: &str) -> Result<String, ConnError> {
        if let Some(name) = self.prepared.get(sql) {
            return Ok(name.clone());
        }
        if self.prepared.len() >= self.prepared_capacity {
            if let Some(old_sql) = self.prepared_order.pop_front() {
                if let Some(old_name) = self.prepared.remove(&old_sql) {
                    if self.state != State::Ready {
                        return Err(ConnError::NotReady);
                    }
                    self.state = State::Busy;
                    self.transport
                        .write_all(&frontend::close_statement(&old_name))
                        .await?;
                    self.transport.write_all(&frontend::sync()).await?;
                    let mut scratch = QueryResult::default();
                    self.pump(&mut scratch).await?;
                }
            }
        }
        self.next_statement_id += 1;
        let name = format!("exec_{}", self.next_statement_id);
        self.prepare(&name, sql).await?;
        self.prepared.insert(sql.to_string(), name.clone());
        self.prepared_order.push_back(sql.to_string());
        Ok(name)
    }

    /// Adjusts the prepared-statement cache capacity (eviction happens on
    /// the next insert).
    pub fn set_prepared_cache_capacity(&mut self, capacity: usize) {
        self.prepared_capacity = capacity.max(1);
    }

    async fn read_message(&mut self) -> Result<BackendMessage, ConnError> {
        loop {
            if let Some((msg, consumed)) = next_message(&self.buf)? {
                self.buf.drain(..consumed);
                return Ok(msg);
            }
            let mut chunk = [0u8; 8192];
            let n = self.transport.read(&mut chunk).await?;
            if n == 0 {
                return Err(ConnError::Eof);
            }
            let got = chunk.get(..n).unwrap_or_default();
            self.buf.extend_from_slice(got);
        }
    }

    /// Drives the protocol until ReadyForQuery (auth handled inline, rows
    /// collected, a server error returned after the drain).
    async fn pump(&mut self, out: &mut QueryResult) -> Result<(), ConnError> {
        let mut server_err: Option<ConnError> = None;
        loop {
            match self.read_message().await? {
                BackendMessage::Authentication(kind) => self.authenticate(kind).await?,
                BackendMessage::ParameterStatus(k, v) => {
                    self.params.insert(k, v);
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
                _ => {}
            }
        }
    }

    async fn authenticate(&mut self, kind: AuthKind) -> Result<(), ConnError> {
        match kind {
            AuthKind::Ok => Ok(()),
            AuthKind::CleartextPassword => {
                let pw = self.require_password()?;
                self.transport.write_all(&frontend::password(&pw)).await?;
                Ok(())
            }
            AuthKind::Md5(salt) => {
                let pw = self.require_password()?;
                self.transport
                    .write_all(&frontend::md5_password(&self.user, &pw, salt))
                    .await?;
                Ok(())
            }
            AuthKind::Sasl(mechanisms) => {
                let pw = self.require_password()?;
                if !mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                    return Err(ConnError::Auth(ScramError::ServerError(
                        "no supported SASL mechanism".into(),
                    )));
                }
                let mut client = ScramClient::new(&self.user, &pw, &self.scram_nonce);
                let first = client.client_first();
                self.transport
                    .write_all(&frontend::sasl_initial_response(
                        "SCRAM-SHA-256",
                        first.as_bytes(),
                    ))
                    .await?;
                self.scram = Some(client);
                Ok(())
            }
            AuthKind::SaslContinue(data) => {
                let client =
                    self.scram
                        .as_mut()
                        .ok_or(ConnError::Auth(ScramError::MissingAttribute(
                            "SASL continue without start",
                        )))?;
                let server_first = String::from_utf8(data)
                    .map_err(|_| ConnError::Auth(ScramError::MissingAttribute("utf8")))?;
                let final_msg = client.receive_server_first(&server_first)?;
                self.transport
                    .write_all(&frontend::sasl_response(final_msg.as_bytes()))
                    .await?;
                Ok(())
            }
            AuthKind::SaslFinal(data) => {
                let client =
                    self.scram
                        .as_ref()
                        .ok_or(ConnError::Auth(ScramError::MissingAttribute(
                            "SASL final without start",
                        )))?;
                let server_final = String::from_utf8(data)
                    .map_err(|_| ConnError::Auth(ScramError::MissingAttribute("utf8")))?;
                client.verify_server_final(&server_final)?;
                Ok(())
            }
            _ => Err(ConnError::Auth(ScramError::ServerError(
                "unsupported authentication mechanism".into(),
            ))),
        }
    }

    fn require_password(&self) -> Result<String, ConnError> {
        self.password
            .clone()
            .ok_or(ConnError::Auth(ScramError::MissingAttribute("password")))
    }
}

/// Connection cap + idle stack for [`AsyncPool`].
struct AsyncPoolInner<T: AsyncTransport> {
    idle: std::collections::VecDeque<AsyncConnection<T>>,
    total: usize,
    max: usize,
    closed: bool,
}

/// Async twin of [`crate::Pool`]: LIFO reuse over [`AsyncConnection`]s.
///
/// `checkout` is non-blocking: when the pool is at its cap with no idle
/// connection it returns [`ConnError::PoolAtCapacity`] instead of parking.
/// A parked async waiter needs a notify primitive tied to a runtime
/// (workerd's isolate is single-threaded and its event loop is driven by
/// the host), so shedding the call is the honest v1; the caller retries
/// or opens a dedicated connection.
pub struct AsyncPool<T: AsyncTransport> {
    inner: std::sync::Arc<std::sync::Mutex<AsyncPoolInner<T>>>,
}

impl<T: AsyncTransport> Clone for AsyncPool<T> {
    fn clone(&self) -> Self {
        Self {
            inner: std::sync::Arc::clone(&self.inner),
        }
    }
}

impl<T: AsyncTransport> AsyncPool<T> {
    /// Creates a pool holding at most `max` connections.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(AsyncPoolInner {
                idle: std::collections::VecDeque::new(),
                total: 0,
                max: max.max(1),
                closed: false,
            })),
        }
    }

    /// Gets an idle connection or creates one with `factory` (the factory
    /// runs without the pool lock held).
    ///
    /// # Errors
    /// Factory failure, the pool has been shut down ([`ConnError::NotReady`]),
    /// or the pool is at its cap with no idle connection
    /// ([`ConnError::PoolAtCapacity`]).
    pub async fn checkout(
        &self,
        factory: impl AsyncFnOnce() -> Result<AsyncConnection<T>, ConnError>,
    ) -> Result<PooledAsyncConnection<T>, ConnError> {
        // Reserve before building: the guard lives only inside this block,
        // so it is provably gone before the factory await below.
        enum Reservation<T: AsyncTransport> {
            Idle(Box<AsyncConnection<T>>),
            Create,
            AtCapacity,
        }
        let reservation = {
            let mut inner = self.inner.lock().expect("pool mutex poisoned");
            if inner.closed {
                return Err(ConnError::NotReady);
            }
            if let Some(conn) = inner.idle.pop_back() {
                Reservation::Idle(Box::new(conn))
            } else if inner.total < inner.max {
                inner.total += 1;
                Reservation::Create
            } else {
                Reservation::AtCapacity
            }
        };
        match reservation {
            Reservation::Idle(conn) => Ok(PooledAsyncConnection {
                conn: Some(*conn),
                inner: std::sync::Arc::clone(&self.inner),
            }),
            Reservation::Create => match factory().await {
                Ok(conn) => Ok(PooledAsyncConnection {
                    conn: Some(conn),
                    inner: std::sync::Arc::clone(&self.inner),
                }),
                Err(e) => {
                    let mut inner = self.inner.lock().expect("pool mutex poisoned");
                    inner.total -= 1;
                    Err(e)
                }
            },
            Reservation::AtCapacity => Err(ConnError::PoolAtCapacity),
        }
    }

    /// Live connection count (idle + checked out).
    #[must_use]
    pub fn total(&self) -> usize {
        self.inner.lock().expect("pool mutex poisoned").total
    }

    /// Idle (reusable) connection count.
    #[must_use]
    pub fn idle(&self) -> usize {
        self.inner.lock().expect("pool mutex poisoned").idle.len()
    }

    /// Shuts the pool down: idle connections are discarded (their
    /// transports close on drop) and later checkouts fail.
    pub fn shutdown(&self) {
        let mut inner = self.inner.lock().expect("pool mutex poisoned");
        inner.closed = true;
        inner.idle.clear();
    }
}

/// A checked-out async connection; returns to its pool on drop.
///
/// Checkin re-pools only connections the state machine reports Ready; a
/// closed or mid-flight connection is discarded instead of poisoning the
/// idle stack. Connections are never gracefully terminated on drop
/// (that would require an async Drop) - the transport closes and the
/// server cleans up its session.
pub struct PooledAsyncConnection<T: AsyncTransport> {
    conn: Option<AsyncConnection<T>>,
    inner: std::sync::Arc<std::sync::Mutex<AsyncPoolInner<T>>>,
}

impl<T: AsyncTransport> std::ops::Deref for PooledAsyncConnection<T> {
    type Target = AsyncConnection<T>;
    fn deref(&self) -> &AsyncConnection<T> {
        self.conn.as_ref().expect("connection present outside Drop")
    }
}

impl<T: AsyncTransport> std::ops::DerefMut for PooledAsyncConnection<T> {
    fn deref_mut(&mut self) -> &mut AsyncConnection<T> {
        self.conn.as_mut().expect("connection present outside Drop")
    }
}

impl<T: AsyncTransport> Drop for PooledAsyncConnection<T> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let mut inner = self.inner.lock().expect("pool mutex poisoned");
        if inner.closed || !conn.is_ready() {
            inner.total -= 1;
        } else {
            inner.idle.push_back(conn);
        }
    }
}
