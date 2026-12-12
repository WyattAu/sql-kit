//! PostgreSQL v3 wire protocol: frontend message builders and an
//! incremental backend message parser. Dependency-free, IO-free.
//!
//! The transport layer is not this crate's concern (see README:
//! `executor-kit`'s driver seam or any other transport).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod async_conn;
pub mod backend;
pub mod conn;
pub mod frontend;
pub mod scram;

pub use async_conn::{AsyncConnection, AsyncPool, AsyncTransport};
pub use backend::{parse_frontend_ready, AuthKind, BackendMessage, Field};
pub use conn::{Auth, ConnError, Connection, Pool, PooledConnection, QueryResult, Transport};
pub use frontend::{
    bind, cancel_request, close_portal, close_statement, describe_portal, describe_statement,
    execute, flush, md5_password, parse, password, sasl_initial_response, sasl_response,
    simple_query, startup, sync, terminate,
};
pub use scram::{ScramClient, ScramError};

/// Protocol version 3.0 as sent in the startup packet.
pub const PROTOCOL_VERSION_3: i32 = 196_608;
