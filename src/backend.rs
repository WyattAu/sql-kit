//! Backend (server → client) message parsing: incremental over a byte
//! buffer, one message at a time.

/// Field descriptor from a `RowDescription`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Column name.
    pub name: String,
    /// Table OID (0 when not a simple table column).
    pub table_oid: i32,
    /// Column attribute number.
    pub column: i16,
    /// Type OID.
    pub type_oid: i32,
    /// Type size in bytes (negative for variable-length types).
    pub type_size: i16,
    /// Type modifier.
    pub type_mod: i32,
    /// Format code: 0 text, 1 binary.
    pub format: i16,
}

/// Authentication sub-message from `R`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthKind {
    /// AuthenticationOk.
    Ok,
    /// Kerberos V5.
    KerberosV5,
    /// Cleartext password requested.
    CleartextPassword,
    /// MD5 password with the 4-byte salt.
    Md5([u8; 4]),
    /// GSS.
    Gss,
    /// GSS continue data.
    GssContinue(Vec<u8>),
    /// SASL mechanisms offered (e.g. SCRAM-SHA-256).
    Sasl(Vec<String>),
    /// SASL continue data.
    SaslContinue(Vec<u8>),
    /// SASL final data.
    SaslFinal(Vec<u8>),
}

/// One parsed backend message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMessage {
    /// `R` authentication step.
    Authentication(AuthKind),
    /// `S` runtime parameter.
    ParameterStatus(String, String),
    /// `K` backend key data (for cancel requests).
    BackendKeyData {
        /// Process id.
        pid: i32,
        /// Secret key.
        secret: i32,
    },
    /// `Z` ready for a new query; payload is `I` (idle), `T` (in
    /// transaction), or `E` (failed transaction).
    ReadyForQuery(u8),
    /// `T` row description.
    RowDescription(Vec<Field>),
    /// `D` data row: one entry per column, `None` for SQL NULL.
    DataRow(Vec<Option<Vec<u8>>>),
    /// `C` command complete (tag like `SELECT 3`).
    CommandComplete(String),
    /// `E` error response, flattened `code: value` fields.
    ErrorResponse(Vec<(String, String)>),
    /// `N` notice response.
    NoticeResponse(Vec<(String, String)>),
    /// `I` empty query response.
    EmptyQuery,
    /// `1` parse complete.
    ParseComplete,
    /// `2` bind complete.
    BindComplete,
    /// `3` close complete.
    CloseComplete,
    /// `n` no data.
    NoData,
    /// `s` portal suspended.
    PortalSuspended,
    /// `t` parameter description (type OIDs).
    ParameterDescription(Vec<i32>),
    /// `A` asynchronous notification.
    Notification {
        /// Notifying channel.
        channel: String,
        /// Notifying process id.
        pid: i32,
        /// Payload.
        payload: String,
    },
    /// Any other message: type byte + raw payload (copy-mode data,
    /// copy responses, negotiation messages).
    Other(u8, Vec<u8>),
}

/// Why a backend message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    /// Declared length overruns the buffer or is below the minimum.
    BadLength,
    /// A field is malformed (bad count, missing terminator, bad utf-8 in
    /// a text field).
    Malformed,
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadLength => f.write_str("bad message length"),
            Self::Malformed => f.write_str("malformed backend message"),
        }
    }
}

impl std::error::Error for BackendError {}

struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], BackendError> {
        let end = self.pos.checked_add(n).ok_or(BackendError::BadLength)?;
        let out = self.buf.get(self.pos..end).ok_or(BackendError::BadLength)?;
        self.pos = end;
        Ok(out)
    }
    fn i16(&mut self) -> Result<i16, BackendError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| BackendError::Malformed)?;
        Ok(i16::from_be_bytes(b))
    }
    fn i32(&mut self) -> Result<i32, BackendError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| BackendError::Malformed)?;
        Ok(i32::from_be_bytes(b))
    }
    fn cstr(&mut self) -> Result<String, BackendError> {
        let rest = self.buf.get(self.pos..).ok_or(BackendError::BadLength)?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(BackendError::Malformed)?;
        let s = String::from_utf8(rest.get(..end).unwrap_or_default().to_vec())
            .map_err(|_| BackendError::Malformed)?;
        self.pos += end + 1;
        Ok(s)
    }
    fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or_default()
    }
}

/// Parses the next backend message from `buf`.
///
/// Returns `Ok(None)` when the buffer does not yet hold a full message,
/// `Ok(Some((message, consumed)))` otherwise.
///
/// # Errors
/// Length field inconsistent with the buffer content, or a malformed
/// field inside a complete message.
pub fn next_message(buf: &[u8]) -> Result<Option<(BackendMessage, usize)>, BackendError> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    let len_bytes: [u8; 4] = match buf.get(1..5) {
        Some(b) => b.try_into().map_err(|_| BackendError::BadLength)?,
        None => return Ok(None),
    };
    let len = i32::from_be_bytes(len_bytes);
    let Ok(len) = usize::try_from(len) else {
        return Err(BackendError::BadLength);
    };
    if len < 4 {
        return Err(BackendError::BadLength);
    }
    let total = 1usize.checked_add(len).ok_or(BackendError::BadLength)?;
    let payload = match buf.get(5..total) {
        Some(p) => p,
        None => return Ok(None),
    };
    let msg = parse_body(tag, payload)?;
    Ok(Some((msg, total)))
}

fn parse_body(tag: u8, payload: &[u8]) -> Result<BackendMessage, BackendError> {
    let mut c = Cur::new(payload);
    let msg = match tag {
        b'R' => {
            let code = c.i32()?;
            let kind = match code {
                0 => AuthKind::Ok,
                2 => AuthKind::KerberosV5,
                3 => AuthKind::CleartextPassword,
                5 => {
                    let salt: [u8; 4] = c
                        .take(4)?
                        .try_into()
                        .map_err(|_| BackendError::Malformed)?;
                    AuthKind::Md5(salt)
                }
                7 => AuthKind::Gss,
                8 => AuthKind::GssContinue(c.remaining().to_vec()),
                10 => {
                    let raw = c.remaining();
                    let mut mechs = Vec::new();
                    for part in raw.split(|&b| b == 0) {
                        if part.is_empty() {
                            continue;
                        }
                        mechs.push(
                            String::from_utf8(part.to_vec()).map_err(|_| BackendError::Malformed)?,
                        );
                    }
                    AuthKind::Sasl(mechs)
                }
                11 => AuthKind::SaslContinue(c.remaining().to_vec()),
                12 => AuthKind::SaslFinal(c.remaining().to_vec()),
                _ => return Err(BackendError::Malformed),
            };
            BackendMessage::Authentication(kind)
        }
        b'S' => BackendMessage::ParameterStatus(c.cstr()?, c.cstr()?),
        b'K' => BackendMessage::BackendKeyData {
            pid: c.i32()?,
            secret: c.i32()?,
        },
        b'Z' => {
            let status = c.take(1)?.first().copied().ok_or(BackendError::Malformed)?;
            BackendMessage::ReadyForQuery(status)
        }
        b'T' => {
            let count = c.i16()?;
            let count = usize::try_from(count).map_err(|_| BackendError::Malformed)?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                fields.push(Field {
                    name: c.cstr()?,
                    table_oid: c.i32()?,
                    column: c.i16()?,
                    type_oid: c.i32()?,
                    type_size: c.i16()?,
                    type_mod: c.i32()?,
                    format: c.i16()?,
                });
            }
            BackendMessage::RowDescription(fields)
        }
        b'D' => {
            let count = c.i16()?;
            let count = usize::try_from(count).map_err(|_| BackendError::Malformed)?;
            let mut cols = Vec::with_capacity(count);
            for _ in 0..count {
                let len = c.i32()?;
                if len < 0 {
                    cols.push(None);
                } else {
                    let n = usize::try_from(len).map_err(|_| BackendError::Malformed)?;
                    cols.push(Some(c.take(n)?.to_vec()));
                }
            }
            BackendMessage::DataRow(cols)
        }
        b'C' => BackendMessage::CommandComplete(c.cstr()?),
        b'E' | b'N' => {
            let mut fields = Vec::new();
            let mut rest = c.remaining();
            while let Some(&code) = rest.first() {
                if code == 0 {
                    break;
                }
                let mut field = Cur::new(rest);
                let _ = field.take(1)?;
                let value = field.cstr()?;
                fields.push(((code as char).to_string(), value));
                rest = field.remaining();
            }
            if tag == b'E' {
                BackendMessage::ErrorResponse(fields)
            } else {
                BackendMessage::NoticeResponse(fields)
            }
        }
        b'I' => BackendMessage::EmptyQuery,
        b'1' => BackendMessage::ParseComplete,
        b'2' => BackendMessage::BindComplete,
        b'3' => BackendMessage::CloseComplete,
        b'n' => BackendMessage::NoData,
        b's' => BackendMessage::PortalSuspended,
        b't' => {
            let count = c.i16()?;
            let count = usize::try_from(count).map_err(|_| BackendError::Malformed)?;
            let mut oids = Vec::with_capacity(count);
            for _ in 0..count {
                oids.push(c.i32()?);
            }
            BackendMessage::ParameterDescription(oids)
        }
        b'A' => BackendMessage::Notification {
            pid: c.i32()?,
            channel: c.cstr()?,
            payload: c.cstr()?,
        },
        other => BackendMessage::Other(other, payload.to_vec()),
    };
    Ok(msg)
}

/// True when the ready status byte means the connection is idle.
#[must_use]
pub fn parse_frontend_ready(status: u8) -> bool {
    status == b'I'
}
