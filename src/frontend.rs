//! Frontend (client → server) message builders. Each returns the exact
//! bytes to write: type byte (except startup) + big-endian length + body.

use crate::PROTOCOL_VERSION_3;

/// Prepends the big-endian length field after the type byte. The length
/// includes itself but never the type byte: `typed` messages carry one
/// extra byte of overhead excluded from the count.
fn push_len(out: &mut Vec<u8>, typed: bool) {
    let overhead = if typed { 3 } else { 4 };
    let len = i32::try_from(out.len() + overhead).expect("message fits i32");
    let at = if typed { 1 } else { 0 };
    out.splice(at..at, len.to_be_bytes());
}

/// Startup packet: protocol 3.0 + parameter pairs (user, database, ...).
/// No type byte; length-prefixed.
#[must_use]
pub fn startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PROTOCOL_VERSION_3.to_be_bytes());
    for (k, v) in params {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out.push(0); // terminator
    push_len(&mut out, false);
    out
}

/// Cancel request: a startup-shaped packet carrying pid + secret from
/// the backend's `BackendKeyData`.
#[must_use]
pub fn cancel_request(pid: i32, secret: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&808_771_464i32.to_be_bytes()); // cancel magic
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(&secret.to_be_bytes());
    push_len(&mut out, false);
    out
}

/// Simple query (`Q`).
#[must_use]
pub fn simple_query(sql: &str) -> Vec<u8> {
    let mut out = vec![b'Q'];
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}

/// Terminate (`X`): graceful connection close.
#[must_use]
pub fn terminate() -> Vec<u8> {
    let mut out = vec![b'X'];
    push_len(&mut out, true);
    out
}

/// Password message (`p`) for cleartext auth.
#[must_use]
pub fn password(pw: &str) -> Vec<u8> {
    let mut out = vec![b'p'];
    out.extend_from_slice(pw.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}

/// MD5 password response: `md5` + hex(md5(hex(md5(password + user)) + salt)).
#[must_use]
pub fn md5_password(user: &str, pw: &str, salt: [u8; 4]) -> Vec<u8> {
    let inner = hex(&md5(pw.as_bytes(), user.as_bytes()));
    let mut salted = inner.into_bytes();
    salted.extend_from_slice(&salt);
    let outer = hex(&md5(&salted, b""));
    password(&format!("md5{outer}"))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

/// SASL initial response (`p`): mechanism name + initial client data.
#[must_use]
pub fn sasl_initial_response(mechanism: &str, data: &[u8]) -> Vec<u8> {
    let mut out = vec![b'p'];
    out.extend_from_slice(mechanism.as_bytes());
    out.push(0);
    out.extend_from_slice(
        &i32::try_from(data.len())
            .expect("sasl data fits i32")
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
    push_len(&mut out, true);
    out
}

/// SASL continue response (`p`): raw client data.
#[must_use]
pub fn sasl_response(data: &[u8]) -> Vec<u8> {
    let mut out = vec![b'p'];
    out.extend_from_slice(data);
    push_len(&mut out, true);
    out
}

/// Minimal MD5 (the auth protocol's requirement; not a crypto
/// primitive we'd choose). `extra` is appended after `input` (the
/// user-name concatenation).
fn md5(input: &[u8], extra: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut data = input.to_vec();
    data.extend_from_slice(extra);
    let bit_len = (data.len() as u64) * 8;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in data.chunks(64) {
        let mut m = [0u32; 16];
        for (mi, word) in m.iter_mut().zip(chunk.chunks(4)) {
            let b: [u8; 4] = word.try_into().expect("chunk is 64 bytes");
            *mi = u32::from_le_bytes(b);
        }
        let (mut a, mut b, mut c, mut d): (u32, u32, u32, u32) = (a0, b0, c0, d0);
        for (i, (&k, &s)) in K.iter().zip(S.iter()).enumerate() {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let mg = m.get(g).copied().expect("g is modulo 16");
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(k)
                    .wrapping_add(mg)
                    .rotate_left(s),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (dst, word) in out.chunks_mut(4).zip([a0, b0, c0, d0]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Extended query: Parse (`P`): names a statement and its SQL, with
/// parameter type OIDs (`0` lets the server infer).
#[must_use]
pub fn parse(statement: &str, sql: &str, param_oids: &[i32]) -> Vec<u8> {
    let mut out = vec![b'P'];
    out.extend_from_slice(statement.as_bytes());
    out.push(0);
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out.extend_from_slice(
        &i16::try_from(param_oids.len())
            .expect("parameter count fits i16")
            .to_be_bytes(),
    );
    for oid in param_oids {
        out.extend_from_slice(&oid.to_be_bytes());
    }
    push_len(&mut out, true);
    out
}

/// Extended query: Bind (`B`): binds parameters (`None` = SQL NULL) to a
/// prepared statement, producing a portal.
#[must_use]
pub fn bind(
    portal: &str,
    statement: &str,
    param_formats: &[i16],
    params: &[Option<&[u8]>],
    result_formats: &[i16],
) -> Vec<u8> {
    let mut out = vec![b'B'];
    out.extend_from_slice(portal.as_bytes());
    out.push(0);
    out.extend_from_slice(statement.as_bytes());
    out.push(0);
    out.extend_from_slice(
        &i16::try_from(param_formats.len())
            .expect("format count fits i16")
            .to_be_bytes(),
    );
    for f in param_formats {
        out.extend_from_slice(&f.to_be_bytes());
    }
    out.extend_from_slice(
        &i16::try_from(params.len())
            .expect("parameter count fits i16")
            .to_be_bytes(),
    );
    for p in params {
        match p {
            None => out.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                out.extend_from_slice(
                    &i32::try_from(bytes.len())
                        .expect("parameter value fits i32")
                        .to_be_bytes(),
                );
                out.extend_from_slice(bytes);
            }
        }
    }
    out.extend_from_slice(
        &i16::try_from(result_formats.len())
            .expect("format count fits i16")
            .to_be_bytes(),
    );
    for f in result_formats {
        out.extend_from_slice(&f.to_be_bytes());
    }
    push_len(&mut out, true);
    out
}

/// Extended query: Execute (`E`): runs a portal, capping rows (`0` =
/// unlimited).
#[must_use]
pub fn execute(portal: &str, max_rows: i32) -> Vec<u8> {
    let mut out = vec![b'E'];
    out.extend_from_slice(portal.as_bytes());
    out.push(0);
    out.extend_from_slice(&max_rows.to_be_bytes());
    push_len(&mut out, true);
    out
}

/// Extended query: Describe (`D`) a prepared statement.
#[must_use]
pub fn describe_statement(statement: &str) -> Vec<u8> {
    let mut out = vec![b'D', b'S'];
    out.extend_from_slice(statement.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}

/// Extended query: Describe (`D`) a portal.
#[must_use]
pub fn describe_portal(portal: &str) -> Vec<u8> {
    let mut out = vec![b'D', b'P'];
    out.extend_from_slice(portal.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}

/// Extended query: Sync (`S`): closes the implicit transaction and asks
/// for ReadyForQuery.
#[must_use]
pub fn sync() -> Vec<u8> {
    let mut out = vec![b'S'];
    push_len(&mut out, true);
    out
}

/// Extended query: Flush (`H`): forces output without ending the
/// transaction.
#[must_use]
pub fn flush() -> Vec<u8> {
    let mut out = vec![b'H'];
    push_len(&mut out, true);
    out
}

/// Extended query: Close (`C`) a prepared statement.
#[must_use]
pub fn close_statement(statement: &str) -> Vec<u8> {
    let mut out = vec![b'C', b'S'];
    out.extend_from_slice(statement.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}

/// Extended query: Close (`C`) a portal.
#[must_use]
pub fn close_portal(portal: &str) -> Vec<u8> {
    let mut out = vec![b'C', b'P'];
    out.extend_from_slice(portal.as_bytes());
    out.push(0);
    push_len(&mut out, true);
    out
}
