//! SCRAM-SHA-256 client (RFC 5802 / 7677): the verifier for the SASL
//! exchange whose messages [`crate::backend`] already parses.
//!
//! Dependency-free: SHA-256, HMAC-SHA256, PBKDF2 and base64 are
//! implemented here because they are wire-protocol requirements, not new
//! crypto choices. The caller supplies the nonce (no RNG dependency).

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 (FIPS 180-4).
#[must_use]
pub fn sha256(input: &[u8]) -> [u8; 32] {
    let mut data = input.to_vec();
    let bit_len = (data.len() as u64) * 8;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());

    let mut h = H0;
    for chunk in data.chunks_exact(64) {
        let mut w: Vec<u32> = Vec::with_capacity(64);
        for word in chunk.chunks_exact(4) {
            let b: [u8; 4] = word.try_into().expect("exact 4-byte chunks");
            w.push(u32::from_be_bytes(b));
        }
        for i in 16..64 {
            let w15 = w.get(i - 15).copied().expect("i >= 16");
            let w2 = w.get(i - 2).copied().expect("i >= 16");
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let w16 = w.get(i - 16).copied().expect("i >= 16");
            let w7 = w.get(i - 7).copied().expect("i >= 16");
            w.push(s0.wrapping_add(w16).wrapping_add(s1).wrapping_add(w7));
        }

        let mut a = h.first().copied().expect("8 words");
        let mut b = h.get(1).copied().expect("8 words");
        let mut c = h.get(2).copied().expect("8 words");
        let mut d = h.get(3).copied().expect("8 words");
        let mut e = h.get(4).copied().expect("8 words");
        let mut f = h.get(5).copied().expect("8 words");
        let mut g = h.get(6).copied().expect("8 words");
        let mut hh = h.get(7).copied().expect("8 words");

        for (i, &k) in K.iter().enumerate() {
            let wi = w.get(i).copied().expect("schedule has 64 words");
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(add);
        }
    }

    let mut out = [0u8; 32];
    for (dst, word) in out.chunks_mut(4).zip(h) {
        dst.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA256 (RFC 2104).
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let hashed;
    let key: &[u8] = if key.len() > 64 {
        hashed = sha256(key);
        hashed.as_slice()
    } else {
        key
    };
    let mut padded = [0u8; 64];
    for (dst, src) in padded.iter_mut().zip(key.iter()) {
        *dst = *src;
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(padded.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(padded.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// PBKDF2-HMAC-SHA256, 32-byte output (one block).
#[must_use]
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (ti, ui) in t.iter_mut().zip(u.iter()) {
            *ti ^= *ui;
        }
    }
    t
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
#[must_use]
pub fn b64_encode(data: &[u8]) -> String {
    fn sym(idx: u8) -> char {
        B64.get(idx as usize).copied().unwrap_or(b'A') as char
    }
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(sym(b0 >> 2));
        out.push(sym((b0 & 0x03) << 4 | b1 >> 4));
        out.push(if chunk.len() > 1 {
            sym((b1 & 0x0f) << 2 | b2 >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            sym(b2 & 0x3f)
        } else {
            '='
        });
    }
    out
}

/// Standard base64 decode (padding optional).
///
/// # Errors
/// Invalid symbol or impossible length.
pub fn b64_decode(text: &str) -> Result<Vec<u8>, ScramError> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in text.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = val(c).ok_or(ScramError::BadBase64)?;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Why a SCRAM exchange failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScramError {
    /// A mandatory attribute (`r`, `s`, `i`, `v`) was missing.
    MissingAttribute(&'static str),
    /// Base64 attribute could not be decoded.
    BadBase64,
    /// The server nonce does not extend the client nonce.
    ServerNonceMismatch,
    /// Iteration count missing/zero/not a number.
    BadIterations,
    /// Server provided an error (`e=` attribute).
    ServerError(String),
    /// The server signature did not verify.
    ServerSignatureMismatch,
}

impl std::fmt::Display for ScramError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingAttribute(a) => write!(f, "SCRAM attribute missing: {a}"),
            Self::BadBase64 => f.write_str("SCRAM attribute is not valid base64"),
            Self::ServerNonceMismatch => f.write_str("SCRAM server nonce mismatch"),
            Self::BadIterations => f.write_str("SCRAM iteration count invalid"),
            Self::ServerError(e) => write!(f, "SCRAM server error: {e}"),
            Self::ServerSignatureMismatch => f.write_str("SCRAM server signature mismatch"),
        }
    }
}

impl std::error::Error for ScramError {}

/// Client-side SCRAM-SHA-256 exchange.
#[derive(Debug)]
pub struct ScramClient {
    user: String,
    password: String,
    client_nonce: String,
    client_first_bare: String,
    auth_message: Option<String>,
    server_signature: Option<[u8; 32]>,
}

impl ScramClient {
    /// Starts an exchange. `user` is SASL-name escaped here; `nonce`
    /// must be fresh per connection (caller-supplied, no RNG dep).
    #[must_use]
    pub fn new(user: &str, password: &str, nonce: &str) -> Self {
        let escaped = user.replace('=', "=3D").replace(',', "=2C");
        Self {
            user: escaped,
            password: password.to_string(),
            client_nonce: nonce.to_string(),
            client_first_bare: String::new(),
            auth_message: None,
            server_signature: None,
        }
    }

    /// The client-first message (`n,,n=<user>,r=<nonce>`).
    #[must_use]
    pub fn client_first(&mut self) -> String {
        self.client_first_bare = format!("n={},r={}", self.user, self.client_nonce);
        format!("n,,{}", self.client_first_bare)
    }

    /// Consumes the server-first message and produces the client-final
    /// message (with proof).
    ///
    /// # Errors
    /// Missing/malformed attributes or a nonce that does not extend ours.
    pub fn receive_server_first(&mut self, server_first: &str) -> Result<String, ScramError> {
        let mut nonce = None;
        let mut salt = None;
        let mut iters = None;
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", v)) => nonce = Some(v),
                Some(("s", v)) => salt = Some(v),
                Some(("i", v)) => iters = Some(v),
                Some(("e", v)) => return Err(ScramError::ServerError(v.to_string())),
                _ => {}
            }
        }
        let server_nonce = nonce.ok_or(ScramError::MissingAttribute("r"))?;
        let salt = salt.ok_or(ScramError::MissingAttribute("s"))?;
        let iters: u32 = iters
            .ok_or(ScramError::MissingAttribute("i"))?
            .parse()
            .map_err(|_| ScramError::BadIterations)?;
        if iters == 0 {
            return Err(ScramError::BadIterations);
        }
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(ScramError::ServerNonceMismatch);
        }
        let salt = b64_decode(salt)?;

        let salted = pbkdf2_sha256(self.password.as_bytes(), &salt, iters);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);

        let without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, without_proof
        );
        let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(client_signature.iter())
            .map(|(k, s)| k ^ s)
            .collect();
        let server_key = hmac_sha256(&salted, b"Server Key");
        self.server_signature = Some(hmac_sha256(&server_key, auth_message.as_bytes()));
        self.auth_message = Some(auth_message);

        Ok(format!("{without_proof},p={}", b64_encode(&proof)))
    }

    /// Verifies the server-final message (`v=<signature>`).
    ///
    /// # Errors
    /// Error attribute, missing signature, or signature mismatch.
    pub fn verify_server_final(&self, server_final: &str) -> Result<(), ScramError> {
        for part in server_final.split(',') {
            match part.split_once('=') {
                Some(("e", v)) => return Err(ScramError::ServerError(v.to_string())),
                Some(("v", v)) => {
                    let got = b64_decode(v)?;
                    let expected = self.server_signature.ok_or(ScramError::MissingAttribute(
                        "server-first not received",
                    ))?;
                    if got.as_slice() == expected {
                        return Ok(());
                    }
                    return Err(ScramError::ServerSignatureMismatch);
                }
                _ => {}
            }
        }
        Err(ScramError::MissingAttribute("v"))
    }
}
