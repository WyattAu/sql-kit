//! SCRAM-SHA-256 tests: primitive vectors (FIPS/RFC 4231, independently
//! computed PBKDF2) and the full RFC 7677 exchange, whose expected
//! strings come from an independent Python implementation.

use sql_kit::scram::{
    b64_decode, b64_encode, hmac_sha256, pbkdf2_sha256, sha256, ScramClient, ScramError,
};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for b in bytes {
        write!(s, "{b:02x}").expect("hex write");
    }
    s
}

#[test]
fn sha256_fips_vectors() {
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn hmac_rfc4231_case2() {
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn pbkdf2_sha256_vectors() {
    // RFC 7914-style: password "password", salt "salt".
    assert_eq!(
        hex(&pbkdf2_sha256(b"password", b"salt", 1)),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert_eq!(
        hex(&pbkdf2_sha256(b"password", b"salt", 4096)),
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );
}

#[test]
fn base64_roundtrip() {
    for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        let encoded = b64_encode(sample);
        assert_eq!(b64_decode(&encoded).expect("decode"), sample, "{encoded}");
    }
    assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
}

#[test]
fn rfc7677_full_exchange() {
    let mut client = ScramClient::new("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
    assert_eq!(client.client_first(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");

    let server_first =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    let client_final = client
        .receive_server_first(server_first)
        .expect("server-first");
    assert_eq!(
        client_final,
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    );
    assert_eq!(
        client.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
        Ok(())
    );
}

#[test]
fn rejects_tampered_server_final() {
    let mut client = ScramClient::new("user", "pencil", "nonce");
    let _ = client
        .receive_server_first("r=nonceXYZ,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
        .expect("server-first");
    assert_eq!(
        client.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
        Err(ScramError::ServerSignatureMismatch)
    );
}

#[test]
fn rejects_nonce_that_does_not_extend_ours() {
    let mut client = ScramClient::new("user", "pencil", "abc");
    assert_eq!(
        client.receive_server_first("r=zzz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"),
        Err(ScramError::ServerNonceMismatch)
    );
}

#[test]
fn rejects_missing_and_bad_attributes() {
    let mut client = ScramClient::new("user", "pencil", "abc");
    assert_eq!(
        client.receive_server_first("r=abcXYZ,i=4096"),
        Err(ScramError::MissingAttribute("s"))
    );
    let mut client = ScramClient::new("user", "pencil", "abc");
    assert_eq!(
        client.receive_server_first("r=abcXYZ,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0"),
        Err(ScramError::BadIterations)
    );
    let mut client = ScramClient::new("user", "pencil", "abc");
    assert_eq!(
        client.receive_server_first("r=abcXYZ,s=!!!,i=4096"),
        Err(ScramError::BadBase64)
    );
}
