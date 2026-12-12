//! Golden-vector tests for the PostgreSQL v3 wire codec. Expected bytes
//! were generated from an independent implementation (Python hashlib /
//! struct), so a test failure means the codec diverged, not that the
//! test agreed with itself.

use sql_kit::backend::{next_message, parse_frontend_ready, AuthKind, BackendMessage, Field};
use sql_kit::{md5_password, simple_query, startup, terminate};

#[test]
fn startup_packet_matches_spec() {
    let raw = startup(&[("user", "wyatt")]);
    assert_eq!(
        raw,
        b"\x00\x00\x00\x14\x00\x03\x00\x00user\x00wyatt\x00\x00"
    );
}

#[test]
fn simple_query_and_terminate() {
    assert_eq!(simple_query("SELECT 1"), b"Q\x00\x00\x00\rSELECT 1\x00");
    assert_eq!(terminate(), b"X\x00\x00\x00\x04");
}

#[test]
fn md5_password_matches_independent_md5() {
    // md5(md5("secret" + "wyatt") + salt) prefixed with "md5", as the
    // 'p' message payload (independent reference: python hashlib).
    let raw = md5_password("wyatt", "secret", [1, 2, 3, 4]);
    let expected = b"p\x00\x00\x00\x28md5b6a29e4a46e0526954d793088535bbc8\x00";
    assert_eq!(raw, expected);
}

#[test]
fn parses_ready_and_auth_messages() {
    let (msg, consumed) = next_message(b"Z\x00\x00\x00\x05I")
        .expect("parse")
        .expect("complete");
    assert_eq!(msg, BackendMessage::ReadyForQuery(b'I'));
    assert_eq!(consumed, 6);
    assert!(parse_frontend_ready(b'I'));

    let (msg, _) = next_message(b"R\x00\x00\x00\x08\x00\x00\x00\x00")
        .expect("parse")
        .expect("complete");
    assert_eq!(msg, BackendMessage::Authentication(AuthKind::Ok));

    let (msg, _) = next_message(b"R\x00\x00\x00\x0c\x00\x00\x00\x05\x01\x02\x03\x04")
        .expect("parse")
        .expect("complete");
    assert_eq!(
        msg,
        BackendMessage::Authentication(AuthKind::Md5([1, 2, 3, 4]))
    );

    let (msg, _) = next_message(b"R\x00\x00\x00\x17\x00\x00\x00\nSCRAM-SHA-256\x00\x00")
        .expect("parse")
        .expect("complete");
    assert_eq!(
        msg,
        BackendMessage::Authentication(AuthKind::Sasl(vec!["SCRAM-SHA-256".to_string()]))
    );
}

#[test]
fn parses_row_description_and_data_row() {
    let rd = b"T\x00\x00\x00\x1b\x00\x01id\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00";
    let (msg, _) = next_message(rd).expect("parse").expect("complete");
    assert_eq!(
        msg,
        BackendMessage::RowDescription(vec![Field {
            name: "id".into(),
            table_oid: 0,
            column: 1,
            type_oid: 23,
            type_size: 4,
            type_mod: -1,
            format: 0,
        }])
    );

    let dr = b"D\x00\x00\x00\x0f\x00\x02\x00\x00\x00\x015\xff\xff\xff\xff";
    let (msg, _) = next_message(dr).expect("parse").expect("complete");
    assert_eq!(
        msg,
        BackendMessage::DataRow(vec![Some(b"5".to_vec()), None])
    );
}

#[test]
fn parses_command_complete_and_error() {
    let (msg, _) = next_message(b"C\x00\x00\x00\rSELECT 1\x00")
        .expect("parse")
        .expect("complete");
    assert_eq!(msg, BackendMessage::CommandComplete("SELECT 1".into()));

    let er = b"E\x00\x00\x000SERROR\x00C42P01\x00Mrelation \"t\" does not exist\x00\x00";
    let (msg, _) = next_message(er).expect("parse").expect("complete");
    assert_eq!(
        msg,
        BackendMessage::ErrorResponse(vec![
            ("S".to_string(), "ERROR".to_string()),
            ("C".to_string(), "42P01".to_string()),
            ("M".to_string(), "relation \"t\" does not exist".to_string()),
        ])
    );
}

#[test]
fn parses_backend_key_data() {
    let (msg, _) = next_message(b"K\x00\x00\x00\x0c\x00\x00\x04\xd2\x00\x00\x16.")
        .expect("parse")
        .expect("complete");
    assert_eq!(
        msg,
        BackendMessage::BackendKeyData {
            pid: 1234,
            secret: 5678
        }
    );
}

#[test]
fn incremental_byte_by_byte() {
    let full = b"K\x00\x00\x00\x0c\x00\x00\x04\xd2\x00\x00\x16.";
    for cut in 0..full.len() {
        assert_eq!(
            next_message(full.get(..cut).expect("cut")),
            Ok(None),
            "cut at {cut} must be incomplete"
        );
    }
    assert!(next_message(full).expect("parse").expect("complete").0.eq(
        &BackendMessage::BackendKeyData {
            pid: 1234,
            secret: 5678
        }
    ));
}

#[test]
fn rejects_bad_lengths() {
    // Declared length overruns the buffer: indistinguishable from a
    // partial message under the incremental contract, so it waits.
    assert_eq!(next_message(b"Z\x00\x00\x00\x63I"), Ok(None));
    // Length below the 4-byte self-inclusive minimum.
    assert!(next_message(b"Z\x00\x00\x00\x01").is_err());
    // Negative length.
    assert!(next_message(b"Z\xff\xff\xff\xff").is_err());
}

#[test]
fn unknown_message_passes_through() {
    let (msg, _) = next_message(b"W\x00\x00\x00\x06ab")
        .expect("parse")
        .expect("complete");
    assert_eq!(msg, BackendMessage::Other(b'W', b"ab".to_vec()));
}

#[test]
fn extended_query_builders_match_golden_vectors() {
    use sql_kit::{
        bind, close_portal, close_statement, describe_portal, describe_statement, execute, flush,
        parse, sync,
    };
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    // Golden strings from an independent python implementation.
    assert_eq!(
        hex(&parse("stmt1", "SELECT $1", &[23])),
        "500000001a73746d74310053454c45435420243100000100000017"
    );
    assert_eq!(
        hex(&bind("portal1", "stmt1", &[0], &[Some(b"42")], &[0])),
        "4200000022706f7274616c310073746d74310000010000000100000002343200010000"
    );
    assert_eq!(
        hex(&bind("", "", &[], &[None], &[])),
        "4200000010000000000001ffffffff0000"
    );
    assert_eq!(
        hex(&execute("portal1", 0)),
        "4500000010706f7274616c310000000000"
    );
    assert_eq!(
        hex(&describe_statement("stmt1")),
        "440000000b5373746d743100"
    );
    assert_eq!(
        hex(&describe_portal("portal1")),
        "440000000d50706f7274616c3100"
    );
    assert_eq!(hex(&sync()), "5300000004");
    assert_eq!(hex(&flush()), "4800000004");
    assert_eq!(hex(&close_statement("stmt1")), "430000000b5373746d743100");
    assert_eq!(
        hex(&close_portal("portal1")),
        "430000000d50706f7274616c3100"
    );
}
