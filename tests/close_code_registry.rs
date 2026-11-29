//! Close codes against the IANA "WebSocket Close Code Number" registry and RFC 6455 Section 7.4.
//!
//! The table below is the registry's 1000-2999 range as published, with the RFC 6455
//! Section 7.4.1 rule for each code: whether an endpoint may put it in a close frame. Every
//! `u16` is then checked against the crate on both sides (receive: `validate_close_code`,
//! send: `CloseCode::is_sendable`), so a code the registry allows and the crate refuses, or the
//! other way round, fails by number.

use alice_websocket::close_code::{validate_close_code, CloseCode};

/// (code, registry name, may appear in a close frame)
const REGISTRY: &[(u16, &str, bool)] = &[
    (1000, "Normal Closure", true),
    (1001, "Going Away", true),
    (1002, "Protocol error", true),
    (1003, "Unsupported Data", true),
    (1004, "Reserved", false),
    (1005, "No Status Rcvd", false),
    (1006, "Abnormal Closure", false),
    (1007, "Invalid frame payload data", true),
    (1008, "Policy Violation", true),
    (1009, "Message Too Big", true),
    (1010, "Mandatory Ext.", true),
    (1011, "Internal Error", true),
    (1012, "Service Restart", true),
    (1013, "Try Again Later", true),
    (1014, "Bad Gateway", true),
    (1015, "TLS handshake", false),
];

/// RFC 6455 Section 7.4.2: 0-999 unused, 1000-2999 protocol (only registered codes are
/// meaningful), 3000-3999 registered libraries, 4000-4999 private use, above 4999 undefined.
fn expected(code: u16) -> bool {
    if let Some(&(_, _, frame)) = REGISTRY.iter().find(|(c, _, _)| *c == code) {
        return frame;
    }
    (3000..=4999).contains(&code)
}

#[test]
fn every_code_matches_the_registry_on_receive_and_send() {
    let mut wrong = Vec::new();
    let mut accepted = 0u32;
    for code in 0..=u16::MAX {
        let want = expected(code);
        let receive = validate_close_code(code).is_ok();
        let send = CloseCode::from_u16(code).is_sendable();
        if receive != want || send != want {
            wrong.push((code, want, receive, send));
        }
        accepted += u32::from(want);
    }
    // 12 registry codes + 2000 in 3000-4999: the oracle itself accepts something.
    assert_eq!(accepted, 12 + 2000);
    assert!(
        wrong.is_empty(),
        "(code, registry, receive, send): {wrong:?}"
    );
}

#[test]
fn the_codes_registered_after_rfc_6455_are_read_from_a_close_payload() {
    for (code, name, _) in REGISTRY
        .iter()
        .filter(|(c, _, _)| (1012..=1014).contains(c))
    {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(b"later");
        let parsed = alice_websocket::close_payload::ClosePayload::parse(&payload)
            .unwrap_or_else(|e| panic!("{code} {name}: {e:?}"))
            .unwrap_or_else(|| panic!("{code} {name}: no payload"));
        assert_eq!(parsed.code.to_u16(), *code, "{name}");
    }
}
