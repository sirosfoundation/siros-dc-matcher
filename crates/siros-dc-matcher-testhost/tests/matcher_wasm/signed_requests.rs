//! Signed and multisigned requests, through the real binary.

use super::*;

// `request()` in main.rs sends the unsigned shape under the unsigned label. These
// send what a verifier actually sends for the two signed protocols: a JWS the
// matcher has to decode before it can see a query at all. Which shape is
// accepted follows the protocol id, so these cannot be reached by relabelling
// an inline request.

/// Unpadded base64url, so a test does not hand-encode its own payload.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..chunk.len() + 1 {
            let idx = ((n >> (18 - 6 * i)) & 0x3F) as usize;
            out.push(char::from(A[idx]));
        }
    }
    out
}

/// The authorization request object the signed protocols carry as a payload.
fn signed_request_object() -> String {
    json!({
        "client_id": "x509_san_dns:verifier.example",
        "response_mode": "dc_api.jwt",
        "response_type": "vp_token",
        "nonce": "n-0S6_WzA2Mj",
        "expected_origins": ["https://verifier.example.org"],
        "dcql_query": {"credentials": [{
            "id": "q1",
            "format": "mso_mdoc",
            "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
            "claims": [{"path": ["org.iso.18013.5.1", "age_over_18"]}]
        }]},
        "client_metadata": {"jwks": {"keys": []}}
    })
    .to_string()
}

fn envelope(protocol: &str, data: Value) -> Vec<u8> {
    json!({"requests": [{"protocol": protocol, "data": data}]})
        .to_string()
        .into_bytes()
}

/// A signed request produces a picker entry, which it never did before: the
/// binary read only `data.dcql_query`, so a verifier offering just this
/// protocol got nothing and no way to find out why.
#[test]
fn a_signed_request_produces_an_entry() {
    let jws = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256","typ":"oauth-authz-req+jwt"}"#),
        b64(signed_request_object().as_bytes()),
        // 64 bytes, the ES256 signature length: the picker checks the shape
        // and verifies nothing.
        b64(&[0u8; 64])
    );

    let captured = invoke(
        &wallet(None),
        envelope("openid4vp-v1-signed", json!({"request": jws})),
    );

    assert_eq!(captured.sets, vec![("siros-0".to_string(), 1)]);
    let entry = captured.entry("siros-0", 0).expect("one entry");
    assert_eq!(entry.credential_id, "mdl-1");
    assert!(
        !entry.icon.is_empty(),
        "the host silently drops an entry whose icon is null"
    );
}

/// The multisigned shape reaches the same place by a different member: the
/// signers' protected headers name the client (the payload carries no
/// `client_id` — a multisigned request that does is refused), and the
/// first signature that qualifies signs it.
#[test]
fn a_multisigned_request_produces_an_entry() {
    let mut payload = serde_json::from_str::<Value>(&signed_request_object()).expect("json");
    payload
        .as_object_mut()
        .expect("the payload is an object")
        .remove("client_id");
    let data = json!({"request": {
        "payload": b64(payload.to_string().as_bytes()),
        "signatures": [{
            "protected": b64(json!({
                "alg": "ES256",
                "typ": "oauth-authz-req+jwt",
                "client_id": "x509_san_dns:verifier.example",
            }).to_string().as_bytes()),
            "signature": b64(&[0u8; 64])
        }]
    }});

    let captured = invoke(&wallet(None), envelope("openid4vp-v1-multisigned", data));
    assert_eq!(captured.sets, vec![("siros-0".to_string(), 1)]);
    assert_eq!(
        captured
            .entry("siros-0", 0)
            .expect("one entry")
            .credential_id,
        "mdl-1"
    );
}

/// A truncated JWS emits nothing and, more importantly, does not trap: a
/// trapped matcher shows the user exactly what "no matching credential" shows.
#[test]
fn a_truncated_signed_request_emits_nothing_without_trapping() {
    let captured = invoke(
        &wallet(None),
        envelope(
            "openid4vp-v1-signed",
            json!({"request": "aGVhZGVy.dHJ1bmM"}),
        ),
    );
    assert!(captured.sets.is_empty());
}

/// Protocol negotiation, end to end through the binary: the verifier offers a
/// signed request this build cannot read and an unsigned one it can, and the
/// second is answered.
#[test]
fn the_binary_falls_through_to_a_protocol_it_can_read() {
    let unsigned: Value = serde_json::from_str(&signed_request_object()).expect("json");
    let request = json!({"requests": [
        {"protocol": "openid4vp-v1-signed", "data": {"request": "@@@not-a-jws@@@"}},
        {"protocol": "openid4vp-v1-unsigned", "data": unsigned}
    ]})
    .to_string()
    .into_bytes();

    let captured = invoke(&wallet(None), request);
    assert_eq!(
        captured.sets,
        vec![("siros-0".to_string(), 1)],
        "the unsigned entry should have been answered"
    );
}

/// A compact JWS under the header `alg`, with a signature of
/// `signature_len` bytes, over `payload`.
fn jws(alg: &str, signature_len: usize, payload: &str) -> String {
    format!(
        "{}.{}.{}",
        b64(json!({"alg": alg, "typ": "oauth-authz-req+jwt"})
            .to_string()
            .as_bytes()),
        b64(payload.as_bytes()),
        b64(&vec![0u8; signature_len])
    )
}

/// An ES384 Request Object produces an entry: its signature is the 96 bytes
/// of a P-384 `r ‖ s`.
#[test]
fn an_es384_signed_request_produces_an_entry() {
    let request = jws("ES384", 96, &signed_request_object());
    let captured = invoke(
        &wallet(None),
        envelope("openid4vp-v1-signed", json!({"request": request})),
    );
    assert_eq!(captured.sets, vec![("siros-0".to_string(), 1)]);
}

/// An `alg` the wallet core refuses — or an ES384 header over a 64-byte
/// signature — emits nothing and does not trap.
#[test]
fn a_refused_algorithm_emits_nothing_without_trapping() {
    for (alg, len) in [
        ("ES384", 64),
        ("ES512", 132),
        ("Ed25519", 64),
        ("ML-DSA-44", 2420),
    ] {
        let request = jws(alg, len, &signed_request_object());
        let captured = invoke(
            &wallet(None),
            envelope("openid4vp-v1-signed", json!({"request": request})),
        );
        assert!(captured.sets.is_empty(), "{alg} / {len}");
    }
}

/// The verifier's `issuerauth_alg_values` reach the binary's decision: the
/// credential is offered for a list holding its algorithm and refused for
/// one that does not (OpenID4VP 1.0, B.2.2).
#[test]
fn the_verifiers_algorithm_lists_decide_in_the_binary() {
    let mut db = wallet(None);
    db.credentials[0].issuer_alg = Some("-35".into());
    db.credentials[0].issuer_crv = Some("P-384".into());
    db.credentials[0].holder_algs = vec!["-7".into()];
    db.credentials[0].holder_crv = Some("P-256".into());
    let with_list = |listed: Value| {
        let mut object: Value = serde_json::from_str(&signed_request_object()).expect("json");
        object["client_metadata"]["vp_formats_supported"] =
            json!({"mso_mdoc": {"issuerauth_alg_values": listed}});
        let request = jws("ES384", 96, &object.to_string());
        envelope("openid4vp-v1-signed", json!({"request": request}))
    };
    let offered = invoke(&db, with_list(json!([-51])));
    assert_eq!(offered.sets, vec![("siros-0".to_string(), 1)]);
    let refused = invoke(&db, with_list(json!([-9])));
    assert!(refused.sets.is_empty());
}
