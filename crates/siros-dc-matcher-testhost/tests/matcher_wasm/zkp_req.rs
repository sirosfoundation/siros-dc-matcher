//! `zkp_req` requests, through the real binary.
//!
//! The rulebook's rules — the catalogue, the systems in code, the nym policy
//! — are the wallet core's, tested there. What these hold is the binary's
//! half: the request the engine reads, the metadata the wallet app parses,
//! the rows the entry shows.

use super::*;
use base64::Engine as _;

/// The data of a signed request the nym policy accepts: the query, the
/// parameters the shape requires, the encrypted response mode, and the
/// verifier's `zkp_req` formats (§1.2: the Verifier MUST send both lists).
fn signed_data(query: Value) -> Value {
    let payload = json!({
        "dcql_query": {"credentials": [query]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api.jwt",
        "client_id": "x509_san_dns:verifier.example",
        "expected_origins": ["verifier.example"],
        "client_metadata": {"vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
        }}},
    });
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let header = encode(b"{\"alg\":\"ES256\",\"typ\":\"oauth-authz-req+jwt\"}");
    let payload = encode(payload.to_string().as_bytes());
    // 64 bytes, the ES256 signature length; the picker checks the shape and
    // verifies nothing.
    let signature = encode(&[0u8; 64]);
    json!({"request": format!("{header}.{payload}.{signature}")})
}

fn nym_request(query: Value) -> Vec<u8> {
    json!({"requests": [{
        "protocol": "openid4vp-v1-signed",
        "data": signed_data(query),
    }]})
    .to_string()
    .into_bytes()
}

fn nym_query() -> Value {
    json!({"id": "nym", "format": "zkp_req",
    "meta": {"source_format": "mso_mdoc", "doctype_value": fixtures::NYM_AUTH_DOCTYPE},
    "_req": [
        {"fn_id": "pseudonym", "return": "n",
         "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
        {"fn_id": "age_check", "return": "a", "params": {"range": "18+"}}
    ]})
}

fn nym_db() -> CredentialDatabase {
    fixtures::nym_wallet(vec![fixtures::circuit(
        "longfellow-libzk-v1",
        "urn:circuits:longfellow:nym_auth:v1",
        None,
    )])
}

/// The real binary, end to end: a `zkp_req` match is one entry whose rows
/// describe the proof being asked for, not the credential's claims, and
/// every row says the request behind it is unverified.
#[test]
fn a_zkp_req_request_is_offered_with_rows_from_the_plan() {
    let captured = invoke(&nym_db(), nym_request(nym_query()));

    let entry = captured.entry("siros-0", 0).expect("zkp_req entry");
    assert_eq!(entry.credential_id, "nym-1");

    let meta = data(entry);
    assert_eq!(
        meta["claims"],
        json!([]),
        "a zkp_req match carries no claims"
    );
    // The system in code, its backend, the chosen option.
    assert_eq!(
        meta["zkp_req"]["system"],
        "urn:circuits:longfellow:nym_auth:v1"
    );
    assert_eq!(meta["zkp_req"]["backend"], "longfellow-libzk-v1");
    assert_eq!(
        meta["capabilities"][0]["system"],
        "urn:circuits:longfellow:nym_auth:v1"
    );

    let names: Vec<&str> = entry.fields.iter().map(|(n, _)| n.as_str()).collect();
    // The rulebook's wording (G9) sits behind the catalogue's `credential`
    // feature, which the picker does not link: the labels are wallet-core's
    // wordless fallback, the fn_id.
    assert_eq!(names, ["pseudonym", "age_check"], "one row per function");
    assert!(!names.contains(&"Birth date"), "no claim field: {names:?}");
    for (name, value) in &entry.fields {
        assert!(value.ends_with("(unverified request)"), "{name}: {value}");
    }
}

#[test]
fn a_non_zkp_req_match_has_no_zkp_req_metadata() {
    let captured = invoke(
        &wallet(None),
        request(
            "mso_mdoc",
            json!({"doctype_value": "org.iso.18013.5.1.mDL"}),
        ),
    );
    let entry = captured.entry("siros-0", 0).expect("entry");
    let meta = data(entry);
    assert!(meta["zkp_req"].is_null());
    assert_eq!(meta["capabilities"], json!([]));
}

/// The verifier's lists decide: the backend and the system the request
/// names are the ones the proof runs on (§1.2).
#[test]
fn the_verifiers_lists_decide_in_the_binary() {
    let request_of = |formats: serde_json::Value| {
        let payload = json!({
            "dcql_query": {"credentials": [nym_query()]},
            "nonce": "n",
            "response_type": "vp_token",
            "response_mode": "dc_api.jwt",
            "client_id": "x509_san_dns:verifier.example",
            "expected_origins": ["verifier.example"],
            "client_metadata": formats,
        });
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let header = encode(b"{\"alg\":\"ES256\",\"typ\":\"oauth-authz-req+jwt\"}");
        let encoded = encode(payload.to_string().as_bytes());
        let signature = encode(&[0u8; 64]);
        json!({"requests": [{
            "protocol": "openid4vp-v1-signed",
            "data": {"request": format!("{header}.{encoded}.{signature}")},
        }]})
        .to_string()
        .into_bytes()
    };
    let listed = json!({"vp_formats_supported": {"zkp_req": {
        "proof_backend_values": ["longfellow-libzk-v1"],
        "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
    }}});
    assert!(
        !invoke(&nym_db(), request_of(listed)).is_empty(),
        "the listed pair is offered"
    );
    let other_backend = json!({"vp_formats_supported": {"zkp_req": {
        "proof_backend_values": ["some-other-backend"],
        "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
    }}});
    assert!(
        invoke(&nym_db(), request_of(other_backend)).is_empty(),
        "a backend the system does not run on offers nothing"
    );
    let other_system = json!({"vp_formats_supported": {"zkp_req": {
        "proof_backend_values": ["longfellow-libzk-v1"],
        "system_id_values": ["urn:circuits:vega:nym_auth:v1"],
    }}});
    assert!(
        invoke(&nym_db(), request_of(other_system)).is_empty(),
        "a system the wallet holds no circuit for offers nothing"
    );
}

/// `claims` in any form is not `zkp_req`: the rulebook's request shape is
/// `_req` beside `meta`, and a query carrying `claims` refuses.
#[test]
fn a_zkp_req_request_with_object_claims_offers_nothing() {
    let query = json!({"id": "nym", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": fixtures::NYM_AUTH_DOCTYPE},
        "claims": {"_req": [{"fn_id": "age_check", "return": "a", "params": {"ge": "2008-10-10"}}]}});
    assert!(invoke(&nym_db(), nym_request(query)).is_empty());
}

#[test]
fn zkp_req_offers_nothing_without_a_system_or_with_an_invalid_query() {
    // No system registered: the wallet cannot produce the proof.
    let mut db = nym_db();
    db.profile.capabilities.clear();
    assert!(invoke(&db, nym_request(nym_query())).is_empty());

    let db = nym_db();
    // Ordinary claims on zkp_req: no fallback to claim matching, although
    // the wallet holds the claim.
    let mut with_claims = nym_query();
    with_claims["claims"] = json!([{"path": [fixtures::NYM_AUTH_DOCTYPE, "birth_date"]}]);
    assert!(invoke(&db, nym_request(with_claims)).is_empty());

    let mut invalid = nym_query();
    invalid["_req"] =
        json!([{"fn_id": "age_check", "return": "x", "params": {"ge": "2026-02-30"}}]);
    assert!(invoke(&db, nym_request(invalid)).is_empty());
}

/// The nym policy: an unsigned request refuses `zkp_req` — the rulebook's
/// rules, in the wallet core's code, applied by the real binary.
#[test]
fn an_unsigned_request_offers_no_zkp_req() {
    let data = json!({
        "dcql_query": {"credentials": [nym_query()]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
        "client_metadata": {"vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
        }}},
    });
    let request = json!({"requests": [{"protocol": "openid4vp-v1-unsigned", "data": data}]})
        .to_string()
        .into_bytes();
    assert!(invoke(&nym_db(), request).is_empty());
}

/// The circuit catalog's curves reach the binary: a mixed pair — a P-384
/// issuer with a P-256 device key — has no circuit among the systems in
/// code, so it is offered no proof.
#[test]
fn a_mixed_curve_pair_is_offered_no_proof() {
    let mut db = nym_db();
    db.credentials[0].issuer_alg = Some("-35".into());
    db.credentials[0].issuer_crv = Some("P-384".into());
    let captured = invoke(&db, nym_request(nym_query()));
    assert!(captured.sets.is_empty());
}

/// Nothing registered reads as P-256 for both keys — the TEMPORARY
/// transition default until both SDKs call `set_algorithms`
/// (siros-sdk-kotlin#474, siros-sdk-swift#330): the proof is offered.
#[test]
fn an_unregistered_credential_is_offered_the_p256_proof() {
    let mut db = nym_db();
    let credential = &mut db.credentials[0];
    credential.issuer_alg = None;
    credential.issuer_crv = None;
    credential.holder_algs.clear();
    credential.holder_crv = None;
    let captured = invoke(&db, nym_request(nym_query()));
    assert_eq!(captured.sets, vec![("siros-0".to_string(), 1)]);
}
