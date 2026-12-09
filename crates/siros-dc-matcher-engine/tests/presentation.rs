//! The engine, through the decision: what the wallet core's matching gives
//! the registered blob.
//!
//! The matching semantics themselves — the format table, the claims
//! selection, the offers, the `zkp_req` rulebook — are the wallet core's,
//! tested there against the specification and the engine vectors. What
//! these tests hold is the seams this repository owns: the projection from
//! the blob's credentials, the registration's proof systems and date, the
//! request the engine reads, and the decision model both shells render.

use serde_json::{json, Value};
use siros_dc_matcher_core::db::CredentialDatabase;
use siros_dc_matcher_core::fixtures::{circuit, longfellow, nym_wallet, wallet, NYM_AUTH_DOCTYPE};
use siros_dc_matcher_engine::{decide_dc_api, Read};

/// A DC API request whose only entry is an unsigned one.
fn unsigned(data: Value) -> Vec<u8> {
    json!({"requests": [{"protocol": "openid4vp-v1-unsigned", "data": data}]})
        .to_string()
        .into()
}

/// The data of an unsigned request: a query, and the parameters the request
/// shape requires.
fn unsigned_data(query: Value) -> Value {
    json!({
        "dcql_query": {"credentials": [query]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
    })
}

fn mdl(claims: Value) -> Value {
    json!({
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": claims,
    })
}

fn nym_query() -> Value {
    json!({
        "id": "nym",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": NYM_AUTH_DOCTYPE},
        "_req": [
            {"fn_id": "age_check", "return": "a", "params": {"range": "18+"}},
            {"fn_id": "pseudonym", "return": "n", "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
        ],
    })
}

/// The data of a signed request: a compact JWS whose payload carries the
/// query, the nonce, and the encrypted response mode the nym policy
/// requires. The signature is 64 arbitrary bytes — an ES256 `r ‖ s` in
/// shape, which is all the picker checks: the credential picker applies the
/// JWS rules and verifies none (P2), and intake verifies at selection.
fn signed_data(query: Value) -> Value {
    let payload = json!({
        "dcql_query": {"credentials": [query]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api.jwt",
        "client_id": "x509_san_dns:verifier.example",
        "expected_origins": ["verifier.example"],
        // The verifier's `zkp_req` formats: which proof backends and
        // systems it accepts (`zkp_req.md` §1.2 — the Verifier MUST send
        // both). A `zkp_req` query without them refuses.
        "client_metadata": {"vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"]
        }}},
    });
    let header = unpadded(b"{\"alg\":\"ES256\",\"typ\":\"oauth-authz-req+jwt\"}");
    let payload = unpadded(payload.to_string().as_bytes());
    // 64 bytes, the length an ES256 signature must have; the bytes are
    // never verified here.
    let signature = unpadded(&[0u8; 64]);
    json!({"request": format!("{header}.{payload}.{signature}")})
}

/// Unpadded base64url, the compact JWS segment encoding.
fn unpadded(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A `zkp_req` request the nym policy accepts: a signed protocol, an
/// encrypted response mode.
fn signed(query: Value) -> Vec<u8> {
    json!({"requests": [{"protocol": "openid4vp-v1-signed", "data": signed_data(query)}]})
        .to_string()
        .into()
}

/// The golden v1 blob: written before the switch — no registration date, no
/// wallet-state ids. The version-skew case.
fn golden_v1_blob() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../siros-dc-matcher-core/tests/golden/credential_database_v1.cbor"
    ))
    .expect("the version-1 golden vector")
}

fn decided(blob: &[u8], request: &[u8]) -> siros_dc_matcher_engine::Decision {
    let db = CredentialDatabase::from_cbor(blob).expect("the blob decodes");
    match decide_dc_api(&db, request) {
        Read::Decided(decision) => decision,
        other => panic!("expected a decision, got {other:?}"),
    }
}

/// The query a credential answers, the claims it will disclose, the entry
/// metadata the wallet app reads, and the pick the wallet resolves — one
/// path through, on the fixture wallet.
#[test]
fn a_simple_mdl_query_matches() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let request = unsigned(unsigned_data(mdl(
        json!([{"path": ["org.iso.18013.5.1", "family_name"]}]),
    )));
    let decision = decided(&blob, &request);

    assert_eq!(decision.protocol, "openid4vp-v1-unsigned");
    assert!(!decision.signed);
    assert!(decision.declined.is_none(), "{:?}", decision.declined);
    assert_eq!(decision.offers.len(), 1);
    let offer = &decision.offers[0];
    assert_eq!(offer.members.len(), 1);
    let member = &offer.members[0];
    assert_eq!(member.query_id, "mdl");
    assert_eq!(member.credential_id, "mdl-1");
    assert_eq!(
        member.rows,
        vec![("Family name".to_owned(), "Johansson".to_owned())],
        "only the requested claim is disclosed"
    );
    // The pick names the wallet-state id the fixture registered (K3).
    assert_eq!(
        member.pick,
        json!({"offer": 0, "query": "mdl", "credential": "7"}),
        "the pick is the wallet core's payload, naming the registered id"
    );
    // The entry metadata keeps the contract the wallet app reads.
    let data = &member.data;
    assert_eq!(data["matcher"], "siros-dc-matcher");
    assert_eq!(data["query_id"], "mdl");
    assert_eq!(data["credential_id"], "mdl-1");
    assert_eq!(
        data["claims"],
        json!([["org.iso.18013.5.1", "family_name"]])
    );
    assert!(data["zkp_req"].is_null());
}

/// §6.4: a query no held credential answers offers nothing at all, not the
/// half that matched.
#[test]
fn an_unanswerable_query_offers_nothing() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let request = unsigned(unsigned_data(mdl(
        json!([{"path": ["org.iso.18013.5.1", "age_over_99"]}]),
    )));
    let decision = decided(&blob, &request);
    assert!(decision.offers.is_empty());
    let declined = decision.declined.as_ref().expect("a reason");
    assert!(!declined.code.is_empty());
}

/// The retired `mso_mdoc_zk` format matches nothing: the mdoc ZK path
/// retired with the switch (wallet-core architecture §7), and offering a
/// credential for it would offer a proof nothing produces any more.
#[test]
fn the_retired_mso_mdoc_zk_matches_nothing() {
    let blob = wallet(vec![longfellow(None)]).to_cbor().expect("encoding");
    let query = json!({
        "id": "mdl",
        "format": "mso_mdoc_zk",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL", "zk_system_type": "longfellow-libzk-v1"},
        "claims": [{"path": ["org.iso.18013.5.1", "age_over_18"]}],
    });
    let request = unsigned(unsigned_data(query));
    let decision = decided(&blob, &request);
    assert!(decision.offers.is_empty(), "the retired format is offered");
}

/// A `zkp_req` query matches the registered system, discloses nothing, and
/// its rows describe the proof being asked for.
#[test]
fn a_zkp_req_query_matches_the_registered_system() {
    let blob = nym_wallet(vec![circuit("longfellow-libzk-v1", "urn:circuit:1", None)])
        .to_cbor()
        .expect("encoding");
    let request = signed(nym_query());
    let decision = decided(&blob, &request);

    assert!(decision.declined.is_none(), "{:?}", decision.declined);
    assert_eq!(decision.offers.len(), 1);
    let member = &decision.offers[0].members[0];
    assert_eq!(member.query_id, "nym");
    assert_eq!(member.credential_id, "nym-1");
    // A zkp_req match discloses nothing.
    let data = &member.data;
    assert_eq!(data["claims"], json!([]));
    let zkp = &data["zkp_req"];
    assert_eq!(zkp["system"], "urn:circuits:longfellow:nym_auth:v1");
    assert_eq!(zkp["backend"], "longfellow-libzk-v1");
    // The rows are the proof statements, marked unverified: the request
    // describing itself. The rulebook's wording (G9) sits behind the
    // catalogue's `credential` feature, which the picker does not link, so
    // the labels are wallet-core's wordless fallback: the fn_id.
    let labels: Vec<&str> = member.rows.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(labels, ["age_check", "pseudonym"]);
    assert!(member
        .rows
        .iter()
        .all(|(_, value)| value == "(unverified request)"));
}

/// No system registered, no match: a wallet that cannot prove offers
/// nothing, which is the correct outcome.
#[test]
fn a_zkp_req_query_without_a_registered_system_offers_nothing() {
    let blob = nym_wallet(Vec::new()).to_cbor().expect("encoding");
    let request = signed(nym_query());
    let decision = decided(&blob, &request);
    assert!(decision.offers.is_empty());
}

/// A blob written before the switch carries no registration date, and the
/// age bounds of a proof need one: fail closed, never a proof the wallet
/// may not be able to make.
#[test]
fn a_blob_without_a_registration_date_offers_no_zkp_req() {
    let request = signed(nym_query());
    let decision = decided(&golden_v1_blob(), &request);
    assert!(
        decision.offers.is_empty(),
        "a blob with no date must not offer a proof"
    );
}

/// The nym policy: an unsigned request, or one without the encrypted
/// response mode, refuses `zkp_req` — the rulebook's rules, in the wallet
/// core's code.
#[test]
fn a_zkp_req_query_of_a_request_the_policy_refuses_offers_nothing() {
    let blob = nym_wallet(vec![circuit("longfellow-libzk-v1", "urn:circuit:1", None)])
        .to_cbor()
        .expect("encoding");
    // Unsigned: the policy's first rule is the signature.
    let request = unsigned(unsigned_data(nym_query()));
    let decision = decided(&blob, &request);
    assert!(decision.offers.is_empty(), "an unsigned request is offered");
}

/// The verifier's purposes ride with the offer: §6.2, in display form and
/// joined for the disclaimer.
#[test]
fn the_purposes_of_the_credential_sets_ride_with_the_offer() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let query = json!({
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
    });
    let data = json!({
        "dcql_query": {
            "credentials": [query],
            "credential_sets": [
                {"options": [["mdl"]], "purpose": "Because we say so", "required": true},
            ],
        },
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
    });
    let decision = decided(&blob, &unsigned(data));
    assert_eq!(decision.offers.len(), 1);
    assert_eq!(
        decision.offers[0].purposes,
        vec!["Because we say so".to_owned()]
    );
    assert_eq!(
        decision.offers[0].purpose_line,
        Some("Because we say so".to_owned())
    );
}

/// Two queries, one offer: the credentials are presented together, as a
/// unit — and the set id groups them. (The query ids differ: §6.1 makes
/// them unique.)
#[test]
fn two_queries_offer_one_set_of_two_members() {
    let mut db = wallet(Vec::new());
    db.credentials.push(siros_dc_matcher_core::db::Credential {
        id: "photo-1".into(),
        credential_id: Some(8),
        instance_id: Some(8),
        format: "mso_mdoc".into(),
        doctype: Some("org.iso.18013.5.1.mDL".into()),
        vct: None,
        title: "Driving Licence".into(),
        subtitle: "Transportstyrelsen".into(),
        icon: None,
        claims: vec![],
        ..Default::default()
    });
    let blob = db.to_cbor().expect("encoding");
    let mut first = mdl(json!([{"path": ["org.iso.18013.5.1", "family_name"]}]));
    first["id"] = json!("first");
    let mut second = mdl(json!([{"path": ["org.iso.18013.5.1", "age_over_18"]}]));
    second["id"] = json!("second");
    let data = json!({
        "dcql_query": {"credentials": [first, second]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
    });
    let decision = decided(&blob, &unsigned(data));
    assert_eq!(decision.offers.len(), 1);
    assert_eq!(decision.offers[0].members.len(), 2);
    let ids: Vec<&str> = decision.offers[0]
        .members
        .iter()
        .map(|m| m.credential_id.as_str())
        .collect();
    assert_eq!(ids, ["mdl-1", "mdl-1"]);
}

/// The `meta` the wallet needs at presentation rides with the candidate —
/// carried, not matched, `ppid_context` above all.
#[test]
fn the_meta_the_wallet_needs_is_carried() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let query = json!({
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {
            "doctype_value": "org.iso.18013.5.1.mDL",
            "ppid_context": "https://verifier.example/context",
        },
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
    });
    let decision = decided(&blob, &unsigned(unsigned_data(query)));
    let candidate = &decision.queries[0].candidates[0];
    assert_eq!(
        candidate.meta.get("ppid_context"),
        Some(&"https://verifier.example/context".to_owned())
    );
    assert_eq!(
        candidate.meta.get("doctype_value"),
        Some(&"org.iso.18013.5.1.mDL".to_owned())
    );
}

/// The version-1 golden blob — the registration that predates the switch —
/// still matches the claims it always did: version skew degrades the
/// `zkp_req` date and the pick ids, never the plain matching.
#[test]
fn a_version_one_blob_still_matches_claims() {
    let request = unsigned(unsigned_data(mdl(
        json!([{"path": ["org.iso.18013.5.1", "family_name"]}]),
    )));
    let decision = decided(&golden_v1_blob(), &request);
    assert!(decision.declined.is_none(), "{:?}", decision.declined);
    assert_eq!(decision.offers.len(), 1);
    assert_eq!(
        decision.offers[0].members[0].credential_id,
        "urn:siros:credential:1"
    );
}

/// The negotiation error: no entry named a protocol the engine reads, and
/// the offered list is what the caller needs.
#[test]
fn an_unregistered_protocol_is_unsupported() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let request: Vec<u8> = json!({"requests": [{"protocol": "urn:example:x", "data": {}}]})
        .to_string()
        .into();
    let db = CredentialDatabase::from_cbor(&blob).expect("decoding");
    match decide_dc_api(&db, &request) {
        Read::Unsupported(offered) => assert_eq!(offered, vec!["urn:example:x".to_owned()]),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// A registered protocol whose data would not read is a request error, not a
/// negotiation one — or a caller debugging a malformed signed request is
/// sent to look at its protocol list.
#[test]
fn a_registered_protocol_that_will_not_read_is_unreadable() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    // The unsigned shape without its nonce: the request's shape rule, which
    // the engine enforces.
    let request = unsigned(json!({"dcql_query": {"credentials": [mdl(json!([]))]}}));
    let db = CredentialDatabase::from_cbor(&blob).expect("decoding");
    match decide_dc_api(&db, &request) {
        Read::Unreadable(reason) => assert!(!reason.is_empty()),
        other => panic!("expected Unreadable, got {other:?}"),
    }
}

/// The per-query view is complete and uncapped, independent of the offers.
#[test]
fn the_per_query_view_is_complete() {
    let blob = wallet(Vec::new()).to_cbor().expect("encoding");
    let request = unsigned(unsigned_data(mdl(
        json!([{"path": ["org.iso.18013.5.1", "family_name"]}]),
    )));
    let decision = decided(&blob, &request);
    assert_eq!(decision.queries.len(), 1);
    assert_eq!(decision.queries[0].id, "mdl");
    assert_eq!(decision.queries[0].candidates.len(), 1);
    assert_eq!(decision.queries[0].candidates[0].credential_id, "mdl-1");
}
