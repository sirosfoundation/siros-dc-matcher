//! The FFI surface over the engine.
//!
//! The matching semantics are the wallet core's, tested in the engine's own
//! suite; what these tests hold is the boundary: the records the SDKs read,
//! the errors they catch, the caps and exactness of the counts that cross,
//! and the builder that builds the blob.

use serde_json::json;
use siros_dc_matcher_core::db::{Claim, Credential, CredentialDatabase, MatchProfile};
use siros_dc_matcher_core::fixtures;
use siros_dc_matcher_ffi::matching::{match_dc_api_request, match_dcql, zkp_req_plan, MatchError};
use siros_dc_matcher_ffi::{
    BlobError, FfiAlgorithms, FfiCapability, FfiClaimValue, FfiCredential, FfiDisclosure,
    SirosBlobBuilder,
};

const MDL: &str = "org.iso.18013.5.1.mDL";
const NYM: &str = "eu.europa.ec.eudi.nym_auth.1";

/// A wallet's blob: one mDL, no proof systems.
fn blob() -> Vec<u8> {
    fixtures::wallet(Vec::new()).to_cbor().expect("encoding")
}

/// A bare DCQL query asking the mDL for `claims`.
fn dcql(claims: serde_json::Value) -> String {
    json!({
        "credentials": [{
            "id": "mdl", "format": "mso_mdoc",
            "meta": {"doctype_value": MDL},
            "claims": claims,
        }]
    })
    .to_string()
}

fn age_claim() -> serde_json::Value {
    json!([{"path": ["org.iso.18013.5.1", "age_over_18"]}])
}

#[test]
fn a_credential_missing_a_requested_claim_is_not_offered() {
    let out = match_dcql(blob(), dcql(age_claim())).expect("matched");
    assert!(out.satisfiable, "the fixture wallet holds age_over_18");
    let out = match_dcql(
        blob(),
        dcql(json!([{"path": ["org.iso.18013.5.1", "age_over_99"]}])),
    )
    .expect("matched");
    assert!(!out.satisfiable, "it does not hold age_over_99");
    assert!(out.combinations.is_empty());
}

#[test]
fn only_the_requested_claims_come_back() {
    let out = match_dcql(
        blob(),
        dcql(json!([{"path": ["org.iso.18013.5.1", "family_name"]}])),
    )
    .expect("matched");
    assert_eq!(out.combinations.len(), 1);
    assert_eq!(
        out.combinations[0].members[0].claims,
        vec![vec![
            "org.iso.18013.5.1".to_owned(),
            "family_name".to_owned()
        ]],
        "the other held claim stays private"
    );
}

#[test]
fn the_retired_zk_format_is_not_offered() {
    let query = json!({
        "credentials": [{
            "id": "mdl", "format": "mso_mdoc_zk",
            "meta": {"doctype_value": MDL, "zk_system_type": "longfellow-libzk-v1"},
            "claims": age_claim(),
        }]
    })
    .to_string();
    let db = fixtures::wallet(vec![fixtures::longfellow(None)]);
    let out = match_dcql(db.to_cbor().expect("encoding"), query).expect("matched");
    assert!(!out.satisfiable, "the mdoc ZK path retired with the switch");
}

#[test]
fn ppid_context_is_carried_through() {
    let query = json!({
        "credentials": [{
            "id": "mdl", "format": "mso_mdoc",
            "meta": {"doctype_value": MDL, "ppid_context": "https://verifier.example/c"},
            "claims": age_claim(),
        }]
    })
    .to_string();
    let out = match_dcql(blob(), query).expect("matched");
    assert_eq!(
        out.matches[0].credentials[0].meta.get("ppid_context"),
        Some(&"https://verifier.example/c".to_owned()),
        "carried, not matched"
    );
}

/// The envelope: the first entry that names a readable protocol wins, and a
/// later one is used when an earlier one is not.
#[test]
fn the_envelope_selects_a_supported_protocol() {
    let dc_api = |data: serde_json::Value| {
        json!({"requests": [
            {"protocol": "urn:example:x", "data": {}},
            {"protocol": "openid4vp-v1-unsigned", "data": data},
        ]})
        .to_string()
    };
    let data = json!({
        "dcql_query": {"credentials": [{
            "id": "mdl", "format": "mso_mdoc", "meta": {"doctype_value": MDL},
            "claims": age_claim(),
        }]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
    });
    let out = match_dc_api_request(blob(), dc_api(data)).expect("matched");
    assert!(out.satisfiable);
}

#[test]
fn a_malformed_request_under_a_supported_protocol_is_a_request_error() {
    // The unsigned shape without its nonce: the request's shape rule.
    let request = json!({"requests": [
        {"protocol": "openid4vp-v1-unsigned",
         "data": {"dcql_query": {"credentials": [{"id": "q", "format": "mso_mdoc"}]}}},
    ]})
    .to_string();
    match match_dc_api_request(blob(), request) {
        Err(MatchError::Request { .. }) => {}
        other => panic!("expected a request error, got {other:?}"),
    }
}

#[test]
fn an_unspeakable_protocol_is_its_own_error() {
    let request = json!({"requests": [{"protocol": "urn:example:x", "data": {}}]}).to_string();
    match match_dc_api_request(blob(), request) {
        Err(MatchError::UnsupportedProtocol { offered }) => {
            assert_eq!(offered, vec!["urn:example:x".to_owned()]);
        }
        other => panic!("expected UnsupportedProtocol, got {other:?}"),
    }
}

#[test]
fn malformed_input_is_an_error_not_a_panic() {
    for request in [
        String::new(),
        "not json".to_owned(),
        json!({"requests": "nope"}).to_string(),
    ] {
        assert!(matches!(
            match_dc_api_request(blob(), request),
            Err(MatchError::Request { .. } | MatchError::UnsupportedProtocol { .. })
        ));
    }
    assert!(matches!(
        match_dc_api_request(vec![0x00, 0x01], "{}".to_owned()),
        Err(MatchError::Blob { .. })
    ));
}

/// Two queries, forty credentials each: sixteen hundred combinations against
/// the offer cap. Within the resource budget, the per-query view is complete;
/// the union of the capped combinations is genuinely short of it — which is
/// the whole reason `matches` exists.
#[test]
fn per_query_candidates_are_complete_when_combinations_are_capped() {
    let mut db = fixtures::wallet(Vec::new());
    let template = db.credentials[0].clone();
    for i in 2..=40 {
        let mut extra = template.clone();
        extra.id = format!("mdl-{i}");
        // Distinct wallet-state ids: the matching keeps one instance per
        // batch (C5), and clones sharing an id are one batch — one entry.
        // Offset past the template's own id, which is 7.
        let id = u64::try_from(i + 100).expect("a small number");
        extra.credential_id = Some(id);
        extra.instance_id = Some(id);
        db.credentials.push(extra);
    }
    let out = match_dcql(db.to_cbor().expect("encoding"), json!({
        "credentials": [
            {"id": "a", "format": "mso_mdoc", "meta": {"doctype_value": MDL}, "claims": age_claim()},
            {"id": "b", "format": "mso_mdoc", "meta": {"doctype_value": MDL}, "claims": age_claim()},
        ]
    })
    .to_string())
    .expect("matched");
    assert!(out.dropped > 0, "this fixture is meant to exceed the cap");
    for query_id in ["a", "b"] {
        let m = out
            .matches
            .iter()
            .find(|m| m.query_id == query_id)
            .unwrap_or_else(|| panic!("no matches for {query_id}"));
        assert_eq!(m.credentials.len(), 40, "every candidate for {query_id}");
    }
    let from_combinations: std::collections::BTreeSet<_> = out
        .combinations
        .iter()
        .flat_map(|c| c.members.iter())
        .filter(|m| m.query_id == "a")
        .map(|m| m.credential_id.clone())
        .collect();
    assert!(
        from_combinations.len() < 40,
        "expected the capped union to be incomplete, got {}",
        from_combinations.len()
    );
}

/// The per-query view carries the same detail as a combination member.
#[test]
fn per_query_candidates_carry_the_claims() {
    let out = match_dcql(blob(), dcql(age_claim())).expect("matched");
    let candidate = &out.matches[0].credentials[0];
    assert_eq!(candidate.query_id, "mdl");
    assert_eq!(candidate.credential_id, "mdl-1");
    assert_eq!(
        candidate.claims,
        vec![vec![
            "org.iso.18013.5.1".to_owned(),
            "age_over_18".to_owned()
        ]]
    );
    assert!(candidate.zkp_req.is_none(), "the format is not zkp_req");
}

/// §6.4, the caller's half: `matches` survives an unsatisfiable request — the
/// part that matched is still reported — while `combinations` does not.
#[test]
fn matches_survives_an_unsatisfiable_request_but_combinations_do_not() {
    let out = match_dcql(blob(), json!({
        "credentials": [
            {"id": "a", "format": "mso_mdoc", "meta": {"doctype_value": MDL}, "claims": age_claim()},
            {"id": "b", "format": "mso_mdoc", "meta": {"doctype_value": MDL},
             "claims": [{"path": ["org.iso.18013.5.1", "age_over_99"]}]},
        ]
    })
    .to_string())
    .expect("matched");
    assert!(!out.satisfiable);
    assert!(out.combinations.is_empty());
    assert_eq!(out.matches[0].credentials.len(), 1, "the part that matched");
}

#[test]
fn a_purpose_reaches_the_caller_as_a_display_string() {
    let out = match_dcql(
        blob(),
        json!({
            "credentials": [{
                "id": "mdl", "format": "mso_mdoc", "meta": {"doctype_value": MDL},
                "claims": age_claim(),
            }],
            "credential_sets": [{"options": [["mdl"]], "purpose": "Because we say so"}],
        })
        .to_string(),
    )
    .expect("matched");
    assert_eq!(
        out.combinations[0].purposes,
        vec!["Because we say so".to_owned()]
    );
}

/// §6.2 allows a string, an integer or an object; anything that is not a
/// string arrives as compact JSON, not dropped.
#[test]
fn a_non_string_purpose_is_rendered_not_dropped() {
    let out = match_dcql(
        blob(),
        json!({
            "credentials": [{
                "id": "mdl", "format": "mso_mdoc", "meta": {"doctype_value": MDL},
                "claims": age_claim(),
            }],
            "credential_sets": [{"options": [["mdl"]], "purpose": {"why": "so"}}],
        })
        .to_string(),
    )
    .expect("matched");
    assert_eq!(
        out.combinations[0].purposes,
        vec![json!({"why": "so"}).to_string()]
    );
}

#[test]
fn oversized_bare_dcql_is_an_error_before_json_parsing() {
    let query = " ".repeat(1024 * 1024 + 1);
    assert!(matches!(
        match_dcql(blob(), query),
        Err(MatchError::Request { reason }) if reason == "request_size_budget_exceeded"
    ));
}

#[test]
fn a_duplicated_credential_query_id_is_a_request_error() {
    let query = json!({
        "credentials": [
            {"id": "same", "format": "mso_mdoc", "meta": {"doctype_value": MDL}, "claims": age_claim()},
            {"id": "same", "format": "mso_mdoc", "meta": {"doctype_value": MDL}, "claims": age_claim()},
        ]
    })
    .to_string();
    assert!(matches!(
        match_dcql(blob(), query),
        Err(MatchError::Request { .. })
    ));
}

fn identical_licences(n: usize) -> Vec<u8> {
    let mut db = CredentialDatabase::new(MatchProfile::default());
    for i in 0..n {
        db.credentials.push(Credential {
            id: format!("mdl-{i}"),
            credential_id: None,
            instance_id: None,
            format: "mso_mdoc".into(),
            doctype: Some(MDL.into()),
            vct: None,
            title: format!("Driving Licence {i}"),
            subtitle: "Transportstyrelsen".into(),
            icon: None,
            claims: vec![Claim {
                path: vec!["org.iso.18013.5.1".into(), "age_over_18".into()],
                value: serde_json::Value::Bool(true),
                disclosable: true,
                display: "Over 18".into(),
                display_value: Some("Yes".into()),
            }],
            ..Default::default()
        });
    }
    db.to_cbor().expect("encoding")
}

/// The count crossing the FFI is narrowed to a fixed width, and a value that
/// does not survive that narrowing is not exact — whatever the engine said.
///
/// This is the case worth pinning, because the engine is telling the truth:
/// three candidates across forty queries is 3^40 combinations, which *fits* a
/// `usize`, so the engine reports an exact count. It does not fit the FFI's
/// narrower field. Clamped and still labelled exact, it would assert a
/// precise figure that is merely the width of the field.
#[test]
fn a_dropped_count_too_large_to_narrow_is_not_exact() {
    let blob = identical_licences(3);
    let queries: Vec<serde_json::Value> = (0..40)
        .map(|i| {
            json!({
                "id": format!("q{i}"), "format": "mso_mdoc",
                "meta": {"doctype_value": MDL},
                "claims": age_claim()
            })
        })
        .collect();
    let out = match_dcql(blob, json!({"credentials": queries}).to_string()).expect("matched");
    assert!(out.satisfiable);
    assert_eq!(out.dropped, u32::MAX, "clamped to the field's width");
    assert!(
        !out.dropped_is_exact,
        "3^40 is exact in a usize and far past this field; saying exact here \
         would claim u32::MAX was the count"
    );
}

/// A count that does fit is still reported as exact, so the check above is not
/// simply switching the flag off for anything large.
#[test]
fn a_dropped_count_that_fits_stays_exact() {
    let blob = identical_licences(3);
    let queries: Vec<serde_json::Value> = (0..2)
        .map(|i| {
            json!({
                "id": format!("q{i}"), "format": "mso_mdoc",
                "meta": {"doctype_value": MDL},
                "claims": age_claim()
            })
        })
        .collect();
    let out = match_dcql(blob, json!({"credentials": queries}).to_string()).expect("matched");
    assert!(
        out.dropped_is_exact,
        "9 combinations is a number we have (dropped: {})",
        out.dropped
    );
}

// --- zkp_req ------------------------------------------------------------

/// ES256 on P-256 for the issuer and the device key, as the mdoc headers
/// carry it: the pair the systems in code have circuits for.
fn p256_mdoc() -> FfiAlgorithms {
    FfiAlgorithms {
        issuer_alg: Some("-7".into()),
        issuer_crv: Some("P-256".into()),
        holder_algs: vec!["-7".into()],
        holder_crv: Some("P-256".into()),
    }
}

/// A blob built the way an SDK builds one: through `SirosBlobBuilder`, with a
/// nym_auth mdoc that holds a claim, and the system registered.
fn nym_blob() -> Vec<u8> {
    nym_blob_with(p256_mdoc())
}

/// [`nym_blob`], with the credential's algorithms `algorithms`.
fn nym_blob_with(algorithms: FfiAlgorithms) -> Vec<u8> {
    let builder = SirosBlobBuilder::new();
    builder.add_credential(FfiCredential {
        id: "nym-1".into(),
        format: "mso_mdoc".into(),
        doctype: Some(NYM.into()),
        vct: None,
        title: "Pseudonym credential".into(),
        subtitle: "Issuer".into(),
        icon_id: None,
        credential_id: Some(9),
        instance_id: Some(9),
        claims: vec![siros_dc_matcher_ffi::FfiClaim {
            path: vec![NYM.into(), "age_over_18".into()],
            value: FfiClaimValue::Boolean(true),
            disclosure: FfiDisclosure::Allowed,
            display: "Over 18".into(),
            display_value: None,
        }],
    });
    builder.set_algorithms("nym-1".into(), algorithms);
    builder.add_zkp_req_system(FfiCapability {
        system: "longfellow-libzk-v1".into(),
        params: Default::default(),
    });
    builder.build().expect("the blob builds")
}

/// The data of a signed request the nym policy accepts: the query, the
/// parameters the shape requires, the encrypted response mode, and the
/// verifier's `zkp_req` formats (§1.2: the Verifier MUST send both lists).
fn signed_data(query: serde_json::Value) -> serde_json::Value {
    signed_data_with("ES256", 64, query)
}

/// [`signed_data`] under the header `alg`, with a signature of
/// `signature_len` bytes: the picker checks the shape and verifies nothing.
fn signed_data_with(
    alg: &str,
    signature_len: usize,
    query: serde_json::Value,
) -> serde_json::Value {
    use base64::Engine as _;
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
    let header = encode(
        json!({"alg": alg, "typ": "oauth-authz-req+jwt"})
            .to_string()
            .as_bytes(),
    );
    let payload = encode(payload.to_string().as_bytes());
    let signature = encode(&vec![0u8; signature_len]);
    json!({"request": format!("{header}.{payload}.{signature}")})
}

fn nym_request(query: serde_json::Value) -> String {
    json!({"requests": [{
        "protocol": "openid4vp-v1-signed",
        "data": signed_data(query),
    }]})
    .to_string()
}

fn nym_query() -> serde_json::Value {
    json!({
        "id": "nym", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": NYM},
        "_req": [
            {"fn_id": "age_check", "return": "a", "params": {"range": "18+"}},
            {"fn_id": "pseudonym", "return": "n",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
        ],
    })
}

/// A `zkp_req` match carries the system in code, its backend, and the chosen
/// option — and no claims: nothing is disclosed.
#[test]
fn a_zkp_req_match_names_the_system_and_option() {
    let out = match_dc_api_request(nym_blob(), nym_request(nym_query())).expect("matched");
    assert!(out.satisfiable);
    assert_eq!(out.combinations.len(), 1);
    let member = &out.combinations[0].members[0];
    assert_eq!(member.query_id, "nym");
    assert_eq!(member.credential_id, "nym-1");
    assert!(
        member.claims.is_empty(),
        "a zkp_req match discloses nothing"
    );
    let zkp: serde_json::Value =
        serde_json::from_str(member.zkp_req.as_deref().expect("the zkp member")).expect("JSON");
    assert_eq!(zkp["system"], "urn:circuits:longfellow:nym_auth:v1");
    assert_eq!(zkp["backend"], "longfellow-libzk-v1");
    // The capability the wallet reads: the system that will produce the proof.
    assert_eq!(
        member.capabilities[0].system,
        "urn:circuits:longfellow:nym_auth:v1"
    );
}

/// The capabilities of a plain claims match are empty: the systems in code
/// serve `zkp_req` alone.
#[test]
fn other_formats_have_no_capability() {
    let out = match_dcql(blob(), dcql(age_claim())).expect("matched");
    assert!(out.matches[0].credentials[0].capabilities.is_empty());
}

/// A wallet that registered no system offers no proof, which is the correct
/// outcome for a wallet that cannot produce one.
#[test]
fn a_wallet_without_a_system_is_not_offered() {
    let builder = SirosBlobBuilder::new();
    builder.add_credential(FfiCredential {
        id: "nym-1".into(),
        format: "mso_mdoc".into(),
        doctype: Some(NYM.into()),
        vct: None,
        title: "Pseudonym credential".into(),
        subtitle: "Issuer".into(),
        icon_id: None,
        credential_id: None,
        instance_id: None,
        claims: vec![],
    });
    // Curves a circuit pairs, so the missing system is the only reason.
    builder.set_algorithms("nym-1".into(), p256_mdoc());
    let empty = builder.build().expect("the blob builds");
    let out = match_dc_api_request(empty, nym_request(nym_query())).expect("matched");
    assert!(!out.satisfiable);
}

/// A bare query has no envelope, so the nym policy — which reads the
/// envelope — refuses: `match_dcql` does not answer `zkp_req`. The structural
/// checks remain one `zkp_req_plan` call away.
#[test]
fn a_bare_query_does_not_answer_zkp_req() {
    let query = json!({"credentials": [nym_query()]}).to_string();
    let out = match_dcql(nym_blob(), query).expect("matched");
    assert!(!out.satisfiable, "the nym policy needs the envelope");
}

/// The planner the verifier side consumes: unchanged, and agreeing with the
/// vectors on every case.
#[test]
fn zkp_req_plan_agrees_with_the_core_planner_on_every_vector() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../siros-dc-matcher-core/tests/vectors/zkp_req"
    );
    let mut count = 0;
    for entry in std::fs::read_dir(dir).expect("the vector directory") {
        let path = entry.expect("the vector").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let vector: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("the vector"))
                .expect("a JSON vector");
        count += 1;
        let query = vector
            .get("query")
            .or_else(|| vector.get("query_text"))
            .expect("the query")
            .clone();
        let metadata = vector
            .get("client_metadata")
            .or_else(|| vector.get("client_metadata_text"))
            .map(|m| match m {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            });
        match zkp_req_plan(query.to_string(), metadata) {
            Ok(plan) => {
                let expect = vector
                    .get("expect")
                    .and_then(|e| e.get("plan"))
                    .expect("an expected plan");
                let got: serde_json::Value = serde_json::from_str(&plan).expect("the plan's JSON");
                assert_eq!(
                    strip_raw(got),
                    strip_raw(expect.clone()),
                    "{}: the plan disagrees with the vector",
                    path.display()
                );
            }
            Err(e) => {
                let code = vector
                    .get("expect")
                    .and_then(|e| e.get("error"))
                    .expect("an expected error");
                assert!(
                    e.to_string()
                        .contains(code.as_str().expect("the code's text")),
                    "{}: {e} does not name {code}",
                    path.display()
                );
            }
        }
    }
    assert!(count >= 40, "the corpus is not silent: {count} vectors");
}

/// The vectors compare the plan without its `raw` member, which is the query
/// exactly as sent.
fn strip_raw(mut plan: serde_json::Value) -> serde_json::Value {
    plan.as_object_mut()
        .expect("the plan is an object")
        .remove("raw");
    plan
}

// --- algorithms ---------------------------------------------------------

fn nym_request_with(alg: &str, signature_len: usize) -> String {
    json!({"requests": [{
        "protocol": "openid4vp-v1-signed",
        "data": signed_data_with(alg, signature_len, nym_query()),
    }]})
    .to_string()
}

/// An ES384 Request Object reaches the SDK as a match.
#[test]
fn an_es384_signed_request_is_matched() {
    let out = match_dc_api_request(nym_blob(), nym_request_with("ES384", 96)).expect("matched");
    assert!(out.satisfiable);
    assert_eq!(out.combinations[0].members[0].credential_id, "nym-1");
}

/// An `alg` the wallet core refuses is a request error naming the rule —
/// never a panic, never read as ES256.
#[test]
fn a_refused_algorithm_is_a_request_error() {
    for (alg, len) in [("ES512", 132), ("Ed25519", 64), ("ML-DSA-44", 2420)] {
        match match_dc_api_request(nym_blob(), nym_request_with(alg, len)) {
            Err(MatchError::Request { reason }) => {
                assert!(reason.contains("algorithm_unsupported"), "{alg}: {reason}");
            }
            other => panic!("{alg}: expected a request error, got {other:?}"),
        }
    }
}

/// The builder carries the algorithms into the blob, and the verifier's
/// `issuerauth_alg_values` decide (OpenID4VP 1.0, B.2.2).
#[test]
fn the_registered_algorithms_meet_the_verifiers_lists() {
    let pid_blob = |algorithms: Option<FfiAlgorithms>| {
        let builder = SirosBlobBuilder::new();
        builder.add_credential(FfiCredential {
            id: "mdl-1".into(),
            format: "mso_mdoc".into(),
            doctype: Some(MDL.into()),
            vct: None,
            title: "Driving Licence".into(),
            subtitle: "Transportstyrelsen".into(),
            icon_id: None,
            credential_id: Some(7),
            instance_id: Some(7),
            claims: vec![siros_dc_matcher_ffi::FfiClaim {
                path: vec!["org.iso.18013.5.1".into(), "age_over_18".into()],
                value: FfiClaimValue::Boolean(true),
                disclosure: FfiDisclosure::Allowed,
                display: "Over 18".into(),
                display_value: None,
            }],
        });
        if let Some(algorithms) = algorithms {
            builder.set_algorithms("mdl-1".into(), algorithms);
        }
        builder.build().expect("the blob builds")
    };
    let request = |listed: serde_json::Value| {
        json!({"requests": [{"protocol": "openid4vp-v1-unsigned", "data": {
            "dcql_query": {"credentials": [{
                "id": "mdl", "format": "mso_mdoc",
                "meta": {"doctype_value": MDL},
                "claims": age_claim(),
            }]},
            "nonce": "n",
            "response_type": "vp_token",
            "response_mode": "dc_api",
            "client_metadata": {"vp_formats_supported": {"mso_mdoc": {
                "issuerauth_alg_values": listed,
            }}},
        }}]})
        .to_string()
    };
    let satisfiable = |blob: Vec<u8>, listed| {
        match_dc_api_request(blob, request(listed))
            .expect("matched")
            .satisfiable
    };
    let es384 = FfiAlgorithms {
        issuer_alg: Some("-35".into()),
        issuer_crv: Some("P-384".into()),
        ..p256_mdoc()
    };
    assert!(satisfiable(pid_blob(Some(es384.clone())), json!([-51])));
    assert!(satisfiable(pid_blob(Some(es384.clone())), json!([-35])));
    assert!(!satisfiable(pid_blob(Some(es384)), json!([-9])));
    // No algorithms registered: unknown, so neither an ES256 nor ES384 list
    // may manufacture a match for the real credential.
    assert!(!satisfiable(pid_blob(None), json!([-9])));
    assert!(!satisfiable(pid_blob(None), json!([-51])));
    // A partial registration is not defaulted.
    let partial = FfiAlgorithms {
        issuer_crv: Some("P-256".into()),
        ..FfiAlgorithms::default()
    };
    assert!(!satisfiable(pid_blob(Some(partial)), json!([-9])));
}

/// Algorithms set for a credential that was never added are an error, not
/// dropped.
#[test]
fn algorithms_for_an_unknown_credential_are_refused() {
    let builder = SirosBlobBuilder::new();
    builder.set_algorithms("missing".into(), p256_mdoc());
    match builder.build() {
        Err(BlobError::UnknownCredential { credential_id }) => assert_eq!(credential_id, "missing"),
        other => panic!("expected UnknownCredential, got {other:?}"),
    }
}

/// A mixed pair — a P-384 issuer with a P-256 device key — has no circuit
/// among the systems in code, so it is offered no proof. Missing and partial
/// registrations are unknown and refused too.
#[test]
fn zk_eligibility_follows_the_catalog_curves() {
    let mixed = FfiAlgorithms {
        issuer_alg: Some("-35".into()),
        issuer_crv: Some("P-384".into()),
        ..p256_mdoc()
    };
    let out =
        match_dc_api_request(nym_blob_with(mixed), nym_request(nym_query())).expect("matched");
    assert!(!out.satisfiable);
    let out = match_dc_api_request(
        nym_blob_with(FfiAlgorithms::default()),
        nym_request(nym_query()),
    )
    .expect("matched");
    assert!(!out.satisfiable);
    let partial = FfiAlgorithms {
        holder_crv: Some("P-256".into()),
        ..FfiAlgorithms::default()
    };
    let out =
        match_dc_api_request(nym_blob_with(partial), nym_request(nym_query())).expect("matched");
    assert!(!out.satisfiable);
}
