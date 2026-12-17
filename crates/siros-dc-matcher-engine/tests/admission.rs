//! TR3/TR5 admission of registered credentials.
//!
//! OpenID4VP 1.0 §6.1.1: an unrelated authority must not admit a credential.
//! A registration with no recorded issuer facts therefore fails closed.

use serde_json::json;
use siros_dc_matcher_core::db::{IssuerFacts, StoreAdmission};
use siros_dc_matcher_core::fixtures::wallet;
use siros_dc_matcher_engine::decide_dcql;
use siros_dcql::DcqlQuery;

fn candidates_for(
    db: &siros_dc_matcher_core::db::CredentialDatabase,
    authorities: serde_json::Value,
) -> Vec<String> {
    let query = json!({"credentials": [{
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
        "trusted_authorities": authorities,
    }]});
    let query = DcqlQuery::parse(&query).expect("the conformance query parses");
    decide_dcql(db, &query).queries[0]
        .candidates
        .iter()
        .map(|candidate| candidate.credential_id.clone())
        .collect()
}

fn candidates(authorities: serde_json::Value) -> Vec<String> {
    candidates_for(&wallet(Vec::new()), authorities)
}

#[test]
fn an_unrelated_one_byte_aki_does_not_admit_a_factless_registration() {
    assert!(candidates(json!([{"type": "aki", "values": ["AQ"]}])).is_empty());
}

#[test]
fn an_unknown_store_authority_does_not_admit_a_factless_registration() {
    assert!(candidates(json!([{"type": "etsi_tl", "values": ["unrelated"]} ])).is_empty());
}

#[test]
fn only_the_issuer_matching_the_recorded_aki_is_admitted() {
    let mut db = wallet(Vec::new());
    db.credentials[0].issuer_facts.key_identifiers = vec![vec![1].into()];
    let mut other = db.credentials[0].clone();
    other.id = "mdl-2".into();
    other.credential_id = Some(8);
    other.instance_id = Some(8);
    other.issuer_facts.key_identifiers = vec![vec![2].into()];
    db.credentials.push(other);

    assert_eq!(
        candidates_for(&db, json!([{"type": "aki", "values": ["Ag"]}])),
        ["mdl-2"]
    );
    assert!(candidates_for(&db, json!([{"type": "aki", "values": ["Aw"]}])).is_empty());
}

#[test]
fn store_admission_compares_both_type_and_exact_value() {
    let mut db = wallet(Vec::new());
    db.credentials[0].issuer_facts = IssuerFacts {
        key_identifiers: Vec::new(),
        stores: vec![StoreAdmission {
            kind: "etsi_tl".into(),
            value: "https://trust.example/list".into(),
        }],
    };
    assert_eq!(
        candidates_for(
            &db,
            json!([{"type": "etsi_tl", "values": ["https://trust.example/list"]}])
        ),
        ["mdl-1"]
    );
    assert!(candidates_for(
        &db,
        json!([{"type": "openid_federation", "values": ["https://trust.example/list"]}])
    )
    .is_empty());
    assert!(candidates_for(
        &db,
        json!([{"type": "etsi_tl", "values": ["https://trust.example/other"]}])
    )
    .is_empty());
}
