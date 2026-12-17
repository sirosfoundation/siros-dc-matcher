//! Typed values and VCTM selective-disclosure policy in the K1 projection.
//!
//! OpenID4VP 1.0 §6.3 compares a `values` member with both the claim's type
//! and value. SD-JWT VC VCTM `sd: never` makes a claim unavailable for
//! selective disclosure, so it cannot be an ordinary matching result.

use serde_json::{json, Value};
use siros_dc_matcher_core::db::CredentialDatabase;
use siros_dc_matcher_core::fixtures::wallet;
use siros_dc_matcher_engine::decide_dcql;
use siros_dcql::DcqlQuery;

fn matched(db: &CredentialDatabase, path: Value, values: Option<Value>) -> usize {
    let mut claim = json!({"path": path});
    if let Some(values) = values {
        claim["values"] = values;
    }
    let query = json!({"credentials": [{
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [claim],
    }]});
    let query = DcqlQuery::parse(&query).expect("the conformance query parses");
    decide_dcql(db, &query).queries[0].candidates.len()
}

fn family_path() -> Value {
    json!(["org.iso.18013.5.1", "family_name"])
}

#[test]
fn strings_never_satisfy_values_of_another_json_type() {
    for (stored, requested) in [("123", json!(123)), ("true", json!(true))] {
        let mut db = wallet(Vec::new());
        db.credentials[0].claims[1].value = Value::String(stored.into());
        assert_eq!(matched(&db, family_path(), Some(json!([requested]))), 0);
    }
}

#[test]
fn typed_numbers_booleans_and_strings_match_their_own_type() {
    let mut db = wallet(Vec::new());
    db.credentials[0].claims[1].value = json!(123);
    assert_eq!(matched(&db, family_path(), Some(json!([123]))), 1);
    assert_eq!(matched(&db, family_path(), Some(json!(["123"]))), 0);

    db.credentials[0].claims[1].value = json!(true);
    assert_eq!(matched(&db, family_path(), Some(json!([true]))), 1);

    db.credentials[0].claims[1].value = json!("2000-01-01");
    assert_eq!(matched(&db, family_path(), Some(json!(["2000-01-01"]))), 1);

    db.credentials[0].claims[1].value = json!("null");
    assert_eq!(matched(&db, family_path(), Some(json!(["null"]))), 1);
    db.credentials[0].claims[1].value = Value::Null;
    assert_eq!(matched(&db, family_path(), Some(json!(["null"]))), 0);
}

#[test]
fn sd_never_claims_are_neither_matched_nor_returned_for_disclosure() {
    for value in [json!("plaintext"), json!(true)] {
        let mut db = wallet(Vec::new());
        db.credentials[0].claims[1].value = value;
        db.credentials[0].claims[1].disclosable = false;
        let query = json!({"credentials": [{
            "id": "mdl", "format": "mso_mdoc",
            "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
            "claims": [{"path": family_path()}],
        }]});
        let query = DcqlQuery::parse(&query).expect("the query parses");
        let decision = decide_dcql(&db, &query);
        assert!(decision.queries[0].candidates.is_empty());
        assert!(decision.offers.is_empty());
    }
}

#[test]
fn offer_members_carry_the_exact_registration_reference() {
    let mut db = wallet(Vec::new());
    let mut second = db.credentials[0].clone();
    second.id = "mdl-2".into();
    second.credential_id = Some(8);
    second.instance_id = Some(8);
    second.claims[1].value = Value::String("Second".into());
    db.credentials.push(second);
    let query = json!({"credentials": [{
        "id": "mdl", "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": family_path(), "values": ["Second"]}],
    }]});
    let query = DcqlQuery::parse(&query).expect("the query parses");
    let decision = decide_dcql(&db, &query);
    let member = &decision.offers[0].members[0];
    assert_eq!(member.credential_id, "mdl-2");
    assert_eq!(member.registration, 1);
}

#[test]
fn sd_never_covers_nested_descendants_ancestors_and_wildcards() {
    let mut db = wallet(Vec::new());
    let credential = &mut db.credentials[0];
    credential.format = "dc+sd-jwt".into();
    credential.doctype = None;
    credential.vct = Some("urn:example:pid".into());
    let claim = &mut credential.claims[1];
    claim.path = vec!["private".into(), "secret".into()];
    claim.disclosable = false;
    for path in [
        json!(["private", "secret"]),
        json!(["private"]),
        json!(["private", null]),
        json!(["private", 0]),
    ] {
        let query = json!({"credentials": [{
            "id": "pid", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:example:pid"]},
            "claims": [{"path": path}],
        }]});
        let query = DcqlQuery::parse(&query).expect("the nested query parses");
        assert!(decide_dcql(&db, &query).queries[0].candidates.is_empty());
    }
}
