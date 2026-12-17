//! Availability budgets for verifier-controlled matcher inputs.

use serde_json::{json, Value};
use siros_dc_matcher_core::fixtures::wallet;
use siros_dc_matcher_engine::{decide_dc_api, decide_dcql, Read};
use siros_dcql::DcqlQuery;

fn decision(query: Value) -> siros_dc_matcher_engine::Decision {
    let query = DcqlQuery::parse(&query).expect("the budget test query parses");
    decide_dcql(&wallet(Vec::new()), &query)
}

fn mdl() -> Value {
    json!({
        "id": "mdl", "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
    })
}

#[test]
fn whole_request_json_is_refused_before_the_request_parser() {
    let request = vec![b' '; 1024 * 1024 + 1];
    assert!(matches!(
        decide_dc_api(&wallet(Vec::new()), &request),
        Read::Unreadable(reason) if reason == "request_size_budget_exceeded"
    ));
}

#[test]
fn credential_query_count_is_bounded() {
    let queries: Vec<_> = (0..65)
        .map(|index| {
            let mut query = mdl();
            query["id"] = json!(format!("q{index}"));
            query
        })
        .collect();
    let decision = decision(json!({"credentials": queries}));
    assert_eq!(
        decision
            .declined
            .expect("over-budget request declines")
            .code,
        "query_count_budget_exceeded"
    );
}

#[test]
fn claim_count_is_bounded() {
    let mut query = mdl();
    query["claims"] = json!(vec![
        json!({"path": ["org.iso.18013.5.1", "family_name"]});
        129
    ]);
    let decision = decision(json!({"credentials": [query]}));
    assert_eq!(
        decision
            .declined
            .expect("over-budget request declines")
            .code,
        "claim_count_budget_exceeded"
    );
}

#[test]
fn path_depth_is_bounded() {
    let path: Vec<String> = (0..17).map(|index| format!("p{index}")).collect();
    let query = json!({"credentials": [{
        "id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:example:pid"]},
        "claims": [{"path": path}],
    }]});
    let decision = decision(query);
    assert_eq!(
        decision
            .declined
            .expect("over-budget request declines")
            .code,
        "claim_path_budget_exceeded"
    );
}

#[test]
fn scalar_metadata_is_bounded_before_candidate_clones() {
    let mut query = mdl();
    query["meta"]["ppid_context"] = json!("x".repeat(16 * 1024 + 1));
    let decision = decision(json!({"credentials": [query]}));
    assert_eq!(
        decision
            .declined
            .expect("over-budget request declines")
            .code,
        "metadata_budget_exceeded"
    );
}

#[test]
fn candidate_views_have_an_aggregate_budget() {
    let mut db = wallet(Vec::new());
    let template = db.credentials[0].clone();
    for index in 1..257 {
        let mut credential = template.clone();
        credential.id = format!("mdl-{index}");
        credential.credential_id = Some(100 + index as u64);
        credential.instance_id = credential.credential_id;
        db.credentials.push(credential);
    }
    let query = DcqlQuery::parse(&json!({"credentials": [mdl()]})).expect("query parses");
    let decision = decide_dcql(&db, &query);
    assert_eq!(
        decision
            .declined
            .expect("over-budget request declines")
            .code,
        "candidate_budget_exceeded"
    );
    assert!(decision.queries.is_empty(), "no partial candidate view");
}

#[test]
fn candidates_share_immutable_query_metadata() {
    let mut db = wallet(Vec::new());
    let mut second = db.credentials[0].clone();
    second.id = "mdl-2".into();
    second.credential_id = Some(8);
    second.instance_id = Some(8);
    db.credentials.push(second);
    let mut query = mdl();
    query["meta"]["ppid_context"] = json!("https://verifier.example/context");
    let query = DcqlQuery::parse(&json!({"credentials": [query]})).expect("query parses");
    let decision = decide_dcql(&db, &query);
    let candidates = &decision.queries[0].candidates;
    assert_eq!(candidates.len(), 2);
    assert!(std::sync::Arc::ptr_eq(
        &candidates[0].meta,
        &candidates[1].meta
    ));
}
