//! TR3/TR5 admission of registered credentials.
//!
//! OpenID4VP 1.0 §6.1.1: an unrelated authority must not admit a credential.
//! A registration with no recorded issuer facts therefore fails closed.

use serde_json::json;
use siros_dc_matcher_core::fixtures::wallet;
use siros_dc_matcher_engine::decide_dcql;
use siros_dcql::DcqlQuery;

fn candidates(authorities: serde_json::Value) -> usize {
    let query = json!({"credentials": [{
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
        "trusted_authorities": authorities,
    }]});
    let query = DcqlQuery::parse(&query).expect("the conformance query parses");
    let decision = decide_dcql(&wallet(Vec::new()), &query);
    decision.queries[0].candidates.len()
}

#[test]
fn an_unrelated_one_byte_aki_does_not_admit_a_factless_registration() {
    assert_eq!(candidates(json!([{"type": "aki", "values": ["AQ"]}])), 0);
}

#[test]
fn an_unknown_store_authority_does_not_admit_a_factless_registration() {
    assert_eq!(
        candidates(json!([{"type": "etsi_tl", "values": ["unrelated"]} ])),
        0
    );
}
