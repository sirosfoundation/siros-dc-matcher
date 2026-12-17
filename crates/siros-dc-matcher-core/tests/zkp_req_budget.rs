//! Aggregate resource budgets of the verifier-side zkp_req planner.

use serde_json::json;
use siros_dc_matcher_core::zkp_req::{plan, InvalidRequest};

#[test]
fn planner_function_count_is_bounded_before_result_work() {
    let functions: Vec<_> = (0..65)
        .map(|index| {
            json!({"fn_id": "future_function", "return": format!("r{index}"), "params": {}})
        })
        .collect();
    let query = json!({
        "id": "q", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "example"},
        "_req": functions,
    })
    .to_string();
    assert!(matches!(
        plan(&query, None),
        Err(InvalidRequest::TooManyFunctions)
    ));
}

#[test]
fn planner_json_inputs_are_bounded_before_parsing() {
    let query = " ".repeat(256 * 1024 + 1);
    assert!(matches!(
        plan(&query, None),
        Err(InvalidRequest::InputTooLarge)
    ));
}
