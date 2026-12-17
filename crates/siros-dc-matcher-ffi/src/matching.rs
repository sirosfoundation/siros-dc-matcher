//! Matching, across the FFI boundary.
//!
//! Kotlin and Swift each used to carry their own DCQL implementation. Both
//! filtered on format and type metadata alone: neither checked that a
//! credential actually *has* the requested claims, which OpenID4VP 1.0
//! §6.4.1 requires, and neither implemented `claim_sets` or `values`. They
//! had drifted from the specification and from each other, in a component
//! whose failures are invisible — a wallet that is not offered looks
//! exactly like a wallet with nothing to offer.
//!
//! This exposes the engine they should call instead — the wallet core's
//! matching, over the registered blob.
//!
//! # What the engine is given
//!
//! The registered blob, and the request. Not a callback into the caller's
//! own credential store: that would be faithful to whatever shape a
//! credential really has, at the cost of re-entrancy across two language
//! boundaries and a bridge crossing per claim. The blob already carries
//! the claims and the registrations, and both SDKs already build it.
//!
//! The trade to be aware of is that this makes the blob's fidelity
//! **load-bearing for correctness**, where before it only affected display. A
//! claim the wallet does not register is a claim no verifier can match, and
//! the symptom is the usual one for this component: nothing appears, and
//! nothing says why.

use std::collections::HashMap;

use siros_dc_matcher_core::db::CredentialDatabase;
use siros_dc_matcher_engine::{self as engine, Decision};
use siros_dcql::DcqlQuery;

use crate::FfiCapability;

/// Why a request could not be matched.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MatchError {
    /// The registered blob could not be decoded.
    #[error("the credential blob could not be read: {reason}")]
    Blob {
        /// What went wrong.
        reason: String,
    },
    /// The request was not valid JSON, or not shaped like a request.
    #[error("the request could not be read: {reason}")]
    Request {
        /// What went wrong.
        reason: String,
    },
    /// No protocol in the request is one this wallet can read.
    ///
    /// Distinct from "nothing matched": the wallet may hold exactly what was
    /// asked for and still be unable to speak the protocol it was asked in.
    ///
    /// Carries what was offered, because a variant with no fields loses its
    /// message crossing the boundary — UniFFI renders it as the case name
    /// alone, so a host app logging the error would learn nothing about why.
    /// The protocols the verifier named are the one thing that makes this
    /// actionable.
    #[error("no protocol in the request is supported; offered: {offered:?}")]
    UnsupportedProtocol {
        /// The protocols the request offered, in the order given.
        offered: Vec<String>,
    },
}

/// One credential answering one credential query.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMatchedCredential {
    /// The DCQL credential query this answers.
    pub query_id: String,
    /// The wallet-side credential identifier.
    pub credential_id: String,
    /// Exactly the claims to disclose — and no others (§6.4).
    ///
    /// Each is a path: for ISO mdoc, `[namespace, element_identifier]`.
    pub claims: Vec<Vec<String>>,
    /// The capability chosen to satisfy this query, if its format needed one.
    ///
    /// For a `zkp_req` match: the system in code that will produce the
    /// proof, its parameters retired with the match profile (the system's
    /// code knows its circuits and functions). Empty for every other
    /// format.
    pub capabilities: Vec<FfiCapability>,
    /// `meta` entries the wallet needs at presentation time but which do
    /// not affect matching — `ppid_context` above all, which both SDKs
    /// read today.
    ///
    /// A pseudonym context changes what is produced, not which credential
    /// can produce it, so it is carried rather than matched on.
    pub meta: HashMap<String, String>,
    /// For a `zkp_req` query: a JSON object naming the system in code
    /// (`system`, its stable identifier), the proof `backend` it pairs
    /// with, and the `option` chosen. `None` for every other format.
    ///
    /// The plan JSON the retired evaluator carried is gone with it: the
    /// wallet re-plans from its own intake and resolves the entry's
    /// `pick` payload against it (`Planned::picked` in the wallet
    /// core). What this carries is the choice, for observability.
    pub zkp_req: Option<String>,
}

/// One way to satisfy the request: every member presented together.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCombination {
    /// The credentials making up this option.
    pub members: Vec<FfiMatchedCredential>,
    /// Why the verifier asked for this, from the `purpose` of each credential
    /// set it satisfies (§6.2), ready to display.
    ///
    /// §6.2 allows a string, an integer or an object. A string arrives
    /// unchanged; anything else is compact JSON, because a purpose exists to
    /// be shown to a user and dropping the ones that are not strings would
    /// leave the wallet unable to say why for exactly the verifiers that
    /// were most specific about it.
    ///
    /// Empty when the verifier gave no reason — including every request with
    /// no `credential_sets` at all.
    pub purposes: Vec<String>,
}

/// The credentials answering one credential query.
///
/// Complete, and independent of the `combinations` field on `FfiMatchOutcome`.
/// Callers that only need "which credentials qualify for this query" must read
/// this rather than unioning the combinations: the combination list is
/// *capped*, because its length is a product of the per-query candidate
/// counts, so a union of it can omit credentials that do qualify. Filtering on
/// such a union silently drops them from what a user is offered.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiQueryMatch {
    /// The DCQL credential query.
    pub query_id: String,
    /// Every credential that satisfies it.
    pub credentials: Vec<FfiMatchedCredential>,
}

/// The outcome of matching.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMatchOutcome {
    /// Per-query candidates, complete within the request resource budget.
    /// An over-budget request is unsatisfiable and returns no partial view.
    pub matches: Vec<FfiQueryMatch>,
    /// Whether the wallet can satisfy the request at all.
    ///
    /// False means §6.4's "MUST NOT return any Credential(s)" — nothing should
    /// be offered, not even the part that matched.
    pub satisfiable: bool,
    /// Ways to satisfy it. Alternatives are separate entries.
    pub combinations: Vec<FfiCombination>,
    /// How many further combinations existed beyond the returned ones.
    ///
    /// A lower bound rather than a count when the exactness field beside it
    /// says so — which covers both an unknowable engine count and one too
    /// large to narrow to this width.
    pub dropped: u32,
    /// Whether the dropped count is the true number rather than a floor.
    ///
    /// The combination count is a product of the per-query candidate counts,
    /// and a wallet holding enough credentials overflows it. Showing someone
    /// "4294967295 more options" is worse than showing them "more options":
    /// the first makes them doubt the rest of the screen.
    pub dropped_is_exact: bool,
}

/// Match a full Digital Credentials API request.
///
/// The request is the `{"requests":[{"protocol":…,"data":…}]}` envelope, which
/// is a list because one call can offer the same request under several
/// protocols.
///
/// The first entry wins that names a protocol the engine reads *and* whose
/// data reads — not simply the first in the list. An unreadable entry is
/// skipped, so a later one the wallet can actually read is used instead:
/// declining rather than failing is what makes the verifier's protocol
/// negotiation work.
///
/// # Errors
///
/// See the match error type — `MatchError` in Rust and Swift,
/// `MatchException` in Kotlin.
#[uniffi::export]
pub fn match_dc_api_request(
    blob: Vec<u8>,
    request_json: String,
) -> Result<FfiMatchOutcome, MatchError> {
    let db = decode(&blob)?;
    match engine::decide_dc_api(&db, request_json.as_bytes()) {
        engine::Read::Decided(decision) => Ok(outcome(&decision)),
        engine::Read::Unsupported(offered) => Err(MatchError::UnsupportedProtocol { offered }),
        engine::Read::Unreadable(reason) => Err(MatchError::Request { reason }),
    }
}

/// Match a bare DCQL query.
///
/// The wallet's own presentation flow receives a DCQL query directly rather
/// than a DC API envelope, so it has no protocol to select and none to fail
/// on. A `zkp_req` query answers nothing here: the nym policy reads the
/// request envelope — whether it is signed, its response mode — which a bare
/// query does not carry; the plan's structural checks remain one
/// `zkp_req_plan` call away.
///
/// # Errors
///
/// See the match error type — `MatchError` in Rust and Swift,
/// `MatchException` in Kotlin.
#[uniffi::export]
pub fn match_dcql(blob: Vec<u8>, dcql_json: String) -> Result<FfiMatchOutcome, MatchError> {
    let db = decode(&blob)?;
    if dcql_json.len() > engine::budget::REQUEST_MAX_BYTES {
        return Err(request_err("request_size_budget_exceeded".to_owned()));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&dcql_json).map_err(|e| request_err(e.to_string()))?;
    let query = DcqlQuery::parse(&parsed).map_err(|e| request_err(e.to_string()))?;
    Ok(outcome(&engine::decide_dcql(&db, &query)))
}

/// Why a `zkp_req` query could not be planned.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ZkpReqPlanError {
    /// The query is structurally broken: the planner's verdict, unchanged.
    ///
    /// This says the request is malformed, never that it cannot be served.
    #[error("invalid zkp_req request ({code}): {reason}")]
    InvalidRequest {
        /// A stable identifier for the defect, the planner's own code:
        /// `query_not_parseable`, `req_missing_or_empty`, `req_ambiguous`,
        /// `item_missing_function_id`, `item_missing_handle`,
        /// `param_wrong_type`, `param_invalid_full_date`, `duplicate_handle`,
        /// `claims_present`, `claim_sets_present`, `req_sets_present`,
        /// `invalid_meta` or `invalid_client_metadata`. Match on this, not on
        /// `reason`.
        code: String,
        /// The planner's message, for logs. Its wording may change.
        reason: String,
    },
}

/// Plan a `zkp_req` credential query, without a blob.
///
/// `credential_query_json` is one Credential Query object (an element of
/// `dcql_query.credentials`), not the whole `dcql_query`. In either rulebook
/// shape: `req` beside `meta`, or `claims: {"_req": [...]}`.
/// `client_metadata_json` is the request's `client_metadata`, if it has one.
///
/// This is the structural check of the verifier-side planner the core crate
/// publishes (superseded on the wallet side by the catalogue in the wallet
/// core, which the matching above already applies; kept because published
/// verifier builds consume it).
///
/// # Errors
///
/// [`ZkpReqPlanError::InvalidRequest`] with the planner's code and reason
/// (`ZkpReqPlanException` in Kotlin). Input that is not JSON is the
/// `query_not_parseable` or `invalid_client_metadata` code.
#[uniffi::export]
pub fn zkp_req_plan(
    credential_query_json: String,
    client_metadata_json: Option<String>,
) -> Result<String, ZkpReqPlanError> {
    let plan = siros_dc_matcher_core::zkp_req::plan(
        &credential_query_json,
        client_metadata_json.as_deref(),
    )
    .map_err(|e| ZkpReqPlanError::InvalidRequest {
        code: e.code().to_owned(),
        reason: e.to_string(),
    })?;
    serde_json::to_string(&plan).map_err(|e| ZkpReqPlanError::InvalidRequest {
        code: "plan_not_serializable".to_owned(),
        reason: e.to_string(),
    })
}

fn decode(blob: &[u8]) -> Result<CredentialDatabase, MatchError> {
    CredentialDatabase::from_cbor(blob).map_err(|e| MatchError::Blob {
        reason: e.to_string(),
    })
}

/// Both the envelope and the query errors only ever get stringified.
fn request_err(reason: String) -> MatchError {
    MatchError::Request { reason }
}

/// The engine's decision as the SDKs read it.
fn outcome(decision: &Decision) -> FfiMatchOutcome {
    let matches = decision
        .queries
        .iter()
        .map(|query| FfiQueryMatch {
            query_id: query.id.clone(),
            credentials: query
                .candidates
                .iter()
                .map(|candidate| matched(&query.id, candidate))
                .collect(),
        })
        .collect();

    let combinations = decision
        .offers
        .iter()
        .map(|offer| {
            let members = offer
                .members
                .iter()
                .filter_map(|member| {
                    decision
                        .queries
                        .get(member.query)?
                        .candidates
                        .get(member.candidate)
                        .map(|candidate| matched(&member.query_id, candidate))
                })
                .collect();
            FfiCombination {
                members,
                purposes: offer.purposes.clone(),
            }
        })
        .collect();

    FfiMatchOutcome {
        matches,
        satisfiable: decision.declined.is_none(),
        combinations,
        dropped: u32::try_from(decision.dropped).unwrap_or(u32::MAX),
        // Exact only if the engine's count was exact *and* it survived the
        // narrowing. A clamped value reported as exact would say u32::MAX
        // combinations were dropped and mean it — the same overstated
        // precision this field exists to prevent, reintroduced by the cast.
        dropped_is_exact: decision.dropped_is_exact
            && usize::try_from(u32::try_from(decision.dropped).unwrap_or(u32::MAX))
                == Ok(decision.dropped),
    }
}

/// One candidate as the SDKs read it.
fn matched(query_id: &str, candidate: &engine::CandidateView) -> FfiMatchedCredential {
    FfiMatchedCredential {
        query_id: query_id.to_owned(),
        credential_id: candidate.credential_id.clone(),
        claims: candidate.claims.clone(),
        capabilities: candidate
            .zkp
            .as_ref()
            .map(|zkp| {
                vec![FfiCapability {
                    system: zkp.system_id.clone(),
                    params: HashMap::new(),
                }]
            })
            .unwrap_or_default(),
        meta: candidate
            .meta
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        zkp_req: candidate.zkp.as_ref().map(|zkp| {
            serde_json::json!({
                "system": zkp.system_id,
                "backend": zkp.backend,
                "option": zkp.option,
            })
            .to_string()
        }),
    }
}
