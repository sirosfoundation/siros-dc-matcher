//! One matcher decision: from a registered blob and a request to what the
//! shells offer.
//!
//! Both shells render this one model: the wasm binary emits picker entries
//! from it, the FFI builds its match outcome from it. One derivation, or the
//! two disagree about what matched — the drift this engine exists to end.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{json, Map, Value};
use siros_codec::date::Date;
use siros_credential::Instance;
use siros_dc_matcher_core::db::{
    claim_is_disclosable, Capability, CredentialDatabase, ZKP_REQ_CAPABILITY,
};
use siros_dcql::{CredentialQuery, DcqlQuery};
use siros_display::{proof, purpose, Locale};
use siros_oid4vp::{RequestSignature, TransactionDataItem, UnverifiedRequest};
use siros_presentation::{Answer, Asked, Matching, Offer, OfferIndex, Offers, Pick};
use siros_transaction_data::Channel;
use siros_zkp_catalogues::curve::{CircuitCurves, Curve};
use siros_zkp_catalogues::policy::{self, PolicyRule, RequestRefusal};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verifier_id::VerifierIdForm;

use crate::algorithm;
use crate::budget::{self, BudgetError};
use crate::projection::Registered;

/// The protocols the engine reads, in code (R-G8: the retired match
/// profile's parser table). The verifier's negotiation works because an
/// entry the engine cannot read is skipped, so a later one wins.
const REGISTERED: [&str; 3] = [
    "openid4vp-v1-unsigned",
    "openid4vp-v1-signed",
    "openid4vp-v1-multisigned",
];

/// Why a `zkp_req` candidate answered no choice, which the matching reads
/// as "this credential proves nothing here".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoChoice {
    /// The query offered no choice.
    #[error("the zkp_req query offered no choice")]
    Offered,
    /// The credential registered no issuer or no holder-key curve the
    /// circuit catalog names: its circuit cannot be chosen, and none is
    /// assumed.
    #[error("the credential registered no issuer and device curves a circuit names")]
    CurvesUnknown,
    /// No offered system has a circuit for the credential's pair of issuer
    /// and device curves (the circuit catalog's `issuer_curve` and
    /// `device_curve`).
    #[error("no offered system has a circuit for the credential's issuer and device curves")]
    NoCircuit,
}

impl NoChoice {
    /// A stable identifier, for the debug entry.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Offered => "zkp_no_choice",
            Self::CurvesUnknown => "zkp_curves_unknown",
            Self::NoCircuit => "zkp_no_circuit_for_curves",
        }
    }
}

/// How the engine read the request: a decision, or why there is none.
#[derive(Debug, Clone, PartialEq)]
pub enum Read {
    /// The request was read and matched. It may still offer nothing: see
    /// [`Decision::declined`].
    Decided(Decision),
    /// No entry named a protocol the engine reads, with the verifier's
    /// offered list for the error.
    Unsupported(Vec<String>),
    /// An entry named a readable protocol whose data would not read, with
    /// the diagnostic line for the error.
    Unreadable(String),
}

/// One matcher decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// The protocol label of the entry that was read.
    pub protocol: String,
    /// Whether that label says the request arrived signed.
    pub signed: bool,
    /// Per-query candidates, complete within the resource budget: callers
    /// that need "which credentials qualify for this query" read these rather
    /// than unioning the offers. Over-budget requests return no partial view.
    pub queries: Vec<QueryView>,
    /// The offers, one way to satisfy the request each.
    pub offers: Vec<OfferView>,
    /// How many further combinations existed beyond the offers.
    pub dropped: usize,
    /// Whether the dropped count is the true number rather than a floor.
    pub dropped_is_exact: bool,
    /// Why nothing is offered, when nothing is. OpenID4VP 1.0 §6.4: "If the
    /// Wallet cannot deliver all non-optional Credentials requested by the
    /// Verifier according to these rules, it MUST NOT return any
    /// Credential(s)" — offering the half that matched would be worse than
    /// offering nothing.
    pub declined: Option<Declined>,
}

/// Why nothing was offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declined {
    /// A stable identifier for the failure.
    pub code: String,
    /// The diagnostic line, for the debug entry.
    pub message: String,
}

/// The candidates of one credential query.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryView {
    /// The query's `id`.
    pub id: String,
    /// Every credential that satisfies it, in registration order.
    pub candidates: Vec<CandidateView>,
}

/// One credential answering one query.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateView {
    /// The wallet's registered identifier, opaque to the matching.
    pub credential_id: String,
    /// The claim paths this match discloses, `[[namespace, element], …]`;
    /// empty for a `zkp_req` match, which discloses nothing.
    pub claims: Vec<Vec<String>>,
    /// The scalar `meta` values of the query, for the wallet at
    /// presentation time (`ppid_context` above all) — carried, not matched,
    /// exactly as before the switch.
    pub meta: Arc<BTreeMap<String, String>>,
    /// The capability that served the query, for a `zkp_req` match; `None`
    /// for every other format.
    pub capability: Option<Value>,
    /// The `zkp_req` match: the system in code, its proof backend, and the
    /// option chosen.
    pub zkp: Option<ZkpView>,
    /// The display rows for the picker entry: the disclosed claims, or the
    /// proof statements of a `zkp_req` request.
    pub rows: Vec<(String, String)>,
}

/// A `zkp_req` match, as the wallet's metadata reads it.
///
/// The plan JSON the retired evaluator carried is gone with it: the wallet
/// re-plans from its own intake and resolves the pick (`Planned::picked`
/// in the wallet core), so what this carries is the choice — which system,
/// which option — for observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkpView {
    /// The stable identifier of the system in code, e.g.
    /// `urn:circuits:longfellow:nym_auth:v1`.
    pub system_id: String,
    /// The proof backend the system pairs with.
    pub backend: String,
    /// The position of the chosen option among the query's `_req_sets`.
    pub option: usize,
}

/// One way to satisfy the request, as the shells offer it.
#[derive(Debug, Clone, PartialEq)]
pub struct OfferView {
    /// Why the verifier asked for this, each credential set's `purpose`
    /// (§6.2) in display form; empty when the verifier gave no reason.
    pub purposes: Vec<String>,
    /// The purposes joined for the entry disclaimer, `None` when there is
    /// none.
    pub purpose_line: Option<String>,
    /// The members, one entry per credential: a `multiple` query's members
    /// are its every candidate, as before the switch.
    pub members: Vec<OfferMember>,
}

/// One credential of one offer.
#[derive(Debug, Clone, PartialEq)]
pub struct OfferMember {
    /// The query's `id`.
    pub query_id: String,
    /// The position of the query, to find it in [`Decision::queries`].
    pub query: usize,
    /// The position of the candidate among the query's candidates, to find
    /// it in [`QueryView::candidates`].
    pub candidate: usize,
    /// The wallet's registered identifier.
    pub credential_id: String,
    /// Exact position in [`CredentialDatabase::credentials`], for rendering.
    pub registration: usize,
    /// The pick payload (K3): `{"offer": position, "query": id,
    /// "credential": credentialId}`, naming the wallet-state id the blob
    /// registered.
    pub pick: Value,
    /// The picker metadata of the entry (the wasm binary adds the
    /// platform's `verified_origin` beside these).
    pub data: Value,
    /// The display rows: disclosed claims or proof statements.
    pub rows: Vec<(String, String)>,
}

/// Match a full Digital Credentials API request against a registered blob.
///
/// The first entry wins that names a registered protocol and reads; an
/// unreadable entry is skipped so a later one can win, which is what makes
/// the verifier's protocol negotiation work.
#[must_use]
pub fn decide_dc_api(db: &CredentialDatabase, request: &[u8]) -> Read {
    if request.len() > budget::REQUEST_MAX_BYTES {
        return Read::Unreadable("request_size_budget_exceeded".to_owned());
    }
    let Some(found) =
        UnverifiedRequest::first_registered(request, &|label| REGISTERED.contains(&label))
    else {
        return unreadable(request);
    };
    let protocol = found.protocol().label().to_owned();
    let signed = found.signature() == RequestSignature::Signed;
    let asked = Asked::of(&found);
    let policy = policy::admitted(&found, VerifierIdForm::X509SanDns).map(|_| ());
    Read::Decided(run(
        db,
        found.query(),
        protocol,
        signed,
        asked,
        policy,
        found.client_metadata(),
    ))
}

/// Match a bare DCQL query against a registered blob.
///
/// The wallet's own presentation flow receives a DCQL query directly rather
/// than a DC API envelope, so there is no protocol to select and none to
/// fail on. A `zkp_req` query refuses here: the nym policy reads the
/// request envelope (whether it is signed, its response mode), which a bare
/// query does not carry — the plan's structural checks remain one
/// `zkp_req::plan` call away in the core crate.
#[must_use]
pub fn decide_dcql(db: &CredentialDatabase, dcql: &DcqlQuery) -> Decision {
    let bare = BareQuery { query: dcql };
    let asked = Asked::of(&bare);
    run(
        db,
        dcql,
        String::new(),
        false,
        asked,
        // The first rule the policy checks is the signature: a bare query
        // arrived unsigned by construction.
        Err(RequestRefusal::Policy(PolicyRule::Unsigned)),
        // A bare query carries no client metadata: no algorithm constraints.
        None,
    )
}

/// The request as a bare query: no envelope, no signature, no transaction
/// data. The wallet core's matching reads it like any other request.
struct BareQuery<'a> {
    query: &'a DcqlQuery,
}

impl siros_presentation::MatchRequest for BareQuery<'_> {
    fn dcql_query(&self) -> &DcqlQuery {
        self.query
    }

    fn client_metadata(&self) -> Option<&Value> {
        None
    }

    fn transaction_data(&self) -> &[TransactionDataItem] {
        // The picker defers the transaction data it cannot verify to the
        // wallet (K2): a bare query carries none.
        &[]
    }

    fn signature(&self) -> RequestSignature {
        RequestSignature::Unsigned
    }

    fn channel(&self) -> Channel {
        Channel::DcApi
    }
}

/// Distinguish, for the errors the shells report, why no entry was read.
fn unreadable(request: &[u8]) -> Read {
    let Ok(parsed) = serde_json::from_slice::<Value>(request) else {
        return Read::Unsupported(Vec::new());
    };
    let Some(entries) = parsed.get("requests").and_then(Value::as_array) else {
        return Read::Unsupported(Vec::new());
    };
    let offered: Vec<String> = entries
        .iter()
        .filter_map(|entry| Some(entry.get("protocol")?.as_str()?.to_owned()))
        .collect();
    if offered.is_empty() {
        return Read::Unsupported(offered);
    }
    // "Unsupported protocol" only when that is what happened: an entry
    // naming a registered protocol whose data would not read is a request
    // error, not a negotiation one — or a caller debugging a malformed
    // signed request is sent to look at its protocol list.
    if !offered
        .iter()
        .any(|label| REGISTERED.contains(&label.as_str()))
    {
        return Read::Unsupported(offered);
    }
    let mut reasons = Vec::new();
    for entry in entries {
        let (Some(label), Some(data)) = (
            entry.get("protocol").and_then(Value::as_str),
            entry.get("data"),
        ) else {
            continue;
        };
        if let Err(reason) = UnverifiedRequest::read(label, data) {
            reasons.push(format!("{label}: {}", reason.reason()));
        }
    }
    Read::Unreadable(reasons.join(" | "))
}

/// A bounded refusal with no candidate or offer allocation.
fn budget_exceeded(protocol: String, signed: bool, error: BudgetError) -> Decision {
    Decision {
        protocol,
        signed,
        queries: Vec::new(),
        offers: Vec::new(),
        dropped: 0,
        dropped_is_exact: true,
        declined: Some(Declined {
            code: error.code().to_owned(),
            message: error.to_string(),
        }),
    }
}

/// The matching, offers and views of one request.
fn run(
    db: &CredentialDatabase,
    query: &DcqlQuery,
    protocol: String,
    signed: bool,
    asked: Asked<'_>,
    policy: Result<(), RequestRefusal>,
    client_metadata: Option<&Value>,
) -> Decision {
    if let Err(error) = budget::check_query(query) {
        return budget_exceeded(protocol, signed, error);
    }
    let credentials: Vec<Registered> = db
        .credentials
        .iter()
        .enumerate()
        .filter_map(|(index, stored)| Registered::at(stored, index))
        .collect();
    let (systems, date) = proof_inputs(db);

    let answered = Matching::new(asked, &credentials, &(), &[], &systems, date, policy).answer(
        |credential, _admission, zkp| {
            // The picker cannot test a held attestation (A2's credential
            // tests are the wallet's); it takes the first choice the query
            // offers (K2) whose system has a circuit for the credential's
            // issuer and device curves, as the circuit catalog pairs them.
            if zkp.choices().is_empty() {
                return Err(NoChoice::Offered);
            }
            let curves = circuit_curves(credential.stored()).ok_or(NoChoice::CurvesUnknown)?;
            zkp.choices()
                .iter()
                .find(|choice| choice.system().curves() == curves)
                .cloned()
                .ok_or(NoChoice::NoCircuit)
        },
    );

    // The verifier's algorithm constraints (OpenID4VP 1.0, Appendix B), per
    // query and candidate: a candidate they refuse is in no view and no
    // offer. The wallet core's matching does not read them yet; see the
    // `algorithm` module.
    let verdicts: Vec<Vec<Result<(), algorithm::Refusal>>> = answered
        .queries()
        .iter()
        .map(|answers| {
            answers
                .candidates()
                .iter()
                .map(|candidate| {
                    algorithm::check(
                        client_metadata,
                        answers.query(),
                        &algorithm::Algorithms::of(candidate.credential().stored()),
                    )
                })
                .collect()
        })
        .collect();
    let mut candidate_count = 0usize;
    for verdicts in &verdicts {
        let eligible = verdicts.iter().filter(|verdict| verdict.is_ok()).count();
        if eligible > budget::MAX_CANDIDATES_PER_QUERY {
            return budget_exceeded(protocol, signed, BudgetError::Candidates);
        }
        candidate_count = candidate_count.saturating_add(eligible);
        if candidate_count > budget::MAX_CANDIDATES_PER_REQUEST {
            return budget_exceeded(protocol, signed, BudgetError::Candidates);
        }
    }
    let eligible = |query: usize, candidate: usize| {
        verdicts
            .get(query)
            .and_then(|verdicts| verdicts.get(candidate))
            .is_some_and(Result::is_ok)
    };

    // Per-query views, complete within the checked candidate budget.
    // `positions` maps a candidate of the matching to its place in the view.
    let mut positions: Vec<Vec<Option<usize>>> = Vec::with_capacity(verdicts.len());
    let queries: Vec<QueryView> = answered
        .indexed()
        .map(|(index, answers)| {
            let meta = scalar_meta(answers.query());
            let mut placed = Vec::with_capacity(answers.candidates().len());
            let mut candidates = Vec::new();
            for (position, candidate) in answers.candidates().iter().enumerate() {
                if eligible(index.value(), position) {
                    placed.push(Some(candidates.len()));
                    candidates.push(candidate_view(candidate, answers, &meta));
                } else {
                    placed.push(None);
                }
            }
            positions.push(placed);
            QueryView {
                id: answers.id().as_str().to_owned(),
                candidates,
            }
        })
        .collect();

    // The offers, what the picker shows: one way to satisfy the request
    // each, over the candidates the algorithm constraints leave. The v1
    // blob carries no transaction-data definitions, and the wallet defers
    // what the picker cannot verify to its own selection (K2).
    let offered = Offers::of(&answered, |query, candidate| {
        eligible(query.value(), candidate.value())
    });

    // The wallet re-plans without the algorithm lists (the wallet core does
    // not read them yet) and keeps its first `MAX_OFFERS` offers; a pick it
    // finds in none of them fails as `pick_unmatched`. Until the wallet core
    // applies the lists, an offer is kept only when one of the wallet's own
    // offers holds every member.
    let refused_any = verdicts.iter().flatten().any(Result::is_err);
    let wallets = refused_any.then(|| Offers::of(&answered, |_, _| true));
    let kept: Vec<&Offer> = offered
        .offers()
        .iter()
        .filter(|offer| {
            wallets
                .as_ref()
                .is_none_or(|wallets| wallets.offers().iter().any(|wallet| holds(wallet, offer)))
        })
        .collect();
    let beyond_cap = kept.len() < offered.offers().len();

    let mut views: Vec<OfferView> = Vec::with_capacity(kept.len());
    for (position, offer) in kept.into_iter().enumerate() {
        let mut members: Vec<OfferMember> = Vec::new();
        for member in offer.members() {
            let Some(answers) = answered.answers(member.query()) else {
                continue;
            };
            let query_id = answers.id().clone();
            for candidate in member.candidates() {
                if let Some(found) = answers.candidate(*candidate) {
                    // The candidate's place in its query's view: every
                    // member of an offer is eligible, so it has one.
                    let Some(placed) = positions
                        .get(member.query().value())
                        .and_then(|placed| placed.get(candidate.value()).copied().flatten())
                    else {
                        continue;
                    };
                    let view = queries
                        .get(member.query().value())
                        .and_then(|query| query.candidates.get(placed));
                    let (Some(view), Some(pick)) = (
                        view,
                        answers.candidate(*candidate).map(|found| {
                            Pick::new(
                                OfferIndex::new(position),
                                query_id.clone(),
                                found.credential().entry().credential_id(),
                            )
                            .to_json()
                        }),
                    ) else {
                        continue;
                    };
                    members.push(OfferMember {
                        query_id: query_id.as_str().to_owned(),
                        query: member.query().value(),
                        candidate: placed,
                        credential_id: found.credential().id().to_owned(),
                        registration: found.credential().registration(),
                        pick,
                        data: entry_data(view, &protocol, position, query_id.as_str()),
                        rows: view.rows.clone(),
                    });
                }
            }
        }
        views.push(OfferView {
            purposes: offer.purposes().iter().map(purpose::display).collect(),
            purpose_line: purpose::line(offer.purposes()),
            members,
        });
    }

    let declined = if views.is_empty() {
        Some(if beyond_cap {
            Declined {
                code: "offer_beyond_wallet_cap".to_owned(),
                message: "every offer the algorithm lists leave is beyond the wallet's offer cap"
                    .to_owned(),
            }
        } else {
            declined(&answered, &verdicts, db)
        })
    } else {
        None
    };
    let dropped = offered.unexamined();
    Decision {
        protocol,
        signed,
        queries,
        offers: views,
        dropped: dropped.count(),
        dropped_is_exact: dropped.is_exact(),
        declined,
    }
}

/// Whether the wallet's offer `wallet` holds every member of `offer`: the
/// same queries, with every candidate `offer` names.
fn holds(wallet: &Offer, offer: &Offer) -> bool {
    offer.members().iter().all(|member| {
        wallet.members().iter().any(|own| {
            own.query() == member.query()
                && member
                    .candidates()
                    .iter()
                    .all(|candidate| own.candidates().contains(candidate))
        })
    })
}

/// Why nothing was offered, from the matching's own refusal when there is
/// one: the debug entry names a reason a developer can act on.
fn declined(
    answered: &siros_presentation::Answered<'_, Registered<'_>, NoChoice>,
    verdicts: &[Vec<Result<(), algorithm::Refusal>>],
    db: &CredentialDatabase,
) -> Declined {
    for answers in answered.queries() {
        if let Some(refusal) = answers.refusal() {
            return Declined {
                code: refusal.code().to_owned(),
                message: refusal.to_string(),
            };
        }
    }
    // A candidate the verifier's algorithm constraints refused, or a
    // credential no circuit proves for: the reason a developer can act on.
    if let Some(refusal) = verdicts.iter().flatten().find_map(|verdict| verdict.err()) {
        return Declined {
            code: refusal.code().to_owned(),
            message: refusal.message().to_owned(),
        };
    }
    for answers in answered.queries() {
        for excluded in answers.excluded() {
            if let siros_presentation::Exclusion::Unproven(reason) = excluded.reason() {
                return Declined {
                    code: reason.code().to_owned(),
                    message: reason.to_string(),
                };
            }
        }
    }
    Declined {
        code: "no_offer".to_owned(),
        message: format!(
            "satisfiable but zero offers ({} registered)",
            db.credentials.len()
        ),
    }
}

/// One query's candidate as the shells read it.
fn candidate_view(
    candidate: &siros_presentation::Candidate<Registered<'_>>,
    answers: &siros_presentation::Answers<'_, Registered<'_>, NoChoice>,
    meta: &Arc<BTreeMap<String, String>>,
) -> CandidateView {
    match candidate.answer() {
        Answer::Claims(claims) => {
            let pointers: Vec<Vec<String>> = claims
                .pointers()
                .iter()
                .map(|path| {
                    path.components()
                        .iter()
                        .map(|component| component.as_key().unwrap_or_default().to_owned())
                        .collect()
                })
                .collect();
            CandidateView {
                credential_id: candidate.credential().id().to_owned(),
                claims: pointers,
                meta: meta.clone(),
                capability: None,
                zkp: None,
                rows: claims_rows(candidate.credential().stored(), claims),
            }
        }
        Answer::Proof(choice) => {
            let Some(zkp) = answers.zkp() else {
                return CandidateView {
                    credential_id: candidate.credential().id().to_owned(),
                    claims: Vec::new(),
                    meta: meta.clone(),
                    capability: None,
                    zkp: None,
                    rows: Vec::new(),
                };
            };
            let rows = match zkp.option(choice) {
                Ok(option) => wordless()
                    .and_then(|language| {
                        proof::rows(zkp.query().query(), option, &language, &|_| None).ok()
                    })
                    .unwrap_or_default()
                    .iter()
                    .map(|field| {
                        (
                            field.name().as_str().to_owned(),
                            field
                                .value()
                                .map(|value| value.as_str().to_owned())
                                .unwrap_or_default(),
                        )
                    })
                    .collect::<Vec<_>>(),
                Err(_) => Vec::new(),
            };
            CandidateView {
                credential_id: candidate.credential().id().to_owned(),
                claims: Vec::new(),
                meta: meta.clone(),
                capability: Some(registered_capability(choice.system())),
                zkp: Some(ZkpView {
                    system_id: system_id(choice.system()).to_owned(),
                    backend: choice.backend().as_str().to_owned(),
                    option: choice.option().value(),
                }),
                rows,
            }
        }
    }
}

/// The rows of a claims match: the claims this match discloses, as
/// `(display name, display value)` — only those the request selects, never
/// every claim the credential holds.
fn claims_rows(
    stored: &siros_dc_matcher_core::db::Credential,
    claims: &siros_presentation::Claims,
) -> Vec<(String, String)> {
    let mut rows = Vec::with_capacity(claims.pointers().len());
    for pointer in claims.pointers() {
        let wanted: Option<Vec<&str>> = pointer.components().iter().map(|c| c.as_key()).collect();
        let Some(wanted) = wanted else {
            continue;
        };
        if let Some(found) = stored.claims.iter().find(|claim| {
            claim_is_disclosable(stored, claim)
                && claim
                    .path
                    .iter()
                    .map(String::as_str)
                    .eq(wanted.iter().copied())
        }) {
            let value = found.display_value.clone().unwrap_or_else(|| {
                found
                    .value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| found.value.to_string())
            });
            rows.push((found.display.clone(), value));
        }
    }
    rows
}

/// The entry metadata of one offered member, the contract the wallet app
/// reads, carried across the switch. The wasm binary adds the platform's
/// `verified_origin` beside these.
fn entry_data(candidate: &CandidateView, protocol: &str, position: usize, query_id: &str) -> Value {
    let mut data = Map::new();
    data.insert(
        "matcher".to_owned(),
        Value::String("siros-dc-matcher".into()),
    );
    data.insert("protocol".to_owned(), Value::String(protocol.to_owned()));
    data.insert("position".to_owned(), json!(position));
    data.insert("query_id".to_owned(), Value::String(query_id.to_owned()));
    data.insert(
        "credential_id".to_owned(),
        Value::String(candidate.credential_id.clone()),
    );
    data.insert("claims".to_owned(), json!(candidate.claims));
    // Always present, empty for a plain claims match: the wallet app reads
    // the member and an absent one is a contract change, not a saving.
    data.insert(
        "capabilities".to_owned(),
        candidate
            .capability
            .clone()
            .map_or_else(|| json!([]), |capability| json!([capability])),
    );
    if let Some(zkp) = &candidate.zkp {
        data.insert(
            "zkp_req".to_owned(),
            json!({
                "system": zkp.system_id,
                "backend": zkp.backend,
                "option": zkp.option,
            }),
        );
    }
    Value::Object(data)
}

/// The registered capability shape of a system in code, for the wallet's
/// metadata: the system's stable identifier and the backend it pairs
/// with — its parameters retired with the match profile (the system's code
/// knows its circuits and functions, N5).
///
/// The same object in the wasm binary's entry metadata and the FFI's
/// matched record: one derivation, or the two shells disagree — the drift
/// the engine exists to end.
fn registered_capability(system: NymAuthSystem) -> Value {
    json!({
        "system": system_id(system),
        "backend": backend_id(system),
        "params": {},
    })
}

/// The proof backend a system pairs with.
fn backend_id(system: NymAuthSystem) -> &'static str {
    match system {
        NymAuthSystem::LongfellowV1 => "longfellow-libzk-v1",
        NymAuthSystem::VegaV1 => "vega-v1",
    }
}

/// The scalar `meta` values of a query, for the wallet at presentation
/// time. Objects and arrays stay out: the wallet reads single values
/// (`doctype_value`, `ppid_context`), and a multi-valued one is the
/// request's list to hold, not the credential's.
fn scalar_meta(query: &CredentialQuery) -> Arc<BTreeMap<String, String>> {
    let mut meta = BTreeMap::new();
    for (key, value) in query.meta() {
        let scalar = match value {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        };
        if let Some(scalar) = scalar {
            meta.insert(key.clone(), scalar);
        }
    }
    Arc::new(meta)
}

/// The issuer and device curves of a registered mdoc, as the circuit
/// catalog names them; `None` when either is unregistered or no curve a
/// circuit is built for.
///
/// The issuer curve follows wallet-core's own rule for the IssuerAuth
/// header (`Curve::of_cose_algorithm`: `-7` is P-256, `-35` P-384), so the
/// picker offers no proof over a header the wallet's ZK path does not read;
/// a registered `issuer_crv` must agree with it.
fn circuit_curves(stored: &siros_dc_matcher_core::db::Credential) -> Option<CircuitCurves> {
    if stored.format != "mso_mdoc" {
        return None;
    }
    let algorithms = algorithm::Algorithms::of(stored);
    let issuer = Curve::of_cose_algorithm(algorithms.issuer_alg?.parse().ok()?)?;
    if algorithms
        .issuer_crv
        .is_some_and(|crv| crv != issuer.catalog_name())
    {
        return None;
    }
    let device = Curve::of_catalog_name(algorithm::holder_curve(&stored.format, &algorithms)?)?;
    Some(CircuitCurves { issuer, device })
}

/// The language of the picker's proof statement rows.
///
/// The wording of a feature is the rulebook's presentation vocabulary (G9),
/// which `siros-zkp-catalogues` declares behind its `credential` feature —
/// the crypto half the picker does not link. Until the vocabulary is
/// reachable without it, the rows take wallet-core's own wordless fallback:
/// the `fn_id` as the label, never a copy of the rulebook's text kept here.
/// With no wording to look up, the language is never consulted.
fn wordless() -> Option<Locale> {
    Locale::parse("en").ok()
}

/// The proof systems the registration carries, and the proof date the
/// matching pairs them at.
///
/// The registered [`ZKP_REQ_CAPABILITY`] entries name their systems; the
/// rest of their parameters retired with the match profile (the systems in
/// code know their circuits, their functions and their backends). A blob
/// registered before it carried a date offers no `zkp_req` credential:
/// the age bounds of a proof need one, and inventing one would offer a
/// proof the wallet may not be able to make. Fail closed.
fn proof_inputs(db: &CredentialDatabase) -> (Vec<NymAuthSystem>, Date) {
    let Some(registered) = db.registered.as_deref().and_then(Date::parse) else {
        return (Vec::new(), Date::FIRST);
    };
    let systems: Vec<NymAuthSystem> = db
        .profile
        .capabilities
        .get(ZKP_REQ_CAPABILITY)
        .into_iter()
        .flatten()
        .filter_map(|capability| system_of(&capability.system))
        .collect();
    (systems, registered)
}

/// The system in code a registered capability names, by its own words: a
/// registration that names neither longfellow nor vega names no system the
/// catalogue holds.
fn system_of(registered: &str) -> Option<NymAuthSystem> {
    if registered.contains("longfellow") {
        Some(NymAuthSystem::LongfellowV1)
    } else if registered.contains("vega") {
        Some(NymAuthSystem::VegaV1)
    } else {
        None
    }
}

/// The stable identifier of a system in code.
fn system_id(system: NymAuthSystem) -> &'static str {
    match system {
        NymAuthSystem::LongfellowV1 => "urn:circuits:longfellow:nym_auth:v1",
        NymAuthSystem::VegaV1 => "urn:circuits:vega:nym_auth:v1",
    }
}

/// Silence the unused-import lint path for the capability record the
/// registered systems once carried: the blob's own [`Capability`] type
/// stays public for the builders, and the engine reads its `system` words
/// alone.
#[allow(dead_code)]
fn retired(capability: &Capability) -> bool {
    system_of(&capability.system).is_some()
}
