//! Resource budgets for untrusted matcher requests.
//!
//! These are availability limits, not protocol validity rules. Exceeding one
//! fails closed before candidate views and their display metadata are built.

use serde_json::Value;
use siros_dcql::DcqlQuery;

/// Largest whole DC API envelope or bare DCQL JSON input.
pub const REQUEST_MAX_BYTES: usize = 1024 * 1024;
/// Most credential queries in one request.
pub const MAX_CREDENTIAL_QUERIES: usize = 64;
/// Most claims in one credential query.
pub const MAX_CLAIMS_PER_QUERY: usize = 128;
/// Most claims across a whole request.
pub const MAX_CLAIMS_PER_REQUEST: usize = 512;
/// Most path components in one claim pointer.
pub const MAX_PATH_COMPONENTS: usize = 16;
/// Largest text path component.
pub const MAX_PATH_COMPONENT_BYTES: usize = 256;
/// Most entries in one `values` filter.
pub const MAX_VALUES_PER_CLAIM: usize = 64;
/// Largest scalar `meta` projection of one query.
pub const MAX_METADATA_BYTES_PER_QUERY: usize = 16 * 1024;
/// Largest aggregate scalar `meta` projection of a request.
pub const MAX_METADATA_BYTES_PER_REQUEST: usize = 64 * 1024;
/// Most rendered candidates in one query.
pub const MAX_CANDIDATES_PER_QUERY: usize = 256;
/// Most rendered candidates across a request.
pub const MAX_CANDIDATES_PER_REQUEST: usize = 1024;

/// A matcher input which exceeds its availability budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// Too many credential queries.
    #[error("too many credential queries")]
    Queries,
    /// Too many claims in one query or the request.
    #[error("too many requested claims")]
    Claims,
    /// A path is too deep or has an overlong component.
    #[error("a requested claim path is too large")]
    Path,
    /// A `values` filter has too many entries.
    #[error("a values filter is too large")]
    Values,
    /// Scalar metadata exceeds its per-query or aggregate budget.
    #[error("scalar query metadata is too large")]
    Metadata,
    /// Candidate rendering exceeds its per-query or aggregate budget.
    #[error("candidate rendering is too large")]
    Candidates,
}

impl BudgetError {
    /// Stable diagnostic code returned by both matcher shells.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Queries => "query_count_budget_exceeded",
            Self::Claims => "claim_count_budget_exceeded",
            Self::Path => "claim_path_budget_exceeded",
            Self::Values => "claim_values_budget_exceeded",
            Self::Metadata => "metadata_budget_exceeded",
            Self::Candidates => "candidate_budget_exceeded",
        }
    }
}

/// Check all request-shape budgets before matching allocates candidate state.
pub fn check_query(query: &DcqlQuery) -> Result<(), BudgetError> {
    if query.credentials().len() > MAX_CREDENTIAL_QUERIES {
        return Err(BudgetError::Queries);
    }
    let mut claim_count = 0usize;
    let mut metadata_bytes = 0usize;
    for credential in query.credentials() {
        if credential.claims().len() > MAX_CLAIMS_PER_QUERY {
            return Err(BudgetError::Claims);
        }
        claim_count = claim_count.saturating_add(credential.claims().len());
        if claim_count > MAX_CLAIMS_PER_REQUEST {
            return Err(BudgetError::Claims);
        }
        for claim in credential.claims() {
            let components = claim.path().components();
            if components.len() > MAX_PATH_COMPONENTS
                || components.iter().any(|component| {
                    component
                        .as_key()
                        .is_some_and(|key| key.len() > MAX_PATH_COMPONENT_BYTES)
                })
            {
                return Err(BudgetError::Path);
            }
            if claim
                .values()
                .is_some_and(|values| values.len() > MAX_VALUES_PER_CLAIM)
            {
                return Err(BudgetError::Values);
            }
        }
        let mut query_metadata = 0usize;
        for (key, value) in credential.meta() {
            let size = match value {
                Value::String(text) => text.len(),
                Value::Number(number) => number.to_string().len(),
                Value::Bool(flag) => flag.to_string().len(),
                Value::Null | Value::Array(_) | Value::Object(_) => 0,
            };
            query_metadata = query_metadata.saturating_add(key.len().saturating_add(size));
        }
        if query_metadata > MAX_METADATA_BYTES_PER_QUERY {
            return Err(BudgetError::Metadata);
        }
        metadata_bytes = metadata_bytes.saturating_add(query_metadata);
        if metadata_bytes > MAX_METADATA_BYTES_PER_REQUEST {
            return Err(BudgetError::Metadata);
        }
    }
    Ok(())
}
