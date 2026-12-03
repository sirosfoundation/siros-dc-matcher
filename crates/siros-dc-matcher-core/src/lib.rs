//! The published half of the matcher: the credential blob a wallet registers
//! with the platform ([`db`]), and the `zkp_req` planner, response check and
//! proof time the verifier side consumes ([`zkp_req`], [`zkp_req_response`],
//! [`proof_time`]).
//!
//! The matching semantics this crate used to carry — the match profile's
//! rules, the evaluator behind them, the DC API request reader, the purpose
//! lines — retired with the switch to the wallet core's presentation core:
//! one matching implementation, `siros-presentation`'s K2 subset, run by the
//! engine crate of this workspace over this crate's blob. The verifier-side
//! trio stays because published verifier builds consume it from crates.io;
//! the wallet core supersedes it only when the verifier migrates.

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

pub mod base64url;
pub mod db;
pub mod zkp_req;
pub mod zkp_req_response;

#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixtures;
pub mod proof_time;
