//! The picker's matching engine: the wallet core's presentation core, run
//! over the registration blob (K2).
//!
//! The retired in-repo evaluator, match profile and purpose module were the
//! second copy of `siros-presentation`'s matching; this crate is what
//! replaced them. What it keeps of this repository is the part that is not
//! matching semantics at all:
//!
//! * the registered blob ([`siros_dc_matcher_core::db`]) — the K1
//!   projection's container, versioned and golden-vector-pinned;
//! * the verifier-side `zkp_req` response validation
//!   ([`siros_dc_matcher_core::zkp_req_response`]), which verifier builds
//!   consume from crates.io and which the wallet core supersedes only when
//!   the verifier migrates.
//!
//! What it delegates is everything the architecture assigns to the wallet
//! core ([`docs/wallet-core-architecture.md`] §7, "Ownership of existing
//! code"):
//!
//! * request intake: [`siros_oid4vp::UnverifiedRequest`];
//! * matching, offers and picks: [`siros_presentation`] — its no-`wallet`
//!   subset, the one the credential picker is specified to run (K2);
//! * purpose lines and proof-statement rows: [`siros_display`];
//! * the nym_auth catalogue, its systems in code and the picker-side
//!   policy: [`siros_zkp_catalogues`].
//!
//! [`docs/wallet-core-architecture.md`]: https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/wallet-core-architecture.md

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests: the engine links into matcher.wasm,
// where a trap is indistinguishable from "no matching credential".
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

pub mod algorithm;
pub mod budget;
pub mod decision;
pub mod projection;

pub use decision::{
    decide_dc_api, decide_dcql, CandidateView, Decision, Declined, NoChoice, OfferMember,
    OfferView, QueryView, Read, ZkpView,
};
pub use projection::{Registered, Registration};
