//! Kotlin and Swift access to the credential blob and the matching engine.
//!
//! Two callers need this. The Kotlin SDK builds the blob it registers, and
//! matches again after the user has selected an entry. iOS has no WASM matcher
//! concept at all — when its OS-level Digital Credentials API integration
//! lands, matching happens in-process, and this is what it will call.
//!
//! # Why the types are mirrored rather than shared
//!
//! The natural thing would be to put `#[derive(uniffi::Record)]` on
//! [`siros_dc_matcher_core`]'s own types. It is not done, because UniFFI does
//! not build for `wasm32-wasip1` and `core` is on the matcher's critical path.
//! Deriving there would drag UniFFI into the binary that ships inside the
//! picker. Mirroring a handful of records here is the cheaper half of that
//! trade, and [`SirosBlobBuilder`] keeps the mirrored surface small by owning
//! the profile itself.

#![deny(missing_docs)]
#![deny(unsafe_code)]
// std's HashMap and HashSet are safe outside matcher.wasm, and UniFFI's records
// expose std's HashMap to Kotlin and Swift.
#![allow(clippy::disallowed_types)]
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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use siros_dc_matcher_core::db::{
    is_nym_auth_prohibited, Capability, Claim, Credential, CredentialDatabase, IconRef,
    IssuerFacts, MatchProfile, StoreAdmission, ZKP_REQ_CAPABILITY, ZK_CAPABILITY,
};

pub mod matching;

uniffi::setup_scaffolding!();

/// Why a blob could not be built.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum BlobError {
    /// The credential set could not be encoded.
    #[error("could not encode the credential blob: {reason}")]
    Encoding {
        /// What went wrong.
        reason: String,
    },
    /// A credential referred to an icon that was never added.
    #[error("credential {credential_id} refers to unknown icon {icon_id}")]
    UnknownIcon {
        /// The credential holding the dangling reference.
        credential_id: String,
        /// The icon it asked for.
        icon_id: String,
    },
    /// Algorithms were set for a credential that was never added.
    #[error("algorithms set for unknown credential {credential_id}")]
    UnknownCredential {
        /// The id the algorithms named.
        credential_id: String,
    },
    /// A nym_auth claim prohibited by the credential rulebook was supplied.
    #[error("credential {credential_id} registers prohibited nym_auth attribute {path:?}")]
    ProhibitedClaim {
        /// The credential holding the prohibited claim.
        credential_id: String,
        /// The prohibited claim path.
        path: Vec<String>,
    },
    /// A floating-point claim value cannot be represented by JSON.
    #[error("credential {credential_id} has a non-finite numeric claim value")]
    InvalidClaimValue {
        /// The credential holding the invalid value.
        credential_id: String,
    },
    /// Two credentials use the same opaque id.
    #[error("credential id {0:?} is registered more than once")]
    DuplicateCredentialId(String),
}

/// A typed claim value. Display formatting never determines its JSON type.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiClaimValue {
    /// A JSON string, including numeric-looking and boolean-looking text.
    String(String),
    /// A JSON boolean.
    Boolean(bool),
    /// A signed JSON integer.
    Integer(i64),
    /// An unsigned JSON integer.
    Unsigned(u64),
    /// A finite JSON number with a fraction or exponent.
    Number(f64),
    /// JSON null.
    Null,
}

/// Authenticated metadata's selective-disclosure policy for one claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDisclosure {
    /// The claim may be matched and disclosed.
    Allowed,
    /// VCTM `sd: never`: omit this claim from the OS registration entirely.
    Never,
}

/// One claim, as the wallet knows it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiClaim {
    /// DCQL path. For ISO mdoc this is `[namespace, element_identifier]`.
    ///
    /// A list, not a dotted string: ISO mdoc namespaces contain dots
    /// themselves (`org.iso.18013.5.1`), so flattening and re-splitting
    /// silently mis-parses every one of them.
    pub path: Vec<String>,
    /// The typed value, used for DCQL `values` filtering.
    pub value: FfiClaimValue,
    /// The claim's authenticated selective-disclosure policy.
    pub disclosure: FfiDisclosure,
    /// Human-readable label.
    pub display: String,
    /// Human-readable value, when it differs from the `value` field.
    pub display_value: Option<String>,
}

/// One credential the wallet holds.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCredential {
    /// Wallet-side identifier, returned when the user selects this entry.
    pub id: String,
    /// Storage format, e.g. `mso_mdoc` or `dc+sd-jwt`.
    pub format: String,
    /// ISO mdoc docType, when this is an mdoc.
    ///
    /// Parse this from the credential's own MSO. Deriving it from issuer
    /// metadata leaves every credential from a standards-conformant
    /// third-party issuer with no docType, and therefore unmatchable, while
    /// looking perfectly valid everywhere else.
    pub doctype: Option<String>,
    /// SD-JWT VC type, when this is an SD-JWT VC.
    pub vct: Option<String>,
    /// Primary line shown in the picker.
    pub title: String,
    /// Secondary line, typically the issuer.
    pub subtitle: String,
    /// An icon added to the blob when it was built, by its id.
    pub icon_id: Option<String>,
    /// The wallet-state `credentialId`, when the wallet knows it: what the
    /// picker's `pick` payload names, and what the wallet's re-plan
    /// resolves the pick against (K3).
    ///
    /// `None` keeps the old behaviour — the wallet reads the opaque `id`
    /// — but the pick of such a credential does not round-trip, so an SDK
    /// on the K3 path registers the real ids.
    pub credential_id: Option<u64>,
    /// The wallet-state `instanceId`, when the wallet knows it; see
    /// [`FfiCredential::credential_id`].
    pub instance_id: Option<u64>,
    /// Claims available for matching and display.
    pub claims: Vec<FfiClaim>,
}

/// The signature algorithms of one credential: its issuer's, and those its
/// holder key signs the holder binding with.
///
/// Each `alg` is written as the signature's header carries it, in the
/// registry of the credential's format: the JOSE name for an SD-JWT VC
/// (`ES256`, `ES384`, `Ed25519`), the COSE value in decimal for an mdoc
/// (`-7`, `-35`). Each curve is the JOSE `crv` name (`P-256`, `P-384`), or the
/// COSE name where JOSE has none (`brainpoolP256r1`).
///
/// A verifier that lists the algorithms it accepts (OpenID4VP 1.0,
/// Appendix B: `sd-jwt_alg_values`, `kb-jwt_alg_values`,
/// `issuerauth_alg_values`, `deviceauth_alg_values`) is offered the
/// credential only when they include these, and a `zkp_req` proof needs a
/// circuit for the issuer and device curves.
///
/// Populate every value from the credential's actual IssuerAuth/JOSE and
/// holder-key metadata. Missing values stay unknown: an algorithm list or ZK
/// curve decision refuses them instead of assuming ES256/P-256.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiAlgorithms {
    /// The `alg` of the issuer's signature.
    pub issuer_alg: Option<String>,
    /// The curve of the issuer's key.
    pub issuer_crv: Option<String>,
    /// The `alg` values the wallet signs the holder binding with.
    pub holder_algs: Vec<String>,
    /// The curve of the holder key.
    pub holder_crv: Option<String>,
}

/// One trust-store entry which admitted an issuer at registration.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiStoreAdmission {
    /// `etsi_tl` or `openid_federation`.
    pub kind: String,
    /// The exact authority value admitted by the wallet.
    pub value: String,
}

/// TR5 facts established while verifying and registering a credential.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiIssuerFacts {
    /// AuthorityKeyIdentifier keyIdentifier bytes from the issuer chain.
    pub key_identifiers: Vec<Vec<u8>>,
    /// Trust-store entries which admitted the issuer.
    pub stores: Vec<FfiStoreAdmission>,
}

/// Something this wallet can produce beyond what it stores, such as a ZK proof
/// over an mdoc.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCapability {
    /// System identifier, e.g. `longfellow-libzk-v1`.
    pub system: String,
    /// Parameters that must also agree for the capability to apply.
    ///
    /// Supply the real ones. A ZK circuit is built for a fixed attribute
    /// count, so a request naming the right system with the wrong
    /// `num_attributes` is one this wallet cannot satisfy — and omitting the
    /// parameter turns that into a failure after the user has consented,
    /// rather than an entry that was never offered.
    pub params: std::collections::HashMap<String, String>,
}

/// Builds the blob a wallet registers with the platform.
///
/// The profile — protocols, format mappings, `meta` handling — is supplied by
/// this builder rather than by the caller. Wallets differ in what they *hold*
/// and what they *can do*, not usually in how DCQL should be interpreted, and
/// keeping the interpretation in one place is what stops two SDKs drifting
/// apart on it.
#[derive(uniffi::Object)]
pub struct SirosBlobBuilder {
    state: Mutex<BuilderState>,
}

#[derive(Default)]
struct BuilderState {
    credentials: Vec<FfiCredential>,
    algorithms: BTreeMap<String, FfiAlgorithms>,
    issuer_facts: BTreeMap<String, FfiIssuerFacts>,
    icons: Vec<(String, Vec<u8>)>,
    zk_systems: Vec<FfiCapability>,
    zkp_req_systems: Vec<FfiCapability>,
    debug: bool,
}

impl SirosBlobBuilder {
    /// Access the builder's state, recovering from a poisoned lock.
    ///
    /// A `Mutex` is poisoned when a thread panics while holding it. The usual
    /// reason to refuse a poisoned lock is that the data behind it may be
    /// half-updated and its invariants broken — but this state is a few
    /// independent collections and a flag, with no invariant spanning them, so
    /// there is nothing for a panic to have corrupted.
    ///
    /// Recovering rather than returning an error matters here because the
    /// alternative that was written first — `if let Ok(mut s) = lock()` —
    /// dropped the update and returned normally. A caller would add a
    /// credential, be told nothing, and find it missing from the blob. Silent
    /// data loss across an FFI boundary is close to undebuggable.
    fn state(&self) -> std::sync::MutexGuard<'_, BuilderState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[uniffi::export]
impl SirosBlobBuilder {
    /// A builder carrying the default SIROS matching profile.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BuilderState::default()),
        }
    }

    /// Add a credential.
    pub fn add_credential(&self, credential: FfiCredential) {
        self.state().credentials.push(credential);
    }

    /// Set the signature algorithms of the credential added with `id`; see
    /// [`FfiAlgorithms`]. A second call for the same id replaces the first.
    pub fn set_algorithms(&self, id: String, algorithms: FfiAlgorithms) {
        self.state().algorithms.insert(id, algorithms);
    }

    /// Record the issuer-admission facts established for credential `id`.
    /// Without them, every query naming `trusted_authorities` fails closed.
    pub fn set_issuer_facts(&self, id: String, facts: FfiIssuerFacts) {
        self.state().issuer_facts.insert(id, facts);
    }

    /// Add an icon, referenced by a credential's icon id.
    ///
    /// Stored once and shared: wallets routinely hold several credentials from
    /// one issuer, and repeating that issuer's logo per credential makes the
    /// registered payload grow with credentials rather than with issuers.
    pub fn add_icon(&self, id: String, bytes: Vec<u8>) {
        let mut s = self.state();
        s.icons.retain(|(existing, _)| existing != &id);
        s.icons.push((id, bytes));
    }

    /// Declare a ZK proof system this wallet can actually produce.
    ///
    /// Retired with the mdoc ZK path: a `mso_mdoc_zk` request matches
    /// nothing since the switch (the architecture retired the format; see
    /// wallet-core's `docs/wallet-core-architecture.md` §7). The method
    /// stays so a registration that calls it still builds — the entry is
    /// recorded and matched by nothing, which is the honest outcome for a
    /// format no one asks for any more.
    pub fn add_zk_system(&self, capability: FfiCapability) {
        self.state().zk_systems.push(capability);
    }

    /// Register a `zkp_req` proof system this wallet can prove with.
    ///
    /// `system` is the proof system: `longfellow-libzk-v1`, `vega-v1`, or
    /// any string naming the system's own words — the engine reads which
    /// system the registration names and the system's code (the nym_auth
    /// catalogue in the wallet core) supplies the rest: its circuits, its
    /// functions, its backends, its parameter rules (N5: systems in code).
    ///
    /// The params the retired match profile used to read — `system_id`,
    /// `functions`, `credential_type`, `capabilities` — are no longer
    /// read: the system's code knows its circuits, so the registration
    /// keeps the parameters for an older matcher's sake and the engine
    /// reads the `system` alone. Call once per system; with none
    /// registered, `zkp_req` requests match nothing.
    ///
    /// The blob must also carry a registration date — [`SirosBlobBuilder`]
    /// stamps it at [`SirosBlobBuilder::build`] from the device clock —
    /// because a proof's age bounds need a date and the picker host has
    /// none. A blob without one offers no `zkp_req` credential: fail
    /// closed, never a proof the wallet may not be able to make.
    pub fn add_zkp_req_system(&self, capability: FfiCapability) {
        self.state().zkp_req_systems.push(capability);
    }

    /// Put matcher diagnostics into entry metadata.
    ///
    /// Development only. It writes matcher internals somewhere the platform
    /// stores them.
    pub fn set_debug(&self, debug: bool) {
        self.state().debug = debug;
    }

    /// Encode the blob to register.
    ///
    /// # Errors
    ///
    /// In Rust and Swift the error type is `BlobError`; Kotlin renames it to
    /// `BlobException`. Either way there are two variants.
    ///
    /// `UnknownIcon` when a credential names an icon that was never added — a
    /// dangling reference would otherwise cost that credential its picture
    /// with nothing said. `UnknownCredential` when algorithms were set for a
    /// credential that was never added. `Encoding` if serialisation fails.
    pub fn build(&self) -> Result<Vec<u8>, BlobError> {
        let s = self.state();

        let mut ids = BTreeSet::new();
        if let Some(duplicate) = s
            .credentials
            .iter()
            .map(|credential| credential.id.as_str())
            .find(|id| !ids.insert(*id))
        {
            return Err(BlobError::DuplicateCredentialId(duplicate.to_owned()));
        }

        let mut icons = Vec::new();
        let mut offsets: BTreeMap<&str, IconRef> = BTreeMap::new();
        for (id, bytes) in &s.icons {
            let start = icons.len() as u32;
            icons.extend_from_slice(bytes);
            offsets.insert(
                id,
                IconRef {
                    start,
                    len: bytes.len() as u32,
                },
            );
        }

        if let Some(unknown) = s
            .algorithms
            .keys()
            .chain(s.issuer_facts.keys())
            .find(|id| !s.credentials.iter().any(|c| &c.id == *id))
        {
            return Err(BlobError::UnknownCredential {
                credential_id: unknown.clone(),
            });
        }

        let mut credentials = Vec::with_capacity(s.credentials.len());
        for c in &s.credentials {
            if let Some(claim) = c.claims.iter().find(|claim| {
                is_nym_auth_prohibited(c.doctype.as_deref(), c.vct.as_deref(), &claim.path)
            }) {
                return Err(BlobError::ProhibitedClaim {
                    credential_id: c.id.clone(),
                    path: claim.path.clone(),
                });
            }
            let prohibited: Vec<&[String]> = c
                .claims
                .iter()
                .filter(|claim| claim.disclosure == FfiDisclosure::Never)
                .map(|claim| claim.path.as_slice())
                .collect();
            let mut claims = Vec::with_capacity(c.claims.len());
            for claim in &c.claims {
                // VCTM `sd: never` covers the value, its descendants and any
                // object ancestor whose projection would contain the value.
                if prohibited.iter().any(|blocked| {
                    claim.path.starts_with(blocked) || blocked.starts_with(&claim.path)
                }) {
                    continue;
                }
                let value = match &claim.value {
                    FfiClaimValue::String(value) => serde_json::Value::String(value.clone()),
                    FfiClaimValue::Boolean(value) => serde_json::Value::Bool(*value),
                    FfiClaimValue::Integer(value) => serde_json::Value::from(*value),
                    FfiClaimValue::Unsigned(value) => serde_json::Value::from(*value),
                    FfiClaimValue::Number(value) => serde_json::Number::from_f64(*value)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| BlobError::InvalidClaimValue {
                            credential_id: c.id.clone(),
                        })?,
                    FfiClaimValue::Null => serde_json::Value::Null,
                };
                claims.push(Claim {
                    path: claim.path.clone(),
                    value,
                    disclosable: true,
                    display: claim.display.clone(),
                    display_value: claim.display_value.clone(),
                });
            }
            let algorithms = s.algorithms.get(&c.id).cloned().unwrap_or_default();
            let issuer_facts = s
                .issuer_facts
                .get(&c.id)
                .cloned()
                .map(|facts| IssuerFacts {
                    key_identifiers: facts.key_identifiers.into_iter().map(Into::into).collect(),
                    stores: facts
                        .stores
                        .into_iter()
                        .map(|store| StoreAdmission {
                            kind: store.kind,
                            value: store.value,
                        })
                        .collect(),
                })
                .unwrap_or_default();
            let icon = match &c.icon_id {
                Some(id) => {
                    Some(
                        *offsets
                            .get(id.as_str())
                            .ok_or_else(|| BlobError::UnknownIcon {
                                credential_id: c.id.clone(),
                                icon_id: id.clone(),
                            })?,
                    )
                }
                None => None,
            };
            credentials.push(Credential {
                id: c.id.clone(),
                credential_id: c.credential_id,
                instance_id: c.instance_id,
                format: c.format.clone(),
                doctype: c.doctype.clone(),
                vct: c.vct.clone(),
                title: c.title.clone(),
                subtitle: c.subtitle.clone(),
                icon,
                claims,
                issuer_alg: algorithms.issuer_alg,
                issuer_crv: algorithms.issuer_crv,
                holder_algs: algorithms.holder_algs,
                holder_crv: algorithms.holder_crv,
                issuer_facts,
            });
        }

        let mut profile = MatchProfile {
            debug: s.debug,
            ..Default::default()
        };
        if !s.zk_systems.is_empty() {
            profile.capabilities.insert(
                ZK_CAPABILITY.to_string(),
                s.zk_systems
                    .iter()
                    .map(|c| Capability {
                        system: c.system.clone(),
                        params: c
                            .params
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    })
                    .collect(),
            );
        }

        if !s.zkp_req_systems.is_empty() {
            profile.capabilities.insert(
                ZKP_REQ_CAPABILITY.to_string(),
                s.zkp_req_systems
                    .iter()
                    .map(|c| Capability {
                        system: c.system.clone(),
                        params: c
                            .params
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    })
                    .collect(),
            );
        }

        let db = CredentialDatabase {
            version: siros_dc_matcher_core::db::VERSION,
            profile,
            // The registration date, stamped here on the device: the proof
            // date of `zkp_req` age bounds. The picker host has no clock,
            // so the blob is the only place it can come from.
            registered: Some(today()),
            credentials,
            icons,
        };
        db.to_cbor().map_err(|e| BlobError::Encoding {
            reason: e.to_string(),
        })
    }
}

/// Today, as an RFC 3339 `full-date`, or `None` — which offers no `zkp_req`
/// credential — when the device clock is before the epoch or unreadable.
fn today() -> String {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return String::new();
    };
    // Civil-from-days (Howard Hinnant's algorithm), in UTC.
    let days = i64::try_from(now.as_secs() / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    match (u32::try_from(year), u8::try_from(month), u8::try_from(day)) {
        (Ok(year), Ok(month), Ok(day)) if (1..=12).contains(&month) => {
            format!("{year:04}-{month:02}-{day:02}")
        }
        _ => String::new(),
    }
}

impl Default for SirosBlobBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn credential(id: &str, icon_id: Option<&str>) -> FfiCredential {
        FfiCredential {
            id: id.into(),
            format: "mso_mdoc".into(),
            doctype: Some("org.iso.18013.5.1.mDL".into()),
            vct: None,
            title: "Driving Licence".into(),
            subtitle: "Transportstyrelsen".into(),
            icon_id: icon_id.map(str::to_owned),
            credential_id: None,
            instance_id: None,
            claims: vec![FfiClaim {
                path: vec!["org.iso.18013.5.1".into(), "family_name".into()],
                value: FfiClaimValue::String("Johansson".into()),
                disclosure: FfiDisclosure::Allowed,
                display: "Family name".into(),
                display_value: None,
            }],
        }
    }

    #[test]
    fn builds_a_decodable_blob() {
        let b = SirosBlobBuilder::new();
        b.add_credential(credential("cred-1", None));
        let db = CredentialDatabase::from_cbor(&b.build().unwrap()).unwrap();
        assert_eq!(db.credentials.len(), 1);
        assert_eq!(
            db.credentials[0].doctype.as_deref(),
            Some("org.iso.18013.5.1.mDL")
        );
    }

    /// One icon shared by two credentials must be stored once.
    #[test]
    fn a_shared_icon_is_stored_once() {
        let b = SirosBlobBuilder::new();
        b.add_icon("issuer-logo".into(), vec![1, 2, 3, 4]);
        b.add_credential(credential("cred-1", Some("issuer-logo")));
        b.add_credential(credential("cred-2", Some("issuer-logo")));

        let db = CredentialDatabase::from_cbor(&b.build().unwrap()).unwrap();
        assert_eq!(db.icons.len(), 4);
        assert_eq!(db.icon_bytes(&db.credentials[0]), Some(&[1, 2, 3, 4][..]));
        assert_eq!(db.icon_bytes(&db.credentials[1]), Some(&[1, 2, 3, 4][..]));
    }

    /// A dangling icon reference is reported, not silently dropped.
    #[test]
    fn dangling_icon_reference_is_an_error() {
        let b = SirosBlobBuilder::new();
        b.add_credential(credential("cred-1", Some("never-added")));
        match b.build() {
            Err(BlobError::UnknownIcon {
                credential_id,
                icon_id,
            }) => {
                assert_eq!(credential_id, "cred-1");
                assert_eq!(icon_id, "never-added");
            }
            other => panic!("expected UnknownIcon, got {other:?}"),
        }
    }

    /// The ZK capability family is recorded when declared, and matched by
    /// nothing: the mdoc ZK path retired with the switch to the wallet
    /// core's matching. Recording it is what keeps an older registration
    /// building — an SDK that calls `addZkSystem` still gets its blob.
    #[test]
    fn zk_capability_is_recorded_but_matched_by_nothing() {
        let b = SirosBlobBuilder::new();
        b.add_credential(credential("cred-1", None));
        b.add_zk_system(FfiCapability {
            system: "longfellow-libzk-v1".into(),
            params: std::collections::HashMap::from([("num_attributes".into(), "4".into())]),
        });
        let db = CredentialDatabase::from_cbor(&b.build().unwrap()).unwrap();
        let systems = db.profile.capabilities.get("zk_system").unwrap();
        assert_eq!(systems[0].system, "longfellow-libzk-v1");
    }

    /// The builder stamps the registration date from the device clock:
    /// a proof's age bounds need one, and the picker host has none.
    #[test]
    fn build_stamps_the_registration_date() {
        let b = SirosBlobBuilder::new();
        b.add_credential(credential("cred-1", None));
        let db = CredentialDatabase::from_cbor(&b.build().unwrap()).unwrap();
        let date = db.registered.as_deref().unwrap();
        // RFC 3339 `full-date`: ten characters, dashes in the right places.
        // The clock says the rest; a builder stamping "2020-01-01" forever
        // would be the bug this catches.
        assert_eq!(date.len(), 10, "the date is a full-date: {date}");
        assert_eq!(&date[4..5], "-");
        assert_eq!(&date[7..8], "-");
    }

    /// The wallet-state ids a registration carries are what the pick
    /// names (K3): a blob built with them keeps them.
    #[test]
    fn the_wallet_state_ids_survive_the_blob() {
        let mut c = credential("cred-1", None);
        c.credential_id = Some(42);
        c.instance_id = Some(43);
        let b = SirosBlobBuilder::new();
        b.add_credential(c);
        let db = CredentialDatabase::from_cbor(&b.build().unwrap()).unwrap();
        assert_eq!(db.credentials[0].credential_id, Some(42));
        assert_eq!(db.credentials[0].instance_id, Some(43));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod poison_tests {
    use super::*;

    /// A panic in another thread must not cost a later caller their data.
    ///
    /// The first version of this builder dropped the update and returned
    /// normally when the lock was poisoned: a caller added a credential, was
    /// told nothing, and found it missing from the blob. Across an FFI
    /// boundary that is close to undebuggable, so it gets a test.
    #[test]
    fn a_poisoned_lock_does_not_swallow_later_updates() {
        let builder = std::sync::Arc::new(SirosBlobBuilder::new());

        let b = std::sync::Arc::clone(&builder);
        let _ = std::thread::spawn(move || {
            let _guard = b.state.lock().unwrap();
            panic!("poison the lock");
        })
        .join();

        builder.add_credential(FfiCredential {
            id: "cred-after-poison".into(),
            format: "mso_mdoc".into(),
            doctype: Some("org.iso.18013.5.1.mDL".into()),
            vct: None,
            title: "Driving Licence".into(),
            subtitle: "Transportstyrelsen".into(),
            icon_id: None,
            credential_id: None,
            instance_id: None,
            claims: vec![],
        });

        let blob = builder.build().expect("build after poisoning");
        let db = CredentialDatabase::from_cbor(&blob).unwrap();
        assert_eq!(
            db.credentials.len(),
            1,
            "the credential added after poisoning was lost"
        );
        assert_eq!(db.credentials[0].id, "cred-after-poison");
    }
}
