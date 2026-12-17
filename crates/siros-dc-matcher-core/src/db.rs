//! The credential blob: what a wallet registers with the platform.
//!
//! This is one half of a contract with a moving other end. The wallet writes
//! this blob today; a matcher binary that shipped months ago reads it inside
//! the picker. The two update independently — a wallet updates when the user
//! updates the app, the matcher when the wallet re-registers — so the format
//! has to survive both directions of version skew.
//!
//! Three decisions follow from that:
//!
//! - **Everything is versioned.** [`CredentialDatabase::version`] is checked
//!   before anything else is trusted.
//! - **Unknown fields are ignored, never rejected.** A newer wallet must not
//!   break an older matcher; the matcher simply does not act on what it cannot
//!   see.
//! - **Text keys, not integer keys.** Integer keys would be smaller, but the
//!   blob's size is dominated by claim values and icons, and being able to
//!   `cbor-diag` a blob recovered from a device is worth more than the bytes.
//!
//! # Why claim values are in here
//!
//! The matcher has to evaluate a verifier's DCQL query — including its
//! `values` filters — before any UI is shown, so the values have to be present
//! before the user has agreed to anything. This is inherent to how the
//! platform's registry works and is equally true of the stock matcher. It is
//! stated plainly in the README rather than left to be rediscovered.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Format version of the blob.
///
/// Bumped only for a change an older matcher cannot safely ignore. Adding an
/// optional field is not such a change — that is what
/// `#[serde(default)]` throughout this module is for.
///
/// Version 2 (the switch to the wallet core's matching): the match profile
/// lost its rule fields and the blob gained `registered` and wallet-state ids.
/// Version 3 makes claim values typed, adds per-claim disclosure policy and
/// records the TR5 issuer-admission facts. Older blobs remain readable: their
/// flat values are strings, never JSON-reparsed, their absent disclosure
/// policy refuses claims disclosure, and their absent issuer facts refuse
/// every named authority.
pub const VERSION: u32 = 3;

/// Largest registration blob the matcher reads before allocating a value tree.
pub const MAX_BLOB_BYTES: usize = 8 * 1024 * 1024;
/// Most registered credentials in one blob.
pub const MAX_REGISTERED_CREDENTIALS: usize = 1024;
/// Most claims on one registered credential.
pub const MAX_REGISTERED_CLAIMS: usize = 512;
/// Most components in a registered claim path.
pub const MAX_CLAIM_PATH_COMPONENTS: usize = 16;
/// Largest text component in a registered claim path.
pub const MAX_CLAIM_PATH_COMPONENT_BYTES: usize = 256;

/// The `zkp_req` capability family: one entry per proof system the wallet
/// can prove with.
pub const ZKP_REQ_CAPABILITY: &str = "zkp_req";

/// The retired `zk_system` family of the `mso_mdoc_zk` path. The family
/// stays a named constant because old blobs carry entries under it and a
/// registered one is no reason to stop reading the blob; the queries it
/// served match nothing since the mdoc ZK path retired.
pub const ZK_CAPABILITY: &str = "zk_system";

/// Decode a map without Serde's last-value-wins behaviour for a repeated key.
/// Two different encodings of the same decoded text key are duplicates too.
fn unique_string_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Visitor<V>(std::marker::PhantomData<V>);

    impl<'de, V> serde::de::Visitor<'de> for Visitor<V>
    where
        V: Deserialize<'de>,
    {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map with unique text keys")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut values = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                if values.insert(key.clone(), value).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate decoded map key {key:?}"
                    )));
                }
            }
            Ok(values)
        }
    }

    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

/// What a registration carries beside its credentials: the debug flag and
/// the proof systems the wallet registered.
///
/// The rules this used to hold — the protocol parsers, the format
/// mappings, the `meta` operators — retired with the in-repo evaluator
/// they configured (R-G8: the rules became code; see the engine crate).
/// Blobs written before the switch carry them, and this reader ignores
/// what it no longer reads, as the versioned-blob contract says it must.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MatchProfile {
    /// Whether a request that matches nothing gets a debug entry naming
    /// why. Off in production: an end user cannot act on "not
    /// satisfiable", and selecting the entry hands the wallet a
    /// credential id that does not exist.
    #[serde(default)]
    pub debug: bool,
    /// The proof systems the wallet registered, by capability family.
    /// [`ZKP_REQ_CAPABILITY`] names one entry per system the wallet can
    /// prove with; the engine maps them to the systems in code.
    #[serde(default, deserialize_with = "unique_string_map")]
    pub capabilities: BTreeMap<String, Vec<Capability>>,
}

/// One proof system the wallet registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// The system, e.g. `longfellow-libzk-v1`.
    pub system: String,
    /// The system's registration parameters, as string pairs.
    #[serde(default, deserialize_with = "unique_string_map")]
    pub params: BTreeMap<String, String>,
}

/// Everything a wallet registers: what it holds, and the rules for offering it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialDatabase {
    /// Format version. See [`VERSION`].
    pub version: u32,
    /// The rules this wallet wants applied. See [`MatchProfile`].
    pub profile: MatchProfile,
    /// When the wallet registered, as an RFC 3339 `full-date`
    /// (`YYYY-MM-DD`): the proof date the matching pairs `zkp_req` options
    /// at. The blob is written on the device, where the clock is; the
    /// picker host has none.
    ///
    /// A blob written before the field existed carries none, and the
    /// engine offers no `zkp_req` credential for it: the age bounds of a
    /// proof need a date, and inventing one would offer a proof the wallet
    /// may not be able to make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered: Option<String>,
    /// Credentials available for matching.
    pub credentials: Vec<Credential>,
    /// Icon bytes, concatenated and referenced by [`IconRef`].
    ///
    /// One blob rather than a field per credential: wallets routinely hold
    /// several credentials from one issuer, and storing that issuer's logo once
    /// keeps the registered payload proportional to issuers rather than to
    /// credentials.
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub icons: Vec<u8>,
}

/// One credential the wallet holds.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Credential {
    /// Wallet-side identifier, returned when the user selects this entry.
    ///
    /// Opaque to the matcher. It must be meaningful to the wallet, and must
    /// not be a value the wallet would mind the platform storing.
    pub id: String,
    /// Storage format, e.g. `mso_mdoc` or `dc+sd-jwt`.
    ///
    /// The format a *verifier asks for* is a separate thing, mapped onto this
    /// by the profile — see [`crate::profile::FormatRule`].
    pub format: String,
    /// ISO mdoc docType, when this is an mdoc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctype: Option<String>,
    /// SD-JWT VC type, when this is an SD-JWT VC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vct: Option<String>,
    /// Primary line shown in the picker.
    pub title: String,
    /// Secondary line, typically the issuer.
    #[serde(default)]
    pub subtitle: String,
    /// Where this credential's icon lives in [`CredentialDatabase::icons`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<IconRef>,
    /// The wallet-state `credentialId`, when the wallet registered it: what
    /// the picker's `Pick` names (K3), and what the wallet's re-plan
    /// resolves the pick against.
    ///
    /// A blob written before the field existed carries none, and the
    /// matcher derives a stand-in from [`id`] — stable within a blob, but
    /// not the wallet's own id, so a pick of such a credential does not
    /// round-trip.
    ///
    /// [`id`]: Self::id
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<u64>,
    /// The wallet-state `instanceId`, when the wallet registered it; see
    /// [`credential_id`].
    ///
    /// [`credential_id`]: Self::credential_id
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<u64>,
    /// Claims available for matching and display.
    #[serde(default)]
    pub claims: Vec<Claim>,
    /// The `alg` of the issuer's signature, as its header carries it in the
    /// registry of the credential's format: the JOSE name of an SD-JWT VC's
    /// issuer-signed JWT (`ES256`), the COSE value of an mdoc's IssuerAuth
    /// in decimal (`-7`).
    ///
    /// The matcher compares it with the verifier's `sd-jwt_alg_values` or
    /// `issuerauth_alg_values` (OpenID4VP 1.0, Appendix B).
    ///
    /// Missing algorithm metadata stays unknown. A verifier algorithm list or
    /// ZK curve decision refuses it rather than assuming ES256/P-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_alg: Option<String>,
    /// The curve of the issuer's key, by its JOSE `crv` name (`P-256`;
    /// the COSE name, `brainpoolP256r1`, where JOSE has none). It resolves a
    /// polymorphic `alg` (COSE `-7`, JOSE `EdDSA`) to a fully-specified one,
    /// and it is the issuer curve the circuit catalog pairs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_crv: Option<String>,
    /// The `alg` values the wallet signs this credential's holder binding
    /// with, as the header carries them: JOSE names for a Key Binding JWT,
    /// COSE values in decimal for an mdoc's DeviceSignature.
    ///
    /// Compared with the verifier's `kb-jwt_alg_values` or
    /// `deviceauth_alg_values`. Empty while another field is set: refused by
    /// a verifier that sends such a list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_algs: Vec<String>,
    /// The curve of the holder key, named as [`issuer_crv`]: the device
    /// curve the circuit catalog pairs.
    ///
    /// [`issuer_crv`]: Self::issuer_crv
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_crv: Option<String>,
    /// The issuer-admission facts established by the wallet at registration
    /// (TR5). Empty in versions 1 and 2, which therefore fail closed whenever
    /// a query names `trusted_authorities`.
    #[serde(default, skip_serializing_if = "IssuerFacts::is_empty")]
    pub issuer_facts: IssuerFacts,
}

/// The issuer facts a query's `trusted_authorities` can be compared with.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IssuerFacts {
    /// AuthorityKeyIdentifier keyIdentifier bytes named by the issuer chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_identifiers: Vec<serde_bytes::ByteBuf>,
    /// Exact trust-store entries which admitted the issuer at registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stores: Vec<StoreAdmission>,
}

impl IssuerFacts {
    fn is_empty(&self) -> bool {
        self.key_identifiers.is_empty() && self.stores.is_empty()
    }
}

/// One exact trust-store admission fact (OpenID4VP 1.0 §6.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreAdmission {
    /// The authority type: `etsi_tl` or `openid_federation`.
    pub kind: String,
    /// The authority value admitted by the wallet's trust evaluation.
    pub value: String,
}

/// A slice of [`CredentialDatabase::icons`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconRef {
    /// Byte offset into the icon blob.
    pub start: u32,
    /// Length in bytes.
    pub len: u32,
}

/// One claim, as both a matchable value and a displayable one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    /// DCQL path to this claim.
    ///
    /// For ISO mdoc: `[namespace, element_identifier]`. For JSON-based
    /// credentials: the path components.
    ///
    /// Note the shape — a *list*, not a dotted string. ISO mdoc namespaces
    /// contain dots themselves (`org.iso.18013.5.1`), so flattening and
    /// re-splitting loses the boundary and silently mis-parses every ISO
    /// namespace.
    pub path: Vec<String>,
    /// The typed value, for DCQL `values` filtering (OpenID4VP 1.0 §6.3).
    /// Display text is separate and is never parsed to infer this type.
    ///
    /// Version 1 and 2 strings decode as JSON strings. Their historical
    /// representation is ambiguous, so treating them as strings is the only
    /// fail-closed migration; version 3 writes booleans and numbers natively.
    #[serde(default)]
    pub value: serde_json::Value,
    /// Whether authenticated credential metadata permits this exact claim to
    /// be disclosed. Legacy blobs carry no such policy, so their claims fail
    /// closed rather than being offered on an assumption; version 3 writes
    /// the policy explicitly.
    #[serde(default)]
    pub disclosable: bool,
    /// Human-readable label for the picker.
    #[serde(default)]
    pub display: String,
    /// Human-readable value for the picker, when it differs from [`Self::value`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_value: Option<String>,
}

/// The nym_auth credential types whose registration projection is restricted
/// by the nym_auth rulebook's undisclosable-attribute table.
pub const NYM_AUTH_TYPES: [&str; 2] = [
    "eu.europa.ec.eudi.nym_auth.1",
    "eu.europa.ec.eudi.nym_auth.bbs.1",
];

/// The nym_auth attributes which must never cross into a picker projection.
pub const NYM_AUTH_UNDISCLOSABLE: [&str; 4] = ["ssc", "psc", "secret_seed", "birth_date"];

/// Whether `path` is a prohibited attribute of the nym_auth credential whose
/// `doctype` or `vct` is supplied. Checking every component also covers an
/// auxiliary object nested below a namespace or top-level claim.
#[must_use]
pub fn is_nym_auth_prohibited(doctype: Option<&str>, vct: Option<&str>, path: &[String]) -> bool {
    let is_nym = doctype.is_some_and(|ty| NYM_AUTH_TYPES.contains(&ty))
        || vct.is_some_and(|ty| NYM_AUTH_TYPES.contains(&ty));
    is_nym
        && path
            .iter()
            .any(|component| NYM_AUTH_UNDISCLOSABLE.contains(&component.as_str()))
}

/// Whether a registered claim may be selected for matching and disclosure.
/// This is checked again in the engine so a directly constructed database has
/// the same defence as a decoded one.
#[must_use]
pub fn claim_is_disclosable(credential: &Credential, claim: &Claim) -> bool {
    claim.disclosable
        && !is_nym_auth_prohibited(
            credential.doctype.as_deref(),
            credential.vct.as_deref(),
            &claim.path,
        )
}

/// Why a blob could not be read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The bytes are not valid CBOR, or not shaped like a database.
    #[error("credential blob is not valid CBOR")]
    Malformed,
    /// The blob's version is one this matcher does not understand.
    ///
    /// Carries the version so a diagnostic can say *which*, which is the
    /// difference between "the wallet is newer than the matcher" and "the blob
    /// is corrupt".
    #[error("credential blob version {0} is newer than this matcher")]
    UnsupportedVersion(u32),
    /// A nym_auth registration contains an attribute the rulebook prohibits
    /// from crossing into the OS picker projection.
    #[error("credential {credential_id} registers prohibited nym_auth attribute {path:?}")]
    ProhibitedClaim {
        /// The opaque id of the offending credential.
        credential_id: String,
        /// The prohibited claim path.
        path: Vec<String>,
    },
    /// Two credentials have the same opaque id, making rendering ambiguous.
    #[error("credential id {0:?} is registered more than once")]
    DuplicateCredentialId(String),
    /// The blob exceeds a registration resource budget.
    #[error("credential blob exceeds its {0} budget")]
    ResourceLimit(&'static str),
}

impl CredentialDatabase {
    /// An empty database carrying the given profile.
    pub fn new(profile: MatchProfile) -> Self {
        Self {
            version: VERSION,
            profile,
            registered: None,
            credentials: Vec::new(),
            icons: Vec::new(),
        }
    }

    /// Serialise to CBOR.
    ///
    /// # Errors
    ///
    /// Only if the writer fails, which for an in-memory buffer it does not.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ciborium::ser::Error<std::io::Error>> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)?;
        Ok(out)
    }

    /// Parse a blob produced by [`Self::to_cbor`].
    ///
    /// # Errors
    ///
    /// [`DecodeError::Malformed`] for anything unparseable, and
    /// [`DecodeError::UnsupportedVersion`] for a blob from a future wallet.
    /// Both are ordinary conditions in the picker, not exceptional ones: the
    /// matcher reports no entries and the user sees no wallet.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(DecodeError::ResourceLimit("size"));
        }
        let mut reader = std::io::Cursor::new(bytes);
        let db: Self = ciborium::from_reader(&mut reader).map_err(|_| DecodeError::Malformed)?;
        if reader.position() != bytes.len() as u64 {
            return Err(DecodeError::Malformed);
        }
        if db.version > VERSION {
            return Err(DecodeError::UnsupportedVersion(db.version));
        }
        if db.credentials.len() > MAX_REGISTERED_CREDENTIALS {
            return Err(DecodeError::ResourceLimit("credential count"));
        }
        let mut ids = BTreeSet::new();
        for credential in &db.credentials {
            if !ids.insert(credential.id.as_str()) {
                return Err(DecodeError::DuplicateCredentialId(credential.id.clone()));
            }
            if credential.claims.len() > MAX_REGISTERED_CLAIMS {
                return Err(DecodeError::ResourceLimit("claim count"));
            }
            if credential.claims.iter().any(|claim| {
                claim.path.len() > MAX_CLAIM_PATH_COMPONENTS
                    || claim
                        .path
                        .iter()
                        .any(|component| component.len() > MAX_CLAIM_PATH_COMPONENT_BYTES)
            }) {
                return Err(DecodeError::ResourceLimit("claim path"));
            }
            if let Some(claim) = credential.claims.iter().find(|claim| {
                is_nym_auth_prohibited(
                    credential.doctype.as_deref(),
                    credential.vct.as_deref(),
                    &claim.path,
                )
            }) {
                return Err(DecodeError::ProhibitedClaim {
                    credential_id: credential.id.clone(),
                    path: claim.path.clone(),
                });
            }
        }
        Ok(db)
    }

    /// The icon bytes for a credential, if it has one and the reference is
    /// within bounds.
    ///
    /// Returns `None` rather than panicking on a bad reference. A blob can
    /// arrive truncated or hand-edited, and an out-of-range icon should cost
    /// that credential its picture, not the whole picker its entries.
    pub fn icon_bytes(&self, credential: &Credential) -> Option<&[u8]> {
        let r = credential.icon?;
        let start = r.start as usize;
        let end = start.checked_add(r.len as usize)?;
        self.icons.get(start..end)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample() -> CredentialDatabase {
        let mut profile = MatchProfile::default();
        profile.capabilities.insert(
            ZKP_REQ_CAPABILITY.to_owned(),
            vec![Capability {
                system: "longfellow-libzk-v1".into(),
                params: BTreeMap::new(),
            }],
        );

        CredentialDatabase {
            version: VERSION,
            profile,
            registered: Some("2026-12-03".into()),
            credentials: vec![Credential {
                id: "cred-1".into(),
                credential_id: Some(1),
                instance_id: Some(1),
                format: "mso_mdoc".into(),
                doctype: Some("org.iso.18013.5.1.mDL".into()),
                vct: None,
                title: "Driving Licence".into(),
                subtitle: "Transportstyrelsen".into(),
                icon: Some(IconRef { start: 0, len: 4 }),
                claims: vec![Claim {
                    path: vec!["org.iso.18013.5.1".into(), "family_name".into()],
                    value: "Johansson".into(),
                    disclosable: true,
                    display: "Family name".into(),
                    display_value: None,
                }],
                // An ES384 issuer and holder key, as the mdoc headers carry
                // them: the algorithm fields round-trip like the rest.
                issuer_alg: Some("-35".into()),
                issuer_crv: Some("P-384".into()),
                holder_algs: vec!["-35".into()],
                holder_crv: Some("P-384".into()),
                issuer_facts: IssuerFacts::default(),
            }],
            icons: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
    }

    #[test]
    fn round_trips() {
        let db = sample();
        let bytes = db.to_cbor().unwrap();
        assert_eq!(CredentialDatabase::from_cbor(&bytes).unwrap(), db);
    }

    /// The mdoc namespace must survive as its own path element. Flattening to
    /// a dotted string and splitting it back is how `org.iso.18013.5.1`
    /// silently becomes namespace `org`.
    #[test]
    fn dotted_mdoc_namespace_survives_as_one_path_element() {
        let bytes = sample().to_cbor().unwrap();
        let db = CredentialDatabase::from_cbor(&bytes).unwrap();
        let path = &db.credentials[0].claims[0].path;
        assert_eq!(path.len(), 2);
        assert_eq!(path[0], "org.iso.18013.5.1");
        assert_eq!(path[1], "family_name");
    }

    /// A newer wallet's blob must be reported as such, not as corruption —
    /// the two call for completely different responses.
    #[test]
    fn future_version_is_distinguishable_from_corruption() {
        let mut db = sample();
        db.version = VERSION + 7;
        let bytes = db.to_cbor().unwrap();
        assert_eq!(
            CredentialDatabase::from_cbor(&bytes),
            Err(DecodeError::UnsupportedVersion(VERSION + 7))
        );
        assert_eq!(
            CredentialDatabase::from_cbor(b"\xff\xff not cbor"),
            Err(DecodeError::Malformed)
        );
    }

    /// Garbage in must not panic: this runs where a trap shows the user
    /// nothing and says nothing.
    #[test]
    fn malformed_input_never_panics() {
        for bytes in [
            &b""[..],
            b"\x00",
            b"\xff\xff\xff",
            b"not cbor at all",
            &[0xA1; 64],
        ] {
            assert!(CredentialDatabase::from_cbor(bytes).is_err());
        }
    }

    #[test]
    fn icon_lookup_is_bounds_checked() {
        let db = sample();
        assert_eq!(
            db.icon_bytes(&db.credentials[0]),
            Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
        );

        let mut cred = db.credentials[0].clone();
        cred.icon = Some(IconRef { start: 2, len: 999 });
        assert_eq!(db.icon_bytes(&cred), None);
        cred.icon = Some(IconRef {
            start: u32::MAX,
            len: u32::MAX,
        });
        assert_eq!(db.icon_bytes(&cred), None);
    }

    /// An older matcher meeting a newer wallet's extra fields must ignore
    /// them, not refuse the whole blob.
    #[test]
    fn unknown_fields_are_ignored() {
        let json = serde_json::json!({
            "version": 1,
            "profile": {"formats": [], "meta_rules": [], "protocols": [],
                        "capabilities": {}, "unknown_format": "reject",
                        "something_from_the_future": 42},
            "credentials": [],
            "a_whole_new_section": ["surprise"],
        });
        let mut bytes = Vec::new();
        ciborium::into_writer(&json, &mut bytes).unwrap();
        assert!(CredentialDatabase::from_cbor(&bytes).is_ok());
    }
}
