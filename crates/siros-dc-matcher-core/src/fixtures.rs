//! A canonical test wallet.
//!
//! Three test suites need "a wallet holding one mdoc driving licence, and
//! one able to prove in ZK or not": the engine's, the FFI's, and the test
//! host's, which drives the real `matcher.wasm`. Written three times they
//! drift, and a fixture that drifts silently changes what its assertions mean
//! — the same argument that put the engine's decision in one place.
//!
//! Behind the `test-fixtures` feature so it is a dev-time facility, not part
//! of the shipped surface.

use crate::db::{
    Capability, Claim, Credential, CredentialDatabase, MatchProfile, ZKP_REQ_CAPABILITY,
};

/// The doctype of the nym_auth attestation.
pub const NYM_AUTH_DOCTYPE: &str = "eu.europa.ec.eudi.nym_auth.1";

/// A wallet holding one ISO mdoc driving licence.
///
/// Two claims, deliberately: one requested and one not, so a test asserting
/// that only the requested claims are disclosed has something to catch.
pub fn wallet(zk_systems: Vec<Capability>) -> CredentialDatabase {
    let mut profile = MatchProfile::default();
    if !zk_systems.is_empty() {
        // The retired `zk_system` family: registered for source
        // compatibility with the suites that model it, matched by nothing
        // since the mdoc ZK path retired.
        profile
            .capabilities
            .insert(crate::db::ZK_CAPABILITY.to_string(), zk_systems);
    }
    registered(
        CredentialDatabase::new(profile),
        "2026-12-03",
        Credential {
            id: "mdl-1".into(),
            // The registered numeric id: what the wallet's re-plan resolves
            // a pick against (K3).
            credential_id: Some(7),
            instance_id: Some(7),
            format: "mso_mdoc".into(),
            doctype: Some("org.iso.18013.5.1.mDL".into()),
            vct: None,
            title: "Driving Licence".into(),
            subtitle: "Transportstyrelsen".into(),
            icon: None,
            claims: vec![
                Claim {
                    path: vec!["org.iso.18013.5.1".into(), "age_over_18".into()],
                    value: serde_json::Value::Bool(true),
                    disclosable: true,
                    display: "Over 18".into(),
                    display_value: Some("Yes".into()),
                },
                Claim {
                    path: vec!["org.iso.18013.5.1".into(), "family_name".into()],
                    value: "Johansson".into(),
                    disclosable: true,
                    display: "Family name".into(),
                    display_value: None,
                },
            ],
            // No algorithms registered: a verifier that lists none
            // constrains nothing, and the suites that list some register
            // their own.
            ..Credential::default()
        },
    )
}

/// A Longfellow capability, optionally pinned to an attribute count.
///
/// Passing `None` models a *nominal* capability — the system, any shape, with
/// circuit availability checked at proof time. That is how this SDK's own
/// systems declare themselves, so it is the case worth having easy to write.
pub fn longfellow(num_attributes: Option<&str>) -> Capability {
    Capability {
        system: "longfellow-libzk-v1".into(),
        params: num_attributes
            .map(|n| {
                [("num_attributes".to_string(), n.to_string())]
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// A capability for `zkp_req`: the proof system and, for source
/// compatibility with the registrations the SDKs wrote before the switch,
/// the circuit id and the declared functions — parameters the systems in
/// code now know, so the engine reads the system and the rest retires.
pub fn circuit(system: &str, system_id: &str, functions: Option<&str>) -> Capability {
    let mut params =
        std::collections::BTreeMap::from([("system_id".to_string(), system_id.to_string())]);
    if let Some(functions) = functions {
        params.insert("functions".to_string(), functions.to_string());
    }
    Capability {
        system: system.into(),
        params,
    }
}

/// A wallet holding one nym_auth mdoc and the given `zkp_req` systems.
///
/// The credential carries a permitted claim, deliberately: a `zkp_req` match
/// must disclose none of it. The prohibited `birth_date` attribute is not a
/// valid registration fixture; dedicated adversarial tests construct it.
pub fn nym_wallet(systems: Vec<Capability>) -> CredentialDatabase {
    let mut profile = MatchProfile::default();
    if !systems.is_empty() {
        profile
            .capabilities
            .insert(ZKP_REQ_CAPABILITY.to_string(), systems);
    }
    registered(
        CredentialDatabase::new(profile),
        "2026-12-03",
        Credential {
            id: "nym-1".into(),
            credential_id: Some(9),
            instance_id: Some(9),
            format: "mso_mdoc".into(),
            doctype: Some(NYM_AUTH_DOCTYPE.into()),
            vct: None,
            title: "Pseudonym credential".into(),
            subtitle: "Issuer".into(),
            icon: None,
            claims: vec![Claim {
                path: vec![NYM_AUTH_DOCTYPE.into(), "age_over_18".into()],
                value: serde_json::Value::Bool(true),
                disclosable: true,
                display: "Over 18".into(),
                display_value: None,
            }],
            // ES256 on P-256 for the issuer and the device key, as the mdoc
            // header carries it (COSE -7): the pair the systems in code
            // have circuits for.
            issuer_alg: Some("-7".into()),
            issuer_crv: Some("P-256".into()),
            holder_algs: vec!["-7".into()],
            holder_crv: Some("P-256".into()),
            issuer_facts: Default::default(),
        },
    )
}

/// Stamp the registration's date and add one credential.
///
/// The date is the proof date the engine pairs `zkp_req` options at; a
/// wallet writes it on the device, where the clock is.
fn registered(
    mut db: CredentialDatabase,
    date: &str,
    credential: Credential,
) -> CredentialDatabase {
    db.registered = Some(date.to_owned());
    db.credentials.push(credential);
    db
}
