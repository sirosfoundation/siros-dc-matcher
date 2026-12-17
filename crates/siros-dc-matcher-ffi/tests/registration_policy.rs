//! Safe-by-construction registration through the public SDK builder.

use siros_dc_matcher_core::db::CredentialDatabase;
use siros_dc_matcher_ffi::{
    BlobError, FfiClaim, FfiClaimValue, FfiCredential, FfiDisclosure, SirosBlobBuilder,
};

const NYM: &str = "eu.europa.ec.eudi.nym_auth.1";

fn credential(doctype: &str, claims: Vec<FfiClaim>) -> FfiCredential {
    FfiCredential {
        id: "credential".into(),
        format: "mso_mdoc".into(),
        doctype: Some(doctype.into()),
        vct: None,
        title: "Credential".into(),
        subtitle: "Issuer".into(),
        icon_id: None,
        credential_id: None,
        instance_id: None,
        claims,
    }
}

fn claim(path: &[&str], disclosure: FfiDisclosure) -> FfiClaim {
    FfiClaim {
        path: path.iter().map(|part| (*part).to_owned()).collect(),
        value: FfiClaimValue::String("sensitive".into()),
        disclosure,
        display: "Claim".into(),
        display_value: None,
    }
}

#[test]
fn the_builder_rejects_every_nym_auth_prohibited_attribute() {
    for attribute in ["ssc", "psc", "secret_seed", "birth_date"] {
        let builder = SirosBlobBuilder::new();
        builder.add_credential(credential(
            NYM,
            vec![claim(&[NYM, attribute], FfiDisclosure::Allowed)],
        ));
        assert!(matches!(
            builder.build(),
            Err(BlobError::ProhibitedClaim { path, .. })
                if path == vec![NYM.to_owned(), attribute.to_owned()]
        ));
    }
}

#[test]
fn sd_never_values_and_their_object_ancestors_never_reach_the_os_blob() {
    let builder = SirosBlobBuilder::new();
    builder.add_credential(credential(
        "org.example.credential",
        vec![
            claim(&["private"], FfiDisclosure::Allowed),
            claim(&["private", "secret"], FfiDisclosure::Never),
            claim(&["private", "secret", "leaf"], FfiDisclosure::Allowed),
            claim(&["public"], FfiDisclosure::Allowed),
        ],
    ));
    let blob = builder.build().expect("safe claims build");
    let db = CredentialDatabase::from_cbor(&blob).expect("the safe blob decodes");
    let paths: Vec<Vec<String>> = db.credentials[0]
        .claims
        .iter()
        .map(|claim| claim.path.clone())
        .collect();
    assert_eq!(paths, [vec!["public".to_owned()]]);
}

#[test]
fn duplicate_opaque_credential_ids_never_reach_the_registry() {
    let builder = SirosBlobBuilder::new();
    builder.add_credential(credential("org.example.first", vec![]));
    let mut second = credential("org.example.second", vec![]);
    second.id = "credential".into();
    builder.add_credential(second);
    assert!(matches!(
        builder.build(),
        Err(BlobError::DuplicateCredentialId(id)) if id == "credential"
    ));
}
