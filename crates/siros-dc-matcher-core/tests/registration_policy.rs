//! Registration-boundary enforcement of the nym_auth rulebook.
//!
//! The undisclosable-attribute table names `ssc`, `psc`, `secret_seed` and
//! `birth_date`; none may cross into the OS credential-picker projection.

use siros_dc_matcher_core::db::{Claim, DecodeError};
use siros_dc_matcher_core::fixtures::{nym_wallet, NYM_AUTH_DOCTYPE};

#[test]
fn every_prohibited_nym_auth_attribute_is_refused_when_decoded() {
    for attribute in ["ssc", "psc", "secret_seed", "birth_date"] {
        let mut db = nym_wallet(Vec::new());
        db.credentials[0].claims = vec![Claim {
            path: vec![NYM_AUTH_DOCTYPE.into(), attribute.into()],
            value: "must not reach the OS".into(),
            disclosable: true,
            display: attribute.into(),
            display_value: None,
        }];
        let encoded = db.to_cbor().expect("test input encodes");
        assert!(matches!(
            siros_dc_matcher_core::db::CredentialDatabase::from_cbor(&encoded),
            Err(DecodeError::ProhibitedClaim { path, .. })
                if path == vec![NYM_AUTH_DOCTYPE.to_owned(), attribute.to_owned()]
        ));
    }
}

#[test]
fn a_nested_delivery_secret_is_also_refused() {
    let mut db = nym_wallet(Vec::new());
    db.credentials[0].claims[0].path = vec![
        NYM_AUTH_DOCTYPE.into(),
        "auxiliary".into(),
        "secret_seed".into(),
    ];
    let encoded = db.to_cbor().expect("test input encodes");
    assert!(matches!(
        siros_dc_matcher_core::db::CredentialDatabase::from_cbor(&encoded),
        Err(DecodeError::ProhibitedClaim { .. })
    ));
}
