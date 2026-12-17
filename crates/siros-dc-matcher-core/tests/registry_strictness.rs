//! Strict, unambiguous decoding of the local registration CBOR.

use ciborium::value::Value as Cbor;
use siros_dc_matcher_core::db::{CredentialDatabase, DecodeError};
use siros_dc_matcher_core::fixtures::wallet;

fn encode(value: &Cbor) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("test CBOR encodes");
    bytes
}

#[test]
fn a_database_must_be_exactly_one_cbor_item() {
    let mut encoded = wallet(Vec::new()).to_cbor().expect("database encodes");
    encoded.extend_from_slice(&[0x00, 0x01, 0x02]);
    assert_eq!(
        CredentialDatabase::from_cbor(&encoded),
        Err(DecodeError::Malformed)
    );
}

#[test]
fn duplicate_opaque_credential_ids_are_refused() {
    let mut db = wallet(Vec::new());
    let mut second = db.credentials[0].clone();
    second.credential_id = Some(8);
    second.instance_id = Some(8);
    db.credentials.push(second);
    let encoded = db.to_cbor().expect("test input encodes");
    assert_eq!(
        CredentialDatabase::from_cbor(&encoded),
        Err(DecodeError::DuplicateCredentialId("mdl-1".into()))
    );
}

#[test]
fn duplicate_decoded_capability_keys_are_refused() {
    let database = Cbor::Map(vec![
        (Cbor::Text("version".into()), Cbor::Integer(3.into())),
        (
            Cbor::Text("profile".into()),
            Cbor::Map(vec![(
                Cbor::Text("capabilities".into()),
                Cbor::Map(vec![
                    (Cbor::Text("zkp_req".into()), Cbor::Array(vec![])),
                    (Cbor::Text("zkp_req".into()), Cbor::Array(vec![])),
                ]),
            )]),
        ),
        (Cbor::Text("credentials".into()), Cbor::Array(vec![])),
    ]);
    assert_eq!(
        CredentialDatabase::from_cbor(&encode(&database)),
        Err(DecodeError::Malformed)
    );
}

#[test]
fn registration_resource_limits_are_checked_before_use() {
    let oversized = vec![0; 8 * 1024 * 1024 + 1];
    assert_eq!(
        CredentialDatabase::from_cbor(&oversized),
        Err(DecodeError::ResourceLimit("size"))
    );

    let mut db = wallet(Vec::new());
    db.credentials[0].claims[0].path = vec!["x".repeat(257)];
    let encoded = db.to_cbor().expect("test input encodes");
    assert_eq!(
        CredentialDatabase::from_cbor(&encoded),
        Err(DecodeError::ResourceLimit("claim path"))
    );
}

#[test]
fn duplicate_decoded_capability_parameter_keys_are_refused() {
    let capability = Cbor::Map(vec![
        (Cbor::Text("system".into()), Cbor::Text("example".into())),
        (
            Cbor::Text("params".into()),
            Cbor::Map(vec![
                (Cbor::Text("key".into()), Cbor::Text("first".into())),
                (Cbor::Text("key".into()), Cbor::Text("second".into())),
            ]),
        ),
    ]);
    let database = Cbor::Map(vec![
        (Cbor::Text("version".into()), Cbor::Integer(3.into())),
        (
            Cbor::Text("profile".into()),
            Cbor::Map(vec![(
                Cbor::Text("capabilities".into()),
                Cbor::Map(vec![(
                    Cbor::Text("zkp_req".into()),
                    Cbor::Array(vec![capability]),
                )]),
            )]),
        ),
        (Cbor::Text("credentials".into()), Cbor::Array(vec![])),
    ]);
    assert_eq!(
        CredentialDatabase::from_cbor(&encode(&database)),
        Err(DecodeError::Malformed)
    );
}
