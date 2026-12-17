//! The real host boundary refuses oversized buffers without trapping.

use super::*;

#[test]
fn oversized_but_parseable_request_never_reaches_the_matcher_parser() {
    let mut request = request(
        "mso_mdoc",
        json!({"doctype_value": "org.iso.18013.5.1.mDL"}),
    );
    // JSON whitespace is valid, so removing the pre-allocation cap would make
    // this request match instead of returning no entries.
    request.extend(std::iter::repeat_n(b' ', 1024 * 1024));
    let captured = invoke(&wallet(None), request);
    assert!(captured.is_empty());
}

#[test]
fn oversized_credential_registration_never_reaches_the_blob_parser() {
    let db = wallet(None);
    let encoded = db.to_cbor().expect("database encodes");
    let mut value: ciborium::value::Value =
        ciborium::from_reader(encoded.as_slice()).expect("database CBOR");
    let ciborium::value::Value::Map(members) = &mut value else {
        panic!("database is a map");
    };
    members.push((
        ciborium::value::Value::Text("unknown_padding".into()),
        ciborium::value::Value::Bytes(vec![0; 8 * 1024 * 1024]),
    ));
    let mut credentials = Vec::new();
    ciborium::into_writer(&value, &mut credentials).expect("padded database encodes");
    let invocation = Invocation {
        request: request(
            "mso_mdoc",
            json!({"doctype_value": "org.iso.18013.5.1.mDL"}),
        ),
        credentials,
        calling_package: "com.android.chrome".into(),
        origin: "https://verifier.example.org".into(),
        wasm_version: 2,
        credential_reads: CredentialReads::Whole,
    };
    let captured = run(matcher_wasm(), invocation).expect("oversized input does not trap");
    assert!(captured.is_empty());
}
