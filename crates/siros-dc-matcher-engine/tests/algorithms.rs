//! Algorithms through the decision: signed requests across the algorithm
//! range, the verifier's per-format algorithm lists (OpenID4VP 1.0,
//! Appendix B), and the circuit catalog's issuer and device curves.

use base64::Engine as _;
use serde_json::{json, Value};
use siros_dc_matcher_core::db::{Claim, Credential, CredentialDatabase, MatchProfile};
use siros_dc_matcher_core::fixtures::{circuit, nym_wallet, wallet, NYM_AUTH_DOCTYPE};
use siros_dc_matcher_engine::{decide_dc_api, Decision, Read};

const PID: &str = "urn:eudi:pid:1";

fn unpadded(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn mdl_query() -> Value {
    json!({
        "id": "mdl", "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}],
    })
}

fn pid_query() -> Value {
    json!({
        "id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": [PID]},
        "claims": [{"path": ["given_name"]}],
    })
}

fn nym_query() -> Value {
    json!({
        "id": "nym", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": NYM_AUTH_DOCTYPE},
        "_req": [
            {"fn_id": "age_check", "return": "a", "params": {"range": "18+"}},
            {"fn_id": "pseudonym", "return": "n",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
        ],
    })
}

/// A signed request whose compact JWS header names `alg`, with a signature
/// of `signature_len` bytes. The picker checks the shape and verifies
/// nothing, so the bytes are zeros.
fn signed_with(alg: &str, signature_len: usize, query: Value, metadata: Value) -> Vec<u8> {
    let payload = json!({
        "dcql_query": {"credentials": [query]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api.jwt",
        "client_id": "x509_san_dns:verifier.example",
        "expected_origins": ["verifier.example"],
        "client_metadata": metadata,
    });
    let header = unpadded(
        json!({"alg": alg, "typ": "oauth-authz-req+jwt"})
            .to_string()
            .as_bytes(),
    );
    let payload = unpadded(payload.to_string().as_bytes());
    let signature = unpadded(&vec![0u8; signature_len]);
    json!({"requests": [{
        "protocol": "openid4vp-v1-signed",
        "data": {"request": format!("{header}.{payload}.{signature}")},
    }]})
    .to_string()
    .into_bytes()
}

/// An unsigned request carrying `metadata` as its client metadata.
fn unsigned_with(query: Value, metadata: Value) -> Vec<u8> {
    json!({"requests": [{"protocol": "openid4vp-v1-unsigned", "data": {
        "dcql_query": {"credentials": [query]},
        "nonce": "n",
        "response_type": "vp_token",
        "response_mode": "dc_api",
        "client_metadata": metadata,
    }}]})
    .to_string()
    .into_bytes()
}

fn decided(db: &CredentialDatabase, request: &[u8]) -> Decision {
    match decide_dc_api(db, request) {
        Read::Decided(decision) => decision,
        other => panic!("expected a decision, got {other:?}"),
    }
}

/// The decline code, or `None` when something was offered.
fn declined(db: &CredentialDatabase, request: &[u8]) -> Option<String> {
    let decision = decided(db, request);
    match decision.declined {
        Some(declined) => {
            assert!(decision.offers.is_empty());
            Some(declined.code)
        }
        None => {
            assert!(!decision.offers.is_empty());
            None
        }
    }
}

/// The fixture mDL with the issuer and holder algorithms given, each an
/// `alg` and a curve (empty for a key that names none: RSA, ML-DSA).
fn mdl_with(issuer: (&str, &str), holder: (&str, &str)) -> CredentialDatabase {
    let crv = |crv: &str| (!crv.is_empty()).then(|| crv.to_owned());
    let mut db = wallet(Vec::new());
    let credential = &mut db.credentials[0];
    credential.issuer_alg = Some(issuer.0.into());
    credential.issuer_crv = crv(issuer.1);
    credential.holder_algs = vec![holder.0.into()];
    credential.holder_crv = crv(holder.1);
    db
}

/// One SD-JWT VC with the issuer and holder algorithms given (JOSE names).
fn pid_with(issuer: Option<&str>, holder: &[&str]) -> CredentialDatabase {
    let mut db = CredentialDatabase::new(MatchProfile::default());
    db.credentials.push(Credential {
        id: "pid-1".into(),
        format: "dc+sd-jwt".into(),
        vct: Some(PID.into()),
        title: "PID".into(),
        claims: vec![Claim {
            path: vec!["given_name".into()],
            value: "Erika".into(),
            disclosable: true,
            display: "Given name".into(),
            display_value: None,
        }],
        issuer_alg: issuer.map(Into::into),
        holder_algs: holder.iter().map(|alg| (*alg).to_owned()).collect(),
        ..Credential::default()
    });
    db
}

fn mdoc_lists(issuer: Value, device: Value) -> Value {
    json!({"vp_formats_supported": {"mso_mdoc": {
        "issuerauth_alg_values": issuer,
        "deviceauth_alg_values": device,
    }}})
}

// --- signed requests ----------------------------------------------------

/// An ES384 Request Object is read and matched: its signature is the 96
/// bytes of a P-384 `r ‖ s` (RFC 7518, Section 3.4).
#[test]
fn an_es384_signed_request_is_matched() {
    for (alg, len) in [("ES256", 64), ("ES384", 96)] {
        let request = signed_with(alg, len, mdl_query(), json!({}));
        let decision = decided(&wallet(Vec::new()), &request);
        assert!(decision.signed, "{alg}");
        assert!(
            decision.declined.is_none(),
            "{alg}: {:?}",
            decision.declined
        );
        assert_eq!(decision.offers.len(), 1, "{alg}");
    }
}

/// The signature's length comes from its `alg`, never from a constant: an
/// ES384 header over a 64-byte signature is malformed.
#[test]
fn an_es384_header_over_an_es256_length_signature_is_refused() {
    let request = signed_with("ES384", 64, mdl_query(), json!({}));
    match decide_dc_api(&wallet(Vec::new()), &request) {
        Read::Unreadable(reason) => assert!(reason.contains("jws_malformed"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// An `alg` the wallet core does not verify is refused by name, whatever
/// the signature's length: never read as ES256, never a panic.
#[test]
fn an_algorithm_the_wallet_core_refuses_is_an_explicit_refusal() {
    let refused = [
        ("ES512", 132),
        ("Ed25519", 64),
        ("EdDSA", 64),
        ("ES256K", 64),
        ("PS256", 256),
        ("ML-DSA-44", 2420),
        ("ML-DSA-65", 3309),
        ("ML-DSA-87", 4627),
        // A COSE name has no place in a JOSE header.
        ("ESP256", 64),
    ];
    for (alg, len) in refused {
        let request = signed_with(alg, len, mdl_query(), json!({}));
        match decide_dc_api(&wallet(Vec::new()), &request) {
            Read::Unreadable(reason) => {
                assert!(reason.contains("algorithm_unsupported"), "{alg}: {reason}");
            }
            other => panic!("{alg}: expected a refusal, got {other:?}"),
        }
    }
}

// --- the verifier's algorithm lists -------------------------------------

/// Without lists, nothing changes: a credential that registered no
/// algorithm is offered as before.
#[test]
fn absent_lists_constrain_nothing() {
    for metadata in [
        json!({}),
        json!({"vp_formats_supported": {}}),
        json!({"vp_formats_supported": {"mso_mdoc": {}}}),
        // Another format's lists do not reach this one.
        json!({"vp_formats_supported": {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES384"]}}}),
    ] {
        let request = unsigned_with(mdl_query(), metadata.clone());
        assert_eq!(declined(&wallet(Vec::new()), &request), None, "{metadata}");
    }
}

/// OpenID4VP 1.0 B.3.4's example client metadata, verbatim: ES256 and
/// ES384 for the issuer-signed JWT and the Key Binding JWT.
#[test]
fn the_appendix_b_3_4_example_lists() {
    let metadata = json!({
      "vp_formats_supported": {
        "dc+sd-jwt": {
          "sd-jwt_alg_values": ["ES256", "ES384"],
          "kb-jwt_alg_values": ["ES256", "ES384"]
        }
      }
    });
    let request = unsigned_with(pid_query(), metadata);
    let cases: [(Option<&str>, &[&str], Option<&str>); 7] = [
        (Some("ES384"), &["ES256"], None),
        (Some("ES256"), &["ES384"], None),
        (
            Some("ES512"),
            &["ES256"],
            Some("issuer_algorithm_not_accepted"),
        ),
        (
            Some("Ed25519"),
            &["ES256"],
            Some("issuer_algorithm_not_accepted"),
        ),
        (
            Some("ES256"),
            &["ML-DSA-65"],
            Some("holder_algorithm_not_accepted"),
        ),
        (None, &["ES256"], Some("issuer_algorithm_unknown")),
        (Some("ES256"), &[], Some("holder_algorithm_unknown")),
    ];
    for (issuer, holder, expected) in cases {
        assert_eq!(
            declined(&pid_with(issuer, holder), &request).as_deref(),
            expected,
            "{issuer:?} / {holder:?}"
        );
    }
}

/// A query that waives holder binding produces no Key Binding JWT, so the
/// `kb-jwt_alg_values` list does not apply to it.
#[test]
fn a_waived_holder_binding_is_not_checked_against_kb_jwt_algorithms() {
    let mut query = pid_query();
    query["require_cryptographic_holder_binding"] = json!(false);
    let metadata = json!({"vp_formats_supported": {"dc+sd-jwt": {
        "kb-jwt_alg_values": ["ES384"],
    }}});
    let request = unsigned_with(query, metadata);
    assert_eq!(
        declined(&pid_with(Some("ES256"), &["ES256"]), &request),
        None
    );
}

/// OpenID4VP 1.0 B.2.2: a listed value is the header's `alg` (rule 1), or a
/// fully-specified one naming that `alg` on the key's curve (rule 2).
#[test]
fn mdoc_lists_compare_as_data() {
    let accepted = [
        // The specification's example: -7 on P-256 meets -7 and -9.
        (("-7", "P-256"), json!([-7])),
        (("-7", "P-256"), json!([-9])),
        (("-35", "P-384"), json!([-35])),
        (("-35", "P-384"), json!([-51])),
        (("-36", "P-521"), json!([-52])),
        // Brainpool: -7 on brainpoolP256r1 is ESB256.
        (("-7", "brainpoolP256r1"), json!([-265])),
        (("-265", "brainpoolP256r1"), json!([-265])),
        (("-8", "Ed25519"), json!([-19])),
        (("-49", ""), json!([-49])),
        // One listed value is enough.
        (("-35", "P-384"), json!([-9, -51])),
    ];
    for (issuer, listed) in accepted {
        let db = mdl_with(issuer, ("-7", "P-256"));
        let request = unsigned_with(mdl_query(), mdoc_lists(listed.clone(), json!([-7])));
        assert_eq!(declined(&db, &request), None, "{issuer:?} in {listed}");
    }

    let refused = [
        // The rules are not symmetric: a header -9 does not meet -7.
        (("-9", "P-256"), json!([-7])),
        (("-7", "P-256"), json!([-51])),
        (("-35", "P-384"), json!([-9])),
        // -7 on brainpoolP256r1 is not ESP256.
        (("-7", "brainpoolP256r1"), json!([-9])),
        (("-8", "Ed25519"), json!([-53])),
        (("-49", ""), json!([-48])),
    ];
    for (issuer, listed) in refused {
        let db = mdl_with(issuer, ("-7", "P-256"));
        let request = unsigned_with(mdl_query(), mdoc_lists(listed.clone(), json!([-7])));
        assert_eq!(
            declined(&db, &request).as_deref(),
            Some("issuer_algorithm_not_accepted"),
            "{issuer:?} in {listed}"
        );
    }
}

/// The device key: an ES384 holder key meets -35 and -51, not -7; the
/// DeviceMac values (-65537..-65539, B.2.2 rule 3) never match, because the
/// wallet signs.
#[test]
fn mdoc_device_auth_lists() {
    let db = mdl_with(("-7", "P-256"), ("-35", "P-384"));
    for (listed, expected) in [
        (json!([-35]), None),
        (json!([-51]), None),
        (json!([-7, -9]), Some("holder_algorithm_not_accepted")),
        (json!([-65538]), Some("holder_algorithm_not_accepted")),
    ] {
        let request = unsigned_with(mdl_query(), mdoc_lists(json!([-7]), listed.clone()));
        assert_eq!(declined(&db, &request).as_deref(), expected, "{listed}");
    }
}

/// A list that is not a non-empty array refuses, rather than constraining
/// nothing.
#[test]
fn a_malformed_list_refuses() {
    let db = mdl_with(("-7", "P-256"), ("-7", "P-256"));
    for listed in [
        json!([]),
        json!(-7),
        json!("ES256"),
        json!(null),
        // Every element must be the format's type: no element is skipped.
        json!([-7, null]),
        // JOSE names are no COSE values.
        json!(["ES256"]),
        json!([-7, "-9"]),
    ] {
        let request = unsigned_with(mdl_query(), mdoc_lists(listed.clone(), json!([-7])));
        assert_eq!(
            declined(&db, &request).as_deref(),
            Some("alg_values_malformed"),
            "{listed}"
        );
    }
}

/// The FFI's per-query candidates drop a refused credential too: the shells
/// agree with the offers.
#[test]
fn a_refused_candidate_is_in_no_view() {
    let mut db = mdl_with(("-7", "P-256"), ("-7", "P-256"));
    let mut second = db.credentials[0].clone();
    second.id = "mdl-2".into();
    second.credential_id = Some(8);
    second.instance_id = Some(8);
    second.issuer_alg = Some("-35".into());
    second.issuer_crv = Some("P-384".into());
    db.credentials.push(second);
    let request = unsigned_with(mdl_query(), mdoc_lists(json!([-51]), json!([-7])));
    let decision = decided(&db, &request);
    let candidates: Vec<&str> = decision.queries[0]
        .candidates
        .iter()
        .map(|candidate| candidate.credential_id.as_str())
        .collect();
    assert_eq!(candidates, ["mdl-2"]);
    assert_eq!(decision.offers.len(), 1);
    let member = &decision.offers[0].members[0];
    assert_eq!(member.credential_id, "mdl-2");
    assert_eq!(member.candidate, 0, "the member points into the view");
}

// --- the circuit catalog's curves ---------------------------------------

fn nym_with(issuer: Option<(&str, &str)>, device: Option<(&str, &str)>) -> CredentialDatabase {
    let mut db = nym_wallet(vec![circuit(
        "longfellow-libzk-v1",
        "urn:circuits:longfellow:nym_auth:v1",
        None,
    )]);
    let credential = &mut db.credentials[0];
    credential.issuer_alg = issuer.map(|(alg, _)| alg.into());
    credential.issuer_crv = issuer.map(|(_, crv)| crv.into());
    credential.holder_algs = device.map(|(alg, _)| alg.into()).into_iter().collect();
    credential.holder_crv = device.map(|(_, crv)| crv.into());
    db
}

fn nym_request() -> Vec<u8> {
    let metadata = json!({"vp_formats_supported": {"zkp_req": {
        "proof_backend_values": ["longfellow-libzk-v1"],
        "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
    }}});
    signed_with("ES256", 64, nym_query(), metadata)
}

/// A credential is offered a proof only on a pair of issuer and device
/// curves a system has a circuit for: the systems in code are P-256/P-256.
/// A mixed pair, a P-384 issuer with a P-256 device key, is refused, never
/// proved with the P-256 circuit.
#[test]
fn zk_eligibility_follows_the_catalog_curves() {
    let p256 = Some(("-7", "P-256"));
    let p384 = Some(("-35", "P-384"));
    let cases = [
        (p256, p256, None),
        (p384, p256, Some("zkp_no_circuit_for_curves")),
        (p256, p384, Some("zkp_no_circuit_for_curves")),
        (p384, p384, Some("zkp_no_circuit_for_curves")),
        // A partial registration is refused, not completed with P-256.
        (None, p256, Some("zkp_curves_unknown")),
        (p256, None, Some("zkp_curves_unknown")),
        // Nothing registered: the TEMPORARY transition default, ESP256 on
        // P-256 for both keys (see `algorithm::Algorithms::of`).
        (None, None, None),
        // The wallet core's ZK path reads IssuerAuth headers -7 and -35
        // only: a fully-specified -9 header is offered no proof.
        (Some(("-9", "P-256")), p256, Some("zkp_curves_unknown")),
        // A registered curve must agree with the header.
        (Some(("-7", "P-384")), p256, Some("zkp_curves_unknown")),
    ];
    for (issuer, device, expected) in cases {
        assert_eq!(
            declined(&nym_with(issuer, device), &nym_request()).as_deref(),
            expected,
            "{issuer:?} / {device:?}"
        );
    }
}

/// The `mso_mdoc` lists do not apply to a `zkp_req` query: it presents a
/// proof, not the mdoc, and its curves come from the catalog.
#[test]
fn mdoc_lists_do_not_reach_a_zkp_req_query() {
    let metadata = json!({"vp_formats_supported": {
        "zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
        },
        "mso_mdoc": {"issuerauth_alg_values": [-51], "deviceauth_alg_values": [-51]},
    }});
    let request = signed_with("ES384", 96, nym_query(), metadata);
    let db = nym_with(Some(("-7", "P-256")), Some(("-7", "P-256")));
    assert_eq!(declined(&db, &request), None);
}

/// Without a registered holder curve, the device curve is the one the
/// fully-specified holder algorithms name, in any order.
#[test]
fn the_device_curve_is_inferred_from_every_holder_algorithm() {
    for algs in [["-7", "-9"], ["-9", "-7"]] {
        let mut db = nym_with(Some(("-7", "P-256")), None);
        db.credentials[0].holder_algs = algs.iter().map(|alg| (*alg).to_owned()).collect();
        assert_eq!(declined(&db, &nym_request()), None, "{algs:?}");
    }
    // Two curves named: no single device curve.
    let mut db = nym_with(Some(("-7", "P-256")), None);
    db.credentials[0].holder_algs = vec!["-9".into(), "-51".into()];
    assert_eq!(
        declined(&db, &nym_request()).as_deref(),
        Some("zkp_curves_unknown")
    );
}

/// The wallet re-plans without the algorithm lists and keeps its first 32
/// offers. A candidate the lists leave beyond that cap is not offered: the
/// wallet could not resolve its pick (`pick_unmatched`).
#[test]
fn an_offer_beyond_the_wallets_cap_is_not_offered() {
    let licences = |count: u64| {
        let mut db = CredentialDatabase::new(MatchProfile::default());
        db.registered = Some("2026-12-03".into());
        let template = mdl_with(("-7", "P-256"), ("-7", "P-256")).credentials[0].clone();
        for i in 0..count {
            let mut credential = template.clone();
            credential.id = format!("mdl-{i}");
            credential.credential_id = Some(100 + i);
            credential.instance_id = Some(100 + i);
            if i + 1 == count {
                credential.issuer_alg = Some("-35".into());
                credential.issuer_crv = Some("P-384".into());
            }
            db.credentials.push(credential);
        }
        db
    };
    let request = unsigned_with(mdl_query(), mdoc_lists(json!([-51]), json!([-7])));
    // 32 licences: the ES384 one is the wallet's 32nd offer.
    let decision = decided(&licences(32), &request);
    assert_eq!(decision.offers.len(), 1);
    assert_eq!(decision.offers[0].members[0].credential_id, "mdl-31");
    // 33: it is the 33rd, beyond the wallet's cap.
    assert_eq!(
        declined(&licences(33), &request).as_deref(),
        Some("offer_beyond_wallet_cap")
    );
}

// --- the TEMPORARY transition default -----------------------------------
//
// A credential that registered no algorithm reads as ESP256 on P-256 for
// the issuer and the holder key, until both SDKs call `set_algorithms`
// (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/474,
// https://github.com/sirosfoundation/siros-sdk-swift/issues/330). Remove
// these tests with the default.

/// With nothing registered, ES256 lists match and an ES384-only list does
/// not: the default is ES256, never "anything".
#[test]
fn an_unregistered_mdoc_reads_as_es256() {
    let db = wallet(Vec::new());
    assert!(db.credentials[0].issuer_alg.is_none() && db.credentials[0].holder_algs.is_empty());
    for (issuer, device, expected) in [
        (json!([-7]), json!([-7]), None),
        (json!([-9]), json!([-9]), None),
        (
            json!([-51]),
            json!([-7]),
            Some("issuer_algorithm_not_accepted"),
        ),
        (
            json!([-7]),
            json!([-35, -51]),
            Some("holder_algorithm_not_accepted"),
        ),
    ] {
        let request = unsigned_with(mdl_query(), mdoc_lists(issuer.clone(), device.clone()));
        assert_eq!(
            declined(&db, &request).as_deref(),
            expected,
            "{issuer} / {device}"
        );
    }
}

/// The same for an SD-JWT VC, against B.3.4's example lists and an
/// ES384-only verifier.
#[test]
fn an_unregistered_sd_jwt_reads_as_es256() {
    let db = pid_with(None, &[]);
    let lists = |issuer: Value, holder: Value| {
        json!({"vp_formats_supported": {"dc+sd-jwt": {
            "sd-jwt_alg_values": issuer, "kb-jwt_alg_values": holder,
        }}})
    };
    let example = unsigned_with(
        pid_query(),
        lists(json!(["ES256", "ES384"]), json!(["ES256", "ES384"])),
    );
    assert_eq!(declined(&db, &example), None);
    let es384 = unsigned_with(pid_query(), lists(json!(["ES384"]), json!(["ES384"])));
    assert_eq!(
        declined(&db, &es384).as_deref(),
        Some("issuer_algorithm_not_accepted")
    );
}

/// The default applies only when nothing is registered: a partial
/// registration is read as registered, and refuses where it falls short.
#[test]
fn a_partial_registration_is_not_defaulted() {
    let request = unsigned_with(mdl_query(), mdoc_lists(json!([-7]), json!([-7])));
    let mut curve_only = wallet(Vec::new());
    curve_only.credentials[0].issuer_crv = Some("P-256".into());
    assert_eq!(
        declined(&curve_only, &request).as_deref(),
        Some("issuer_algorithm_unknown")
    );
    let mut issuer_only = wallet(Vec::new());
    issuer_only.credentials[0].issuer_alg = Some("-7".into());
    issuer_only.credentials[0].issuer_crv = Some("P-256".into());
    assert_eq!(
        declined(&issuer_only, &request).as_deref(),
        Some("holder_algorithm_unknown")
    );
    // A malformed registration refuses too: a COSE value that is no integer.
    let mut malformed = wallet(Vec::new());
    malformed.credentials[0].issuer_alg = Some("ES256".into());
    malformed.credentials[0].holder_algs = vec!["-7".into()];
    assert_eq!(
        declined(&malformed, &request).as_deref(),
        Some("issuer_algorithm_unknown")
    );
}
