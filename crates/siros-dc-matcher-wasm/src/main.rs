//! The matcher binary.
//!
//! Runs inside the Android credential picker: no network, no filesystem, and a
//! hard time budget. It reads the verifier's request and the credential blob
//! this wallet registered, decides which credentials to offer, and emits picker
//! entries.
//!
//! The decision itself is the wallet core's: this binary reads the inputs,
//! hands them to the engine crate (`siros-dc-matcher-engine`, the
//! presentation core's K2 subset over the registered blob), and renders what
//! it returns. The shells hold no matching semantics — that is the switch's
//! point: one matching implementation, in the wallet core.
//!
//! # A trap is a silent failure
//!
//! If this binary panics, the picker shows no entries — which the user cannot
//! tell apart from "you have no matching credential". There is no error
//! surface at all. That is why `unwrap` and `expect` are denied below rather
//! than merely discouraged, and why the release profile aborts instead of
//! unwinding. The deliberate traps are a host that breaks its ABI, which
//! `android-credman` turns into panics, and inputs too large to allocate.
//!
//! # Two host behaviours every emitter must respect
//!
//! An entry with no icon is dropped, and declaring one set id twice discards
//! everything — both silently. See [`Diagnostics`] for the full account.
//!
//! # The host
//!
//! Every host call goes through `android-credman`; its contract is
//! `crates/android-credman-sys/ABI.md`. The binary calls nothing above host
//! level 2.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::indexing_slicing)]
// A panicking std method that clippy.toml names takes an #[expect] with the
// reason it cannot recover, as each panic of the matcher does.
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]
// Off the wasm target there is no host, so the decision path is reached from
// the unit tests alone. The wasm build, which CI lints, keeps dead code an
// error.
#![cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]

mod picker;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod simple_allocator;

// The host calls `_start`, which `wasm32-unknown-unknown` has no CRT to
// export. The shipped build is `wasm32-wasip1` (see the Makefile); this
// target is the WASI-free alternative and builds on the pinned toolchain:
//
//     cargo build -p siros-dc-matcher-wasm --target wasm32-unknown-unknown \
//         --profile wasm-release
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[unsafe(no_mangle)]
extern "C" fn _start() {
    main();
}

use android_credman::SetSink;
use picker::{emit_set, Member};
use siros_dc_matcher_core::db::CredentialDatabase;
use siros_dc_matcher_engine::{self as engine, Read};

/// Prefix of the set ids: offer `n` is the set `siros-n`.
///
/// A set is a group of entries the picker selects *together*. Each set holds
/// the members of one offer, which the user presents as a unit; the
/// alternative ways to satisfy the request are separate sets.
const SET_PREFIX: &str = "siros";

#[cfg(target_arch = "wasm32")]
fn main() {
    let host = android_credman::Host::connect();
    // Every entry this matcher offers is in a set. A host below level 2 has
    // no sets, so it gets nothing, and the inputs are not read.
    let Some(mut sets) = host.entry_sets() else {
        return;
    };
    let request = host.request();
    let blob = host.credentials();
    let caller = host.calling_app();
    let input = Input {
        request: &request,
        blob: &blob,
        origin: caller.origin().map_or("", android_credman::C8Str::as_str),
    };
    run(&input, &mut sets);
}

/// Off the wasm target there is no host. The binary still builds there so
/// that its decision path is unit tested through [`run`].
#[cfg(not(target_arch = "wasm32"))]
fn main() {}

/// What the host hands one invocation.
struct Input<'a> {
    /// The DC API request JSON.
    request: &'a [u8],
    /// The blob this wallet registered.
    blob: &'a [u8],
    /// The caller's origin as the platform verified it, empty for an app.
    origin: &'a str,
}

/// One matcher invocation, from the host's inputs to emitted entries.
///
/// Separate from [`main`] so it can be driven on the build machine in
/// tests, against a real request and the committed golden blob, with a
/// stand-in [`SetSink`].
fn run(input: &Input<'_>, sets: &mut impl SetSink) {
    let request = input.request;
    let Ok(db) = CredentialDatabase::from_cbor(input.blob) else {
        // Nothing can be offered from a blob we cannot read, and nothing can
        // be said about it either: the debug flag lives inside the blob. This
        // is indistinguishable from "no matching credential" in the picker —
        // the wallet-side registration is where such a failure has to be
        // caught, which is what the golden-vector test in core is for.
        return;
    };
    let diag = Diagnostics {
        enabled: db.profile.debug,
    };

    // The engine reads the request: the first entry that names a registered
    // protocol and reads, which is what makes the verifier's protocol
    // negotiation work. Nothing in it is authenticated; the wallet checks
    // the request at selection.
    let decision = match engine::decide_dc_api(&db, request) {
        Read::Decided(decision) => decision,
        Read::Unsupported(_) | Read::Unreadable(_) => {
            // The engine does not name the reason twice: re-reading the
            // request here would compose it on the production path too.
            // What the debug entry loses is the engine's own wording —
            // the wallet-side logs keep it, through the FFI's errors.
            diag.emit(sets, "request", || "no readable request entry".to_owned());
            return;
        }
    };

    // OpenID4VP 1.0 §6.4: "If the Wallet cannot deliver all non-optional
    // Credentials requested by the Verifier according to these rules, it
    // MUST NOT return any Credential(s)". Offering the half that matched
    // would be worse than offering nothing: the user consents to a
    // presentation that cannot satisfy the verifier.
    if let Some(declined) = &decision.declined {
        diag.emit(sets, &declined.code, || declined.message.clone());
        return;
    }

    for (index, offer) in decision.offers.iter().enumerate() {
        // Resolved before declaring the set. Skipping one after the fact
        // would leave the declared length disagreeing with the entries
        // actually added, and a gap in the positions — which the host is
        // right to treat as a matcher bug. An offer we cannot fully emit is
        // not offered at all.
        let resolved: Option<Vec<_>> = offer
            .members
            .iter()
            .map(|member| {
                db.credentials
                    .get(member.registration)
                    .filter(|credential| credential.id == member.credential_id)
                    .map(|credential| (member, credential))
            })
            .collect();
        let Some(resolved) = resolved else {
            continue;
        };

        let set_id = format!("{SET_PREFIX}-{index}");

        // Why the verifier says it wants this offer (§6.2). Computed once
        // per offer and shown on each of its entries: the purposes belong
        // to the credential sets the offer satisfies, and the offer is what
        // the user is consenting to as a unit, so every card in it is being
        // offered for those reasons.
        let purpose = offer.purpose_line.clone();

        let mut members = Vec::with_capacity(resolved.len());
        for (member, credential) in &resolved {
            // The platform's own attestation of who is asking — the only
            // trustworthy statement of that, since anything naming an
            // origin inside the request body is the request describing
            // itself. The wallet is told it separately, so carrying it lets
            // the wallet check the matcher was shown the same caller. The
            // dropped counts ride along for the same reason: a wallet
            // cannot tell a count from a bound by looking, so the second
            // field says which this is.
            let mut data = member.data.clone();
            if let Some(object) = data.as_object_mut() {
                object.insert(
                    "verified_origin".to_owned(),
                    serde_json::Value::String(input.origin.to_owned()),
                );
                object.insert(
                    "combinations_dropped".to_owned(),
                    serde_json::json!(decision.dropped),
                );
                object.insert(
                    "combinations_dropped_is_exact".to_owned(),
                    serde_json::json!(decision.dropped_is_exact),
                );
                // The pick payload (K3): what the wallet's re-plan
                // resolves against its own intake. New with the switch;
                // the wallet reads it to convert the chosen entry into a
                // selection.
                object.insert("pick".to_owned(), member.pick.clone());
            }
            members.push(Member {
                credential_id: &credential.id,
                title: &credential.title,
                subtitle: &credential.subtitle,
                data: data.to_string(),
                // A null icon costs the whole entry: the host drops it and
                // logs `Null icon for icon` in its own process, so a
                // credential registered without image bytes would silently
                // not exist in the picker. #19 gave the diagnostic entries
                // this fallback; a real entry needs it at least as much,
                // because a user is looking for that credential. The
                // `filter` covers a zero-length `IconRef`, which yields
                // `Some(&[])` and reaches the host as no image.
                icon: db
                    .icon_bytes(credential)
                    .filter(|bytes| !bytes.is_empty())
                    .unwrap_or(FALLBACK_ICON_PNG),
                disclaimer: purpose.as_deref(),
                fields: member.rows.clone(),
            });
        }
        emit_set(sets, &set_id, &members);
    }
}

// ============================================================================
// Diagnostics
// ============================================================================

/// Why a request produced no entry, surfaced where it can actually be seen.
///
/// This binary has no logging channel: its only imports are `credman` and
/// `credman_v2`, neither of which exposes anything like a log call, and it
/// runs inside a sandboxed host process that no logcat filter on the wallet
/// side can look into. The picker UI is the one surface it has, so when the
/// wallet registered with `profile.debug` set, a request that matches nothing
/// gets exactly one entry naming the reason instead of silence.
///
/// Off by default, and the wallet must never enable it in production: an
/// end user cannot act on "not satisfiable", and selecting the entry hands
/// the wallet a credential id that does not exist. The wallet-side gate is
/// the app's own debuggable flag.
///
/// Two host behaviours shape this, both learned the hard way and neither
/// documented anywhere:
///
/// * An entry with no icon is silently dropped. The host logs
///   `WasmRuntime: Null icon for icon` in its own process and shows nothing.
///   Every diagnostic therefore carries [`FALLBACK_ICON_PNG`], and at the
///   same 64x64 as real entries — a 4x4 one was dropped just the same.
/// * Declaring the same set id twice in one invocation makes the host
///   discard the *whole* output, silently. Every path that emits a
///   diagnostic returns immediately afterwards, and each uses its own set
///   id, so no invocation can ever declare one twice.
struct Diagnostics {
    enabled: bool,
}

impl Diagnostics {
    /// Emit one entry in its own set, `siros-debug-<kind>`, if enabled.
    ///
    /// The message is a closure rather than a string so that composing it
    /// costs nothing on the production path, where diagnostics are off.
    fn emit(&self, sets: &mut impl SetSink, kind: &str, message: impl FnOnce() -> String) {
        if !self.enabled {
            return;
        }
        let message = message();
        let set_id = format!("siros-debug-{kind}");
        let entry = Member {
            credential_id: "siros-debug-entry",
            title: "[SIROS DEBUG] no match",
            // Picker subtitles are typically single-line and short. The
            // message is written terse and passed whole, so nothing important
            // silently falls off the end.
            subtitle: &message,
            data: "{}".to_owned(),
            icon: FALLBACK_ICON_PNG,
            // A diagnostic entry has no verifier reason to show; the whole
            // message is already in the subtitle.
            disclaimer: None,
            fields: Vec::new(),
        };
        emit_set(sets, &set_id, &[entry]);
    }
}

/// A 64x64 solid-colour PNG for diagnostic entries — the same dimensions the
/// wallet ships for real ones. See [`Diagnostics`] for why it exists and why
/// it is this size.
#[rustfmt::skip]
const FALLBACK_ICON_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x08, 0x02, 0x00, 0x00, 0x00, 0x25, 0x0B, 0xE6,
    0x89, 0x00, 0x00, 0x00, 0x50, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0xED, 0xCF, 0x41, 0x09, 0x00,
    0x00, 0x08, 0x04, 0xB0, 0xCB, 0x61, 0x10, 0xDB, 0xD8, 0xBF, 0x86, 0x11, 0x7C, 0x0B, 0x83, 0x15,
    0x58, 0xAA, 0xE7, 0xB5, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x5C, 0x16, 0x49, 0xAB, 0xD0, 0x97, 0x3A, 0x79, 0x4A, 0x21, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The committed golden blob - the same bytes `golden_blob.rs` in core
    /// guards - so this exercises the real decoder against the real encoder's
    /// output, not a hand-built stand-in. The golden blob predates the
    /// switch: no registration date, the retired profile shape. It is the
    /// version-skew case, and the paths must complete on it too.
    fn golden_blob() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../siros-dc-matcher-core/tests/golden/credential_database_v1.cbor"
        ))
        .expect("golden vector")
    }

    /// Stands in for the host and drops what it is given.
    struct Discard;

    impl SetSink for Discard {
        fn add_entry_set<K: android_credman::EntryKind>(
            &mut self,
            _set: &android_credman::EntrySet<'_, K>,
        ) {
        }
    }

    /// One invocation of the decision path, with emission dropped.
    fn invoke(request: &[u8], blob: &[u8], origin: &str) {
        let input = Input {
            request,
            blob,
            origin,
        };
        run(&input, &mut Discard);
    }

    fn mdl_request(claim: &str) -> String {
        format!(
            r#"{{"requests":[{{"protocol":"openid4vp-v1-unsigned","data":{{"dcql_query":{{"credentials":[{{"id":"mdl","format":"mso_mdoc","meta":{{"doctype_value":"org.iso.18013.5.1.mDL"}},"claims":[{{"path":["org.iso.18013.5.1","{claim}"]}}]}}]}},"nonce":"n"}}}}]}}"#
        )
    }

    /// The whole decision path, host-side. Emission is dropped here, so what
    /// this proves is that every branch runs to completion without
    /// trapping on real inputs - the property the denied `unwrap`/`panic`
    /// lints exist for. A trap in the sandbox is a silent "no match".
    #[test]
    fn run_completes_on_every_path() {
        let blob = golden_blob();
        // Policy-less legacy claims fail closed without trapping.
        invoke(
            mdl_request("family_name").as_bytes(),
            &blob,
            "https://verifier.example",
        );
        // Unsatisfiable: it has no age_over_21. §6.4 says offer nothing.
        invoke(mdl_request("age_over_21").as_bytes(), &blob, "");
        // No supported request at all.
        invoke(b"{\"requests\":[]}", &blob, "");
        // A blob the decoder rejects.
        invoke(mdl_request("family_name").as_bytes(), b"\x00\x01\x02", "");
        invoke(b"", b"", "");
    }

    /// With the debug flag in the profile, the same paths run through the
    /// diagnostic emitters too.
    #[test]
    fn run_completes_on_every_path_with_diagnostics_on() {
        let mut db = CredentialDatabase::from_cbor(&golden_blob()).unwrap();
        db.profile.debug = true;
        let blob = db.to_cbor().unwrap();
        invoke(mdl_request("age_over_21").as_bytes(), &blob, "");
        invoke(
            b"{\"requests\":[{\"protocol\":\"urn:example:x\",\"data\":{}}]}",
            &blob,
            "",
        );
        invoke(mdl_request("family_name").as_bytes(), &blob, "");
    }

    /// Off is the production state, and it must cost nothing: the message
    /// closure is never run.
    #[test]
    fn disabled_diagnostics_never_compose_their_message() {
        let composed = Cell::new(false);
        Diagnostics { enabled: false }.emit(&mut Discard, "x", || {
            composed.set(true);
            String::new()
        });
        assert!(!composed.get());

        let composed = Cell::new(false);
        Diagnostics { enabled: true }.emit(&mut Discard, "x", || {
            composed.set(true);
            String::new()
        });
        assert!(composed.get());
    }

    fn nym_blob(debug: bool) -> Vec<u8> {
        let mut db = siros_dc_matcher_core::fixtures::nym_wallet(vec![
            siros_dc_matcher_core::fixtures::circuit("longfellow-libzk-v1", "urn:circuit:1", None),
        ]);
        db.profile.debug = debug;
        db.to_cbor().unwrap()
    }

    fn zkp_req_request(query: serde_json::Value) -> String {
        serde_json::json!({"requests": [{"protocol": "openid4vp-v1-unsigned",
            "data": {"dcql_query": {"credentials": [query]}, "nonce": "n"}}]})
        .to_string()
    }

    /// The `zkp_req` branch, every way through: a match, no system, an
    /// invalid query, object `claims`, and ordinary claims on the format,
    /// with diagnostics on and off — on blobs that carry a registration
    /// date and on the golden blob, which predates it and must fail
    /// closed.
    #[test]
    fn run_completes_on_every_zkp_req_path() {
        let nym = "eu.europa.ec.eudi.nym_auth.1";
        let queries = [
            serde_json::json!({"id": "q", "format": "zkp_req", "meta": {"source_format": "mso_mdoc", "doctype_value": nym},
                "_req": [{"fn_id": "age_check", "return": "a", "params": {"ge": "2008-10-10"}},
                        {"fn_id": "pseudonym", "return": "n", "params": {"config": "x".repeat(300)}},
                        {"fn_id": "future", "return": "f"}]}),
            serde_json::json!({"id": "q", "format": "zkp_req", "meta": {"source_format": "mso_mdoc", "doctype_value": nym},
                "claims": {"_req": [{"fn_id": "age_check", "return": "a"}]}}),
            serde_json::json!({"id": "q", "format": "zkp_req", "meta": {"source_format": "mso_mdoc", "doctype_value": nym},
                "_req": [], "claims": [{"path": ["a", "b"]}]}),
            serde_json::json!({"id": "q", "format": "zkp_req", "meta": 7}),
        ];
        for debug in [false, true] {
            for blob in [nym_blob(debug), golden_blob()] {
                for query in &queries {
                    invoke(zkp_req_request(query.clone()).as_bytes(), &blob, "");
                }
            }
        }
    }
}
