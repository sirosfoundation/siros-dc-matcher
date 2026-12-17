# Changelog

Notable changes to the matcher and its AAR/XCFramework. `siros-dcql` moved
home with the presentation-engine switch below: the wallet-core repository
owns and publishes the crate, and this repository consumes it.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are reconstructed from git history for releases made before this file
existed.

## Unreleased — registration-projection security hardening (breaking)

`matcher.wasm` is 348,425 bytes against a deliberately raised 360,448-byte
(352 KiB) budget; typed claim values and the new policy/fact checks account for
the 21,967-byte increase over v0.13.1.

### Changed

- **Blob version 3** carries typed claim values, explicit per-claim disclosure
  policy and TR5 AKI/store-admission facts. `FfiClaim.value` is now an
  `FfiClaimValue`, `FfiClaim.disclosure` is required, and
  `SirosBlobBuilder.set_issuer_facts` records verified issuer facts. Legacy
  strings remain strings rather than being reparsed as JSON; legacy claims
  without disclosure policy and registrations without issuer facts fail closed.
- The builder omits VCTM `sd: never` claims and their object ancestors, and both
  builder and decoder reject the nym_auth protected attributes (`ssc`, `psc`,
  `secret_seed`, `birth_date`). Duplicate opaque credential ids and trailing or
  duplicate-key CBOR are rejected; rendering uses the registration index.
- Missing algorithm metadata no longer defaults to ES256/P-256. Algorithm lists
  and ZK curve selection refuse unknown metadata.
- Request, registration, candidate, metadata and `zkp_req` response/planner work
  now have explicit size, count and aggregate byte budgets. Candidate metadata
  is shared rather than cloned per candidate in the engine.

## v0.13.1 (2026-12-15) — the wallet-core security-audit re-pin

Part of https://github.com/sirosfoundation/siros-wallet-core/issues/270.
`matcher.wasm` is 326,458 bytes against the unchanged 327,680-byte (320 KiB)
budget.

### Changed

- `siros-wallet-core` re-pinned from `031daee` (v0.17.0+2) to the v0.18.5
  tag (`6fdd0acd`): one rev across the workspace — the nine engine
  dependencies and the `[patch.crates-io]` `siros-dcql` entry — carrying
  the December security-audit fixes (seed commitments compared in
  constant time, deterministic CBOR decoding, canonicalized ZKP CBOR
  vectors, redacted `nym_auth` registration claims) plus the codec's
  algorithm-carrying key/signature types (OKP Ed448, AKP ML-DSA). No
  matcher-side API change: the picker's K2 subset touches none of the
  surfaces that broke (#68, fixes #67).
- The Rust toolchain pin is 1.100.1 (#61). The rebuild changes
  `matcher.wasm`; the AAR/XCFramework ship the new bytes.

## v0.13.0 (2026-12-10) — the algorithm range

Part of https://github.com/sirosfoundation/siros-wallet-core/issues/270.
`matcher.wasm` is 325,161 bytes against a raised 327,680-byte (320 KiB)
budget.

### Changed

- `siros-wallet-core` pinned at `031daee`: ES384 Request Objects are read
  (signature length from the `alg`); other `alg`s refuse as
  `algorithm_unsupported`.
- `zkp_req` proof rows show the `fn_id` as the label: the rulebook's wording
  (G9) sits behind `siros-zkp-catalogues`' `credential` feature, which the
  picker does not link.
- A `zkp_req` candidate is offered only when a system has a circuit for its
  issuer and device curves (the circuit catalog's pair); a credential without
  registered curves is offered no proof (`zkp_curves_unknown`). A credential
  that registers no algorithm at all reads as ES256 on P-256 for both keys:
  a temporary transition default, removed once both SDKs call
  `set_algorithms` (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/474,
  https://github.com/sirosfoundation/siros-sdk-swift/issues/330).

### Added

- The verifier's per-format algorithm lists (OpenID4VP 1.0, Appendix B:
  `sd-jwt_alg_values`, `kb-jwt_alg_values`, `issuerauth_alg_values`,
  `deviceauth_alg_values`) decide which credentials are offered. Absent
  lists constrain nothing. Until the wallet core applies the lists itself,
  an offer is kept only when the wallet's own (unfiltered, capped) offers
  hold it, so its pick resolves.
- Blob credential fields `issuer_alg`, `issuer_crv`, `holder_algs`,
  `holder_crv`, and `SirosBlobBuilder.set_algorithms` with `FfiAlgorithms`;
  `BlobError.UnknownCredential`.

## v0.13.0 (2026-12-10) — the presentation-engine switch (breaking)

**Breaking.** The matcher's matching semantics became the wallet core's: the
in-repo evaluator, match profile, protocol dispatch and purpose lines retired,
replaced by `siros-wallet-core`'s presentation core — `siros-presentation`'s
no-`wallet` K2 subset, the one the credential picker is specified to run —
assembled over this repository's registered blob by the new
`siros-dc-matcher-engine` crate. One matching implementation for every
platform (the picker, the SDKs, the wallet); the specification's semantics
carried once. `matcher.wasm` is 308,574 bytes against a raised 317,440-byte
(310 KiB) budget. The vector set digest is unchanged:
`9f482d7a3fb87cb1381d0dfb7a2fc396b6cd3c1eba97c5d76f44e47142b751ac`.

### Removed

- `siros-dc-matcher-core`'s `evaluator`, `profile`, `purpose`, `request` and
  `circuit_capabilities` modules, and the `siros-dcql` fork this workspace
  carried: all of it superseded by the wallet core (architecture §7,
  "Ownership of existing code"). The published `siros-dc-matcher-core` keeps
  the verifier-side trio — `zkp_req`, `zkp_req_response`, `proof_time` — that
  published verifier builds consume; the wallet core supersedes those when
  the verifier migrates.
- The mdoc ZK path (`mso_mdoc_zk`): retired with the wallet core's
  architecture. A request for the format matches nothing; `add_zk_system` on
  the builder still records the registration, so an SDK that calls it still
  builds.
- The `zkp_req` registration parameters — `system_id`, `functions`,
  `credential_type`, `capabilities` — and the plan JSON the matched metadata
  carried: the nym_auth systems in code know their circuits and their
  functions (N5), and the wallet re-plans from its own intake, resolving the
  entry's `pick` payload (`Planned::picked` in the wallet core). The
  `zkp_req_plan` FFI entry point is unchanged.

### Changed

- **The blob: version 2.** The match profile lost its rule fields (the rules
  became code; an older matcher reading a version-2 blob would apply its
  defaults to a registration that no longer carries them, declining
  everything with nothing said), and the blob gained `registered` — the
  registration's proof date, stamped by the builder on the device — and the
  per-credential wallet-state `credentialId`/`instanceId` the pick names
  (K3). A version-1 blob still decodes and still matches claims; it offers no
  `zkp_req` credential (a proof's age bounds need a date the old blob does
  not carry: fail closed) and its picks do not round-trip.
- **The request shape is the wallet core's.** `nonce` and `response_type:
  "vp_token"` are required; the signed protocols' Request Objects carry the
  `typ: oauth-authz-req+jwt` header; the ES256 signature is 64 bytes in
  shape, verified never by the picker (intake verifies at selection); a
  multisigned request's client identifier is in the signers' protected
  headers, never the payload. Requests that predate these rules are refused
  with the reader's own reasons.
- **`zkp_req` follows nym_auth rulebook 0.5.** The verifier must send both
  `zkp_req` lists in `client_metadata` (§1.2); the nym policy (signed,
  encrypted mode, the verifier's Client Identifier) applies; the query's
  parameters follow the catalogue (`range`'s grammar, `ver`, `prf`); a bare
  DCQL query refuses `zkp_req` — the policy reads the envelope a bare query
  does not carry.
- The purpose line, the proof-statement rows and the failure codes come from
  the wallet core (`siros-display`): same wording, one source.
- The MSRV of everything inside the picker is 1.94, the wallet core's floor
  (the retired evaluator's 1.82 died with it).
- `siros-dcql` is the wallet core's crate now: published from its repository,
  consumed here git-pinned through the workspace's `[patch.crates-io]`. The
  semver and publishable CI jobs for it moved with it.

### Added

- `siros-dc-matcher-engine`: the picker's matching engine — the wallet core's
  K2 subset over the registered blob, one decision model both shells render
  (the wasm binary's picker entries and the FFI's match outcome). Never
  published: a published crate cannot depend on git sources.
- The entry metadata carries `pick` — `{"offer", "query", "credential"}`, the
  K3 payload the wallet's re-plan resolves — and `position`, beside the
  contract the wallet app already reads (`matcher`, `protocol`, `query_id`,
  `credential_id`, `capabilities`, `claims`, `zkp_req`, `verified_origin`,
  `combinations_dropped`, `combinations_dropped_is_exact`).
- `FfiCredential` carries the wallet-state `credentialId`/`instanceId`.
- The binary's `data` JSON for `zkp_req` names the system in code
  (`urn:circuits:…`), its backend and the chosen option.

## v0.12.0 — 2026-11-01

`matcher.wasm` is 304,960 bytes against the 307,200-byte budget (303,418 at v0.11.0). The vector
set digest is unchanged: `9f482d7a3fb87cb1381d0dfb7a2fc396b6cd3c1eba07c5d76f44e47142b751ac`.
`siros-dcql` and `siros-dc-matcher-core` are versioned 0.12.0 in lockstep with
`siros-dc-matcher-ffi`.

### Changed

- The matcher calls the host through the new `android-credman-sys` and
  `android-credman` crates (MIT OR Apache-2.0, from
  APTITUDE-Consortium/dcapi-matcher). `crates/android-credman-sys/ABI.md`
  documents the host ABI.
- Below host level 2 the matcher emits nothing; it used to call the
  `credman_v2` functions regardless.
- On level 2 and above, the matcher traps when the host breaks its ABI: a
  calling-app field that is not UTF-8, a credential read that reports more
  bytes than it was asked for, or one that copies nothing before the reported
  size. It used to emit entries from the first two. Release and debug builds
  trap alike.
- The registered blob is read until complete; a short
  `ReadCredentialsBuffer` read used to leave its tail zeroed.
- `siros-dc-matcher-core`'s unused `sink` module is removed.
- Entry metadata is the standard object
  `{"display_skipped":bool,"host_level":n,"data":{…}}`. The matcher's own
  members moved under `data`; `host_abi` became `host_level`.
- A NUL inside a picker string becomes a space; it used to end the string.
- The error types of `siros-dcql` and `siros-dc-matcher-core` derive
  `Display` and `Error` with `thiserror`; their text is unchanged.
  `PathError`, `DecodeError` and `NoQuery` implement `std::error::Error`.
  `NoQuery::reason` is removed: `NoQuery`'s `Display` gives the same text.
- Only the DC API matcher panics. `siros-dcql` turns one dial per query to
  enumerate an option's combinations, where it divided by each query's
  candidate count. The test host writes the calling-app fields and finds a
  captured entry without indexing or `copy_from_slice`.
- `CapabilitiesError` is an enum: `Json` holds the `serde_json::Error` as its
  source, and `Schema` holds the `SchemaViolation` with the reason the text
  carried before.

### Fixed

- `matcher.wasm` v0.8.0 to v0.11.0 imported `wasi_snapshot_preview1.random_get`,
  which the host lacks, and trapped on `zkp_req` requests. The `zkp_req`
  planner and response checks and `siros-dcql`'s `DcqlQuery::validate` use
  `rustc-hash`'s `FxHashSet` now. `siros-dcql` gains the `rustc-hash`
  dependency; its API is unchanged.

### Added

- `scripts/check_matcher_abi.py` checks each import of `matcher.wasm`, with
  its signature, against the ABI table, and the `_start` and `memory`
  exports. CI and the release job run it.
- `clippy.toml` forbids std's `HashMap`, `HashSet` and `RandomState` in the
  crates that link into `matcher.wasm`.
- Each crate root but the matcher's and the test host's denies clippy's panic
  lints outside the tests, and `clippy.toml` names the std methods that panic on an argument
  and share their name with a method that does not.
  `scripts/check_panic_sites.py` fails on a root without the lints and on an
  `allow` of them outside the tests, and finds the panics no lint covers. CI
  runs both.

### Removed

- `docs/plan.md`, the plan of the first release.

## v0.11.0 — 2026-10-20

Adopts the `nym_auth` rulebook v0.4. **Breaking** (a minor bump, pre-1.0): the
FFI was renamed, so a consumer must regenerate its bindings, and **wallets must
re-register**: a credential blob built before this release has no `zkp_req`
format rule and declines the format. `siros-dcql` and `siros-dc-matcher-core`
are versioned 0.11.0 to match the release; `siros-dcql` has no change.
Consumers that keep a copy of the vectors (siros-sdk-kotlin, siros-sdk-swift)
must re-copy `zkp_req`, `zkp_req_response`, `zkp_req_unsat` and `proof_time`
from the v0.11.0 tag; the vector set digest below identifies them.
`matcher.wasm` is 303,418 bytes against the 307,200-byte budget.

### Changed

- **BREAKING (rulebook v0.4):** the matcher follows
  `nym_auth_rulebook` v0.4 (`fea9a0a`). Names: `circuit_zk` is `zkp_req`
  (format, capability family, modules, FFI `add_zkp_req_system`,
  `zkp_req_plan`, `ZkpReqPlanError`, `FfiMatchedCredential.zkp_req`), `req` is
  `_req`, request item `id` is `fn_id`, `pseudonym-v1-sha256` is `pseudonym`,
  `circuit_id` is `system_id` (registration param `system_id`),
  `circuit_id_values` / `circuit_proof_system_values` are `system_id_values` /
  `proof_system_values`, the plan's `circuit_filter` is `system_filter`
  (`system_ids`). The request carries `meta.source_format` (`mso_mdoc`,
  `bbs_cd`); `pseudonym` takes `config`, `ver` (integer) and `prf`;
  `verifier_id_type` is gone (an undeclared parameter if sent). The rulebook
  example shape (`claims._req`, `{fn_id, input}` envelope) is not a request
  shape any more. Bindings are regenerated. Wallets must re-register: a blob
  built before this change has no `zkp_req` format rule and declines the
  format. Capability catalogs that name the presentation `circuit_zk` must say
  `zkp_req`, and a `pseudonym` entry must list `config`, `ver` and `prf`.
- **BREAKING (response):** a presentation is the base64url (unpadded) CBOR
  `ZkpPresentation {system_id, proof, issuer_key_set, ? proof_time, results}`
  (rulebook v0.4), replacing the JSON shape. `issuer_key_set` replaces
  `x5chain` (DER certificates as byte strings; limits kept: 8 elements, 4096
  bytes each); `proof_system` and `circuit_id` are not members; a pseudonym is
  a byte string (32 for `prf` `sha-256`, 48 for `hashdh-bls12381g1`), a
  predicate result is `true`. Strict CBOR: definite lengths only, no duplicate
  keys, no trailing bytes. `proof_time` (tag-0 tdate) must be the exact 20-byte
  form and is required for `mso_mdoc`. All response vectors are regenerated
  (143, by `scripts/gen_zkp_req_response_vectors.py`); refusal codes are new
  (see the vectors README).
- The evaluator never offers a request the rulebook calls unsatisfiable
  (`zkp_req::unsatisfiable`, 16 codes, vectors in `tests/vectors/zkp_req_unsat`),
  and requires the stored attestation to be of the request's `source_format`.
  Which configurations a circuit supports remains its capabilities' say.
- Non-disclosure: a request through any format other than `zkp_req` for `ssc`,
  `psc`, `secret_seed` or `birth_date` of a nym_auth attestation (including a
  wildcard path, or no `claims`) does not match it. `birth_date` of other
  credentials is unaffected.

### Added

- `proof_time` module: `render` / `parse` of the exact 20-byte
  `YYYY-MM-DDThh:mm:ssZ` form and `check_tolerance` (recommended 60 s skew,
  600 s age, configurable); vectors in `tests/vectors/proof_time`.
- Docs `docs/zkp_req_request.md`, `docs/zkp_req_response.md` (renamed from
  `circuit_zk_response.md`), and `scripts/vectors_digest.sh`.
- Vector set digest (sha256 of the sorted `sha256sum` manifest of
  `zkp_req`, `zkp_req_response`, `zkp_req_unsat` and `proof_time`):
  `9f482d7a3fb87cb1381d0dfb7a2fc396b6cd3c1eba07c5d76f44e47142b751ac`.
  The capability vectors (`circuit_capabilities/match.json`) are unchanged:
  `ab2e4f07ca6399e56cef486831ce1447fb772e13f3420af3a8d36d732153e8e9`.

The unreleased JSON response shape of #48 and #49 (with `x5chain`) is
superseded by the CBOR shape above and was never released.

## v0.10.0 — 2026-10-15

Behaviour change (a minor bump, pre-1.0): the capabilities parser now follows
the circuit catalog's rename of `credential.profile` to
`credential.issuance_profile` (go-zk-circuits #36). No FFI or plan-JSON change,
nothing to regenerate. `siros-dcql` and `siros-dc-matcher-core` are versioned
0.10.0 to match the release; `siros-dcql` has no change.

### Changed

- `credential.issuance_profile` is accepted: an optional, non-empty opaque
  string that constrains the input credential (it is not an interop profile).
  It is validated (empty, null or non-string fails closed) and otherwise
  ignored: it never filters, ranking being the wallet's job.
- The old key `credential.profile` is now an unknown member like any other, so
  the capabilities fail closed and the circuit is not offered. Nobody should
  have been using it: no published catalog carried `profile`.
- Capability vectors (`tests/vectors/circuit_capabilities/match.json`, sha256
  `ab2e4f07ca6399e56cef486831ce1447fb772e13f3420af3a8d36d732153e8e9`): the
  `profile-preferred`, `profile-conformant` and `profile-before-status` cases
  use `issuance_profile` (expectations unchanged; membership only); new cases
  `issuance-profile-served`, `legacy-profile-key-fails-closed` and
  `issuance-profile-empty-fails-closed`. The two fail-closed cases carry
  `expectRejected`: the capabilities themselves must not parse.

Consumers that keep a copy of the vectors (siros-sdk-kotlin
`spec/circuit-capabilities-vectors`, siros-sdk-swift) must re-copy them from the
v0.10.0 tag and update their recorded provenance. The Kotlin pinned AAR should
move to 0.10.0 once it is on Maven Central.

## v0.9.1 — 2026-10-15

Tests, vectors and docs only: no behaviour change, no FFI or plan-JSON change,
nothing to regenerate. The `circuit_zk` planner vectors changed (see below), so
a consumer that keeps a copy of them (siros-sdk-kotlin
`spec/circuit-zk-planner-vectors`, siros-sdk-swift) should re-copy them from the
v0.9.1 tag rather than from commit 9237638, and update its recorded provenance.
`siros-dcql` and `siros-dc-matcher-core` are versioned 0.9.1 to match the
release; neither has a change.

### Changed

- `circuit_zk` planner vectors and tests follow the `nym_auth` rulebook change
  that removes `verifier_id_type` from the request (how a verifier is identified
  is now agreed in the shared trust framework: `semantic` or an OpenID4VP
  client_id_type name). The planner still accepts the param and passes it
  through as an opaque optional string, and the plan's `verifier_id_type` stays
  an `Option`, `None` when absent; no function requires it. Vectors
  `ok_normative_plain`, `ok_example_envelope`, `ok_opaque_strings`,
  `err_duplicate_handle` and `err_example_duplicate_handle` no longer carry it;
  new `ok_legacy_verifier_id_type_accepted` is the one vector that does. New
  sha256:
  - `err_duplicate_handle.json`: `0a94dbb8a02535d4ce657b6cdc747bf58de160d91a2a50a80e645c16da8801ed`
  - `err_example_duplicate_handle.json`: `0811cad0d2d7ff7b22697537cb55aafecb4de3415199a512227b1e2142629cd9`
  - `ok_example_envelope.json`: `6df46456fc8db63dc1da1c1707916122be8ed153d78f539cf3d14e9f6613e83f`
  - `ok_normative_plain.json`: `1cd414d36529eb92d530ff6754779ed8ca600ce459ffdb33a4ee3acd8ac848e5`
  - `ok_opaque_strings.json`: `c039c8fd0c129d0f6283b1e08d5775e1c490726b2e39e2162ca5b402ad8c9e3e`
  - `ok_legacy_verifier_id_type_accepted.json`: `0cd2976e365f69ca9830434e2b89a1fb064f1b1a2a7a82e1410c59103e7b643c`
  - `circuit_capabilities/match.json` is unchanged
    (`9bee1868fd957fd4ad56a91dbca93b922ede04bfa57bb0f8b3a3c9bd5f383866`); it never
    carried `verifier_id_type`.
- Capability tests no longer send or declare `verifier_id_type`; the enum and
  unlisted-param constraints are exercised with `config`. New test
  `a_legacy_verifier_id_type_param_is_not_served` shows a request carrying the
  param is not served by a circuit that does not list it.

## v0.9.0 — 2026-10-14

Lets a wallet read the `circuit_zk` plan directly, and describe what a registered
circuit can do. The FFI gained a function and an error type, so a consumer must
regenerate its bindings. Registrations that use neither new param behave as in
0.8.0. `siros-dcql` and `siros-dc-matcher-core` are versioned 0.9.0 to match the
release; neither has an API change in this release.

### Added

- FFI `circuit_zk_plan(credential_query_json, client_metadata_json)`: returns
  the normalised plan as JSON, or `CircuitZkPlanError.InvalidRequest { code,
  reason }` with the planner's own stable code. It is a thin wrapper over
  `circuit_zk::plan`, the function matching already calls, so a wallet no longer
  needs a probe blob to read a plan. The plan JSON (`functions`,
  `circuit_filter`, `meta_doctype`, `raw`) is documented on the function and is
  the same object as the `plan` member of a match. Tested against every planner
  vector.
- `add_circuit_zk_system` accepts two more opaque params, both optional.
  `credential_type` restricts a circuit to one credential type: it is offered
  only for a request whose `meta.doctype_value` equals it or whose
  `meta.vct_values` contains it (a request naming neither is not offered a
  restricted circuit). `capabilities` carries the circuit catalog's
  `capabilities` object as a JSON string; when present it replaces `functions`
  and `credential_type`, and the matcher applies its capability rule: presentation and credential type equal
  the request's, every requested function is declared with params its
  constraints accept and within `max`, and every `always` function was
  requested. A `capabilities` value that does not parse (unknown keys,
  schema other than 1, malformed) never errors at registration; the circuit is
  not offered. A registration without these params behaves as in 0.8.0.
  The rule is held to a vector corpus that this repository owns and the SDKs
  copy (`tests/vectors/circuit_capabilities/`).
- The registered blob format is unchanged: the new params are ordinary
  capability params, the profile content is the same, so the golden blob and
  `db::VERSION` are unchanged.

## v0.8.0 — 2026-10-14

Adds the `circuit_zk` (nym_auth) format: planner, request context and matching.
The FFI records gained fields, so a consumer must regenerate its bindings.

### Added

- `circuit_zk` query planner in `siros-dc-matcher-core` (`circuit_zk::plan`):
  parses and normalises a `circuit_zk` credential query in both rulebook
  shapes (`req` and `claims._req`), and rejects structural defects only.
  Not yet wired into matching. Conformance vectors in
  `crates/siros-dc-matcher-core/tests/vectors/circuit_zk/` are reusable by the
  SDKs. (#37)
- `request::first_supported_context` (and `_in`, `extract_context`): returns the
  full `RequestContext` (protocol, signed flag, `client_id`, `expected_origins`,
  `client_metadata`, raw and parsed `dcql_query`) and takes an optional caller
  predicate, so the first entry the caller accepts wins. `first_supported_request`
  is now a thin wrapper with an unchanged signature. A `circuit_zk` request with
  `claims` as an object yields a context (`dcql_query: None`) instead of
  `NoQuery::Malformed`. Signatures and origins are still not checked. (#38)
- `circuit_zk` matching: `siros_default()` maps `circuit_zk` onto stored
  `mso_mdoc` (doctype through the existing meta rule), and the evaluator answers
  it from the planner's output. A structurally invalid request matches nothing
  and never falls back to claim matching; the matcher applies no
  satisfiability rules. Wallets register circuits with a new `circuit_zk`
  capability family (`SirosBlobBuilder::add_circuit_zk_system`: proof system in
  `system`, opaque string params; `circuit_id`, and optionally `functions` as a
  comma-separated list). The verifier's `circuit_proof_system_values` and
  `circuit_id_values` are matched against them when present; a circuit that
  declares `functions` is only offered for requests using those. A match
  carries no claims. `ProfilePolicy::with_context` supplies the request context.
  The picker emits rows from the plan, each marked as an unverified request, and
  `metadata.circuit_zk` carries the chosen circuit and plan. (#40)

### Changed

- FFI, **regenerate bindings**: `FfiMatchedCredential` gains
  `circuit_zk: Option<String>`; new `match_dcql_with_context(blob, dcql_json,
  client_metadata_json)`; new `SirosBlobBuilder.add_circuit_zk_system`.
  `match_dc_api_request` and `match_dcql` are unchanged in signature, and
  `match_dcql` now accepts a `circuit_zk` query whose `claims` is an object.
- The registered profile gained a `circuit_zk` format rule, so the committed
  golden blob changed (profile content only; `db::VERSION` is unchanged and a
  blob without the rule still decodes and simply declines the format).

## v0.7.0 — 2026-09-19

Closes the production-readiness review: nine findings, all fixed. The FFI
records gained fields, so a consumer must regenerate its bindings — UniFFI
checksums them against the library at load, and a stale copy fails there
rather than at build time.

### Changed

- Release tags publish the Android AAR to Maven Central as well as GitHub
  Packages (`org.siros:siros-dc-matcher`), so a consumer of the SIROS SDK
  needs no GitHub Packages token for this crate. 0.6.2 was backfilled.

### Fixed

- The dropped-combination count says whether it is exact. The number of
  combinations is a product of the per-query candidate counts, and a wallet
  holding enough credentials overflows it — at which point the count of what
  was skipped is a lower bound rather than a figure. It reported
  18446744073709551551, which is true as a bound and ruinous as a number.
  Entry metadata gains `combinations_dropped_is_exact`, and the FFI outcome
  gains the matching field; what the matcher offers is unaffected, since the
  overflow is in the count and never in the entries.
- A verifier requiring cryptographic holder binding is honoured (§6.1). The
  field was parsed and never read, and since its default is `true`, that
  applied to every verifier that said nothing about it as well as to those that
  asked explicitly. Every credential the wallet registers is bound to a WSCD
  key, so nothing the matcher offers today changes — but the requirement is now
  enforced rather than assumed.
- `multiple` (§6.1) is honoured: a verifier asking for several credentials of
  one type now receives every match, instead of the flag being ignored.
- Duplicate DCQL identifiers are rejected rather than resolving to whichever
  came first. A repeated credential query `id` (§6.1) or claims `id` (§6.3)
  made a reference from `credential_sets` or `claim_sets` ambiguous, and the
  engine answered one of them — a request that asked for two credentials was
  quietly answered with one, and the picker offered the same credential twice
  as separate options.
- `zk_required` absent now means the proof is *optional*. It was read as
  "required", the inverse of the specified behaviour, which silently withheld
  the wallet from every verifier that named `zk_system_type` without also
  sending a flag — precisely the migration path off the `mso_mdoc_zk` format
  suffix. (#27)

### Added

- The picker shows the verifier's stated reason. A §6.2 `purpose` is rendered
  on each entry of the combination it belongs to, so a person is told what the
  disclosure is *for* and not merely that one is being asked of them. A reason
  that is absent, empty or blank produces a null pointer rather than an empty
  label — the host renders the presence of that field, which is what put a
  warning triangle on every entry before v0.6.2.

  Only string reasons are shown. §6.2's integer and object forms are
  machine-readable purpose identifiers, and putting one on a consent screen
  renders `{"id":7,"name":"Age verification"}` under the list of attributes
  about to be disclosed — verified on a Pixel, and worse than saying nothing.
  Those still reach the application through the FFI, where a lookup is
  possible.
- A §6.2 `purpose` now reaches the caller. `FfiCombination.purposes` carries
  the verifier's stated reason for each combination, rendered for display, so a
  wallet can tell the user what they are consenting to rather than only that
  they are. A string arrives unchanged; an integer or object keeps its JSON
  form instead of being dropped.
- A minimum-supported-Rust-version job, so the declared `rust-version = 1.82`
  is a tested claim rather than an assertion.
- `cargo-semver-checks` on `siros-dcql`, so a change to a published API cannot
  merge without a version bump that admits to it.
- This changelog, and one for `siros-dcql`.

## v0.6.2 — 2026-09-07

### Fixed

- Picker entries no longer carry a warning symbol. Every entry was emitted with
  an empty-string `warning`, and the host renders the presence of the field
  rather than its content, so all of them showed a warning triangle with
  nothing behind it. The field is now a null pointer when there is nothing to
  say.

## v0.6.1 — 2026-09-05

### Fixed

- The release publishes the `matcher.wasm` that actually ships. The job built
  the module and attached it without the strip step the AAR's copy goes
  through, so the published artifact and the shipped one were different
  binaries with the same name.

### Changed

- Error documentation names the types a caller can catch in the language they
  will catch them in, once, rather than per variant.

## v0.6.0 — 2026-09-04

### Added

- Signed and multisigned requests. `openid4vp-v1-signed` and
  `openid4vp-v1-multisigned` are answered by reading the DCQL query out of the
  JWS payload. The signature is deliberately *not* verified here — a matcher
  has no trust anchors and no network — so this is request *parsing*, and the
  presentation path remains where verification belongs.
- A typed reason for every request the matcher cannot use, so an unreadable
  request is distinguishable from an unsupported protocol rather than both
  producing an empty picker.
- Every picker entry carries an icon, and each invocation emits exactly one set
  id. An entry with a null icon is silently dropped by the host, and a repeated
  set id discards the whole output — both fail as "no matching credential".

### Fixed

- The accepted request *shape* follows the protocol label. A compact JWS is no
  longer accepted under an `-unsigned` label, nor an inline object under a
  signed one, so a signed payload cannot be answered as though it had arrived
  unsigned.
- A JWE is rejected rather than having its encrypted key decoded as a payload.
- Allocation fails on overflow instead of wrapping.
- The two WASI imports rustc's CRT adds unconditionally are stubbed, keeping
  the module loadable by a host that provides only `credman` and a WASI subset.

### Note

- 0.5.0 was bumped in-tree but never tagged or released.

## v0.4.0 — 2026-08-31

### Added

- A verifier can say whether a proof is actually required, rather than the
  matcher inferring it from the requested format.
- The ZK capability check triggers on the presence of `zk_system_type`, not on
  the `mso_mdoc_zk` format suffix, which the flag is intended to replace.

## v0.3.0 — 2026-08-31

### Added

- Complete per-query candidates across the FFI boundary, so a caller can see
  every credential that satisfies each query rather than only that one did.
- The release publishes an XCFramework alongside the AAR.

## v0.2.0 — 2026-08-30

### Added

- Matching across the FFI boundary, generating Kotlin and Swift bindings from
  one Rust implementation.

### Fixed

- The FFI library unwinds instead of aborting. UniFFI turns a panic in exported
  code into an error using `catch_unwind`, which cannot happen in an aborting
  build: the bindings looked like they handled errors while any panic took down
  the host application. CI now measures the unwinding tables in the shipped
  artifact, because `cargo test` always builds with unwinding and so can never
  observe what ships.

## v0.1.0 — 2026-08-30

First release. The matcher runs inside the Android credential picker as a WASM
module, evaluates a DCQL query against a compact credential blob, and emits
picker entries through the host's `credman` ABI.

### Added

- The credential blob format, its UniFFI builder, and golden vectors.
- A DCQL engine (OpenID4VP 1.0 §6) with claims path pointers (§7).
- The profile evaluator, format and metadata matching, and the `mso_mdoc_zk`
  path.
- Real `credential_sets` combination enumeration and picker entry emission.
- Packaging: the matcher and its encoder ship as one AAR.
- Releases publish through trusted publishing rather than a stored token.
