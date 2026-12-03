# The presentation-engine switch

Dec 3, 2026. The record of the switch from the in-repo matching semantics
to the wallet core's, for reviewers and for whoever maintains this next.

## What this repository is now

The Android credential picker's **platform packaging** around the wallet
core's matching:

| Piece | Owner since the switch |
| --- | --- |
| The registered blob and its versioned CBOR codec | here (`siros-dc-matcher-core`, published — verifier builds consume it) |
| The verifier-side `zkp_req` planner, response check, proof time | here (`siros-dc-matcher-core`, published) — until the verifier migrates to the wallet core's catalogue |
| Request intake (envelope, JWS shapes, protocol dispatch) | the wallet core (`siros-oid4vp`) |
| Matching, offers, picks (K2) | the wallet core (`siros-presentation`, no-`wallet` subset) |
| Purpose lines, proof-statement rows | the wallet core (`siros-display`) |
| The nym_auth catalogue, its systems in code, the picker-side policy | the wallet core (`siros-zkp-catalogues`) |
| The DCQL query model | the wallet core (`siros-dcql`, published from its repository; consumed here git-pinned) |
| The projection adapters (blob credentials as `MatchCredential`s), the decision model both shells render | here (`siros-dc-matcher-engine`, never published) |
| The Credential Manager host ABI, `matcher.wasm`, the picker entry emission | here |
| Kotlin/Swift bindings | here |

This is the ownership table of the wallet core's architecture document (§7,
"Ownership of existing code"), made true in fact: every module the table
assigns elsewhere was deleted, and the engines that replaced them assembled.

## What was deleted, and what replaced it

| Deleted | Replaced by |
| --- | --- |
| `core::evaluator` (the `ProfilePolicy` behind DCQL) | `siros-presentation::Matching` over projection credentials |
| `core::profile` (protocols, format rules, meta operators, capabilities) | The engine's `REGISTERED` protocols; the format table (A1); DCQL's own `meta`; the systems in code (N5). The shrunk `MatchProfile` (debug + the capability families) lives in `db` now |
| `core::request` (envelope/JWS reading) | `siros_oid4vp::UnverifiedRequest::first_registered` |
| `core::purpose` | `siros_display::purpose` |
| `core::circuit_capabilities` (the structured circuit rule) | the nym_auth catalogue in code |
| the `siros-dcql` fork | the wallet core's crate, git-pinned (`[patch.crates-io]` in the workspace manifest) |
| `siros-dcql`/`siros-dc-matcher-core` publish + semver CI jobs | the wallet core's repository (its crate to publish now) |

Kept, deliberately: the verifier-side trio (`zkp_req`, `zkp_req_response`,
`proof_time`) in the published core crate. Published verifier builds resolve
them from crates.io; deleting them would break verifier-core releases to no
end — the wallet core supersedes them only when the verifier migrates.

## The drift audit that preceded the switch

The zkp_req line moved after the wallet core's port of the presentation
crates (Nov 1, 2026): #43 (the planner's export and circuit restriction),
#45 (the rulebook request shape), #48/#49 (the response pinned, `x5chain`),
#50 (rulebook v0.4), #57 (responses bounded independently). All of it is
superseded by the wallet core's stack — `siros-zkp-catalogues` follows
rulebook **0.5** at commit `e65861c`, which is *ahead* of everything this
repository carried — and the vectors (`zkp_req`, `zkp_req_unsat`,
`zkp_req_response`, `proof_time`) pinned the planner and the response check
across the switch unchanged (the vector set digest did not move). A request
that the old planner accepted and the catalogue refuses (a `range` in the
old grammar, a missing `ver`, a missing `client_metadata`) is refused now:
the rulebook's rules, fail closed.

## The blob: version 2

The version-1 blob is the version-skew case, and it still decodes — the
contract the codec promises (`#[serde(default)]`, unknown fields ignored).
What changes for it:

- **Claims matching is unchanged.** A v1 blob matches what it always did.
- **No `zkp_req` credential.** The blob carries no registration date; the
  proof date of a `zkp_req` query's age bounds cannot be invented. Fail
  closed: the wallet re-registers (the builder stamps the date on the
  device, where the clock is).
- **Picks do not round-trip.** The v1 blob carries no wallet-state ids; the
  engine derives stand-ins for its own use, and the wallet app keeps reading
  the opaque `credential_id` as it did. The K3 pick flow needs the real ids,
  which `FfiCredential` carries since the switch.

Why version 2 rather than an optional field: an *older* matcher reading a
version-2 blob would apply its defaults to a profile that no longer carries
the rules it needs, declining everything with nothing said. The version
check is the one clean failure an old matcher has, and the wallet re-registers
— which is the blob's own contract.

## The seams, for whoever changes this next

- **The git pin.** One revision for the whole workspace:
  `702a7b2f46972583b14b2e3876f2f8d4e74aafe3` (`siros-wallet-core`'s
  `origin/main` at the switch), in every engine dependency *and* in the
  `[patch.crates-io]` entry that keeps `siros-dcql` single-sourced. Moving it
  is a deliberate, reviewable change; do not let the two drift apart.
- **The K2 subset.** The engine depends on the wallet-core crates with
  `default-features = false` — `siros-presentation`'s `wallet` feature is
  phase 2 (the response), the picker never builds one, and every feature
  left on is size in someone else's process. The budget is 310 KiB; the
  module is 308,574 bytes at the switch.
- **One decision model.** The engine's `Decision` is what both shells
  render — the wasm binary's entries and the FFI's match outcome. Adding a
  field the wallet app reads? Add it in the engine, once; the shells copy.
  (The switch's own review caught one drift between the two shells'
  capability naming, and that is the bug class the model exists to end.)
- **The proof inputs.** The registered `zkp_req` capabilities name their
  systems by their own words (`longfellow`, `vega`); the parameters the old
  profile read are retired — the systems in code know their circuits and
  functions. The registration date comes from the blob, and a blob without
  one offers no proof.
- **The vectors.** `scripts/vectors_digest.sh` pins the zkp corpora; the
  golden blob test pins the codec. Neither moved. If either diff shows, the
  change is a wire-format change: bump `db::VERSION`, say why, regenerate.

## The wallet-core gaps the switch worked around

For the wallet core to track (its own sessions' to-do):

- The K1 blob this repository carries is the *old* projection: flat string
  claims, no TR5 issuer facts, no transaction-data definitions, no card
  metadata. The architecture's K1 blob (typed `ClaimTree`, `IssuerFacts`,
  `Projected` transaction definitions, `ClaimLabels`) is the successor;
  the engine's projection adapters are where it lands.
- `MatchCredential::admission` over a v1 credential answers with the
  registration's verdict (the wallet judged the issuer when it stored the
  credential), because the blob carries no facts. Issuer facts in the blob
  turn that into real TR5 admission.
- The optional-additions and all-optional-set semantics changed with
  `Offers` (A3): the wallet core's offers enumerate what the old engine's
  combinations did not. Its vectors and tests are the referee; the SDKs'
  expectations should follow them.
