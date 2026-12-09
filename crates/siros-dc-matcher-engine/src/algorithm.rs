//! The verifier's algorithm constraints (OpenID4VP 1.0, Appendix B): which
//! issuer and holder signature algorithms it accepts per format, and whether
//! a registered credential meets them.
//!
//! The algorithms are data. The table below is the one place this repository
//! names them, keyed on the registry identifiers (IANA "JSON Web Signature
//! and Encryption Algorithms" and "COSE Algorithms"), with the fully-specified
//! identifiers of RFC 9864 and the polymorphic ones they replace.
//!
//! **The table moves.** It is an interim copy of the shared algorithm
//! vocabulary (go-zk-circuits `pkg/sigalg/algorithms.json`,
//! sirosfoundation/go-zk-circuits#49; the WMP algorithm registry, wmp-core
//! §5.4a), and the constraint check belongs to the wallet core's matching
//! beside the other candidate tests. Both move there when the wallet core
//! carries them; until then nothing outside this module names an algorithm.
//!
//! The rules, from Appendix B:
//!
//! - `dc+sd-jwt` (B.3.4): `sd-jwt_alg_values` for the issuer-signed JWT and
//!   `kb-jwt_alg_values` for the Key Binding JWT, JOSE names.
//! - `mso_mdoc` (B.2.2): `issuerauth_alg_values` for IssuerAuth and
//!   `deviceauth_alg_values` for the DeviceSignature, COSE values. A listed
//!   value matches the header's `alg` as it is (rule 1), or is fully specified
//!   and names the header's `alg` on the signing key's curve (rule 2): a
//!   header `-7` on P-256 meets `-7` and `-9`; a header `-9` meets `-9` alone.
//!   Rule 3 (DeviceMac) never applies: the wallet signs.
//!
//! Absent lists constrain nothing. A list that is not a non-empty array and
//! a credential that registered no algorithm refuse the credential, each
//! with its own code. An identifier the table does not hold equals itself
//! and nothing else: it is never read as another algorithm.

use serde_json::Value;
use siros_dc_matcher_core::db::Credential;
use siros_dcql::{CredentialQuery, HolderBinding};

/// One algorithm: its vocabulary identifier, its fully-specified registry
/// identifiers, the polymorphic ones that name it on its curve, and the
/// curve.
#[derive(Debug, PartialEq, Eq)]
struct Algorithm {
    /// The vocabulary identifier (go-zk-circuits `pkg/sigalg`): the COSE
    /// name where RFC 9864 registered a new one (`ESP256`), else the name
    /// JOSE and COSE share. The tests check the table against it; nothing
    /// compares it.
    #[cfg_attr(not(test), allow(dead_code))]
    id: &'static str,
    /// The fully-specified JOSE `alg`, when JOSE registers one.
    jose: Option<&'static str>,
    /// The fully-specified COSE `alg`.
    cose: i64,
    /// The polymorphic JOSE `alg` that names this algorithm on [`crv`](Self::crv).
    jose_polymorphic: Option<&'static str>,
    /// The polymorphic COSE `alg` that names this algorithm on [`crv`](Self::crv).
    cose_polymorphic: Option<i64>,
    /// The curve, by its JOSE `crv` name (the COSE name where JOSE has
    /// none); `None` for RSA and ML-DSA, whose keys name no curve.
    crv: Option<&'static str>,
}

/// Shorthand for a row of [`REGISTRY`].
const fn row(
    id: &'static str,
    jose: Option<&'static str>,
    cose: i64,
    polymorphic: (Option<&'static str>, Option<i64>),
    crv: Option<&'static str>,
) -> Algorithm {
    Algorithm {
        id,
        jose,
        cose,
        jose_polymorphic: polymorphic.0,
        cose_polymorphic: polymorphic.1,
        crv,
    }
}

/// No polymorphic identifier names the algorithm.
const NONE: (Option<&str>, Option<i64>) = (None, None);

/// The algorithm vocabulary, checked against the IANA JOSE and COSE
/// registries: RFC 7518, RFC 8037, RFC 8230, RFC 8812, RFC 9053, RFC 9864
/// (ESP*, ESB*, Ed25519, Ed448) and RFC 9964 (ML-DSA).
///
/// The same entries, identifiers and curve names as go-zk-circuits'
/// `pkg/sigalg/algorithms.json` (sirosfoundation/go-zk-circuits#49) and the
/// WMP algorithm registry (wmp-core §5.4a, sirosfoundation/wmp#94).
///
/// JOSE `ES256`/`ES384`/`ES512` are fully specified already. The COSE
/// `-7`/`-35`/`-36` and `EdDSA` (`-8`) are the deprecated polymorphic names:
/// `-7` names ESP256 on P-256 and ESB256 on brainpoolP256r1, `-35` names
/// ESP384, ESB320 or ESB384, `-36` ESP512 or ESB512 (ISO/IEC 18013-5), and
/// `EdDSA` names Ed25519 or Ed448, by the key's curve. Brainpool has COSE
/// identifiers only.
const REGISTRY: [Algorithm; 19] = [
    row("ESP256", Some("ES256"), -9, (None, Some(-7)), Some("P-256")),
    row(
        "ESP384",
        Some("ES384"),
        -51,
        (None, Some(-35)),
        Some("P-384"),
    ),
    row(
        "ESP512",
        Some("ES512"),
        -52,
        (None, Some(-36)),
        Some("P-521"),
    ),
    row("ES256K", Some("ES256K"), -47, NONE, Some("secp256k1")),
    row(
        "ESB256",
        None,
        -265,
        (None, Some(-7)),
        Some("brainpoolP256r1"),
    ),
    row(
        "ESB320",
        None,
        -266,
        (None, Some(-35)),
        Some("brainpoolP320r1"),
    ),
    row(
        "ESB384",
        None,
        -267,
        (None, Some(-35)),
        Some("brainpoolP384r1"),
    ),
    row(
        "ESB512",
        None,
        -268,
        (None, Some(-36)),
        Some("brainpoolP512r1"),
    ),
    row(
        "Ed25519",
        Some("Ed25519"),
        -19,
        (Some("EdDSA"), Some(-8)),
        Some("Ed25519"),
    ),
    row(
        "Ed448",
        Some("Ed448"),
        -53,
        (Some("EdDSA"), Some(-8)),
        Some("Ed448"),
    ),
    row("RS256", Some("RS256"), -257, NONE, None),
    row("RS384", Some("RS384"), -258, NONE, None),
    row("RS512", Some("RS512"), -259, NONE, None),
    row("PS256", Some("PS256"), -37, NONE, None),
    row("PS384", Some("PS384"), -38, NONE, None),
    row("PS512", Some("PS512"), -39, NONE, None),
    row("ML-DSA-44", Some("ML-DSA-44"), -48, NONE, None),
    row("ML-DSA-65", Some("ML-DSA-65"), -49, NONE, None),
    row("ML-DSA-87", Some("ML-DSA-87"), -50, NONE, None),
];

/// An algorithm identifier as a header carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identifier<'a> {
    /// A JOSE `alg`.
    Jose(&'a str),
    /// A COSE `alg`.
    Cose(i64),
}

impl Identifier<'_> {
    /// The row this identifier names fully specified, without a curve.
    fn fully_specified(self) -> Option<&'static Algorithm> {
        REGISTRY.iter().find(|row| match self {
            Identifier::Jose(name) => row.jose == Some(name),
            Identifier::Cose(value) => row.cose == value,
        })
    }

    /// The row this identifier names on the key's curve `crv`: fully
    /// specified (and then a stated curve must agree), or polymorphic, which
    /// needs the curve.
    fn on_curve(self, crv: Option<&str>) -> Option<&'static Algorithm> {
        if let Some(row) = self.fully_specified() {
            return (crv.is_none() || crv == row.crv).then_some(row);
        }
        let crv = crv?;
        REGISTRY.iter().find(|row| {
            row.crv == Some(crv)
                && match self {
                    Identifier::Jose(name) => row.jose_polymorphic == Some(name),
                    Identifier::Cose(value) => row.cose_polymorphic == Some(value),
                }
        })
    }
}

/// How a format names its algorithms, and the members of its constraints.
#[derive(Debug, Clone, Copy)]
struct FormatRules {
    /// The `vp_formats_supported` key.
    key: &'static str,
    /// The member listing the issuer signature's algorithms.
    issuer: &'static str,
    /// The member listing the holder binding's algorithms.
    holder: &'static str,
    /// Whether the format names algorithms by COSE value (else JOSE name).
    cose: bool,
}

/// `dc+sd-jwt`, OpenID4VP 1.0 B.3.4.
const SD_JWT: FormatRules = FormatRules {
    key: "dc+sd-jwt",
    issuer: "sd-jwt_alg_values",
    holder: "kb-jwt_alg_values",
    cose: false,
};

/// `mso_mdoc`, OpenID4VP 1.0 B.2.2.
const MDOC: FormatRules = FormatRules {
    key: "mso_mdoc",
    issuer: "issuerauth_alg_values",
    holder: "deviceauth_alg_values",
    cose: true,
};

impl FormatRules {
    /// The rules of the query format `format`; `None` for a format whose
    /// algorithms Appendix B does not constrain (`zkp_req` among them: its
    /// curves come from the circuit catalog).
    fn of(format: &str) -> Option<Self> {
        [SD_JWT, MDOC].into_iter().find(|rules| rules.key == format)
    }

    /// `text` as an identifier of this format.
    fn identifier(self, text: &str) -> Option<Identifier<'_>> {
        if self.cose {
            text.parse().ok().map(Identifier::Cose)
        } else {
            Some(Identifier::Jose(text))
        }
    }

    /// A listed value as an identifier of this format; `None` for a value of
    /// the wrong type, which names nothing.
    fn listed(self, value: &Value) -> Option<Identifier<'_>> {
        if self.cose {
            value.as_i64().map(Identifier::Cose)
        } else {
            value.as_str().map(Identifier::Jose)
        }
    }
}

/// Why a credential does not meet the verifier's algorithm constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A constraint member is not a non-empty array.
    Malformed,
    /// The credential registered no issuer algorithm, or one that is no
    /// identifier of its format (a COSE value that is no integer).
    IssuerUnknown,
    /// No listed algorithm is the issuer's.
    IssuerNotAccepted,
    /// The credential registered no holder algorithm that is an identifier
    /// of its format.
    HolderUnknown,
    /// No listed algorithm is one the holder key signs with.
    HolderNotAccepted,
}

impl Refusal {
    /// A stable identifier, for the debug entry and the FFI.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "alg_values_malformed",
            Self::IssuerUnknown => "issuer_algorithm_unknown",
            Self::IssuerNotAccepted => "issuer_algorithm_not_accepted",
            Self::HolderUnknown => "holder_algorithm_unknown",
            Self::HolderNotAccepted => "holder_algorithm_not_accepted",
        }
    }

    /// The diagnostic line.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Malformed => {
                "a vp_formats_supported *_alg_values member is not a non-empty array"
            }
            Self::IssuerUnknown => "the credential registered no issuer algorithm",
            Self::IssuerNotAccepted => "the verifier accepts none of the issuer's algorithm",
            Self::HolderUnknown => "the credential registered no holder algorithm",
            Self::HolderNotAccepted => {
                "the verifier accepts no algorithm the holder key signs with"
            }
        }
    }
}

/// The list `member` of `constraints`: `None` when absent, an error when it
/// is not a non-empty array of the format's identifiers (JOSE names are
/// strings, COSE values integers). An element of the wrong type refuses the
/// list rather than being skipped; an unknown identifier of the right type
/// is data like any other.
fn list<'v>(
    constraints: &'v Value,
    member: &str,
    rules: FormatRules,
) -> Result<Option<&'v [Value]>, Refusal> {
    match constraints.get(member) {
        None => Ok(None),
        Some(Value::Array(values))
            if !values.is_empty() && values.iter().all(|value| rules.listed(value).is_some()) =>
        {
            Ok(Some(values))
        }
        Some(_) => Err(Refusal::Malformed),
    }
}

/// Whether a listed value accepts the identifier `carried` on the curve
/// `crv`: the same identifier (rule 1), or a fully-specified one naming the
/// same algorithm on that curve (rule 2).
fn accepts(listed: Identifier<'_>, carried: Identifier<'_>, crv: Option<&str>) -> bool {
    listed == carried
        || listed
            .fully_specified()
            .is_some_and(|row| carried.on_curve(crv) == Some(row))
}

/// The signature algorithms of a registered credential, as the checks read
/// them: what the wallet registered, or the transition default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithms<'a> {
    /// The `alg` of the issuer's signature.
    pub issuer_alg: Option<&'a str>,
    /// The curve of the issuer's key.
    pub issuer_crv: Option<&'a str>,
    /// The `alg` values the holder key signs the holder binding with.
    pub holder_algs: Vec<&'a str>,
    /// The curve of the holder key.
    pub holder_crv: Option<&'a str>,
}

impl<'a> Algorithms<'a> {
    /// The algorithms of `credential`.
    ///
    /// **TEMPORARY transition default.** A credential that registered no
    /// algorithm at all — none of the four fields — reads as ESP256 on
    /// P-256 for the issuer and the holder key, in its format's identifiers
    /// (COSE `-7` for an mdoc, JOSE `ES256` for an SD-JWT VC), as
    /// go-zk-circuits' catalog treats an entry without algorithms. It is
    /// removed once both SDKs call `set_algorithms`
    /// (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/474,
    /// https://github.com/sirosfoundation/siros-sdk-swift/issues/330). A
    /// registration with any field set is read as registered: a partial or
    /// malformed one refuses.
    #[must_use]
    pub fn of(credential: &'a Credential) -> Self {
        let registered = Self {
            issuer_alg: credential.issuer_alg.as_deref(),
            issuer_crv: credential.issuer_crv.as_deref(),
            holder_algs: credential.holder_algs.iter().map(String::as_str).collect(),
            holder_crv: credential.holder_crv.as_deref(),
        };
        if registered.issuer_alg.is_some()
            || registered.issuer_crv.is_some()
            || !registered.holder_algs.is_empty()
            || registered.holder_crv.is_some()
        {
            return registered;
        }
        let es256 = match credential.format.as_str() {
            "mso_mdoc" => "-7",
            "dc+sd-jwt" | "vc+sd-jwt" => "ES256",
            _ => return registered,
        };
        Self {
            issuer_alg: Some(es256),
            issuer_crv: Some("P-256"),
            holder_algs: vec![es256],
            holder_crv: Some("P-256"),
        }
    }
}

/// Whether `credential` meets the algorithm constraints `client_metadata`
/// sets for the format of `query`.
///
/// # Errors
///
/// The [`Refusal`] that excludes it.
pub fn check(
    client_metadata: Option<&Value>,
    query: &CredentialQuery,
    credential: &Algorithms<'_>,
) -> Result<(), Refusal> {
    let Some(rules) = FormatRules::of(query.format().as_str()) else {
        return Ok(());
    };
    let Some(constraints) = client_metadata
        .and_then(|metadata| metadata.get("vp_formats_supported"))
        .and_then(|formats| formats.get(rules.key))
    else {
        return Ok(());
    };
    let issuer = list(constraints, rules.issuer, rules)?;
    let holder = list(constraints, rules.holder, rules)?;

    if let Some(listed) = issuer {
        let carried = credential
            .issuer_alg
            .and_then(|text| rules.identifier(text))
            .ok_or(Refusal::IssuerUnknown)?;
        let crv = credential.issuer_crv;
        if !listed
            .iter()
            .filter_map(|value| rules.listed(value))
            .any(|id| accepts(id, carried, crv))
        {
            return Err(Refusal::IssuerNotAccepted);
        }
    }

    // An SD-JWT presented without a Key Binding JWT signs nothing with the
    // holder key; an mdoc always carries its device authentication.
    let binds = rules.cose || query.holder_binding() == HolderBinding::Required;
    if let (Some(listed), true) = (holder, binds) {
        let crv = credential.holder_crv;
        let carried: Vec<Identifier<'_>> = credential
            .holder_algs
            .iter()
            .filter_map(|&text| rules.identifier(text))
            .collect();
        if carried.is_empty() {
            return Err(Refusal::HolderUnknown);
        }
        if !listed
            .iter()
            .filter_map(|value| rules.listed(value))
            .any(|id| carried.iter().any(|&own| accepts(id, own, crv)))
        {
            return Err(Refusal::HolderNotAccepted);
        }
    }
    Ok(())
}

/// The curve of a credential's holder key, for the circuit catalog's curve
/// check: the registered `holder_crv`, or else the one curve the
/// fully-specified identifiers among `holder_algs` name. `None` when there is
/// none, or when they name more than one.
#[must_use]
pub fn holder_curve<'a>(format: &str, credential: &Algorithms<'a>) -> Option<&'a str> {
    if let Some(crv) = credential.holder_crv {
        return Some(crv);
    }
    let rules = FormatRules::of(format)?;
    let mut named = credential
        .holder_algs
        .iter()
        .filter_map(|&text| rules.identifier(text)?.fully_specified()?.crv);
    let first = named.next()?;
    named.all(|crv| crv == first).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The IANA registrations, as read from the JOSE `web-signature-
    /// encryption-algorithms` and COSE `algorithms.csv` registries
    /// (2026-12-09): vocabulary id, JOSE name, COSE value.
    const IANA: [(&str, Option<&str>, i64); 19] = [
        ("ESP256", Some("ES256"), -9),
        ("ESP384", Some("ES384"), -51),
        ("ESP512", Some("ES512"), -52),
        ("ES256K", Some("ES256K"), -47),
        ("ESB256", None, -265),
        ("ESB320", None, -266),
        ("ESB384", None, -267),
        ("ESB512", None, -268),
        ("Ed25519", Some("Ed25519"), -19),
        ("Ed448", Some("Ed448"), -53),
        ("RS256", Some("RS256"), -257),
        ("RS384", Some("RS384"), -258),
        ("RS512", Some("RS512"), -259),
        ("PS256", Some("PS256"), -37),
        ("PS384", Some("PS384"), -38),
        ("PS512", Some("PS512"), -39),
        ("ML-DSA-44", Some("ML-DSA-44"), -48),
        ("ML-DSA-65", Some("ML-DSA-65"), -49),
        ("ML-DSA-87", Some("ML-DSA-87"), -50),
    ];

    #[test]
    fn the_table_is_the_registries() {
        for (row, (id, jose, cose)) in REGISTRY.iter().zip(IANA) {
            assert_eq!((row.id, row.jose, row.cose), (id, jose, cose));
        }
    }

    #[test]
    fn every_identifier_names_one_row() {
        for (i, a) in REGISTRY.iter().enumerate() {
            for b in REGISTRY.iter().skip(i + 1) {
                assert!(a.jose.is_none() || a.jose != b.jose, "{a:?} / {b:?}");
                assert_ne!(a.cose, b.cose, "{a:?} / {b:?}");
            }
        }
    }

    /// The wire-header table of go-zk-circuits `docs/algorithms.md`: a
    /// polymorphic `alg` and the key's curve name one algorithm.
    #[test]
    fn a_polymorphic_alg_names_its_algorithm_on_the_curve() {
        let cases = [
            (Identifier::Cose(-7), "P-256", "ESP256"),
            (Identifier::Cose(-7), "brainpoolP256r1", "ESB256"),
            (Identifier::Cose(-35), "P-384", "ESP384"),
            (Identifier::Cose(-35), "brainpoolP320r1", "ESB320"),
            (Identifier::Cose(-35), "brainpoolP384r1", "ESB384"),
            (Identifier::Cose(-36), "P-521", "ESP512"),
            (Identifier::Cose(-36), "brainpoolP512r1", "ESB512"),
            (Identifier::Cose(-8), "Ed25519", "Ed25519"),
            (Identifier::Cose(-8), "Ed448", "Ed448"),
            (Identifier::Jose("EdDSA"), "Ed25519", "Ed25519"),
            (Identifier::Jose("ES256"), "P-256", "ESP256"),
        ];
        for (identifier, crv, id) in cases {
            assert_eq!(
                identifier.on_curve(Some(crv)).map(|row| row.id),
                Some(id),
                "{identifier:?} on {crv}"
            );
        }
        // Without its curve a polymorphic alg names nothing, and a
        // fully-specified one refuses a curve that is not its own.
        assert_eq!(Identifier::Cose(-7).on_curve(None), None);
        assert_eq!(Identifier::Cose(-7).on_curve(Some("P-384")), None);
        assert_eq!(Identifier::Jose("ES256").on_curve(Some("P-384")), None);
    }

    /// OpenID4VP 1.0 B.2.2's own example: an IssuerAuth `alg` -7 signed by a
    /// P-256 key matches an `issuerauth_alg_values` element of -7 and of -9.
    #[test]
    fn the_appendix_b_2_2_example() {
        let carried = Identifier::Cose(-7);
        assert!(accepts(Identifier::Cose(-7), carried, Some("P-256")));
        assert!(accepts(Identifier::Cose(-9), carried, Some("P-256")));
        // The rules are not symmetric: a header -9 meets -9 alone.
        assert!(!accepts(
            Identifier::Cose(-7),
            Identifier::Cose(-9),
            Some("P-256")
        ));
        // On P-384, -7 is no algorithm the vocabulary holds.
        assert!(!accepts(Identifier::Cose(-9), carried, Some("P-384")));
    }
}
