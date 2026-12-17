//! The registration projection: the registered blob's credentials as the
//! wallet core's matching reads them (K1 → K2).

use rustc_hash::FxHasher;
use serde_json::Value;
use siros_credential::{EntryRef, Format, Instance};
use siros_dc_matcher_core::db::{claim_is_disclosable, Credential as Stored};
use siros_dcql::{ClaimPath, PathError};
use siros_presentation::{KeyHolding, MatchCredential};
use siros_trust::{Admission, Issuer, KeyIdentifier, QueryAuthorities, StoreAuthority, Unadmitted};
use siros_wallet_state::{BatchId, CredentialId, InstanceId};
use std::hash::Hasher;

/// A credential of the registration, as the matching reads it (K2).
///
/// The blob's credential is the projection: format, type, claims as flat
/// paths with string values, the display strings the picker rows show. What
/// the wallet holds — the credential itself, its key, its issuer chain —
/// never reaches the picker.
#[derive(Clone)]
pub struct Registered<'a> {
    stored: &'a Stored,
    entry: EntryRef,
    format: Format,
    registration: usize,
}

impl<'a> Registered<'a> {
    /// The projection of `stored`, or `None` for a format the format table
    /// (A1) does not read — which matches nothing, so it is not offered at
    /// all rather than matched by accident.
    #[must_use]
    pub fn of(stored: &'a Stored) -> Option<Self> {
        Self::at(stored, 0)
    }

    /// The projection at `registration`, its exact position in the database.
    /// Rendering uses this reference rather than resolving an opaque id.
    #[must_use]
    pub fn at(stored: &'a Stored, registration: usize) -> Option<Self> {
        let format = match stored.format.as_str() {
            "mso_mdoc" => Format::Mdoc,
            "dc+sd-jwt" | "vc+sd-jwt" => Format::SdJwtVc,
            _ => return None,
        };
        Some(Self {
            stored,
            entry: entry_of(stored),
            format,
            registration,
        })
    }

    /// This credential's position in the registration database.
    #[must_use]
    pub fn registration(&self) -> usize {
        self.registration
    }

    /// The wallet's registered identifier for this credential, opaque to
    /// the matching and unchanged by the switch.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.stored.id
    }

    /// The stored credential the projection was built from, for the shells:
    /// titles, icons, claim display strings.
    #[must_use]
    pub fn stored(&self) -> &'a Stored {
        self.stored
    }
}

impl Instance for Registered<'_> {
    fn entry(&self) -> EntryRef {
        self.entry
    }
}

/// The registration's answer to a query's `trusted_authorities` (TR3).
///
/// Version 1 and 2 blobs carry no issuer facts and therefore refuse every
/// named authority. Version 3 compares the exact AKI bytes and store entries
/// recorded by the wallet at registration (TR5). A query without
/// `trusted_authorities` remains unconstrained.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Registration<'a> {
    stored: &'a Stored,
}

/// An issuer fact the registration did not record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the registration carries no matching issuer admission fact")]
pub struct AdmissionFactsMissing;

impl Issuer for Registration<'_> {
    type Refusal = AdmissionFactsMissing;

    fn names(&self, key_identifier: &KeyIdentifier) -> Result<(), Self::Refusal> {
        self.stored
            .issuer_facts
            .key_identifiers
            .iter()
            .any(|known| known.as_slice() == key_identifier.as_bytes())
            .then_some(())
            .ok_or(AdmissionFactsMissing)
    }

    fn admitted_by(&self, authority: &StoreAuthority) -> Result<(), Self::Refusal> {
        self.stored
            .issuer_facts
            .stores
            .iter()
            .any(|known| {
                known.kind == authority.kind().as_str() && known.value == authority.value().as_str()
            })
            .then_some(())
            .ok_or(AdmissionFactsMissing)
    }
}

impl MatchCredential for Registered<'_> {
    type Admission = Admission;
    type Unadmitted = Unadmitted<AdmissionFactsMissing>;
    /// The projection needs nothing beside the credential: it carries its
    /// admission, or the registration's verdict in its place.
    type Trust = ();

    fn admission(
        &self,
        authorities: &QueryAuthorities,
        _trust: &(),
    ) -> Result<Self::Admission, Self::Unadmitted> {
        Admission::of(
            authorities,
            &Registration {
                stored: self.stored,
            },
        )
    }

    fn format(&self) -> Format {
        self.format
    }

    fn credential_type(&self) -> &str {
        // The `docType` of an mdoc, the `vct` of an SD-JWT VC: whichever the
        // wallet registered. Neither means the empty string, which the
        // format table's types never hold.
        self.stored
            .doctype
            .as_deref()
            .or(self.stored.vct.as_deref())
            .unwrap_or("")
    }

    fn key_holding(&self) -> KeyHolding {
        // Part of the registration's contract: a SIROS wallet registers
        // credentials bound to a key it holds. The blob gains a flag when a
        // wallet can register otherwise; until then the honest answer for
        // everything the blob can hold is `Held`.
        KeyHolding::Held
    }

    fn claim_values(&self, path: &ClaimPath) -> Result<Vec<Value>, PathError> {
        // The projection stores claims as flat paths with string values
        // (db::Claim), so only all-string paths resolve; a `null` or index
        // component selects nothing, which excludes this credential alone —
        // the answer the projection gave before the switch.
        let wanted: Option<Vec<&str>> = path.components().iter().map(|c| c.as_key()).collect();
        let Some(wanted) = wanted else {
            return Err(PathError::Empty);
        };
        let found = self.stored.claims.iter().find(|claim| {
            claim_is_disclosable(self.stored, claim)
                && claim
                    .path
                    .iter()
                    .map(String::as_str)
                    .eq(wanted.iter().copied())
        });
        // A path the projection does not hold, or may not disclose, selects
        // nothing (OpenID4VP 1.0 §6.4 and the VCTM `sd: never` policy).
        let found = found.ok_or(PathError::Empty)?;
        Ok(vec![found.value.clone()])
    }
}

/// The entry reference of a registered credential (K1).
///
/// The blob carries the wallet-state `credentialId` and `instanceId` since
/// the switch — they are what the picker's `Pick` names (K3), and what the
/// wallet's re-plan resolves the pick against. A blob written before the
/// fields existed carries neither; its credentials get a stand-in derived
/// from the registered id, stable within a blob, and its picks cannot
/// round-trip — the wallet app reads the opaque `credential_id` of the
/// entry metadata today, as it did before, and only the K3 flow needs the
/// real ids.
fn entry_of(stored: &Stored) -> EntryRef {
    let credential = stored.credential_id.unwrap_or_else(|| derived(&stored.id));
    let instance = stored.instance_id.unwrap_or(credential);
    // The flat blob has no batches: each credential is its own, so the
    // matching's one-instance-per-batch rule (C5) leaves it alone.
    EntryRef::new(
        CredentialId::new(credential),
        BatchId::new(credential),
        InstanceId::new(instance),
    )
}

/// A stand-in `credentialId` for blobs written before the blob carried
/// them. FxHash, not std's: the wasm host provides no entropy to seed it.
fn derived(id: &str) -> u64 {
    let mut hasher = FxHasher::default();
    hasher.write(id.as_bytes());
    hasher.finish()
}
