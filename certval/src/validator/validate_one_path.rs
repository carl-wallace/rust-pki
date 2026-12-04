//! Validating one certification path the way every caller in this workspace validates one: fold the
//! trust anchor's RFC 5914 constraints into the settings (RFC 5937), run
//! [`validate_path`](crate::PkiEnvironment::validate_path), then check revocation.
//!
//! Those steps used to be written three times, in certval's `build_and_validate` and in pittv3's
//! `std` and no-`std` builds, and a change to one copy did not reach the others. They are written
//! once here, and [`BuildAndValidate`](crate::BuildAndValidate) validates each path with them.
//! `validate_one_path` (`std`) checks revocation with the asynchronous `check_revocation`, which
//! may fetch under `remote`; [`validate_one_path_local`] uses `check_revocation_local`, which never
//! fetches and builds without `std`.

use crate::{
    enforce_trust_anchor_constraints, CertificationPath, CertificationPathResults,
    CertificationPathSettings, PkiEnvironment, Result,
};

/// Validates `path` without checking revocation. When `cps` enables
/// `PS_ENFORCE_TRUST_ANCHOR_CONSTRAINTS`, the trust anchor's constraints are first folded into a
/// copy of `cps` and the path is validated under that copy; otherwise it is validated under `cps`
/// as provided.
///
/// Returns the settings the path was judged under (a clone of `cps` when the anchor's constraints
/// were not folded in), the results validation left, and the outcome. A failure to fold in the
/// constraints is the outcome, and the path is not validated.
pub(crate) fn validate_path_no_rev_check(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    path: &CertificationPath,
) -> (
    CertificationPathSettings,
    CertificationPathResults,
    Result<()>,
) {
    let mut results = CertificationPathResults::new();
    match enforce_trust_anchor_constraints(cps, &path.trust_anchor) {
        Ok(path_cps) => {
            let outcome = pe.validate_path(pe, &path_cps, path, &mut results);
            (path_cps, results, outcome)
        }
        Err(e) => (cps.clone(), results, Err(e)),
    }
}

/// Validates `path` and, if it validated, checks its revocation status with `check_revocation`.
/// When `cps` enables `PS_ENFORCE_TRUST_ANCHOR_CONSTRAINTS`, the trust anchor's constraints are
/// first folded into a copy of `cps`, and the path is validated and checked under that copy.
///
/// `check_revocation` consults the settings itself, so revocation is checked only when they ask for
/// it, and without the `revocation` feature it is not checked at all.
#[cfg(feature = "std")]
pub async fn validate_one_path(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    path: &CertificationPath,
) -> (
    CertificationPathSettings,
    CertificationPathResults,
    Result<()>,
) {
    #[cfg_attr(not(feature = "revocation"), allow(unused_mut))]
    let (path_cps, mut results, mut outcome) = validate_path_no_rev_check(pe, cps, path);
    #[cfg(feature = "revocation")]
    if outcome.is_ok() {
        outcome = crate::check_revocation(pe, &path_cps, path, &mut results).await;
    }
    (path_cps, results, outcome)
}

/// Validates `path` and, if it validated, checks its revocation status with
/// `check_revocation_local`: local and stapled data only, nothing fetched. When `cps` enables
/// `PS_ENFORCE_TRUST_ANCHOR_CONSTRAINTS`, the trust anchor's constraints are first folded into a
/// copy of `cps`, and the path is validated and checked under that copy.
///
/// `check_revocation_local` consults the settings itself, so revocation is checked only when they
/// ask for it, and without the `revocation` feature it is not checked at all.
pub fn validate_one_path_local(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    path: &CertificationPath,
) -> (
    CertificationPathSettings,
    CertificationPathResults,
    Result<()>,
) {
    #[cfg_attr(not(feature = "revocation"), allow(unused_mut))]
    let (path_cps, mut results, mut outcome) = validate_path_no_rev_check(pe, cps, path);
    #[cfg(feature = "revocation")]
    if outcome.is_ok() {
        outcome = crate::check_revocation_local(pe, &path_cps, path, &mut results);
    }
    (path_cps, results, outcome)
}
